// OpenPhone Phase 2 (M2.2) — clean-room ELF loader implementation.
// See elf_loader.h for scope and honest limits.
#include "elf_loader.h"
#include "syscall_trap.h"

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifdef __x86_64__
#include <asm/prctl.h>
#endif

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <algorithm>
#include <set>

namespace openphone::guest {
namespace {

LogFn g_log_fn = nullptr;

void default_log(int level, const char* msg) {
    const char* tag = level == 0 ? "ERROR" : (level == 1 ? "INFO" : "DEBUG");
    std::fprintf(stderr, "[guest-loader %s] %s\n", tag, msg);
    std::fflush(stderr);
}

uintptr_t page_align_down(uintptr_t v, size_t ps) { return v & ~(ps - 1); }
uintptr_t page_align_up(uintptr_t v, size_t ps) { return (v + ps - 1) & ~(ps - 1); }

struct FileMap {
    int fd = -1;
    void* data = nullptr;  // whole-file mmap (PROT_READ), for header parsing
    size_t size = 0;
    ~FileMap() {
        if (data) ::munmap(data, size);
        if (fd >= 0) ::close(fd);
    }
};

bool map_file(const std::string& path, FileMap& out, std::string& err) {
    out.fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (out.fd < 0) { err = "open failed: " + std::string(std::strerror(errno)); return false; }
    struct stat st;
    if (::fstat(out.fd, &st) != 0) { err = "fstat failed"; return false; }
    if (st.st_size < (off_t)sizeof(Elf64_Ehdr)) { err = "file too small for ELF header"; return false; }
    out.size = (size_t)st.st_size;
    out.data = ::mmap(nullptr, out.size, PROT_READ, MAP_PRIVATE, out.fd, 0);
    if (out.data == MAP_FAILED) { err = "mmap file failed"; out.data = nullptr; return false; }
    return true;
}

// All images loaded so far, in load order — the symbol-resolution scope.
std::vector<LoadedImage*> g_images;

uintptr_t resolve_symbol_global(const char* name, const LoadedImage* skip) {
    for (LoadedImage* img : g_images) {
        if (img == skip) continue;
        uintptr_t addr = lookup_symbol(*img, name);
        if (addr) return addr;
    }
    return 0;
}

std::string find_lib(const std::string& name,
                     const std::vector<std::string>& search_paths) {
    for (const std::string& dir : search_paths) {
        std::string cand = dir + "/" + name;
        if (::access(cand.c_str(), R_OK) == 0) return cand;
    }
    return "";
}

struct DynInfo {
    uintptr_t strtab = 0;
    uintptr_t symtab = 0;
    uintptr_t rela = 0;
    size_t rela_size = 0;
    size_t rela_entsize = sizeof(Elf64_Rela);
    uintptr_t jmprel = 0;
    size_t jmprel_size = 0;
    uintptr_t hash = 0;
    uintptr_t gnu_hash = 0;
    uintptr_t init = 0;
    uintptr_t init_array = 0;
    size_t init_array_size = 0;
    std::vector<uintptr_t> needed_off;
    uintptr_t soname_off = 0;
};

bool parse_dynamic(LoadedImage& img, const Elf64_Phdr* dyn_phdr, DynInfo& dyn) {
    const Elf64_Dyn* d = reinterpret_cast<const Elf64_Dyn*>(img.load_bias + dyn_phdr->p_vaddr);
    size_t count = dyn_phdr->p_filesz / sizeof(Elf64_Dyn);
    for (size_t i = 0; i < count; ++i) {
        switch (d[i].d_tag) {
            case DT_NEEDED: dyn.needed_off.push_back((uintptr_t)d[i].d_un.d_val); break;
            case DT_STRTAB: dyn.strtab = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_SYMTAB: dyn.symtab = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_RELA: dyn.rela = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_RELASZ: dyn.rela_size = (size_t)d[i].d_un.d_val; break;
            case DT_RELAENT: dyn.rela_entsize = (size_t)d[i].d_un.d_val; break;
            case DT_JMPREL: dyn.jmprel = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_PLTRELSZ: dyn.jmprel_size = (size_t)d[i].d_un.d_val; break;
            case DT_HASH: dyn.hash = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_GNU_HASH: dyn.gnu_hash = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_INIT: dyn.init = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_INIT_ARRAY: dyn.init_array = img.load_bias + (uintptr_t)d[i].d_un.d_ptr; break;
            case DT_INIT_ARRAYSZ: dyn.init_array_size = (size_t)d[i].d_un.d_val; break;
            case DT_SONAME: dyn.soname_off = (uintptr_t)d[i].d_un.d_val; break;
            default: break;
        }
    }
    img.dynsym = dyn.symtab;
    img.dynstr = dyn.strtab;
    img.rela = dyn.rela;
    img.rela_size = dyn.rela_size;
    img.rela_entsize = dyn.rela_entsize;
    img.jmprel = dyn.jmprel;
    img.jmprel_size = dyn.jmprel_size;
    img.init = dyn.init;
    img.init_array = dyn.init_array;
    img.init_array_size = dyn.init_array_size;
    if (dyn.hash) {
        // DT_HASH layout: nbucket (u32), nchain (u32), buckets..., chains...
        img.sym_count = *reinterpret_cast<const uint32_t*>(dyn.hash + 4);
    } else if (dyn.gnu_hash) {
        // DT_GNU_HASH layout (Elf64): nbuckets u32, symoffset u32,
        // bloom_size u32, bloom_shift u32, bloom[bloom_size] (u64 each),
        // buckets[nbuckets] (u32 each), chains[] (u32 each, LSB marks
        // the last element of a chain). The symbol count is the highest
        // index reached by any bucket chain.
        const uint32_t nbuckets = *reinterpret_cast<const uint32_t*>(dyn.gnu_hash);
        const uint32_t symoffset = *reinterpret_cast<const uint32_t*>(dyn.gnu_hash + 4);
        const uint32_t bloom_size = *reinterpret_cast<const uint32_t*>(dyn.gnu_hash + 8);
        const auto* buckets = reinterpret_cast<const uint32_t*>(
            dyn.gnu_hash + 16 + (uintptr_t)bloom_size * 8);
        const auto* chains = buckets + nbuckets;
        uint32_t max_sym = symoffset;
        for (uint32_t b = 0; b < nbuckets; ++b) {
            uint32_t idx = buckets[b];
            if (idx == 0) continue;
            uint32_t j = idx;
            while (true) {
                uint32_t h = chains[j - symoffset];
                if (h & 1) break;
                ++j;
                if (j - symoffset > 1u << 20) break;  // corrupt table guard
            }
            if (j + 1 > max_sym) max_sym = j + 1;
        }
        img.sym_count = max_sym;
    }
    if (dyn.strtab) {
        const char* strtab = reinterpret_cast<const char*>(dyn.strtab);
        for (uintptr_t off : dyn.needed_off) img.needed.emplace_back(strtab + off);
    }
    return true;
}

bool map_image(const std::string& path, LoadedImage& img,
               const std::vector<std::string>& search_paths, bool is_interp) {
    img.path = path;
    FileMap file;
    std::string err;
    if (!map_file(path, file, err)) { img.error = err; return false; }
    const auto* ehdr = static_cast<const Elf64_Ehdr*>(file.data);
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) { img.error = "not an ELF file"; return false; }
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) { img.error = "not ELF64"; return false; }
    if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB) { img.error = "not little-endian ELF"; return false; }
    if (ehdr->e_type != ET_DYN && ehdr->e_type != ET_EXEC) { img.error = "not ET_DYN/ET_EXEC"; return false; }
#if defined(__aarch64__)
    if (ehdr->e_machine != EM_AARCH64) { img.error = "not AArch64 ELF"; return false; }
#elif defined(__x86_64__)
    if (ehdr->e_machine != EM_X86_64) { img.error = "not x86-64 ELF"; return false; }
#else
    (void)ehdr;
    img.error = "unsupported host arch for loader";
    return false;
#endif
    const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(
        static_cast<const char*>(file.data) + ehdr->e_phoff);
    const size_t page_size = (size_t)::sysconf(_SC_PAGESIZE);

    uintptr_t min_vaddr = UINTPTR_MAX, max_vaddr = 0;
    const Elf64_Phdr* dyn_phdr = nullptr;
    std::string interp;
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        const Elf64_Phdr& p = phdrs[i];
        if (p.p_type == PT_LOAD) {
            min_vaddr = std::min(min_vaddr, page_align_down(p.p_vaddr, page_size));
            max_vaddr = std::max(max_vaddr, page_align_up(p.p_vaddr + p.p_memsz, page_size));
            // Guest pages are 4 KiB; a host with 16 KiB pages cannot map a
            // segment whose vaddr is not host-page aligned. Fail loudly.
            if ((p.p_vaddr & (page_size - 1)) != (p.p_offset & (page_size - 1))) {
                img.error = "PT_LOAD vaddr/offset not host-page congruent (guest 4K vs host page size?)";
                return false;
            }
        } else if (p.p_type == PT_DYNAMIC) {
            dyn_phdr = &p;
        } else if (p.p_type == PT_INTERP && !is_interp) {
            interp.assign(static_cast<const char*>(file.data) + p.p_offset, p.p_filesz);
            if (!interp.empty() && interp.back() == '\0') interp.pop_back();
        }
    }
    if (min_vaddr == UINTPTR_MAX) { img.error = "no PT_LOAD segments"; return false; }

    const size_t total = max_vaddr - min_vaddr;
    void* reserve = ::mmap(nullptr, total, PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reserve == MAP_FAILED) { img.error = "reserve mapping failed"; return false; }
    const uintptr_t load_bias = reinterpret_cast<uintptr_t>(reserve) - min_vaddr;
    img.base = reinterpret_cast<uintptr_t>(reserve);
    img.load_bias = load_bias;

    for (int i = 0; i < ehdr->e_phnum; ++i) {
        const Elf64_Phdr& p = phdrs[i];
        if (p.p_type != PT_LOAD) continue;
        const uintptr_t seg_start = page_align_down(p.p_vaddr, page_size);
        const uintptr_t seg_end = page_align_up(p.p_vaddr + p.p_memsz, page_size);
        const uintptr_t map_addr = load_bias + seg_start;
        const off_t file_off = (off_t)(p.p_offset - (p.p_vaddr - seg_start));
        void* m = ::mmap(reinterpret_cast<void*>(map_addr), seg_end - seg_start,
                         PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED,
                         file.fd, file_off);
        if (m == MAP_FAILED) { img.error = "segment mmap failed: " + std::string(std::strerror(errno)); return false; }
        // Zero-fill BSS: from filesz end to the END OF THE MAPPED
        // RANGE (seg_end), not just to memsz end. The kernel zeroes
        // the whole page tail past filesz (including the part past
        // memsz end up to the page boundary); a plain mmap of the
        // page-rounded range from the file leaves non-allocated file
        // bytes (debug/CFI data) there instead. ld.so treats that
        // tail as zeroed .bss/heap-adjacent memory — with file bytes
        // in it, its link_map l_info[] fills with garbage (e.g.
        // l_info[DT_HASH] = 0x800000000) and _dl_start faults in
        // elf_get_dynamic_info's load-bias adjustment.
        const uintptr_t bss_start = load_bias + p.p_vaddr + p.p_filesz;
        const uintptr_t bss_end = load_bias + seg_end;  // seg_end is a vaddr; add the bias!
        if (bss_end > bss_start) {
            std::memset(reinterpret_cast<void*>(bss_start), 0, bss_end - bss_start);
        }
        int prot = 0;
        if (p.p_flags & PF_R) prot |= PROT_READ;
        if (p.p_flags & PF_W) prot |= PROT_WRITE;
        if (p.p_flags & PF_X) prot |= PROT_EXEC;
        if (::mprotect(reinterpret_cast<void*>(map_addr), seg_end - seg_start, prot) != 0) {
            img.error = "segment mprotect failed";
            return false;
        }
    }

    img.entry = ehdr->e_entry ? load_bias + ehdr->e_entry : 0;
    img.phdr = load_bias + ehdr->e_phoff;
    img.phnum = (size_t)ehdr->e_phnum;
    img.phentsize = (size_t)ehdr->e_phentsize;

    if (dyn_phdr) {
        DynInfo dyn;
        parse_dynamic(img, dyn_phdr, dyn);
    }
    // Remember the interpreter path for the caller (stored in error-free
    // side channel via a static thread-local is ugly; instead the caller
    // re-reads PT_INTERP through load_program's own parse).
    (void)interp;
    img.ok = true;
    g_images.push_back(new LoadedImage(img));  // registry keeps a copy for lookup
    log_msg(LOG_DEBUG, "mapped %s base=0x%lx entry=0x%lx phnum=%zu",
            path.c_str(), (unsigned long)img.base, (unsigned long)img.entry, img.phnum);
    return true;
}

std::string read_interp(const std::string& path) {
    FileMap file;
    std::string err;
    if (!map_file(path, file, err)) return "";
    const auto* ehdr = static_cast<const Elf64_Ehdr*>(file.data);
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) return "";
    const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(
        static_cast<const char*>(file.data) + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_INTERP) {
            std::string s(static_cast<const char*>(file.data) + phdrs[i].p_offset,
                          phdrs[i].p_filesz);
            if (!s.empty() && s.back() == '\0') s.pop_back();
            return s;
        }
    }
    return "";
}

}  // namespace

void set_log_fn(LogFn fn) { g_log_fn = fn; }

void log_msg(int level, const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (g_log_fn) g_log_fn(level, buf);
    else default_log(level, buf);
}

LoadedProgram load_program(const std::string& path,
                           const std::vector<std::string>& lib_search_paths) {
    LoadedProgram prog;
    if (!map_image(path, prog.exec, lib_search_paths, false)) {
        prog.error = "exec: " + prog.exec.error;
        return prog;
    }
    std::string interp_path = read_interp(path);
    if (!interp_path.empty()) {
        // Interpreter paths are guest-absolute (/system/bin/linker64).
        // Resolve them against the search paths' root FIRST: on a
        // phone the host has its own /system/bin/linker64, and
        // loading that as the guest interpreter would run the host
        // linker (wrong bionic, wrong API level). Only when no
        // rootfs candidate exists do we fall back to the path as-is
        // (the host-test case, where the guest is a host binary and
        // there is no rootfs).
        std::string resolved;
        for (const std::string& dir : lib_search_paths) {
            // dir is e.g. <rootfs>/system/lib64 ; walk up to rootfs by
            // stripping the last two components when they look like
            // system/lib64, else try dir + interp_path.
            std::string cand = dir + interp_path;
            if (::access(cand.c_str(), R_OK) == 0) { resolved = cand; break; }
            // Try <dir>/../.. + interp_path for system/lib64 layout.
            std::string up = dir + "/../.." + interp_path;
            if (::access(up.c_str(), R_OK) == 0) { resolved = up; break; }
        }
        if (resolved.empty() && ::access(interp_path.c_str(), R_OK) == 0) {
            resolved = interp_path;
        }
        if (resolved.empty()) {
            prog.error = "interpreter not found: " + interp_path;
            return prog;
        }
        if (!map_image(resolved, prog.interp, lib_search_paths, true)) {
            prog.error = "interp: " + prog.interp.error;
            return prog;
        }
        // The interpreter relocates itself at startup (glibc _dl_start /
        // bionic __linker_init); we only map it. Its DT_NEEDED (usually
        // none for linkers) is resolved for completeness.
        for (const std::string& need : prog.interp.needed) {
            std::string lib = find_lib(need, lib_search_paths);
            if (lib.empty()) { prog.error = "interp needs missing lib: " + need; return prog; }
            LoadedImage li;
            if (!map_image(lib, li, lib_search_paths, true)) { prog.error = "interp lib: " + li.error; return prog; }
            if (!apply_relocations(li)) { prog.error = "interp lib reloc failed: " + need; return prog; }
        }
    }
    prog.ok = true;
    return prog;
}

LoadedImage load_library(const std::string& path,
                         const std::vector<std::string>& lib_search_paths) {
    LoadedImage img;
    if (!map_image(path, img, lib_search_paths, true)) return img;
    for (const std::string& need : img.needed) {
        std::string lib = find_lib(need, lib_search_paths);
        if (lib.empty()) {
            // Host fallback: the dependency may already be loaded in
            // this process (e.g. libc.so.6 for host-test libraries).
            // dlopen() it so its symbols are visible to the dlsym
            // fallback in apply_relocations; if that fails too, the
            // dependency is genuinely missing. (A real guest image
            // always finds its DT_NEEDED in the rootfs, so this never
            // triggers there.)
            void* handle = ::dlopen(need.c_str(), RTLD_NOW | RTLD_GLOBAL);
            if (handle) {
                log_msg(LOG_DEBUG, "load_library: %s satisfied by host dlopen", need.c_str());
                continue;
            }
            img.error = "missing DT_NEEDED: " + need; img.ok = false; return img;
        }
        LoadedImage dep = load_library(lib, lib_search_paths);
        if (!dep.ok) { img.error = "dep failed: " + dep.error; img.ok = false; return img; }
    }
    if (!apply_relocations(img)) { img.error = "relocation failed"; img.ok = false; return img; }
    return img;
}

uintptr_t lookup_symbol(const LoadedImage& img, const char* name) {
    if (!img.dynsym || !img.dynstr) return 0;
    const auto* syms = reinterpret_cast<const Elf64_Sym*>(img.dynsym);
    const char* strs = reinterpret_cast<const char*>(img.dynstr);
    size_t count = img.sym_count;
    if (count == 0) return 0;  // no DT_HASH: cannot bound the table safely
    for (size_t i = 1; i < count; ++i) {  // index 0 is the null symbol
        if (syms[i].st_shndx == SHN_UNDEF) continue;
        if (syms[i].st_value == 0) continue;
        const char* sym_name = strs + syms[i].st_name;
        if (std::strcmp(sym_name, name) == 0) {
            return img.load_bias + syms[i].st_value;
        }
    }
    return 0;
}

bool apply_relocations(const LoadedImage& img) {
    // Handles DT_RELA (+ DT_JMPREL which is a subset of the same format
    // on both arches; we process the union of both ranges).
    auto apply_range = [&](uintptr_t rela_addr, size_t rela_bytes) -> bool {
        if (!rela_addr || rela_bytes == 0) return true;
        const size_t entsize = img.rela_entsize ? img.rela_entsize : sizeof(Elf64_Rela);
        for (size_t off = 0; off + entsize <= rela_bytes; off += entsize) {
            const auto* r = reinterpret_cast<const Elf64_Rela*>(rela_addr + off);
            const uint32_t type = (uint32_t)ELF64_R_TYPE(r->r_info);
            const uint32_t sym = (uint32_t)ELF64_R_SYM(r->r_info);
            uintptr_t* where = reinterpret_cast<uintptr_t*>(img.load_bias + r->r_offset);
            uintptr_t sym_addr = 0;
            if (sym != 0) {
                const auto* symtab = reinterpret_cast<const Elf64_Sym*>(img.dynsym);
                const char* strtab = reinterpret_cast<const char*>(img.dynstr);
                const Elf64_Sym& s = symtab[sym];
                const char* name = strtab + s.st_name;
                if (s.st_shndx != SHN_UNDEF) {
                    sym_addr = img.load_bias + s.st_value;
                } else {
                    sym_addr = resolve_symbol_global(name, &img);
                    if (!sym_addr) {
                        // Weak undefined symbols resolve to 0 (standard
                        // ELF semantics: __cxa_finalize, _ITM_*, etc.).
                        if (ELF64_ST_BIND(s.st_info) == STB_WEAK) {
                            sym_addr = 0;
                        } else if (void* host_sym = ::dlsym(RTLD_DEFAULT, name)) {
                            // Host fallback: the symbol is not defined
                            // by any loaded guest image, so resolve it
                            // from the host process (host libc). This
                            // is what lets host-test libraries call
                            // open/ioctl/mmap; a real guest image
                            // always provides these from its own libc,
                            // so the fallback never triggers there.
                            sym_addr = (uintptr_t)host_sym;
                            log_msg(LOG_DEBUG, "resolved %s from host (dlsym fallback)", name);
                        } else {
                            log_msg(LOG_ERROR, "unresolved symbol %s in %s", name, img.path.c_str());
                            return false;
                        }
                    }
                }
            }
            switch (type) {
#if defined(__aarch64__)
                case R_AARCH64_RELATIVE: *where = img.load_bias + (uintptr_t)r->r_addend; break;
                case R_AARCH64_GLOB_DAT:
                case R_AARCH64_JUMP_SLOT:
                case R_AARCH64_ABS64: *where = sym_addr + (uintptr_t)r->r_addend; break;
                case R_AARCH64_NONE: break;
                case R_AARCH64_TLS_TPREL64:
                    log_msg(LOG_ERROR, "TLS reloc not supported yet in %s", img.path.c_str());
                    return false;
#elif defined(__x86_64__)
                case R_X86_64_RELATIVE: *where = img.load_bias + (uintptr_t)r->r_addend; break;
                case R_X86_64_GLOB_DAT:
                case R_X86_64_JUMP_SLOT:
                case R_X86_64_64: *where = sym_addr + (uintptr_t)r->r_addend; break;
                case R_X86_64_PC32: {
                    auto* w32 = reinterpret_cast<int32_t*>(where);
                    *w32 = (int32_t)(sym_addr + (uintptr_t)r->r_addend -
                                     reinterpret_cast<uintptr_t>(where));
                    break;
                }
                case R_X86_64_NONE: break;
#endif
                default:
                    log_msg(LOG_ERROR, "unsupported reloc type %u in %s", type, img.path.c_str());
                    return false;
            }
        }
        return true;
    };
    if (!apply_range(img.rela, img.rela_size)) return false;
    // DT_JMPREL range is usually inside DT_RELA already; only process
    // separately when it lies outside.
    if (img.jmprel && (img.jmprel < img.rela ||
                       img.jmprel >= img.rela + img.rela_size)) {
        if (!apply_range(img.jmprel, img.jmprel_size)) return false;
    }
    return true;
}

// Assembly trampoline (trampoline.S): jump_to_entry(stack, entry).
extern "C" void guest_jump_to_entry(void* stack, void* entry);

namespace {

struct StackBuilder {
    uint8_t* base = nullptr;  // low address of the stack mapping
    size_t size = 0;
    uintptr_t sp = 0;         // current top (grows down)
    uintptr_t alloc(size_t n, size_t align = 16) {
        sp = (sp - n) & ~(align - 1);
        return sp;
    }
    void push_u64(uint64_t v) {
        sp -= 8;
        *reinterpret_cast<uint64_t*>(sp) = v;
    }
    uintptr_t push_bytes(const void* src, size_t n) {
        // Round the allocation up to 8 so every stack object stays
        // 8-byte aligned (argv/envp/auxv pointers must be aligned).
        size_t alloc_n = (n + 7) & ~7ULL;
        sp -= alloc_n;
        std::memcpy(reinterpret_cast<void*>(sp), src, n);
        if (alloc_n > n) {
            std::memset(reinterpret_cast<void*>(sp + n), 0, alloc_n - n);
        }
        return sp;
    }
    uintptr_t push_cstr(const char* s) {
        return push_bytes(s, std::strlen(s) + 1);
    }
};

}  // namespace

// ---- Thread pointer (TLS base) save/restore --------------------------
// The guest linker switches the thread pointer to the guest's TLS
// before jumping to the entry point (x86-64 %fs via arch_prctl,
// aarch64 TPIDR_EL0). Host-libc code running in the child — the shim
// installer, the hook functions — reads TLS state (malloc tcache,
// locale, errno) through the thread pointer, so it must run with the
// HOST thread pointer and hand the guest's back before the guest
// starts. Without this the installer crashes in malloc/sscanf on
// garbage TLS (seen 2026-12-07: free() following a bogus tcache
// next pointer, sscanf reading address 0).
uintptr_t g_host_tp = 0;  // host thread pointer, saved before fork

uintptr_t read_thread_pointer() {
#if defined(__x86_64__)
    uintptr_t tp = 0;
    ::syscall(SYS_arch_prctl, ARCH_GET_FS, &tp);
    return tp;
#elif defined(__aarch64__)
    uintptr_t tp = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
#else
    return 0;
#endif
}

void write_thread_pointer(uintptr_t tp) {
#if defined(__x86_64__)
    ::syscall(SYS_arch_prctl, ARCH_SET_FS, tp);
#elif defined(__aarch64__)
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(tp));
#else
    (void)tp;
#endif
}

uintptr_t host_thread_pointer_saved() { return g_host_tp; }

// (path, base) of every file-backed mapping present in this process.
// Captured before the hooked fork so the child can tell the host's
// mappings apart from the guest linker's.
std::set<std::pair<std::string, uintptr_t>> g_parent_mappings;

void capture_parent_mappings() {
    int fd = ::open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return;
    char buf[8192];
    std::string text;
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) text.append(buf, (size_t)n);
    ::close(fd);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        uintptr_t start = 0, end = 0, offset = 0;
        char perms[8] = "";
        char dev[16] = "";
        unsigned long inode = 0;
        int path_off = 0;
        if (std::sscanf(line.c_str(), "%lx-%lx %7s %lx %15s %lu %n", &start, &end, perms,
                         &offset, dev, &inode, &path_off) < 6) {
            continue;
        }
        if (path_off <= 0 || (size_t)path_off >= line.size()) continue;
        std::string path = line.substr((size_t)path_off);
        size_t first = path.find_first_not_of(" \t");
        if (first == std::string::npos) continue;
        path = path.substr(first);
        if (path.empty() || path[0] == '[') continue;
        if (offset != 0) continue;
        g_parent_mappings.emplace(path, start);
    }
}

bool mapping_present_before_fork(const std::string& path, uintptr_t base) {
    return g_parent_mappings.find(std::make_pair(path, base)) != g_parent_mappings.end();
}

// SIGSEGV/SIGBUS handler installed in the guest child before the
// jump: a crashing guest reports its fault address + instruction
// pointer instead of dying silently (the parent only sees the signal).
static void guest_fault_handler(int sig, siginfo_t* info, void* uctx) {
    // If the fault happened after the guest linker switched the
    // thread pointer to the guest TLS, host-libc calls below would
    // read garbage TLS. Switch back to the host TP first (no-op
    // when unset, e.g. the plain run_program path).
    if (g_host_tp != 0) write_thread_pointer(g_host_tp);
    char buf[1024];
    uintptr_t rip = 0, rsp = 0;
#if defined(__x86_64__)
    auto* uc = static_cast<ucontext_t*>(uctx);
    const auto& g = uc->uc_mcontext.gregs;
    rip = (uintptr_t)g[REG_RIP];
    rsp = (uintptr_t)g[REG_RSP];
    int n = std::snprintf(buf, sizeof(buf),
                          "[guest-fault] signal %d si_addr=%p rip=0x%lx rsp=0x%lx\n"
                          "[guest-fault] rax=0x%llx rbx=0x%llx rcx=0x%llx rdx=0x%llx\n"
                          "[guest-fault] rsi=0x%llx rdi=0x%llx rbp=0x%llx\n"
                          "[guest-fault] r8=0x%llx r9=0x%llx r10=0x%llx r11=0x%llx\n"
                          "[guest-fault] r12=0x%llx r13=0x%llx r14=0x%llx r15=0x%llx\n",
                          sig, info->si_addr, (unsigned long)rip, (unsigned long)rsp,
                          (unsigned long long)g[REG_RAX], (unsigned long long)g[REG_RBX],
                          (unsigned long long)g[REG_RCX], (unsigned long long)g[REG_RDX],
                          (unsigned long long)g[REG_RSI], (unsigned long long)g[REG_RDI],
                          (unsigned long long)g[REG_RBP],
                          (unsigned long long)g[REG_R8], (unsigned long long)g[REG_R9],
                          (unsigned long long)g[REG_R10], (unsigned long long)g[REG_R11],
                          (unsigned long long)g[REG_R12], (unsigned long long)g[REG_R13],
                          (unsigned long long)g[REG_R14], (unsigned long long)g[REG_R15]);
#elif defined(__aarch64__)
    auto* uc = static_cast<ucontext_t*>(uctx);
    rip = (uintptr_t)uc->uc_mcontext.pc;
    rsp = (uintptr_t)uc->uc_mcontext.sp;
    int n = std::snprintf(buf, sizeof(buf),
                          "[guest-fault] signal %d si_addr=%p rip=0x%lx rsp=0x%lx\n",
                          sig, info->si_addr, (unsigned long)rip, (unsigned long)rsp);
#else
    int n = std::snprintf(buf, sizeof(buf), "[guest-fault] signal %d si_addr=%p\n",
                          sig, info->si_addr);
#endif
    if (n > 0) {
        ssize_t w = ::write(STDERR_FILENO, buf, (size_t)n);
        (void)w;
    }
    // Dump the child's memory map so the faulting object can be
    // identified (guest exec / interp / libc / stack).
    int fd = ::open("/proc/self/maps", O_RDONLY);
    if (fd >= 0) {
        char mbuf[4096];
        ssize_t r;
        const char* hdr = "[guest-fault] maps:\n";
        ::write(STDERR_FILENO, hdr, std::strlen(hdr));
        while ((r = ::read(fd, mbuf, sizeof(mbuf))) > 0) {
            ::write(STDERR_FILENO, mbuf, (size_t)r);
        }
        ::close(fd);
    }
    ::_exit(128 + sig);
}

// Build the guest's initial stack (argc/argv/envp/auxv + AT_RANDOM) in
// a fresh 8 MB mapping. Returns the initial stack pointer, or 0 when
// the stack mapping fails. Shared by run_program and
// run_program_hooked so both jump paths see the identical stack.
static uintptr_t build_initial_stack(const LoadedProgram& prog,
                                     const std::vector<std::string>& argv,
                                     const std::vector<std::string>& envp) {
    const size_t kStackSize = 8 * 1024 * 1024;
    void* stack_mem = ::mmap(nullptr, kStackSize, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack_mem == MAP_FAILED) return 0;
    StackBuilder sb;
    sb.base = static_cast<uint8_t*>(stack_mem);
    sb.size = kStackSize;
    sb.sp = reinterpret_cast<uintptr_t>(stack_mem) + kStackSize;

    // AT_RANDOM: 16 random bytes on the stack.
    uint8_t random_bytes[16];
    {
        int fd = ::open("/dev/urandom", O_RDONLY);
        if (fd >= 0) {
            ssize_t n = ::read(fd, random_bytes, sizeof(random_bytes));
            ::close(fd);
            if (n != (ssize_t)sizeof(random_bytes)) std::memset(random_bytes, 0x5a, sizeof(random_bytes));
        } else {
            std::memset(random_bytes, 0x5a, sizeof(random_bytes));
        }
    }
    const uintptr_t random_addr = sb.push_bytes(random_bytes, sizeof(random_bytes));

    // Copy argv / envp strings (in reverse so pointers stay valid).
    std::vector<uintptr_t> argv_ptrs, envp_ptrs;
    for (auto it = argv.rbegin(); it != argv.rend(); ++it) {
        argv_ptrs.push_back(sb.push_cstr(it->c_str()));
    }
    std::reverse(argv_ptrs.begin(), argv_ptrs.end());
    const uintptr_t execfn = argv_ptrs.empty() ? 0 : argv_ptrs[0];
    for (auto it = envp.rbegin(); it != envp.rend(); ++it) {
        envp_ptrs.push_back(sb.push_cstr(it->c_str()));
    }
    std::reverse(envp_ptrs.begin(), envp_ptrs.end());
    // Align the final stack pointer to 16 bytes. The pad word goes
    // HERE — in the string area, above the auxv, where the
    // argv/envp/auxv scan can never see it. It must account for ALL
    // pushes still to come (auxv 16 pairs + envp NULL + envp ptrs +
    // argv NULL + argv ptrs + argc), otherwise the final rsp ends up
    // 8 mod 16 whenever (argc + envc) is even — and ld.so's _dl_start
    // faults immediately on its first movaps (SIGSEGV, si_addr 0).
    // (A pad inserted below the auxv would be read as an argv/envp
    // entry and corrupt the scan.)
    const size_t kAuxvBytes = 16 * 16;  // 16 auxv pairs, see below
    size_t remaining = kAuxvBytes +
                       8 * (1 + envp_ptrs.size() + 1 + argv_ptrs.size() + 1);
    if ((sb.sp - remaining) & 15) sb.push_u64(0);

    const uintptr_t entry = prog.interp.ok ? prog.interp.entry : prog.exec.entry;
    const uintptr_t at_base = prog.interp.ok ? prog.interp.base : 0;
    const uintptr_t at_phdr = prog.exec.phdr;
    const uintptr_t at_entry = prog.exec.entry;
    const long page_size = ::sysconf(_SC_PAGESIZE);

    // auxv pairs (terminated by AT_NULL).
    struct Aux { uint64_t type, val; };
    const Aux auxv[] = {
        {AT_PHDR, at_phdr}, {AT_PHENT, prog.exec.phentsize},
        {AT_PHNUM, prog.exec.phnum}, {AT_BASE, at_base},
        {AT_ENTRY, at_entry}, {AT_PAGESZ, (uint64_t)page_size},
        {AT_UID, (uint64_t)::getuid()}, {AT_EUID, (uint64_t)::geteuid()},
        {AT_GID, (uint64_t)::getgid()}, {AT_EGID, (uint64_t)::getegid()},
        {AT_HWCAP, 0}, {AT_RANDOM, random_addr},
        {AT_EXECFN, execfn}, {AT_SECURE, 0},
        {AT_SYSINFO_EHDR, 0}, {AT_NULL, 0},
    };
    for (int i = (int)(sizeof(auxv) / sizeof(auxv[0])) - 1; i >= 0; --i) {
        sb.push_u64(auxv[i].val);
        sb.push_u64(auxv[i].type);
    }
    sb.push_u64(0);  // envp NULL terminator
    for (auto it = envp_ptrs.rbegin(); it != envp_ptrs.rend(); ++it) sb.push_u64(*it);
    // Align the final stack pointer to 16 bytes *with argc at [rsp]*.
    // (Alignment is already guaranteed by the pad in the string area
    // above; no pad may be inserted below the auxv — see above.)
    sb.push_u64(0);  // argv NULL terminator
    for (auto it = argv_ptrs.rbegin(); it != argv_ptrs.rend(); ++it) sb.push_u64(*it);
    sb.push_u64((uint64_t)argv_ptrs.size());  // argc

    if (::getenv("GUEST_LOADER_DEBUG")) {
        // Pre-jump diagnostic: verify the initial stack the entry point
        // will see (argc / argv[0] / auxv), and the bytes at entry.
        // Also dump the executable's mapped PT_DYNAMIC: ld.so builds
        // its link map from these entries, so any corruption here
        // (bad mapping) shows up as garbage tags/values.
        {
            const auto* ph = reinterpret_cast<const Elf64_Phdr*>(prog.exec.phdr);
            for (size_t i = 0; i < prog.exec.phnum; ++i) {
                if (ph[i].p_type == PT_DYNAMIC) {
                    const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(
                        prog.exec.load_bias + ph[i].p_vaddr);
                    std::fprintf(stderr, "[guest-dbg] PT_DYNAMIC at 0x%lx (%zu entries):\n",
                                 (unsigned long)(prog.exec.load_bias + ph[i].p_vaddr),
                                 ph[i].p_filesz / sizeof(Elf64_Dyn));
                    for (size_t j = 0; j < ph[i].p_filesz / sizeof(Elf64_Dyn); ++j) {
                        std::fprintf(stderr, "[guest-dbg]   dyn[%zu] tag=%lld val=0x%llx\n", j,
                                     (long long)dyn[j].d_tag,
                                     (unsigned long long)dyn[j].d_un.d_val);
                        if (dyn[j].d_tag == DT_NULL) break;
                    }
                    break;
                }
            }
        }
        const auto* sp_words = reinterpret_cast<const uint64_t*>(sb.sp);
        std::fprintf(stderr, "[guest-dbg] sp=%p argc=%llu\n", (void*)sb.sp,
                     (unsigned long long)sp_words[0]);
        if (sp_words[0] > 0 && sp_words[0] < 1000) {
            const char* a0 = reinterpret_cast<const char*>(sp_words[1]);
            std::fprintf(stderr, "[guest-dbg] argv[0]=%p \"%s\"\n", (void*)sp_words[1],
                         a0 ? a0 : "(null)");
            // Walk: argv[0..argc-1], NULL, envp..., NULL, auxv pairs.
            size_t idx = 1 + (size_t)sp_words[0] + 1;
            while (sp_words[idx] != 0) ++idx;  // skip envp
            ++idx;  // past envp NULL -> auxv
            for (int k = 0; k < 20; ++k) {
                uint64_t t = sp_words[idx + 2 * k], v = sp_words[idx + 2 * k + 1];
                std::fprintf(stderr, "[guest-dbg] auxv[%d] type=%llu val=0x%llx\n", k,
                             (unsigned long long)t, (unsigned long long)v);
                if (t == 0) break;
            }
        }
        const auto* ep = reinterpret_cast<const uint8_t*>(entry);
        std::fprintf(stderr, "[guest-dbg] entry bytes: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                     ep[0], ep[1], ep[2], ep[3], ep[4], ep[5], ep[6], ep[7]);
        std::fflush(stderr);
    }
    return sb.sp;
}

static void install_guest_fault_handler() {
    // GUEST_NO_FAULT_HANDLER=1 leaves the default handlers in place so
    // a debugger / sanitizer can report the crash itself.
    if (::getenv("GUEST_NO_FAULT_HANDLER")) return;
    struct sigaction sa {};
    sa.sa_sigaction = guest_fault_handler;
    sa.sa_flags = SA_SIGINFO;
    ::sigemptyset(&sa.sa_mask);
    ::sigaction(SIGSEGV, &sa, nullptr);
    ::sigaction(SIGBUS, &sa, nullptr);
    ::sigaction(SIGILL, &sa, nullptr);
    // SIGSYS trap handler (syscall_trap.cpp): the guest runs under the
    // host app's seccomp filter, whose SECCOMP_RET_TRAP turns blocked
    // syscalls (e.g. first-stage init's mount) into a catchable
    // SIGSYS; the handler emulates the call and resumes the guest.
    // Installed here so both run paths (plain and hooked) get it.
    install_syscall_trap_handler();
}

static int wait_guest_child(pid_t pid, int timeout_seconds) {
    if (timeout_seconds <= 0) {
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        return status;
    }
    // Bounded wait (M2.3): guest init never exits on its own, so a
    // phone boot test would block forever in waitpid. Poll, then kill
    // the whole guest process group (the child calls setpgid(0, 0)
    // after fork, so -pid is the guest's group) and report -2.
    const int deadline_ms = timeout_seconds * 1000;
    int waited_ms = 0;
    while (waited_ms < deadline_ms) {
        int status = 0;
        pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) return status;
        if (r < 0 && errno != EINTR) return -1;
        ::usleep(100 * 1000);
        waited_ms += 100;
    }
    log_msg(LOG_ERROR, "wait_guest_child: guest still running after %ds, killing group %d",
            timeout_seconds, (int)pid);
    ::kill(-pid, SIGKILL);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return -2;  // timed out (guest killed); see elf_loader.h
}

int run_program(const LoadedProgram& prog,
                const std::vector<std::string>& argv,
                const std::vector<std::string>& envp,
                int timeout_seconds) {
    if (!prog.ok) { log_msg(LOG_ERROR, "run_program: program not loaded"); return -1; }
    pid_t pid = ::fork();
    if (pid < 0) { log_msg(LOG_ERROR, "fork failed: %s", std::strerror(errno)); return -1; }
    if (pid > 0) return wait_guest_child(pid, timeout_seconds);
    // ---- child: build the initial stack and jump to the entry point ----
    ::setpgid(0, 0);  // own process group, so a timeout kill takes the whole guest tree
    install_guest_fault_handler();
    uintptr_t sp = build_initial_stack(prog, argv, envp);
    if (!sp) ::_exit(127);
    const uintptr_t entry = prog.interp.ok ? prog.interp.entry : prog.exec.entry;
    log_msg(LOG_INFO, "guest entry=0x%lx (interp=%s) argc=%zu",
            (unsigned long)entry, prog.interp.ok ? "yes" : "no", argv.size());
    guest_jump_to_entry(reinterpret_cast<void*>(sp),
                        reinterpret_cast<void*>(entry));
    ::_exit(127);  // unreachable
}

// Assembly entry shim (trampoline.S): entered by a jump from a
// patched guest _start; calls guest_entry_shim_install() and jumps to
// the address it returns.
extern "C" void guest_entry_shim(void);

// Provided by virt_devices.cpp when the interposition layer is linked
// in; weak so the standalone guest runner (no interposition) still
// links without it.
__attribute__((weak)) bool install_interposition_hooks_for_process();

// State for the entry-point shim, set by install_entry_shim() before
// the fork and inherited by the child.
struct EntryShimState {
    uintptr_t entry = 0;         // original executable entry point
    uint8_t orig_bytes[16] = {}; // original _start bytes
    size_t len = 0;              // bytes patched (5/14 on x86-64, 16 on aarch64)
};
static EntryShimState g_entry_shim;

// Interposition shim installer, called from the asm shim in the child
// after the guest linker has relocated everything and jumped to the
// (patched) executable entry. Restores the original _start bytes,
// installs GOT hooks for every image mapped in the child, and returns
// the original entry point for the asm shim to jump to.
//
// NOTE: library constructors run inside the linker, before this
// point. A constructor that opens a virtual device (e.g. bionic
// libc's own property-area open during __libc_init) still hits the
// host. The critical path — guest init's own opens in main, and every
// later call through a patched PLT — is hooked.
extern "C" uintptr_t guest_entry_shim_install(void) {
    // The guest linker has switched the thread pointer to the guest
    // TLS by now. Run the whole install with the HOST thread pointer
    // (host libc's malloc/locale/errno live there) and hand the
    // guest's back before the guest starts.
    const uintptr_t guest_tp = read_thread_pointer();
    if (g_host_tp != 0) write_thread_pointer(g_host_tp);
    const bool trace = ::getenv("GUEST_VIRT_TRACE") != nullptr;
    if (trace) {
        std::fprintf(stderr, "[virt-trace] shim installer: entry=0x%lx len=%zu guest_tp=0x%lx host_tp=0x%lx\n",
                     (unsigned long)g_entry_shim.entry, g_entry_shim.len,
                     (unsigned long)guest_tp, (unsigned long)g_host_tp);
    }
    if (g_entry_shim.entry != 0 && g_entry_shim.len != 0) {
        const size_t page_size = (size_t)::sysconf(_SC_PAGESIZE);
        uintptr_t page = g_entry_shim.entry & ~(page_size - 1);
        if (::mprotect(reinterpret_cast<void*>(page), page_size,
                       PROT_READ | PROT_WRITE) == 0) {
            std::memcpy(reinterpret_cast<void*>(g_entry_shim.entry),
                        g_entry_shim.orig_bytes, g_entry_shim.len);
            ::mprotect(reinterpret_cast<void*>(page), page_size,
                       PROT_READ | PROT_EXEC);
        } else {
            log_msg(LOG_ERROR, "guest shim: cannot restore entry bytes (%s)",
                    std::strerror(errno));
        }
    }
    if (&install_interposition_hooks_for_process != nullptr) {
        if (trace) std::fprintf(stderr, "[virt-trace] shim installer: installing hooks\n");
        install_interposition_hooks_for_process();
        if (trace) std::fprintf(stderr, "[virt-trace] shim installer: hooks installed\n");
    } else {
        log_msg(LOG_ERROR, "guest shim: interposition layer not linked in; running unhooked");
    }
    if (g_host_tp != 0) write_thread_pointer(guest_tp);
    return g_entry_shim.entry;
}

// Overwrite the executable entry point's first bytes with a jump to
// the entry shim (guest_entry_shim in trampoline.S), saving the
// original bytes in g_entry_shim for the child to restore. Called in
// the parent before forking; the child inherits the patched bytes and
// the guest linker jumps to the shim after relocating everything.
//
// Why patch the entry instead of calling the linker init function:
// neither linker's init function is callable by name — glibc's
// _dl_start is not in ld.so's dynamic (or any) symbol table, and
// bionic's __linker_init is not exported by linker64's version
// script (aosp/bionic/linker/linker.generic.map). The entry patch
// works for any linker: the linker always jumps to e_entry when it
// is done, whatever code lives there.
//
// Idempotent for one program: a second call for the same entry finds
// the patch already in place and keeps the saved original bytes.
static bool install_entry_shim(const LoadedProgram& prog) {
    const uintptr_t entry = prog.exec.entry;
    if (entry == 0) {
        log_msg(LOG_ERROR, "entry shim: program has no entry point");
        return false;
    }
    if (g_entry_shim.entry == entry && g_entry_shim.len != 0) return true;  // already patched
    const uintptr_t shim = reinterpret_cast<uintptr_t>(&guest_entry_shim);
    uint8_t patch[16];
    size_t len = 0;
#if defined(__x86_64__)
    // 5-byte relative jump when the shim is within +-2 GiB, else a
    // 14-byte absolute indirect jump (ff 25 00000000 + 8-byte address).
    int64_t rel = (int64_t)shim - (int64_t)(entry + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        len = 5;
        patch[0] = 0xe9;
        int32_t r32 = (int32_t)rel;
        std::memcpy(patch + 1, &r32, 4);
    } else {
        len = 14;
        patch[0] = 0xff;
        patch[1] = 0x25;
        std::memset(patch + 2, 0, 4);
        std::memcpy(patch + 6, &shim, 8);
    }
#elif defined(__aarch64__)
    // ldr x16, [pc, #8]; br x16; .quad shim  (16 bytes, absolute).
    len = 16;
    patch[0] = 0x50;
    patch[1] = 0x00;
    patch[2] = 0x00;
    patch[3] = 0x58;  // ldr x16, [pc, #8]
    patch[4] = 0x00;
    patch[5] = 0x02;
    patch[6] = 0x1f;
    patch[7] = 0xd6;  // br x16
    std::memcpy(patch + 8, &shim, 8);
#else
    (void)shim;
    log_msg(LOG_ERROR, "entry shim: unsupported architecture");
    return false;
#endif
    const size_t page_size = (size_t)::sysconf(_SC_PAGESIZE);
    uintptr_t page = entry & ~(page_size - 1);
    if (::mprotect(reinterpret_cast<void*>(page), page_size,
                   PROT_READ | PROT_WRITE) != 0) {
        log_msg(LOG_ERROR, "entry shim: cannot make entry page writable (%s)",
                std::strerror(errno));
        return false;
    }
    std::memcpy(g_entry_shim.orig_bytes, reinterpret_cast<void*>(entry), len);
    std::memcpy(reinterpret_cast<void*>(entry), patch, len);
    g_entry_shim.entry = entry;
    g_entry_shim.len = len;
    if (::mprotect(reinterpret_cast<void*>(page), page_size,
                   PROT_READ | PROT_EXEC) != 0) {
        log_msg(LOG_ERROR, "entry shim: cannot restore entry page prot (%s)",
                std::strerror(errno));
        return false;
    }
    log_msg(LOG_INFO, "entry shim: patched %zu bytes at 0x%lx -> shim 0x%lx", len,
            (unsigned long)entry, (unsigned long)shim);
    return true;
}

int run_program_hooked(const LoadedProgram& prog,
                       const std::vector<std::string>& argv,
                       const std::vector<std::string>& envp,
                       int timeout_seconds) {
    if (!prog.ok) { log_msg(LOG_ERROR, "run_program_hooked: program not loaded"); return -1; }
    if (!prog.interp.ok) {
        // No interpreter (static PIE): no linker to relocate anything
        // and no dynamic relocations to hook.
        return run_program(prog, argv, envp, timeout_seconds);
    }
    if (!install_entry_shim(prog)) {
        log_msg(LOG_ERROR, "run_program_hooked: entry shim failed; running unhooked");
        return run_program(prog, argv, envp, timeout_seconds);
    }
    // Save the host thread pointer now: the guest linker will switch
    // it to the guest TLS in the child, and the shim installer needs
    // the host value back to run host-libc code safely. Also record
    // the mappings present before the fork so the child's hook scan
    // can tell the host's libraries apart from the guest's.
    g_host_tp = read_thread_pointer();
    capture_parent_mappings();
    pid_t pid = ::fork();
    if (pid < 0) { log_msg(LOG_ERROR, "fork failed: %s", std::strerror(errno)); return -1; }
    if (pid > 0) return wait_guest_child(pid, timeout_seconds);
    // ---- child: same jump as run_program; the linker relocates and
    // then jumps to the patched entry, which lands in the shim. ----
    ::setpgid(0, 0);  // own process group, so a timeout kill takes the whole guest tree
    install_guest_fault_handler();
    uintptr_t sp = build_initial_stack(prog, argv, envp);
    if (!sp) ::_exit(127);
    log_msg(LOG_INFO, "guest shim entry=0x%lx (interp %s) argc=%zu",
            (unsigned long)prog.interp.entry, prog.interp.path.c_str(), argv.size());
    guest_jump_to_entry(reinterpret_cast<void*>(sp),
                        reinterpret_cast<void*>(prog.interp.entry));
    ::_exit(127);  // unreachable
}

std::vector<const LoadedImage*> registered_images() {
    std::vector<const LoadedImage*> out;
    for (LoadedImage* img : g_images) out.push_back(img);
    return out;
}

}  // namespace openphone::guest
