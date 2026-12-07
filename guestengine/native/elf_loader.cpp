// OpenPhone Phase 2 (M2.2) — clean-room ELF loader implementation.
// See elf_loader.h for scope and honest limits.
#include "elf_loader.h"

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <algorithm>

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
        // Resolve them against the search paths' root: try the path
        // itself, then each search dir's parent tree is not knowable,
        // so callers must pass the guest rootfs via a search path entry
        // that is the rootfs itself (we try rootfs + interp_path).
        std::string resolved;
        if (::access(interp_path.c_str(), R_OK) == 0) {
            resolved = interp_path;
        } else {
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
        if (lib.empty()) { img.error = "missing DT_NEEDED: " + need; img.ok = false; return img; }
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

// SIGSEGV/SIGBUS handler installed in the guest child before the
// jump: a crashing guest reports its fault address + instruction
// pointer instead of dying silently (the parent only sees the signal).
static void guest_fault_handler(int sig, siginfo_t* info, void* uctx) {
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

int run_program(const LoadedProgram& prog,
                const std::vector<std::string>& argv,
                const std::vector<std::string>& envp) {
    if (!prog.ok) { log_msg(LOG_ERROR, "run_program: program not loaded"); return -1; }
    pid_t pid = ::fork();
    if (pid < 0) { log_msg(LOG_ERROR, "fork failed: %s", std::strerror(errno)); return -1; }
    if (pid > 0) {
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        return status;
    }
    // ---- child: build the initial stack and jump to the entry point ----
    {
        struct sigaction sa {};
        sa.sa_sigaction = guest_fault_handler;
        sa.sa_flags = SA_SIGINFO;
        ::sigemptyset(&sa.sa_mask);
        ::sigaction(SIGSEGV, &sa, nullptr);
        ::sigaction(SIGBUS, &sa, nullptr);
        ::sigaction(SIGILL, &sa, nullptr);
    }
    const size_t kStackSize = 8 * 1024 * 1024;
    void* stack_mem = ::mmap(nullptr, kStackSize, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack_mem == MAP_FAILED) ::_exit(127);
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

    log_msg(LOG_INFO, "guest entry=0x%lx (interp=%s) argc=%zu",
            (unsigned long)entry, prog.interp.ok ? "yes" : "no", argv_ptrs.size());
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
    guest_jump_to_entry(reinterpret_cast<void*>(sb.sp),
                        reinterpret_cast<void*>(entry));
    ::_exit(127);  // unreachable
}

}  // namespace openphone::guest
