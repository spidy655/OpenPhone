// OpenPhone Phase 2 (M2.2) — clean-room ELF loader for the AOSP guest.
//
// Loads guest userspace binaries (AOSP 10 arm64: /system/bin/linker64,
// /system/bin/init, guest .so files) into the current process address
// space on the shared host kernel, maps their PT_LOAD segments, resolves
// DT_NEEDED dependencies from a guest rootfs, applies RELA relocations,
// and transfers control to the program entry point in a forked child
// with a freshly built initial stack + auxv.
//
// This is our own implementation, written from the ELF specification and
// the public AOSP 10 source (bionic linker, system/core init). It contains
// no VPhoneGaGa code, no GrapheneOS code, and no copied linker code.
//
// What it does NOT do yet (honest limits, see guestengine/README.md):
//  - Syscall interposition is PLT/GOT hooks (native/virt_devices.*):
//    images relocated by this loader are patched by
//    install_interposition_hooks(); images the guest linker maps at
//    runtime are patched by the run_program_hooked shim after the
//    linker relocates them. Raw syscall instructions and calls that
//    do not go through a patched PLT slot still bypass the hooks —
//    EXCEPT syscalls the host seccomp filter traps: those arrive as
//    SIGSYS and are emulated by the trap handler
//    (native/syscall_trap.cpp, M2.3 SIGSYS fix), which resumes the
//    guest with a fake return value.
//  - No TLS setup of its own: relies on the loaded program's own
//    _start (glibc/bionic) to set TLS up from the stack/auxv we build.
//  - 16 KiB host pages (Android 15+) vs 4 KiB guest pages: segment
//    mapping uses host page granularity; a guest PT_LOAD whose p_vaddr
//    is not host-page aligned is rejected with a clear error.
//  - .init/.init_array constructors of loaded libraries are NOT run
//    yet; DT_INIT is recorded but not invoked.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace openphone::guest {

// Log levels. The default sink writes to stderr; the Android side
// replaces it with __android_log_print via set_log_fn().
enum LogLevel { LOG_ERROR = 0, LOG_INFO = 1, LOG_DEBUG = 2 };

using LogFn = void (*)(int level, const char* msg);
void set_log_fn(LogFn fn);
void log_msg(int level, const char* fmt, ...);

// One mapped ELF object (executable, interpreter, or shared library).
struct LoadedImage {
    std::string path;
    uintptr_t base = 0;       // lowest mapped address (== load bias for ET_DYN)
    uintptr_t load_bias = 0;  // base - min PT_LOAD p_vaddr (page aligned)
    uintptr_t entry = 0;      // runtime entry address (0 for shared libs)
    uintptr_t phdr = 0;       // runtime address of the program-header table
    size_t phnum = 0;
    size_t phentsize = 0;
    uintptr_t init = 0;       // DT_INIT address, 0 if none (not invoked yet)
    uintptr_t init_array = 0; // DT_INIT_ARRAY address (not invoked yet)
    size_t init_array_size = 0;
    bool ok = false;
    std::string error;

    // Parsed .dynamic, kept for relocation / symbol lookup.
    uintptr_t dynsym = 0;
    uintptr_t dynstr = 0;
    uintptr_t rela = 0;
    size_t rela_size = 0;
    size_t rela_entsize = 0;
    uintptr_t jmprel = 0;
    size_t jmprel_size = 0;
    size_t sym_count = 0;  // from DT_HASH nchain, 0 if unknown
    std::vector<std::string> needed;
};

// A program plus its interpreter (if it has PT_INTERP).
struct LoadedProgram {
    LoadedImage exec;
    LoadedImage interp;  // ok == false when the program has no PT_INTERP
    bool ok = false;
    std::string error;
};

// Load a program and (if present) its interpreter from the guest rootfs.
// lib_search_paths are tried for DT_NEEDED of the interpreter/libraries
// (e.g. "<rootfs>/system/lib64", "<rootfs>/system/lib64/bootstrap").
LoadedProgram load_program(const std::string& path,
                           const std::vector<std::string>& lib_search_paths);

// Load a shared library, map it, resolve its DT_NEEDED recursively and
// apply its RELA relocations. Used by the host test and later by the
// guest dlopen path. The returned image stays mapped for the life of
// the process (no unload yet).
LoadedImage load_library(const std::string& path,
                         const std::vector<std::string>& lib_search_paths);

// Look a symbol up by name in one loaded image (linear DYNSYM scan).
// Returns 0 when not found.
uintptr_t lookup_symbol(const LoadedImage& img, const char* name);

// Apply RELA relocations of one image (R_*_RELATIVE / GLOB_DAT /
// JUMP_SLOT / ABS64, both AArch64 and x86-64 encodings). Symbols are
// resolved against all images registered via load_library/load_program.
bool apply_relocations(const LoadedImage& img);

// Run a loaded program in a forked child with a fresh stack + auxv.
// Returns the child's waitpid status, -1 on fork/wait failure, or -2
// when timeout_seconds > 0 and the guest was still running after that
// many seconds (the whole guest process group is SIGKILLed first —
// the child calls setpgid(0, 0) after fork so -pid is the guest's
// group). timeout_seconds == 0 (the default) waits forever, as
// before. Use WIFEXITED/WEXITSTATUS on a non-negative result. The
// parent process is untouched; the child jumps to the program (or
// interpreter) entry.
// (M2.3: the timeout exists because guest init never exits — a phone
// boot test would otherwise block in waitpid forever. A timeout on
// init means "still running", which is the boot signal, not a crash.)
int run_program(const LoadedProgram& prog,
                const std::vector<std::string>& argv,
                const std::vector<std::string>& envp,
                int timeout_seconds = 0);

// Like run_program, but the child runs with PLT/GOT syscall hooks
// installed: before forking, the loader overwrites the executable
// entry point's first bytes with a jump to a small shim (see
// trampoline.S); the guest linker relocates everything and jumps to
// the entry as usual, landing in the shim, which restores the
// original entry bytes, installs hooks for every image mapped in the
// child, and jumps to the real entry. Without an interpreter (static
// PIE) there is nothing to hook, so it behaves exactly like
// run_program. This is the path the real guest uses: the guest linker
// relocates everything inside the child, so hooks can only be
// installed after it has run.
int run_program_hooked(const LoadedProgram& prog,
                       const std::vector<std::string>& argv,
                       const std::vector<std::string>& envp,
                       int timeout_seconds = 0);

// All images mapped so far (load_program/load_library registry), in
// load order. The interposition layer uses it to find GOT slots to
// patch in images our loader relocated.
std::vector<const LoadedImage*> registered_images();

// ---- Thread pointer (TLS base) ---------------------------------------
// The guest linker switches the thread pointer to the guest's TLS
// before jumping to the entry point (x86-64 %fs via arch_prctl,
// aarch64 TPIDR_EL0). Host-libc code running in the guest child —
// the shim installer, the hook functions — reads TLS state (malloc
// tcache, locale, errno) through the thread pointer, so it must run
// with the HOST thread pointer and hand the guest's back before the
// guest resumes. run_program_hooked saves the host value before
// forking; host_thread_pointer_saved() returns it (0 when no hooked
// fork has happened, i.e. plain host context where no switching is
// needed).
uintptr_t read_thread_pointer();
void write_thread_pointer(uintptr_t tp);
uintptr_t host_thread_pointer_saved();

// ---- Parent mappings (for the process-wide hook scan) ----------------
// The child inherits the host's own mappings (host libc, libstdc++,
// the driver binary) alongside the guest's. The guest's ld.so maps
// its libraries (guest libc, etc.) in the child, so the same file
// (e.g. libc.so.6) can appear twice at different bases — and the
// scan must use the GUEST's copy, not the host's: the two libcs lay
// TLS out differently, so a symbol resolved from the host's copy
// (e.g. open) would read/write the host's errno slot and the guest
// would see a stale errno. run_program_hooked records the mappings
// present before the fork; mapping_present_before_fork() reports
// whether a (path, base) pair was already mapped in the parent.
// The loader-registered exec/interp are in the parent's maps too
// (mapped by load_program) but are genuine guest images, so the
// scan exempts registry paths from this exclusion.
void capture_parent_mappings();
bool mapping_present_before_fork(const std::string& path, uintptr_t base);

}  // namespace openphone::guest
