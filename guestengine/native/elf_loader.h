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
//  - No syscall interposition: a guest binary that opens /dev/binder,
//    /dev/ashmem or /dev/__properties__ still hits the host kernel.
//    Virtualising those paths is the next M2.2 step (PLT/GOT hooks in
//    the loaded guest libc, or a seccomp/ptrace layer).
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
// Returns the child's waitpid status, or -1 on fork/wait failure.
// Use WIFEXITED/WEXITSTATUS on the result. The parent process is
// untouched; the child jumps to the program (or interpreter) entry.
int run_program(const LoadedProgram& prog,
                const std::vector<std::string>& argv,
                const std::vector<std::string>& envp);

}  // namespace openphone::guest
