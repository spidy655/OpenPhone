// OpenPhone Phase 2 (M2.2) — standalone guest runner.
//
// Usage: ./guest_runner <program> [lib-dir ...] [-- <guest-arg> ...]
// Loads <program> (+ interpreter) with the ELF loader and runs it in
// a forked child, reporting the exit status. Used to try guest
// binaries one at a time without editing the test harness.
// Env: GUEST_LOADER_DEBUG=1 enables the pre-jump stack/dynamic dump.
#include <cstdio>
#include <string>
#include <vector>

#include "../native/elf_loader.h"

using namespace openphone::guest;

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <program> [lib-dir ...] [-- <guest-arg> ...]\n",
                     argv[0]);
        return 2;
    }
    std::vector<std::string> libs;
    std::vector<std::string> guest_argv = {argv[1]};
    bool seen_sep = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--") {
            seen_sep = true;
            continue;
        }
        if (seen_sep) guest_argv.push_back(a);
        else libs.push_back(a);
    }
    LoadedProgram prog = load_program(argv[1], libs);
    if (!prog.ok) {
        std::fprintf(stderr, "load failed: %s\n", prog.error.c_str());
        return 2;
    }
    std::fprintf(stderr, "loaded: exec entry=0x%lx interp=%s\n",
                 (unsigned long)prog.exec.entry,
                 prog.interp.ok ? prog.interp.path.c_str() : "(none)");
    std::vector<std::string> envp;
    // Pass ld.so diagnostics through when requested:
    //   GUEST_LD_DEBUG=all ./guest_runner ./prog ...
    // makes the guest ld.so trace its own startup (files, relocs).
    if (const char* ld_debug = ::getenv("GUEST_LD_DEBUG")) {
        envp.push_back(std::string("LD_DEBUG=") + ld_debug);
    }
    int status = run_program(prog, guest_argv, envp);
    if (status < 0) {
        std::fprintf(stderr, "run failed\n");
        return 2;
    }
    if (WIFEXITED(status)) {
        std::fprintf(stderr, "guest exited: %d\n", WEXITSTATUS(status));
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        std::fprintf(stderr, "guest killed by signal %d\n", WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    std::fprintf(stderr, "guest unknown status 0x%x\n", (unsigned)status);
    return 2;
}
