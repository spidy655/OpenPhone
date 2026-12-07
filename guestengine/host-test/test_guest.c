// Tiny guest program for the host test: a dynamically-linked PIE
// executable. The loader maps it (via its PT_INTERP, the host ld.so),
// builds its stack + auxv, and jumps to its entry. Success = it
// prints GUEST-HELLO and exits with code 42.
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("GUEST-HELLO pid=%d\n", (int)getpid());
    fflush(stdout);
    // NOTE: _exit() on purpose, not return: the guest's normal exit
    // path (guest libc exit -> ld.so _dl_fini) currently faults in
    // ld.so after main returns (see guestengine/README.md, known
    // issue). Guest init never exits, so this is out of the critical
    // path; _exit proves the loader + interpreter + guest libc work.
    _exit(42);
}
