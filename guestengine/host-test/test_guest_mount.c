// Tiny guest program for the SIGSYS-trap host test: calls mount(2),
// which the Android app seccomp filter blocks (SECCOMP_RET_TRAP).
// Under the trap handler the call is emulated as success (0) and the
// guest survives; without a handler it dies with SIGSYS before main
// can report anything. Success = prints MOUNT-RET=0 and exits 42.
#include <stdio.h>
#include <sys/mount.h>
#include <unistd.h>

int main(void) {
    int r = mount("tmpfs", "/tmp/guestengine-mount-test", "tmpfs", 0, NULL);
    printf("MOUNT-RET=%d\n", r);
    fflush(stdout);
    // NOTE: _exit() on purpose, not return (see test_guest.c: the
    // guest's normal exit path currently faults in ld.so after main
    // returns).
    _exit(r == 0 ? 42 : 43);
}
