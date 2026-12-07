// OpenPhone Phase 2 (M2.3) — guest probe.
//
// Tiny dynamic-PIE guest binary (AOSP 10 arm64, built with the NDK
// for aarch64-linux-android29) that proves, from inside the guest,
// the two things guest init needs before it can boot:
//
//   1. Properties: __system_property_get("ro.build.version.release")
//      returns "10" through the hooked property API (the store is
//      seeded from the guest build.prop).
//   2. Rootfs redirect: open("/init.rc") and open("/system/build.prop")
//      reach the guest rootfs files, not the host's.
//
// Exit codes (the phone test reads only the exit code — the child's
// stdout is not visible from the app):
//   42  all checks passed (mount test not run — old probe)
//   43  property missing or != "10"
//   44  rootfs file open failed (redirect broken / rootfs incomplete)
//   45  all checks passed AND mount() returned 0: the SIGSYS trap
//       handler is installed and emulating on this phone
//   46  checks passed but mount() returned -1: the trap handler
//       answered -ENOSYS (or the call really failed)
//   (dying with SIGSYS instead of returning means the handler never
//   ran: either the filter kills instead of trapping, or the handler
//   was never installed in this process — see PHASE2-SIGSYS.md)
//
// Build (see guestengine/tools/make-rootfs.sh, which does this):
//   aarch64-linux-android29-clang -O2 -o guestprobe guest_probe.c
// The binary is dynamically linked (PT_INTERP /system/bin/linker64,
// DT_NEEDED libc/libm/libdl) so it exercises exactly the loader +
// guest-linker + hook chain that init will use. It is NOT run on the
// host test (x86_64); it is cross-compiled only.
#include <fcntl.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

// Declared by hand: bionic exports __system_property_get from libc,
// and this avoids depending on <sys/system_properties.h>.
extern int __system_property_get(const char* name, char* value);

static int check_file(const char* path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    // A real read proves the fd is a readable file, not just an open.
    char buf[16];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return n >= 0 ? 0 : -1;
}

int main(void) {
    char value[92];
    value[0] = '\0';
    int n = __system_property_get("ro.build.version.release", value);
    if (n != 2 || strcmp(value, "10") != 0) return 43;
    if (check_file("/init.rc") != 0) return 44;
    if (check_file("/system/build.prop") != 0) return 44;
    if (check_file("/system/lib64/libbase.so") != 0) return 44;
    // Seccomp-trap test: first-stage init's first blocked syscall is
    // mount(). The trap must fire before the kernel validates the
    // arguments, so the target does not matter; /dev exists in the
    // rootfs. Handler working -> 0 (fake success) -> 45; handler
    // answering -ENOSYS (or a real failure) -> 46; no handler / KILL
    // filter -> the process dies with SIGSYS and never returns.
    if (mount("tmpfs", "/dev", "tmpfs", 0, "") == 0) return 45;
    return 46;
}
