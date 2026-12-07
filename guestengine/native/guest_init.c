// OpenPhone Phase 2 (M2.4) — custom guest init, "guest mode".
//
// Why this exists (see docs/PHASE2-SIGSYS.md): the phone test of
// 2026-12-08 01:49 Tehran proved the host seccomp filter on this
// Xiaomi Android 16 build returns SECCOMP_RET_KILL for blocked
// syscalls — the SIGSYS trap handler was installed ("[traps:
// installed;]") yet logged zero trapped calls and the probe died on
// its very first mount(). A KILL cannot be caught, emulated, or
// downgraded. The stock AOSP 10 init cannot boot here: its first
// real work is mount(2) calls (tmpfs on /dev, devpts, proc, sysfs,
// selinuxfs) plus mknod(2) of device nodes, all of which the app
// filter kills. So the guest init is replaced, clean-room, with this
// minimal init that never issues a blocked syscall at all.
//
// What it does instead of mounting:
//   - The loader's rootfs redirect already serves guest-system paths
//     (/system/, /vendor/, ...) from the extracted rootfs, and the
//     virtual property store is seeded from the guest build.prop, so
//     init does not need /dev, /proc or /sys mounted to read them.
//   - It verifies the guest world from inside: property
//     ro.build.version.release == "10" (via the hooked
//     __system_property_get when present, else by parsing
//     /system/build.prop through the redirect), open("/dev/binder")
//     returning the virtual fd, and open("/proc/meminfo") returning
//     the virtual filesystem's generated content (it must contain
//     "MemTotal:" — the host's /proc must never be visible).
//   - It writes the verdict to a result file (argv[1], a host path
//     inside the app's files dir, which falls through the redirect
//     to the real filesystem), then sleeps forever. The JNI timeout
//     (still running after N seconds) is the "stayed up" boot signal;
//     the result file is the proof of what it verified.
//
// Syscall budget — the ONLY syscalls this binary (and the guest
// bionic linker loading it, already proven by the probe) may make:
//   open/openat, read, close, write, nanosleep, exit_group
//   (+ the loader's own mmap/mprotect/brk/set_tid_address, which the
//   probe already proved pass the filter).
// It deliberately NEVER calls: mount, umount2, pivot_root, reboot,
// swapon/swapoff, mknod/mknodat, setns, unshare, sethostname,
// setdomainname, chroot, keyctl/add_key/request_key, close_range,
// init/finit/delete_module, kexec, bpf, ptrace, process_vm_*,
// open_by_handle_at, name_to_handle_at, quotactl, acct, vhangup,
// syslog, io_setup/destroy/submit/cancel/getevents, userfaultfd,
// seccomp, setuid/setgid/setresuid/setresgid, capset, prctl.
// (That list mirrors the emulation table in syscall_trap.cpp —
// every call the trap handler used to fake is a call this init
// avoids by construction.)
//
// Modes:
//   guest-init --oneshot            verify, print verdict, _exit(42/43/44/45)
//   guest-init <result-path>        verify, write verdict file, sleep forever
//   guest-init                      verify, sleep forever (no result file)
//
// Exit codes (oneshot; same numbers as the probe):
//   42  all checks passed (property is 10, build.prop agrees, /dev/binder opens,
//       /proc/meminfo is the virtual filesystem's)
//   43  property is not 10 (or build.prop disagrees)
//   44  /system/build.prop could not be read
//   45  /dev/binder did not open (virtual binder broken)
//   46  /proc/meminfo is not the virtual filesystem's content
//
// Build (phone): aarch64-linux-android29-clang -O2 -o guest-init
//   guest_init.c   (dynamic PIE, like guest_probe.c — it must run
//   through the guest linker so the PLT hooks apply).
// Build (host test): gcc -pie -fPIE -O1 -o guest_init guest_init.c
//   (__system_property_get is weak: absent on glibc, so the host
//   test exercises the build.prop fallback.)
//
// NOTE: _exit() is used, never return from main — the guest exit
// path after main() returns is known to fault in ld.so (see
// test_guest.c). This binary also never returns from main at all in
// sleep mode; it is killed by the loader timeout.
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// Weak: present in bionic (hooked to the virtual property store by
// the loader), absent on glibc — where the build.prop fallback below
// is the check instead.
extern int __system_property_get(const char* name, char* value) __attribute__((weak));

static void put(const char* s) {
    // Best effort: stdout is visible in the host test, not from the app.
    ssize_t ignored = write(1, s, strlen(s));
    (void)ignored;
}

static void put_result(int fd, const char* s) {
    if (fd >= 0) {
        ssize_t ignored = write(fd, s, strlen(s));
        (void)ignored;
    }
}

// Parse /system/build.prop for ro.build.version.release=<value>.
// Reads byte-wise so no line-length assumption is needed; the file
// is ~2 KB. Returns 0 and fills value, or -1 when the file cannot be
// read / the key is absent.
static int read_release_from_build_prop(char* value, size_t cap) {
    static const char key[] = "ro.build.version.release=";
    const size_t keylen = sizeof(key) - 1;
    int fd = open("/system/build.prop", O_RDONLY);
    if (fd < 0) return -1;
    char line[256];
    size_t len = 0;
    int found = -1;
    char c;
    ssize_t n;
    while ((n = read(fd, &c, 1)) == 1) {
        if (c == '\n' || len == sizeof(line) - 1) {
            line[len] = '\0';
            if (len >= keylen && memcmp(line, key, keylen) == 0) {
                size_t vlen = len - keylen;
                if (vlen >= cap) vlen = cap - 1;
                memcpy(value, line + keylen, vlen);
                value[vlen] = '\0';
                found = 0;
            }
            len = 0;
            if (found == 0) break;
        } else {
            line[len++] = c;
        }
    }
    if (found != 0 && len > 0) {
        line[len] = '\0';
        if (len >= keylen && memcmp(line, key, keylen) == 0) {
            size_t vlen = len - keylen;
            if (vlen >= cap) vlen = cap - 1;
            memcpy(value, line + keylen, vlen);
            value[vlen] = '\0';
            found = 0;
        }
    }
    close(fd);
    return found;
}

int main(int argc, char** argv) {
    const char* result_path = NULL;
    int oneshot = 0;
    if (argc > 1) {
        if (strcmp(argv[1], "--oneshot") == 0) {
            oneshot = 1;
        } else {
            result_path = argv[1];
        }
    }

    char prop_value[92];
    char file_value[92];
    int prop_ok = 0;   // hooked __system_property_get said 10
    int file_ok = 0;   // build.prop (via redirect) said 10
    int binder_ok = 0;
    int vfs_ok = 0;    // /proc/meminfo came from the virtual filesystem

    // 1. Property via the hooked API when the guest libc provides it.
    if (&__system_property_get != NULL) {
        prop_value[0] = '\0';
        int n = __system_property_get("ro.build.version.release", prop_value);
        if (n == 2 && strcmp(prop_value, "10") == 0) prop_ok = 1;
    }
    // 2. Cross-check: parse /system/build.prop through the redirect.
    file_value[0] = '\0';
    if (read_release_from_build_prop(file_value, sizeof(file_value)) == 0 &&
        strcmp(file_value, "10") == 0) {
        file_ok = 1;
    }
    // 3. Virtual binder must open.
    int bfd = open("/dev/binder", O_RDWR);
    if (bfd >= 0) {
        binder_ok = 1;
        close(bfd);
    }
    // 4. /proc/meminfo must come from the virtual filesystem: the
    // generated content contains "MemTotal:". (Without the hooks the
    // host's /proc/meminfo would also contain it, so on the phone
    // this check only proves the vfs together with the hook install;
    // the unit tests prove the vfs content itself.)
    {
        static const char needle[] = "MemTotal:";
        int mfd = open("/proc/meminfo", O_RDONLY);
        if (mfd >= 0) {
            char buf[512];
            ssize_t n = read(mfd, buf, sizeof(buf) - 1);
            if (n > 0) {
                buf[n] = '\0';
                size_t i;
                for (i = 0; i + sizeof(needle) - 1 <= (size_t)n; ++i) {
                    if (memcmp(buf + i, needle, sizeof(needle) - 1) == 0) {
                        vfs_ok = 1;
                        break;
                    }
                }
            }
            close(mfd);
        }
    }

    int code;
    if (!file_ok) {
        // build.prop unreadable (44) vs wrong value (43): re-probe
        // the open to tell them apart.
        int fd = open("/system/build.prop", O_RDONLY);
        code = (fd < 0) ? 44 : 43;
        if (fd >= 0) close(fd);
    } else if (&__system_property_get != NULL && !prop_ok) {
        code = 43;  // hooked property disagrees with build.prop
    } else if (!binder_ok) {
        code = 45;
    } else if (!vfs_ok) {
        code = 46;
    } else {
        code = 42;
    }

    if (oneshot) {
        if (code == 42) put("GUEST-INIT-OK release=10 binder=ok vfs=ok\n");
        else if (code == 43) put("GUEST-INIT-FAIL release!=10\n");
        else if (code == 44) put("GUEST-INIT-FAIL build.prop unreadable\n");
        else if (code == 45) put("GUEST-INIT-FAIL /dev/binder did not open\n");
        else put("GUEST-INIT-FAIL /proc/meminfo not virtual\n");
        _exit(code);
    }

    if (result_path != NULL) {
        int fd = open(result_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            if (code == 42) {
                put_result(fd, "release=10\n");
                put_result(fd, "prop=");
                put_result(fd, (&__system_property_get != NULL) ? "api\n" : "file-only\n");
                put_result(fd, "binder=ok\n");
                put_result(fd, "vfs=ok\n");
            } else if (code == 43) {
                put_result(fd, "release!=10\n");
            } else if (code == 44) {
                put_result(fd, "build.prop unreadable\n");
            } else if (code == 46) {
                put_result(fd, "vfs failed\n");
            } else {
                put_result(fd, "binder failed\n");
            }
            close(fd);
        }
    }
    if (code != 42) _exit(code);

    put("GUEST-INIT-UP release=10\n");
    // Stay up: this is guest init — it never exits on its own. The
    // loader timeout (30 s in the phone test) is the boot signal.
    // nanosleep is in the app seccomp allowlist; nothing else runs.
    for (;;) {
        struct timespec ts;
        ts.tv_sec = 3600;
        ts.tv_nsec = 0;
        nanosleep(&ts, NULL);
    }
}
