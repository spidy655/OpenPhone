// OpenPhone Phase 2 (M2.3, SIGSYS fix) — seccomp-trap handler for the
// guest. Clean-room: written from the Linux seccomp(2) / signal(7)
// semantics and the public AOSP 10 init source, not from any
// proprietary code.
//
// Why this exists (phone evidence, 2026-12-08 00:54:55 Tehran):
// the probe (guest linker + property + rootfs redirect) passed, then
// guest init died 0.56 s later with "killed by signal 31" (SIGSYS).
// The guest runs as a child of the app process, so it inherits the
// zygote's seccomp-bpf allowlist. That filter returns
// SECCOMP_RET_TRAP for syscalls outside the allowlist, which arrives
// as a catchable SIGSYS (si_code SYS_SECCOMP, si_syscall = the number)
// — it is NOT an uncatchable kill. AOSP 10 first-stage init's first
// real work after umask/clearenv/setenv is a run of mount(2) calls
// (tmpfs on /dev, devpts, proc, sysfs, selinuxfs, tmpfs on /mnt) plus
// mknod(2) of /dev/kmsg, /dev/random, /dev/urandom, /dev/ptmx,
// /dev/null (system/core/init/first_stage_init.cpp, CHECKCALL lines),
// and mount is not in the app allowlist. So the first trapped call is
// almost certainly mount (arm64 __NR_mount = 40).
//
// What the handler does: installed in the guest child before the jump
// to the entry point (via install_guest_fault_handler), it catches the
// trap, emulates the call in user space, writes the return value into
// the saved registers, advances the PC past the svc instruction, and
// returns — the guest resumes as if the syscall had succeeded. This
// is the same layer the VPhoneGaGa architecture implies (its
// user-space kernel serves guest syscalls/devices in user space
// instead of passing them to the host kernel — see docs/PHASE2-SIGSYS.md
// for which of its ideas were applied and which were deliberately not
// copied), implemented here from scratch on public seccomp semantics.
//
// Emulation policy (boot-to-shell scope): namespace/filesystem calls
// the guest cannot really perform inside an unprivileged app return
// fake success (mount, umount2, pivot_root, reboot, swapon/swapoff,
// mknod/mknodat, setns, unshare, sethostname/setdomainname, chroot,
// keyctl/add_key/request_key, close_range). Everything else the
// handler does not know returns -ENOSYS, matching what a
// SECCOMP_RET_ERRNO filter would do, so callers fall back. Every
// trapped call is logged (logcat via log_msg + a per-run trap log
// file the JNI layer reads back into the debug log), so the next
// phone test names the exact syscall instead of guessing.
//
// Limits (honest):
//  - A fake-success mount means the guest's /dev, /proc, /sys are NOT
//    really mounted; the guest sees the host's (via the rootfs
//    redirect for guest-system paths). That is enough for boot-to-shell
//    and matches the user-space-kernel model, but a real mount
//    namespace is M2.4+ work.
//  - close_range returns 0 without closing anything (fds leak across
//    the call); no guest code path in first-stage init is known to
//    rely on it, and the trap log records it if it ever fires.
//  - If the host filter ever used SECCOMP_RET_KILL_PROCESS instead of
//    TRAP, no handler could run; the phone evidence (a catchable
//    SIGSYS, and the public Bun/VSCodroid precedents on Android) says
//    the app filter is TRAP.
#pragma once

#include <string>

namespace openphone::guest {

// Path of the per-run trap log file the handler appends to (raw
// syscalls only, async-signal-safe). Empty = logcat only. Set by the
// JNI layer before forking; the child inherits the path.
void set_syscall_trap_log_path(const std::string& path);
std::string syscall_trap_log_path();

// Install the SIGSYS (seccomp-trap) handler in this process. Called
// in the guest child before the jump to the guest entry point.
// Returns false only when sigaction fails.
bool install_syscall_trap_handler();

}  // namespace openphone::guest
