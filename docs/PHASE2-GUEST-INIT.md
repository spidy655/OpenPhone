# OpenPhone Phase 2 — M2.4: custom guest-mode init (avoiding the KILL filter)

## The branch the experiment proved

Phone test 2026-12-08 01:49 Tehran (Xiaomi 2412DPC0AG, Android 16,
Build run 47931073185, rootfs m2.3-2):

```
[GUESTROOTFS] op=prepare result=EXTRACT version=m2.3-2 entries=135
[GUESTENGINE] op=probe result=ERROR detail=ERR:RUN:killed by signal 31 [traps: installed;]
```

The SIGSYS trap handler was installed (`[traps: installed;]`) yet
logged zero trapped calls, and the probe died on its first
`mount()`. That is **SECCOMP_RET_KILL**, not TRAP: under TRAP the
handler would have logged `nr=40 (mount)` and returned fake
success, exactly as the host test proves. A KILL cannot be caught,
emulated, or downgraded — no handler can ever run. The stock AOSP
10 init therefore cannot boot on this device: its first real work
is `mount(2)` (tmpfs on /dev, devpts, proc, sysfs, selinuxfs) plus
`mknod(2)` of device nodes. Full analysis in
`docs/PHASE2-SIGSYS.md` (branch verdict + design rule).

## Approach chosen: a minimal custom init that never issues a blocked call

Two options were on the table:

1. **Build the real AOSP init from source in "guest mode"** (patch
   first-stage init to skip mounts/mknod). Not feasible in this
   session: the r41 source sync under `aosp/` is incomplete
   (`system/core/init` is absent; the tree is 9.8 GB of a ~30–60 GB
   sync), and a Soong build of init + its libbase/libselinux
   closure needs far more RAM/disk than this VM's 7.7 GB / 135 GB
   free. The sync can finish later; it is not on the critical path
   for boot-to-shell.
2. **A minimal C init replacement proving the concept** (chosen):
   `guestengine/native/guest_init.c` — a small dynamic-PIE binary
   built with the NDK (aarch64-linux-android29, like the probe) so
   it runs through the proven guest-linker + PLT-hook chain. It
   verifies the guest world from inside (property 10, build.prop,
   virtual /dev/binder), writes a verdict file, and sleeps forever
   — issuing only allowlisted syscalls. The stock `/system/bin/init`
   stays in the rootfs for later stages; the boot flow simply runs
   `guest-init` instead of it for now.

The loader itself satisfies init's early needs, as designed in
M2.2/M2.3: the rootfs redirect serves guest-system paths, the
virtual property store is seeded from the guest build.prop, and
`/dev/binder` opens as a virtual fd — so init needs no /dev, /proc
or /sys mount to read them.

## Syscall budget — what guest-init may and may not do

Allowed (used by guest-init + the bionic linker loading it; the
dynamic chain was already proven on the phone by the probe):
`open/openat`, `read`, `close`, `write`, `nanosleep`, `exit_group`,
plus the loader's own `mmap`/`mprotect`/`brk`/`set_tid_address`
(which the probe already proved pass the filter).

Never called (the full blocked set mirrors the emulation table in
`syscall_trap.cpp`): `mount`, `umount2`, `pivot_root`, `reboot`,
`swapon`/`swapoff`, `mknod`/`mknodat`, `setns`, `unshare`,
`sethostname`/`setdomainname`, `chroot`, `keyctl`/`add_key`/
`request_key`, `close_range`, `init_module`/`finit_module`/
`delete_module`, `kexec_load`/`kexec_file_load`,
`open_by_handle_at`, `name_to_handle_at`, `perf_event_open`,
`bpf`, `ptrace`, `process_vm_readv`/`process_vm_writev`,
`quotactl`, `acct`, `vhangup`, `syslog`, `io_setup`/`io_destroy`/
`io_submit`/`io_cancel`/`io_getevents`, `userfaultfd`, `seccomp`,
`setuid`/`setgid`/`setresuid`/`setresgid`, `capset`, `prctl`.

Grounding for "allowed": the AOSP r41 app seccomp filter in the
synced tree (`aosp/bionic/libc/seccomp/seccomp_policy.cpp`,
`arm64_app_filter`) allows the ordinary file/process syscalls and
returns TRAP as its fallback action (line 129) — while this
Xiaomi Android 16 build observably returns KILL for the blocked
set instead. The allowlist above is therefore stated as "ordinary
unprivileged-app syscalls" plus the phone evidence that the probe
(dynamic bionic chain) reaches `main()` unharmed; the definitive
proof for guest-init is the phone test below, not this reasoning.

## Evidence (host)

- Host suite: **101/101 PASS, 0 FAIL** (was 94; +4 guest-init
  oneshot checks, +3 KILL-filter checks). (Later M2.4 work grew the
  suite — see docs/PHASE2-VPHONE-OSS.md for the current count.)
- `test_guest_init`: guest-init `--oneshot` through
  `run_program_hooked` with the manager pointed at a fake rootfs
  (build.prop says release 10) exits 42; the log shows the
  redirect serving `/system/build.prop` and `/dev/binder` opening
  as a virtual fd. Since the M2.4 vfs integration the init also
  checks `/proc/meminfo` (exit 46 when it is not the virtual
  filesystem's content) and writes `vfs=ok` to the result file.
- `test_guest_init_kill_filter` (runs last): a SECCOMP_RET_KILL
  filter for all 39 blocked syscalls is installed in-process, then
  guest-init `--oneshot` still exits 42 — the init genuinely never
  issues a blocked call. (Filters stack; the most recently
  installed is evaluated first, so KILL wins over the earlier TRAP
  filter for mount.)
- `strace` of the host-built guest-init (direct run, glibc):
  only `execve, openat, read, close, write, mmap, mprotect,
  munmap, brk, pread64, fstat, access, arch_prctl,
  set_tid_address, set_robust_list, rseq, prlimit64` — no blocked
  call. Caveat, stated honestly: that is the glibc list; the
  phone runs the bionic linker, whose startup footprint the probe
  already proved reaches `main()`. The phone test is the oracle.
- `cross-check.sh`: arm64 cross-compile OK, including the new
  guest-init + probe builds (both ARM aarch64 dynamic PIE,
  interpreter `/system/bin/linker64`).

## What changed in the app flow

- Rootfs bumped to **m2.4-1**: rebuilt zip (11,814,334 bytes
  uncompressed / 3,970,571 zipped) now contains
  `system/bin/guest-init` (8,728 bytes, arm64) and the new probe
  whose mount test only runs with `--mount-test` (so the normal
  flow no longer kills the probe on KILL devices).
- `RealGuestEngine` stage 2 now runs `/system/bin/guest-init`
  with argv[1] = `<rootfs>/guest-init-result.txt`, 30 s bound.
  Success = timeout (stayed up) **and** the result file contains
  `release=10`. The stock init is no longer run by the test.
- The SIGSYS trap handler stays installed (harmless under KILL,
  still a safety net on TRAP devices).

## What is still unproven

Guest init has still **not** booted anywhere — the phone test is
the oracle. If it stays up 30 s with `release=10` in the result
file, M2.2 acceptance (boot-to-shell, guest `getprop` = 10) is met
for the custom init. The stock AOSP init still cannot boot here;
replacing it piece by piece is the M2.4+ programme. Next after a
passing phone test: M2.4 proper — writable guest `/data` overlay +
`execve` path handling so init's services resolve to rootfs
binaries, then zygote, which will hit the same KILL wall for its
own privileged calls (namespaces, keyctl, ...) and needs the same
treatment: probe each service, replace or reroute what the filter
kills.
