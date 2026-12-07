# OpenPhone Phase 2 — SIGSYS: guest init killed by the host seccomp filter

## Phone evidence (2026-12-08 00:54:55 Tehran, Xiaomi 2412DPC0AG, Android 16)

```
[GUESTROOTFS] op=prepare result=REUSE version=m2.3-1
[GUESTENGINE] op=probe result=PASS detail=OK:42
    (guest property is 10 and rootfs redirect works)
[GUESTENGINE] op=bootInit prog=.../guest-rootfs/system/bin/init timeout=30
[GUESTENGINE] op=phase phase=FAILED
[GUESTENGINE] op=boot result=ERROR detail=ERR:RUN:killed by signal 31
```

Signal 31 = SIGSYS (bad system call). The probe passed — loader,
guest linker, GOT hooks, rootfs redirect and property virtualization
all work on the phone — then init died ~0.56 s after starting.

## Root cause

The guest runs as a child of the app process, so it inherits the
**zygote's seccomp-bpf allowlist**. That filter returns
`SECCOMP_RET_TRAP` for syscalls outside the allowlist, which arrives
as a **catchable SIGSYS** (`si_code` = `SYS_SECCOMP`,
`si_syscall` = the syscall number) — not an uncatchable kill. This
is public, documented Android behaviour, confirmed by two
independent precedents:

- Bun on Android dies with `SIGSYS` (exit 159) on `close_range`
  because "the filter is configured with `SECCOMP_RET_TRAP`, so
  unknown syscalls don't return `ENOSYS` — they raise `SIGSYS` and
  the process dies" (oven-sh/bun#30766).
- VSCodroid's seccomp shim: "Android refuses with
  `SECCOMP_RET_TRAP` rather than a kill, so the refusal arrives as
  a catchable SIGSYS: the syscall does not run, and a handler that
  returns resumes the thread with whatever it left in `x0`"
  (rmyndharis/VSCodroid#378).

AOSP 10 first-stage init's first real work after
`umask`/`clearenv`/`setenv` is a run of `mount(2)` calls —
`mount("tmpfs", "/dev", ...)`, devpts, proc, sysfs, selinuxfs,
`mount("tmpfs", "/mnt", ...)` — plus `mknod(2)` of `/dev/kmsg`,
`/dev/random`, `/dev/urandom`, `/dev/ptmx`, `/dev/null`
(`system/core/init/first_stage_init.cpp`, `CHECKCALL` lines).
`mount` is a privileged syscall and is not in the app allowlist.
So the first trapped call is almost certainly **`mount`
(arm64 `__NR_mount` = 40)**. PLT/GOT hooks cannot catch it: init
calls the libc `mount()` wrapper, whose `svc` goes straight to the
kernel — the hook table never sees a mount symbol.

Note the `CHECKCALL` macro only *records* a failed mount in an
error list; a mount returning an error would not kill init. What
killed it was the default SIGSYS disposition, because no handler
was installed.

## Fix: SIGSYS trap handler (`guestengine/native/syscall_trap.{h,cpp}`)

Installed in the guest child before the jump to the entry point
(from `install_guest_fault_handler()`, so both run paths get it).
On a seccomp trap it:

1. Reads the syscall number from `si_syscall` (falling back to the
   syscall-number register: x8 on arm64, rax on x86-64).
2. Emulates the call in user space (see the table in
   `syscall_trap.cpp`): namespace/filesystem calls the guest
   cannot really perform inside an unprivileged app return fake
   success — `mount`, `umount2`, `pivot_root`, `reboot`,
   `swapon`/`swapoff`, `mknod`/`mknodat`, `setns`, `unshare`,
   `sethostname`/`setdomainname`, `chroot`, `keyctl`/`add_key`/
   `request_key` (fake serial 1), `close_range`. Everything else
   returns `-ENOSYS`, so callers fall back exactly as they would
   under a `SECCOMP_RET_ERRNO` filter.
3. Writes the return value into the return register (x0 / rax)
   and returns. **The PC is deliberately not advanced**: the kernel
   already advances the saved PC past the trapping `svc`/`syscall`
   before delivering SIGSYS. This was verified empirically on
   x86-64 (the ucontext RIP points at the `cmp` *after* the
   syscall; advancing it again skips that instruction and the
   process dies with SIGILL — reproduced and fixed), and the
   arm64 precedents above likewise just set x0 and return.
4. Logs every trapped call twice: to logcat via `log_msg` (tag
   `OpenPhoneGuest`) and to a per-run file
   `<rootfs>/syscall-trap.log` (raw syscalls only, async-signal
   safe). The JNI layer reads that file back after the run and
   appends it to the result string, so it lands in the app's
   DebugLog as `[traps: ...]` — the next phone test names the
   exact syscall instead of guessing.
5. A SIGSYS that is *not* from seccomp (`si_code != SYS_SECCOMP`,
   e.g. someone `kill()`ed the guest) is not swallowed: the
   default disposition is restored and the signal re-raised.

A fake-success mount means the guest's `/dev`, `/proc`, `/sys`
are not really mounted; the guest sees the host's, with
guest-system paths served from the rootfs by the redirect. That
is enough for boot-to-shell and matches the user-space-kernel
model; a real mount namespace is M2.4+ work. `close_range`
returns 0 without closing anything (documented; no first-stage
init path is known to rely on it).

## VPhoneGaGa: which ideas were applied, which were not copied

The user asked to look at how VPhoneGaGa does it and use parts of
its working method. Boundaries held: **no** VPhoneGaGa code,
library (`libuserkernel`, `libloader`, `librender_server`), ROM
or file was copied, included, linked or instrumented into
OpenPhone — clean-room only. What was used is the *architecture*
already recorded from the earlier static investigation in
`PLAN.md` ("بررسی معماری VPhoneGaGa 4.12.12"):

- **Applied — user-space kernel model.** VPhoneGaGa's
  `libuserkernel64.so` is not a second Linux kernel; it is a
  user-space kernel that serves the guest's Binder, virtual
  devices, filesystem and syscalls in user space while the guest
  runs on the host kernel (`init_kernel_api`, `/binder`,
  `/hwbinder`, ashmem strings; guest runs with its own
  init/zygote/system_server). That model is exactly what this
  fix completes on our side: PLT/GOT hooks (M2.2) + the SIGSYS
  trap handler (here) together form our own user-space syscall
  layer, so guest init can run in-process under the app seccomp
  filter. VPhoneGaGa's working guest on real phones is also
  existence proof that in-process guest init under that filter
  is possible at all — the filter must be TRAP (catchable), not
  KILL.
- **Applied — shared read-only system + per-instance data.**
  VPhoneGaGa mounts one shared read-only system per ROM version
  with separate writable data per instance. Our M2.3 rootfs
  already does this; it is also why fake-mount success is
  coherent here — the guest's system files are served from host
  files by the redirect, not by a real mount.
- **Applied — boot sequence knowledge.** VPhoneGaGa's boot is
  `InitEnvironment` → loader → guest init → its services, with
  the user-kernel supplying Binder/filesystem/devices. That
  ordering is what told us where to look: init's first-stage
  mounts are the first syscalls the guest makes that the host
  kernel will not perform for an app.
- **Deliberately NOT copied.** `libuserkernel` / `libloader`
  binaries, the BPUS custom-filesystem format, and VPhoneGaGa's
  own syscall-interception internals — none of those are visible
  in the static evidence anyway (only symbol/string names), and
  none were needed: the handler here is written from public
  Linux seccomp/signal semantics and the public AOSP 10 init
  source. If a future VPhoneGaGa technique would require its
  proprietary binary, it will not be used; the clean-room
  equivalent will be built instead.

## Verification (host, this VM)

- Host suite: **94/94 PASS, 0 FAIL** (was 86; +8 new trap
  checks). New test `test_syscall_trap` (last in the suite —
  it installs a seccomp filter in the test process, which is
  irreversible) proves the mechanism end to end under a real
  `SECCOMP_RET_TRAP` filter for `SYS_mount`: a raw
  `syscall(SYS_mount, ...)` in-process returns 0 instead of
  killing the process, and a loader-run guest that calls
  `mount()` through glibc exits 42. The trap log names the
  call: `[syscall-trap] nr=165 (mount) pc=0x... ret=0`.
- A standalone reproducer first proved the PC subtlety:
  advancing RIP by 2 after the trap skips the next instruction
  and dies with SIGILL; leaving the PC alone survives with
  return value 0.
- `cross-check.sh`: arm64 cross-compile OK (one pre-existing
  unused-variable warning in `binder.cpp`).
- CI: GuestEngine workflow + Build OpenPhone workflow — see the
  report for run numbers (both must be green; Phase 1 untouched).

## What is still unproven

Guest init has still not booted anywhere. The phone test is the
oracle: if the first trapped call is `mount` as diagnosed, init
should now get past first-stage mounts and the trap log will
show the next ones (`mknod`, then whatever second-stage init
hits — likely `mount` again from `.rc` files, `setns`/`unshare`,
or a call the table answers with `-ENOSYS`). If init still dies
with SIGSYS, the log will name the exact number and the table
grows by one entry. If it dies with a different signal, the
existing fault handler reports it.

## Next step

User phone test (same steps as M2.3): install the new debug APK
from the green Build OpenPhone run, Settings → "Test AOSP guest
boot (Phase 2)", wait ~45 s, export the debug log. Success in
the log: `op=probe result=PASS`, then `op=boot result=OK
detail=ERR:RUN:timeout:30` **plus** a `[traps: ...]` suffix
listing the emulated calls (expect `mount(40)` first, then
`mknod` and friends). Then M2.4 (writable guest `/data` overlay
+ `execve` path handling so init's services resolve to rootfs
binaries, then zygote).

## 2026-12-08 phone retest — the handler did NOT save init (correction)

The 01:32 Tehran test on 2026-12-08 **was run on the new build**
(Build run 47924616823, with the trap handler). The "old build"
hypothesis is wrong. Evidence: probe PASS (OK:42), init killed by
signal 31 ~0.5 s later, and — decisively — **no `[traps: ...]`
suffix at all** in the result string. The handler never logged a
single trapped call, although the host suite passes 94/94
(including a real SECCOMP_RET_TRAP filter test on x86-64).

What this rules out:
- The wiring in code is correct on inspection: both run paths
  (`run_program`, `run_program_hooked`) call
  `install_guest_fault_handler()` in the child before jumping to
  the guest entry, and the JNI layer appends the trap summary on
  every result path including WIFSIGNALED. The probe and init go
  through the same `nativeBootGuest` → `run_program_hooked` path.
- So the failure is on the phone, in one of two places: the
  handler never fires (filter kills instead of trapping), or the
  handler fires but its log never reaches the result.

Two candidate causes, in order of likelihood:

### 1. SECCOMP_RET_KILL(_PROCESS) on this device (most likely)

Android's app seccomp filter returns TRAP on AOSP 13/14 (VSCodroid
#378: "Android refuses with SECCOMP_RET_TRAP rather than a kill",
catchable SIGSYS), and the Bun precedent is the same. But the
filter is device/vendor policy: if this Xiaomi Android 16 build
returns KILL for `mount`, the process dies immediately with
SIGSYS as its exit status and **no handler can ever run** — which
is exactly the observed symptom (instant death, zero trap log).
Precedence rules also mean no later filter of ours can downgrade
a KILL to TRAP. If this is the cause, no in-process handler can
fix it: the fix must avoid the syscall entirely (a custom-built
init from AOSP source with first-stage mounts stubbed, or
qemu-user syscall translation — both large; see below).

### 2. Handler installed but the fault is past first-stage mounts

Confirmed from AOSP docs (source.android.com ramdisk-partitions;
init `main()` dispatches `selinux_setup` then `second_stage`):
first-stage init **execs** `/system/bin/init` twice. `execve`
resets all caught signal handlers to SIG_DFL — so even a working
trap handler is gone by second-stage init, and second-stage init's
first blocked syscall (mount from `.rc`, `setns`, `unshare`, …)
kills it. This cannot explain the *empty* trap log for first-stage
mounts, but it is a real second wall immediately behind the first:
fixing cause 1 alone is not enough for boot. The durable fix is a
custom-built init (AOSP source, guest mode: no first-stage mounts,
handler installed from inside init itself), or an LD_PRELOAD
constructor — but first-stage init calls `clearenv()` before the
exec, which wipes LD_PRELOAD, so a preload alone does not survive
either.

### Decisive experiment shipped (rootfs m2.3-2)

The probe now attempts `mount()` itself (`guest_probe.c`):
- `OK:45` — mount() returned 0: the trap handler works on this
  phone. Then init's death is cause 2 (exec-reset) or later, and
  the next step is handler persistence across exec / custom init.
- `OK:46` — mount() returned -1: the handler answered -ENOSYS
  (table gap) or the call really failed.
- `ERR:RUN:killed by signal 31` on the probe — the handler never
  ran on this phone: cause 1 (KILL filter) or install failure.
  Next step is the avoid-the-syscall pivot (custom-built init).
- The handler now writes an `installed` marker into the trap log
  at install time, and the JNI result always carries a trap field:
  `[traps: no-log]` when the log is missing/empty. Rootfs version
  bumped to m2.3-2 so the log identifies the build.

## Next step (updated)

User phone test, same steps as M2.3, on the new green Build
OpenPhone run: install the artifact, Settings → "Test AOSP guest
boot (Phase 2)", wait ~45 s, export the debug log. Read the probe
line first — it now decides the branch (45 → exec-reset work,
SIGSYS on probe → KILL pivot). Then M2.4 as before.

## Branch verdict — KILL confirmed (phone test 2026-12-08 01:49 Tehran)

The experiment returned, and the branch is decided: **KILL**.

```
[GUESTROOTFS] op=prepare result=EXTRACT version=m2.3-2 entries=135
[GUESTENGINE] op=probe result=ERROR detail=ERR:RUN:killed by signal 31 [traps: installed;]
[GUESTENGINE] op=testBoot result=DONE detail=... probe failed: ERR:RUN:killed by signal 31 [traps: installed;]
```

The trap handler WAS installed — the `[traps: installed;]` marker
is in the result string — but it logged **zero** trapped calls, and
the probe died on its `mount()` attempt ~0.25 s in. Under
SECCOMP_RET_TRAP the handler would have logged `nr=40 (mount)` and
returned fake success (exactly what the host test proves, 94/94).
A handler that is installed yet never runs, on the very first
blocked syscall, means the filter returns **SECCOMP_RET_KILL**:
the kernel kills the thread before any signal is delivered, so no
handler — in-process or otherwise — can ever run. The exec-reset
question (cause 2) is now moot for this device: even first-stage
init cannot survive its first mount, long before any exec.

One nuance, recorded honestly: the AOSP r41 source on disk
defaults to TRAP (`bionic/libc/seccomp/seccomp_policy.cpp:129`:
`BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_TRAP)` as the fallback
action). The KILL observed here is therefore a property of this
Xiaomi Android 16 build's vendor policy (or an Android 16 change),
not of AOSP's default. The pivot below does not depend on which:
avoidance works under either action, while emulation only works
under TRAP.

## Design rule going forward (M2.4+)

**The guest userspace must be built/adapted to the app seccomp
allowlist; the user-space kernel emulates the rest via PLT/GOT
hooks where possible and avoids the rest by construction.**

Concretely:
1. Anything the guest runs must never issue a syscall the app
   filter kills. The blocked set is the emulation table in
   `syscall_trap.cpp` (mount, mknod, setns, unshare, reboot,
   pivot_root, chroot, keyctl, close_range, module/bpf/ptrace
   calls, ...). Stock AOSP userspace violates this from its first
   instruction stream (first-stage init mounts), so stock binaries
   are replaced piece by piece with guest-mode builds that do not
   need those calls — starting with init itself (M2.4,
   `guestengine/native/guest_init.c`).
2. The SIGSYS trap handler stays installed: it is harmless under
   KILL (never fires) and still saves the guest on TRAP-filter
   devices. It is a safety net, not the strategy.
3. The user-space kernel (PLT/GOT hooks + virtual Binder/ashmem/
   property store + rootfs redirect) supplies what the guest cannot
   do itself: /dev/binder, /dev/ashmem, properties, guest-system
   files. The guest must reach those through hooked libc calls,
   never through raw syscalls the filter kills.
4. The same KILL wall awaits zygote and system_server: they too
   make privileged calls (setns/unshare for isolated processes,
   mount namespaces, keyctl, ...). M2.4's job after init stays up
   is to map their early syscall footprint the same way — probe
   each service, replace or reroute what the filter kills — before
   claiming boot-to-launcher.
