# Phase 2 — vphone-oss skeleton review and integration

## Where it came from

On 2026-12-07 the user uploaded a clean-room skeleton called **vphone-oss**
(original zip: `~/workspace/user/files/vphone-oss_0_xzhh.zip`, review copy:
`~/workspace/vphone-oss-review/vphone-oss/` — kept OUTSIDE this repo on
purpose). Its README states it is a clean-room reconstruction of the
architecture observed in VPhoneGaGa Titan binaries (strings, exported
symbols, CLI parameters, IPC structure) and that **no code was copied from
the original binaries**. Its ANALYSIS.md documents the static analysis it
was derived from (a developer-machine source path, the package name
`com.vphonegaga.titan`, exported symbols such as `init_kernel_api` /
`shell_process` / `inject_input_event`, the Mesa Venus render server).

~12,000 lines: userkernel (syscall table, virtual /proc /sys /dev,
virtual Binder with the real kernel ABI, IPC, logging, API, self-test),
loader, render server (Venus-style, null + Vulkan backends), host service
registry, binder round-trip test + e2e script.

## Review (done on this VM, 2026-12-07)

- **Builds cleanly**: `make` produces all six binaries with no warnings
  shown; `make test` exits 0.
- **Tests pass**: userkernel self-test **70/70**, binder round-trip
  **21/21**, loader fork/execve/pipe/signal tests, e2e.sh **OK**.
- **Implementations are real, not stubs**: `vbinder.c` (~2,000 lines)
  parses `BINDER_WRITE_READ` / `BC_*` / `BR_*` with the real kernel ABI
  values, keeps node/ref/thread/todo tables, translates
  `flat_binder_object`s and honours the `BR_TRANSACTION_COMPLETE`-before-
  `BR_REPLY` ordering; `vfs.c` (~1,700 lines) renders 39 static + dynamic
  virtual nodes; `syscall.c` installs a real seccomp-bpf filter.
- **No copied proprietary code found**: no binary blobs in the tree (only
  the binaries built by `make` itself), no VPhoneGaGa source paths or
  proprietary strings in the code (the only mentions are the package name
  used as a default and the ANALYSIS.md evidence table). One gap: the
  skeleton ships **no LICENSE file**, so its own licence grant is
  unstated — we treat it as user-supplied material integrated here under
  the project's Apache-2.0, and only the adapted parts below are in this
  repo.
- **Honest limits of the skeleton**: the seccomp approach is
  `SECCOMP_RET_TRAP` + SIGSYS handler. That has exactly the same limit as
  our own trap handler: on the user's Xiaomi Android 16 build the app
  seccomp filter returns **SECCOMP_RET_KILL** for blocked syscalls
  (proven by the 2026-12-08 01:49 phone test: handler installed, zero
  trapped calls, probe killed on `mount()`), and a KILL cannot be caught,
  emulated or downgraded. So the skeleton's trap is **not** a fix for our
  phone. Our custom guest-init avoidance approach (init that never issues
  the blocked calls) stays the working path. The skeleton also denies
  `mount`/`execve`/`chroot`/`setuid` outright (`-EPERM`), which would
  break a stock init; our trap handler's fake-success for `mount` is the
  better behaviour on TRAP devices.
- Its loader is **not** an ELF loader: it forks, sanitises the
  environment, sets `LD_PRELOAD=libuserkernel64.so` and execs
  `app_process`. Our own ELF loader (loads `linker64` itself, applies
  relocations, jumps via a trampoline) is deeper and stays.
- Its render server is a real Venus-style protocol (framed opcodes,
  shm ring, 29-symbol Vulkan allow-list, token bucket) but needs a
  Vulkan/virgl backend on Android — a later milestone, not this one.

## What was integrated (and why)

1. **Virtual filesystem (`guestengine/native/vfs.{h,cpp}`)** — ported
   from the skeleton's `vfs.c` node table and generators, adapted to
   C++17 / `openphone::guest`, logging via the existing `log_msg`.
   Guest `open()` of `/proc/self/*`, `/proc/meminfo`, `/proc/cpuinfo`,
   `/proc/net/*`, `/sys/devices/virtual/...` now returns generated
   guest content (TracerPid 0, Seccomp 0, fixed release string,
   `/proc/self/exe` → `/system/bin/app_process`, headers-only net
   files) instead of falling through to the HOST's /proc. This is what
   zygote and init services read first, so it directly serves M2.4.
   Wired into `VirtualDeviceManager::open_virtual` plus new
   read/write/lseek GOT hooks for virtual fds.
2. **Binder refcounting + death notifications
   (`binder.{h,cpp}`, `virt_devices.cpp`)** — adapted from the
   skeleton's vbinder node/ref tables. `BC_ACQUIRE`/`BC_RELEASE`/
   `BC_INCREFS`/`BC_DECREFS` now update per-handle strong/weak counts
   in `BinderRouter` instead of being silently consumed; the last
   strong release queues `BR_DEAD_BINDER` + cookie, delivered in the
   next `BINDER_WRITE_READ` read buffer; `BC_REQUEST`/`CLEAR_DEATH_
   NOTIFICATION` register/unregister cookies.
3. **flat_binder_object translation in `BC_TRANSACTION`** — adapted
   from vbinder's object translation. Objects in the transaction's
   offsets array of type `BINDER_TYPE_BINDER` get a router handle
   (recorded as a guest-local binder); unknown object types fail the
   transaction with `BR_FAILED_REPLY` instead of being passed through
   silently. Incoming transactions to a local binder still answer
   `-ENOSYS` until server-side delivery exists (M2.4).

## What was rejected (and why)

- **seccomp TRAP filter (`syscall.c`)** — same KILL limit as our own
  trap handler on the user's phone; kept only as a safety net for
  TRAP devices, not as the boot path. The custom guest-init avoidance
  approach stays.
- **LD_PRELOAD loader (`loader.c`)** — shallower than our ELF loader;
  only the environment-sanitising idea is noted for later. Its
  `--dump-process-memory` / test-harness utilities were not taken.
- **Render server (`render_server/*`)** — deferred to a later
  milestone (needs Vulkan/virgl on Android); the protocol design is
  recorded here for that work.
- **Host service registry (`host_registry.c`)** — our `BinderRouter`
  already provides the ServiceManager; the skeleton's sample services
  (IEcho/ICompute) are test-only.
- **dex2oat / PackageManager interception** — not present in the
  skeleton either (listed as out of scope there); still open for M2.4.

## What was kept from our own engine (unchanged in approach)

- Custom guest-init avoidance for the SECCOMP_RET_KILL filter
  (probe/guest-init flow, rootfs redirect, property store).
- ELF loader + trampoline, PLT/GOT interposition layer, SIGSYS trap
  handler (safety net on TRAP devices), JNI bridge, rootfs packaging.
- Phase 1 container engine (`app/`, `Bcore/`) untouched.

## Verification

- Skeleton standalone: `make test` → self-test 70/70, binder
  round-trip 21/21, e2e OK (this VM, 2026-12-07).
- Integrated host suite: `guestengine/host-test` **253/253 PASS, 0 FAIL**
  (2026-12-07, after wiring). Was 101/101 before this integration;
  +55 vfs unit checks, +13 shim-hook checks (virtual /proc through
  the GOT hooks: `/proc/self/maps` → virtual fd 0x40000000 with
  synthetic content, `/proc/meminfo` → `MemTotal:`, readlink
  `/proc/self/exe` → `/system/bin/app_process`, oom_score_adj
  write+readback, `/proc/9999/maps` → ENOENT), +2 binder-ref checks
  and the rest from the suite's growth during the port. The guest-init
  `--oneshot` still exits 42 under the normal filter AND under a
  SECCOMP_RET_KILL filter for all 39 blocked syscalls — the vfs
  check in guest-init (exit 46 when `/proc/meminfo` is not virtual)
  passes through the hooked path on host.
- Pre-existing bug found while wiring (not caused by the port): the
  binder-ref test wrote 68 bytes into a 64-byte `wbuf` in
  `test_binder_ioctl_refs`, aborting the whole suite with a buffer
  overflow before the vfs tests could run. Fixed by widening the
  buffer to 128 bytes (`host-test/main.cpp`); the suite could not
  complete at all before that fix, so the earlier "101/101" figure
  no longer described the suite on this VM.
- arm64 cross-compile: `guestengine/cross-check.sh` OK on this VM
  (libguestengine.so 1,048,560 bytes; vfs.cpp + guest-init included).
  One fix during that check: `SYS_readlink` does not exist on arm64,
  so the `real_readlink` fallback now uses `readlinkat(AT_FDCWD, …)`.
- Wiring note: `open_virtual` checks the vfs AFTER the device-node
  check, so `/dev/binder` keeps its channel-backed fd; the vfs owns
  `/proc`, `/sys` and unknown children of owned prefixes (they return
  `-ENOENT` instead of ever reaching the host). `GuestInterposition`
  owns one `VirtualFs` (guest pid 1, uid/gid 10000, synthetic
  process name `app_process`); when it is null the old behaviour
  (host fall-through) is unchanged.
- Phone test is still the only proof that the guest boots; nothing
  here claims otherwise. The phone test for this integration is in
  docs/PHASE2-GUEST-INIT.md's test steps: the new success signal is
  `vfs=ok` in the guest-init verdict line.
