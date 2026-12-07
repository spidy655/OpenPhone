# Phase 2, milestone M2.2 — boot-to-shell: progress log

Clean-room. No VPhoneGaGa code/ROM/library, no GrapheneOS image/code,
no mod/Gold APK. Phase 1 container engine untouched.

Status 2026-12-07 (Tehran): **loader + Binder stub + syscall
interposition proven on the host; guest init does NOT boot yet.** The
acceptance criterion (guest init up,
`getprop ro.build.version.release` = 10 inside the guest) is NOT
met. This log records exactly how far it got, with evidence, so the
next step starts from facts, not from a claim.

## What was built (local, pushed 2026-12-07 — see commit list at end)

All under `guestengine/` (new directory; `app/` and `Bcore/` untouched):

- `native/elf_loader.h`, `native/elf_loader.cpp` — clean-room ELF64
  loader: parses ELF header/program headers, validates ELF64/LE/
  `ET_DYN`/`ET_EXEC`/`EM_AARCH64` or `EM_X86_64`, maps PT_LOAD
  segments with mmap (PROT_NONE reservation, per-segment MAP_FIXED +
  mprotect, BSS zero-fill), parses PT_DYNAMIC (DT_NEEDED/STRTAB/
  SYMTAB/RELA/JMPREL/HASH/GNU_HASH/INIT/INIT_ARRAY), loads DT_NEEDED
  recursively, applies RELA relocations (AArch64 RELATIVE/GLOB_DAT/
  JUMP_SLOT/ABS64; x86-64 RELATIVE/GLOB_DAT/JUMP_SLOT/64/PC32; weak
  undefined symbols resolve to 0; DT_GNU_HASH chain-walk symbol
  count), `load_program()` (exec + PT_INTERP resolution),
  `load_library()` + `lookup_symbol()` + `apply_relocations()`,
  `run_program()` (fork, fresh 8 MB stack with argc/argv/envp/auxv —
  AT_PHDR/PHENT/PHNUM/BASE/ENTRY/PAGESZ/UID/EUID/GID/EGID/HWCAP=0/
  RANDOM/EXECFN/SECURE=0/SYSINFO_EHDR=0 — then jump via trampoline).
  A SIGSEGV/SIGBUS/SIGILL fault handler in the child prints signal,
  si_addr, RIP/RSP and all x86-64 registers plus `/proc/self/maps`.
  Limits (documented in the header): syscall interposition is now
  implemented (see the 2026-12-07 section below); no TLS setup of
  its own; 16 KiB host pages vs 4 KiB guest pages (PT_LOAD
  vaddr/offset not host-page congruent is a loud error);
  `.init`/`.init_array` recorded but not invoked.
- `native/trampoline.S` — `guest_jump_to_entry(stack, entry)`:
  x86-64 `mov %rdi,%rsp; xor %rbp,%rbp; xor %rdx,%rdx; jmp *%rsi`;
  aarch64 `mov sp,x0; mov x29,#0; mov x30,#0; mov x0,#0; br x1`;
  plus `.note.GNU-stack` so the stack is not marked executable.
- `native/binder.h`, `native/binder.cpp` — user-space Binder stub:
  `Parcel` (int32/int64/String16 as int32 length + UTF-16 units +
  null + 4-byte pad, null = length -1; strong binder = 24-byte
  flat_binder_object, type `0x73687464` 'shdt', null = type 0);
  `BinderRouter` (handle 0 = virtual ServiceManager implementing
  GET_SERVICE/CHECK_SERVICE/ADD_SERVICE/LIST_SERVICES +
  INTERFACE_TRANSACTION returning `android.os.IServiceManager`;
  PING returns 0); `BinderChannel` (socketpair transport, frame
  `[u32 handle][u32 code][u32 flags][u32 data_len][data]` → reply
  `[i32 status][u32 reply_len][reply]`, server thread).
  Not yet done: no fd passing (SCM_RIGHTS), no death notifications,
  no refcounting, no oneway async, no thread pool. Ioctl emulation
  lives in `virt_devices.cpp` now (see the 2026-12-07 section below).
- `native/guest_engine_jni.cpp` — JNI bridge
  `Java_top_niunaijun_blackboxa_debug_GuestEngineNative_nativeBootGuest`
  returning `OK:<exit-code>` or `ERR:<phase>:<message>` (phases
  LOADER/BINDER/INIT/RUN); constructs the virtual Binder +
  ServiceManager, pings it, then runs the program. NOT wired into the
  Gradle build yet on purpose (Phase 1 APK must keep building
  unchanged); compiled standalone by the new CI workflow.
- `host-test/main.cpp` — host test harness (exit 0 = all PASS):
  (1) loader runs dynamic PIE test guest, expects exit 42;
  (2) loader runs static-PIE guest, expects exit 42;
  (3) `load_library` + relocations, calls `test_call_via_ptr(40,2)`
  through a relocated function pointer, expects 42;
  (4) Parcel round trip incl. null string/binder and truncated-read
  failure; (5) Binder router + socketpair channel + ServiceManager
  (PING, INTERFACE_TRANSACTION, getService hit/miss, listServices,
  ECHO 21→42, unknown handle fails).
- `host-test/test_guest.c` — tiny dynamic PIE guest printing
  `GUEST-HELLO pid=...`, `_exit(42)`.
- `host-test/test_lib.c` — shared lib for the relocation test.
- `host-test/test_guest_nostd.c` — no-libc guest (raw syscalls,
  prints `GUEST-HELLO-NOSTD`, `exit_group(42)`), built with
  `gcc -pie -fPIE -nostdlib`.
- `host-test/run_guest.cpp` — standalone guest runner
  (`./guest_runner <program> [lib-dir...] [-- <guest-arg> ...]`,
  exit code = guest's).
- `host-test/Makefile` — builds `test_guest` (dynamic PIE),
  `test_guest_staticpie` (`-static-pie`), `libtest_lib.so`,
  `host_test`, `guest_runner`; `make test` runs the harness.
- `cross-check.sh` — cross-compiles the native sources for
  arm64-android API 29 with NDK clang++ to
  `/tmp/libguestengine-arm64.so`, plus compile-only checks of
  `elf_loader.cpp`/`binder.cpp`.
- `app/src/main/java/top/niunaijun/blackboxa/debug/GuestEngineNative.kt`
  — Kotlin JNI wrapper: guarded `System.loadLibrary("guestengine")`
  (`isAvailable` false until the .so ships in the APK), external
  `nativeBootGuest(rootfs, prog, args)`, and `RealGuestEngine`
  implementing `GuestEngine` by walking boot phases and logging each
  one via `DebugLog`. No native build dependency; the app's Gradle
  build is unchanged.

## Host test results (2026-12-07, x86_64 Linux VM)

`make test`: **ALL PASS (25 checks, 0 failures).**

- Dynamic PIE guest via the system ld.so: prints `GUEST-HELLO`,
  exits 42. Static-PIE guest: exits 42. No-libc guest: prints
  `GUEST-HELLO-NOSTD`, exits 42. `LD_DEBUG=files` run (env-count
  stack-alignment case): exits 42. ld.so run as the executable
  loading the no-libc guest: exits 42.
- `load_library` + relocations: call via relocated pointer = 42.
- All 8 Parcel checks and all 9 Binder router/channel/
  ServiceManager checks pass.
- Cross-compile: `cross-check.sh` produces a valid ARM aarch64
  shared object `/tmp/libguestengine-arm64.so` (402,456 bytes) with
  the NDK clang++ (`aarch64-linux-android29-clang++`).

## The hard bug, found and fixed: BSS page-tail file bytes

Symptom: every dynamic guest segfaulted inside Ubuntu glibc 2.39
`ld-linux` startup, before the guest's `main` ran — at the
`elf_get_dynamic_info` load-bias adjustment (`add %rax,0x8(%rdx)`
on `l_info[DT_HASH]`), with `rdx = 0x800000000` and the "link_map"
pointer just past ld.so's RW segment end (base + 0x392e0, memsz end
0x392d8). Static-PIE guests worked, so the jump + stack machinery
was fine; only the ld.so path failed.

Root cause (verified against the file bytes, not guessed): the
loader mmap'd each PT_LOAD over its whole page-rounded range
`[seg_start, seg_end)` from the file, but zero-filled BSS only up
to `p_vaddr + p_memsz`. The kernel zeroes the whole page tail past
filesz — including the part past memsz end up to the page boundary.
The loader left `[memsz_end, seg_end)` filled with non-allocated
file bytes (DWARF/CFI debug data — e.g. the u64 at file offset
0x39340 is exactly 0x800000000, the same value ld.so read as
`l_info[DT_HASH]`). ld.so treats that tail as zeroed memory, so its
`l_info[]` filled with garbage and the adjustment faulted.

Fix (`elf_loader.cpp`, segment mapping): zero-fill from
`p_vaddr + p_filesz` to `load_bias + seg_end` (the end of the mapped
range), matching kernel semantics. First attempt at this fix had a
unit bug (mixed a vaddr with an absolute address, producing a giant
memset length that corrupted memory and broke even the static-PIE
guest); corrected to `bss_end = load_bias + seg_end`, after which
all host tests pass.

Other bugs fixed along the way (all in `elf_loader.cpp` unless noted):
- DT_GNU_HASH symbol count missing (only DT_HASH was read; modern
  binaries have only GNU_HASH) — GNU-hash chain walk added.
- Weak undefined symbols (`__cxa_finalize`, `_ITM_*`,
  `__gmon_start__`) treated as fatal — now resolve to 0.
- Stack misalignment: `push_bytes` did not round to 8 bytes; then
  a pad placed between argc and argv[0] corrupted the scan; final
  fix pads in the string area accounting for ALL remaining pushes
  (auxv 16 pairs + envp/argv NULLs + pointers + argc) so the final
  rsp is 16-aligned for any argc/envp count (ld.so's `_dl_start`
  faults immediately on its first `movaps` with a misaligned stack).
- `.note.GNU-stack` missing on the trampoline object (executable
  stack warning) — added.
- A fault-handler edit had dropped the register-buffer `write()` —
  restored.
- `cross-check.sh` cd'd to the project root instead of `guestengine/`
  — fixed.

## Guest-binary sourcing (checked, then abandoned)

The official prebuilt AOSP 10 arm64 system image is not reliably
fetchable right now: `dl.google.com/android/repository/sys-img2-1.xml`
and `sys-img2-2.xml` both return 404; guessed
`sys-img-arm64-v8a-29_r12.zip` returns 404; `repository2-1.xml`
contains no sys-img entries. A web search found a 2026 article
stating there is no verified, currently live universal Android 10
GSI ZIP URL and the Google CI endpoint 404s; the official fallback
is building a GSI from AOSP source. Decision: do not chase a ~1 GB
image download; ground the loader in real AOSP 10 source instead.
Real AOSP 10 source was fetched from `android.googlesource.com`
(tag `android-10.0.0_r41`) and used to ground the design:
`init/Android.bp` (`init_second_stage`, dynamically linked, needs
guest linker64 + guest libc from `/system/lib64/bootstrap`),
bionic `linker/linker_main.cpp` (linker self-relocates),
`libs/binder` `IBinder.h`/`Parcel.h` (transaction codes, parcel
layout), IServiceManager codes (GET_SERVICE=1, CHECK_SERVICE=2,
ADD_SERVICE=3, LIST_SERVICES=4).

## What is NOT done (honest status)

- Guest init does NOT boot. No AOSP 10 system image is bundled or
  fetched; there is no guest rootfs on disk anywhere in this project
  yet. The JNI `nativeBootGuest` call in `RealGuestEngine` points at
  a rootfs path that does not exist, and `isAvailable` is false until
  `libguestengine.so` is packaged into the APK.
- No guest image sourcing: building (or otherwise obtaining) the
  AOSP 10 `aosp_cf_arm64_phone` system image is still open. The
  design (PLAN.md / docs/PHASE2-BOOT-SPEC.md) assumes it; the code
  does not have it.
- Binder stub is transport + ServiceManager + ioctl emulation only:
  no fd passing, no death notifications, no refcounting, no oneway
  async beyond fire-and-forget, no thread pool.

## Next concrete step

1. Syscall interposition for `/dev/binder`, `/dev/ashmem`,
   `/dev/__properties__` — **done 2026-12-07, see the section below.**
2. In parallel: obtain the AOSP 10 guest system image (build a GSI
   from AOSP source, tag `android-10.0.0_r41` — the prebuilt
   download is 404) and place its userspace binaries where the
   loader expects them (`<rootfs>/system/lib64/bootstrap/linker64`,
   `<rootfs>/system/bin/init`).
3. Then: run guest init under the loader on the host, and check the
   acceptance criterion — guest init up,
   `getprop ro.build.version.release` = 10 inside the guest.

## Syscall interposition (2026-12-07, part A) — DONE on the host

Status 2026-12-07 (Tehran): **interposition implemented and proven
on the host; guest init does NOT boot yet** (still no AOSP 10 system
image — see above). The acceptance criterion is still NOT met.

### Approach chosen: (a) PLT/GOT hooks in the loaded guest images

After the loader applies relocations, the installer walks each
loaded guest image's DT_RELA + DT_JMPREL and rewrites the GOT slots
for `open`, `open64`, `openat`, `openat64`, the fortify wrappers
`__open_2`/`__open64_2`/`__openat_2`/`__openat64_2`, `ioctl`, `mmap`,
`mmap64`, `close` and `syscall` to point at hook functions, saving
the true originals (resolved via the maps-scanned guest images, so
lazy-bound slots do not save the PLT resolver address). The hooks
decide by path/fd whether a call is guest-device traffic
(`/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`, `/dev/ashmem`,
`/dev/__properties__`) or a host call to pass through to the real
guest-libc function. A `syscall` PLT hook is also installed as a
safety net for direct `syscall(SYS_openat, …)` calls; raw syscall
instructions inside guest code are NOT intercepted (documented
limitation).

Justification, for a guest running inside an Android app on an
Android 16 host (no root, SELinux enforcing, untrusted_app):

- **PLT/GOT hooks (chosen):** in-process, no privilege, no SELinux
  interaction (writes only memory the loader itself mapped),
  near-zero overhead (one branch per call). Works for everything the
  guest does through libc, which is all of bionic's device access.
  Cons: only PLT-routed calls are seen; raw syscall instructions
  and in-libc direct calls bypass; constructor-time opens (which run
  inside the linker before the installer) are unhooked.
- **seccomp-bpf + supervisor (rejected):** reading the intercepted
  call's path strings needs `process_vm_readv`/ptrace permission,
  which SELinux denies to untrusted_app; every intercepted syscall
  traps to the supervisor, which costs a context switch per call.
- **ptrace supervisor (rejected):** SELinux denies ptrace for
  untrusted_app; per-syscall stop overhead; multithreaded guest
  races (init forks early).

### What was built (all under `guestengine/`)

- `native/virt_devices.h`, `native/virt_devices.cpp` — the
  interposition layer:
  - `PropertyStore`: in-memory property store, seeded from the
    guest rootfs `<rootfs>/system/build.prop` when present, else
    built-in AOSP 10 defaults (`ro.build.version.release=10`,
    `ro.build.version.sdk=29`, …). Implements `__system_property_get`
    (returns value length, 0 when absent — bionic semantics),
    `__system_property_find` (heap-allocated fake `prop_info` in
    AOSP 10 layout: serial u32 @0 with length in top byte,
    value[92] @4, name @96, sizeof 96), `__system_property_read`,
    `__system_property_foreach`.
  - `VirtualDeviceManager`: fd registry dispatching
    open/openat/ioctl/mmap/close. Binder fds are dups of a
    `BinderChannel` client end (one socketpair per domain, routed to
    the existing `BinderRouter`/virtual ServiceManager); ashmem and
    properties fds are memfds (raw `SYS_memfd_create` syscall, so
    it builds at NDK API 29 where the libc wrapper is undeclared).
    Virtual fds are real host fds, so read/write/fcntl/poll work
    unhooked; only open/ioctl/mmap/close need hooks.
  - Binder ioctl handling: BINDER_VERSION returns 8 on 64-bit
    (7 on 32-bit); BINDER_WRITE_READ parses BC_TRANSACTION/BC_REPLY/
    BC_FREE_BUFFER/BC_INCREFS/ACQUIRE/RELEASE/DECREFS/
    BC_ACQUIRE_RESULT/BC_INCREFS_DONE/BC_ACQUIRE_DONE/
    BC_ATTEMPT_ACQUIRE/BC_REGISTER|ENTER|EXIT_LOOPER/BC_REQUEST|
    CLEAR_DEATH_NOTIFICATION (consumed, logged, unimplemented)/
    BC_DEAD_BINDER_DONE; unknown commands → EINVAL; transport errors
    → BR_FAILED_REPLY; one-way transactions get only
    BR_TRANSACTION_COMPLETE; the reply parcel is placed inside the
    read buffer with `data_buffer` pointing at it; a pure read with
    no work sleeps 20 ms to avoid looper spin.
    BINDER_SET_MAX_THREADS / SET_IDLE_TIMEOUT / SET_IDLE_PRIORITY /
    SET_CONTEXT_MGR(+EXT) / THREAD_EXIT accepted;
    GET_NODE_DEBUG_INFO / GET_NODE_INFO_FOR_REF → ENOTTY.
  - Ashmem ioctl handling: SET_SIZE = ftruncate on the memfd;
    GET_SIZE/GET_PROT_MASK return the value as the ioctl return
    value (kernel semantics); SET/GET_NAME per-fd; PIN/UNPIN return
    0 (ASHMEM_NOT_PURGED); GET_PIN_STATUS returns 1.
  - `GuestInterposition`: owns the three binder domains and the
    property store; `install_interposition_hooks` (loader-registered
    images) and `install_interposition_hooks_for_process` (scans
    `/proc/self/maps`, keeps the lowest base per pathname, skips
    mappings already present before the fork unless the base is a
    loader-registered exec/interp base — this is what separates the
    guest's `libc.so.6` from the host's, same pathname).
  - `guest_entry_shim` installer: overwrites the exec entry's first
    bytes with a jump to the shim (x86-64: 5-byte rel32 jmp if
    within ±2 GiB, else 14-byte absolute `ff 25` + address; aarch64:
    `ldr x16,[pc,#8]; br x16;.quad` = 16 bytes), saving originals;
    the shim's C installer restores the original bytes, calls
    `install_interposition_hooks_for_process`, returns the entry;
    the asm shim restores SP/`%rdx` and jumps to real `_start`.
    Idempotent per program.
  - Guest errno: host code must never read/write the `errno` macro
    while the thread pointer is the guest's (wrong TLS slot — host
    and guest libcs lay TLS out differently). The manager reports
    errors as plain ints; hooks write the guest's errno through the
    guest libc's `__errno_location`, resolved from the mapped images
    into `g_guest_errno_location` and called via
    `set_guest_errno(int)` (falls back to plain `errno` when
    unresolved, i.e. host-only context). The pass-through path must
    not touch errno — the real guest-libc function sets it.
  - `HostTpGuard`: a hook switches to the host thread pointer for
    its own (manager) logic and restores the guest TP before
    returning to guest code, before setting the guest's errno, and
    before calling through to a real guest-libc function. Internal
    `real_*` uses that must not call a guest-libc function under the
    host TP use raw syscalls instead (`read_self_maps`,
    `PropertyStore::load_build_prop`, the anonymous mmap in
    `mmap_virtual`, `close_virtual`).
  - `dyn_addr` normalizer in `image_from_memory`: a `.dynamic`
    address tag already inside `[base, map_end)` is used as-is,
    otherwise `load_bias` is added (the guest's `ld.so` relocates
    the executable's `.dynamic` address tags to absolute addresses;
    adding the bias a second time corrupted the GNU-hash walk).
- `native/elf_loader.h`, `native/elf_loader.cpp` — `registered_images()`,
  dlsym(RTLD_DEFAULT) fallback in `apply_relocations`, dlopen fallback
  in `load_library` when a DT_NEEDED is missing from search paths but
  loadable from the host; `run_program` refactored (extracted
  `build_initial_stack`, `install_guest_fault_handler`,
  `wait_guest_child`); `run_program_hooked` + entry-point shim.
  Thread-pointer helpers `read_thread_pointer()` /
  `write_thread_pointer()` / `host_thread_pointer_saved()` are
  namespace-scope (x86-64 via `arch_prctl` ARCH_GET_FS/SET_FS;
  aarch64 via `mrs/msr tpidr_el0`). The host TP is saved before
  `fork` in `run_program_hooked`; `guest_entry_shim_install`
  switches to the host TP for the install and restores the guest TP
  before jumping to `_start`; the fault handler also switches to the
  host TP first. `GUEST_NO_FAULT_HANDLER=1` skips the fault handler
  so a debugger/sanitizer can report crashes itself.
- `native/trampoline.S` — `guest_entry_shim` asm (x86-64 + aarch64);
  preserves only SP and `%rdx` (rtld_fini) across the shim call.
- `native/binder.h`, `native/binder.cpp` — `BinderChannel::client_fd()`
  accessor; lenient interface-token handling in
  `transactServiceManager` (accepts `[token][name]` or bare `[name]`;
  same for LIST_SERVICES).
- `native/guest_engine_jni.cpp` — wired to GuestInterposition (init
  from `<rootfs>/system/build.prop`), `install_interposition_hooks()`
  after `load_program`, runs via `run_program_hooked`.
- `host-test/test_binder_common.h`, `host-test/test_interpose.c`,
  `host-test/test_guest_interpose.c`, `host-test/test_prop.c` —
  new host tests (see below). `host-test/main.cpp` gained
  `test_interposition_load_library` and `test_interposition_shim`
  sections. `host-test/Makefile` builds `libtest_interpose.so`,
  `libtest_prop.so`, `test_guest_interpose`, links `virt_devices.cpp`
  + `-ldl`. `cross-check.sh` adds `virt_devices.cpp` to the arm64
  `.so` build and compile-only check.

### Host test results (2026-12-07, x86_64 Linux VM)

`make test` (clean rebuild): **ALL PASS (72 checks, 0 failures)** —
the 25 pre-existing checks still pass, plus 60+ new interposition
checks, including a full shim-guest run that exits 42.

The shim guest (`host-test/test_guest_interpose.c`, a dynamic PIE
guest run through `run_program_hooked` with the entry shim) proves,
end to end through the guest's own libc PLT:

- open `/dev/binder` → virtual fd; BINDER_VERSION ioctl → 8;
  BINDER_SET_MAX_THREADS / SET_CONTEXT_MGR ok; BC_TRANSACTION
  getService `test.ping` → handle 1 (missing service → null binder).
- Unknown ioctl → ENOTTY; `/dev/hwbinder` is a separate domain.
- `/dev/ashmem` open+mmap works: SET/GET_NAME, SET/GET_SIZE (8192),
  GET_PROT_MASK 0x7, mmap write/read-back.
- `/dev/__properties__` open+mmap works; `__system_property_get`
  returns seeded values (`ro.test.prop` → `hello-virt`,
  `ro.build.version.release` → `10`; missing property → 0).
- `syscall(SYS_openat, /dev/binder)` → virtual fd (the `syscall`
  PLT hook works).
- Host paths are NOT intercepted: `/etc/hostname`, `/proc/self/maps`,
  `/dev/null` open and read normally; `/dev/binderX` → -1 with
  `errno == ENOENT` (guest TLS errno slot, not the host's).
- Close cleans the fd registry.

Cross-compile: `cross-check.sh` — **arm64 `libguestengine.so`
built OK (787,880 bytes), arm64 core objects built OK** (NDK
clang++, API 29). Only pre-existing warnings remain (an unused
`kFirstCallTransaction` in `binder.cpp`, two in `elf_loader.cpp`).

### Hard bugs found and fixed (all 2026-12-07)

- **Installer crash (malloc tcache / sscanf SEGV).** The guest's
  `_dl_start` switches the thread pointer (`%fs` on x86-64) to the
  guest's TLS. Host-libc code in the installer (`malloc`, `sscanf`,
  `std::string`) then reads garbage TLS state (tcache head, locale)
  and crashes. Fix: save the host TP before `fork`; the shim
  installer and the fault handler switch to the host TP first and
  restore the guest TP before jumping to guest code.
- **Fault in the GNU-hash walk.** The guest's `ld.so` relocates the
  executable's `.dynamic` address tags to absolute addresses, so
  `image_from_memory` added `load_bias` a second time. Fix: the
  `dyn_addr` normalizer (above).
- **Guest abort on tcache right after opening /dev/binder.** Hook
  functions are host-libc code entered through the guest's PLT with
  the guest's TP. Fix: `HostTpGuard` (above).
- **Guest errno going to the host's TLS slot.** Host and guest libcs
  lay TLS out differently (measured: host errno at TP-0xa0, guest
  errno at TP-0x78). Fix: `set_guest_errno` via the guest libc's
  `__errno_location`, and the manager never touches `errno`.
- **Two libcs, one pathname.** The maps scan collapsed host+guest
  `libc.so.6`, and the loader registry was polluted with the host
  libc (from `load_library`'s dlopen fallback), so hook originals
  resolved to host-libc functions. Fix: the parent-mapping capture
  (`capture_parent_mappings()` before the fork;
  `mapping_present_before_fork`) plus the registry-bases exemption,
  and `resolve_symbol_everywhere` searches the maps-scanned images
  first, then the registry.
- **Fortify wrappers sharing an original slot.** `open` and
  `__open_2` shared one `g_real_open`, so the first-resolved
  (`__open_2`) won. Fix: `GotHookEntry.original_name`
  (`__open_2`→`open`, `__open64_2`→`open64`, `__openat_2`→`openat`,
  `__openat64_2`→`openat64`) and the original is resolved by that
  name.
- **Stale originals across the two install paths.** The saved
  `g_real_*` globals are process-shared: the `load_library` test
  runs first and fills them with host-libc functions, and the shim
  path's "keep the first" logic then discarded the guest's.
  Fix: `install_interposition_hooks_for_process` resets all
  `g_real_*` and `g_guest_errno_location` before patching (the
  parent is unaffected — fork copied the memory). In the
  load-library path, a failed resolve now falls back to
  `dlsym(RTLD_DEFAULT, original_name)` before the raw slot value,
  so a `__open_2` slot gets plain `open` instead of the wrapper's
  PLT address.
- **`memfd_create` undeclared at NDK API 29.** The libc wrapper
  needs API 30. Fix: raw `SYS_memfd_create` syscall (above).

### Guest-only device list (virtualized now, and later)

Virtualized now: `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`
(separate routers/channels), `/dev/ashmem`, `/dev/__properties__`.
Later, not implemented: `/dev/log/*`, `/dev/input/*`,
`/dev/graphics/fb0`, `/dev/ion`, `/dev/dri/*`, `/dev/ptmx`,
binderfs.

### What is still missing (before guest init can run)

- No AOSP 10 system image in the project (separate workstream);
  without it there is no guest init to run, and the acceptance
  criterion (`getprop ro.build.version.release` = 10) is unmet.
- Byte-faithful AOSP 10 serialized-contexts property area is not
  implemented: `open("/dev/__properties__")` returns an empty
  memfd and mmap returns anonymous memory; the working property
  route is the hooked `__system_property_*` API, not the fd.
- Binder: no fd passing (SCM_RIGHTS), no death notifications, no
  refcounting, no server-side incoming transactions, no oneway async
  beyond fire-and-forget, offsets in transaction parcels ignored.
- `dup`/`dup2` of virtual fds is not tracked yet.
- Constructor-time device opens still hit the host (constructors run
  inside the linker before the shim installer runs).
- Raw syscall instructions inside guest code bypass the hooks; only
  PLT-routed calls (and the `syscall` PLT symbol) are seen.
- `guest_runner` still links without `virt_devices.cpp` (weak-symbol
  fallback for `install_interposition_hooks_for_process`).

### Next concrete step

1. Obtain the AOSP 10 guest system image (parallel workstream) and
   place its userspace binaries where the loader expects them.
2. Then: run guest init under the loader on the host, and check the
   acceptance criterion — guest init up,
   `getprop ro.build.version.release` = 10 inside the guest.
3. After init runs: implement the property area faithfully
   (serialized contexts), binder fd passing, and the remaining
   device nodes (`/dev/log/*`, `/dev/ion`, …) as init's needs show
   up.

