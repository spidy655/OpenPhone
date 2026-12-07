# Phase 2, milestone M2.2 — boot-to-shell: progress log

Clean-room. No VPhoneGaGa code/ROM/library, no GrapheneOS image/code,
no mod/Gold APK. Phase 1 container engine untouched.

Status 2026-12-07 (Tehran): **loader + Binder stub proven on the host;
guest init does NOT boot yet.** The acceptance criterion (guest init
up, `getprop ro.build.version.release` = 10 inside the guest) is NOT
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
  Limits (documented in the header): no syscall interposition yet
  (`/dev/binder`, `/dev/ashmem`, `/dev/__properties__` still hit the
  host kernel); no TLS setup of its own; 16 KiB host pages vs 4 KiB
  guest pages (PT_LOAD vaddr/offset not host-page congruent is a loud
  error); `.init`/`.init_array` recorded but not invoked.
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
  no refcounting, no oneway async, no thread pool, no ioctl emulation.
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
- No syscall interposition: without it, guest init will open the
  host's real `/dev/binder` and talk to the host servicemanager,
  which is wrong and SELinux-denied. The next step is PLT/GOT hooks
  in the loaded guest libc, or a seccomp/ptrace layer, for
  `/dev/binder`, `/dev/ashmem`, `/dev/__properties__`.
- No guest image sourcing: building (or otherwise obtaining) the
  AOSP 10 `aosp_cf_arm64_phone` system image is still open. The
  design (PLAN.md / docs/PHASE2-BOOT-SPEC.md) assumes it; the code
  does not have it.
- Binder stub is transport + ServiceManager only: no fd passing,
  no death notifications, no refcounting, no oneway async, no
  thread pool, no ioctl emulation.

## Next concrete step

1. Syscall interposition for `/dev/binder`, `/dev/ashmem`,
   `/dev/__properties__` (PLT/GOT hooks in the loaded guest libc,
   or seccomp/ptrace) — without it, guest init cannot start safely.
2. In parallel: obtain the AOSP 10 guest system image (build a GSI
   from AOSP source, tag `android-10.0.0_r41` — the prebuilt
   download is 404) and place its userspace binaries where the
   loader expects them (`<rootfs>/system/lib64/bootstrap/linker64`,
   `<rootfs>/system/bin/init`).
3. Then: run guest init under the loader on the host, and check the
   acceptance criterion — guest init up,
   `getprop ro.build.version.release` = 10 inside the guest.
