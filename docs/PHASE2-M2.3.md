# Phase 2, milestone M2.3 — boot-to-shell on arm64: progress log

Status: **implemented, host-proven, NOT phone-proven.** The guest
rootfs ships in the APK, `libguestengine.so` is built into the APK,
the Settings test entry runs a staged probe-then-init boot attempt,
and the host suite is 86/86 PASS. Whether guest init actually boots
can only be proven on the user's arm64 phone — see "User test steps"
below. Do not claim init boots until that check passes.

## 1. The delivery decision — rootfs in app assets (chosen)

**Chosen: ship a minimal rootfs zip in app assets**
(`app/src/main/assets/guest-rootfs.zip`, stored in git as
`guest-rootfs.zip.b64` — the repo's `*.b64` convention, decoded by
the existing CI "Restore binary files" step; the decoded `.zip` is
gitignored). It is extracted on first test use into the app's private
files dir (`files/guest-rootfs/`, version marker `.version`).

**Why not the alternatives:**
- *Ship the whole 1.5 GB system.img in the APK* — rejected: it would
  not fit in any APK and would vendor the entire GSI.
- *First-run download of the 598 MB official GSI zip + on-device
  extraction* — rejected: a 600 MB download on the phone, and
  on-device ext4 extraction would need an ext4 reader in the app
  (Android has no debugfs). The official zip is verified good
  (Python `zipfile.testzip()` clean, 2026-12-07), so the download
  path stays available as a fallback — the URL is
  `https://dl.google.com/developers/android/qt/images/gsi/aosp_arm64-QP1A.190771.020-5800535.zip`
  — but nothing in the app downloads it today.
- *Assets* wins because the minimal set is small (see §2): 11.8 MB
  extracted, 3.97 MB in the APK, works offline, no runtime network,
  no new permissions.

## 2. Minimal rootfs — exact file list (from the official GSI)

Source: `aosp/gsi/system.img` (aosp_arm64-QP1A.190771.020,
`ro.build.version.release=10`, sdk 29), extracted read-only with
debugfs. Reproducible with `guestengine/tools/make-rootfs.sh`
(it recomputes the DT_NEEDED closure and prints this manifest).

| Path in rootfs | Size (bytes) | Notes |
|---|---|---|
| `system/bin/init` | 726,000 | guest init (dynamic PIE, INTERP `/system/bin/linker64`, RUNPATH `/system/${LIB}/bootstrap`) |
| `system/bin/bootstrap/linker64` | 1,594,288 | guest linker, static-PIE (no DT_NEEDED) |
| `system/bin/sh` | 299,616 | mksh (for later shell tests) |
| `system/bin/toolbox` | 57,400 | provides `getprop` |
| `system/bin/guestprobe` | 6,704 | M2.3 probe, cross-compiled (see §4) |
| `system/lib64/*.so` (37 libs) | 5,779,936 | full DT_NEEDED closure of init + toolbox + sh (see below) |
| `system/lib64/bootstrap/{libc,libdl,libm}.so` | 1,474,176 | bionic trio; the `/system/lib64` copies are symlinks into `/apex`, which we do NOT ship (no apex mounting in M2.3) |
| `system/build.prop` | 2,669 | seeds the property store (`ro.build.version.release=10`) |
| `system/etc/prop.default` | 911 | target of `/default.prop` |
| `system/etc/fstab.postinstall` | 979 | |
| `init.rc`, `init.environ.rc`, `init.usb.rc`, `init.usb.configfs.rc`, `init.zygote32.rc`, `init.zygote32_64.rc`, `init.zygote64_32.rc`, `ueventd.rc` | 53,255 | root init scripts |
| `system/etc/init/*.rc` (63 files) | 51,970 | service definitions init imports |
| `system/etc/selinux/*` (12 files) | 1,757,311 | incl. `plat_sepolicy.cil` 1,316,510 + version mappings |
| symlinks: `init` → `system/bin/init`, `system/bin/linker64` → `bootstrap/linker64`, `system/bin/getprop` → `toolbox`, `default.prop` → `system/etc/prop.default` | — | recreated by `GuestRootfs` after extraction (ZipInputStream drops symlinks); the GSI's own `/system/bin/linker64` points into `/apex` — ours points at the bootstrap copy instead (same bionic, real file) |
| **Total** | **11,805,278 uncompressed / 3,966,936 zipped, 146 entries** | zip CRCs verified (`testzip()` clean) |

DT_NEEDED closure (40 libs, 7,254,112 bytes): init's 23 direct
deps (libbacktrace, libbase, libbinder, libbootloader_message,
libcutils, libcrypto, libext4_utils, libfs_mgr, libfscrypt, libgsi,
libhidl-gen-utils, libkeyutils, liblog, liblogwrap, liblp,
libprocessgroup, libprocessgroup_setup, libselinux, libutils,
libc++, libc, libm, libdl) plus 17 transitive ones
(libunwindstack, libbinderthreadstate, libsparse, libz,
libext2_uuid, libcrypto_utils, libfec, libcgrouprc, libjsoncpp,
libpcre2, libpackagelistparser, libvndksupport, ld-android,
libdexfile_support, liblzma, libsquashfs_utils, libdl_android).
No closure member is a symlink; no member was missing.

**Deliberately NOT included:** the whole `/system/app`,
`/system/priv-app`, `/system/framework`, fonts, `/apex`, vendor
files (`/vendor` in the GSI is a symlink to `system/vendor`, which
holds no init hw files here), and any 32-bit libs. Init's import of
`/vendor/etc/init/hw/init.${ro.hardware}.rc` will simply not resolve
(init logs it and continues).

## 3. Why init could not boot before M2.3 — the two gaps, fixed

There is no chroot in an unprivileged app, so before M2.3 a guest
process's absolute paths hit the HOST filesystem. Two concrete gaps
were found by reading the loader (not by guessing):

1. **Interpreter resolution picked the host linker.**
   `load_program()` tried the guest-absolute PT_INTERP path
   (`/system/bin/linker64`) as-is FIRST. On a phone that file exists
   — it is the host's own linker (Android 16, API 36). Fixed:
   rootfs candidates are now tried first; the as-is path is only a
   fallback when no rootfs candidate exists (the host-test case).
2. **No path redirection for guest files.** The GOT hooks only
   virtualized `/dev/binder|hwbinder|vndbinder|ashmem|__properties__`;
   init's opens of `/init.rc`, `/system/build.prop`, `/system/etc/*`
   went to the host. Fixed: `VirtualDeviceManager::set_rootfs_prefix()`
   + `open_rootfs_redirect()` (see §5). The guest linker loads init's
   DT_NEEDED *before* the shim installs the hooks, so library
   resolution in that window relies on `LD_LIBRARY_PATH` (set by the
   JNI layer), not on the redirect — the redirect covers everything
   opened after the shim runs.

## 4. Guest probe — `guestengine/native/guest_probe.c`

A 6,704-byte dynamic-PIE guest (NDK `aarch64-linux-android29-clang`,
INTERP `/system/bin/linker64`, NEEDED libc+libdl) shipped as
`/system/bin/guestprobe` in the rootfs. From inside the guest it
checks that `__system_property_get("ro.build.version.release")`
returns `"10"` and that `/init.rc`, `/system/build.prop` and
`/system/lib64/libbase.so` open from the rootfs. Exit codes (the
phone test reads only the exit code — the child's stdout is not
visible from the app): 42 = all pass, 43 = property not "10",
44 = rootfs open failed, 45 = other failure. It exercises exactly
the loader + guest-linker + hook chain init will use, and it
distinguishes the "guest loaded the host libc" failure (which would
return 43) from a redirect failure (44).

## 5. Native changes (all in `guestengine/native/`)

- `virt_devices.{h,cpp}` — rootfs redirect: `set_rootfs_prefix()`,
  `open_rootfs_redirect()`, `GuestInterposition::set_rootfs()`.
  Redirects absolute guest-system paths (`/system/`, `/vendor/`,
  `/product/`, `/odm/`, `/oem/`, `/apex/` prefixes; `/init.rc`,
  `/init.*.rc`, `/default.prop`, `/ueventd.rc`, `/sepolicy*`,
  `/fstab.*`) to `<rootfs><path>`, but ONLY when that file exists in
  the rootfs — `/proc`, `/sys`, `/dev` and missing guest files fall
  through to the host. `/data` is deliberately excluded: the rootfs
  ships no `/data` files and guest writes there need a writable
  overlay (M2.4). Wired into `open_virtual()` (hence `openat_virtual()`
  and the `syscall(SYS_openat)` hook too). Opens use a raw syscall,
  never the saved guest-libc original (same rule as `mmap_virtual`).
- `elf_loader.{h,cpp}` — interpreter resolution order (see §3.1);
  bounded wait: `run_program(..., timeout_seconds = 0)` /
  `run_program_hooked(...)` return `-2` on timeout after SIGKILLing
  the whole guest process group (the child calls `setpgid(0, 0)`
  after fork, so `-pid` is the guest's group). Timeout `0` keeps the
  old wait-forever behavior for the host tests.
- `guest_engine_jni.cpp` — `nativeBootGuest()` gains a
  `timeoutSeconds` parameter and an `ERR:RUN:timeout:<secs>` result;
  sets the rootfs redirect (`interposition.set_rootfs(rootfs)`) and
  the guest env `LD_LIBRARY_PATH=<rootfs>/system/lib64:<rootfs>/system/lib64/bootstrap`
  + `ANDROID_ROOT=<rootfs>/system`. `ANDROID_DATA` is intentionally
  NOT set (property area is virtualized; guest `/data` is M2.4).

## 6. App wiring (additive; Phase 1 untouched)

- `app/build.gradle` — `externalNativeBuild { ndkBuild { path
  'src/main/cpp/Android.mk' } }` with `APP_STL=c++_static`,
  `APP_ABI=arm64-v8a`, `APP_PLATFORM=android-29`; `defaultConfig.ndk
  { abiFilters 'arm64-v8a' }`. Same mechanism Bcore already uses.
- `app/src/main/cpp/Android.mk` + `Application.mk` — build
  `libguestengine.so` from `guestengine/native/` (referenced, not
  copied). Verified locally with the bundled NDK's `ndk-build`:
  arm64 `libguestengine.so` builds and exports
  `Java_top_niunaijun_blackboxa_debug_GuestEngineNative_nativeBootGuest`.
- `app/.../debug/GuestRootfs.kt` (new) — extracts the asset zip to
  `files/guest-rootfs/` on first use (version marker `.version`,
  zip-slip guard, symlinks + exec bits restored, sanity check),
  every step in the existing `DebugLog` (`GUESTROOTFS` events).
- `app/.../debug/GuestEngineNative.kt` — `RealGuestEngine(context)`
  now runs the staged flow: rootfs prepare → probe (15s; non-42
  stops here with the layer named) → init (30s; timeout = "init
  stayed up", the boot signal; init exiting by itself is an error).
  Nothing here runs at app start.
- Settings test entry — `SettingFragment` + `res/xml/setting.xml` +
  `res/values/strings.xml`: a "Test AOSP guest boot (Phase 2)"
  preference that runs the staged flow on a background thread and
  logs every phase + result to the existing debug log (export/clear
  already in Settings). It never runs automatically and never touches
  the Phase 1 guest launch path.

## 7. Verification (host + CI only — no phone yet)

- Host test suite (`guestengine/host-test`, `make test`):
  **86/86 PASS, 0 FAIL** (was 72/72). New: 11 redirect checks
  (`test_rootfs_redirect`: rootfs files served, host paths / missing
  files / relative paths untouched, no redirect before
  `set_rootfs_prefix`) and 3 timeout checks (`test_timeout`: a
  non-exiting static-PIE guest run with a 2s timeout returns -2
  after killing its group).
- Arm64 cross-compile (`guestengine/cross-check.sh`): OK (one
  pre-existing warning in untouched `binder.cpp`).
- ndk-build of `libguestengine.so` (local NDK 29): OK, correct JNI
  export (see §6).
- CI: main "Build OpenPhone" workflow + GuestEngine workflow — see
  commit list below (runs checked after push; do not claim green
  without a completed successful run at the pushed head).

## 8. Honest status — what is proven vs unproven

Proven (host x86_64 + CI): the rootfs zip contents and sizes; the
DT_NEEDED closure; the redirect logic; the timeout kill; the probe
binary's format; the Gradle/ndk-build packaging of
`libguestengine.so` with the right JNI symbol.

Unproven (needs the arm64 phone): everything about the real guest.
In particular: whether the guest linker honors `LD_LIBRARY_PATH`
before init's RUNPATH (if it does not, init loads the host's
bootstrap libc and the probe returns 43 — the probe is the detector
for exactly this); whether init stays up as a non-PID-1, unprivileged
process; whether its mount attempts fail cleanly or kill it; whether
the services it spawns (via `execve`, which is NOT hooked — they run
as host-path binaries under the app UID and should fail fast) cause
restart loops; whether 16 KiB host pages (Android 15+) vs the
guest's 4 KiB pages break segment mapping (see `elf_loader.h`
limits); whether sepolicy loading succeeds. The 30s timeout bounds
the test: if init misbehaves, it is SIGKILLed with its process
group and the app stays usable; force-stop the app if anything
lingers.

## 9. User test steps (arm64 phone, Xiaomi 2412DPC0AG)

1. Download the debug APK from the latest green "Build OpenPhone"
   Actions run (artifact `openphone-debug-apks`) and install it
   (install over the current OpenPhone build; no data loss expected —
   Phase 1 data is untouched by this change).
2. Open OpenPhone → Settings → **"Test AOSP guest boot (Phase 2)"**.
   Tap it once. Wait ~45 seconds (15s probe + 30s init); do not tap
   it again while it runs.
3. In Settings, **"Export / share debug log"** and send the log.
4. What success looks like in the log (in order):
   `GUESTROOTFS ... result=OK ... entries=...` (first run only;
   later runs say `REUSE`),
   `GUESTENGINE ... op=probe result=PASS ...` (exit 42),
   `GUESTENGINE ... op=boot result=OK detail=ERR:RUN:timeout:30
   meaning=guest init stayed up for 30s (boot-to-shell signal)`,
   and the toast "finished: INIT".
5. What failure looks like, and what it means:
   - `probe result=FAIL ... OK:43` — the guest loaded the host libc
     (LD_LIBRARY_PATH did not win) or the property seed is wrong.
   - `probe result=FAIL ... OK:44` — rootfs redirect/open broken.
   - `probe result=ERROR ... ERR:LOADER:...` — the loader could not
     load the probe (interpreter / library not found in the rootfs).
   - `op=boot result=ERROR ... guest init exited by itself` — init
     started but died (exit code in the detail).
   - `ERR:BINDER:...` — the virtual Binder setup failed.
   - `result=NOT_AVAILABLE` — `libguestengine.so` is not in this
     build (build problem, not a guest problem).
   Send the log either way — the failure layer is named in it.

## 10. Next concrete step

User phone test (§9). If the probe passes and init stays up 30s,
M2.3's acceptance is met and the next milestone is M2.4: a writable
guest `/data` overlay + `execve` path handling so init's services
resolve to rootfs binaries, then zygote. If the probe returns 43,
the fix is in the guest linker's library search (e.g. pre-loading
init's DT_NEEDED into the linker's namespace, or a RUNPATH rewrite);
if init exits, the log + logcat (`OpenPhoneGuest` tag) show where.

## Commits (spidy655/OpenPhone, main)

Head after the build fixes: `24922ebc148ab05c6467bbf7b3a453b666eab011`.
Per-file commits (one per `putfile`, all with the message "Phase 2
M2.3: guest rootfs in assets, libguestengine in APK, probe-first boot
test" unless noted):

- Native: `virt_devices.cpp` 881e684, `virt_devices.h` b1d086b,
  `elf_loader.cpp` 5af4b83, `elf_loader.h` 582c5f1,
  `guest_engine_jni.cpp` 3efbd09, `guest_probe.c` 76c2e13
- Host test: `host-test/main.cpp` fddd28f, `host-test/Makefile`
  89d4f35, `host-test/test_guest_sleep.c` e674557
- Rootfs tooling: `guestengine/tools/make-rootfs.sh` e5f1716
- App wiring: `app/src/main/cpp/Android.mk` 939b151,
  `app/src/main/cpp/Application.mk` 7ae3b9e (comment fix baf37e2),
  `app/build.gradle` 612af6a (fixes 522de37, 24922eb),
  `GuestRootfs.kt` b862359, `GuestEngineNative.kt` 60ac11a,
  `SettingFragment.kt` c4d74bb, `setting.xml` 87e8818,
  `strings.xml` f3b8040, `.gitignore` 105b86c
- Rootfs asset: `app/src/main/assets/guest-rootfs.zip.b64` 554e68e
  (blob sha `3fd2ba45a09b00ec606a0b9ea8a3bc3b9b458c5d`, verified
  byte-identical to the local file after push)
- Docs: this file 6e2410c, `PLAN.md` 1400749

Actions (all completed, checked 2026-12-07):

- Build OpenPhone run **47877044219 — SUCCESS** at head 24922eb
  (the APK artifact `openphone-debug-apks` is the one to phone-test).
  Two earlier runs failed on Gradle config errors, both fixed:
  run 47875250778 — `arguments()` is not a method on
  `NdkBuildOptions` in this AGP version (fixed 522de37: settings
  moved to `Application.mk`); run 47876137293 — `ndk abiFilters`
  conflicts with `splits.abi` (fixed 24922eb: abiFilters dropped).
- GuestEngine run **47875118675 — SUCCESS** at head e5f1716:
  `host-test` 86 PASS / 0 FAIL (redirect + timeout sections
  present, `ALL PASS`), `arm64-cross` success. Two intermediate
  runs failed at mid-push heads (fddd28f, 89d4f35 —
  `test_guest_sleep.c` not yet pushed when the Makefile referencing
  it landed); the final state is green.
