# Phase 2 — AOSP 10 guest system image (GSI) sourcing

Date: 2026-12-07. Clean-room only: no GrapheneOS/VPhoneGaGa/mod code or images.
Nothing here is faked: every claim below was checked on this VM or against
the live AOSP source. If a number changes, the doc was updated at that time;
see "Status log" at the end.

## TL;DR

- **A real, bootable Android 10 arm64 guest `system.img` now exists on disk**
  (official Google GSI, see §3). It is build **QP1A.190711.020** (Sept 2019),
  NOT the r41 tag (QQ3A.200805.001, Aug 2020) the design pins — the tag
  differs by one year of security patches, the Android version (10 / SDK 29)
  and architecture (arm64-v8a) are the same.
- **Correct build target for the user-space guest is `gsi_arm64-userdebug`**
  (§1), not `aosp_cf_arm64_phone`. The r41 source sync for that build is
  still running (§2); the build itself is likely infeasible on this VM
  (7.7 GB RAM vs 16 GB recommended, §4).
- **No r41 `system.img` exists yet.** The GSI above is the image to use for
  loader bring-up now; the r41 build is a nice-to-have for exact-tag parity.

## 1. Target verification (which lunch target is correct)

Checked live against tag `android-10.0.0_r41` (manifest commit
`066a31cd81a4e44acdf9876f2df0beec2f4c5a84`, cuttlefish
`6b5392f721da788a395d2f63921f7cf9a21aa995` — same commits the BOOT-SPEC
recorded). Method: `git clone --depth 1 --filter=blob:none --sparse
--branch android-10.0.0_r41` of `device/google/cuttlefish` and
`platform/build`, then read the product makefiles.

| Target | Defined in (r41) | What it builds |
|---|---|---|
| `aosp_cf_arm64_phone` | `device/google/cuttlefish/AndroidProducts.mk` → `vsoc_arm64/phone/device.mk`; lunch `aosp_cf_arm64_phone-userdebug` exists | Cuttlefish phone: system.img + vendor.img + product.img, with Cuttlefish-specific services/HALs (vsock, crosvm) wired into init |
| `aosp_arm64` | `build/make/target/product/aosp_arm64.mk` | Its own header: "The system image of aosp_arm64-userdebug is a GSI" — inherits `core_64_bit` + `gsi_common`, plus an emulator (goldfish) vendor |
| `gsi_arm64` | `build/make/target/product/gsi_arm64.mk` | Pure GSI: inherits only `core_64_bit` + `gsi_common`, **no vendor at all**. `PRODUCT_NAME := gsi_arm64`, `PRODUCT_MODEL := GSI on ARM64` |

**Verdict: `gsi_arm64-userdebug` is the correct target for this guest.**
Why: the guest has no kernel, no crosvm, no vendor HALs — the loader runs
guest `init` in user space with a virtual Binder/ashmem. What matters is a
self-contained generic system whose `init.rc` starts no device-specific
services. That is exactly what the GSI is (Google's own docs:
"GSIs are built from the system images of emulator products" and
"To build a GSI, set up the Android source tree … and choose a GSI build
target"). Cuttlefish's system.img would additionally drag in Cuttlefish
services that can never run here, and its only advantage (vsock transport)
is irrelevant without a kernel. `aosp_arm64-userdebug` is an acceptable
second choice — its system.img *is* a GSI — but it also builds an emulator
vendor.img we do not need. The build command, once source is present, is:

```
source build/envsetup.sh && lunch gsi_arm64-userdebug && make systemimage -j2
```

(`systemimage` only — a full `make` also builds vendor/product/boot images
we cannot use.)

Correction to M2.2/BOOT-SPEC: the design doc says the loader needs
"`<rootfs>/system/lib64/bootstrap/linker64`". The real layout (verified
in the GSI image, §3) is different: guest `init`'s ELF interpreter is
**`/system/bin/bootstrap/linker64`** (static-PIE), and
`/system/lib64/bootstrap/` holds only the bootstrap *libraries*
(`libc.so`, `libdl.so`, `libm.so`). The loader must resolve the interpreter
at `/system/bin/bootstrap/linker64`, not under `lib64/bootstrap/`.

## 2. AOSP r41 source sync (in progress)

Environment (checked 2026-12-07, this VM):
- Disk: 150 GB volume, **142 GB free** at start (`/dev/mapper/rv`).
- RAM: **7.7 GiB total**, only ~0.4–0.6 GiB available at sync start
  (7.2–7.3 GiB in use by other work); 1.0 GiB swap. 4 CPUs.
- Network: `android.googlesource.com` 200 (0.67 s),
  `source.android.com` 200 (1.2 s). `repo` was NOT installed; installed
  the official launcher from
  `https://storage.googleapis.com/git-repo-downloads/repo`
  to `~/bin/repo` (launcher 2.71, self-upgraded to 2.74 on first run).
- `git` 2.43.0, Python 3.12.3, OpenJDK 21 on host (the AOSP 10 build uses
  its own in-tree prebuilt JDK 9, so host JDK 21 is not a blocker).

Commands run (all under `~/workspace/openphone/aosp/`):

```
mkdir -p ~/workspace/openphone/aosp
repo init -u https://android.googlesource.com/platform/manifest \
     -b android-10.0.0_r41 --depth=1
# -> OK in 7.6 s, .repo 21 MB

repo sync -c --no-tags -j4          # background, log: aosp/sync.log
```

Manifest at this tag lists **756 projects**. `--depth=1` (shallow) was
chosen deliberately: a full-history sync is ~100 GB+ of git objects
alone and cannot fit next to a build on 142 GB free. A shallow checkout
is sufficient to build — the build needs files, not history.

Progress (sync started 2026-12-07 15:16:55 UTC = 18:46:55 Tehran):

| Time (UTC) | `aosp/` size | Notes |
|---|---|---|
| 15:18 | 1.0 GB | fetching |
| 15:23 | 1.7 GB | |
| 15:25 | 1.9 GB | |
| 15:27 | 2.2 GB | |
| 15:29 | 3.3 GB | |
| 15:29 | 4.9 GB | 12 projects checked out so far; 0 errors in sync.log |
| 15:32 | 5.4 GB | 36 projects checked out (`.repo` 2.8 GB + working tree ~2.6 GB); 0 errors; sync still running |
| 15:34 | 5.9 GB | 40 projects checked out; 0 errors; sync still running |

Observed rate ≈ 5–6 MB/s average (fluctuates 1–6 MB/s between fetch and
checkout phases). Total size of a depth-1 AOSP 10 checkout is
not published; a conservative estimate is 30–60 GB, i.e. **~2–3 h of
syncing at this rate**. Status when this doc was last edited: still
running, no errors.

The `aosp/` directory is excluded from the app repo via
`~/workspace/openphone/.gitignore` (`aosp/` entry added 2026-12-07).
No multi-GB image is vendored into git.

## 3. Prebuilt official GSI — VERIFIED, on disk (the real image)

The previous finding (M2.2) was that the emulator system-image downloads
(`dl.google.com/android/repository/sys-img2-1.xml`, `sys-img2-2.xml`,
guessed `sys-img-arm64-v8a-29_r12.zip`) all 404. Re-checked 2026-12-07:
`sys-img2-1.xml` still **404**. But the GSI release ZIPs on the same
host are a different path and **do exist**:

- URL (verbatim):
  `https://dl.google.com/developers/android/qt/images/gsi/aosp_arm64-QP1A.190771.020-5800535.zip`
- HEAD check 2026-12-07: **HTTP 200**, `Content-Length: 598217597`,
  `Content-Type: application/zip`, `Accept-Ranges: bytes`.
- Found via the GSI download pages (source.android.com/docs/core/tests/vts/gsi
  and developer.android.com/topic/generic-system-image, both of which point
  at dl.google.com / ci.android.com for prebuilt GSIs) and a web search
  result (cyanogenmods.org GSI download page) listing the same URL.
- This is the official Google-hosted, GMS-free AOSP 10 arm64 GSI. No
  third-party mirror, no mod, no phhusson/Lineage image was used.

Download: 16 parallel range parts (user's standing preference), script
`aosp/gsi/download.sh`, 15:21:28–15:26:33 UTC (~5 min). One reassembly
bug found and fixed on the spot: `cat part-*` concatenates in
lexicographic order (`part-10` before `part-2`), producing a corrupt zip;
reassembled in numeric order (`for i in $(seq 0 15)`) and re-verified.
Part files were deleted after verification.

Verification (all read-only, no mount — `debugfs` on the raw ext4):

```
Archive: aosp_arm64-QP1A.190771.020-5800535.zip
  system.img   1,502,318,592 bytes   2019-08-30 05:50
  vbmeta.img         4,096 bytes   2019-08-30 05:50
  unzip -t: No errors detected in compressed data.

system.img: raw (unsparsed) ext4, magic 0xEF53 at offset 1080.
  /system/build.prop (read via debugfs):
    ro.build.id=QP1A.190711.020
    ro.build.version.release=10
    ro.build.version.sdk=29
    ro.product.cpu.abi=arm64-v8a
    ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi
  NOTE: build.prop says QP1A.190711.020 while the zip filename says
  QP1A.190771.020 — one digit differs. The image's own build.prop is
  ground truth; 190711.020 is the known Sept-2019 GSI build. Either way
  it is Android 10.0.0, Sept 2019 patch level, not r41 (Aug 2020).

  Root listing: system-as-root layout — /init (symlink -> /system/bin/init),
  init.rc, init.zygote64_32.rc, init.zygote32_64.rc, /system, /vendor, /product.
  /system/bin/init: 726,000 bytes, ELF 64-bit LSB shared object, ARM aarch64,
    dynamically linked, interpreter /system/bin/bootstrap/linker64.
  /system/bin/bootstrap/linker64: 1,594,288 bytes, ELF 64-bit LSB shared object,
    ARM aarch64, STATIC-PIE linked, not stripped.
  /system/bin/bootstrap/: linker, linker64, linker_asan (->), linker_asan64 (->).
  /system/lib64/bootstrap/: libc.so (1,230,784), libdl.so, libm.so.
```

Files on disk:

| Path | Size |
|---|---|
| `~/workspace/openphone/aosp/gsi/aosp_arm64-QP1A.190771.020-5800535.zip` | 598,217,597 B |
| `~/workspace/openphone/aosp/gsi/system.img` | 1,502,318,592 B |
| `~/workspace/openphone/aosp/gsi/vbmeta.img` | 4,096 B |
| `~/workspace/openphone/aosp/gsi/download.sh` (+ `download.log`) | script/log |

**Does a real bootable guest image exist? YES** — this `system.img` is a
genuine Google-built AOSP 10 arm64 system image (ext4, system-as-root).
"Bootable" means it is a complete Android 10 system; it has NOT been
booted under the OpenPhone loader yet — that is the next milestone
(syscall interposition + loader run, owned by the parallel workstream),
not a claim made here. `vbmeta.img` is included but irrelevant for a
user-space guest (no bootloader/verified boot).

## 4. Build feasibility on this VM (honest blocker assessment)

Google's documented requirements for a full AOSP build: ~250 GB free
disk, 16 GB RAM recommended. This VM: **142 GB free, 7.7 GB RAM total**
(~0.5 GB available at sync start), 4 CPUs.

- **Disk:** a depth-1 source tree (est. 30–60 GB) + `out/` for
  `make systemimage` (est. 40–80 GB for a GSI system image build) =
  roughly 70–140 GB. That is at or over the 142 GB available, before
  counting the 2.0 GB GSI already on disk and the ~8 GB already used.
  Marginal at best; a full `make` (all images) definitely does not fit.
- **RAM:** 7.7 GB total vs 16 GB recommended. AOSP 10 can build on 8 GB
  with `-j1`/`-j2` and swap, but large links (ART, framework) are the
  classic OOM killers with only 1 GB swap. Expect very slow progress
  and a real risk of OOM-killed link steps.
- **Time:** sync ~2–3 h at the observed rate; a `gsi_arm64` systemimage
  build on 4 CPUs is a further multi-hour job (typically 4–8+ h for a
  first build, longer with `-j2` and swapping).

Conclusion: attempting the r41 `systemimage` build on this VM is
possible to *try* once the sync finishes, but it is not a reliable plan
— disk is the hard wall, RAM the soft one. The GSI in §3 removes the
urgency: loader bring-up can proceed against a real Android 10 image
today, and the r41 build can be done on a bigger machine (or left
undone — see §5).

## 5. Next concrete step

1. **Use the §3 GSI `system.img` for loader bring-up now.** Extract the
   guest rootfs the loader needs from it (mount/extract read-only;
   `debugfs -R "rdump / …"` or `simg2img`+mount where available) and run
   guest `init` under the ELF loader once syscall interposition lands.
   Remember the interpreter path is `/system/bin/bootstrap/linker64`.
2. **Let the r41 `repo sync` finish** (background, `aosp/sync.log`),
   then verify the tree with `source build/envsetup.sh && lunch
   gsi_arm64-userdebug` (config check only, no build). If — and only if —
   ≥ ~90 GB is still free after the sync, attempt
   `make systemimage -j2` in the background and watch for OOM/disk
   failures; do not block loader work on it.
3. **If exact r41 parity is ever required**, build on a bigger machine
   (≥16 GB RAM, ≥250 GB free) or a cloud builder, from the same tag
   `android-10.0.0_r41` with target `gsi_arm64-userdebug`. Do not chase
   other prebuilt downloads: the emulator `sys-img` path is confirmed
   404, and the only other live official source is the GSI path in §3
   (or ci.android.com builds of the `android10-gsi` branch —
   `https://ci.android.com/builds/branches/aosp-android10-gsi/grid`,
   linked from developer.android.com/topic/generic-system-image — the
   grid page itself is JS-rendered and was not readable via text fetch
   on 2026-12-07, so no build ID from it is claimed here; those builds
   are newer than r41 and not the pinned tag).

## Status log

- 2026-12-07 15:16 UTC — `repo init` OK (7.6 s); `repo sync -c --no-tags -j4`
  started (pid 3779), log `aosp/sync.log`.
- 2026-12-07 15:21–15:26 UTC — official GSI zip downloaded (16 parts),
  reassembled in numeric order, `unzip -t` clean.
- 2026-12-07 ~15:28 UTC — `system.img` verified: ext4, Android 10,
  SDK 29, arm64-v8a, QP1A.190711.020; `init` + `bootstrap/linker64`
  ELF-checked (AArch64; linker static-PIE).
- 2026-12-07 ~15:29 UTC — sync at 4.9 GB, 12 projects checked out,
  0 errors; still running. This doc written with sync in progress and
  will be updated when it finishes.
- 2026-12-07 15:34 UTC — sync at 5.9 GB, 40/756 projects checked out,
  0 errors, still running in background (`repo sync -c --no-tags -j4`,
  log `aosp/sync.log`). Average rate ~5.5 MB/s since start; at that
  rate a 30–60 GB depth-1 checkout needs ~2–3 h more. Doc updated;
  sync left running for a follow-up check — do not re-run `repo sync`
  from scratch, just poll `aosp/sync.log` / `du -sh aosp`.
