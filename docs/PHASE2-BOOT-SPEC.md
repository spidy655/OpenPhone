# Phase 2 — Guest boot sequence spec (design only, 2026-12-07)

Clean-room design. No VPhoneGaGa code/ROM/library, no GrapheneOS
image/code, no mod/Gold APK. Nothing here boots a guest yet.

## Guest image

- AOSP tag `android-10.0.0_r41` (QQ3A.200805.001, SDK 29), product
  `aosp_cf_arm64_phone` (Cuttlefish arm64). Verified live via
  `git ls-remote` on 2026-12-07 (manifest 066a31cd…, cuttlefish
  6b5392f7…). System image is the source of guest userspace binaries
  and config; its crosvm kernel/bootloader are NOT used.

## Boot phases (GuestEngine.BootPhase)

1. `LOADER` — ELF loader maps guest linker + `init` binary; guest
   rootfs mounted (read-only system shared, per-instance data overlay).
2. `BINDER` — user-space Binder up: virtual /dev/binder (socketpair
   + parcel router), virtual servicemanager registers core services.
3. `INIT` — guest `init` runs; mounts virtual devices
   (/dev/input, /dev/graphics via virgl, ashmem via memfd), starts
   ueventd/logd/servicemanager.
4. `ZYGOTE` — guest zygote64 starts; preloads framework classes.
5. `SYSTEM_SERVER` — ActivityManager, WindowManager, PackageManager
   (guest-only) register on the virtual Binder.
6. `LAUNCHER` — Launcher3 starts on the host-provided Surface;
   input injection wired (touch/key -> guest /dev/input).
7. `READY` — guest accepts app install/launch via GuestEngine API.

Failure at any phase -> stopInstance, log phase + last error, guest
data preserved for inspection, host untouched.

## Wiring to existing code

- `UserKernelApi` (stub, already in app) is the low-level op log:
  boot/stop, binderTransact, deviceRequest, fsRequest, injectInput,
  renderSurface.
- `GuestEngine` (new skeleton, `GuestEngine.kt`) is the phase
  state machine on top of it. Both are stubs: every call logs
  `GUESTENGINE ... result=NOT_IMPLEMENTED` and does nothing.

## Budgets (targets, not measured)

- Guest RAM 1–1.5 GB; per-instance storage = shared ~1.1 GB system
  + 512 MB data to start. Host kernel shared; no root; no flashing.
