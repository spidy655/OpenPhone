# OpenPhone

Open-source Android guest environment: run apps inside isolated instances on
your phone, without root, with your data staying on your device.

English UI for now; Persian (RTL) is planned after the engine is proven on a
real phone.

## What it is / is not (MVP honesty)

- **Is:** container app-virtualization based on the Apache-2.0
  NewBlackbox/BlackBox engine. Guest apps run on the host framework with
  isolated data and identity, at near-native speed (no emulation).
- **Is not:** a real Android 10 ROM guest. Guest apps see the host
  Android version. (Direction change 2026-12-12: the Phase 2 AOSP guest
  work in `guestengine/` is kept but deprioritised; the headline features
  are now GMS inside the guest and per-app virtual root, below.)
- Apps that require Play Integrity (banking, some games) will not work
  inside.
- **GMS inside the guest:** Settings -> GMS Manager clones the Google
  services already on your phone into the guest user (nothing is bundled
  or downloaded), or long-press a user there to import your own GApps
  APKs. Sign in with a separate account, not your main one. Play
  Integrity still fails in the virtual environment.
- **Per-app virtual root:** long-press a guest app -> "Root access".
  Off by default for every app; when off, root is completely absent for
  that app (no su/Magisk to detect). When on (e.g. MiXplorer), the app
  gets a working `su` and root-level access inside the guest space only
  (other guest apps' data, installed guest apps, virtual /data). It
  never roots your phone.

## Privacy rules

- No telemetry, no ads, no log upload. The upstream "Send Logs" entry was removed.
- Minimal permissions: 154 of the engine's 249 declared permissions are
  removed; see PERMISSIONS.md for kept vs removed and why.
- Guest data stays local; cloud backup of app data is disabled.
- Guest root is per-app, **off by default**, behind a warning dialog, and
  enforced in the engine (IOCore + GuestRoot): off = su/Magisk paths
  hidden, on = virtual su + virtual /data access, guest space only.

## Build

Requirements: JDK 21, Android SDK platform 35, build-tools 35, NDK 29.0.14206865.

```bash
./gradlew assembleDebug
# APKs: app/build/outputs/apk/debug/OpenPhone_0.1.0_*.apk
```

Or use GitHub Actions: push this repo, run the "Build OpenPhone" workflow,
download the `openphone-debug-apks` artifact.

## M1 phone test (Android 15)

1. Install the arm64-v8a (or universal) debug APK on an Android 15 phone.
2. Open OpenPhone, clone/install one light app into the guest instance.
   Do **not** sign in with your main Google account inside the guest.
3. Check: guest app launches, scrolling smoothness, a small game if possible,
   cold-start time, RAM/battery feel, any crash.
4. Report what worked / crashed, with the guest app name and Android version.

## License

Apache License 2.0. See LICENSE and NOTICE for upstream credits
(NewBlackbox/BlackBox, VirtualApp/VirtualAPK lineage).

## Debug log

OpenPhone records a local, timestamped report of its own work so problems can
be debugged from a user report: app start + device/Android version, engine
ready/errors, guest install/uninstall/launch/clear-data, instance deletion,
permission results, guest-root toggle changes, and crashes (uncaught
exceptions with stack trace).

- Format, one event per line:
  `2026-12-07T00:21:08.123+03:30 [EVENT] key=value key=value`
- Stored only in the app's private files dir (`openphone-debug.log`,
  rotates at 2 MB). Contains event/package/instance names and device model;
  **no account data, no content data**.
- It never leaves the device unless you use Settings → "Export / share
  debug log". Settings also has "Clear debug log".

### UserKernel interface (clean-room stub)

`UserKernelApi` defines the operations a future real AOSP-guest engine
needs (boot/stop, binder, virtual devices, filesystem, input, render
surface). It is our own interface — no third-party proprietary library is
included. Every call is logged as `[USERKERNEL] instance=.. op=.. result=..`
so test reports show exactly what a guest needs and where it fails.
