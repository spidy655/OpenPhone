#!/bin/bash
# OpenPhone Phase 2 (M2.2) — cross-compile check for the target.
# Compiles the guestengine native sources for arm64-android (API 29,
# the AOSP 10 guest level) with the NDK clang++ from the local toolchain
# (or $ANDROID_NDK_HOME), proving the same code that the host test
# exercises also builds for the real target. No Gradle, no device.
set -euo pipefail
NDK="${ANDROID_NDK_HOME:-$HOME/workspace/openphone/toolchain/sdk/ndk/29.0.14206865}"
CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang++"
SYSROOT="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
if [ ! -x "$CLANG" ]; then
  echo "NDK clang++ not found at $CLANG (set ANDROID_NDK_HOME)"; exit 1
fi
cd "$(dirname "$0")"
"$CLANG" --sysroot="$SYSROOT" -std=c++17 -Wall -Wextra -fPIC -shared \
  -o /tmp/libguestengine-arm64.so \
  native/elf_loader.cpp native/binder.cpp native/virt_devices.cpp native/vfs.cpp native/syscall_trap.cpp native/trampoline.S native/guest_engine_jni.cpp \
  -llog -ldl -pthread
echo "arm64 libguestengine.so built OK: $(stat -c%s /tmp/libguestengine-arm64.so) bytes"
file /tmp/libguestengine-arm64.so || true
# Also prove the loader/binder/interposition objects compile without JNI (pure core).
"$CLANG" --sysroot="$SYSROOT" -std=c++17 -Wall -Wextra -c \
  native/elf_loader.cpp -o /tmp/elf_loader-arm64.o
"$CLANG" --sysroot="$SYSROOT" -std=c++17 -Wall -Wextra -c \
  native/binder.cpp -o /tmp/binder-arm64.o
"$CLANG" --sysroot="$SYSROOT" -std=c++17 -Wall -Wextra -c \
  native/virt_devices.cpp -o /tmp/virt_devices-arm64.o
"$CLANG" --sysroot="$SYSROOT" -std=c++17 -Wall -Wextra -c \
  native/vfs.cpp -o /tmp/vfs-arm64.o
"$CLANG" --sysroot="$SYSROOT" -std=c++17 -Wall -Wextra -c \
  native/syscall_trap.cpp -o /tmp/syscall_trap-arm64.o
echo "arm64 core objects built OK"
# M2.4: the guest-side binaries must also compile for the target —
# the probe (dynamic PIE, guest libc) and the custom guest-mode init.
CLANG_C="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
"$CLANG_C" --sysroot="$SYSROOT" -O2 -o /tmp/guestprobe-arm64 native/guest_probe.c
"$CLANG_C" --sysroot="$SYSROOT" -O2 -o /tmp/guest-init-arm64 native/guest_init.c
echo "arm64 guest probe + guest init built OK"
file /tmp/guestprobe-arm64 /tmp/guest-init-arm64 || true
