# OpenPhone Phase 2 (M2.3) — ndk-build file for libguestengine.so.
#
# Builds the clean-room guest engine (ELF loader + user-space Binder
# stub + syscall interposition + JNI bridge) from guestengine/native/
# into the APK. Same mechanism Bcore already uses (ndkBuild). The
# sources live outside app/src/main/cpp on purpose: they are also
# built standalone by guestengine.yml (host test + arm64 cross-check),
# so this file only references them, it does not copy them.
LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := guestengine
LOCAL_SRC_FILES := \
    ../../../../guestengine/native/elf_loader.cpp \
    ../../../../guestengine/native/binder.cpp \
    ../../../../guestengine/native/virt_devices.cpp \
    ../../../../guestengine/native/vfs.cpp \
    ../../../../guestengine/native/syscall_trap.cpp \
    ../../../../guestengine/native/trampoline.S \
    ../../../../guestengine/native/guest_engine_jni.cpp
LOCAL_CPPFLAGS := -std=c++17 -Wall -Wextra
LOCAL_LDLIBS := -llog -ldl
include $(BUILD_SHARED_LIBRARY)

# OpenPhone per-app virtual root: native su helper. A PIE executable
# with a .so filename so AGP packages it as a jniLib and Android
# extracts it into nativeLibraryDir — the one place an app may exec
# its own binaries from on modern Android (app-data exec is blocked
# by W^X/SELinux). GuestRoot symlinks rootbin/su to it.
include $(CLEAR_VARS)
LOCAL_MODULE := openphonesu
LOCAL_MODULE_FILENAME := libopenphonesu.so
LOCAL_SRC_FILES := openphone_su.c
LOCAL_CFLAGS := -O2 -Wall
include $(BUILD_EXECUTABLE)
