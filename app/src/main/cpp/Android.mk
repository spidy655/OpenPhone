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

