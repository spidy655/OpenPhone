// OpenPhone Phase 2 (M2.2) — JNI bridge for the guest engine.
//
// Exposes the ELF loader to the Kotlin GuestEngineNative wrapper.
// Build target: libguestengine.so (NDK, arm64-v8a). This file is NOT
// wired into the Gradle build yet on purpose: the Phase 1 APK must keep
// building unchanged while the guest engine is proven. The CI workflow
// guestengine.yml compiles it standalone with the NDK clang++.
//
//   nativeBootGuest(rootfs, prog, args) -> String
//     "OK:<exit-code>"          guest ran and exited (exit code)
//     "ERR:<phase>:<message>"   loader / binder / run failure
// Phases: LOADER, BINDER, INIT, RUN.
#include <jni.h>

#include <cstdio>
#include <string>
#include <vector>

#ifdef __ANDROID__
#include <android/log.h>
#endif

#include "binder.h"
#include "elf_loader.h"
#include "virt_devices.h"

namespace {

using namespace openphone::guest;

std::string jstring_to_std(JNIEnv* env, jstring s) {
    if (!s) return "";
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string out = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return out;
}

void android_log(int level, const char* msg) {
    // Route loader/binder logs to logcat when built for Android; the
    // host test build defines GUESTENGINE_HOST_TEST and keeps stderr.
#ifdef __ANDROID__
    __android_log_print(level == 0 ? ANDROID_LOG_ERROR : ANDROID_LOG_INFO,
                        "OpenPhoneGuest", "%s", msg);
#else
    std::fprintf(stderr, "[guest %s] %s\n", level == 0 ? "ERROR" : "INFO", msg);
#endif
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_top_niunaijun_blackboxa_debug_GuestEngineNative_nativeBootGuest(
    JNIEnv* env, jclass /*clazz*/, jstring rootfs, jstring prog, jobjectArray args) {
    set_log_fn(android_log);

    std::string rootfs_s = jstring_to_std(env, rootfs);
    std::string prog_s = jstring_to_std(env, prog);
    std::vector<std::string> argv;
    argv.push_back(prog_s);
    if (args) {
        jsize n = env->GetArrayLength(args);
        for (jsize i = 0; i < n; ++i) {
            auto* item = (jstring)env->GetObjectArrayElement(args, i);
            argv.push_back(jstring_to_std(env, item));
            env->DeleteLocalRef(item);
        }
    }
    std::vector<std::string> search_paths = {
        rootfs_s + "/system/lib64",
        rootfs_s + "/system/lib64/bootstrap",
        rootfs_s + "/vendor/lib64",
        rootfs_s,  // also try rootfs-relative interpreter paths
    };
    std::vector<std::string> envp;  // guest env comes from init.rc later

    LoadedProgram loaded = load_program(prog_s, search_paths);
    if (!loaded.ok) {
        std::string err = "ERR:LOADER:" + loaded.error;
        return env->NewStringUTF(err.c_str());
    }
    // BINDER phase: the virtual Binder + ServiceManager must be up
    // before guest init runs (init talks to servicemanager immediately).
    // GuestInterposition owns the three binder domains (binder /
    // hwbinder / vndbinder, each with a router + channel whose server
    // thread runs in this process) and the property store seeded from
    // the guest build.prop. It must stay alive for the whole guest
    // run: every guest process forked below shares the one router
    // through the channel. GOT hooks for images our loader relocated
    // are installed here; images the guest linker maps at runtime are
    // hooked by the run_program_hooked shim inside the child.
    GuestInterposition interposition;
    if (!interposition.init(rootfs_s + "/system/build.prop")) {
        return env->NewStringUTF("ERR:BINDER:virtual binder setup failed");
    }
    {
        Parcel ping;
        Parcel reply;
        int32_t st = interposition.binder_router()->transact(
            BinderRouter::kServiceManagerHandle, 0x5f504e47 /* '_PNG' */, ping, &reply);
        if (st != 0) {
            return env->NewStringUTF("ERR:BINDER:servicemanager ping failed");
        }
    }
    install_interposition_hooks();
    int status = run_program_hooked(loaded, argv, envp);
    if (status < 0) {
        return env->NewStringUTF("ERR:RUN:fork/wait failed");
    }
    char buf[64];
    if (WIFEXITED(status)) {
        std::snprintf(buf, sizeof(buf), "OK:%d", WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        std::snprintf(buf, sizeof(buf), "ERR:RUN:killed by signal %d", WTERMSIG(status));
    } else {
        std::snprintf(buf, sizeof(buf), "ERR:RUN:unknown status %d", status);
    }
    return env->NewStringUTF(buf);
}
