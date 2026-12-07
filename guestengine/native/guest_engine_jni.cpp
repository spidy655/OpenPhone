// OpenPhone Phase 2 (M2.2) — JNI bridge for the guest engine.
//
// Exposes the ELF loader to the Kotlin GuestEngineNative wrapper.
// Build target: libguestengine.so (NDK, arm64-v8a). This file is NOT
// wired into the Gradle build yet on purpose: the Phase 1 APK must keep
// building unchanged while the guest engine is proven. The CI workflow
// guestengine.yml compiles it standalone with the NDK clang++.
//
//   nativeBootGuest(rootfs, prog, args, timeoutSeconds) -> String
//     "OK:<exit-code>"          guest ran and exited (exit code)
//     "ERR:<phase>:<message>"   loader / binder / run failure
//     "ERR:RUN:timeout:<secs>"  guest still running after <secs>s
//                               (killed); for init this means it
//                               stayed up — the boot signal, not a crash
// Phases: LOADER, BINDER, INIT, RUN.
//
// Guest-library resolution needs two layers (M2.3), because there is
// no chroot in an unprivileged app:
//   * LD_LIBRARY_PATH=<rootfs>/system/lib64:<rootfs>/system/lib64/bootstrap
//     in the child's env: the guest linker loads init's DT_NEEDED
//     before the GOT hooks exist, so this is what steers it to the
//     rootfs copies instead of the host's /system/lib64.
//   * The rootfs path redirect (virt_devices): every absolute
//     guest-system path opened after the shim runs (/init.rc,
//     /system/build.prop, ...) is served from the rootfs.
#include <jni.h>

#include <cstdio>
#include <string>
#include <vector>

#include <unistd.h>

#ifdef __ANDROID__
#include <android/log.h>
#endif

#include "binder.h"
#include "elf_loader.h"
#include "syscall_trap.h"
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
    JNIEnv* env, jclass /*clazz*/, jstring rootfs, jstring prog, jobjectArray args,
    jint timeout_seconds) {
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
    // Guest environment (M2.3): point the guest linker at the rootfs
    // libraries and tell bionic where the guest system tree lives.
    // ANDROID_DATA is intentionally NOT set: the property area is
    // virtualized (memfd + __system_property_* hooks), and a guest
    // /data overlay is M2.4 work.
    std::vector<std::string> envp = {
        "LD_LIBRARY_PATH=" + rootfs_s + "/system/lib64:" + rootfs_s +
            "/system/lib64/bootstrap",
        "ANDROID_ROOT=" + rootfs_s + "/system",
    };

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
    // M2.3: redirect absolute guest-system paths to the rootfs (see
    // virt_devices.h). Must be set before the guest is forked.
    interposition.set_rootfs(rootfs_s);
    {
        Parcel ping;
        Parcel reply;
        int32_t st = interposition.binder_router()->transact(
            BinderRouter::kServiceManagerHandle, 0x5f504e47 /* '_PNG' */, ping, &reply);
        if (st != 0) {
            return env->NewStringUTF("ERR:BINDER:servicemanager ping failed");
        }
    }
    // M2.3 SIGSYS fix: the guest child inherits the host app's
    // seccomp filter; blocked syscalls arrive as a catchable SIGSYS
    // and the trap handler emulates them. It appends one line per
    // trapped call to this file, which is read back below so the
    // phone's debug log names the exact syscall. Fresh per run.
    const std::string trap_log = rootfs_s + "/syscall-trap.log";
    ::unlink(trap_log.c_str());
    set_syscall_trap_log_path(trap_log);

    install_interposition_hooks();
    int status = run_program_hooked(loaded, argv, envp, (int)timeout_seconds);
    // Trap summary for the debug log: last lines of the per-run trap
    // log, newlines flattened (the Kotlin side logs the whole result
    // string as one DebugLog line). Capped so a looping guest cannot
    // blow up the result string.
    std::string trap_summary;
    {
        FILE* f = std::fopen(trap_log.c_str(), "r");
        if (f) {
            char buf[4096];
            size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
            std::fclose(f);
            if (n > 0) {
                buf[n] = '\0';
                std::string text(buf, n);
                for (char& c : text) {
                    if (c == '\n' || c == '\r') c = ';';
                }
                trap_summary = " [traps: " + text + "]";
            } else {
                // Log exists but empty: the handler never wrote to it.
                trap_summary = " [traps: no-log]";
            }
        } else {
            // No log file at all: the trap handler never ran in the
            // child (old build, or install failed). The 2026-12-08
            // phone test had no [traps: ...] suffix at all, which is
            // the signature of this case — the result must say so
            // explicitly instead of silently omitting the field.
            trap_summary = " [traps: no-log]";
        }
    }
    if (status == -2) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "ERR:RUN:timeout:%d",
                      (int)timeout_seconds);
        return env->NewStringUTF((std::string(buf) + trap_summary).c_str());
    }
    if (status < 0) {
        return env->NewStringUTF(
            ("ERR:RUN:fork/wait failed" + trap_summary).c_str());
    }
    char buf[64];
    if (WIFEXITED(status)) {
        std::snprintf(buf, sizeof(buf), "OK:%d", WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        std::snprintf(buf, sizeof(buf), "ERR:RUN:killed by signal %d", WTERMSIG(status));
    } else {
        std::snprintf(buf, sizeof(buf), "ERR:RUN:unknown status %d", status);
    }
    return env->NewStringUTF((std::string(buf) + trap_summary).c_str());
}
