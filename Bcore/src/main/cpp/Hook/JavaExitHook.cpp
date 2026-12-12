/*
 * OpenPhone: forensics for guest processes that kill themselves.
 *
 * Phone log 2026-12-12: GMS opened the account picker and then logged
 * "Shutting down VM" + "Sending signal. PID: ... SIG: 9" without any
 * Java crash. System.exit()/Runtime.exit() go through the native
 * java.lang.Shutdown.halt0, and android.os.Process.killProcess goes
 * through killProcessQuiet — neither was intercepted, so the log never
 * said WHO ended the process.
 *
 * These hooks record the Java stack trace of the caller before letting
 * the original run. Logging only: the original behaviour is unchanged.
 */

#include "JavaExitHook.h"
#include "JniHook/JniHook.h"
#include "Log.h"
#include <string>
#include <cstdio>

HOOK_JNI(void, halt0, JNIEnv *env, jclass clazz, jint status);

HOOK_JNI(void, killProcessQuiet, JNIEnv *env, jclass clazz, jint pid);

static void log_java_stack(JNIEnv *env, const char *what, jint arg) {
    if (env == nullptr) return;
    std::string msg;
    char head[128];
    snprintf(head, sizeof(head), "%s arg=%d stack=", what, (int) arg);
    msg += head;

    jclass guestRoot = env->FindClass("top/niunaijun/blackbox/core/GuestRoot");
    if (guestRoot == nullptr) {
        env->ExceptionClear();
        return;
    }
    jmethodID logEvent = env->GetStaticMethodID(guestRoot, "logEvent",
                                                "(Ljava/lang/String;Ljava/lang/String;)V");
    if (logEvent == nullptr) {
        env->ExceptionClear();
        return;
    }

    jclass threadCls = env->FindClass("java/lang/Thread");
    jclass steCls = env->FindClass("java/lang/StackTraceElement");
    if (threadCls == nullptr || steCls == nullptr) {
        env->ExceptionClear();
        env->CallStaticVoidMethod(guestRoot, logEvent,
                                  env->NewStringUTF("GUEST_EXIT"),
                                  env->NewStringUTF(msg.c_str()));
        env->ExceptionClear();
        return;
    }
    jmethodID currentThread = env->GetStaticMethodID(threadCls, "currentThread",
                                                    "()Ljava/lang/Thread;");
    jmethodID getStackTrace = env->GetMethodID(threadCls, "getStackTrace",
                                              "()[Ljava/lang/StackTraceElement;");
    jmethodID steToString = env->GetMethodID(steCls, "toString", "()Ljava/lang/String;");
    if (currentThread == nullptr || getStackTrace == nullptr || steToString == nullptr) {
        env->ExceptionClear();
        return;
    }

    jobject thread = env->CallStaticObjectMethod(threadCls, currentThread);
    jobjectArray frames = (jobjectArray) env->CallObjectMethod(thread, getStackTrace);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        frames = nullptr;
    }
    if (frames != nullptr) {
        jsize n = env->GetArrayLength(frames);
        for (jsize i = 0; i < n && i < 24; i++) {
            jobject frame = env->GetObjectArrayElement(frames, i);
            if (frame == nullptr) continue;
            jstring text = (jstring) env->CallObjectMethod(frame, steToString);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                continue;
            }
            if (text == nullptr) continue;
            const char *utf = env->GetStringUTFChars(text, nullptr);
            if (utf != nullptr) {
                msg += " | ";
                msg += utf;
                env->ReleaseStringUTFChars(text, utf);
            }
        }
    }

    env->CallStaticVoidMethod(guestRoot, logEvent,
                              env->NewStringUTF("GUEST_EXIT"),
                              env->NewStringUTF(msg.c_str()));
    if (env->ExceptionCheck()) env->ExceptionClear();
}

void new_halt0(JNIEnv *env, jclass clazz, jint status) {
    log_java_stack(env, "Shutdown.halt0", status);
    if (orig_halt0) orig_halt0(env, clazz, status);
}

void new_killProcessQuiet(JNIEnv *env, jclass clazz, jint pid) {
    log_java_stack(env, "Process.killProcessQuiet", pid);
    if (orig_killProcessQuiet) orig_killProcessQuiet(env, clazz, pid);
}

void JavaExitHook::init(JNIEnv *env) {
    try {
        JniHook::HookJniFun(env, "java/lang/Shutdown", "halt0", "(I)V",
                            (void *) new_halt0, (void **) &orig_halt0, true);
    } catch (...) {
        ALOGD("JavaExitHook: failed to hook Shutdown.halt0");
    }
    try {
        JniHook::HookJniFun(env, "android/os/Process", "killProcessQuiet", "(I)V",
                            (void *) new_killProcessQuiet,
                            (void **) &orig_killProcessQuiet, true);
    } catch (...) {
        ALOGD("JavaExitHook: failed to hook Process.killProcessQuiet");
    }
}
