



#ifndef VIRTUALM_IO_H
#define VIRTUALM_IO_H

#include <jni.h>

#include <list>
#include <iostream>
#include "BoxCore.h"

using namespace std;

class IO {
public:
    static void init(JNIEnv *env);

    struct RelocateInfo {
        const char *targetPath;
        const char *relocatePath;
    };

    static void addRule(const char *targetPath, const char *relocatePath);

    static jstring redirectPath(JNIEnv *env, jstring path);

    static jobject redirectPath(JNIEnv *env, jobject path);

    static const char *redirectPath(const char *__path);

    /*
     * Same translation as redirectPath(const char*), but the result is
     * written into the caller's buffer (no malloc, safe inside libc
     * hooks and forked children). Returns __path itself when no rule
     * applies, otherwise buf. Never returns a pointer the caller has
     * to free.
     */
    static const char *redirectPathBuf(const char *__path, char *buf, size_t len);

    /*
     * Conservative translation for the libc hooks. Applying the full
     * guest rule set to EVERY native open/stat broke guest start-up
     * (ART and the classloader touch host paths constantly). Only these
     * are translated here:
     *   - guest-presented native lib paths (resolveGuestLibPath)
     *   - su / Magisk / /data/adb root artefacts (so native root probes
     *     agree with the Java side)
     *   - /proc/self/{maps,status} snapshots
     * Everything else is passed through untouched.
     */
    static const char *redirectPathBufNarrow(const char *__path, char *buf, size_t len);

    /* Drop every rule (new guest bind in the same process). */
    static void clearRules();

    /*
     * OpenPhone: exec-path translation. Unlike redirectPath (substring),
     * this matches rule targets only as a whole path prefix at a '/'
     * boundary, longest rule first, and resolves bare "su"/"busybox"
     * through the /system/xbin/su rule. Returns __path itself when no
     * rule applies, otherwise a malloc'd string the caller frees.
     */
    static const char *redirectExecPath(const char *__path);
};


#endif 
