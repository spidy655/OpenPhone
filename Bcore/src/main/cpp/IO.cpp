



#include "IO.h"
#include "Log.h"
#include <stdlib.h>
#include <string.h>

jmethodID getAbsolutePathMethodId;

list<IO::RelocateInfo> relocate_rule;

char *replace(const char *str, const char *src, const char *dst) {
    const char *pos = str;
    int count = 0;
    while ((pos = strstr(pos, src))) {
        count++;
        pos += strlen(src);
    }

    size_t result_len = strlen(str) + (strlen(dst) - strlen(src)) * count + 1;
    char *result = (char *) malloc(result_len);
    memset(result, 0, strlen(result));

    const char *left = str;
    const char *right = nullptr;

    while ((right = strstr(left, src))) {
        strncat(result, left, right - left);
        strcat(result, dst);
        right += strlen(src);
        left = right;
    }
    strcat(result, left);
    return result;
}

/* Already-real host paths must never be re-translated. The broad guest
 * rules (/data/app, /data/data, /data/user/0) otherwise capture real
 * host paths — e.g. the native su helper at
 * /data/app/~~.../top.niunaijun.blackbox-.../lib/arm64/libopenphonesu.so
 * or the host's own data dir — and splice the virtual root into them,
 * producing a non-existent mangled path (errno=2 on exec). Translation
 * must be idempotent. */
static bool isAlreadyRealPath(const char *path) {
    if (strstr(path, "/blackbox/")) return true;
    if (strncmp(path, "/data/app/~~", 12) == 0) return true;
    if (strstr(path, "/top.niunaijun.blackbox/")) return true;
    if (strstr(path, "/top.niunaijun.blackbox-")) return true;
    return false;
}

const char *IO::redirectPath(const char *__path) {
    if (__path == nullptr || isAlreadyRealPath(__path)) {
        return __path;
    }
    
    if (strstr(__path, "resource-cache")) {
        ALOGD("Blocking resource-cache path: %s", __path);
        return "/dev/null";
    }
    
    
    if (strstr(__path, "@idmap")) {
        ALOGD("Blocking idmap path: %s", __path);
        return "/dev/null";
    }
    
    
    if (strstr(__path, "systemui") && (strstr(__path, ".frro") || strstr(__path, "-accent-") || strstr(__path, "-dynamic-") || strstr(__path, "-neutral-"))) {
        ALOGD("Blocking systemui problematic path: %s", __path);
        return "/dev/null";
    }
    
    
    if (strstr(__path, "data@resource-cache@")) {
        ALOGD("Blocking data@resource-cache@ pattern: %s", __path);
        return "/dev/null";
    }
    
    
    if (strstr(__path, ".frro")) {
        ALOGD("Blocking .frro file: %s", __path);
        return "/dev/null";
    }
    
    
    if (strstr(__path, "systemui")) {
        ALOGD("Blocking systemui path: %s", __path);
        return "/dev/null";
    }

    /* Prefix-only, longest match, path-boundary aware. The old code
     * replaced EVERY occurrence of the target substring anywhere in
     * the path, which corrupted paths that merely contained a rule
     * target later on (the mangled su path in the 2026-12-12 log). */
    const RelocateInfo *best = nullptr;
    size_t bestLen = 0;
    for (auto &info : relocate_rule) {
        size_t len = strlen(info.targetPath);
        if (len <= bestLen) continue;
        if (strncmp(__path, info.targetPath, len) != 0) continue;
        char next = __path[len];
        if (next != '\0' && next != '/') continue;
        best = &info;
        bestLen = len;
    }
    if (best == nullptr) {
        return __path;
    }
    const char *suffix = __path + bestLen;
    size_t outLen = strlen(best->relocatePath) + strlen(suffix) + 1;
    char *ret = (char *) malloc(outLen);
    snprintf(ret, outLen, "%s%s", best->relocatePath, suffix);
    return ret;
}

jstring IO::redirectPath(JNIEnv *env, jstring path) {




    return BoxCore::redirectPathString(env, path);
}

jobject IO::redirectPath(JNIEnv *env, jobject path) {






    return BoxCore::redirectPathFile(env, path);
}

const char *IO::redirectExecPath(const char *__path) {
    if (__path == nullptr || __path[0] == '\0') {
        return __path;
    }
    /* Already-real host/virtual-root paths stay untouched (idempotent):
     * MiXplorer canonicalises rootbin/su to the native helper under
     * /data/app/~~... and execs that; re-translating it was the bug. */
    if (isAlreadyRealPath(__path)) {
        return __path;
    }
    /* Bare su/busybox resolves directly to the virtual su inside the
     * virtual root, with no second translation pass. */
    if (strcmp(__path, "su") == 0 || strcmp(__path, "busybox") == 0) {
        const char *suPath = getenv("OPENPHONE_SU_PATH");
        if (suPath != nullptr && suPath[0] != '\0') {
            return suPath;
        }
        const char *vroot = getenv("OPENPHONE_VROOT");
        if (vroot != nullptr && vroot[0] != '\0') {
            static thread_local char suBuf[4096];
            snprintf(suBuf, sizeof(suBuf), "%s/rootbin/su", vroot);
            return suBuf;
        }
    }
    const char *lookup = __path;
    const RelocateInfo *best = nullptr;
    size_t bestLen = 0;
    for (auto &info : relocate_rule) {
        size_t len = strlen(info.targetPath);
        if (len <= bestLen) continue;
        if (strncmp(lookup, info.targetPath, len) != 0) continue;
        char next = lookup[len];
        if (next != '\0' && next != '/') continue;
        best = &info;
        bestLen = len;
    }
    if (best == nullptr) {
        return __path;
    }
    const char *suffix = lookup + bestLen;
    /* Static buffer, no malloc: this runs in the forked child of
     * Runtime.exec in a multithreaded guest process, where malloc can
     * deadlock on a lock held by another thread at fork time. Callers
     * must NOT free the result. */
    static thread_local char out[4096];
    if (strlen(best->relocatePath) + strlen(suffix) + 1 > sizeof(out)) {
        return __path;
    }
    snprintf(out, sizeof(out), "%s%s", best->relocatePath, suffix);
    return out;
}

void IO::addRule(const char *targetPath, const char *relocatePath) {
    IO::RelocateInfo info{};
    info.targetPath = targetPath;
    info.relocatePath = relocatePath;
    relocate_rule.push_back(info);
}

void IO::init(JNIEnv *env) {
    jclass tmpFile = env->FindClass("java/io/File");
    getAbsolutePathMethodId = env->GetMethodID(tmpFile, "getAbsolutePath", "()Ljava/lang/String;");
}
