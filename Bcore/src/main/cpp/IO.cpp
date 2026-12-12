



#include "IO.h"
#include "Log.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

jmethodID getAbsolutePathMethodId;

/* The libc file hooks call into this file, and the path resolvers here
 * call stat() — which is itself hooked. Without a re-entrancy guard a
 * single open() would recurse until the stack blew up. */
static thread_local int g_redirectDepth = 0;

struct RedirectScope {
    RedirectScope() { g_redirectDepth++; }
    ~RedirectScope() { g_redirectDepth--; }
};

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

/* Guest-presented native lib path -> real extracted lib (see su
 * helper): /data/app/~~<rand>/<pkg>-<rand>/lib/<abi>/<file> maps to
 * <vroot>/data/app/<pkg>/lib/<file> or priv-app equivalent when it
 * exists. Static buffer; callers must not free. */
static const char *resolveGuestLibPath(const char *path) {
    static thread_local char out[4096];
    const char *vroot = getenv("OPENPHONE_VROOT");
    if (!vroot || !vroot[0]) return nullptr;
    const char *prefix = "/data/app/";
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return nullptr;
    const char *p = path + plen;
    if (strncmp(p, "~~", 2) == 0) {
        const char *slash = strchr(p, '/');
        if (!slash) return nullptr;
        p = slash + 1;
    }
    const char *slash = strchr(p, '/');
    if (!slash || slash == p) return nullptr;
    char pkg[256];
    size_t dlen = slash - p;
    if (dlen >= sizeof(pkg)) return nullptr;
    memcpy(pkg, p, dlen);
    pkg[dlen] = '\0';
    char *dash = strchr(pkg, '-'); /* package names contain no '-' */
    if (dash) *dash = '\0';
    if (!pkg[0] || strcmp(pkg, "top.niunaijun.blackbox") == 0) return nullptr;
    const char *q = slash + 1;
    if (strncmp(q, "lib/", 4) != 0) return nullptr;
    q += 4;
    static const char *abis[] = {"arm64/", "arm/", "x86_64/", "x86/", nullptr};
    for (int a = 0; abis[a]; a++)
        if (strncmp(q, abis[a], strlen(abis[a])) == 0) { q += strlen(abis[a]); break; }
    if (!q[0]) return nullptr;
    const char *fmts[] = {"%s/data/app/%s/lib/%s",
                          "%s/data/app/%s/lib/arm64/%s",
                          "%s/system/priv-app/%s/lib/%s",
                          "%s/system/priv-app/%s/lib/arm64/%s", nullptr};
    for (int f = 0; fmts[f]; f++) {
        snprintf(out, sizeof(out), fmts[f], vroot, pkg, q);
        struct stat st;
        if (stat(out, &st) == 0) return out;
    }
    return nullptr;
}

const char *IO::redirectPath(const char *__path) {
    if (g_redirectDepth > 0) {
        return __path;
    }
    RedirectScope scope;
    if (__path == nullptr) {
        return __path;
    }
    if (const char *lib = resolveGuestLibPath(__path)) {
        return lib;
    }
    if (isAlreadyRealPath(__path)) {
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

/* Same rule set, caller-provided buffer: used by the libc file hooks,
 * which must not malloc (they can run in a forked child) and must not
 * hand a malloc'd pointer to callers that cannot free it. */
const char *IO::redirectPathBuf(const char *__path, char *buf, size_t len) {
    if (g_redirectDepth > 0) {
        return __path;
    }
    RedirectScope scope;
    if (__path == nullptr || buf == nullptr || len == 0) {
        return __path;
    }
    if (const char *lib = resolveGuestLibPath(__path)) {
        if (strlen(lib) < len) {
            snprintf(buf, len, "%s", lib);
            return buf;
        }
        return __path;
    }
    if (isAlreadyRealPath(__path)) {
        return __path;
    }
    if (strstr(__path, "resource-cache") || strstr(__path, "@idmap") ||
        strstr(__path, ".frro") || strstr(__path, "systemui") ||
        strstr(__path, "data@resource-cache@")) {
        snprintf(buf, len, "%s", "/dev/null");
        return buf;
    }
    const RelocateInfo *best = nullptr;
    size_t bestLen = 0;
    for (auto &info : relocate_rule) {
        size_t rlen = strlen(info.targetPath);
        if (rlen <= bestLen) continue;
        if (strncmp(__path, info.targetPath, rlen) != 0) continue;
        char next = __path[rlen];
        if (next != '\0' && next != '/') continue;
        best = &info;
        bestLen = rlen;
    }
    if (best == nullptr) {
        return __path;
    }
    const char *suffix = __path + bestLen;
    if (strlen(best->relocatePath) + strlen(suffix) + 1 > len) {
        return __path;
    }
    snprintf(buf, len, "%s%s", best->relocatePath, suffix);
    return buf;
}

/* Root artefacts only: these are the paths native root checkers probe
 * (access/stat/open), and they must answer the same as the Java side. */
static bool isRootArtifactRule(const char *target) {
    return strstr(target, "/su") != nullptr
        || strstr(target, "magisk") != nullptr
        || strstr(target, "Magisk") != nullptr
        || strstr(target, "/data/adb") != nullptr
        || strstr(target, "Superuser") != nullptr
        || strstr(target, "supersu") != nullptr;
}

static bool isProcSnapshotPath(const char *path) {
    size_t len = strlen(path);
    if (len >= 4 && strcmp(path + len - 4, "maps") == 0) return true;
    if (len >= 6 && strcmp(path + len - 6, "status") == 0) return true;
    return false;
}

const char *IO::redirectPathBufNarrow(const char *__path, char *buf, size_t len) {
    if (__path == nullptr || buf == nullptr || len == 0) {
        return __path;
    }
    if (g_redirectDepth > 0) {
        return __path;
    }
    RedirectScope scope;

    if (const char *lib = resolveGuestLibPath(__path)) {
        if (strlen(lib) < len) {
            snprintf(buf, len, "%s", lib);
            return buf;
        }
        return __path;
    }
    if (isAlreadyRealPath(__path)) {
        return __path;
    }

    const RelocateInfo *best = nullptr;
    size_t bestLen = 0;
    for (auto &info : relocate_rule) {
        size_t rlen = strlen(info.targetPath);
        if (rlen <= bestLen) continue;
        if (strncmp(__path, info.targetPath, rlen) != 0) continue;
        char next = __path[rlen];
        if (next != '\0' && next != '/') continue;
        best = &info;
        bestLen = rlen;
    }
    if (best == nullptr) {
        return __path;
    }
    bool procSnapshot = isProcSnapshotPath(__path)
            && strncmp(best->targetPath, "/proc/", 6) == 0;
    if (!procSnapshot && !isRootArtifactRule(best->targetPath)) {
        return __path;
    }
    const char *suffix = __path + bestLen;
    if (strlen(best->relocatePath) + strlen(suffix) + 1 > len) {
        return __path;
    }
    snprintf(buf, len, "%s%s", best->relocatePath, suffix);
    return buf;
}

void IO::clearRules() {
    for (auto &info : relocate_rule) {
        free((void *) info.targetPath);
        free((void *) info.relocatePath);
    }
    relocate_rule.clear();
}

jstring IO::redirectPath(JNIEnv *env, jstring path) {




    return BoxCore::redirectPathString(env, path);
}

jobject IO::redirectPath(JNIEnv *env, jobject path) {






    return BoxCore::redirectPathFile(env, path);
}

const char *IO::redirectExecPath(const char *__path) {
    if (g_redirectDepth > 0) {
        return __path;
    }
    RedirectScope scope;
    if (__path == nullptr || __path[0] == '\0') {
        return __path;
    }
    /* Already-real host/virtual-root paths stay untouched (idempotent):
     * MiXplorer canonicalises rootbin/su to the native helper under
     * /data/app/~~... and execs that; re-translating it was the bug. */
    if (const char *lib = resolveGuestLibPath(__path)) {
        return lib;
    }
    if (isAlreadyRealPath(__path)) {
        return __path;
    }
    /* Bare su/busybox resolves directly to the virtual su inside the
     * virtual root, with no second translation pass. With guest root
     * OFF it must NOT resolve at all — otherwise root-off apps exec
     * the host's real su (or the stale virtual su) and see a
     * half-rooted environment. */
    if (strcmp(__path, "su") == 0 || strcmp(__path, "busybox") == 0) {
        const char *rootState = getenv("OPENPHONE_GUEST_ROOT");
        if (rootState == nullptr || strcmp(rootState, "1") != 0) {
            static thread_local char fakeBuf[64];
            snprintf(fakeBuf, sizeof(fakeBuf), "%s", "/system/xbin/su-fake");
            return fakeBuf;
        }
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
    if (targetPath == nullptr || relocatePath == nullptr) {
        return;
    }
    /* Re-adding a target REPLACES the old rule. The Java side used to
     * drop repeats, so a second bind in the same process (root toggled
     * on after the process was first started root-off) silently kept
     * the stale "-fake" mapping and root never appeared. */
    for (auto it = relocate_rule.begin(); it != relocate_rule.end();) {
        if (strcmp(it->targetPath, targetPath) == 0) {
            free((void *) it->targetPath);
            free((void *) it->relocatePath);
            it = relocate_rule.erase(it);
        } else {
            ++it;
        }
    }
    IO::RelocateInfo info{};
    info.targetPath = strdup(targetPath);
    info.relocatePath = strdup(relocatePath);
    relocate_rule.push_back(info);
}

void IO::init(JNIEnv *env) {
    jclass tmpFile = env->FindClass("java/io/File");
    getAbsolutePathMethodId = env->GetMethodID(tmpFile, "getAbsolutePath", "()Ljava/lang/String;");
}
