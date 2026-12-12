



#include "IO.h"
#include "Log.h"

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

const char *IO::redirectPath(const char *__path) {
    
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

    list<IO::RelocateInfo>::iterator iterator;
    for (iterator = relocate_rule.begin(); iterator != relocate_rule.end(); ++iterator) {
        IO::RelocateInfo info = *iterator;
        if (strstr(__path, info.targetPath) && !strstr(__path, "/blackbox/")) {
            char *ret = replace(__path, info.targetPath, info.relocatePath);
            
            return ret;
        }
    }
    return __path;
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
    /* Already-real paths inside the virtual root stay untouched. */
    if (strstr(__path, "/blackbox/")) {
        return __path;
    }
    const char *lookup = __path;
    if (strcmp(__path, "su") == 0 || strcmp(__path, "busybox") == 0) {
        lookup = "/system/xbin/su";
    }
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
