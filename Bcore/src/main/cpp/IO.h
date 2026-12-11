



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
     * OpenPhone: exec-path translation. Unlike redirectPath (substring),
     * this matches rule targets only as a whole path prefix at a '/'
     * boundary, longest rule first, and resolves bare "su"/"busybox"
     * through the /system/xbin/su rule. Returns __path itself when no
     * rule applies, otherwise a malloc'd string the caller frees.
     */
    static const char *redirectExecPath(const char *__path);
};


#endif 
