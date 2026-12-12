#ifndef VIRTUALM_JAVAEXITHOOK_H
#define VIRTUALM_JAVAEXITHOOK_H

#include <jni.h>

class JavaExitHook {
public:
    static void init(JNIEnv *env);
};

#endif
