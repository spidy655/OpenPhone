#ifndef BLACKBOX_EXECHOOK_H
#define BLACKBOX_EXECHOOK_H

#include "BaseHook.h"
#include <jni.h>

/*
 * OpenPhone: translate exec paths through the IO redirect rules.
 *
 * Without this, a guest app exec'ing an absolute guest path such as
 * /system/xbin/su (how MiXplorer / MT Manager probe for root) hit the
 * real host path, which does not exist, even though File.exists() on
 * the same path was redirected and returned true. Bare "su"/"busybox"
 * are resolved through the /system/xbin/su rule as well, so they work
 * even when the app passes its own PATH without rootbin. When root is
 * OFF for the app the rule points at a non-existent "-fake" sibling,
 * so exec fails exactly like on an unrooted phone.
 */
class ExecHook : public BaseHook {
public:
    static void init(JNIEnv *env);
};

#endif
