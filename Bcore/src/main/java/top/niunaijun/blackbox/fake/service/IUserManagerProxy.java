package top.niunaijun.blackbox.fake.service;

import android.content.Context;

import java.lang.reflect.Method;
import java.util.ArrayList;

import black.android.content.pm.BRUserInfo;
import black.android.os.BRIUserManagerStub;
import black.android.os.BRServiceManager;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.core.GuestRoot;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;


public class IUserManagerProxy extends BinderInvocationStub {
    public IUserManagerProxy() {
        super(BRServiceManager.get().getService(Context.USER_SERVICE));
        setInterfaceDescriptor("android.os.IUserManager");
    }

    @Override
    protected Object getWho() {
        return BRIUserManagerStub.get().asInterface(BRServiceManager.get().getService(Context.USER_SERVICE));
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        replaceSystemService(Context.USER_SERVICE);
    }

    @Override
    public boolean isBadEnv() {
        return isServiceReplaced(Context.USER_SERVICE);
    }

    @ProxyMethod("getApplicationRestrictions")
    public static class GetApplicationRestrictions extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            args[0] = BlackBoxCore.getHostPkg();
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getProfileParent")
    public static class GetProfileParent extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Object blackBox = BRUserInfo.get()._new(BActivityThread.getUserId(), "BlackBox", BRUserInfo.get().FLAG_PRIMARY());
            return blackBox;
        }
    }

    /**
     * The guest user is always unlocked (no lockscreen / direct-boot in
     * the virtual space). Forwarding this to the host made Play Store
     * conclude credential-protected storage was unavailable ("Cannot
     * access credential-protected data from direct boot").
     */
    @ProxyMethod("isUserUnlocked")
    public static class IsUserUnlocked extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logEvent("GMS_PROXY", "user isUserUnlocked intercepted -> true");
            return true;
        }
    }

    @ProxyMethod("isUserUnlockingOrUnlocked")
    public static class IsUserUnlockingOrUnlocked extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logVerbose("GMS_PROXY", "user isUserUnlockingOrUnlocked intercepted -> true");
            return true;
        }
    }

    @ProxyMethod("isUserRunning")
    public static class IsUserRunning extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logVerbose("GMS_PROXY", "user isUserRunning intercepted -> true");
            return true;
        }
    }

    /**
     * Cromite died on this: the host refuses "get application
     * restrictions for other user/app" because the guest package does
     * not belong to the host uid. The guest has no restrictions.
     */
    @ProxyMethod("getApplicationRestrictionsForUser")
    public static class GetApplicationRestrictionsForUser extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            return new android.os.Bundle();
        }
    }

    @ProxyMethod("isUserRunningOrStopping")
    public static class IsUserRunningOrStopping extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            return true;
        }
    }

    @ProxyMethod("getUsers")
    public static class getUsers extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return new ArrayList<>();
        }
    }
}
