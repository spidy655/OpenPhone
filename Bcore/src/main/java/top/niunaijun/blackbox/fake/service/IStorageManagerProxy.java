package top.niunaijun.blackbox.fake.service;

import android.os.IInterface;
import android.os.storage.StorageVolume;

import java.lang.reflect.Method;

import black.android.os.BRServiceManager;
import black.android.os.mount.BRIMountServiceStub;
import black.android.os.storage.BRIStorageManagerStub;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.core.GuestRoot;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.compat.BuildCompat;


public class IStorageManagerProxy extends BinderInvocationStub {

    public IStorageManagerProxy() {
        super(BRServiceManager.get().getService("mount"));
    }

    @Override
    protected Object getWho() {
        IInterface mount;
        if (BuildCompat.isOreo()) {
            mount = BRIStorageManagerStub.get().asInterface(BRServiceManager.get().getService("mount"));
        } else {
            mount = BRIMountServiceStub.get().asInterface(BRServiceManager.get().getService("mount"));
        }
        return mount;
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        replaceSystemService("mount");
    }

    @Override
    public boolean isBadEnv() {
        return false;
    }

    @ProxyMethod("getVolumeList")
    public static class GetVolumeList extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (args == null) {
                StorageVolume[] volumeList = BlackBoxCore.getBStorageManager().getVolumeList(BActivityThread.getBUid(), null, 0, BActivityThread.getUserId());
                if (volumeList == null) {
                    return method.invoke(who, args);
                }
                return volumeList;
            }
            try {
                int uid = (int) args[0];
                String packageName = (String) args[1];
                int flags = (int) args[2];
                StorageVolume[] volumeList = BlackBoxCore.getBStorageManager().getVolumeList(uid, packageName, flags, BActivityThread.getUserId());
                if (volumeList == null) {
                    return invokeWithHostUserId(who, method, args);
                }
                return volumeList;
            } catch (Throwable t) {
                return invokeWithHostUserId(who, method, args);
            }
        }
    }

    /**
     * Island/work-profile fix: the first argument is the userId whose volumes
     * are requested, and the guest passes its virtual user (0). The real
     * service rejects a call that asks for another user's volumes
     * (SecurityException, needs INTERACT_ACROSS_USERS), so rewrite it to the
     * host user (see BlackBoxCore.toHostUserId). No-op in the primary profile.
     */
    private static Object invokeWithHostUserId(Object who, Method method, Object[] args) throws Throwable {
        if (args != null && args.length > 0 && args[0] instanceof Integer) {
            args[0] = BlackBoxCore.toHostUserId((Integer) args[0]);
        }
        return method.invoke(who, args);
    }

    @ProxyMethod("mkdirs")
    public static class mkdirs extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return 0;
        }
    }

    /* Direct-boot: guest user always unlocked; log every call. */
    @ProxyMethod("isUserKeyUnlocked")
    public static class IsUserKeyUnlocked extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logVerbose("GMS_PROXY", "storage isUserKeyUnlocked intercepted -> true");
            return true;
        }
    }
    @ProxyMethod("isEncrypted")
    public static class IsEncrypted extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logVerbose("GMS_PROXY", "storage isEncrypted intercepted -> false");
            return false;
        }
    }
}
