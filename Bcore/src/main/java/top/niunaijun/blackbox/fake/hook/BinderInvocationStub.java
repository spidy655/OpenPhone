package top.niunaijun.blackbox.fake.hook;

import android.os.IBinder;
import android.os.IInterface;
import android.os.Parcel;
import android.os.RemoteException;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.FileDescriptor;
import java.util.Map;

import black.android.os.BRServiceManager;


public abstract class BinderInvocationStub extends ClassInvocationStub implements IBinder {
    private IBinder mBaseBinder;

    public BinderInvocationStub(IBinder baseBinder) {
        mBaseBinder = baseBinder;
    }

    @Override
    protected void onBindMethod() {
    }

    @Nullable
    @Override
    public String getInterfaceDescriptor() throws RemoteException {
        return mBaseBinder.getInterfaceDescriptor();
    }

    @Override
    public boolean pingBinder() {
        return mBaseBinder.pingBinder();
    }

    @Override
    public boolean isBinderAlive() {
        return mBaseBinder.isBinderAlive();
    }

    @Nullable
    @Override
    public IInterface queryLocalInterface(@NonNull String descriptor) {
        return (IInterface) getProxyInvocation();
    }

    @Override
    public void dump(@NonNull FileDescriptor fd, @Nullable String[] args) throws RemoteException {
        mBaseBinder.dump(fd, args);
    }

    @Override
    public void dumpAsync(@NonNull FileDescriptor fd, @Nullable String[] args) throws RemoteException {
        mBaseBinder.dumpAsync(fd, args);
    }

    @Override
    public boolean transact(int code, @NonNull Parcel data, @Nullable Parcel reply, int flags) throws RemoteException {
        return mBaseBinder.transact(code, data, reply, flags);
    }

    @Override
    public void linkToDeath(@NonNull DeathRecipient recipient, int flags) throws RemoteException {
        mBaseBinder.linkToDeath(recipient, flags);
    }

    @Override
    public boolean unlinkToDeath(@NonNull DeathRecipient recipient, int flags) {
        return mBaseBinder.unlinkToDeath(recipient, flags);
    }


    protected void replaceSystemService(String name) {
        Map<String, IBinder> services = BRServiceManager.get().sCache();
        services.put(name, this);
        purgeCachedSystemService(name);
        // Play Store kept crashing on host locale/direct-boot checks
        // despite these proxies, with no log proving installation or
        // interception. Name both, once per process.
        try {
            top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                    "installed service=" + name + " proxy="
                            + getClass().getSimpleName()
                            + " cacheNow=" + (services.get(name) == this));
        } catch (Throwable ignored) {
        }
    }

    /** True when ServiceManager cache no longer holds this proxy
     * (overwritten after install) — HookManager.checkAll() then
     * re-injects. Previously isBadEnv() was hard-coded false and
     * checkAll() was never called, so a lost proxy stayed lost. */
    protected boolean isServiceReplaced(String name) {
        try {
            return BRServiceManager.get().sCache().get(name) != this;
        } catch (Throwable e) {
            return true;
        }
    }

    /**
     * Replacing the ServiceManager cache entry is not enough: if the
     * host process already created the manager object (LocaleManager,
     * UserManager, ...) before guest hooks were installed, ContextImpl
     * caches it holding the REAL binder, and guest calls bypass our
     * proxy entirely — exactly why Play Store still hit the host
     * LocaleManagerService (CHANGE_CONFIGURATION) and direct-boot
     * checks despite ILocaleManagerProxy/IUserManagerProxy. Null the
     * ContextImpl service-cache slot so the next getSystemService()
     * recreates the manager around our binder.
     */
    private static void purgeCachedSystemService(String name) {
        try {
            Class<?> registry = Class.forName("android.app.SystemServiceRegistry");
            java.lang.reflect.Field namesField =
                    registry.getDeclaredField("SYSTEM_SERVICE_NAMES");
            namesField.setAccessible(true);
            Map<?, ?> fetchers = (Map<?, ?>) namesField.get(null);
            Object fetcher = fetchers.get(name);
            if (fetcher == null) return;
            java.lang.reflect.Field indexField =
                    fetcher.getClass().getSuperclass().getDeclaredField("mCacheIndex");
            indexField.setAccessible(true);
            int index = indexField.getInt(fetcher);

            Class<?> activityThread = Class.forName("android.app.ActivityThread");
            Object thread = activityThread.getMethod("currentActivityThread").invoke(null);
            if (thread == null) return;
            java.lang.reflect.Field appField =
                    activityThread.getDeclaredField("mInitialApplication");
            appField.setAccessible(true);
            Object app = appField.get(thread);
            if (app == null) return;
            Object base = ((android.content.ContextWrapper) app).getBaseContext();
            purgeSlot(base, index);
            // Guest package context, when already bound.
            try {
                Object guestBase = top.niunaijun.blackbox.app.BActivityThread
                        .getApplication();
                if (guestBase != null && guestBase != app) {
                    purgeSlot(((android.content.ContextWrapper) guestBase).getBaseContext(), index);
                }
            } catch (Throwable ignored) {
            }
        } catch (Throwable ignored) {
            // Best effort: ServiceManager replacement still applies to
            // managers created from now on.
        }
    }

    private static void purgeSlot(Object contextImpl, int index) {
        try {
            java.lang.reflect.Field cacheField =
                    contextImpl.getClass().getDeclaredField("mServiceCache");
            cacheField.setAccessible(true);
            Object[] cache = (Object[]) cacheField.get(contextImpl);
            if (cache != null && index >= 0 && index < cache.length) {
                cache[index] = null;
            }
        } catch (Throwable ignored) {
        }
    }
}
