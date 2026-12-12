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


public abstract class BinderInvocationStub extends ClassInvocationStub {
    private IBinder mBaseBinder;
    private String mDescriptorOverride;
    /** Key services logged individually; the rest are summarised in
     * one line by HookManager (40 "installed" lines made the exported
     * log unreadable, 2026-12-12). */
    private static final java.util.Set<String> KEY_SERVICES =
            new java.util.HashSet<>(java.util.Arrays.asList(
                    "locale", "user", "role", "account", "package"));
    static final java.util.List<String> sInstalledServices =
            java.util.Collections.synchronizedList(new java.util.ArrayList<>());

    public BinderInvocationStub(IBinder baseBinder) {
        mBaseBinder = baseBinder;
    }

    @Override
    protected void onBindMethod() {
    }

    @Nullable
    @Override
    public String getInterfaceDescriptor() {
        if (mDescriptorOverride != null) return mDescriptorOverride;
        return baseInterfaceDescriptor();
    }

    /** Pin the AIDL descriptor this binder answers to. Required for
     * any genuine Stub$Proxy path: the proxy writes its DESCRIPTOR
     * token into every parcel and transact() enforceInterface()s it,
     * so the descriptor must be the interface's own, never whatever
     * the base binder happens to report (run 48917544758: base
     * descriptor mismatch -> "Binder invocation to an incorrect
     * interface" -> getApplicationInfo null -> every guest app died
     * in handleBindApplication). Equivalent of Binder.attachInterface
     * for this IBinder implementation. */
    protected final void setInterfaceDescriptor(String descriptor) {
        mDescriptorOverride = descriptor;
        // Real Binder now: also attach so INTERFACE_TRANSACTION and
        // native binder identity report the same descriptor.
        try { attachInterface(null, descriptor); } catch (Throwable ignored) { }
    }

    protected final String baseInterfaceDescriptor() {
        try {
            return mBaseBinder != null ? mBaseBinder.getInterfaceDescriptor() : null;
        } catch (Throwable e) {
            return "error:" + e;
        }
    }

    /**
     * Fallback base when Stub.asInterface() cannot be obtained (locale
     * and role proxies silently never installed on Android 16: getWho()
     * returned null, injectHook() returned, no log line at all — Play
     * Store kept hitting the host LocaleManagerService). Build a
     * dynamic proxy implementing the hidden interface directly; hooked
     * methods are answered by our MethodHooks, unhooked ones return
     * type defaults and are logged verbose so gaps are visible.
     */
    protected Object fallbackInterface(String ifaceName, String descriptor) {
        try {
            Class<?> iface = Class.forName(ifaceName, false,
                    BinderInvocationStub.class.getClassLoader());
            mDescriptorOverride = descriptor;
            final String proxyName = getClass().getSimpleName();
            return java.lang.reflect.Proxy.newProxyInstance(
                    iface.getClassLoader(), new Class<?>[]{iface},
                    (proxy, method, args) -> {
                        if ("asBinder".equals(method.getName())) return this;
                        try {
                            top.niunaijun.blackbox.core.GuestRoot.logVerbose(
                                    "GMS_PROXY", proxyName + " unhooked "
                                            + method.getName() + " -> default");
                        } catch (Throwable ignored) {
                        }
                        Class<?> rt = method.getReturnType();
                        if (rt == boolean.class) return false;
                        if (rt == int.class || rt == long.class
                                || rt == short.class || rt == byte.class) return 0;
                        if (rt == float.class || rt == double.class) return 0.0;
                        if (java.util.List.class.isAssignableFrom(rt))
                            return new java.util.ArrayList<>();
                        return null;
                    });
        } catch (Throwable e) {
            try {
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "fallbackInterface FAILED proxy="
                                + getClass().getSimpleName() + " iface="
                                + ifaceName + " error=" + e);
            } catch (Throwable ignored) {
            }
            return null;
        }
    }

    @Override
    public boolean pingBinder() {
        return mBaseBinder == null || mBaseBinder.pingBinder();
    }

    @Override
    public boolean isBinderAlive() {
        return mBaseBinder == null || mBaseBinder.isBinderAlive();
    }

    /** When false, Stub.asInterface() must build a genuine
     * Stub$Proxy around this binder instead of returning our dynamic
     * proxy. MT Manager's libmtprotect JNI_OnLoad calls
     * IPackageManager.getApplicationInfo via JNI CallObjectMethod and
     * ART aborts (return-type mismatch) on the dynamic-proxy receiver;
     * a real Stub$Proxy passes. Such proxies intercept in transact(). */
    protected boolean exposeLocalInterface() {
        return true;
    }

    @Nullable
    @Override
    public IInterface queryLocalInterface(@NonNull String descriptor) {
        if (!exposeLocalInterface()) return null;
        // AIDL contract: only answer for our own descriptor when one
        // is pinned; otherwise Stub.asInterface() of another
        // interface could receive this proxy.
        if (mDescriptorOverride != null
                && !mDescriptorOverride.equals(descriptor)) return null;
        return (IInterface) getProxyInvocation();
    }

    @Override
    public void dump(@NonNull FileDescriptor fd, @Nullable String[] args) throws RemoteException {
        if (mBaseBinder != null) mBaseBinder.dump(fd, args);
    }

    @Override
    public void dumpAsync(@NonNull FileDescriptor fd, @Nullable String[] args) throws RemoteException {
        if (mBaseBinder != null) mBaseBinder.dumpAsync(fd, args);
    }

    /** Binder.transact() is final and dispatches here. Default:
     * delegate the parcel to the host service binder. Subclasses
     * that intercept (IPackageManagerProxy) override onTransact. */
    @Override
    protected boolean onTransact(int code, @NonNull Parcel data,
                                 @Nullable Parcel reply, int flags)
            throws RemoteException {
        return transactBase(code, data, reply, flags);
    }

    protected final boolean transactBase(int code, Parcel data,
                                         Parcel reply, int flags)
            throws RemoteException {
        return mBaseBinder != null && mBaseBinder.transact(code, data, reply, flags);
    }

    @Override
    public void linkToDeath(@NonNull DeathRecipient recipient, int flags) throws RemoteException {
        if (mBaseBinder != null) mBaseBinder.linkToDeath(recipient, flags);
    }

    @Override
    public boolean unlinkToDeath(@NonNull DeathRecipient recipient, int flags) {
        return mBaseBinder == null || mBaseBinder.unlinkToDeath(recipient, flags);
    }


    protected void replaceSystemService(String name) {
        Map<String, IBinder> services = BRServiceManager.get().sCache();
        services.put(name, this);
        purgeCachedSystemService(name);
        // Play Store kept crashing on host locale/direct-boot checks
        // despite these proxies, with no log proving installation or
        // interception. Name both, once per process.
        sInstalledServices.add(name);
        if (KEY_SERVICES.contains(name)) {
            try {
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "installed service=" + name + " proxy="
                                + getClass().getSimpleName()
                                + " descriptor=" + getInterfaceDescriptor()
                                + " baseDescriptor=" + baseInterfaceDescriptor()
                                + " cacheNow=" + (services.get(name) == this));
            } catch (Throwable ignored) {
            }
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
            java.lang.reflect.Field indexField = null;
            for (Class<?> c = fetcher.getClass(); c != null && indexField == null;
                    c = c.getSuperclass()) {
                try { indexField = c.getDeclaredField("mCacheIndex"); }
                catch (NoSuchFieldException ignored) { }
            }
            if (indexField == null) {
                try {
                    top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                            "purge service=" + name + " no mCacheIndex fetcher="
                                    + fetcher.getClass().getName());
                } catch (Throwable ignored) { }
                return;
            }
            indexField.setAccessible(true);
            int index = indexField.getInt(fetcher);
            try {
                top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                        "purge service=" + name + " cacheIndex=" + index);
            } catch (Throwable ignored) { }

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
