package top.niunaijun.blackbox.fake.service;

import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.util.Log;

import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import black.android.app.BRActivityThread;
import black.android.app.BRContextImpl;
import black.android.app.ContextImpl;
import black.android.content.pm.BRPackageManager;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.core.env.AppSystemEnv;
import top.niunaijun.blackbox.fake.FakeCore;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.fake.service.base.PkgMethodProxy;
import top.niunaijun.blackbox.fake.service.base.ValueMethodProxy;
import top.niunaijun.blackbox.utils.MethodParameterUtils;
import top.niunaijun.blackbox.utils.Reflector;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.BuildCompat;
import top.niunaijun.blackbox.utils.compat.ParceledListSliceCompat;


public class IPackageManagerProxy extends BinderInvocationStub {
    public static final String TAG = "PackageManagerStub";

    /** IPackageManager$Stub.DESCRIPTOR: token the genuine Stub$Proxy
     * writes into every parcel. Pinned, never delegated to the base
     * binder (see BinderInvocationStub.setInterfaceDescriptor). */
    static final String DESCRIPTOR = "android.content.pm.IPackageManager";

    public IPackageManagerProxy() {
        super(BRActivityThread.get().sPackageManager().asBinder());
        setInterfaceDescriptor(DESCRIPTOR);
    }

    @Override
    protected Object getWho() {
        return BRActivityThread.get().sPackageManager();
    }

    /**
     * MT Manager (libmtprotect JNI_OnLoad) calls
     * IPackageManager.getApplicationInfo(String,long,int) through JNI
     * CallObjectMethod; ART aborts on our dynamic-proxy receiver
     * ("return type of CallObjectMethod does not match ...", proven
     * 2026-12-12 verbose log, black screen + abort loop). So guests
     * must receive a genuine android.content.pm.IPackageManager$Stub$Proxy
     * whose mRemote binder is us: queryLocalInterface() returns null
     * (exposeLocalInterface=false), Stub.asInterface(this) builds the
     * real Stub$Proxy, and hooked methods are intercepted in
     * transact() below. Unhooked methods delegate to the host binder,
     * exactly as the dynamic proxy did.
     */
    @Override
    protected boolean exposeLocalInterface() {
        return false;
    }

    private Object genuineProxy() {
        try {
            Object pm = Reflector.on("android.content.pm.IPackageManager$Stub")
                    .call("asInterface", this);
            top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                    "package genuineProxy class="
                            + (pm == null ? "null" : pm.getClass().getName())
                            + " descriptor=" + getInterfaceDescriptor()
                            + " baseDescriptor=" + baseInterfaceDescriptor()
                            + " queryLocalInterface="
                            + queryLocalInterface(DESCRIPTOR));
            return pm;
        } catch (Throwable e) {
            top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                    "package genuineProxy FAILED error=" + e);
            return null;
        }
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        replaceSystemService("package");
        Object genuine = genuineProxy();
        Object exposed = genuine != null ? genuine : proxyInvocation;
        BRActivityThread.get()._set_sPackageManager(exposed);
        Object systemContext = BRActivityThread.get(BlackBoxCore.mainThread()).getSystemContext();
        BRContextImpl.get(systemContext).getPackageManager();
        PackageManager packageManager = BRContextImpl.get(systemContext).mPackageManager();
        if (packageManager != null) {
            BRPackageManager.get().disableApplicationInfoCache();
            try {
                Reflector.on("android.app.ApplicationPackageManager")
                        .field("mPM")
                        .set(packageManager, exposed);
            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }

    // ---- transact interception for hooked methods ----
    private static volatile java.util.Map<Integer, Method> sTxMethods;

    private static java.util.Map<Integer, Method> txMethods() {
        java.util.Map<Integer, Method> map = sTxMethods;
        if (map != null) return map;
        map = new java.util.HashMap<>();
        try {
            Class<?> stub = Class.forName("android.content.pm.IPackageManager$Stub");
            Class<?> iface = Class.forName("android.content.pm.IPackageManager");
            for (java.lang.reflect.Field f : stub.getDeclaredFields()) {
                if (!f.getName().startsWith("TRANSACTION_")) continue;
                String name = f.getName().substring("TRANSACTION_".length());
                f.setAccessible(true);
                int code = f.getInt(null);
                Method best = null;
                for (Method m : iface.getDeclaredMethods()) {
                    if (m.getName().equals(name)
                            && (best == null
                                || m.getParameterTypes().length > best.getParameterTypes().length)) {
                        best = m;
                    }
                }
                if (best != null) map.put(code, best);
            }
        } catch (Throwable e) {
            top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                    "package txMethods FAILED error=" + e);
        }
        sTxMethods = map;
        return map;
    }

    @Override
    protected boolean onTransact(int code, @androidx.annotation.NonNull android.os.Parcel data,
                            @androidx.annotation.Nullable android.os.Parcel reply, int flags)
            throws android.os.RemoteException {
        Method method = txMethods().get(code);
        if (method == null || !hasMethodHook(method.getName())) {
            // Unhooked transactions are delegated to the host binder.
            // Our IBinder is local, so nobody rewinds the parcel for
            // us: without resetting data/reply the host reads past the
            // end (or the caller's Stub$Proxy reads a stale reply) and
            // guest apps get garbage from every unhooked PM call.
            data.setDataPosition(0);
            if (method != null) {
                // MethodHook.isEnable() is false outside guest processes, so
                // the host app's own PM calls also land here. Without this
                // flag the log is unreadable and hides real guest gaps.
                top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                        "package transact UNHOOKED->host " + method.getName()
                                + " guest=" + BlackBoxCore.get().isBlackProcess()
                                + " hooks=" + hookCount());
            }
            boolean ok = transactBase(code, data, reply, flags);
            if (reply != null) reply.setDataPosition(0);
            return ok;
        }
        Object[] args = null;
        try {
            // Emulate the binder driver. Stub$Proxy writes the token
            // and args and calls transact() with data positioned at
            // the END of the parcel; a real BinderProxy/Binder resets
            // the position before onTransact reads. Our IBinder is
            // called directly in-process, so nobody reset it:
            // enforceInterface read past the end (token=null) and the
            // first String arg (pkg) read null -> getApplicationInfo
            // null -> handleBindApplication NPE, black screen for
            // every guest app (run 48922908937).
            int entryPos = data.dataPosition();
            int entrySize = data.dataSize();
            data.setDataPosition(0);
            if (isBindCritical(method.getName())) {
                top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                        "package transact " + method.getName()
                                + " entryPos=" + entryPos
                                + " dataSize=" + entrySize);
            }
            try {
                data.enforceInterface(DESCRIPTOR);
            } catch (SecurityException se) {
                // Never let a token mismatch turn into a null
                // ApplicationInfo (that NPE'd handleBindApplication
                // for every guest app, run 48917544758). Re-parse
                // the writeInterfaceToken header manually, log the
                // actual token, and continue with the hook.
                String token = readInterfaceTokenManually(data);
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "package transact " + method.getName()
                                + " token mismatch token=" + token
                                + " expected=" + DESCRIPTOR
                                + " descriptor=" + getInterfaceDescriptor()
                                + " baseDescriptor=" + baseInterfaceDescriptor()
                                + " continuing with hook");
            }
            args = decodeArgs(method, data);
            if (isBindCritical(method.getName()) && args.length > 0
                    && !(args[0] instanceof String)) {
                // Bind-time call for our own package must never reach
                // the hook (or handleBindApplication) as null.
                String guestPkg = BActivityThread.getAppPackageName();
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "package transact " + method.getName()
                                + " pkg null, substituting guestPkg=" + guestPkg);
                args[0] = guestPkg;
            }
            Object result = invokeHooked(method, args);
            if (result == null && isBindCritical(method.getName())
                    && args.length > 0 && args[0] instanceof String) {
                result = bindCriticalFallback(method.getName(), (String) args[0]);
            }
            if ("getApplicationInfo".equals(method.getName())) {
                top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                        "package getApplicationInfo pkg=" + args[0]
                                + " result=" + (result == null ? "null"
                                        : result.getClass().getName()));
            }
            if (reply != null) {
                reply.writeNoException();
                encodeResult(method, result, reply);
                // Stub$Proxy reads the reply from position 0; the
                // binder driver normally resets it. Without this the
                // caller reads past the end and gets null even when
                // the hook returned a real result.
                reply.setDataPosition(0);
            }
            return true;
        } catch (Throwable e) {
            top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                    "package transact " + method.getName() + " FAILED error=" + e);
            // Bind-critical calls must not silently return null:
            // guest ApplicationInfo/PackageInfo first, then delegate
            // the original parcel to the host binder.
            if (isBindCritical(method.getName()) && args != null
                    && args.length > 0) {
                String pkg = args[0] instanceof String
                        ? (String) args[0] : BActivityThread.getAppPackageName();
                Object fallback = bindCriticalFallback(method.getName(), pkg);
                if (fallback != null && reply != null) {
                    reply.setDataPosition(0);
                    reply.setDataSize(0);
                    reply.writeNoException();
                    encodeResult(method, fallback, reply);
                    reply.setDataPosition(0);
                    return true;
                }
            }
            if (isBindCritical(method.getName())) {
                try {
                    data.setDataPosition(0);
                    if (reply != null) {
                        reply.setDataPosition(0);
                        reply.setDataSize(0);
                    }
                    top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                            "package transact " + method.getName()
                                    + " delegating to host binder");
                    boolean ok = transactBase(code, data, reply, flags);
                    if (reply != null) reply.setDataPosition(0);
                    return ok;
                } catch (Throwable delegateError) {
                    top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                            "package transact " + method.getName()
                                    + " host delegate FAILED error=" + delegateError);
                }
            }
            if (reply != null) {
                reply.setDataPosition(0);
                reply.setDataSize(0);
                reply.writeNoException();
                try {
                    encodeResult(method, null, reply);
                } catch (Throwable ignored) {
                }
                reply.setDataPosition(0);
            }
            return true;
        }
    }

    private static boolean isBindCritical(String name) {
        return "getApplicationInfo".equals(name) || "getPackageInfo".equals(name);
    }

    /** Guest info straight from BPackageManager, bypassing the hook;
     * only for the current guest package or a package the guest PM
     * actually knows, so host-app hiding is unchanged. */
    private Object bindCriticalFallback(String name, String pkg) {
        try {
            Object result = "getApplicationInfo".equals(name)
                    ? BlackBoxCore.getBPackageManager()
                            .getApplicationInfo(pkg, 0, BlackBoxCore.getUserId())
                    : BlackBoxCore.getBPackageManager()
                            .getPackageInfo(pkg, 0, BlackBoxCore.getUserId());
            top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                    "package transact " + name + " fallback pkg=" + pkg
                            + " guestPkg=" + BActivityThread.getAppPackageName()
                            + " result=" + (result == null ? "null"
                                    : result.getClass().getName()));
            if (result instanceof ApplicationInfo
                    && ((ApplicationInfo) result).metaData == null) {
                ((ApplicationInfo) result).metaData = new android.os.Bundle();
            }
            if (result instanceof PackageInfo
                    && ((PackageInfo) result).applicationInfo != null
                    && ((PackageInfo) result).applicationInfo.metaData == null) {
                ((PackageInfo) result).applicationInfo.metaData = new android.os.Bundle();
            }
            return result;
        } catch (Throwable e) {
            top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                    "package transact " + name + " fallback FAILED pkg=" + pkg
                            + " error=" + e);
            return null;
        }
    }

    /** writeInterfaceToken header: strict-mode int, work-source int,
     * descriptor string (older releases: strict-mode int + string).
     * Try the current layout, then the older one; leave the parcel
     * positioned at the first argument on success. */
    private static String readInterfaceTokenManually(android.os.Parcel data) {
        for (int headerInts = 2; headerInts >= 1; headerInts--) {
            try {
                data.setDataPosition(0);
                for (int i = 0; i < headerInts; i++) data.readInt();
                String token = readString16(data);
                if (token != null && token.contains(".")) return token;
            } catch (Throwable ignored) {
            }
        }
        // Unknown token, but assume the current 2-int header so the
        // parcel still lands on the first argument, not the header.
        try {
            data.setDataPosition(0);
            data.readInt();
            data.readInt();
            readString16(data);
        } catch (Throwable ignored) {
            data.setDataPosition(0);
        }
        return null;
    }


    // Parcel String16 methods are hidden API (absent from compile
    // stubs) but AIDL Stub$Proxy uses writeString16/writeString16Array
    // for String/String[] args, so call them reflectively.
    private static java.lang.reflect.Method parcelMethod(String name, Class<?>... sig) {
        try {
            java.lang.reflect.Method m = android.os.Parcel.class.getDeclaredMethod(name, sig);
            m.setAccessible(true);
            return m;
        } catch (Throwable e) {
            return null;
        }
    }

    private static String readString16(android.os.Parcel data) {
        try {
            java.lang.reflect.Method m = parcelMethod("readString16");
            if (m != null) return (String) m.invoke(data);
        } catch (Throwable ignored) {
        }
        return data.readString();
    }

    private static String[] createString16Array(android.os.Parcel data) {
        try {
            java.lang.reflect.Method m = parcelMethod("createString16Array");
            if (m != null) return (String[]) m.invoke(data);
        } catch (Throwable ignored) {
        }
        return data.createStringArray();
    }

    private static void writeString16(android.os.Parcel reply, String value) {
        try {
            java.lang.reflect.Method m = parcelMethod("writeString16", String.class);
            if (m != null) { m.invoke(reply, value); return; }
        } catch (Throwable ignored) {
        }
        reply.writeString(value);
    }

    private static void writeString16Array(android.os.Parcel reply, String[] value) {
        try {
            java.lang.reflect.Method m = parcelMethod("writeString16Array", String[].class);
            if (m != null) { m.invoke(reply, (Object) value); return; }
        } catch (Throwable ignored) {
        }
        reply.writeStringArray(value);
    }

    private static Object[] decodeArgs(Method method, android.os.Parcel data) {
        Class<?>[] types = method.getParameterTypes();
        Object[] args = new Object[types.length];
        for (int i = 0; i < types.length; i++) {
            Class<?> t = types[i];
            if (t == String.class) args[i] = readString16(data);
            else if (t == int.class || t == Integer.class) args[i] = data.readInt();
            else if (t == long.class || t == Long.class) args[i] = data.readLong();
            else if (t == boolean.class || t == Boolean.class) args[i] = data.readInt() != 0;
            else if (t == String[].class) args[i] = createString16Array(data);
            else if (android.os.IBinder.class.isAssignableFrom(t)) {
                android.os.IBinder b = data.readStrongBinder();
                args[i] = b;
            } else if (android.os.Parcelable.class.isAssignableFrom(t)) {
                try {
                    java.lang.reflect.Field creator = t.getField("CREATOR");
                    args[i] = data.readTypedObject(
                            (android.os.Parcelable.Creator<?>) creator.get(null));
                } catch (Throwable e) {
                    args[i] = null;
                }
            } else {
                args[i] = null;
            }
        }
        return args;
    }

    private static void encodeResult(Method method, Object result,
                                     android.os.Parcel reply) {
        Class<?> rt = method.getReturnType();
        if (rt == void.class) return;
        if (rt == int.class || rt == Integer.class) {
            reply.writeInt(result instanceof Number ? ((Number) result).intValue() : 0);
        } else if (rt == long.class || rt == Long.class) {
            reply.writeLong(result instanceof Number ? ((Number) result).longValue() : 0L);
        } else if (rt == boolean.class || rt == Boolean.class) {
            reply.writeInt(Boolean.TRUE.equals(result) ? 1 : 0);
        } else if (rt == String.class) {
            writeString16(reply, (String) result);
        } else if (rt == String[].class) {
            writeString16Array(reply, (String[]) result);
        } else if (result instanceof java.util.List) {
            reply.writeTypedObject(
                    (android.os.Parcelable) ParceledListSliceCompat.create((java.util.List) result), 0);
        } else if (result instanceof android.os.Parcelable) {
            reply.writeTypedObject((android.os.Parcelable) result, 0);
        } else {
            reply.writeTypedObject((android.os.Parcelable) null, 0);
        }
    }

    @Override
    public boolean isBadEnv() {
        // Kept false: re-injecting the package proxy whenever the
        // ServiceManager cache no longer holds this instance caused a
        // second proxy generation during guest start-up.
        return false;
    }

    @Override
    protected void onBindMethod() {
        super.onBindMethod();
        addMethodHook(new ValueMethodProxy("addOnPermissionsChangeListener", 0));
        addMethodHook(new ValueMethodProxy("removeOnPermissionsChangeListener", 0));
        addMethodHook(new SimpleAudioPermissionHook());
        addMethodHook(new CheckSelfPermission());
        addMethodHook(new ShouldShowRequestPermissionRationale());
        addMethodHook(new RequestPermissions());
        addMethodHook(new DisableIconLoading());
        addMethodHook(new SetSplashScreenTheme());
        addMethodHook(new XiaomiSecurityBypass());
    }

    @ProxyMethod("resolveIntent")
    public static class ResolveIntent extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Intent intent = (Intent) args[0];
            String resolvedType = (String) args[1];
            int flags = MethodParameterUtils.toInt(args[2]);
            ResolveInfo resolveInfo = BlackBoxCore.getBPackageManager().resolveIntent(intent, resolvedType, flags, BlackBoxCore.getUserId());
            if (resolveInfo != null) {
                return resolveInfo;
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("resolveService")
    public static class ResolveService extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Intent intent = (Intent) args[0];
            String resolvedType = (String) args[1];
            int flags = MethodParameterUtils.toInt(args[2]);
            ResolveInfo resolveInfo = BlackBoxCore.getBPackageManager().resolveService(intent, flags, resolvedType, BlackBoxCore.getUserId());
            if (resolveInfo != null) {
                return resolveInfo;
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("queryIntentServices")
    public static class QueryIntentServices extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Intent intent = (Intent) args[0];
            String resolvedType = (String) args[1];
            int flags = MethodParameterUtils.toInt(args[2]);
            try {
                java.util.List<ResolveInfo> list = BlackBoxCore.getBPackageManager()
                        .queryIntentServices(intent, flags, resolvedType, BlackBoxCore.getUserId());
                if (list != null && !list.isEmpty()) {
                    return ParceledListSliceCompat.create(list);
                }
            } catch (Throwable t) {
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "package queryIntentServices FAILED " + t);
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("queryIntentActivities")
    public static class QueryIntentActivities extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Intent intent = (Intent) args[0];
            String resolvedType = (String) args[1];
            int flags = MethodParameterUtils.toInt(args[2]);
            try {
                java.util.List<ResolveInfo> list = BlackBoxCore.getBPackageManager()
                        .queryIntentActivities(intent, flags, resolvedType, BlackBoxCore.getUserId());
                if (list != null && !list.isEmpty()) {
                    return ParceledListSliceCompat.create(list);
                }
            } catch (Throwable t) {
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "package queryIntentActivities FAILED " + t);
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("resolveActivity")
    public static class ResolveActivity extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Intent intent = (Intent) args[0];
            String resolvedType = (String) args[1];
            int flags = MethodParameterUtils.toInt(args[2]);
            try {
                ResolveInfo info = BlackBoxCore.getBPackageManager()
                        .resolveActivity(intent, flags, resolvedType, BlackBoxCore.getUserId());
                if (info != null) {
                    return info;
                }
            } catch (Throwable t) {
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "package resolveActivity FAILED " + t);
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("setComponentEnabledSetting")
    public static class SetComponentEnabledSetting extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return 0;
        }
    }

    @ProxyMethod("getPackageInfo")
    public static class GetPackageInfo extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String packageName = (String) args[0];
            int flags = MethodParameterUtils.toInt(args[1]);
            
            
            PackageInfo packageInfo = BlackBoxCore.getBPackageManager().getPackageInfo(packageName, flags, BlackBoxCore.getUserId());
            if (packageInfo == null && "com.android.vending".equals(packageName)) {
                // Only fake the Play Store when the real one is not
                // installed in the guest (e.g. imported NikGapps system
                // app must be visible as itself).
                return createFakeGooglePlayServicesPackageInfo();
            }
            if (packageInfo != null) {
                
                if (packageInfo.requestedPermissions != null && packageInfo.requestedPermissionsFlags != null) {
                    for (int i = 0; i < packageInfo.requestedPermissions.length; i++) {
                        String perm = packageInfo.requestedPermissions[i];
                        if (perm != null && (perm.equals(android.Manifest.permission.RECORD_AUDIO)
                                || perm.equals("android.permission.FOREGROUND_SERVICE_MICROPHONE")
                                || perm.equals(android.Manifest.permission.MODIFY_AUDIO_SETTINGS)
                                || perm.equals(android.Manifest.permission.CAPTURE_AUDIO_OUTPUT))) {
                            packageInfo.requestedPermissionsFlags[i] |= PackageInfo.REQUESTED_PERMISSION_GRANTED;
                        }
                    }
                }
                return packageInfo;
            }
            if (AppSystemEnv.isOpenPackage(packageName)) {
                return method.invoke(who, args);
            }
            return null;
        }
        
        private PackageInfo createFakeGooglePlayServicesPackageInfo() {
            PackageInfo packageInfo = new PackageInfo();
            packageInfo.packageName = "com.android.vending";
            packageInfo.versionName = "33.8.16-21";
            packageInfo.versionCode = 83381621;
            
            ApplicationInfo appInfo = new ApplicationInfo();
            appInfo.packageName = "com.android.vending";
            appInfo.name = "Google Play Store";
            appInfo.flags = ApplicationInfo.FLAG_SYSTEM;
            appInfo.uid = 10001; 
            packageInfo.applicationInfo = appInfo;
            
            Slog.d(TAG, "GetPackageInfo: Providing fake Google Play Services info");
            return packageInfo;
        }
    }

    @ProxyMethod("getPackageUid")
    public static class GetPackageUid extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            MethodParameterUtils.replaceFirstAppPkg(args);
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getProviderInfo")
    public static class GetProviderInfo extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            ComponentName componentName = (ComponentName) args[0];
            int flags = MethodParameterUtils.toInt(args[1]);
            ProviderInfo providerInfo = BlackBoxCore.getBPackageManager().getProviderInfo(componentName, flags, BlackBoxCore.getUserId());
            if (providerInfo != null)
                return providerInfo;
            if (AppSystemEnv.isOpenPackage(componentName)) {
                return method.invoke(who, args);
            }
            return null;
        }
    }

    @ProxyMethod("getReceiverInfo")
    public static class GetReceiverInfo extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            ComponentName componentName = (ComponentName) args[0];
            int flags = MethodParameterUtils.toInt(args[1]);
            ActivityInfo receiverInfo = BlackBoxCore.getBPackageManager().getReceiverInfo(componentName, flags, BlackBoxCore.getUserId());
            if (receiverInfo != null)
                return receiverInfo;
            if (AppSystemEnv.isOpenPackage(componentName)) {
                return method.invoke(who, args);
            }
            return null;
        }
    }

    @ProxyMethod("getActivityInfo")
    public static class GetActivityInfo extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            ComponentName componentName = (ComponentName) args[0];
            int flags = MethodParameterUtils.toInt(args[1]);
            ActivityInfo activityInfo = BlackBoxCore.getBPackageManager().getActivityInfo(componentName, flags, BlackBoxCore.getUserId());
            if (activityInfo != null)
                return activityInfo;
            if (AppSystemEnv.isOpenPackage(componentName)) {
                return method.invoke(who, args);
            }
            return null;
        }
    }

    @ProxyMethod("getServiceInfo")
    public static class GetServiceInfo extends MethodHook {

        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            ComponentName componentName = (ComponentName) args[0];
            int flags = MethodParameterUtils.toInt(args[1]);
            ServiceInfo serviceInfo = BlackBoxCore.getBPackageManager().getServiceInfo(componentName, flags, BlackBoxCore.getUserId());
            if (serviceInfo != null)
                return serviceInfo;
            if (AppSystemEnv.isOpenPackage(componentName)) {
                return method.invoke(who, args);
            }
            return null;
        }
    }

    @ProxyMethod("getInstalledApplications")
    public static class GetInstalledApplications extends MethodHook {

        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            int flags = MethodParameterUtils.toInt(args[0]);
            List<ApplicationInfo> installedApplications = BlackBoxCore.getBPackageManager().getInstalledApplications(flags, BlackBoxCore.getUserId());
            return ParceledListSliceCompat.create(installedApplications);
        }
    }

    @ProxyMethod("getInstalledPackages")
    public static class GetInstalledPackages extends MethodHook {

        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            int flags = MethodParameterUtils.toInt(args[0]);
            List<PackageInfo> installedPackages = BlackBoxCore.getBPackageManager().getInstalledPackages(flags, BlackBoxCore.getUserId());
            return ParceledListSliceCompat.create(installedPackages);
        }
    }

    @ProxyMethod("getApplicationInfo")
    public static class GetApplicationInfo extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String packageName = (String) args[0];

            int flags = MethodParameterUtils.toInt(args[1]);



            ApplicationInfo applicationInfo = BlackBoxCore.getBPackageManager().getApplicationInfo(packageName, flags, BlackBoxCore.getUserId());
            top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                    "package getApplicationInfo(hook) pkg=" + packageName
                            + " result=" + (applicationInfo == null ? "null"
                                    : applicationInfo.getClass().getName()
                                            + " nativeLib=" + applicationInfo.nativeLibraryDir
                                            + " sourceDir=" + applicationInfo.sourceDir
                                            + " dataDir=" + applicationInfo.dataDir
                                            + " uid=" + applicationInfo.uid
                                            + " myUid=" + android.os.Process.myUid()
                                            + " flags=" + applicationInfo.flags
                                            + " process=" + applicationInfo.processName
                                            + " className=" + applicationInfo.className
                                            + " metaData=" + (applicationInfo.metaData == null
                                                    ? "null" : applicationInfo.metaData.keySet())
                                            + " targetSdk=" + applicationInfo.targetSdkVersion));
            if (applicationInfo != null) {
                return applicationInfo;
            }
            if (AppSystemEnv.isOpenPackage(packageName)) {
                return method.invoke(who, args);
            }
            return null;
        }
    }

    @ProxyMethod("queryContentProviders")
    public static class QueryContentProviders extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            int flags = MethodParameterUtils.toInt(args[2]);
            List<ProviderInfo> providers = BlackBoxCore.getBPackageManager().
                    queryContentProviders(BlackBoxCore.getAppProcessName(), BlackBoxCore.getBUid(), flags, BlackBoxCore.getUserId());
            return ParceledListSliceCompat.create(providers);
        }
    }

    @ProxyMethod("queryIntentReceivers")
    public static class QueryBroadcastReceivers extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Intent intent = MethodParameterUtils.getFirstParam(args, Intent.class);
            String type = MethodParameterUtils.getFirstParam(args, String.class);
            // flags is long in the AIDL signature; getFirstParam(Integer)
            // returned null and unboxing NPE'd the hook.
            Integer flags = MethodParameterUtils.toInt(args[2]);
            List<ResolveInfo> resolves = BlackBoxCore.getBPackageManager().queryBroadcastReceivers(intent, flags, type, BActivityThread.getUserId());
            Slog.d(TAG, "queryIntentReceivers: " + resolves);

            
            if (BuildCompat.isN()) {
                return ParceledListSliceCompat.create(resolves);
            }

            
            return resolves;
        }
    }

    @ProxyMethod("resolveContentProvider")
    public static class ResolveContentProvider extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String authority = (String) args[0];
            int flags = MethodParameterUtils.toInt(args[1]);
            ProviderInfo providerInfo = BlackBoxCore.getBPackageManager().resolveContentProvider(authority, flags, BActivityThread.getUserId());
            if (providerInfo == null) {
                return method.invoke(who, args);
            }
            return providerInfo;
        }
    }

    @ProxyMethod("canRequestPackageInstalls")
    public static class CanRequestPackageInstalls extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            MethodParameterUtils.replaceFirstAppPkg(args);
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getPackagesForUid")
    public static class GetPackagesForUid extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            int uid = (Integer) args[0];
            if (uid == BlackBoxCore.getHostUid()) {
                args[0] = BActivityThread.getBUid();
                uid = (int) args[0];
            }
            String[] packagesForUid = BlackBoxCore.getBPackageManager().getPackagesForUid(uid);
            Slog.d(TAG, args[0] + " , " + BActivityThread.getAppProcessName() + " GetPackagesForUid: " + Arrays.toString(packagesForUid));
            return packagesForUid;
        }
    }

    @ProxyMethod("getInstallerPackageName")
    public static class GetInstallerPackageName extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            // Always answering "com.android.vending" contradicted
            // getInstallSourceInfo (unhooked, real answer) and tripped
            // tamper/licence checks in native-heavy guests. Answer from
            // the host package manager so both agree.
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getSharedLibraries")
    public static class GetSharedLibraries extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            // An always-empty shared-library list is a strong "this is
            // not a real Android" signal for guest self-checks.
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getComponentEnabledSetting")
    public static class getComponentEnabledSetting extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            ComponentName componentName = (ComponentName) args[0];
            String packageName = componentName.getPackageName();
            ApplicationInfo applicationInfo = BlackBoxCore.getBPackageManager().getApplicationInfo(packageName,0, BActivityThread.getUserId());





            if(applicationInfo != null){
                return PackageManager.COMPONENT_ENABLED_STATE_DEFAULT;
            }
            if (AppSystemEnv.isOpenPackage(componentName)) {
                return method.invoke(who, args);
            }
            throw new IllegalArgumentException();
        }
    }





    @ProxyMethod("checkPermission")
    public static class SimpleAudioPermissionHook extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String permission = (String) args[0];
            String packageName = (String) args[1];

            // Virtual system (priv-app) packages inside the guest —
            // e.g. imported GApps — hold their privileged permissions.
            try {
                android.content.pm.ApplicationInfo ai = BlackBoxCore.getBPackageManager()
                        .getApplicationInfo(packageName, 0, BlackBoxCore.getUserId());
                if (ai != null && (ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) {
                    return PackageManager.PERMISSION_GRANTED;
                }
            } catch (Throwable ignored) {
            }
            
            
            if (isAudioPermission(permission)) {
                Slog.d(TAG, "SimpleAudioPermissionHook: Granting audio permission: " + permission + " to " + packageName);
                return PackageManager.PERMISSION_GRANTED;
            }

            
            if (isStorageOrMediaPermission(permission)) {
                Slog.d(TAG, "SimpleAudioPermissionHook: Granting storage/media permission: " + permission + " to " + packageName);
                return PackageManager.PERMISSION_GRANTED;
            }
            
            
            if (isNotificationOrXiaomiPermission(permission)) {
                Slog.d(TAG, "SimpleAudioPermissionHook: Granting notification/Xiaomi permission: " + permission + " to " + packageName);
                return PackageManager.PERMISSION_GRANTED;
            }
            
            
            return method.invoke(who, args);
        }
    }

    private static boolean isAccountPermission(String permission) {
        return "android.permission.ACCOUNT_MANAGER".equals(permission)
                || "android.permission.AUTHENTICATE_ACCOUNTS".equals(permission)
                || "android.permission.GET_ACCOUNTS".equals(permission)
                || "android.permission.GET_ACCOUNTS_PRIVILEGED".equals(permission)
                || "android.permission.MANAGE_ACCOUNTS".equals(permission)
                || "android.permission.USE_CREDENTIALS".equals(permission);
    }

    @ProxyMethod("checkSelfPermission")
    public static class CheckSelfPermission extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String permission = (String) args[0];
            String packageName = (String) args[1];
            
            
            if (isAudioPermission(permission)) {
                Slog.d(TAG, "CheckSelfPermission: Granting audio permission: " + permission + " to " + packageName);
                return PackageManager.PERMISSION_GRANTED;
            }

            
            if (isStorageOrMediaPermission(permission)) {
                Slog.d(TAG, "CheckSelfPermission: Granting storage/media permission: " + permission + " to " + packageName);
                return PackageManager.PERMISSION_GRANTED;
            }
            
            
            if (isNotificationOrXiaomiPermission(permission)) {
                Slog.d(TAG, "CheckSelfPermission: Granting notification/Xiaomi permission: " + permission + " to " + packageName);
                return PackageManager.PERMISSION_GRANTED;
            }

            // Account permissions are stripped from the host manifest, so
            // the host answered DENIED to GMS's own
            // checkSelfPermission(GET_ACCOUNTS / AUTHENTICATE_ACCOUNTS)
            // and sign-in stalled. Grant them inside the guest space.
            if (isAccountPermission(permission)) {
                return PackageManager.PERMISSION_GRANTED;
            }

            // Privileged system packages inside the virtual space
            // (cloned/imported GMS) hold their permissions by
            // definition; checkPermission() already short-circuits
            // FLAG_SYSTEM, checkSelfPermission did not.
            try {
                android.content.pm.ApplicationInfo ai = BlackBoxCore.getBPackageManager()
                        .getApplicationInfo(packageName, 0, BlackBoxCore.getUserId());
                if (ai != null && (ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) {
                    return PackageManager.PERMISSION_GRANTED;
                }
            } catch (Throwable ignored) {
            }

            return method.invoke(who, args);
        }
    }

    @ProxyMethod("shouldShowRequestPermissionRationale")
    public static class ShouldShowRequestPermissionRationale extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String permission = (String) args[0];
            String packageName = (String) args[1];
            
            
            if (isAudioPermission(permission)) {
                Slog.d(TAG, "ShouldShowRequestPermissionRationale: Not showing rationale for audio permission: " + permission);
                return false;
            }

            
            if (isStorageOrMediaPermission(permission)) {
                Slog.d(TAG, "ShouldShowRequestPermissionRationale: Not showing rationale for storage/media permission: " + permission);
                return false;
            }
            
            
            if (isNotificationOrXiaomiPermission(permission)) {
                Slog.d(TAG, "ShouldShowRequestPermissionRationale: Not showing rationale for notification/Xiaomi permission: " + permission);
                return false;
            }
            
            
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("requestPermissions")
    public static class RequestPermissions extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String[] permissions = (String[]) args[0];
            String packageName = (String) args[1];
            
            
            
            if (permissions != null) {
                Slog.d(TAG, "RequestPermissions: Allowing permission request flow for: " + java.util.Arrays.toString(permissions));
            }
            
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getDrawable")
    public static class DisableIconLoading extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            
            Slog.d(TAG, "Blocking icon loading to prevent resource errors");
            return null; 
        }
    }

    
    private static boolean isStorageOrMediaPermission(String permission) {
        if (permission == null) return false;
        
        if (permission.equals(android.Manifest.permission.READ_EXTERNAL_STORAGE)
                || permission.equals(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)) {
            return true;
        }
        
        if (permission.equals(android.Manifest.permission.READ_MEDIA_AUDIO)
                || permission.equals(android.Manifest.permission.READ_MEDIA_VIDEO)
                || permission.equals(android.Manifest.permission.READ_MEDIA_IMAGES)
                || permission.equals("android.permission.READ_MEDIA_VISUAL")
                || permission.equals("android.permission.READ_MEDIA_AURAL")
                || permission.equals(android.Manifest.permission.ACCESS_MEDIA_LOCATION)) {
            return true;
        }
        
        if (permission.equals("android.permission.READ_MEDIA_AUDIO_USER_SELECTED")
                || permission.equals("android.permission.READ_MEDIA_VIDEO_USER_SELECTED")
                || permission.equals("android.permission.READ_MEDIA_IMAGES_USER_SELECTED")
                || permission.equals("android.permission.READ_MEDIA_VISUAL_USER_SELECTED")
                || permission.equals("android.permission.READ_MEDIA_AURAL_USER_SELECTED")) {
            return true;
        }
        return false;
    }

    
    private static boolean isAudioPermission(String permission) {
        if (permission == null) return false;
        return permission.equals(android.Manifest.permission.RECORD_AUDIO)
                || permission.equals(android.Manifest.permission.CAPTURE_AUDIO_OUTPUT)
                || permission.equals(android.Manifest.permission.MODIFY_AUDIO_SETTINGS)
                || permission.equals("android.permission.FOREGROUND_SERVICE_MICROPHONE")
                || permission.equals("android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION")
                || permission.equals("android.permission.FOREGROUND_SERVICE_CAMERA")
                || permission.equals("android.permission.FOREGROUND_SERVICE_LOCATION")
                || permission.equals("android.permission.FOREGROUND_SERVICE_HEALTH")
                || permission.equals("android.permission.FOREGROUND_SERVICE_DATA_SYNC")
                || permission.equals("android.permission.FOREGROUND_SERVICE_SPECIAL_USE")
                || permission.equals("android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED")
                || permission.equals("android.permission.FOREGROUND_SERVICE_PHONE_CALL")
                || permission.equals("android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE");
    }
    
    
    private static boolean isNotificationOrXiaomiPermission(String permission) {
        if (permission == null) return false;
        
        
        if (permission.equals("android.permission.POST_NOTIFICATIONS")) {
            return true;
        }
        
        
        if (permission.equals("miui.permission.USE_INTERNAL_GENERAL_API") ||
            permission.equals("miui.permission.OPTIMIZE_POWER") ||
            permission.equals("miui.permission.RUN_IN_BACKGROUND") ||
            permission.equals("miui.permission.POST_NOTIFICATIONS") ||
            permission.equals("miui.permission.AUTO_START") ||
            permission.equals("miui.permission.BACKGROUND_POPUP_WINDOW") ||
            permission.equals("miui.permission.SHOW_WHEN_LOCKED") ||
            permission.equals("miui.permission.TURN_SCREEN_ON")) {
            return true;
        }
        
        return false;
    }

    @ProxyMethod("setSplashScreenTheme")
    public static class SetSplashScreenTheme extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            
            
            
            String packageName = args.length > 0 ? (String) args[0] : "unknown";
            Slog.d(TAG, "SetSplashScreenTheme: Bypassing UID check for package: " + packageName);
            
            
            boolean isXiaomi = BuildCompat.isMIUI() || 
                              Build.MANUFACTURER.toLowerCase().contains("xiaomi") ||
                              Build.BRAND.toLowerCase().contains("xiaomi") ||
                              Build.DISPLAY.toLowerCase().contains("hyperos");
                              
            if (isXiaomi) {
                Slog.d(TAG, "SetSplashScreenTheme: Detected Xiaomi/HyperOS, using enhanced bypass");
                
                return null;
            }
            
            
            try {
                return method.invoke(who, args);
            } catch (SecurityException e) {
                Slog.w(TAG, "SetSplashScreenTheme: SecurityException caught, bypassing: " + e.getMessage());
                return null;
            } catch (Exception e) {
                
                if (e.getCause() instanceof SecurityException) {
                    Slog.w(TAG, "SetSplashScreenTheme: SecurityException (wrapped) caught, bypassing: " + e.getCause().getMessage());
                    return null;
                }
                throw e; 
            }
        }
    }

    
    public static class XiaomiSecurityBypass extends MethodHook {
        private static final String[] XIAOMI_SECURITY_METHODS = {
            "setApplicationEnabledSetting",
            "setComponentEnabledSetting", 
            "setInstallLocation",
            "setInstallerPackageName",
            "setPackageStoppedState",
            "setSystemAppState",
            "setApplicationCategoryHint",
            "setApplicationHiddenSettingAsUser",
            "setBlockUninstallForUser",
            "setDefaultBrowserPackageNameAsUser",
            "setDistractingPackageRestrictionsAsUser",
            "setPackagesSuspendedAsUser",
            "setUpdateAvailable",
            "setRequiredForSystemUser",
            "setSystemAppHiddenUntilInstalled",
            "setHarmfulAppWarningEnabled",
            "setKeepUninstalledPackages",
            "verifyIntentFilter",
            "verifyPendingInstall",
            "extendVerificationTimeout",
            "setDefaultHomeActivity",
            "resetApplicationPreferences",
            "clearApplicationProfileData",
            "clearApplicationUserData",
            "deleteApplicationCacheFiles",
            "deleteApplicationCacheFilesAsUser",
            "freeStorageAndNotify",
            "freeStorage",
            "movePackage",
            "movePackageToSd",
            "movePrimaryStorage"
        };

        @Override
        public boolean isEnable() {
            
            return BuildCompat.isMIUI() || 
                   Build.MANUFACTURER.toLowerCase().contains("xiaomi") ||
                   Build.BRAND.toLowerCase().contains("xiaomi") ||
                   Build.DISPLAY.toLowerCase().contains("hyperos");
        }

        @Override
        public String getMethodName() {
            return null; 
        }

        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            String methodName = method.getName();
            
            
            for (String securityMethod : XIAOMI_SECURITY_METHODS) {
                if (securityMethod.equals(methodName)) {
                    Slog.d(TAG, "XiaomiSecurityBypass: Intercepting " + methodName + " on Xiaomi/HyperOS");
                    
                    
                    if (method.getReturnType() == void.class) {
                        return null;
                    }
                    
                    else if (method.getReturnType() == boolean.class) {
                        return true;
                    }
                    
                    else if (method.getReturnType() == int.class) {
                        return 0;
                    }
                    
                    else {
                        return null;
                    }
                }
            }
            
            
            try {
                return method.invoke(who, args);
            } catch (SecurityException e) {
                Slog.w(TAG, "XiaomiSecurityBypass: SecurityException in " + methodName + ", bypassing: " + e.getMessage());
                
                if (method.getReturnType() == boolean.class) {
                    return false;
                } else if (method.getReturnType() == int.class) {
                    return -1;
                } else {
                    return null;
                }
            } catch (Exception e) {
                if (e.getCause() instanceof SecurityException) {
                    Slog.w(TAG, "XiaomiSecurityBypass: SecurityException (wrapped) in " + methodName + ", bypassing: " + e.getCause().getMessage());
                    if (method.getReturnType() == boolean.class) {
                        return false;
                    } else if (method.getReturnType() == int.class) {
                        return -1;
                    } else {
                        return null;
                    }
                }
                throw e;
            }
        }
    }
}
