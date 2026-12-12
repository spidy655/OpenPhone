package top.niunaijun.blackbox.fake.service;

import android.content.Context;
import android.os.IBinder;
import android.os.LocaleList;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import black.android.os.BRServiceManager;
import top.niunaijun.blackbox.core.GuestRoot;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.Reflector;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Guest locale manager. Without this, guest apps that set/read per-app
 * locales (Play Store: setApplicationLocales / getApplicationLocales)
 * hit the host LocaleManagerService as the host uid and die with
 * SecurityException (CHANGE_CONFIGURATION / READ_APP_SPECIFIC_LOCALES).
 * Keep per-package guest locales in memory and answer locally; the host
 * is never touched.
 */
public class ILocaleManagerProxy extends BinderInvocationStub {
    public static final String TAG = "LocaleManagerProxy";
    private static final Map<String, LocaleList> sGuestLocales = new ConcurrentHashMap<>();

    public ILocaleManagerProxy() {
        super(BRServiceManager.get().getService(Context.LOCALE_SERVICE));
        setInterfaceDescriptor("android.app.ILocaleManager");
    }

    @Override
    protected Object getWho() {
        IBinder binder = BRServiceManager.get().getService(Context.LOCALE_SERVICE);
        if (binder != null) {
            try {
                Object iface = Reflector.on("android.app.ILocaleManager$Stub")
                        .call("asInterface", binder);
                if (iface != null) return iface;
                GuestRoot.logEvent("GMS_PROXY",
                        "locale asInterface returned null, using fallback");
            } catch (Exception e) {
                GuestRoot.logEvent("GMS_PROXY",
                        "locale asInterface FAILED error=" + e
                                + " cause=" + e.getCause() + ", using fallback");
            }
        } else {
            GuestRoot.logEvent("GMS_PROXY",
                    "locale binder null (service=locale), using fallback");
        }
        // Never return null: that silently skipped installation and
        // Play Store kept crashing on the host LocaleManagerService.
        return fallbackInterface("android.app.ILocaleManager",
                "android.app.ILocaleManager");
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        replaceSystemService(Context.LOCALE_SERVICE);
    }

    @Override
    public boolean isBadEnv() {
        return isServiceReplaced(Context.LOCALE_SERVICE);
    }

    private static String packageArg(Object[] args) {
        if (args != null) {
            for (Object arg : args) {
                if (arg instanceof String) return (String) arg;
            }
        }
        return "";
    }

    @ProxyMethod("getApplicationLocales")
    public static class GetApplicationLocales extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logEvent("GMS_PROXY", "locale getApplicationLocales intercepted pkg=" + packageArg(args));
            LocaleList locales = sGuestLocales.get(packageArg(args));
            return locales != null ? locales : LocaleList.getEmptyLocaleList();
        }
    }

    @ProxyMethod("setApplicationLocales")
    public static class SetApplicationLocales extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            if (args != null) {
            GuestRoot.logEvent("GMS_PROXY", "locale setApplicationLocales intercepted pkg=" + packageArg(args));
                for (Object arg : args) {
                    if (arg instanceof LocaleList) {
                        sGuestLocales.put(packageArg(args), (LocaleList) arg);
                        break;
                    }
                }
            }
            return null;
        }
    }

    @ProxyMethod("getSystemLocales")
    public static class GetSystemLocales extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            return LocaleList.getDefault();
        }
    }
}
