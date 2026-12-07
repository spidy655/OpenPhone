package top.niunaijun.blackbox.fake.service;

import android.content.Context;
import android.os.IBinder;
import android.os.IInterface;

import java.lang.reflect.Method;

import black.android.os.BRServiceManager;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.Reflector;
import top.niunaijun.blackbox.utils.Slog;


public class IUiModeManagerProxy extends BinderInvocationStub {
    public static final String TAG = "UiModeManagerProxy";

    public IUiModeManagerProxy() {
        super(BRServiceManager.get().getService(Context.UI_MODE_SERVICE));
    }

    @Override
    protected Object getWho() {
        IBinder binder = BRServiceManager.get().getService(Context.UI_MODE_SERVICE);
        if (binder == null) {
            Slog.e(TAG, "Failed to get UIMODE_SERVICE binder");
            return null;
        }
        try {
            Object iface = null;
            try {
                iface = Reflector.on("android.app.IUiModeManager$Stub").call("asInterface", binder);
            } catch (Exception e1) {
                Slog.d(TAG, "Failed Stub path, trying interface path: " + e1.getMessage());
                try {
                    iface = Reflector.on("android.app.IUiModeManager").call("asInterface", binder);
                } catch (Exception e2) {
                    Slog.d(TAG, "Failed interface path: " + e2.getMessage());
                    try {
                        Class<?> stubClass = Class.forName("android.app.IUiModeManager$Stub");
                        Method asInterfaceMethod = stubClass.getMethod("asInterface", IBinder.class);
                        iface = asInterfaceMethod.invoke(null, binder);
                    } catch (Exception e3) {
                        Slog.e(TAG, "All reflection paths failed for IUiModeManager", e3);
                        return null;
                    }
                }
            }
            if (iface != null) {
                return (IInterface) iface;
            }
            Slog.e(TAG, "Reflection succeeded but returned null interface");
            return null;
        } catch (Exception e) {
            Slog.e(TAG, "Failed to get IUiModeManager interface", e);
            return null;
        }
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        replaceSystemService(Context.UI_MODE_SERVICE);
    }

    @Override
    public boolean isBadEnv() {
        return false;
    }

    /**
     * Island/work-profile fix: when an app shows its first window,
     * ViewRootImpl registers a UiMode callback, and on this device's framework
     * the client forwards its user with the registration (addCallback). The
     * guest passes its virtual user (0), but the real service rejects a call
     * that asks to run as another user (SecurityException, needs
     * INTERACT_ACROSS_USERS_FULL), so rewrite a trailing int userId argument
     * to the host user (see BlackBoxCore.toHostUserId). On builds whose
     * addCallback takes only the callback there is no trailing int and the
     * call passes through untouched. No-op in the primary profile.
     */
    @ProxyMethod("addCallback")
    public static class AddCallback extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (args != null && args.length > 0 && method != null) {
                Class<?>[] params = method.getParameterTypes();
                if (params.length > 0 && params[params.length - 1] == int.class
                        && args[args.length - 1] instanceof Integer) {
                    args[args.length - 1] = BlackBoxCore.toHostUserId((Integer) args[args.length - 1]);
                }
            }
            return method.invoke(who, args);
        }
    }
}
