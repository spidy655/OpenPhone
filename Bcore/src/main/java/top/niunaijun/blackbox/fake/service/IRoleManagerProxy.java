package top.niunaijun.blackbox.fake.service;

import java.lang.reflect.Method;
import java.util.ArrayList;

import black.android.os.BRServiceManager;
import top.niunaijun.blackbox.core.GuestRoot;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.Reflector;

/**
 * Guest role manager. Firefox-based browsers (Fennec/IronFox) ask
 * RoleManager.isRoleHeld(BROWSER) at onboarding; the host service
 * throws "Package org.mozilla.fennec_fdroid does not belong to 10393"
 * because the guest package is not installed for the host uid, and
 * the browser dies. Inside the guest no app holds a host role.
 */
public class IRoleManagerProxy extends BinderInvocationStub {
    private static final String SERVICE = "role";

    public IRoleManagerProxy() {
        super(BRServiceManager.get().getService(SERVICE));
        setInterfaceDescriptor("android.app.role.IRoleManager");
    }

    @Override
    protected Object getWho() {
        android.os.IBinder binder = BRServiceManager.get().getService(SERVICE);
        if (binder != null) {
            try {
                Object iface = Reflector.on("android.app.role.IRoleManager$Stub")
                        .call("asInterface", binder);
                if (iface != null) return iface;
                GuestRoot.logEvent("GMS_PROXY",
                        "role asInterface returned null, using fallback");
            } catch (Exception e) {
                GuestRoot.logEvent("GMS_PROXY",
                        "role asInterface FAILED error=" + e
                                + " cause=" + e.getCause() + ", using fallback");
            }
        } else {
            GuestRoot.logEvent("GMS_PROXY",
                    "role binder null (service=role), using fallback");
        }
        return fallbackInterface("android.app.role.IRoleManager",
                "android.app.role.IRoleManager");
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        replaceSystemService(SERVICE);
    }

    @Override
    public boolean isBadEnv() {
        return isServiceReplaced(SERVICE);
    }

    @ProxyMethod("isRoleHeldAsUser")
    public static class IsRoleHeldAsUser extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            GuestRoot.logEvent("GMS_PROXY", "role isRoleHeldAsUser intercepted -> false");
            return false;
        }
    }

    @ProxyMethod("isRoleAvailable")
    public static class IsRoleAvailable extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            return true;
        }
    }

    @ProxyMethod("getRoleHoldersAsUser")
    public static class GetRoleHoldersAsUser extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            return new ArrayList<>();
        }
    }

    @ProxyMethod("getHeldRolesAsUser")
    public static class GetHeldRolesAsUser extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) {
            return new ArrayList<>();
        }
    }
}
