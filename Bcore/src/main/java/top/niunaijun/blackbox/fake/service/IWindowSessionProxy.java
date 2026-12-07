package top.niunaijun.blackbox.fake.service;

import android.os.IInterface;
import android.view.WindowManager;

import java.lang.reflect.Method;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;



public class IWindowSessionProxy extends BinderInvocationStub {
    public static final String TAG = "WindowSessionStub";

    private IInterface mSession;

    public IWindowSessionProxy(IInterface session) {
        super(session.asBinder());
        mSession = session;
    }

    @Override
    protected Object getWho() {
        return mSession;
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {

    }

    @Override
    public boolean isBadEnv() {
        return false;
    }

    @Override
    public Object getProxyInvocation() {
        return super.getProxyInvocation();
    }

    @ProxyMethod("addToDisplay")
    public static class AddToDisplay extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            for (Object arg : args) {
                if (arg == null) {
                    continue;
                }
                if (arg instanceof WindowManager.LayoutParams) {
                    WindowManager.LayoutParams lp = (WindowManager.LayoutParams) arg;
                    lp.packageName = BlackBoxCore.getHostPkg();
                    if (BlackBoxCore.get().isDisableFlagSecure()) {
                        lp.flags &= ~WindowManager.LayoutParams.FLAG_SECURE;
                    }
                }
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("addToDisplayAsUser")
    public static class AddToDisplayAsUser extends AddToDisplay {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            rewriteForwardedUserId(args);
            return super.hook(who, method, args);
        }

        /**
         * Island/work-profile fix: on Android 16 addToDisplayAsUser is
         * (window, attrs, viewVisibility, displayId, userId, ...) and on
         * older releases (window, seq, attrs, viewVisibility, layerStackId,
         * userId, ...); in both, the userId is the 3rd int after the
         * LayoutParams. ViewRootImpl passes UserHandle.myUserId(), which the
         * guest computes as its virtual user (0); the real WindowManager
         * rejects the window when that user does not match the calling uid's
         * user (BadTokenException "requested userId is not valid"). Rewrite
         * it to the host user (see BlackBoxCore.toHostUserId). No-op in the
         * primary profile.
         */
        private static void rewriteForwardedUserId(Object[] args) {
            if (args == null) {
                return;
            }
            int intCount = 0;
            boolean afterAttrs = false;
            for (int i = 0; i < args.length; i++) {
                if (args[i] instanceof WindowManager.LayoutParams) {
                    afterAttrs = true;
                    continue;
                }
                if (afterAttrs && args[i] instanceof Integer) {
                    intCount++;
                    if (intCount == 3) {
                        args[i] = BlackBoxCore.toHostUserId((Integer) args[i]);
                        return;
                    }
                }
            }
        }
    }

    @ProxyMethod("relayout")
    public static class Relayout extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            for (Object arg : args) {
                if (arg == null) {
                    continue;
                }
                if (arg instanceof WindowManager.LayoutParams) {
                    WindowManager.LayoutParams lp = (WindowManager.LayoutParams) arg;
                    if (BlackBoxCore.get().isDisableFlagSecure()) {
                        lp.flags &= ~WindowManager.LayoutParams.FLAG_SECURE;
                    }
                }
            }
            return method.invoke(who, args);
        }
    }
}
