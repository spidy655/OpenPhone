package top.niunaijun.blackbox.fake.hook;

import android.text.TextUtils;
import android.util.Log;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import top.niunaijun.blackbox.utils.MethodParameterUtils;


/**
 * Extends android.os.Binder (not just IBinder): guest code writes
 * our service binders into Parcels (writeStrongBinder) for IPC
 * callbacks; a plain IBinder implementation is not a Binder object,
 * so Parcel marshaling produced a null native binder
 * ("ibinderForJavaObject: ... is not a Binder object" /
 * "Native binder in markForBinder is null", spammed through GMS/MT
 * logs 2026-12-12) and every such callback silently broke. A real
 * Binder subclass marshals correctly in-process and cross-process.
 */
public abstract class ClassInvocationStub extends android.os.Binder
        implements InvocationHandler, IInjectHook {
    public static final String TAG = ClassInvocationStub.class.getSimpleName();

    private final Map<String, MethodHook> mMethodHookMap = new HashMap<>();
    private Object mBase;
    private Object mProxyInvocation;
    /** getWho-null failures, summarised once by HookManager instead of
     * ~25 lines per guest process (Xiaomi/MIUI proxies etc.). */
    public static final java.util.List<String> sFailedProxies =
            java.util.Collections.synchronizedList(new java.util.ArrayList<>());
    private boolean onlyProxy;

    protected abstract Object getWho();

    protected abstract void inject(Object baseInvocation, Object proxyInvocation);

    protected void onBindMethod() {

    }

    protected Object getProxyInvocation() {
        return mProxyInvocation;
    }

    protected Object getBase() {
        return mBase;
    }

    protected void onlyProxy(boolean o) {
        onlyProxy = o;
    }

    @Override
    public void injectHook() {
        mBase = getWho();

        if (mBase == null) {
            // Was silent: locale/role proxies never installed on
            // Android 16 and nothing in the log said so.
            sFailedProxies.add(getClass().getSimpleName());
            try {
                top.niunaijun.blackbox.core.GuestRoot.logEvent("GMS_PROXY",
                        "injectHook SKIPPED proxy=" + getClass().getSimpleName()
                                + " reason=getWho-null hooks=0");
            } catch (Throwable ignored) {
            }
            return;
        }
        mProxyInvocation = Proxy.newProxyInstance(mBase.getClass().getClassLoader(), MethodParameterUtils.getAllInterface(mBase.getClass()), this);
        if (!onlyProxy) {
            inject(mBase, mProxyInvocation);
        }

        onBindMethod();
        Class<?>[] declaredClasses = this.getClass().getDeclaredClasses();
        for (Class<?> declaredClass : declaredClasses) {
            initAnnotation(declaredClass);
        }
        try {
            top.niunaijun.blackbox.core.GuestRoot.logVerbose("GMS_PROXY",
                    "injectHook proxy=" + getClass().getSimpleName()
                            + " hooks=" + mMethodHookMap.size()
                            + " guest=" + top.niunaijun.blackbox.BlackBoxCore.get().isBlackProcess());
        } catch (Throwable ignored) {
        }
        ScanClass scanClass = this.getClass().getAnnotation(ScanClass.class);
        if (scanClass != null) {
            for (Class<?> aClass : scanClass.value()) {
                for (Class<?> declaredClass : aClass.getDeclaredClasses()) {
                    initAnnotation(declaredClass);
                }
            }
        }
    }

    protected void initAnnotation(Class<?> clazz) {
        ProxyMethod proxyMethod = clazz.getAnnotation(ProxyMethod.class);
        if (proxyMethod != null) {
            final String name = proxyMethod.value();
            if (!TextUtils.isEmpty(name)) {
                try {
                    addMethodHook(name, (MethodHook) clazz.newInstance());
                } catch (Throwable t) {
                    t.printStackTrace();
                }
            }
        }
        ProxyMethods proxyMethods = clazz.getAnnotation(ProxyMethods.class);
        if (proxyMethods != null) {
            String[] value = proxyMethods.value();
            for (String name : value) {
                try {
                    addMethodHook(name, (MethodHook) clazz.newInstance());
                } catch (Throwable t) {
                    t.printStackTrace();
                }
            }
        }
    }

    protected void addMethodHook(MethodHook methodHook) {
        mMethodHookMap.put(methodHook.getMethodName(), methodHook);
    }

    protected void addMethodHook(String name, MethodHook methodHook) {
        mMethodHookMap.put(name, methodHook);
    }

    /** Number of registered method hooks (diagnostics). */
    public int hookCount() {
        return mMethodHookMap.size();
    }

    protected boolean hasMethodHook(String name) {
        MethodHook h = mMethodHookMap.get(name);
        return h != null && h.isEnable();
    }

    /** Dispatch through the hook map without a dynamic-proxy receiver
     * (used by IPackageManagerProxy.transact: guest receives a genuine
     * IPackageManager$Stub$Proxy, whose binder is us). */
    protected Object invokeHooked(Method method, Object[] args) throws Throwable {
        return invoke(mProxyInvocation, method, args);
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {











        MethodHook methodHook = mMethodHookMap.get(method.getName());
        if (methodHook == null || !methodHook.isEnable()) {
            try {
                return method.invoke(mBase, args);
            } catch (Throwable e) {
                throw e.getCause();
            }
        }

        Object result = methodHook.beforeHook(mBase, method, args);
        if (result != null) {
            return result;
        }
        result = methodHook.hook(mBase, method, args);
        result = methodHook.afterHook(result);
        return result;
    }
}
