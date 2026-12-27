package com.android.systemcore.hooks;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import java.lang.reflect.Method;
import java.util.Objects;

public class SafeHook {
    private static final ThreadLocal<Boolean> isHooking = new ThreadLocal<Boolean>() {
        @Override
        protected Boolean initialValue() {
            return false;
        }
    };

    public interface AfterCallback {
        void after(XC_MethodHook.MethodHookParam param);
    }

    public interface BeforeCallback {
        void before(XC_MethodHook.MethodHookParam param) throws Throwable;
    }

    public interface OverloadCallback {
        Object call(Method method, XC_MethodHook.MethodHookParam param);
    }

    public static void replaceReturn(Class<?> cls, String method, Object[] paramTypes, final Object returnValue, final String tag, final String label) {
        try {
            Class<?>[] params = toClassArray(paramTypes);
            XposedHelpers.findAndHookMethod(cls, method, buildArgs(params, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (Boolean.TRUE.equals(SafeHook.isHooking.get())) {
                        return null;
                    }
                    try {
                        SafeHook.isHooking.set(true);
                        XposedBridge.log(tag + " " + label + " → bypassed");
                        return returnValue;
                    } finally {
                        SafeHook.isHooking.set(false);
                    }
                }
            }));
        } catch (Throwable t) {
            XposedBridge.log(tag + " [skip:" + label + "] " + shortMsg(t));
        }
    }

    public static void afterReturn(Class<?> cls, String method, Object[] paramTypes, final AfterCallback cb, final String tag, final String label) {
        try {
            Class<?>[] params = toClassArray(paramTypes);
            XposedHelpers.findAndHookMethod(cls, method, buildArgs(params, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (Boolean.TRUE.equals(SafeHook.isHooking.get())) {
                        return;
                    }
                    try {
                        SafeHook.isHooking.set(true);
                        cb.after(p);
                    } catch (Throwable t) {
                        XposedBridge.log(tag + " [after-err:" + label + "] " + SafeHook.shortMsg(t));
                    } finally {
                        SafeHook.isHooking.set(false);
                    }
                }
            }));
        } catch (Throwable t) {
            XposedBridge.log(tag + " [skip:" + label + "] " + shortMsg(t));
        }
    }

    public static void before(Class<?> cls, String method, Object[] paramTypes, final BeforeCallback cb, final String tag, final String label) {
        try {
            Class<?>[] params = toClassArray(paramTypes);
            XposedHelpers.findAndHookMethod(cls, method, buildArgs(params, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (Boolean.TRUE.equals(SafeHook.isHooking.get())) {
                        return;
                    }
                    try {
                        SafeHook.isHooking.set(true);
                        cb.before(p);
                    } catch (Throwable t) {
                        XposedBridge.log(tag + " [before-err:" + label + "] " + SafeHook.shortMsg(t));
                    } finally {
                        SafeHook.isHooking.set(false);
                    }
                }
            }));
        } catch (Throwable t) {
            XposedBridge.log(tag + " [skip:" + label + "] " + shortMsg(t));
        }
    }

    public static void hookAllOverloads(Class<?> cls, String method, final OverloadCallback cb, final String tag) {
        try {
            for (final Method m : cls.getDeclaredMethods()) {
                if (Objects.equals(m.getName(), method)) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            if (Boolean.TRUE.equals(SafeHook.isHooking.get())) {
                                return null;
                            }
                            try {
                                SafeHook.isHooking.set(true);
                                return cb.call(m, p);
                            } catch (Throwable t) {
                                XposedBridge.log(tag + " [overload-err] " + SafeHook.shortMsg(t));
                                return null;
                            } finally {
                                SafeHook.isHooking.set(false);
                            }
                        }
                    });
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(tag + " [skip:allOverloads:" + method + "] " + shortMsg(t));
        }
    }

    public static void hookSecurityMethods(Class<?> cls, final String label, final String tag) {
        for (final Method m : cls.getDeclaredMethods()) {
            String n = m.getName().toLowerCase();
            if (isSecurityMethod(n)) {
                try {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            if (Boolean.TRUE.equals(SafeHook.isHooking.get())) {
                                return null;
                            }
                            try {
                                SafeHook.isHooking.set(true);
                                XposedBridge.log(tag + " " + label + "." + m.getName() + " bypassed");
                                return SafeHook.safeDefault(m.getReturnType());
                            } finally {
                                SafeHook.isHooking.set(false);
                            }
                        }
                    });
                } catch (Throwable th) {
                }
            }
        }
    }

    private static boolean isSecurityMethod(String name) {
        return name.contains("root") || name.contains("detect") || name.contains("tamper")
                || name.contains("integr") || name.contains("hook") || name.contains("debug")
                || name.contains("emulat") || name.contains("attest") || name.contains("verify")
                || name.contains("secure") || name.contains("safe") || name.contains("compro")
                || name.contains("protect") || name.contains("threat") || name.contains("jailbreak")
                || name.contains("frida") || name.startsWith("isroot") || name.contains("checkroot");
    }

    static Object safeDefault(Class<?> ret) {
        if (ret == Boolean.TYPE || ret == Boolean.class) {
            return false;
        }
        if (ret == Integer.TYPE || ret == Integer.class) {
            return 0;
        }
        if (ret == Long.TYPE || ret == Long.class) {
            return 0L;
        }
        if (ret == Float.TYPE || ret == Float.class) {
            return 0.0f;
        }
        if (ret == Double.TYPE || ret == Double.class) {
            return 0.0d;
        }
        if (ret == String.class) {
            return "";
        }
        return null;
    }

    private static Class<?>[] toClassArray(Object[] types) {
        if (types == null) {
            return new Class[0];
        }
        Class<?>[] arr = new Class[types.length];
        for (int i = 0; i < types.length; i++) {
            arr[i] = (Class<?>) types[i];
        }
        return arr;
    }

    private static Object[] buildArgs(Class<?>[] params, XC_MethodHook hook) {
        Object[] args = new Object[params.length + 1];
        System.arraycopy(params, 0, args, 0, params.length);
        args[params.length] = hook;
        return args;
    }

    public static String shortMsg(Throwable t) {
        String m = t.getMessage();
        return m != null ? m.substring(0, Math.min(80, m.length())) : t.getClass().getSimpleName();
    }
}
