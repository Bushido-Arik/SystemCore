package com.android.systemcore.hooks;

import android.content.Context;
import android.util.Log;
import com.android.systemcore.ConfigManager;
import com.android.systemcore.rasp.RASPBypass;
import com.android.systemcore.root.RootBypass;
import com.android.systemcore.ssl.SSLBypass;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.Objects;

public class ModuleEntry implements IXposedHookLoadPackage {

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if ("com.android.systemcore".equals(lpparam.packageName)) {
            try {
                XposedBridge.log("[CoreSvc] Loading for self (UI status active)");
                XposedHelpers.findAndHookMethod("com.android.systemcore.MainActivity", lpparam.classLoader,
                        "isModuleActive", XC_MethodReplacement.returnConstant(true));
            } catch (Throwable t) {
                XposedBridge.log("[CoreSvc] Self-hook failed: " + t.getMessage());
            }
            return;
        }
        if ("android".equals(lpparam.packageName)) {
            return;
        }
        if ("com.android.vending".equals(lpparam.packageName)
                || "com.google.android.gms".equals(lpparam.packageName)) {
            try {
                Class<?> ppu = Class.forName("com.android.internal.util.crdroid.PixelPropsUtils", false, lpparam.classLoader);
                for (java.lang.reflect.Method m : ppu.getDeclaredMethods()) {
                    if ("onEngineGetCertificateChain".equals(m.getName())) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam p) {
                                p.setResult(null);
                            }
                        });
                    }
                }
                XposedBridge.log("[CoreSvc] Unblocked PixelPropsUtils.onEngineGetCertificateChain in " + lpparam.packageName);
            } catch (Throwable ignored) {
            }
            return;
        }

        String target = ConfigManager.readStringFromHook(ConfigManager.TARGET_PKG, "");
        if (!target.isEmpty() && !Objects.equals(target, lpparam.packageName)) {
            return;
        }

        boolean sslOn = ConfigManager.readFromHook(ConfigManager.SSL_MASTER, true);
        boolean rootOn = ConfigManager.readFromHook(ConfigManager.ROOT_MASTER, true);
        boolean raspOn = ConfigManager.readFromHook(ConfigManager.RASP_MASTER, true);
        if (!sslOn && !rootOn && !raspOn) {
            XposedBridge.log("[CoreSvc] [" + lpparam.packageName + "] All modules disabled — skipping");
            return;
        }

        boolean smartOnly = ConfigManager.readFromHook(ConfigManager.SMART_DETECT_ONLY, true);
        logBoth("[CoreSvc] [" + lpparam.packageName + "] Init: [SSL=" + sslOn + " Root=" + rootOn
                + " RASP=" + raspOn + " Smart=" + smartOnly + "]");

        boolean lazy = ConfigManager.readFromHook(ConfigManager.LAZY_HOOKS, true);
        if (lazy) {
            installLazy(lpparam, sslOn, rootOn, raspOn);
        } else {
            int count = installNow(lpparam, sslOn, rootOn, raspOn);
            hookContextReportOnly(lpparam, count);
        }
    }

    private void installLazy(final XC_LoadPackage.LoadPackageParam lpparam, final boolean sslOn, final boolean rootOn, final boolean raspOn) {
        try {
            XposedHelpers.findAndHookMethod("android.content.ContextWrapper", lpparam.classLoader,
                    "attachBaseContext", Context.class, new XC_MethodHook() {
                private boolean installed = false;

                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (this.installed) return;
                    this.installed = true;
                    Context ctx = (Context) p.args[0];
                    int count = ModuleEntry.this.installNow(lpparam, sslOn, rootOn, raspOn);
                    reportExecution(ctx, lpparam.packageName, count);
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("[CoreSvc] [" + lpparam.packageName + "] Lazy setup failed, fallback: " + t.getMessage());
            int count = installNow(lpparam, sslOn, rootOn, raspOn);
            hookContextReportOnly(lpparam, count);
        }
    }

    private void hookContextReportOnly(final XC_LoadPackage.LoadPackageParam lpparam, final int count) {
        try {
            XposedHelpers.findAndHookMethod("android.content.ContextWrapper", lpparam.classLoader,
                    "attachBaseContext", Context.class, new XC_MethodHook() {
                private boolean reported = false;

                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (this.reported) return;
                    this.reported = true;
                    reportExecution((Context) p.args[0], lpparam.packageName, count);
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void reportExecution(final Context ctx, final String pkg, final int count) {
        new Thread(() -> {
            try {
                String now = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
                ConfigManager.reportStatus(ctx, ConfigManager.HOOK_FIRED, "1");
                ConfigManager.reportStatus(ctx, ConfigManager.LAST_TARGET, pkg);
                ConfigManager.reportStatus(ctx, ConfigManager.HOOK_COUNT, String.valueOf(count));
                ConfigManager.reportStatus(ctx, ConfigManager.LAST_HOOK_TIME, now);
                ConfigManager.reportEvent(ctx, "Hooked " + pkg + " (" + count + " hooks)");
            } catch (Throwable ignored) {
            }
        }).start();
    }

    public int installNow(XC_LoadPackage.LoadPackageParam lpparam, boolean sslOn, boolean rootOn, boolean raspOn) {
        int totalHooks = 0;
        if (sslOn) {
            try {
                totalHooks += new SSLBypass().hook(lpparam);
            } catch (Throwable t) {
                XposedBridge.log("[CoreSvc] SSLBypass error: " + t.getMessage());
            }
        }
        if (rootOn) {
            try {
                totalHooks += new RootBypass().hook(lpparam);
            } catch (Throwable t2) {
                XposedBridge.log("[CoreSvc] RootBypass error: " + t2.getMessage());
            }
        }
        if (raspOn) {
            try {
                totalHooks += new RASPBypass().hook(lpparam);
            } catch (Throwable t3) {
                XposedBridge.log("[CoreSvc] RASPBypass error: " + t3.getMessage());
            }
        }
        logBoth("[CoreSvc] Done — " + totalHooks + " sub-modules active in " + lpparam.packageName);
        return totalHooks;
    }

    private static void logBoth(String msg) {
        XposedBridge.log(msg);
        try {
            Log.i("CoreSvc", msg);
        } catch (Throwable ignored) {
        }
    }
}
