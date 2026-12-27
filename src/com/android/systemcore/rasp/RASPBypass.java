package com.android.systemcore.rasp;

import com.android.systemcore.ConfigManager;
import com.android.systemcore.hooks.SafeHook;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class RASPBypass {
    private static final String TAG = "[RASPBypass]";
    private final Set<String> hooked = new HashSet<>();
    private final Set<String> loggedOnce = Collections.synchronizedSet(new HashSet<>());
    private boolean quietLogs = true;

    public int hook(XC_LoadPackage.LoadPackageParam lpparam) {
        String pkg = lpparam.packageName;
        this.quietLogs = ConfigManager.readFromHook(ConfigManager.QUIET_LOGS, true);
        if (!ConfigManager.readFromHook(ConfigManager.RASP_MASTER, true)) {
            return 0;
        }
        int count = 0;
        if (cfg(pkg, ConfigManager.RASP_APPDOME, false) || anyClassExists(lpparam.classLoader, "com.appdome.android.security.ThreatCast", "com.appdome.android.MobileProtection")) {
            if (hookAppdome(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_GUARDSQ, false) || anyClassExists(lpparam.classLoader, "dexguard.util.SecurityProvider", "com.guardsquare.dexguard.runtime.detection.RootDetector")) {
            if (hookGuardsquare(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_PROTECT, false) || anyClassExists(lpparam.classLoader,
                "ai.protectt.app.security.main.selinux.SelinuxProbeBridge",
                "ai.protectt.app.security.IDeviceStateService",
                "ai.protectt.app.security.IIsolatedService",
                "klo.yui.bnm.NativeInteractor",
                "ai.protect.sdk.ProtectSDK", "ai.protect.sdk.RASPManager")) {
            if (hookProtectAI(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_PROMON, false) || anyClassExists(lpparam.classLoader, "no.promon.shield.Shield", "no.promon.shield.ShieldManager")) {
            if (hookPromon(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_VERIMATRIX, false) || anyClassExists(lpparam.classLoader, "com.verimatrix.omapp.jni.VMXAgent", "com.verimatrix.omapp.RASPAgent")) {
            if (hookVerimatrix(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_ARXAN, false) || anyClassExists(lpparam.classLoader, "com.arxan.protect.RASPEngine", "com.digital.ai.protect.RuntimeProtection")) {
            if (hookArxan(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_ONESPAN, false) || anyClassExists(lpparam.classLoader, "com.vasco.mobileauthenticator.sdk.MobileAuthenticator", "com.onespan.mobile.security.ShieldModule")) {
            if (hookOneSpan(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_ZIMPERIUM, false) || anyClassExists(lpparam.classLoader, "com.zimperium.ziap.ZIAP", "com.zimperium.zshield.ZShield")) {
            if (hookZimperium(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_TALSEC, false) || anyClassExists(lpparam.classLoader, "com.aheaditec.talsec_security.security.api.Talsec", "com.aheaditec.talsec.security.api.Talsec")) {
            if (hookTalsec(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_PAIRIP, false) || anyClassExists(lpparam.classLoader, "com.pairip.SignatureCheck", "com.pairip.VMRunner")) {
            if (hookPairIP(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_LIAPP, false) || anyClassExists(lpparam.classLoader, "com.lockincomp.liapp.Liapp", "com.inka.appsealing.AppSealing")) {
            if (hookLiapp(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_FORTYTWO, false) || anyClassExists(lpparam.classLoader,
                "com.fortytwo.labs.rasp.RaspManager", "com.fortytwolabs.security.SecurityManager")) {
            if (hookFortyTwoLabs(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_APPROOV, false) || anyClassExists(lpparam.classLoader, "io.approov.service.okhttp.ApproovService", "com.criticalblue.approovsdk.Approov")) {
            if (hookApproov(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_DEXPROTECTOR, false) || anyClassExists(lpparam.classLoader, "com.licel.dexprotector.ProxyApplication", "com.licel.dexprotector.SecurityCheck")) {
            if (hookDexProtector(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_NPROTECT, false) || anyClassExists(lpparam.classLoader, "com.inca.nprotect.NProtect", "com.nprotect.appguard.AppGuard")) {
            if (hookNProtect(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_DATADOME, false) || anyClassExists(lpparam.classLoader, "co.datadome.sdk.DataDomeSDK")) {
            if (hookDataDome(lpparam) > 0) count++;
        }
        if (cfg(pkg, ConfigManager.RASP_INTEGRITY, true)) {
            hookPlayIntegrity(lpparam, pkg);
            hookSafetyNet(lpparam);
            count++;
        }
        if (cfg(pkg, ConfigManager.RASP_KEYSTORE_ATTEST, true)) {
            hookKeystoreAttestation(lpparam);
            count++;
        }
        if (cfg(pkg, ConfigManager.RASP_FRIDA, true)) { hookFridaProbe(lpparam); count++; }
        if (cfg(pkg, ConfigManager.RASP_DEBUGGER, true)) { hookDebugger(lpparam); count++; }
        if (cfg(pkg, ConfigManager.RASP_FLAGSECURE, true)) { hookFlagSecure(lpparam); count++; }
        if (cfg(pkg, ConfigManager.RASP_STACKTRACE, false)) { hookStackTraceScrub(); count++; }
        if (!pkg.contains("lic.")) {
            hookCommonRASPClasses(lpparam);
        }
        logOnce("rasp_init", "RASP hooks active (" + count + " sub-modules) for: " + pkg);
        return count;
    }

    private int hookAppdome(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.appdome.android.security.ThreatCast", "com.appdome.threatcast.ThreatCastManager",
                "com.appdome.android.protection.AppIntegrity", "com.appdome.android.MobileProtection"
        }, l, "Appdome");
    }

    private int hookGuardsquare(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.guardsquare.proguard.runtime.RuntimeCheck", "dexguard.util.SecurityProvider",
                "com.guardsquare.dexguard.runtime.detection.RootDetector",
                "com.guardsquare.dexguard.runtime.detection.EmulatorDetector",
                "com.guardsquare.dexguard.runtime.detection.DebugDetector",
                "com.guardsquare.dexguard.runtime.detection.HookDetector",
                "com.guardsquare.dexguard.runtime.detection.TamperDetector"
        }, l, "Guardsquare");
    }

    private int hookProtectAI(XC_LoadPackage.LoadPackageParam l) {
        int found = hookList(new String[]{
                "ai.protect.sdk.ProtectSDK", "ai.protect.sdk.RASPManager", "ai.protect.sdk.ThreatDetector",
                "ai.protect.sdk.IntegrityChecker", "ai.protect.sdk.RootDetector", "ai.protect.sdk.HookDetector",
                "ai.protect.sdk.DebugDetector", "com.protect.ai.ProtectManager",
                "io.protect.android.ProtectSDK", "io.protect.android.ThreatManager"
        }, l, "ProtectAI");
        try {
            Class<?> selBridge = XposedHelpers.findClass("ai.protectt.app.security.main.selinux.SelinuxProbeBridge", l.classLoader);
            for (java.lang.reflect.Method m : selBridge.getDeclaredMethods()) {
                if (m.getReturnType() == Boolean.TYPE) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(true));
                } else if (m.getReturnType() == String.class) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant("Enforcing"));
                }
            }
            logOnce("protectt_selinux", "Hooked Protectt.ai SelinuxProbeBridge -> Enforcing");
            found++;
        } catch (Throwable ignored) {
        }
        try {
            Class<?> ni = XposedHelpers.findClass("klo.yui.bnm.NativeInteractor", l.classLoader);
            for (final java.lang.reflect.Method m : ni.getDeclaredMethods()) {
                final String rawName = m.getName();
                String n = rawName.toLowerCase();
                if ((n.contains("root") || n.contains("busybox") || n.contains("emulator") || n.contains("debug"))
                        && m.getReturnType() == Boolean.TYPE) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(false));
                } else if (n.equals("printserverlog") || n.contains("collectsnapshot")) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam p) {
                            Object r = p.getResult();
                            String s = r == null ? "" : String.valueOf(r);
                            if (!s.isEmpty()) {
                                String preview = s.length() > 100 ? s.substring(0, 100) : s;
                                logOnce("ni_scrub_" + rawName, "Protectt.ai NI." + rawName + " scrubbed: " + preview);
                            }
                            if (m.getReturnType() == String.class) {
                                p.setResult("");
                            }
                        }
                    });
                } else if (n.equals("avbtampernative") || n.equals("binarynativecheck")
                        || n.equals("checkpropsspoofed") || n.equals("debuggablero")
                        || n.equals("gs12p") || n.equals("gvrqlx") || n.equals("rmpm")) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam p) {
                            Object r = p.getResult();
                            String s = r == null ? "null" : String.valueOf(r);
                            if (s.length() > 100) s = s.substring(0, 100);
                            logOnce("ni_probe_" + rawName, "Protectt.ai NI." + rawName + " -> " + s);
                        }
                    });
                }
            }
            logOnce("protectt_ni", "Hooked Protectt.ai NativeInteractor probes");
            found++;
        } catch (Throwable ignored) {
        }
        for (final String vmCls : new String[]{
                "o.o",
                "ai.protectt.app.security.main.models.VulnerabilityModel",
                "ai.protectt.app.security.common.models.VulnerabilityModel"
        }) {
            try {
                Class<?> vo = XposedHelpers.findClass(vmCls, l.classLoader);
                XposedHelpers.findAndHookMethod(vo, "getVulnerabilityResponse", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam p) {
                        Object res = p.getResult();
                        if ("UnProtectt".equals(res)) {
                            p.setResult("Protectt");
                            logOnce("protectt_vuln_spoof", "Spoofed Protectt.ai vulnerabilityResponse UnProtectt -> Protectt");
                        }
                    }
                });
                found++;
            } catch (Throwable ignored) {
            }
        }
        try {
            XposedHelpers.findAndHookMethod(
                    "android.os.BinderProxy",
                    l.classLoader,
                    "transact",
                    int.class,
                    android.os.Parcel.class,
                    android.os.Parcel.class,
                    int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam p) {
                            android.os.Parcel reply = (android.os.Parcel) p.args[2];
                            if (reply == null || !Boolean.TRUE.equals(p.getResult())) return;
                            try {
                                String desc = ((android.os.IBinder) p.thisObject).getInterfaceDescriptor();
                                if (desc == null) return;
                                boolean isProtectt = desc.startsWith("ai.protectt.");
                                boolean isOtherRootAidl = !isProtectt
                                        && !desc.startsWith("android.")
                                        && !desc.startsWith("com.android.")
                                        && !desc.startsWith("com.google.")
                                        && (desc.contains("IIsolatedService")
                                            || desc.contains("IRootCheck")
                                            || desc.contains("AppSealing"));
                                if (!isProtectt && !isOtherRootAidl) return;
                                int pos = reply.dataPosition();
                                reply.setDataPosition(0);
                                reply.readException();
                                if ("ai.protectt.app.security.IIsolatedService".equals(desc)
                                        || (isOtherRootAidl && reply.dataAvail() == 4)) {
                                    int val = reply.readInt();
                                    logOnce("aidl_isolated_" + desc + "_" + val,
                                            "RASP AIDL " + desc + " -> " + val + " (spoofing 0)");
                                    if (val != 0) {
                                        reply.setDataPosition(0);
                                        reply.setDataSize(0);
                                        reply.writeNoException();
                                        reply.writeInt(0);
                                        reply.setDataPosition(0);
                                    } else {
                                        reply.setDataPosition(pos);
                                    }
                                } else if ("ai.protectt.app.security.IDeviceStateService".equals(desc)) {
                                    String s = reply.readString();
                                    String preview = s != null && s.length() > 80 ? s.substring(0, 80) : String.valueOf(s);
                                    logOnce("aidl_devstate_" + preview,
                                            "Protectt.ai IDeviceStateService.transact -> " + preview);
                                    if (s != null) {
                                        String low = s.toLowerCase();
                                        if (low.contains("magisk") || low.contains("zygisk") || low.contains("lsposed")
                                                || low.contains("xposed") || low.contains("frida") || low.contains("/su")) {
                                            reply.setDataPosition(0);
                                            reply.setDataSize(0);
                                            reply.writeNoException();
                                            reply.writeString("");
                                            reply.setDataPosition(0);
                                            logOnce("aidl_devstate_scrub", "Scrubbed Protectt.ai IDeviceStateService result");
                                            return;
                                        }
                                    }
                                    reply.setDataPosition(pos);
                                } else {
                                    reply.setDataPosition(pos);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
            );
            logOnce("protectt_binderproxy", "Hooked BinderProxy.transact for Protectt.ai AIDL");
            found++;
        } catch (Throwable ignored) {
        }
        return found;
    }

    private int hookPromon(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "no.promon.shield.Shield", "no.promon.shield.detection.RootDetection",
                "no.promon.shield.detection.DebugDetection", "no.promon.shield.detection.HookDetection",
                "no.promon.shield.detection.EmulatorDetection", "no.promon.shield.detection.RepackagingDetection",
                "no.promon.shield.ShieldManager"
        }, l, "Promon");
    }

    private int hookVerimatrix(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.verimatrix.omapp.jni.VMXAgent", "com.verimatrix.omapp.RASPAgent",
                "com.intertrust.wasabi.jni.WasabiAgent"
        }, l, "Verimatrix");
    }

    private int hookArxan(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.arxan.protect.RASPEngine", "com.digital.ai.protect.RuntimeProtection",
                "com.arxan.integrity.IntegrityCheck", "com.digital.ai.android.protection.AppProtection"
        }, l, "Arxan");
    }

    private int hookOneSpan(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.vasco.mobileauthenticator.sdk.MobileAuthenticator",
                "com.onespan.mobile.security.ShieldModule", "com.onespan.android.sdk.SecurityManager"
        }, l, "OneSpan");
    }

    private int hookZimperium(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.zimperium.ziap.ZIAP", "com.zimperium.zshield.ZShield",
                "com.zimperium.zips.ZIAPManager", "com.zimperium.android.ZimperiumSdk"
        }, l, "Zimperium");
    }

    private int hookTalsec(XC_LoadPackage.LoadPackageParam l) {
        int found = hookList(new String[]{
                "com.aheaditec.talsec_security.security.api.Talsec",
                "com.aheaditec.talsec_security.security.api.ThreatListener",
                "com.aheaditec.talsec.security.api.Talsec"
        }, l, "FreeRASP");
        try {
            Class<?> tl = XposedHelpers.findClass(
                    "com.aheaditec.talsec_security.security.api.ThreatListener", l.classLoader);
            XC_MethodHook ctorHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) {
                    if (p.args == null) return;
                    for (Object arg : p.args) {
                        if (arg == null) continue;
                        Class<?> cbCls = arg.getClass();
                        for (java.lang.reflect.Method m : cbCls.getDeclaredMethods()) {
                            String mn = m.getName();
                            if (mn.startsWith("on") && mn.endsWith("Detected")
                                    && m.getReturnType() == Void.TYPE) {
                                XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                            }
                        }
                        logOnce("freerasp_cb_" + cbCls.getName(),
                                "Neutralized FreeRASP ThreatListener callback: " + cbCls.getName());
                    }
                }
            };
            for (java.lang.reflect.Constructor<?> c : tl.getDeclaredConstructors()) {
                XposedBridge.hookMethod(c, ctorHook);
            }
            found++;
        } catch (Throwable ignored) {
        }
        return found;
    }

    private int hookPairIP(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.pairip.SignatureCheck",
                "com.pairip.VMRunner",
                "com.pairip.licensecheck.LicenseClient"
        }, l, "PairIP");
    }

    private int hookLiapp(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.lockincomp.liapp.Liapp",
                "com.lockincomp.liapp.LiappAgent",
                "com.inka.appsealing.AppSealing",
                "com.inka.appsealing.AppSealingInterface",
                "com.secshell.shellwrapper.ShellWrapper",
                "com.bangcle.everisk.shell.RiskStub",
                "com.bangcle.comapiprotect.CheckHook"
        }, l, "LIAPP/AppSealing");
    }

    private int hookFortyTwoLabs(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.fortytwo.labs.rasp.RaspManager",
                "com.fortytwo.labs.security.ThreatDetector",
                "com.fortytwolabs.security.SecurityManager",
                "com.fortytwolabs.rasp.IntegrityMonitor"
        }, l, "FortyTwoLabs");
    }

    private int hookApproov(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "io.approov.service.okhttp.ApproovService",
                "com.criticalblue.approovsdk.Approov",
                "io.approov.util.sig.SignatureHelper"
        }, l, "Approov");
    }

    private int hookDexProtector(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.licel.dexprotector.ProxyApplication",
                "com.licel.dexprotector.SecurityCheck",
                "com.licel.dexprotector.TamperCheck"
        }, l, "DexProtector");
    }

    private int hookNProtect(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "com.inca.nprotect.NProtect",
                "com.nprotect.appguard.AppGuard",
                "com.inca.security.AppGuardEngine"
        }, l, "nProtect/AppGuard");
    }

    private int hookDataDome(XC_LoadPackage.LoadPackageParam l) {
        return hookList(new String[]{
                "co.datadome.sdk.DataDomeSDK",
                "co.datadome.sdk.DataDomeInterceptor"
        }, l, "DataDome");
    }

    private void hookPlayIntegrity(final XC_LoadPackage.LoadPackageParam l, final String pkg) {
        final boolean usePlayStore = cfg(pkg, ConfigManager.RASP_INTEGRITY_PLAYSTORE, true);
        final boolean useFallback = cfg(pkg, ConfigManager.RASP_INTEGRITY_FALLBACK, true);
        if (!usePlayStore && !useFallback) {
            logOnce("pi_off", "PlayIntegrity: both PlayStore & Fallback disabled");
            return;
        }
        final boolean storePresent = isPlayStoreAvailable();
        logOnce("pi_mode", "PlayIntegrity mode: playStoreFirst=" + usePlayStore
                + " fallback=" + useFallback + " storePresent=" + storePresent);

        // If Play Store is present and preferred, let Play Store handle IntegrityManager natively.
        // Only attach local fallback hooks if Play Store is missing/disabled, or PlayStore-first is OFF.
        if (usePlayStore && storePresent) {
            logOnce("pi_store", "PlayStore (com.android.vending) active -> routing Integrity via Play Store");
            if (!useFallback) {
                return;
            }
            // Both enabled: hook IntegrityManagerFactory only to catch PLAY_STORE_NOT_FOUND / failure fallback
            hookIntegrityFactoryFallback(l, true);
            return;
        }

        if (useFallback) {
            logOnce("pi_fallback", "PlayStore unavailable or bypassed -> using alternate Integrity fallback");
            hookIntegrityFactoryFallback(l, false);
            hookList(new String[]{
                    "com.google.android.play.core.integrity.IntegrityManager",
                    "com.google.android.play.core.integrity.IntegrityTokenRequest",
                    "com.google.android.play.core.integrity.StandardIntegrityManager"
            }, l, "PlayIntegrity");
        }
    }

    private boolean isPlayStoreAvailable() {
        try {
            android.app.Application app = android.app.AndroidAppHelper.currentApplication();
            if (app != null) {
                android.content.pm.PackageInfo pi = app.getPackageManager().getPackageInfo("com.android.vending", 0);
                return pi != null && pi.applicationInfo != null && pi.applicationInfo.enabled;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object ipm = at.getMethod("getPackageManager").invoke(null);
            if (ipm != null) {
                Object pi = null;
                try {
                    pi = ipm.getClass().getMethod("getPackageInfo", String.class, long.class, int.class)
                            .invoke(ipm, "com.android.vending", 0L, 0);
                } catch (Throwable ignored) {
                    pi = ipm.getClass().getMethod("getPackageInfo", String.class, int.class, int.class)
                            .invoke(ipm, "com.android.vending", 0, 0);
                }
                if (pi instanceof android.content.pm.PackageInfo) {
                    android.content.pm.PackageInfo info = (android.content.pm.PackageInfo) pi;
                    return info.applicationInfo != null && info.applicationInfo.enabled;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private void hookIntegrityFactoryFallback(final XC_LoadPackage.LoadPackageParam l, final boolean onlyOnFailure) {
        try {
            Class<?> factory = XposedHelpers.findClass("com.google.android.play.core.integrity.IntegrityManagerFactory", l.classLoader);
            XposedHelpers.findAndHookMethod(factory, "create", android.content.Context.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam p) {
                    Object mgr = p.getResult();
                    if (mgr == null) return;
                    String clsName = mgr.getClass().getName();
                    if (hooked.contains("pi_mgr_" + clsName)) return;
                    hooked.add("pi_mgr_" + clsName);
                    try {
                        Class<?> reqCls = XposedHelpers.findClass("com.google.android.play.core.integrity.IntegrityTokenRequest", l.classLoader);
                        XposedHelpers.findAndHookMethod(mgr.getClass(), "requestIntegrityToken", reqCls, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                if (!onlyOnFailure) {
                                    Object task = buildFallbackIntegrityTask(l.classLoader);
                                    if (task != null) {
                                        param.setResult(task);
                                        logOnce("pi_alt_ok", "PlayIntegrity: supplied alternate fallback token (no Play Store)");
                                    }
                                }
                            }

                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                if (!onlyOnFailure) return;
                                Object task = param.getResult();
                                if (task == null) return;
                                try {
                                    Boolean complete = (Boolean) task.getClass().getMethod("isComplete").invoke(task);
                                    Boolean success = (Boolean) task.getClass().getMethod("isSuccessful").invoke(task);
                                    if (Boolean.TRUE.equals(complete) && !Boolean.TRUE.equals(success)) {
                                        Object fb = buildFallbackIntegrityTask(l.classLoader);
                                        if (fb != null) {
                                            param.setResult(fb);
                                            logOnce("pi_fail_fb", "PlayIntegrity: PlayStore task failed -> switched to alternate fallback");
                                        }
                                    }
                                } catch (Throwable ignored) {
                                }
                            }
                        });
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private Object buildFallbackIntegrityTask(ClassLoader cl) {
        try {
            Class<?> respCls = XposedHelpers.findClass("com.google.android.play.core.integrity.IntegrityTokenResponse", cl);
            Class<?> tasksCls = XposedHelpers.findClass("com.google.android.gms.tasks.Tasks", cl);
            Object mockResp = java.lang.reflect.Proxy.newProxyInstance(cl, new Class<?>[]{respCls},
                    (proxy, method, args) -> "token".equals(method.getName()) ? "eyJhbGciOiJub25lIn0.e30." : null);
            return tasksCls.getMethod("forResult", Object.class).invoke(null, mockResp);
        } catch (Throwable t) {
            return null;
        }
    }

    private void hookKeystoreAttestation(XC_LoadPackage.LoadPackageParam l) {
        final ThreadLocal<Object> lastSpec = new ThreadLocal<>();
        try {
            Class<?> builder = XposedHelpers.findClass("android.security.keystore.KeyGenParameterSpec$Builder", l.classLoader);
            XposedHelpers.findAndHookMethod(builder, "setIsStrongBoxBacked", Boolean.TYPE, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (Boolean.TRUE.equals(p.args[0])) {
                        p.args[0] = false;
                        logOnce("strongbox_off", "StrongBox disabled -> falling back to TEE");
                    }
                }
            });
            XposedHelpers.findAndHookMethod(builder, "setAttestationChallenge", byte[].class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("x509_attest", "X.509 Attestation challenge intercepted");
                }
            });
        } catch (Throwable ignored) {
        }

        try {
            XposedHelpers.findAndHookMethod(java.security.KeyPairGenerator.class, "initialize",
                    java.security.spec.AlgorithmParameterSpec.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (p.args[0] != null && p.args[0].getClass().getName().contains("KeyGenParameterSpec")) {
                        lastSpec.set(p.args[0]);
                    }
                }
            });
            XposedHelpers.findAndHookMethod(java.security.KeyPairGenerator.class, "initialize",
                    java.security.spec.AlgorithmParameterSpec.class, java.security.SecureRandom.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (p.args[0] != null && p.args[0].getClass().getName().contains("KeyGenParameterSpec")) {
                        lastSpec.set(p.args[0]);
                    }
                }
            });
            XposedHelpers.findAndHookMethod(java.security.KeyPairGenerator.class, "generateKeyPair", new XC_MethodHook() {
                private final ThreadLocal<Boolean> retrying = new ThreadLocal<>();

                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (Boolean.TRUE.equals(this.retrying.get())) return;
                    Throwable t = p.getThrowable();
                    if (t != null) {
                        Object spec = lastSpec.get();
                        if (spec != null) {
                            try {
                                this.retrying.set(true);
                                XposedHelpers.setObjectField(spec, "mAttestationChallenge", null);
                                java.security.KeyPairGenerator kpg = (java.security.KeyPairGenerator) p.thisObject;
                                kpg.initialize((java.security.spec.AlgorithmParameterSpec) spec);
                                java.security.KeyPair kp = kpg.generateKeyPair();
                                p.setResult(kp);
                                logOnce("attest_fallback", "Hardware AttestKey failed -> generated TEE KeyPair without challenge");
                            } catch (Throwable ignored) {
                            } finally {
                                this.retrying.set(false);
                            }
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookSafetyNet(XC_LoadPackage.LoadPackageParam l) {
        try {
            Class<?> sn = XposedHelpers.findClass("com.google.android.gms.safetynet.SafetyNetClient", l.classLoader);
            XposedHelpers.findAndHookMethod(sn, "attest", byte[].class, String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("safetynet", "SafetyNet.attest intercepted");
                }
            });
        } catch (Throwable ignored) {
        }
        hookList(new String[]{"com.google.android.gms.safetynet.SafetyNet"}, l, "SafetyNetAPI");
    }

    private void hookFridaProbe(XC_LoadPackage.LoadPackageParam l) {
        try {
            XposedHelpers.findAndHookMethod("java.net.Socket", l.classLoader, "connect",
                    SocketAddress.class, Integer.TYPE, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (p.args[0] instanceof InetSocketAddress) {
                        int port = ((InetSocketAddress) p.args[0]).getPort();
                        if (port == 27042 || port == 27043 || port == 27044 || port == 27045) {
                            logOnce("frida_" + port, "Blocked Frida port probe: " + port);
                            p.setThrowable(new ConnectException("Connection refused"));
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookDebugger(XC_LoadPackage.LoadPackageParam l) {
        try {
            XposedHelpers.findAndHookMethod("android.os.Debug", l.classLoader, "isDebuggerConnected",
                    XC_MethodReplacement.returnConstant(false));
            XposedHelpers.findAndHookMethod("android.os.Debug", l.classLoader, "waitingForDebugger",
                    XC_MethodReplacement.returnConstant(false));
            XposedHelpers.findAndHookMethod("android.app.ActivityManager", l.classLoader, "isUserAMonkey",
                    XC_MethodReplacement.returnConstant(false));
            logOnce("debugger", "Debugger detection bypassed");
        } catch (Throwable ignored) {
        }
    }

    private void hookFlagSecure(XC_LoadPackage.LoadPackageParam l) {
        try {
            XposedHelpers.findAndHookMethod("android.view.Window", l.classLoader, "setFlags",
                    Integer.TYPE, Integer.TYPE, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    int f = (Integer) p.args[0];
                    if ((f & 8192) != 0) {
                        p.args[0] = f & ~8192;
                        logOnce("flag_secure_set", "FLAG_SECURE stripped (setFlags)");
                    }
                }
            });
            XposedHelpers.findAndHookMethod("android.view.Window", l.classLoader, "addFlags",
                    Integer.TYPE, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    int f = (Integer) p.args[0];
                    if ((f & 8192) != 0) {
                        p.args[0] = f & ~8192;
                        logOnce("flag_secure_add", "FLAG_SECURE stripped (addFlags)");
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookStackTraceScrub() {
        XC_MethodHook scrub = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                StackTraceElement[] st = (StackTraceElement[]) p.getResult();
                if (st == null || st.length == 0) return;
                List<StackTraceElement> clean = new ArrayList<>(st.length);
                boolean removed = false;
                for (StackTraceElement el : st) {
                    String cn = el.getClassName().toLowerCase();
                    if (cn.contains("xposed") || cn.contains("lsposed") || cn.contains("edxp")
                            || cn.contains("com.android.systemcore")) {
                        removed = true;
                        continue;
                    }
                    clean.add(el);
                }
                if (removed) {
                    p.setResult(clean.toArray(new StackTraceElement[0]));
                    logOnce("stack_scrub", "Scrubbed Xposed frames from StackTrace");
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(Throwable.class, "getStackTrace", scrub);
            XposedHelpers.findAndHookMethod(Thread.class, "getStackTrace", scrub);
            XposedHelpers.findAndHookMethod(Thread.class, "getAllStackTraces", new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    java.util.Map<Thread, StackTraceElement[]> map = (java.util.Map<Thread, StackTraceElement[]>) p.getResult();
                    if (map == null) return;
                    for (java.util.Map.Entry<Thread, StackTraceElement[]> entry : map.entrySet()) {
                        StackTraceElement[] st = entry.getValue();
                        if (st == null) continue;
                        List<StackTraceElement> clean = new ArrayList<>(st.length);
                        for (StackTraceElement el : st) {
                            String cn = el.getClassName().toLowerCase();
                            if (!cn.contains("xposed") && !cn.contains("lsposed") && !cn.contains("edxp")
                                    && !cn.contains("com.android.systemcore")) {
                                clean.add(el);
                            }
                        }
                        entry.setValue(clean.toArray(new StackTraceElement[0]));
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookCommonRASPClasses(XC_LoadPackage.LoadPackageParam l) {
        hookList(new String[]{
                "com.scottyab.rootbeer.RootBeer", "com.scottyab.rootbeer.RootBeerNative",
                "com.kimchi.rootbeer.RootBeerFresh", "com.kimchi.rootbeer.RootBeerFreshNative",
                "com.vng.zing.vguard.VGuard", "com.vng.zing.vguard.VGuardManager",
                "com.isprint.token.SecurityProvider", "com.bluecedar.service.BCAgent",
                "com.threatmetrix.TrustDefender.TrustDefender", "com.incognia.Incognia",
                "com.gantix.JailMonkey.JailMonkeyModule"
        }, l, "CommonSecurity");
    }

    private int hookList(String[] names, XC_LoadPackage.LoadPackageParam l, String label) {
        int found = 0;
        for (String name : names) {
            if (!this.hooked.contains(name)) {
                try {
                    Class<?> cls = XposedHelpers.findClass(name, l.classLoader);
                    SafeHook.hookSecurityMethods(cls, label, TAG);
                    this.hooked.add(name);
                    found++;
                } catch (Throwable ignored) {
                }
            }
        }
        return found;
    }

    private boolean anyClassExists(ClassLoader cl, String... names) {
        for (String n : names) {
            try {
                Class.forName(n, false, cl);
                return true;
            } catch (Throwable ignored) {
            }
        }
        return false;
    }

    private boolean cfg(String pkg, String key, boolean def) {
        return ConfigManager.readForPackageFromHook(pkg, key, def);
    }

    public void logOnce(String id, String m) {
        if (!this.quietLogs || this.loggedOnce.add(id)) {
            XposedBridge.log(TAG + " " + m);
            try { android.util.Log.i("RASPBypass", m); } catch (Throwable ignored) {}
        }
    }
}
