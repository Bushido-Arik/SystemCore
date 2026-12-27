package com.android.systemcore.agent;

import android.content.Context;
import android.provider.Settings;
import com.android.systemcore.ConfigManager;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.concurrent.TimeUnit;
import java.util.List;

public class OfflineAIAssistant {

    public static String getQuickHealthHint(ConfigManager cfg) {
        if (cfg == null) return "AI MONITOR: Initializing...";
        boolean ssl = cfg.getBool(ConfigManager.SSL_MASTER, true);
        boolean globalTm = cfg.getBool(ConfigManager.SSL_GLOBAL_TM, false);
        boolean smart = cfg.getBool(ConfigManager.SMART_DETECT_ONLY, true);
        boolean lazy = cfg.getBool(ConfigManager.LAZY_HOOKS, true);
        boolean fired = cfg.getBool(ConfigManager.HOOK_FIRED, false);

        if (ssl && globalTm) {
            return "AI HINT: Global TrustManager is ON — turn OFF if using Burp/mitmproxy";
        }
        if (!lazy) {
            return "AI HINT: Lazy Hooks OFF — enable if target app crashes on startup";
        }
        if (!smart) {
            return "AI HINT: Smart Detected-Only OFF — enable to prevent hook overlap";
        }
        if (!fired) {
            return "AI MONITOR: Ready — force-stop & launch a scoped target app";
        }
        return "AI MONITOR: Optimal (" + cfg.getString(ConfigManager.LAST_TARGET, "active") + ")";
    }

    public static boolean needsNativeFrida(AppAnalyzer.AppProfile profile) {
        if (profile == null || profile.nativeLibs == null) return false;
        for (String lib : profile.nativeLibs) {
            String l = lib.toLowerCase();
            if (l.contains("flutter") || l.contains("cronet") || l.contains("pairip")
                    || l.contains("fortytwo") || l.contains("dexguard") || l.contains("appdome")
                    || l.contains("shield") || l.contains("talsec") || l.contains("liapp")) {
                return true;
            }
        }
        return false;
    }

    public static String diagnose(Context ctx, String rawQuery, AppAnalyzer.AppProfile profile, ProtectionDetector.DetectionResult detection) {
        String q = rawQuery == null ? "" : rawQuery.toLowerCase().trim();
        ConfigManager cfg = new ConfigManager(ctx);
        boolean fired = cfg.getBool(ConfigManager.HOOK_FIRED, false);
        boolean ssl = cfg.getBool(ConfigManager.SSL_MASTER, true);
        boolean globalTm = cfg.getBool(ConfigManager.SSL_GLOBAL_TM, false);
        boolean lazy = cfg.getBool(ConfigManager.LAZY_HOOKS, true);
        boolean smart = cfg.getBool(ConfigManager.SMART_DETECT_ONLY, true);
        String target = cfg.getString(ConfigManager.TARGET_PKG, "");
        String lastTarget = cfg.getString(ConfigManager.LAST_TARGET, "none");
        String hookCount = cfg.getString(ConfigManager.HOOK_COUNT, "0");
        String recentLog = readRecentLogs();

        StringBuilder sb = new StringBuilder();

        if (q.contains("attest") || q.contains("x509") || q.contains("cert") || q.contains("keybox")) {
            sb.append("X.509 Attestation & Certificate Installation Diagnosis:\n");
            sb.append("• 'Invalid certificate installation': Apps scan AndroidCAStore for user: aliases or /data/misc/user/0/cacerts-added.\n");
            sb.append("  -> System Core hides user: CA aliases & cacerts-added automatically (Hide User CA Certs = ON).\n");
            sb.append("  -> Install Burp CA in the System/APEX store (e.g. AlwaysTrustUserCerts Magisk module) instead of User store.\n");
            sb.append("• 'X.509 Key Attestation' (OID 1.3.6.1.4.1.11129.2.1.17): Hardware TEE signs bootloader lock state.\n");
            sb.append("  -> Java hooks cannot forge Google TEE signatures for remote servers; use TrickyStore (Zygisk) with a valid keybox.xml + Shamiko.\n");
        } else if (q.contains("traffic") || q.contains("burp") || q.contains("proxy") || q.contains("not showing") || q.contains("ssl")) {
            sb.append("SSL & Traffic Diagnosis:\n");
            if (!ssl) {
                sb.append("• SSL Master switch is OFF. Enable SSL Pinning Bypass.\n");
            }
            if (globalTm) {
                sb.append("• Global TrustManager is ON — this can interfere with Burp/mitmproxy. Switch to PROXY MODE.\n");
            }
            if (!fired) {
                sb.append("• No hook execution reported yet. Verify target app is enabled in LSPosed scope, then Force-Stop & Launch.\n");
            } else {
                sb.append("• Hooks fired on ").append(lastTarget).append(" (").append(hookCount).append(" modules).\n");
            }
            if (profile != null && hasLib(profile, "flutter")) {
                sb.append("• libflutter.so detected! Flutter uses native BoringSSL (bypasses Java SSL). Tap GENERATE FRIDA SCRIPT.\n");
            } else if (profile != null && hasLib(profile, "cronet")) {
                sb.append("• libcronet.so detected! Cronet may use native BoringSSL. Tap GENERATE FRIDA SCRIPT if traffic still drops.\n");
            } else {
                sb.append("• Check device WiFi proxy -> PC IP:8080 and ensure Burp CA cert is installed in System store.\n");
            }
        } else if (q.contains("crash") || q.contains("close") || q.contains("stop") || q.contains("hang")) {
            sb.append("Crash & Stability Diagnosis:\n");
            if (!lazy) {
                sb.append("• Lazy Hooks is OFF! Enable Lazy Hooks so hooks attach after attachBaseContext.\n");
            }
            if (!smart) {
                sb.append("• Smart Detected-Only is OFF. Enable it and run ANALYSE APK -> APPLY PROFILE to stop hook overlap.\n");
            }
            if (detection != null && detection.appType.contains("BANKING")) {
                sb.append("• Banking/RASP app detected. Enable StackTrace Xposed Scrub + pair with Shamiko & Zygisk DenyList.\n");
            }
            sb.append("• Last logcat snippet:\n").append(recentLog);
        } else if (q.contains("flutter") || q.contains("frida") || q.contains("native") || q.contains("cronet") || q.contains("pairip")) {
            sb.append("Native (.so) & Frida Guidance:\n");
            sb.append("• Java Xposed hooks cover JVM/Conscrypt/OkHttp/WebView.\n");
            sb.append("• Native libraries (libflutter.so, libcronet.so, libpairipx.so, RASP .so) verify TLS or integrity in C/C++.\n");
            sb.append("• Use the GENERATE FRIDA SCRIPT button below to get a custom .js hook for this app.\n");
        } else if (q.contains("root") || q.contains("magisk") || q.contains("ksu") || q.contains("detect")) {
            sb.append("Root & Environment Diagnosis:\n");
            sb.append("• Root Master: ").append(cfg.getBool(ConfigManager.ROOT_MASTER, true) ? "ON" : "OFF").append("\n");
            sb.append("• Magisk/KernelSU/APatch packages & paths are hidden when Root PM + Root File are ON.\n");
            sb.append("• If app still detects root via native syscalls/Play Integrity, enable Shamiko + Zygisk DenyList.\n");
        } else {
            sb.append("System Core Offline AI Health Check:\n");
            sb.append("• Target Filter: ").append(target.isEmpty() ? "ALL SCOPED" : target).append("\n");
            sb.append("• Last Hooked: ").append(lastTarget).append(" (").append(hookCount).append(" hooks)\n");
            sb.append("• Lazy: ").append(lazy).append(" | Smart-Only: ").append(smart).append(" | GlobalTM: ").append(globalTm).append("\n");
            sb.append("• Recent Logs:\n").append(recentLog);
        }
        return sb.toString().trim();
    }

    public static String generateFridaScript(AppAnalyzer.AppProfile profile, ProtectionDetector.DetectionResult detection) {
        String pkg = profile != null ? profile.packageName : "com.target.app";
        boolean hasFlutter = profile != null && hasLib(profile, "flutter");
        boolean hasCronet = profile != null && hasLib(profile, "cronet");
        boolean hasPairip = profile != null && (hasLib(profile, "pairip") || hasDetection(detection, "pairip_rasp"));

        StringBuilder js = new StringBuilder();
        js.append("// System Core v1.0 — Auto-Generated Frida Native Bypass\n");
        js.append("// Target: ").append(pkg).append("\n");
        js.append("// Run: frida -U -f ").append(pkg).append(" -l bypass_native.js\n\n");
        js.append("'use strict';\n\n");

        if (hasFlutter) {
            js.append("// [1] Flutter BoringSSL Native Pinning Bypass (ARM64)\n");
            js.append("function hookFlutter() {\n");
            js.append("  const m = Process.findModuleByName('libflutter.so');\n");
            js.append("  if (!m) return setTimeout(hookFlutter, 500);\n");
            js.append("  console.log('[+] libflutter.so loaded at ' + m.base);\n");
            js.append("  const pattern = 'FF 03 05 D1 FC 6F 0F A9'; // common ssl_crypto_x509_session_verify_cert_chain prologue\n");
            js.append("  Memory.scan(m.base, m.size, pattern, {\n");
            js.append("    onMatch(addr) {\n");
            js.append("      console.log('[+] Patching Flutter BoringSSL verify at ' + addr);\n");
            js.append("      Interceptor.replace(addr, new NativeCallback(() => 1, 'int', ['pointer', 'pointer']));\n");
            js.append("    }\n");
            js.append("  });\n");
            js.append("}\n");
            js.append("setImmediate(hookFlutter);\n\n");
        }

        if (hasCronet) {
            js.append("// [2] Chromium Cronet Native SSL Bypass\n");
            js.append("function hookCronet() {\n");
            js.append("  const m = Process.findModuleByName('libcronet.so');\n");
            js.append("  if (!m) return setTimeout(hookCronet, 500);\n");
            js.append("  console.log('[+] libcronet.so loaded at ' + m.base);\n");
            js.append("  const sym = Module.findExportByName('libcronet.so', 'SSL_CTX_set_custom_verify');\n");
            js.append("  if (sym) {\n");
            js.append("    Interceptor.attach(sym, {\n");
            js.append("      onEnter(args) { args[2] = new NativeCallback(() => 0, 'int', ['pointer', 'pointer']); }\n");
            js.append("    });\n");
            js.append("    console.log('[+] Hooked Cronet SSL_CTX_set_custom_verify');\n");
            js.append("  }\n");
            js.append("}\n");
            js.append("setImmediate(hookCronet);\n\n");
        }

        if (hasPairip) {
            js.append("// [3] Google Play PairIP / Native Anti-Tamper Guard\n");
            js.append("const dlopen = Module.findExportByName(null, 'android_dlopen_ext');\n");
            js.append("if (dlopen) {\n");
            js.append("  Interceptor.attach(dlopen, {\n");
            js.append("    onEnter(args) {\n");
            js.append("      const path = args[0].readCString();\n");
            js.append("      if (path && path.indexOf('pairip') !== -1) console.log('[*] Loaded PairIP: ' + path);\n");
            js.append("    }\n");
            js.append("  });\n");
            js.append("}\n\n");
        }

        js.append("// [4] Native Root & Frida String Hiding (fopen / strstr)\n");
        js.append("const fopen = Module.findExportByName('libc.so', 'fopen');\n");
        js.append("if (fopen) {\n");
        js.append("  Interceptor.attach(fopen, {\n");
        js.append("    onEnter(args) {\n");
        js.append("      const p = args[0].readCString();\n");
        js.append("      if (p && (p.includes('/su') || p.includes('magisk') || p.includes('frida'))) {\n");
        js.append("        args[0].writeUtf8String('/system/nonexistent');\n");
        js.append("      }\n");
        js.append("    }\n");
        js.append("  });\n");
        js.append("}\n");
        return js.toString();
    }

    private static boolean hasLib(AppAnalyzer.AppProfile p, String substr) {
        for (String l : p.nativeLibs) {
            if (l.toLowerCase().contains(substr)) return true;
        }
        return false;
    }

    private static boolean hasDetection(ProtectionDetector.DetectionResult d, String id) {
        if (d == null) return false;
        for (ProtectionDetector.Detection det : d.detections) {
            if (det.signature.id.equals(id)) return true;
        }
        return false;
    }

    public static String checkProxySetup(Context ctx) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Burp / mitmproxy Setup Check ===\n\n");
        String globalProxy = "";
        try {
            globalProxy = Settings.Global.getString(ctx.getContentResolver(), "http_proxy");
        } catch (Throwable ignored) {
        }
        String sysHost = System.getProperty("http.proxyHost", "");
        String sysPort = System.getProperty("http.proxyPort", "");
        if (globalProxy != null && !globalProxy.isEmpty()) {
            sb.append("✓ Global HTTP Proxy: ").append(globalProxy).append("\n");
        } else if (sysHost != null && !sysHost.isEmpty()) {
            sb.append("✓ System Proxy: ").append(sysHost).append(":").append(sysPort).append("\n");
        } else {
            sb.append("⚠ HTTP Proxy: NOT SET (Set WiFi Proxy → PC IP:8080)\n");
        }

        ConfigManager cfg = new ConfigManager(ctx);
        boolean globalTm = cfg.getBool(ConfigManager.SSL_GLOBAL_TM, false);
        sb.append(globalTm ? "⚠ Global TrustManager: ON (disable for Burp)\n" : "✓ Global TrustManager: OFF (Proxy-safe)\n");

        int userCerts = countFiles("/data/misc/user/0/cacerts-added");
        int sysCerts = countFiles("/system/etc/security/cacerts");
        int apexCerts = countFiles("/apex/com.android.conscrypt/cacerts");
        sb.append("\nCA Certificate Store:\n");
        sb.append("• User certs: ").append(userCerts).append("\n");
        sb.append("• System certs: ").append(sysCerts).append("\n");
        if (apexCerts > 0) {
            sb.append("• APEX Conscrypt certs (Android 14+): ").append(apexCerts).append("\n");
        }
        sb.append("\nTip: For Android 7+, install Burp CA in System/APEX store (e.g. Magisk AlwaysTrustUserCerts) or keep TrustManagerImpl + SSLContext.init hooks ON.");
        return sb.toString();
    }

    public static String checkIntegrityEnv(String targetPkg) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Play Integrity & Hardware TEE Check ===\n\n");

        String uidCheck = runQuickSu("id");
        if (!uidCheck.contains("uid=0")) {
            sb.append("✗ Root (su): NOT GRANTED to System Core\n");
            sb.append("→ Tap 'Request Root (su)' below, OR open Magisk / KernelSU / APatch / Vector → Superuser → grant root to System Core.\n");
            sb.append("→ Make sure System Core is NOT in Zygisk DenyList / Umount.\n");
            return sb.toString();
        }
        String rootMgr = runQuickSu("if [ -d /data/adb/ksu ]; then echo KernelSU; elif [ -d /data/adb/ap ]; then echo APatch; else echo Magisk; fi");
        sb.append("✓ Root (su): GRANTED (").append(rootMgr.isEmpty() ? "uid=0" : rootMgr).append(")\n");

        String modules = runQuickSu("ls /data/adb/modules 2>/dev/null | tr '\n' ' '; grep -hiE '^(id|name)=' /data/adb/modules/*/module.prop 2>/dev/null | tr '\n' ' '");
        String modLower = modules.toLowerCase();
        String trickyDir = runQuickSu("test -d /data/adb/tricky_store && echo YES || echo NO");
        boolean hasTricky = "YES".equals(trickyDir) || modLower.contains("tricky");
        boolean hasPif = modLower.contains("playintegrity") || modLower.contains("pif") || modLower.contains("play integrity");
        boolean hasShamiko = modLower.contains("shamiko");
        String hasKeybox = runQuickSu("test -s /data/adb/tricky_store/keybox.xml && echo YES || echo NO");
        String targetTxt = runQuickSu("cat /data/adb/tricky_store/target.txt 2>/dev/null | tr '\n' ' '");

        sb.append(hasTricky ? "✓ TrickyStore: INSTALLED\n" : "✗ TrickyStore: NOT FOUND\n");
        sb.append("YES".equals(hasKeybox) ? "✓ keybox.xml: PRESENT\n" : "✗ keybox.xml: MISSING (/data/adb/tricky_store/keybox.xml)\n");
        sb.append(hasPif ? "✓ PlayIntegrityFix: INSTALLED\n" : "⚠ PlayIntegrityFix: NOT FOUND\n");
        sb.append(hasShamiko ? "✓ Shamiko: INSTALLED\n" : "⚠ Shamiko: NOT FOUND\n");

        if (targetPkg != null && !targetPkg.isEmpty()) {
            boolean inTarget = targetTxt.contains(targetPkg) && targetTxt.contains("com.android.vending");
            sb.append(inTarget ? "✓ target.txt includes " + targetPkg + " & Vending\n"
                    : "⚠ target.txt missing " + targetPkg + " or com.android.vending\n");
        }
        return sb.toString();
    }

    public static String syncTrickyStoreTarget(String targetPkg) {
        String uidCheck = runQuickSu("id");
        if (!uidCheck.contains("uid=0")) {
            return "Grant Root (su) to System Core in Magisk / KernelSU first.";
        }
        String check = runQuickSu("test -d /data/adb/tricky_store && echo OK || echo NO");
        if (!"OK".equals(check)) {
            return "TrickyStore folder (/data/adb/tricky_store) not found.";
        }
        String cmd = "touch /data/adb/tricky_store/target.txt && "
                + "for p in com.google.android.gms com.android.vending " + (targetPkg != null ? targetPkg : "") + "; do "
                + "grep -qxF \"$p\" /data/adb/tricky_store/target.txt || echo \"$p\" >> /data/adb/tricky_store/target.txt; "
                + "done && echo SYNCED";
        String res = runQuickSu(cmd);
        return "SYNCED".equals(res) ? "Added GMS, Vending & " + (targetPkg != null && !targetPkg.isEmpty() ? targetPkg : "target") + " to TrickyStore target.txt"
                : "Could not update target.txt";
    }

    public static String checkFridaServer() {
        String pid = runQuickSu("pidof frida-server");
        if (!pid.isEmpty()) {
            return "RUNNING (PID " + pid + ")";
        }
        String bin = runQuickSu("ls /data/local/tmp/frida* 2>/dev/null | head -n 1");
        if (!bin.isEmpty()) {
            return "STOPPED (found " + bin + ")";
        }
        return "NOT FOUND in /data/local/tmp";
    }

    public static String startFridaServer() {
        String bin = runQuickSu("ls /data/local/tmp/frida* 2>/dev/null | head -n 1");
        if (bin.isEmpty()) {
            return "frida-server binary not found in /data/local/tmp/";
        }
        runQuickSu("chmod 755 " + bin + " && nohup " + bin + " -D >/dev/null 2>&1 &");
        String pid = runQuickSu("pidof frida-server");
        return pid.isEmpty() ? "Attempted launch of " + bin : "Started frida-server (PID " + pid + ")";
    }

    private static int countFiles(String dirPath) {
        try {
            File d = new File(dirPath);
            String[] list = d.list();
            return list != null ? list.length : 0;
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static volatile String cachedSuPath = null;

    public static String findSuBinary() {
        if (cachedSuPath != null) return cachedSuPath;
        String[] candidates = {
                "/debug_ramdisk/su",
                "/data/adb/ksu/bin/su",
                "/data/adb/ap/bin/su",
                "su",
                "/sbin/su",
                "/system/xbin/su",
                "/system/bin/su",
                "/product/bin/su"
        };
        for (String c : candidates) {
            Process p = null;
            try {
                p = Runtime.getRuntime().exec(new String[]{c, "-c", "id"});
                BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String line = br.readLine();
                br.close();
                p.waitFor(2000, TimeUnit.MILLISECONDS);
                if (line != null && line.contains("uid=0")) {
                    cachedSuPath = c;
                    return c;
                }
            } catch (Throwable ignored) {
            } finally {
                if (p != null) {
                    try { p.destroyForcibly(); } catch (Throwable ignored) {}
                }
            }
        }
        return "/debug_ramdisk/su";
    }

    public static String requestRootAccess() {
        cachedSuPath = null;
        String[] candidates = {"/debug_ramdisk/su", "/data/adb/ksu/bin/su", "/data/adb/ap/bin/su", "su", "/sbin/su", "/system/xbin/su", "/system/bin/su"};
        for (String su : candidates) {
            Process p = null;
            try {
                p = Runtime.getRuntime().exec(new String[]{su});
                java.io.OutputStream os = p.getOutputStream();
                os.write("id\nexit\n".getBytes());
                os.flush();
                os.close();
                BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String line = br.readLine();
                br.close();
                p.waitFor(10000, TimeUnit.MILLISECONDS);
                if (line != null && line.contains("uid=0")) {
                    cachedSuPath = su;
                    return "✓ Root (" + su + ") GRANTED!";
                }
            } catch (Throwable ignored) {
            } finally {
                if (p != null) {
                    try { p.destroyForcibly(); } catch (Throwable ignored) {}
                }
            }
        }
        return "Root not granted. Check Magisk Settings -> Superuser Access = Apps and ADB, and ensure System Core is not in DenyList.";
    }

    private static String runQuickSu(String cmd) {
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{findSuBinary(), "-c", cmd});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line = br.readLine();
            br.close();
            p.waitFor(1500, TimeUnit.MILLISECONDS);
            return line != null ? line.trim() : "";
        } catch (Throwable ignored) {
            return "";
        } finally {
            if (p != null) {
                try { p.destroyForcibly(); } catch (Throwable ignored) {}
            }
        }
    }

    private static String readRecentLogs() {
        StringBuilder out = new StringBuilder();
        String[] cmds = {
                "logcat -d -t 400",
                "su -c 'logcat -d -t 400 | grep -iE \"CoreSvc|SSLBypass|RootBypass|RASPBypass\"'"
        };
        for (String cmd : cmds) {
            Process p = null;
            try {
                p = Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});
                final Process proc = p;
                final BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                final int[] count = {0};
                Thread reader = new Thread(() -> {
                    try {
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (count[0] < 8 && (line.contains("CoreSvc") || line.contains("SSLBypass")
                                    || line.contains("RootBypass") || line.contains("RASPBypass"))) {
                                out.append("  ").append(line).append("\n");
                                count[0]++;
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                });
                reader.start();
                reader.join(1000L);
                try { br.close(); } catch (Throwable ignored) {}
                proc.destroyForcibly();
                if (count[0] > 0) return out.toString();
            } catch (Throwable ignored) {
            } finally {
                if (p != null) {
                    try { p.destroyForcibly(); } catch (Throwable ignored) {}
                }
            }
        }
        return "  (no recent logcat entries readable from app context)\n";
    }
}
