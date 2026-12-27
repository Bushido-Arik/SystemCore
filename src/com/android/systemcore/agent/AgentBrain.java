package com.android.systemcore.agent;

import android.content.Context;
import android.text.TextUtils;
import com.android.systemcore.ConfigManager;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class AgentBrain {
    private final Context ctx;

    public enum ActionType {
        ENABLE_HOOK,
        DISABLE_HOOK,
        SET_PROXY_MODE,
        SET_LAZY_MODE,
        SET_TARGET
    }

    public enum Confidence {
        HIGH,
        MEDIUM,
        LOW
    }

    public static class Action {
        public final Confidence confidence;
        public final String key;
        public final String reason;
        public final ActionType type;
        public final boolean value;

        public Action(ActionType t, String key, boolean v, String reason, Confidence c) {
            this.type = t;
            this.key = key;
            this.value = v;
            this.reason = reason;
            this.confidence = c;
        }
    }

    public static class BypassPlan {
        public final List<Action> actions = new ArrayList<>();
        public final List<String> summary = new ArrayList<>();
        public final List<String> warnings = new ArrayList<>();
        public boolean applied = false;
        public String planTitle = "";

        public void log(String msg) {
            this.summary.add(msg);
        }

        public void warn(String msg) {
            this.warnings.add(msg);
        }
    }

    public AgentBrain(Context ctx) {
        this.ctx = ctx;
    }

    public BypassPlan buildPlan(AppAnalyzer.AppProfile profile, ProtectionDetector.DetectionResult detection) {
        BypassPlan plan = new BypassPlan();
        plan.planTitle = "Detected-only bypass plan for " + profile.appLabel;
        plan.log("=== Agent Analysis ===");
        plan.log("Target: " + profile.appLabel + " (" + profile.packageName + ")");
        plan.log("App type: " + detection.appType);
        plan.log(String.format(Locale.US, "Protection risk: %.1f/10 (%s)", detection.overallRisk, detection.riskLabel));
        plan.log("");

        // Master switches + Smart Detected-Only + Quiet Logs
        addAction(plan, ActionType.ENABLE_HOOK, ConfigManager.SSL_MASTER, true, "Enable SSL module", Confidence.HIGH);
        addAction(plan, ActionType.ENABLE_HOOK, ConfigManager.ROOT_MASTER, true, "Enable Root module", Confidence.HIGH);
        addAction(plan, ActionType.ENABLE_HOOK, ConfigManager.RASP_MASTER, true, "Enable RASP module", Confidence.HIGH);
        addAction(plan, ActionType.SET_LAZY_MODE, ConfigManager.LAZY_HOOKS, true, "Lazy hooks ON (attachBaseContext)", Confidence.HIGH);
        addAction(plan, ActionType.ENABLE_HOOK, ConfigManager.SMART_DETECT_ONLY, true, "Detected-Only Mode ON — prevents hook overlap & flooding", Confidence.HIGH);
        addAction(plan, ActionType.ENABLE_HOOK, ConfigManager.QUIET_LOGS, true, "Quiet Logs ON — deduplicates repeated hook logs", Confidence.HIGH);

        // Add all recommended keys from ProtectionDetector (baseline + detected signatures)
        for (String key : detection.recommendedKeys) {
            addAction(plan, ActionType.ENABLE_HOOK, key, true, "Selected for detected profile: " + key, Confidence.HIGH);
        }

        // Disable undetected heavy SDKs explicitly to prevent overlap
        String[] optionalKeys = {
                ConfigManager.SSL_OKHTTP2, ConfigManager.SSL_TRUSTKIT, ConfigManager.SSL_CRONET,
                ConfigManager.SSL_REACT_NATIVE, ConfigManager.SSL_KTOR, ConfigManager.SSL_BOUNCYCASTLE,
                ConfigManager.SSL_FLUTTER, ConfigManager.SSL_VOLLEY, ConfigManager.SSL_APACHE,
                ConfigManager.ROOT_MOCK_LOC, ConfigManager.ROOT_VPN_HIDE, ConfigManager.ROOT_INSTALLER,
                ConfigManager.RASP_APPDOME, ConfigManager.RASP_GUARDSQ, ConfigManager.RASP_PROTECT,
                ConfigManager.RASP_PROMON, ConfigManager.RASP_ZIMPERIUM, ConfigManager.RASP_TALSEC,
                ConfigManager.RASP_PAIRIP, ConfigManager.RASP_LIAPP, ConfigManager.RASP_FORTYTWO,
                ConfigManager.RASP_APPROOV, ConfigManager.RASP_DEXPROTECTOR, ConfigManager.RASP_NPROTECT,
                ConfigManager.RASP_DATADOME, ConfigManager.RASP_ARXAN,
                ConfigManager.RASP_VERIMATRIX, ConfigManager.RASP_ONESPAN, ConfigManager.RASP_STACKTRACE
        };
        for (String opt : optionalKeys) {
            if (!detection.recommendedKeys.contains(opt)) {
                addAction(plan, ActionType.DISABLE_HOOK, opt, false, "Not detected — skipped to avoid overhead: " + opt, Confidence.LOW);
            }
        }

        boolean proxyMode = detection.proxyModeRecommended;
        addAction(plan, ActionType.SET_PROXY_MODE, ConfigManager.SSL_GLOBAL_TM, !proxyMode,
                proxyMode ? "Proxy-Safe Mode: Global TrustManager OFF so Burp/mitmproxy traffic flows cleanly"
                        : "Global TrustManager ON (no pinning detected)",
                Confidence.HIGH);

        if (proxyMode) {
            plan.warn("SSL pinning detected — configure Burp Suite / mitmproxy:");
            plan.warn("  1. Install Burp CA cert as system cert");
            plan.warn("  2. Set WiFi proxy → PC IP:8080");
            plan.warn("  3. Force-stop & restart target app");
        }
        if (hasSig(detection, "flutter_ssl", 0.2f)) {
            plan.warn("FLUTTER APP: Native BoringSSL may also need Frida ssl_flutter_bypass.js.");
        }
        if (detection.appType.contains("BANKING")) {
            plan.warn("Banking/Fintech app — pair with Shamiko + Zygisk DenyList if needed.");
        }

        addAction(plan, ActionType.SET_TARGET, ConfigManager.TARGET_PKG, true,
                "Target locked to: " + profile.packageName, Confidence.HIGH);
        return plan;
    }

    public void applyPlan(BypassPlan plan, String targetPackage) {
        ConfigManager cfg = new ConfigManager(this.ctx);
        Map<String, Boolean> profileMap = new LinkedHashMap<>();
        for (Action a : plan.actions) {
            if (a.type == ActionType.SET_TARGET) {
                cfg.set(ConfigManager.TARGET_PKG, targetPackage);
            } else {
                cfg.set(a.key, a.value);
                profileMap.put(a.key, a.value);
            }
        }
        cfg.savePackageProfile(targetPackage, profileMap);
        cfg.set(ConfigManager.LAZY_HOOKS, true);
        cfg.set(ConfigManager.SMART_DETECT_ONLY, true);
        cfg.set(ConfigManager.QUIET_LOGS, true);
        plan.applied = true;
    }

    private void addAction(BypassPlan plan, ActionType type, String key, boolean value, String reason, Confidence conf) {
        plan.actions.add(new Action(type, key, value, reason, conf));
    }

    private boolean hasSig(ProtectionDetector.DetectionResult result, String id, float minConf) {
        for (ProtectionDetector.Detection d : result.detections) {
            if (d.signature.id.equals(id) && d.confidence >= minConf) {
                return true;
            }
        }
        return false;
    }
}
