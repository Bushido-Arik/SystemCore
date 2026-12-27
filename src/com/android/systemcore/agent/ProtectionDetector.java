package com.android.systemcore.agent;

import com.android.systemcore.ConfigManager;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ProtectionDetector {
    private static final Map<String, String> UNIQUE_PARTIAL_HINTS = new HashMap<>();
    private static final Set<String> UNIQUE_CLASS_SUFFIXES = new HashSet<>();

    public static class Detection {
        public final float confidence;
        public final List<String> evidence;
        public final AgentKnowledge.ProtectionSignature signature;

        public Detection(AgentKnowledge.ProtectionSignature sig, float conf, List<String> evidence) {
            this.signature = sig;
            this.confidence = conf;
            this.evidence = evidence;
        }
    }

    public static class DetectionResult {
        public final List<Detection> detections = new ArrayList<>();
        public float overallRisk = 0.0f;
        public String riskLabel = "NONE";
        public String appType = "UNKNOWN";
        public final List<String> recommendedKeys = new ArrayList<>();
        public boolean proxyModeRecommended = false;
        public boolean lazyHooksRequired = true;
        public final List<String> agentLog = new ArrayList<>();

        public void log(String msg) {
            this.agentLog.add(msg);
        }
    }

    static {
        // Only genuinely unique class names (never generic names like SecurityManager or RootDetector)
        UNIQUE_CLASS_SUFFIXES.add("CertificatePinner");
        UNIQUE_CLASS_SUFFIXES.add("TrustManagerImpl");
        UNIQUE_CLASS_SUFFIXES.add("PinningTrustManager");
        UNIQUE_CLASS_SUFFIXES.add("FlutterJNI");
        UNIQUE_CLASS_SUFFIXES.add("RootBeer");
        UNIQUE_CLASS_SUFFIXES.add("RootTools");
        UNIQUE_CLASS_SUFFIXES.add("ThreatCast");
        UNIQUE_CLASS_SUFFIXES.add("VMXAgent");
        UNIQUE_CLASS_SUFFIXES.add("HurlStack");
        UNIQUE_CLASS_SUFFIXES.add("OkHttpClientProvider");

        UNIQUE_PARTIAL_HINTS.put("okhttp3.CertificatePinner", "okhttp3_cert_pinner");
        UNIQUE_PARTIAL_HINTS.put("com.squareup.okhttp", "okhttp2_cert_pinner");
        UNIQUE_PARTIAL_HINTS.put("TrustManagerImpl", "conscrypt_pinning");
        UNIQUE_PARTIAL_HINTS.put("com.datatheorem.android.trustkit", "trustkit");
        UNIQUE_PARTIAL_HINTS.put("org.chromium.net.CronetEngine", "cronet_ssl");
        UNIQUE_PARTIAL_HINTS.put("com.facebook.react.modules.network", "react_native_ssl");
        UNIQUE_PARTIAL_HINTS.put("io.ktor.client", "ktor_ssl");
        UNIQUE_PARTIAL_HINTS.put("org.bouncycastle.jsse", "bouncycastle_ssl");
        UNIQUE_PARTIAL_HINTS.put("com.scottyab.rootbeer", "rootbeer");
        UNIQUE_PARTIAL_HINTS.put("com.stericson.RootTools", "roottools");
        UNIQUE_PARTIAL_HINTS.put("com.appdome", "appdome");
        UNIQUE_PARTIAL_HINTS.put("com.guardsquare.dexguard", "guardsquare_dexguard");
        UNIQUE_PARTIAL_HINTS.put("no.promon.shield", "promon_shield");
        UNIQUE_PARTIAL_HINTS.put("com.zimperium", "zimperium");
        UNIQUE_PARTIAL_HINTS.put("ai.protect.sdk", "protect_ai");
        UNIQUE_PARTIAL_HINTS.put("com.aheaditec.talsec", "talsec_freerasp");
        UNIQUE_PARTIAL_HINTS.put("com.pairip", "pairip_rasp");
        UNIQUE_PARTIAL_HINTS.put("com.lockincomp.liapp", "liapp_appsealing");
        UNIQUE_PARTIAL_HINTS.put("com.inka.appsealing", "liapp_appsealing");
        UNIQUE_PARTIAL_HINTS.put("com.fortytwo.labs", "fortytwo_labs");
        UNIQUE_PARTIAL_HINTS.put("com.fortytwolabs", "fortytwo_labs");
        UNIQUE_PARTIAL_HINTS.put("io.approov", "approov_rasp");
        UNIQUE_PARTIAL_HINTS.put("com.licel.dexprotector", "dexprotector");
        UNIQUE_PARTIAL_HINTS.put("com.inca.nprotect", "nprotect_appguard");
        UNIQUE_PARTIAL_HINTS.put("co.datadome.sdk", "datadome");
        UNIQUE_PARTIAL_HINTS.put("com.google.android.gms.safetynet", "safetynet");
        UNIQUE_PARTIAL_HINTS.put("com.google.android.play.core.integrity", "play_integrity");
        UNIQUE_PARTIAL_HINTS.put("io.flutter.embedding", "flutter_ssl");
        UNIQUE_PARTIAL_HINTS.put("com.verimatrix", "verimatrix");
        UNIQUE_PARTIAL_HINTS.put("com.arxan", "arxan");
        UNIQUE_PARTIAL_HINTS.put("com.digital.ai.protect", "arxan");
        UNIQUE_PARTIAL_HINTS.put("com.onespan", "onespan");
    }

    public DetectionResult detect(AppAnalyzer.AppProfile profile) {
        DetectionResult result = new DetectionResult();
        result.log("Analysing: " + profile.packageName);
        result.log("Classes: " + profile.classHints.size() + " | Strings: " + profile.behaviorHints.size() + " | Libs: " + profile.nativeLibs.size());

        for (AgentKnowledge.ProtectionSignature sig : AgentKnowledge.SIGNATURES) {
            List<String> evidence = new ArrayList<>();
            float maxConfidence = 0.0f;

            for (String hint : sig.classHints) {
                if (classPresent(profile, hint)) {
                    evidence.add("class: " + shortName(hint));
                    maxConfidence = Math.max(maxConfidence, 0.75f);
                }
            }
            for (String lib : sig.nativeLibs) {
                if (libPresent(profile, lib)) {
                    evidence.add("lib: " + lib);
                    maxConfidence = Math.max(maxConfidence, 0.85f);
                }
            }
            for (String bh : sig.behaviorHints) {
                if (profile.behaviorHints.contains(bh)) {
                    evidence.add("str: " + bh);
                    maxConfidence = Math.max(maxConfidence, 0.45f);
                }
            }

            // Package-prefix / unique partial match (at most once per pattern)
            for (Map.Entry<String, String> ph : UNIQUE_PARTIAL_HINTS.entrySet()) {
                if (ph.getValue().equals(sig.id)) {
                    String patLower = ph.getKey().toLowerCase(Locale.US);
                    String evTag = "pkg: " + ph.getKey();
                    if (!evidence.contains(evTag)) {
                        for (String cls : profile.classHints) {
                            if (cls.toLowerCase(Locale.US).contains(patLower)) {
                                evidence.add(evTag);
                                maxConfidence = Math.max(maxConfidence, 0.65f);
                                break;
                            }
                        }
                    }
                }
            }

            // Boost when multiple independent evidence types agree
            float confidence = Math.min(1.0f, maxConfidence + Math.max(0, evidence.size() - 1) * 0.10f);
            if (!evidence.isEmpty() && confidence >= 0.25f) {
                result.detections.add(new Detection(sig, confidence, evidence));
                result.log(String.format(Locale.US, "  [%.0f%%] %s — %s", 100.0f * confidence, sig.displayName, evidence.toString()));
            }
        }

        Collections.sort(result.detections, (a, b) -> Float.compare(b.confidence, a.confidence));

        // Safe baseline hooks
        addIfAbsent(result.recommendedKeys, ConfigManager.SSL_TRUSTMGR);
        addIfAbsent(result.recommendedKeys, ConfigManager.SSL_NSC);
        addIfAbsent(result.recommendedKeys, ConfigManager.SSL_CONSCRYPT);
        addIfAbsent(result.recommendedKeys, ConfigManager.SSL_WEBVIEW);
        addIfAbsent(result.recommendedKeys, ConfigManager.ROOT_FILE);
        addIfAbsent(result.recommendedKeys, ConfigManager.ROOT_BUILD);
        addIfAbsent(result.recommendedKeys, ConfigManager.ROOT_SYSPROP);
        addIfAbsent(result.recommendedKeys, ConfigManager.ROOT_PM);
        addIfAbsent(result.recommendedKeys, ConfigManager.RASP_DEBUGGER);
        addIfAbsent(result.recommendedKeys, ConfigManager.RASP_FRIDA);
        addIfAbsent(result.recommendedKeys, ConfigManager.RASP_FLAGSECURE);
        addIfAbsent(result.recommendedKeys, ConfigManager.RASP_KEYSTORE_ATTEST);

        for (Detection d : result.detections) {
            if (d.confidence >= 0.25f) {
                for (String key : d.signature.bypassKeys) {
                    addIfAbsent(result.recommendedKeys, key);
                }
            }
        }

        float rawRisk = 0.0f;
        for (Detection d2 : result.detections) {
            int strengthWeight = AgentKnowledge.strengthScore(d2.signature.strength);
            rawRisk += d2.confidence * strengthWeight * 2.2f;
        }
        result.overallRisk = Math.min(rawRisk, 10.0f);
        if (result.overallRisk >= 8.0f) result.riskLabel = "EXTREME";
        else if (result.overallRisk >= 6.0f) result.riskLabel = "HIGH";
        else if (result.overallRisk >= 4.0f) result.riskLabel = "MEDIUM";
        else if (result.overallRisk >= 2.0f) result.riskLabel = "LOW";
        else result.riskLabel = "MINIMAL";

        boolean hasSSL = hasCategory(result.detections, "SSL", 0.25f);
        boolean hasRoot = hasCategory(result.detections, "ROOT", 0.25f);
        boolean hasRASP = hasCategory(result.detections, "RASP", 0.30f);
        boolean hasIntegrity = hasSig(result.detections, "play_integrity", 0.30f) || hasSig(result.detections, "safetynet", 0.30f);

        if (hasRASP && hasSSL && hasIntegrity) result.appType = "BANKING / FINTECH";
        else if (hasRASP && hasSSL) result.appType = "SECURE ENTERPRISE";
        else if (hasSSL && hasRoot) result.appType = "PROTECTED API APP";
        else if (hasSSL) result.appType = "API APP (SSL PINNED)";
        else if (hasRoot) result.appType = "ROOT-AWARE APP";
        else if (hasRASP) result.appType = "RASP-PROTECTED APP";
        else result.appType = "STANDARD APP";

        result.proxyModeRecommended = hasSSL || profile.hasNetworkSecurityConfig;
        return result;
    }

    private boolean classPresent(AppAnalyzer.AppProfile p, String cls) {
        if (p.classHints.contains(cls)) return true;
        String simple = shortName(cls);
        if (UNIQUE_CLASS_SUFFIXES.contains(simple)) {
            String suffix = "." + simple;
            for (String hint : p.classHints) {
                if (hint.endsWith(suffix)) return true;
            }
        }
        return false;
    }

    private boolean libPresent(AppAnalyzer.AppProfile p, String lib) {
        String base = lib.replace(".so", "");
        for (String l : p.nativeLibs) {
            if (l.equalsIgnoreCase(lib) || l.toLowerCase(Locale.US).contains(base.toLowerCase(Locale.US))) {
                return true;
            }
        }
        return false;
    }

    private boolean hasCategory(List<Detection> detections, String cat, float minConf) {
        for (Detection d : detections) {
            if (d.signature.category.equals(cat) && d.confidence >= minConf) return true;
        }
        return false;
    }

    private boolean hasSig(List<Detection> detections, String id, float minConf) {
        for (Detection d : detections) {
            if (d.signature.id.equals(id) && d.confidence >= minConf) return true;
        }
        return false;
    }

    private void addIfAbsent(List<String> list, String item) {
        if (!list.contains(item)) list.add(item);
    }

    private String shortName(String cls) {
        int idx = cls.lastIndexOf('.');
        return idx >= 0 ? cls.substring(idx + 1) : cls;
    }
}
