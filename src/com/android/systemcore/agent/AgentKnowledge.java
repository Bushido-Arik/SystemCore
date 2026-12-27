package com.android.systemcore.agent;

import com.android.systemcore.ConfigManager;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class AgentKnowledge {
    public static final List<ProtectionSignature> SIGNATURES = new ArrayList<>();
    public static final Map<String, String> STRATEGY_DESCRIPTIONS = new HashMap<>();

    public static class ProtectionSignature {
        public final String[] behaviorHints;
        public final String[] bypassKeys;
        public final String category;
        public final String[] classHints;
        public final String displayName;
        public final String id;
        public final String[] nativeLibs;
        public final int priority;
        public final String strategy;
        public final String strength;

        public ProtectionSignature(String id, String displayName, String category, String[] classHints,
                                   String[] nativeLibs, String[] behaviorHints, String strength,
                                   String[] bypassKeys, String strategy, int priority) {
            this.id = id;
            this.displayName = displayName;
            this.category = category;
            this.classHints = classHints;
            this.nativeLibs = nativeLibs;
            this.behaviorHints = behaviorHints;
            this.strength = strength;
            this.bypassKeys = bypassKeys;
            this.strategy = strategy;
            this.priority = priority;
        }
    }

    static {
        // SSL / Network Pinning
        SIGNATURES.add(new ProtectionSignature("okhttp3_cert_pinner", "OkHttp3 Certificate Pinning", "SSL",
                new String[]{"okhttp3.CertificatePinner", "okhttp3.OkHttpClient$Builder"}, new String[0],
                new String[]{"sha256/", "Certificate pinning failure"},
                "MEDIUM", new String[]{ConfigManager.SSL_OKHTTP3}, "HOOK_CERT_PINNER", 10));
        SIGNATURES.add(new ProtectionSignature("okhttp2_cert_pinner", "OkHttp2 Certificate Pinning", "SSL",
                new String[]{"com.squareup.okhttp.CertificatePinner"}, new String[0], new String[0],
                "MEDIUM", new String[]{ConfigManager.SSL_OKHTTP2}, "HOOK_CERT_PINNER", 11));
        SIGNATURES.add(new ProtectionSignature("conscrypt_pinning", "Conscrypt/AOSP TrustManagerImpl", "SSL",
                new String[]{"com.android.org.conscrypt.TrustManagerImpl", "com.android.org.conscrypt.OpenSSLSocketImpl"},
                new String[]{"libconscrypt_jni.so"},
                new String[]{"Trust anchor for certification path not found", "X509TrustManager"},
                "STRONG", new String[]{ConfigManager.SSL_TRUSTMGR, ConfigManager.SSL_CONSCRYPT}, "HOOK_TRUST_MANAGER", 5));
        SIGNATURES.add(new ProtectionSignature("network_security_config", "Android Network Security Config", "SSL",
                new String[]{"android.security.net.config.PinSet", "android.security.net.config.NetworkSecurityTrustManager"},
                new String[0], new String[]{"Pin verification failed"},
                "MEDIUM", new String[]{ConfigManager.SSL_NSC}, "HOOK_NSC", 8));
        SIGNATURES.add(new ProtectionSignature("trustkit", "TrustKit (DataTheorem)", "SSL",
                new String[]{"com.datatheorem.android.trustkit.pinning.OkHostnameVerifier", "com.datatheorem.android.trustkit.pinning.PinningTrustManager"},
                new String[0], new String[0],
                "STRONG", new String[]{ConfigManager.SSL_TRUSTKIT}, "HOOK_TRUSTKIT", 12));
        SIGNATURES.add(new ProtectionSignature("cronet_ssl", "Chromium Cronet Network Stack", "SSL",
                new String[]{"org.chromium.net.CronetEngine$Builder"}, new String[]{"libcronet.so"},
                new String[]{"enablePublicKeyPinningBypassForLocalTrustAnchors", "addPublicKeyPins"},
                "STRONG", new String[]{ConfigManager.SSL_CRONET}, "HOOK_CRONET", 13));
        SIGNATURES.add(new ProtectionSignature("react_native_ssl", "React Native OkHttp Bridge", "SSL",
                new String[]{"com.facebook.react.modules.network.OkHttpClientProvider"}, new String[]{"libreactnativejni.so"},
                new String[0], "MEDIUM", new String[]{ConfigManager.SSL_REACT_NATIVE, ConfigManager.SSL_OKHTTP3}, "HOOK_REACT_NATIVE", 14));
        SIGNATURES.add(new ProtectionSignature("ktor_ssl", "Kotlin Ktor HTTP Client", "SSL",
                new String[]{"io.ktor.client.engine.android.AndroidEngineConfig"}, new String[0], new String[0],
                "MEDIUM", new String[]{ConfigManager.SSL_KTOR}, "HOOK_KTOR", 15));
        SIGNATURES.add(new ProtectionSignature("bouncycastle_ssl", "BouncyCastle / SpongyCastle JSSE", "SSL",
                new String[]{"org.bouncycastle.jsse.provider.ProvX509TrustManager", "org.spongycastle.jsse.provider.ProvX509TrustManager"},
                new String[0], new String[0],
                "STRONG", new String[]{ConfigManager.SSL_BOUNCYCASTLE}, "HOOK_BOUNCYCASTLE", 16));
        SIGNATURES.add(new ProtectionSignature("flutter_ssl", "Flutter/Dart SSL (BoringSSL)", "SSL",
                new String[]{"io.flutter.embedding.engine.FlutterJNI", "io.flutter.plugin.common.MethodChannel"},
                new String[]{"libflutter.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.SSL_FLUTTER}, "HOOK_FLUTTER", 20));
        SIGNATURES.add(new ProtectionSignature("volley_ssl", "Google Volley SSL", "SSL",
                new String[]{"com.android.volley.toolbox.HurlStack"}, new String[0], new String[0],
                "WEAK", new String[]{ConfigManager.SSL_VOLLEY}, "HOOK_VOLLEY", 17));
        SIGNATURES.add(new ProtectionSignature("apache_ssl", "Apache HttpClient SSL", "SSL",
                new String[]{"org.apache.http.conn.ssl.AbstractVerifier", "org.apache.http.conn.ssl.SSLSocketFactory"},
                new String[0], new String[0],
                "WEAK", new String[]{ConfigManager.SSL_APACHE}, "HOOK_APACHE", 18));

        // Root & Environment Checks
        SIGNATURES.add(new ProtectionSignature("rootbeer", "RootBeer Library", "ROOT",
                new String[]{"com.scottyab.rootbeer.RootBeer", "com.scottyab.rootbeer.util.Utils"},
                new String[0], new String[0],
                "MEDIUM", new String[]{ConfigManager.ROOT_ROOTBEER}, "HOOK_ROOTBEER", 30));
        SIGNATURES.add(new ProtectionSignature("roottools", "RootTools Library", "ROOT",
                new String[]{"com.stericson.RootTools.RootTools"}, new String[0], new String[0],
                "WEAK", new String[]{ConfigManager.ROOT_ROOTBEER}, "HOOK_ROOTTOOLS", 31));
        SIGNATURES.add(new ProtectionSignature("custom_root_file", "Root File / Magisk / KernelSU Check", "ROOT",
                new String[0], new String[0],
                new String[]{"/system/xbin/su", "/system/bin/su", "com.topjohnwu.magisk", "kernelsu"},
                "MEDIUM", new String[]{ConfigManager.ROOT_FILE, ConfigManager.ROOT_EXEC, ConfigManager.ROOT_PM}, "HOOK_FILE_EXEC", 25));
        SIGNATURES.add(new ProtectionSignature("build_tags_check", "Build.TAGS / SystemProperties Check", "ROOT",
                new String[0], new String[0],
                new String[]{"ro.build.tags", "test-keys", "ro.debuggable"},
                "WEAK", new String[]{ConfigManager.ROOT_BUILD, ConfigManager.ROOT_SYSPROP}, "HOOK_BUILD", 26));
        SIGNATURES.add(new ProtectionSignature("mock_location", "Mock Location Detection", "ROOT",
                new String[0], new String[0],
                new String[]{"isFromMockProvider", "allow_mock_location"},
                "MEDIUM", new String[]{ConfigManager.ROOT_MOCK_LOC}, "HOOK_MOCK_LOC", 27));
        SIGNATURES.add(new ProtectionSignature("vpn_detection", "VPN / Proxy Interface Detection", "ROOT",
                new String[0], new String[0],
                new String[]{"TRANSPORT_VPN"},
                "MEDIUM", new String[]{ConfigManager.ROOT_VPN_HIDE}, "HOOK_VPN_HIDE", 28));
        SIGNATURES.add(new ProtectionSignature("installer_check", "Play Store Installer Verification", "ROOT",
                new String[0], new String[0],
                new String[]{"getInstallerPackageName", "com.android.vending"},
                "WEAK", new String[]{ConfigManager.ROOT_INSTALLER}, "HOOK_INSTALLER", 29));

        // RASP & Integrity
        SIGNATURES.add(new ProtectionSignature("appdome", "Appdome ThreatCast RASP", "RASP",
                new String[]{"com.appdome.android.security.ThreatCast", "com.appdome.threatcast.ThreatCastManager", "com.appdome.android.MobileProtection"},
                new String[]{"libAppdome.so", "libappdome_native.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_APPDOME}, "HOOK_RASP_GENERIC", 50));
        SIGNATURES.add(new ProtectionSignature("guardsquare_dexguard", "Guardsquare DexGuard", "RASP",
                new String[]{"dexguard.util.SecurityProvider", "com.guardsquare.dexguard.runtime.detection.RootDetector", "com.guardsquare.dexguard.runtime.detection.TamperDetector"},
                new String[]{"libdexguard.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_GUARDSQ}, "HOOK_RASP_GENERIC", 51));
        SIGNATURES.add(new ProtectionSignature("protect_ai", "Protectt.ai AppProtectt RASP SDK", "RASP",
                new String[]{
                        "ai.protectt.app.security.main.selinux.SelinuxProbeBridge",
                        "ai.protectt.app.security.IDeviceStateService",
                        "ai.protectt.app.security.IIsolatedService",
                        "ai.protectt.app.security.R$string",
                        "klo.yui.bnm.NativeInteractor",
                        "klo.yui.bnm.IsolatedService",
                        "ai.protect.sdk.ProtectSDK", "ai.protect.sdk.RASPManager", "ai.protect.sdk.ThreatDetector"
                },
                new String[]{"libprotect_ai.so", "libprotectt.so", "libappprotectt.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_PROTECT, ConfigManager.ROOT_SELINUX, ConfigManager.ROOT_ROOTBEER}, "HOOK_RASP_GENERIC", 52));
        SIGNATURES.add(new ProtectionSignature("promon_shield", "Promon SHIELD", "RASP",
                new String[]{"no.promon.shield.Shield", "no.promon.shield.ShieldManager", "no.promon.shield.detection.RootDetection"},
                new String[]{"libshield.so", "libpromon.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_PROMON}, "HOOK_RASP_GENERIC", 53));
        SIGNATURES.add(new ProtectionSignature("zimperium", "Zimperium zIAP / zShield", "RASP",
                new String[]{"com.zimperium.ziap.ZIAP", "com.zimperium.zshield.ZShield"},
                new String[]{"libzimperium.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_ZIMPERIUM}, "HOOK_RASP_GENERIC", 54));
        SIGNATURES.add(new ProtectionSignature("talsec_freerasp", "Talsec / FreeRASP", "RASP",
                new String[]{"com.aheaditec.talsec_security.security.api.Talsec", "com.aheaditec.talsec_security.security.api.ThreatListener"},
                new String[0], new String[]{"talsec"},
                "STRONG", new String[]{ConfigManager.RASP_TALSEC, ConfigManager.RASP_STACKTRACE}, "HOOK_RASP_GENERIC", 55));
        SIGNATURES.add(new ProtectionSignature("pairip_rasp", "Google Play PairIP / Integrity", "RASP",
                new String[]{"com.pairip.SignatureCheck", "com.pairip.VMRunner"},
                new String[]{"libpairipx.so"}, new String[]{"PairIP"},
                "ADVANCED", new String[]{ConfigManager.RASP_PAIRIP, ConfigManager.RASP_STACKTRACE}, "HOOK_RASP_GENERIC", 56));
        SIGNATURES.add(new ProtectionSignature("liapp_appsealing", "LIAPP / AppSealing", "RASP",
                new String[]{"com.lockincomp.liapp.Liapp", "com.inka.appsealing.AppSealing"},
                new String[]{"libliapp.so", "libcovault.so"}, new String[]{"liapp"},
                "ADVANCED", new String[]{ConfigManager.RASP_LIAPP, ConfigManager.RASP_STACKTRACE}, "HOOK_RASP_GENERIC", 57));
        SIGNATURES.add(new ProtectionSignature("fortytwo_labs", "FortyTwo Labs RASP", "RASP",
                new String[]{"com.fortytwo.labs.rasp.RaspManager", "com.fortytwolabs.security.SecurityManager"},
                new String[]{"libfortytwo.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_FORTYTWO, ConfigManager.RASP_STACKTRACE}, "HOOK_RASP_GENERIC", 57));
        SIGNATURES.add(new ProtectionSignature("approov_rasp", "Approov Mobile App Attestation", "RASP",
                new String[]{"io.approov.service.okhttp.ApproovService", "com.criticalblue.approovsdk.Approov"},
                new String[]{"libapproov.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_APPROOV}, "HOOK_RASP_GENERIC", 57));
        SIGNATURES.add(new ProtectionSignature("dexprotector", "Licel DexProtector", "RASP",
                new String[]{"com.licel.dexprotector.ProxyApplication", "com.licel.dexprotector.SecurityCheck"},
                new String[]{"libdexprotector.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_DEXPROTECTOR, ConfigManager.RASP_STACKTRACE}, "HOOK_RASP_GENERIC", 57));
        SIGNATURES.add(new ProtectionSignature("nprotect_appguard", "INCA nProtect / AppGuard", "RASP",
                new String[]{"com.inca.nprotect.NProtect", "com.nprotect.appguard.AppGuard"},
                new String[]{"libnprotect.so", "libappguard.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_NPROTECT, ConfigManager.RASP_STACKTRACE}, "HOOK_RASP_GENERIC", 57));
        SIGNATURES.add(new ProtectionSignature("datadome", "DataDome Bot & RASP SDK", "RASP",
                new String[]{"co.datadome.sdk.DataDomeSDK", "co.datadome.sdk.DataDomeInterceptor"},
                new String[0], new String[0],
                "STRONG", new String[]{ConfigManager.RASP_DATADOME}, "HOOK_RASP_GENERIC", 57));
        SIGNATURES.add(new ProtectionSignature("arxan", "Arxan / Digital.ai App Protection", "RASP",
                new String[]{"com.arxan.protect.RASPEngine", "com.digital.ai.protect.RuntimeProtection"},
                new String[]{"libarxan.so", "libdigitalai.so"}, new String[0],
                "ADVANCED", new String[]{ConfigManager.RASP_ARXAN}, "HOOK_RASP_GENERIC", 58));
        SIGNATURES.add(new ProtectionSignature("verimatrix", "Verimatrix App Shield", "RASP",
                new String[]{"com.verimatrix.omapp.jni.VMXAgent", "com.verimatrix.omapp.RASPAgent"},
                new String[]{"libvmx.so"}, new String[0],
                "STRONG", new String[]{ConfigManager.RASP_VERIMATRIX}, "HOOK_RASP_GENERIC", 59));
        SIGNATURES.add(new ProtectionSignature("onespan", "OneSpan / Vasco Mobile Security", "RASP",
                new String[]{"com.vasco.mobileauthenticator.sdk.MobileAuthenticator", "com.onespan.mobile.security.ShieldModule"},
                new String[]{"libonespan.so"}, new String[0],
                "STRONG", new String[]{ConfigManager.RASP_ONESPAN}, "HOOK_RASP_GENERIC", 60));
        SIGNATURES.add(new ProtectionSignature("play_integrity", "Google Play Integrity API", "RASP",
                new String[]{"com.google.android.play.core.integrity.IntegrityManager", "com.google.android.play.core.integrity.StandardIntegrityManager"},
                new String[0], new String[0],
                "STRONG", new String[]{ConfigManager.RASP_INTEGRITY}, "HOOK_PLAY_INTEGRITY", 61));
        SIGNATURES.add(new ProtectionSignature("safetynet", "Google SafetyNet (legacy)", "RASP",
                new String[]{"com.google.android.gms.safetynet.SafetyNetClient", "com.google.android.gms.safetynet.SafetyNet"},
                new String[0], new String[0],
                "MEDIUM", new String[]{ConfigManager.RASP_INTEGRITY}, "HOOK_SAFETYNET", 62));

        // Anti-Debug / Anti-Hook
        SIGNATURES.add(new ProtectionSignature("frida_detection", "Frida / Dynamic Instrumentation Detection", "ANTI_DEBUG",
                new String[0], new String[0], new String[]{"frida-server", "27042", "LIBFRIDA", "gum-js-loop"},
                "STRONG", new String[]{ConfigManager.RASP_FRIDA, ConfigManager.RASP_STACKTRACE}, "HOOK_FRIDA", 40));
        SIGNATURES.add(new ProtectionSignature("debugger_detection", "Debugger / ADB Detection", "ANTI_DEBUG",
                new String[0], new String[0], new String[]{"isDebuggerConnected"},
                "MEDIUM", new String[]{ConfigManager.RASP_DEBUGGER}, "HOOK_DEBUGGER", 41));
        SIGNATURES.add(new ProtectionSignature("screenshot_prevention", "Screenshot / Screen Recording Block", "ANTI_DEBUG",
                new String[0], new String[0], new String[]{"FLAG_SECURE"},
                "WEAK", new String[]{ConfigManager.RASP_FLAGSECURE}, "HOOK_FLAG_SECURE", 42));

        STRATEGY_DESCRIPTIONS.put("HOOK_CERT_PINNER", "Hook CertificatePinner.check() to accept all certificates without validation.");
        STRATEGY_DESCRIPTIONS.put("HOOK_TRUST_MANAGER", "Replace TrustManagerImpl.verifyChain() returning the chain as-is.");
        STRATEGY_DESCRIPTIONS.put("HOOK_NSC", "Patch Network Security Config PinSet to return true for all certs.");
        STRATEGY_DESCRIPTIONS.put("HOOK_TRUSTKIT", "Override TrustKit verifier to allow all hostnames.");
        STRATEGY_DESCRIPTIONS.put("HOOK_CRONET", "Enable Cronet local trust anchor pinning bypass & neutralize addPublicKeyPins().");
        STRATEGY_DESCRIPTIONS.put("HOOK_REACT_NATIVE", "Hook React Native OkHttpClientProvider alongside OkHttp3.");
        STRATEGY_DESCRIPTIONS.put("HOOK_KTOR", "Neutralize Ktor AndroidEngineConfig custom sslManager.");
        STRATEGY_DESCRIPTIONS.put("HOOK_BOUNCYCASTLE", "Bypass BouncyCastle/SpongyCastle ProvX509TrustManager.");
        STRATEGY_DESCRIPTIONS.put("HOOK_FLUTTER", "Intercept FlutterJNI SSL bridge methods to bypass BoringSSL validation.");
        STRATEGY_DESCRIPTIONS.put("HOOK_VOLLEY", "Replace SSL socket factory on Volley connection objects.");
        STRATEGY_DESCRIPTIONS.put("HOOK_APACHE", "Hook all AbstractVerifier.verify() overloads to do nothing.");
        STRATEGY_DESCRIPTIONS.put("HOOK_ROOTBEER", "Override all RootBeer detection methods to return false.");
        STRATEGY_DESCRIPTIONS.put("HOOK_ROOTTOOLS", "Override RootTools.isRootAvailable() and isAccessGiven() to false.");
        STRATEGY_DESCRIPTIONS.put("HOOK_FILE_EXEC", "Hook File.exists() and Runtime.exec() to hide root/Magisk/KernelSU paths.");
        STRATEGY_DESCRIPTIONS.put("HOOK_BUILD", "Spoof Build.TAGS to release-keys and SystemProperties.");
        STRATEGY_DESCRIPTIONS.put("HOOK_MOCK_LOC", "Return false from Location.isFromMockProvider() and isMock().");
        STRATEGY_DESCRIPTIONS.put("HOOK_VPN_HIDE", "Hide TRANSPORT_VPN and tun0/ppp0 interfaces.");
        STRATEGY_DESCRIPTIONS.put("HOOK_INSTALLER", "Spoof getInstallerPackageName() to com.android.vending.");
        STRATEGY_DESCRIPTIONS.put("HOOK_RASP_GENERIC", "Scan and hook all security-related methods in RASP SDK classes.");
        STRATEGY_DESCRIPTIONS.put("HOOK_PLAY_INTEGRITY", "Intercept Play Integrity API before attestation result is processed.");
        STRATEGY_DESCRIPTIONS.put("HOOK_SAFETYNET", "Intercept SafetyNet attest() call (pair with Shamiko for full bypass).");
        STRATEGY_DESCRIPTIONS.put("HOOK_FRIDA", "Block Socket.connect() probes to Frida ports and scrub stack traces.");
        STRATEGY_DESCRIPTIONS.put("HOOK_DEBUGGER", "Return false from Debug.isDebuggerConnected() and waitingForDebugger().");
        STRATEGY_DESCRIPTIONS.put("HOOK_FLAG_SECURE", "Strip FLAG_SECURE from Window.setFlags() to enable screenshots.");
    }

    public static int strengthScore(String strength) {
        switch (strength) {
            case "WEAK": return 1;
            case "MEDIUM": return 2;
            case "STRONG": return 3;
            case "ADVANCED": return 4;
            default: return 0;
        }
    }
}
