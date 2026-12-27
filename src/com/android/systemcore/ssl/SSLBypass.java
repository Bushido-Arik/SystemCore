package com.android.systemcore.ssl;

import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import com.android.systemcore.ConfigManager;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.lang.reflect.Method;
import java.net.Socket;
import java.net.URL;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public class SSLBypass {
    private static final String TAG = "[SSLBypass]";
    private final Set<String> loggedOnce = Collections.synchronizedSet(new HashSet<>());
    private boolean quietLogs = true;

    static final TrustManager[] TRUST_ALL = {new X509TrustManager() {
        @Override
        public void checkClientTrusted(X509Certificate[] c, String a) {}

        @Override
        public void checkServerTrusted(X509Certificate[] c, String a) {}

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }};

    public int hook(XC_LoadPackage.LoadPackageParam lpparam) {
        String pkg = lpparam.packageName;
        this.quietLogs = ConfigManager.readFromHook(ConfigManager.QUIET_LOGS, true);
        if (!ConfigManager.readFromHook(ConfigManager.SSL_MASTER, true)) {
            return 0;
        }
        int hooked = 0;
        if (cfg(pkg, ConfigManager.SSL_OKHTTP3, true) && anyClassExists(lpparam.classLoader, "okhttp3.CertificatePinner", "okhttp3.OkHttpClient$Builder")) {
            hookOkHttp3(lpparam);
            hooked++;
        }
        if (cfg(pkg, ConfigManager.SSL_OKHTTP2, false) || anyClassExists(lpparam.classLoader, "com.squareup.okhttp.CertificatePinner")) {
            if (anyClassExists(lpparam.classLoader, "com.squareup.okhttp.CertificatePinner")) {
                hookOkHttp2(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_TRUSTMGR, true)) {
            hookTrustManagerImpl(lpparam);
            hookSSLContextInit();
            hookX509TrustManagerExtensions(lpparam);
            hooked++;
        }
        hookHostnameVerifier();
        if (cfg(pkg, ConfigManager.SSL_WEBVIEW, true)) {
            hookWebViewClient(lpparam);
            hooked++;
        }
        if (cfg(pkg, ConfigManager.SSL_NSC, true)) {
            hookNetworkSecurityConfig(lpparam);
            hooked++;
        }
        if (cfg(pkg, ConfigManager.SSL_APACHE, false) || anyClassExists(lpparam.classLoader, "org.apache.http.conn.ssl.AbstractVerifier")) {
            if (anyClassExists(lpparam.classLoader, "org.apache.http.conn.ssl.AbstractVerifier", "org.apache.http.conn.ssl.SSLSocketFactory")) {
                hookApacheHttpClient(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_CONSCRYPT, true)) {
            hookConscrypt(lpparam);
            hooked++;
        }
        if (cfg(pkg, ConfigManager.SSL_VOLLEY, false) || anyClassExists(lpparam.classLoader, "com.android.volley.toolbox.HurlStack")) {
            if (anyClassExists(lpparam.classLoader, "com.android.volley.toolbox.HurlStack")) {
                hookVolley(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_TRUSTKIT, false) || anyClassExists(lpparam.classLoader, "com.datatheorem.android.trustkit.pinning.PinningTrustManager", "org.thoughtcrime.ssl.pinning.PinningTrustManager")) {
            if (anyClassExists(lpparam.classLoader, "com.datatheorem.android.trustkit.pinning.PinningTrustManager", "org.thoughtcrime.ssl.pinning.PinningTrustManager")) {
                hookTrustKit(lpparam);
                hookAndroidPinning(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_CRONET, false) || anyClassExists(lpparam.classLoader, "org.chromium.net.CronetEngine$Builder")) {
            if (anyClassExists(lpparam.classLoader, "org.chromium.net.CronetEngine$Builder")) {
                hookCronet(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_REACT_NATIVE, false) || anyClassExists(lpparam.classLoader, "com.facebook.react.modules.network.OkHttpClientProvider")) {
            if (anyClassExists(lpparam.classLoader, "com.facebook.react.modules.network.OkHttpClientProvider")) {
                hookReactNative(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_KTOR, false) || anyClassExists(lpparam.classLoader, "io.ktor.client.engine.android.AndroidEngineConfig")) {
            if (anyClassExists(lpparam.classLoader, "io.ktor.client.engine.android.AndroidEngineConfig")) {
                hookKtor(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_BOUNCYCASTLE, false) || anyClassExists(lpparam.classLoader, "org.bouncycastle.jsse.provider.ProvX509TrustManager", "org.spongycastle.jsse.provider.ProvX509TrustManager")) {
            if (anyClassExists(lpparam.classLoader, "org.bouncycastle.jsse.provider.ProvX509TrustManager", "org.spongycastle.jsse.provider.ProvX509TrustManager")) {
                hookBouncyCastle(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_FLUTTER, false) || anyClassExists(lpparam.classLoader, "io.flutter.embedding.engine.FlutterJNI", "org.apache.cordova.CordovaWebViewClient")) {
            if (anyClassExists(lpparam.classLoader, "io.flutter.embedding.engine.FlutterJNI", "org.apache.cordova.CordovaWebViewClient")) {
                hookFlutterSSL(lpparam);
                hookCordovaSSL(lpparam);
                hooked++;
            }
        }
        if (cfg(pkg, ConfigManager.SSL_HIDE_USER_CA, true)) {
            hookHideUserCACerts();
            hooked++;
        }
        // Only override setSSLSocketFactory & global default when Global TrustManager is explicitly ON (non-proxy mode)
        if (cfg(pkg, ConfigManager.SSL_GLOBAL_TM, false)) {
            hookSetSSLSocketFactory();
            installGlobalTrustManager();
            hooked++;
        }
        return hooked;
    }

    private void hookOkHttp3(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> cp = XposedHelpers.findClass("okhttp3.CertificatePinner", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(cp, "check", String.class, List.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("okhttp3:" + p.args[0], "OkHttp3 check(List) bypassed: " + p.args[0]);
                    return null;
                }
            });
            try {
                XposedHelpers.findAndHookMethod(cp, "check", String.class, Certificate[].class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                        logOnce("okhttp3_cert_arr", "OkHttp3 check(Cert[]) bypassed");
                        return null;
                    }
                });
            } catch (Throwable ignored) {}
            try {
                XposedHelpers.findAndHookMethod(cp, "checkAll", String.class, List.class, new XC_MethodReplacement() {
                    @Override
                    protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                        logOnce("okhttp3_checkall", "OkHttp3 checkAll bypassed");
                        return null;
                    }
                });
            } catch (Throwable ignored) {}
        } catch (Throwable t) {
            skip("okhttp3.CertificatePinner", t);
        }

        try {
            Class<?> b = XposedHelpers.findClass("okhttp3.OkHttpClient$Builder", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(b, "hostnameVerifier", HostnameVerifier.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    p.args[0] = (HostnameVerifier) (h, s) -> true;
                    logOnce("okhttp3_hv", "OkHttp3 hostnameVerifier replaced");
                }
            });
        } catch (Throwable t2) {
            skip("okhttp3.hostnameVerifier", t2);
        }
    }

    private void hookOkHttp2(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> cp = XposedHelpers.findClass("com.squareup.okhttp.CertificatePinner", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(cp, "check", String.class, List.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("okhttp2", "OkHttp2 check bypassed");
                    return null;
                }
            });
        } catch (Throwable t) {
            skip("okhttp2", t);
        }
    }

    private void hookTrustManagerImpl(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> tmi = XposedHelpers.findClass("com.android.org.conscrypt.TrustManagerImpl", lpparam.classLoader);
            for (Method m : tmi.getDeclaredMethods()) {
                if ("verifyChain".equals(m.getName())) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("tmi_verifyChain", "TrustManagerImpl.verifyChain bypassed");
                            return p.args[0];
                        }
                    });
                } else if ("checkTrustedRecursive".equals(m.getName())) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("tmi_checkTrustedRecursive", "TrustManagerImpl.checkTrustedRecursive bypassed");
                            return new ArrayList<>();
                        }
                    });
                } else if ("checkServerTrusted".equals(m.getName())) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("tmi_checkServerTrusted", "TrustManagerImpl.checkServerTrusted bypassed");
                            if (m.getReturnType() == List.class && p.args.length > 0 && p.args[0] instanceof X509Certificate[]) {
                                List<X509Certificate> list = new ArrayList<>();
                                Collections.addAll(list, (X509Certificate[]) p.args[0]);
                                return list;
                            }
                            return null;
                        }
                    });
                }
            }
        } catch (Throwable t) {
            skip("TrustManagerImpl", t);
        }
    }

    private void hookSSLContextInit() {
        try {
            XposedHelpers.findAndHookMethod(SSLContext.class, "init",
                    javax.net.ssl.KeyManager[].class, TrustManager[].class, SecureRandom.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                            p.args[1] = TRUST_ALL;
                            logOnce("sslcontext_init", "SSLContext.init TrustManager[] replaced");
                        }
                    });
        } catch (Throwable t) {
            skip("SSLContext.init", t);
        }
        try {
            XposedHelpers.findAndHookMethod("javax.net.ssl.SSLParameters", null,
                    "setEndpointIdentificationAlgorithm", String.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                            p.args[0] = null;
                        }
                    });
        } catch (Throwable ignored) {
        }
    }

    private void hookX509TrustManagerExtensions(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> ext = XposedHelpers.findClass("android.net.http.X509TrustManagerExtensions", lpparam.classLoader);
            for (Method m : ext.getDeclaredMethods()) {
                if ("checkServerTrusted".equals(m.getName())) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("x509ext", "X509TrustManagerExtensions bypassed");
                            if (m.getReturnType() == List.class && p.args.length > 0 && p.args[0] instanceof X509Certificate[]) {
                                X509Certificate[] certs = (X509Certificate[]) p.args[0];
                                List<X509Certificate> list = new ArrayList<>();
                                Collections.addAll(list, certs);
                                return list;
                            }
                            return null;
                        }
                    });
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void hookHostnameVerifier() {
        XC_MethodHook hvHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                p.args[0] = (HostnameVerifier) (h, s) -> true;
            }
        };
        try {
            XposedHelpers.findAndHookMethod(HttpsURLConnection.class, "setDefaultHostnameVerifier", HostnameVerifier.class, hvHook);
            XposedHelpers.findAndHookMethod(HttpsURLConnection.class, "setHostnameVerifier", HostnameVerifier.class, hvHook);
        } catch (Throwable t) {
            skip("HostnameVerifier", t);
        }
    }

    private void hookSetSSLSocketFactory() {
        try {
            XposedHelpers.findAndHookMethod(HttpsURLConnection.class, "setSSLSocketFactory", SSLSocketFactory.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    try {
                        SSLContext c = SSLContext.getInstance("TLS");
                        c.init(null, TRUST_ALL, new SecureRandom());
                        p.args[0] = c.getSocketFactory();
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable t) {
            skip("setSSLSocketFactory", t);
        }
    }

    private void hookWebViewClient(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod("android.webkit.WebViewClient", lpparam.classLoader,
                    "onReceivedSslError", WebView.class, SslErrorHandler.class, SslError.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("webview_ssl", "WebView SSL bypassed");
                    ((SslErrorHandler) p.args[1]).proceed();
                    return null;
                }
            });
        } catch (Throwable t) {
            skip("WebViewClient", t);
        }
    }

    private void hookNetworkSecurityConfig(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> ps = XposedHelpers.findClass("android.security.net.config.PinSet", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(ps, "checkCert", X509Certificate.class, XC_MethodReplacement.returnConstant(true));
            logOnce("nsc_pinset", "PinSet.checkCert bypassed");
        } catch (Throwable t) {
            skip("PinSet", t);
        }
        try {
            Class<?> nstm = XposedHelpers.findClass("android.security.net.config.NetworkSecurityTrustManager", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(nstm, "checkPins", List.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("nsc_checkpins", "NSC checkPins bypassed");
                    return null;
                }
            });
        } catch (Throwable t2) {
            skip("NSC.checkPins", t2);
        }
        try {
            Class<?> rtm = XposedHelpers.findClass("android.security.net.config.RootTrustManager", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(rtm, "checkServerTrusted", X509Certificate[].class, String.class, Socket.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("nsc_rtm", "RootTrustManager bypassed");
                    return null;
                }
            });
        } catch (Throwable t3) {
            skip("RootTrustManager", t3);
        }
    }

    private void hookApacheHttpClient(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> av = XposedHelpers.findClass("org.apache.http.conn.ssl.AbstractVerifier", lpparam.classLoader);
            for (Method m : av.getDeclaredMethods()) {
                if ("verify".equals(m.getName())) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                }
            }
        } catch (Throwable t) {
            skip("Apache", t);
        }
        try {
            Class<?> ssf = XposedHelpers.findClass("org.apache.http.conn.ssl.SSLSocketFactory", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(ssf, "isSecure", Socket.class, XC_MethodReplacement.returnConstant(true));
        } catch (Throwable ignored) {
        }
    }

    private void hookConscrypt(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> ssl = XposedHelpers.findClass("com.android.org.conscrypt.OpenSSLSocketImpl", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(ssl, "verifyCertificateChain", long[].class, String.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("conscrypt_socket", "Conscrypt verifyCertificateChain bypassed");
                    return null;
                }
            });
        } catch (Throwable t) {
            skip("ConscryptSocket", t);
        }
        try {
            Class<?> eng = XposedHelpers.findClass("com.android.org.conscrypt.ConscryptEngine", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(eng, "verifyCertificateChain", long[].class, String.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("conscrypt_engine", "ConscryptEngine bypassed");
                    return null;
                }
            });
        } catch (Throwable t2) {
            skip("ConscryptEngine", t2);
        }
        try {
            Class<?> plat = XposedHelpers.findClass("com.android.org.conscrypt.Platform", lpparam.classLoader);
            for (Method m : plat.getDeclaredMethods()) {
                if ("checkServerTrusted".equals(m.getName())) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("conscrypt_platform", "Conscrypt Platform.checkServerTrusted bypassed");
                            return null;
                        }
                    });
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void hookVolley(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> hs = XposedHelpers.findClass("com.android.volley.toolbox.HurlStack", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(hs, "createConnection", URL.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (p.getResult() instanceof HttpsURLConnection) {
                        try {
                            SSLContext c = SSLContext.getInstance("TLS");
                            c.init(null, TRUST_ALL, new SecureRandom());
                            HttpsURLConnection conn = (HttpsURLConnection) p.getResult();
                            conn.setSSLSocketFactory(c.getSocketFactory());
                            conn.setHostnameVerifier((h, s) -> true);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            });
        } catch (Throwable t) {
            skip("Volley", t);
        }
    }

    private void hookTrustKit(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> hv = XposedHelpers.findClass("com.datatheorem.android.trustkit.pinning.OkHostnameVerifier", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(hv, "verify", String.class, SSLSession.class, XC_MethodReplacement.returnConstant(true));
        } catch (Throwable t) {
            skip("TrustKit.HV", t);
        }
        try {
            Class<?> tm = XposedHelpers.findClass("com.datatheorem.android.trustkit.pinning.PinningTrustManager", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(tm, "checkServerTrusted", X509Certificate[].class, String.class, XC_MethodReplacement.returnConstant(null));
        } catch (Throwable t2) {
            skip("TrustKit.TM", t2);
        }
    }

    private void hookAndroidPinning(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> pm = XposedHelpers.findClass("org.thoughtcrime.ssl.pinning.PinningTrustManager", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(pm, "checkServerTrusted", X509Certificate[].class, String.class, XC_MethodReplacement.returnConstant(null));
        } catch (Throwable t) {
            skip("AndroidPinning", t);
        }
    }

    private void hookCronet(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> builder = XposedHelpers.findClass("org.chromium.net.CronetEngine$Builder", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(builder, "enablePublicKeyPinningBypassForLocalTrustAnchors",
                    Boolean.TYPE, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    p.args[0] = true;
                    logOnce("cronet_bypass", "Cronet local trust anchor pinning bypass enabled");
                }
            });
            for (Method m : builder.getDeclaredMethods()) {
                if ("addPublicKeyPins".equals(m.getName())) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("cronet_pins", "Cronet addPublicKeyPins bypassed");
                            p.setResult(p.thisObject);
                        }
                    });
                }
            }
        } catch (Throwable t) {
            skip("Cronet", t);
        }
    }

    private void hookReactNative(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> rn = XposedHelpers.findClass("com.facebook.react.modules.network.OkHttpClientProvider", lpparam.classLoader);
            for (Method m : rn.getDeclaredMethods()) {
                if (m.getName().contains("createClient") || m.getName().contains("getOkHttpClient")) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("rn_okhttp", "ReactNative OkHttpClientProvider hooked");
                        }
                    });
                }
            }
        } catch (Throwable t) {
            skip("ReactNative", t);
        }
    }

    private void hookKtor(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> ktor = XposedHelpers.findClass("io.ktor.client.engine.android.AndroidEngineConfig", lpparam.classLoader);
            for (Method m : ktor.getDeclaredMethods()) {
                if (m.getName().contains("sslManager") || m.getName().contains("setSslManager")) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                    logOnce("ktor_ssl", "Ktor AndroidEngineConfig sslManager bypassed");
                }
            }
        } catch (Throwable t) {
            skip("Ktor", t);
        }
    }

    private void hookBouncyCastle(XC_LoadPackage.LoadPackageParam lpparam) {
        String[] classes = {
                "org.bouncycastle.jsse.provider.ProvX509TrustManager",
                "org.spongycastle.jsse.provider.ProvX509TrustManager"
        };
        for (String cls : classes) {
            try {
                Class<?> c = XposedHelpers.findClass(cls, lpparam.classLoader);
                for (Method m : c.getDeclaredMethods()) {
                    if ("checkServerTrusted".equals(m.getName())) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                    }
                }
                logOnce("bc_" + cls, "BouncyCastle TrustManager bypassed");
            } catch (Throwable ignored) {
            }
        }
    }

    private void hookFlutterSSL(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> jni = XposedHelpers.findClass("io.flutter.embedding.engine.FlutterJNI", lpparam.classLoader);
            for (final Method m : jni.getDeclaredMethods()) {
                String n = m.getName();
                if (n.contains("Certificate") || n.contains("SSL") || n.contains("Trust")) {
                    XposedBridge.hookMethod(m, new XC_MethodReplacement() {
                        @Override
                        protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                            logOnce("flutter_" + m.getName(), "FlutterJNI." + m.getName() + " bypassed");
                            return m.getReturnType() == Boolean.TYPE ? true : null;
                        }
                    });
                }
            }
        } catch (Throwable t) {
            skip("Flutter", t);
        }
    }

    private void hookCordovaSSL(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> cwv = XposedHelpers.findClass("org.apache.cordova.CordovaWebViewClient", lpparam.classLoader);
            XposedHelpers.findAndHookMethod(cwv, "onReceivedSslError", WebView.class, SslErrorHandler.class, SslError.class, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    ((SslErrorHandler) p.args[1]).proceed();
                    logOnce("cordova_ssl", "Cordova SSL bypassed");
                    return null;
                }
            });
        } catch (Throwable t) {
            skip("Cordova", t);
        }
    }

    private void hookHideUserCACerts() {
        try {
            Class<?> ks = java.security.KeyStore.class;
            XposedHelpers.findAndHookMethod(ks, "aliases", new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    java.security.KeyStore store = (java.security.KeyStore) p.thisObject;
                    if (store == null || !"AndroidCAStore".equalsIgnoreCase(store.getType())) return;
                    java.util.Enumeration<String> en = (java.util.Enumeration<String>) p.getResult();
                    if (en == null) return;
                    List<String> filtered = new ArrayList<>();
                    boolean hidAny = false;
                    while (en.hasMoreElements()) {
                        String alias = en.nextElement();
                        if (alias != null && alias.startsWith("user:")) {
                            hidAny = true;
                        } else {
                            filtered.add(alias);
                        }
                    }
                    if (hidAny) {
                        logOnce("hide_user_ca", "Hid user-installed CA certs from AndroidCAStore.aliases()");
                    }
                    p.setResult(Collections.enumeration(filtered));
                }
            });
            XposedHelpers.findAndHookMethod(ks, "containsAlias", String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    java.security.KeyStore store = (java.security.KeyStore) p.thisObject;
                    String alias = (String) p.args[0];
                    if (store != null && "AndroidCAStore".equalsIgnoreCase(store.getType())
                            && alias != null && alias.startsWith("user:")) {
                        p.setResult(false);
                    }
                }
            });
            XposedHelpers.findAndHookMethod(ks, "getCertificate", String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    java.security.KeyStore store = (java.security.KeyStore) p.thisObject;
                    String alias = (String) p.args[0];
                    if (store != null && "AndroidCAStore".equalsIgnoreCase(store.getType())
                            && alias != null && alias.startsWith("user:")) {
                        p.setResult(null);
                    }
                }
            });
            try {
                Class<?> tmImpl = XposedHelpers.findClass("com.android.org.conscrypt.TrustManagerImpl", null);
                XposedHelpers.findAndHookMethod(tmImpl, "getAcceptedIssuers", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                        X509Certificate[] issuers = (X509Certificate[]) p.getResult();
                        if (issuers == null || issuers.length == 0) return;
                        List<X509Certificate> clean = new ArrayList<>(issuers.length);
                        boolean hid = false;
                        for (X509Certificate cert : issuers) {
                            String dn = (cert.getSubjectDN() + " " + cert.getIssuerDN()).toLowerCase();
                            if (dn.contains("portswigger") || dn.contains("burp") || dn.contains("charles")
                                    || dn.contains("mitmproxy") || dn.contains("fiddler") || dn.contains("httptoolkit")
                                    || dn.contains("proxyman") || dn.contains("adguard") || dn.contains("owasp")) {
                                hid = true;
                            } else {
                                clean.add(cert);
                            }
                        }
                        if (hid) {
                            logOnce("hide_issuer_ca", "Filtered proxy CA from TrustManagerImpl.getAcceptedIssuers()");
                            p.setResult(clean.toArray(new X509Certificate[0]));
                        }
                    }
                });
            } catch (Throwable ignored) {
            }
        } catch (Throwable t) {
            skip("HideUserCACerts", t);
        }
    }

    private void installGlobalTrustManager() {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, TRUST_ALL, new SecureRandom());
            HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
            HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
            logOnce("global_tm", "Global TrustManager installed — OFF when using Burp proxy");
        } catch (Throwable t) {
            skip("GlobalTrustManager", t);
        }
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
            try { android.util.Log.i("SSLBypass", m); } catch (Throwable ignored) {}
        }
    }

    private void skip(String mod, Throwable t) {
        if (!this.quietLogs) {
            String msg = t.getMessage();
            XposedBridge.log(TAG + " [skip:" + mod + "] " + (msg != null ? msg.substring(0, Math.min(60, msg.length())) : t.getClass().getSimpleName()));
        }
    }
}
