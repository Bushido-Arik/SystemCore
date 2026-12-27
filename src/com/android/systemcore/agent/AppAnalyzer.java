package com.android.systemcore.agent;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class AppAnalyzer {
    private static final int MAX_DEX_BYTES = 12 * 1024 * 1024;
    private final Context ctx;

    public interface ProgressListener {
        void onProgress(String step);
    }

    public static class AppProfile {
        public String packageName = "";
        public String appLabel = "";
        public String versionName = "";
        public int versionCode = 0;
        public String apkPath = "";
        public long apkSizeMb = 0;
        public int dexCount = 0;
        public boolean isMultiDex = false;
        public boolean hasSplits = false;
        public boolean isDebuggable = false;
        public boolean hasNativeCode = false;
        public boolean hasNetworkSecurityConfig = false;
        public List<String> manifestFindings = new ArrayList<>();
        public List<String> nativeLibs = new ArrayList<>();
        public Set<String> classHints = new HashSet<>();
        public Set<String> behaviorHints = new HashSet<>();
        public List<String> rawLog = new ArrayList<>();

        public void log(String msg) {
            this.rawLog.add(msg);
        }
    }

    private static final String[] BEHAVIOR_PATTERNS = {
            "sha256/", "sha1/", "Certificate pinning failure", "Pin verification failed",
            "Trust anchor for certification path not found", "X509TrustManager",
            "enablePublicKeyPinningBypassForLocalTrustAnchors", "addPublicKeyPins",
            "/system/xbin/su", "/system/bin/su", "com.topjohnwu.magisk", "kernelsu",
            "ro.build.tags", "test-keys", "ro.debuggable",
            "frida-server", "27042", "LIBFRIDA", "gum-js-loop",
            "isFromMockProvider", "allow_mock_location", "TRANSPORT_VPN",
            "getInstallerPackageName", "com.android.vending",
            "FLAG_SECURE", "isDebuggerConnected", "PairIP", "talsec", "liapp"
    };

    public AppAnalyzer(Context ctx) {
        this.ctx = ctx;
    }

    public AppProfile analyse(String packageName, ProgressListener listener) {
        AppProfile p = new AppProfile();
        p.packageName = packageName;
        try {
            PackageManager pm = this.ctx.getPackageManager();
            PackageInfo pi = pm.getPackageInfo(packageName, 4224);
            if (pi != null && pi.applicationInfo != null) {
                CharSequence lbl = pm.getApplicationLabel(pi.applicationInfo);
                p.appLabel = lbl != null ? lbl.toString() : packageName;
                p.versionName = pi.versionName != null ? pi.versionName : "?";
                p.versionCode = getVersionCodeCompat(pi);
                p.apkPath = pi.applicationInfo.publicSourceDir != null ? pi.applicationInfo.publicSourceDir : "";
                p.isDebuggable = (pi.applicationInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
                p.hasNativeCode = (pi.applicationInfo.flags & 4) != 0;
            }
            if (listener != null) {
                listener.onProgress("Located APK: " + (p.apkPath.isEmpty() ? "unknown" : new File(p.apkPath).getName()));
            }
        } catch (Throwable t) {
            p.log("PackageManager error: " + t.getMessage());
        }
        if (!p.apkPath.isEmpty()) {
            scanApkZip(p, new File(p.apkPath), true, listener);
            scanSplitApks(p, listener);
        }
        if (listener != null) {
            listener.onProgress("Scanned " + p.dexCount + " DEX, " + p.classHints.size() + " classes, " + p.nativeLibs.size() + " .so libs");
        }
        return p;
    }

    private void scanApkZip(AppProfile p, File apkFile, boolean isBase, ProgressListener listener) {
        if (!apkFile.exists() || !apkFile.canRead()) {
            p.log("Cannot read APK: " + apkFile.getAbsolutePath());
            return;
        }
        try (ZipFile zip = new ZipFile(apkFile)) {
            if (isBase) {
                p.apkSizeMb = Math.max(0L, apkFile.length() / 1048576L);
                if (listener != null) {
                    listener.onProgress("Reading base APK (" + p.apkSizeMb + " MB)...");
                }
            }
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int localDex = 0;
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name.endsWith(".dex")) {
                    localDex++;
                    p.dexCount++;
                    if (listener != null && isBase && localDex <= 4) {
                        listener.onProgress("Scanning " + name + "...");
                    }
                    scanDexStringsSafe(zip, entry, p);
                } else if (isBase && "AndroidManifest.xml".equals(name)) {
                    scanBinaryXml(zip, entry, p, "Manifest");
                } else if (isBase && name.startsWith("res/xml/") && name.endsWith(".xml")) {
                    if (name.contains("network") || name.contains("security")) {
                        p.hasNetworkSecurityConfig = true;
                    }
                    scanBinaryXml(zip, entry, p, name);
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    String libName = name.substring(name.lastIndexOf('/') + 1);
                    if (!p.nativeLibs.contains(libName)) {
                        p.nativeLibs.add(libName);
                    }
                }
            }
            if (isBase) {
                p.isMultiDex = p.dexCount > 1;
            }
        } catch (Throwable t) {
            p.log("APK scan error: " + t.getMessage());
        }
    }

    private void scanBinaryXml(ZipFile zip, ZipEntry entry, AppProfile p, String label) {
        try (InputStream is = zip.getInputStream(entry)) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int total = 0;
            int read;
            while (total < 1048576 && (read = is.read(buf)) != -1) {
                baos.write(buf, 0, read);
                total += read;
            }
            byte[] data = baos.toByteArray();
            String ascii = extractPrintable(data, false);
            String utf16 = extractPrintable(data, true);
            String combined = ascii + "\n" + utf16;
            if (combined.contains("networkSecurityConfig") || combined.contains("network_security_config")) {
                p.hasNetworkSecurityConfig = true;
                addManifestFinding(p, label + ": networkSecurityConfig declared");
            }
            if (combined.contains("pin-set") || combined.contains("pin_set")) {
                p.hasNetworkSecurityConfig = true;
                p.behaviorHints.add("Pin verification failed");
                addManifestFinding(p, label + ": <pin-set> pinning XML detected");
            }
            if (combined.contains("usesCleartextTraffic")) {
                addManifestFinding(p, label + ": usesCleartextTraffic attribute present");
            }
            if (combined.contains("trust-anchors")) {
                addManifestFinding(p, label + ": custom <trust-anchors> in XML");
            }
        } catch (Throwable ignored) {
        }
    }

    private String extractPrintable(byte[] data, boolean utf16le) {
        StringBuilder sb = new StringBuilder();
        int step = utf16le ? 2 : 1;
        for (int i = 0; i + (utf16le ? 1 : 0) < data.length; i += step) {
            int b = data[i] & 0xFF;
            int hi = utf16le ? (data[i + 1] & 0xFF) : 0;
            if (hi == 0 && b >= 32 && b < 127) {
                sb.append((char) b);
            } else if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ' ') {
                sb.append(' ');
            }
        }
        return sb.toString();
    }

    private void addManifestFinding(AppProfile p, String msg) {
        if (!p.manifestFindings.contains(msg)) {
            p.manifestFindings.add(msg);
        }
    }

    private void scanDexStringsSafe(ZipFile zip, ZipEntry entry, AppProfile p) {
        try (InputStream is = zip.getInputStream(entry)) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int total = 0;
            int read;
            while (total < MAX_DEX_BYTES && (read = is.read(buf, 0, Math.min(buf.length, MAX_DEX_BYTES - total))) != -1) {
                baos.write(buf, 0, read);
                total += read;
            }
            byte[] data = baos.toByteArray();
            StringBuilder cur = new StringBuilder();
            for (int i = 0; i < data.length; i++) {
                byte b = data[i];
                if (b >= 32 && b < 127) {
                    if (cur.length() < 256) {
                        cur.append((char) b);
                    }
                } else {
                    if (cur.length() >= 4) {
                        String s = cur.toString();
                        if (s.length() > 10 && s.contains("/") && !s.contains(" ")) {
                            String cls = s.replace('/', '.').replaceAll("^L", "").replaceAll(";$", "");
                            if (cls.length() > 5 && cls.contains(".")) {
                                p.classHints.add(cls);
                            }
                        }
                        for (String pat : BEHAVIOR_PATTERNS) {
                            if (s.contains(pat)) {
                                p.behaviorHints.add(pat);
                            }
                        }
                    }
                    cur.setLength(0);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void scanSplitApks(AppProfile p, ProgressListener listener) {
        try {
            File apkDir = new File(p.apkPath).getParentFile();
            if (apkDir != null && apkDir.exists()) {
                File[] files = apkDir.listFiles();
                if (files != null) {
                    for (File f : files) {
                        if (f.getName().endsWith(".apk") && !f.getName().equals("base.apk")) {
                            p.hasSplits = true;
                            if (listener != null) {
                                listener.onProgress("Scanning split APK: " + f.getName());
                            }
                            scanApkZip(p, f, false, null);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    @SuppressWarnings("deprecation")
    private static int getVersionCodeCompat(PackageInfo pi) {
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            return (int) pi.getLongVersionCode();
        }
        return pi.versionCode;
    }
}
