package com.android.systemcore;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import de.robv.android.xposed.XSharedPreferences;
import de.robv.android.xposed.XposedBridge;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

public class ConfigManager {
    private static final String AUTHORITY = "com.android.systemcore.provider";
    private static final Uri CONTENT_URI = Uri.parse("content://com.android.systemcore.provider");
    private static final String FILE_NAME = "bypass_config.txt";
    public static final String PREFS_NAME = "bypass_prefs";
    private static final String PKG_NAME = "com.android.systemcore";

    public static final String APP_VERSION = "1.0";

    // Runtime telemetry & execution mode
    public static final String HOOK_COUNT = "hook_count";
    public static final String HOOK_EVENTS = "hook_events";
    public static final String HOOK_FIRED = "hook_fired";
    public static final String HIT_SSL = "hit_ssl";
    public static final String HIT_ROOT = "hit_root";
    public static final String HIT_RASP = "hit_rasp";
    public static final String LAST_HOOK_TIME = "last_hook_time";
    public static final String LAST_TARGET = "last_target";
    public static final String LAZY_HOOKS = "lazy_hooks";
    public static final String SAVED_PROFILES = "saved_profiles";
    public static final String QUIET_LOGS = "quiet_logs";
    public static final String SMART_DETECT_ONLY = "smart_detect_only";
    public static final String TARGET_PKG = "target_pkg";

    // SSL Pinning Bypass keys
    public static final String SSL_MASTER = "ssl_master";
    public static final String SSL_OKHTTP3 = "ssl_okhttp3";
    public static final String SSL_OKHTTP2 = "ssl_okhttp2";
    public static final String SSL_TRUSTMGR = "ssl_trustmgr";
    public static final String SSL_WEBVIEW = "ssl_webview";
    public static final String SSL_NSC = "ssl_nsc";
    public static final String SSL_APACHE = "ssl_apache";
    public static final String SSL_CONSCRYPT = "ssl_conscrypt";
    public static final String SSL_VOLLEY = "ssl_volley";
    public static final String SSL_TRUSTKIT = "ssl_trustkit";
    public static final String SSL_FLUTTER = "ssl_flutter";
    public static final String SSL_CRONET = "ssl_cronet";
    public static final String SSL_REACT_NATIVE = "ssl_react_native";
    public static final String SSL_KTOR = "ssl_ktor";
    public static final String SSL_BOUNCYCASTLE = "ssl_bouncycastle";
    public static final String SSL_HIDE_USER_CA = "ssl_hide_user_ca";
    public static final String SSL_GLOBAL_TM = "ssl_global_tm";

    // Root & Environment Bypass keys
    public static final String ROOT_MASTER = "root_master";
    public static final String ROOT_FILE = "root_file";
    public static final String ROOT_EXEC = "root_exec";
    public static final String ROOT_BUILD = "root_build";
    public static final String ROOT_SYSPROP = "root_sysprop";
    public static final String ROOT_PM = "root_pm";
    public static final String ROOT_ROOTBEER = "root_rootbeer";
    public static final String ROOT_APPINFO = "root_appinfo";
    public static final String ROOT_SELINUX = "root_selinux";
    public static final String ROOT_EMULATOR = "root_emulator";
    public static final String ROOT_MOCK_LOC = "root_mock_loc";
    public static final String ROOT_VPN_HIDE = "root_vpn_hide";
    public static final String ROOT_INSTALLER = "root_installer";

    // RASP Bypass keys
    public static final String RASP_MASTER = "rasp_master";
    public static final String RASP_APPDOME = "rasp_appdome";
    public static final String RASP_GUARDSQ = "rasp_guardsquare";
    public static final String RASP_PROTECT = "rasp_protectai";
    public static final String RASP_PROMON = "rasp_promon";
    public static final String RASP_ZIMPERIUM = "rasp_zimperium";
    public static final String RASP_INTEGRITY = "rasp_integrity";
    public static final String RASP_INTEGRITY_PLAYSTORE = "rasp_integrity_playstore";
    public static final String RASP_INTEGRITY_FALLBACK = "rasp_integrity_fallback";
    public static final String RASP_FRIDA = "rasp_frida";
    public static final String RASP_DEBUGGER = "rasp_debugger";
    public static final String RASP_FLAGSECURE = "rasp_flagsecure";
    public static final String RASP_VERIMATRIX = "rasp_verimatrix";
    public static final String RASP_ARXAN = "rasp_arxan";
    public static final String RASP_ONESPAN = "rasp_onespan";
    public static final String RASP_TALSEC = "rasp_talsec";
    public static final String RASP_PAIRIP = "rasp_pairip";
    public static final String RASP_LIAPP = "rasp_liapp";
    public static final String RASP_FORTYTWO = "rasp_fortytwo";
    public static final String RASP_APPROOV = "rasp_approov";
    public static final String RASP_DEXPROTECTOR = "rasp_dexprotector";
    public static final String RASP_NPROTECT = "rasp_nprotect";
    public static final String RASP_DATADOME = "rasp_datadome";
    public static final String RASP_KEYSTORE_ATTEST = "rasp_keystore_attest";
    public static final String RASP_STACKTRACE = "rasp_stacktrace";

    private static volatile XSharedPreferences xPrefs;
    private final Map<String, String> cache = new LinkedHashMap<>();
    private final File configFile;
    private final SharedPreferences prefs;

    @SuppressLint("WorldReadableFiles")
    public ConfigManager(Context ctx) {
        this.configFile = new File(ctx.getFilesDir(), FILE_NAME);
        SharedPreferences sp = null;
        try {
            sp = ctx.getSharedPreferences(PREFS_NAME, 1);
        } catch (Throwable t) {
            try {
                sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            } catch (Throwable ignored) {
            }
        }
        this.prefs = sp;
        load();
    }

    public boolean isWorldReadablePrefs() {
        if (this.prefs == null) return false;
        try {
            File prefsFile = new File(this.configFile.getParentFile().getParentFile(), "shared_prefs/" + PREFS_NAME + ".xml");
            return prefsFile.exists() && prefsFile.canRead();
        } catch (Throwable t) {
            return false;
        }
    }

    public boolean getBool(String key, boolean def) {
        String v = this.cache.get(key);
        if (v == null && this.prefs != null) {
            v = this.prefs.getString(key, null);
        }
        return v == null ? def : "1".equals(v);
    }

    public String getString(String key, String def) {
        String v = this.cache.get(key);
        if (v == null && this.prefs != null) {
            v = this.prefs.getString(key, null);
        }
        return v != null ? v : def;
    }

    public void set(String key, boolean value) {
        set(key, value ? "1" : "0");
    }

    public void set(String key, String value) {
        String val = value != null ? value : "";
        this.cache.put(key, val);
        if (this.prefs != null) {
            this.prefs.edit().putString(key, val).apply();
        }
        save();
    }

    public void savePackageProfile(String pkg, Map<String, Boolean> detectedStates) {
        if (pkg == null || pkg.isEmpty() || detectedStates == null) return;
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Boolean> e : detectedStates.entrySet()) {
            if (Boolean.TRUE.equals(e.getValue())) {
                if (sb.length() > 0) sb.append(",");
                sb.append(e.getKey());
            }
        }
        set("profile_" + pkg, sb.toString());
        String existing = getString(SAVED_PROFILES, "");
        java.util.LinkedHashSet<String> set = new java.util.LinkedHashSet<>();
        if (!existing.isEmpty()) {
            for (String s : existing.split(",")) {
                if (!s.trim().isEmpty()) set.add(s.trim());
            }
        }
        set.add(pkg);
        StringBuilder listSb = new StringBuilder();
        for (String s : set) {
            if (listSb.length() > 0) listSb.append(",");
            listSb.append(s);
        }
        set(SAVED_PROFILES, listSb.toString());
    }

    public java.util.List<String> getSavedProfiles() {
        java.util.List<String> list = new java.util.ArrayList<>();
        String raw = getString(SAVED_PROFILES, "");
        if (!raw.isEmpty()) {
            for (String s : raw.split(",")) {
                String t = s.trim();
                if (!t.isEmpty()) list.add(t);
            }
        }
        return list;
    }

    public void applySavedProfile(String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        String profile = getString("profile_" + pkg, "");
        set(TARGET_PKG, pkg);
        if (!profile.isEmpty()) {
            set(SMART_DETECT_ONLY, true);
        }
    }

    public boolean hasPackageProfile(String pkg) {
        return pkg != null && !getString("profile_" + pkg, "").isEmpty();
    }

    public synchronized void incrementHit(String hitKey) {
        int cur = 0;
        try {
            cur = Integer.parseInt(getString(hitKey, "0"));
        } catch (Throwable ignored) {
        }
        set(hitKey, String.valueOf(cur + 1));
    }

    public void appendEvent(String eventLine) {
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        String existing = getString(HOOK_EVENTS, "");
        String[] lines = existing.isEmpty() ? new String[0] : existing.split("\n");
        StringBuilder sb = new StringBuilder();
        sb.append(ts).append(" ").append(eventLine);
        int maxKeep = 99;
        for (int i = 0; i < Math.min(lines.length, maxKeep); i++) {
            sb.append("\n").append(lines[i]);
        }
        set(HOOK_EVENTS, sb.toString());
    }

    public void reset() {
        this.cache.clear();
        if (this.prefs != null) {
            this.prefs.edit().clear().apply();
        }
        save();
    }

    public static void reportStatus(Context ctx, String key, String value) {
        if (ctx == null) return;
        try {
            Bundle extras = new Bundle();
            extras.putString("key", key);
            extras.putString("value", value);
            ctx.getContentResolver().call(CONTENT_URI, "report_status", null, extras);
        } catch (Throwable t) {
            XposedBridge.log("[CoreSvc] reportStatus skipped: " + t.getMessage());
        }
    }

    public static void reportEvent(Context ctx, String event) {
        if (ctx == null) return;
        try {
            Bundle extras = new Bundle();
            extras.putString("event", event);
            ctx.getContentResolver().call(CONTENT_URI, "report_event", null, extras);
        } catch (Throwable ignored) {
        }
    }

    public static void reportHit(Context ctx, String hitKey, String detail) {
        if (ctx == null) return;
        try {
            Bundle extras = new Bundle();
            extras.putString("hit_key", hitKey);
            extras.putString("detail", detail);
            ctx.getContentResolver().call(CONTENT_URI, "report_hit", null, extras);
        } catch (Throwable ignored) {
        }
    }

    public static boolean readFromHook(String key, boolean def) {
        String v = readRaw(key);
        return v == null ? def : "1".equals(v);
    }

    /**
     * Reads a module toggle for a specific package.
     * When SMART_DETECT_ONLY is enabled and a per-package AI profile exists,
     * only modules present in that profile are activated to prevent overlap and flooding.
     */
    public static boolean readForPackageFromHook(String pkg, String key, boolean def) {
        if (pkg != null && !pkg.isEmpty() && readFromHook(SMART_DETECT_ONLY, true)) {
            String profile = readRaw("profile_" + pkg);
            if (profile != null && !profile.isEmpty()) {
                for (String token : profile.split(",")) {
                    if (key.equals(token.trim())) {
                        return true;
                    }
                }
                return false;
            }
        }
        return readFromHook(key, def);
    }

    public static String readStringFromHook(String key, String def) {
        String v = readRaw(key);
        return v != null ? v : def;
    }

    private void load() {
        try {
            if (this.prefs != null) {
                Map<String, ?> all = this.prefs.getAll();
                for (Map.Entry<String, ?> e : all.entrySet()) {
                    if (e.getValue() instanceof String) {
                        this.cache.put(e.getKey(), (String) e.getValue());
                    }
                }
            }
            if (this.configFile.exists()) {
                try (BufferedReader br = new BufferedReader(new FileReader(this.configFile))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        int eq = line.indexOf('=');
                        if (eq > 0) {
                            String k = line.substring(0, eq).trim();
                            String v = line.substring(eq + 1).trim();
                            if (!this.cache.containsKey(k)) {
                                this.cache.put(k, v);
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private void save() {
        try {
            if (this.configFile.getParentFile() != null && !this.configFile.getParentFile().exists()) {
                this.configFile.getParentFile().mkdirs();
            }
            try (BufferedWriter bw = new BufferedWriter(new FileWriter(this.configFile))) {
                for (Map.Entry<String, String> e : this.cache.entrySet()) {
                    if (HOOK_EVENTS.equals(e.getKey())) continue;
                    bw.write(e.getKey() + "=" + e.getValue());
                    bw.newLine();
                }
            }
            this.configFile.setReadable(true, false);
            File dir = this.configFile.getParentFile();
            if (dir != null) {
                dir.setReadable(true, false);
                dir.setExecutable(true, false);
                File base = dir.getParentFile();
                if (base != null) {
                    base.setExecutable(true, false);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static XSharedPreferences getXPrefs() {
        if (xPrefs == null) {
            synchronized (ConfigManager.class) {
                if (xPrefs == null) {
                    xPrefs = new XSharedPreferences(PKG_NAME, PREFS_NAME);
                }
            }
        } else if (xPrefs.hasFileChanged()) {
            xPrefs.reload();
        }
        return xPrefs;
    }

    private static String readRaw(String key) {
        try {
            XSharedPreferences xp = getXPrefs();
            if (xp != null && xp.contains(key)) {
                return xp.getString(key, null);
            }
        } catch (Throwable ignored) {
        }
        try {
            File f = new File("/data/user/0/com.android.systemcore/files/bypass_config.txt");
            if (!f.exists()) {
                f = new File("/data/data/com.android.systemcore/files/bypass_config.txt");
            }
            if (!f.exists()) {
                return null;
            }
            try (BufferedReader br = new BufferedReader(new FileReader(f))) {
                String line;
                while ((line = br.readLine()) != null) {
                    int eq = line.indexOf('=');
                    if (eq > 0 && line.substring(0, eq).trim().equals(key)) {
                        return line.substring(eq + 1).trim();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }
}
