package com.android.systemcore.root;

import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.location.Location;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.provider.Settings;
import com.android.systemcore.ConfigManager;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import java.io.File;
import java.lang.reflect.Method;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class RootBypass {
    private static final String TAG = "[RootBypass]";
    private final Set<String> loggedOnce = Collections.synchronizedSet(new HashSet<>());
    private boolean quietLogs = true;

    public int hook(XC_LoadPackage.LoadPackageParam lpparam) {
        String pkg = lpparam.packageName;
        this.quietLogs = ConfigManager.readFromHook(ConfigManager.QUIET_LOGS, true);
        if (!ConfigManager.readFromHook(ConfigManager.ROOT_MASTER, true)) {
            return 0;
        }
        int hooked = 0;

        if (cfg(pkg, ConfigManager.ROOT_FILE, true)) {
            hookFileMethods();
            hookOsSyscalls();
            hookBufferedReader();
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_EXEC, true)) {
            hookRuntimeExec();
            hookProcessBuilder();
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_BUILD, true)) {
            hookBuildFields();
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_EMULATOR, true)) {
            hookEmulatorFields();
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_SYSPROP, true)) {
            hookSystemProperties(lpparam);
            hookSystemGetProperty();
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_PM, true) || cfg(pkg, ConfigManager.ROOT_APPINFO, true)
                || cfg(pkg, ConfigManager.ROOT_INSTALLER, false)) {
            hookPackageManager(lpparam,
                    cfg(pkg, ConfigManager.ROOT_PM, true),
                    cfg(pkg, ConfigManager.ROOT_APPINFO, true),
                    cfg(pkg, ConfigManager.ROOT_INSTALLER, false));
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_ROOTBEER, true)
                || classExists(lpparam.classLoader, "com.gantix.JailMonkey.JailMonkeyModule")
                || classExists(lpparam.classLoader, "com.scottyab.rootbeer.RootBeerNative")) {
            hookRootBeer(lpparam);
            hookJailMonkey(lpparam);
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_SELINUX, true)) {
            hookSELinux(lpparam);
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_MOCK_LOC, false)) {
            hookMockLocation();
            hooked++;
        }
        if (cfg(pkg, ConfigManager.ROOT_VPN_HIDE, false)) {
            hookVpnDetection();
            hooked++;
        }
        hookSettings();
        hookAntiSelfDestruct();
        hookRunningProcesses();
        hookClassHiding();
        hooked++;
        logOnce("root_init", "Root bypass active (" + hooked + " sub-modules) for: " + pkg);
        return hooked;
    }

    private void hookClassHiding() {
        final ThreadLocal<Boolean> inHook = new ThreadLocal<>();
        XC_MethodHook clsHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                if (Boolean.TRUE.equals(inHook.get())) return;
                inHook.set(Boolean.TRUE);
                try {
                    String name = (String) p.args[0];
                    if (isDangerClass(name)) {
                        logOnce("cls_" + name, "Hiding class: " + name);
                        p.setThrowable(new ClassNotFoundException(name));
                    }
                } finally {
                    inHook.remove();
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(Class.class, "forName", String.class, Boolean.TYPE, ClassLoader.class, clsHook);
        } catch (Throwable ignored) {
        }
    }

    public boolean isDangerClass(String name) {
        if (name == null) return false;
        String n = name.toLowerCase();
        for (String tok : StealthVault.dangerClasses()) {
            if (n.contains(tok)) return true;
        }
        return false;
    }

    private void hookFileMethods() {
        XC_MethodHook h = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                if (isRootPath(((File) p.thisObject).getAbsolutePath())) {
                    p.setResult(false);
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", h);
            XposedHelpers.findAndHookMethod(File.class, "canExecute", h);
            XposedHelpers.findAndHookMethod(File.class, "isFile", h);
            XposedHelpers.findAndHookMethod(File.class, "isDirectory", h);
        } catch (Throwable ignored) {
        }
        try {
            XposedHelpers.findAndHookMethod(File.class, "list", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (p.getResult() instanceof String[]) {
                        List<String> out = new ArrayList<>();
                        for (String s : (String[]) p.getResult()) {
                            if (!isRootFileName(s)) {
                                out.add(s);
                            }
                        }
                        p.setResult(out.toArray(new String[0]));
                    }
                }
            });
            XposedHelpers.findAndHookMethod(File.class, "listFiles", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (p.getResult() instanceof File[]) {
                        List<File> out = new ArrayList<>();
                        for (File f : (File[]) p.getResult()) {
                            if (f != null && !isRootFileName(f.getName()) && !isRootPath(f.getAbsolutePath())) {
                                out.add(f);
                            }
                        }
                        p.setResult(out.toArray(new File[0]));
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private boolean isRootFileName(String s) {
        if (s == null) return false;
        String low = s.toLowerCase();
        return low.equals("su") || low.equals("daemonsu") || low.equals("busybox")
                || low.contains("magisk") || low.contains("ksu") || low.contains("apatch");
    }

    private void hookOsSyscalls() {
        try {
            Class<?> osCls = XposedHelpers.findClass("android.system.Os", null);
            Class<?> errnoCls = XposedHelpers.findClass("android.system.ErrnoException", null);
            final int errNo = android.system.OsConstants.ENOENT;
            XC_MethodHook pathHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    String path = (String) p.args[0];
                    if (isRootPath(path)) {
                        try {
                            Throwable ex = (Throwable) errnoCls.getConstructor(String.class, int.class)
                                    .newInstance(p.method.getName(), errNo);
                            p.setThrowable(ex);
                            logOnce("os_" + path, "Os." + p.method.getName() + " ENOENT: " + path);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            };
            XposedHelpers.findAndHookMethod(osCls, "stat", String.class, pathHook);
            XposedHelpers.findAndHookMethod(osCls, "lstat", String.class, pathHook);
            XposedHelpers.findAndHookMethod(osCls, "access", String.class, Integer.TYPE, pathHook);
            XposedHelpers.findAndHookMethod(osCls, "getenv", String.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if ("PATH".equals(p.args[0]) && p.getResult() instanceof String) {
                        p.setResult(cleanPathEnv((String) p.getResult()));
                    }
                }
            });
        } catch (Throwable ignored) {
        }
        try {
            XposedHelpers.findAndHookMethod(System.class, "getenv", String.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if ("PATH".equals(p.args[0]) && p.getResult() instanceof String) {
                        p.setResult(cleanPathEnv((String) p.getResult()));
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private String cleanPathEnv(String pathVal) {
        if (pathVal == null) return null;
        StringBuilder sb = new StringBuilder();
        for (String seg : pathVal.split(":")) {
            String low = seg.toLowerCase();
            if (low.contains("magisk") || low.contains("debug_ramdisk") || low.contains("/data/adb") || low.endsWith("/su")) {
                continue;
            }
            if (sb.length() > 0) sb.append(':');
            sb.append(seg);
        }
        return sb.toString();
    }

    private void hookRuntimeExec() {
        XC_MethodHook execHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                Object arg = p.args[0];
                if (arg instanceof String) {
                    String cmd = (String) arg;
                    if (isSuPath(cmd) || cmd.contains("which su") || cmd.contains("pm clear") || cmd.contains("rm -rf")) {
                        logOnce("exec_" + cmd, "Blocked command: " + cmd);
                        p.setThrowable(new java.io.IOException("Cannot run program \"" + cmd + "\": error=2, No such file or directory"));
                    } else if (cmd.contains("getprop")) {
                        p.args[0] = spoofGetPropCmd(cmd);
                        logOnce("exec_getprop", "Spoofed getprop (String): " + cmd);
                    }
                } else if (arg instanceof String[]) {
                    String[] cmds = (String[]) arg;
                    if (cmds.length > 0) {
                        String c0 = cmds[0];
                        if (isSuPath(cmds[0]) || (cmds.length > 1 && "su".equals(cmds[1]))
                                || ("pm".equals(c0) && cmds.length > 1 && "clear".equals(cmds[1]))) {
                            logOnce("exec_arr_" + c0, "Blocked command[]: " + c0);
                            p.setThrowable(new java.io.IOException("Cannot run program \"" + c0 + "\": error=2, No such file or directory"));
                        } else if ("mount".equals(c0) || c0.endsWith("/mount")) {
                            p.args[0] = new String[]{"sh", "-c", "echo '/dev/block/dm-0 /system ext4 ro,seclabel,relatime 0 0'"};
                            logOnce("exec_arr_mount", "Spoofed mount[]");
                        } else if ("getprop".equals(c0) || c0.endsWith("/getprop")) {
                            String joined = String.join(" ", cmds);
                            p.args[0] = new String[]{"sh", "-c", spoofGetPropCmd(joined)};
                            logOnce("exec_arr_getprop", "Spoofed getprop[]: " + joined);
                        }
                    }
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, String[].class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, String[].class, File.class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, String[].class, execHook);
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, String[].class, File.class, execHook);
        } catch (Throwable ignored) {
        }
    }

    private void hookProcessBuilder() {
        try {
            XposedHelpers.findAndHookMethod(ProcessBuilder.class, "start", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                    ProcessBuilder pb = (ProcessBuilder) p.thisObject;
                    List<String> cmd = pb.command();
                    if (cmd != null && !cmd.isEmpty()) {
                        String base = cmd.get(0);
                        if (isSuPath(base) || (cmd.size() > 1 && ("su".equals(cmd.get(1)) || "clear".equals(cmd.get(1))))) {
                            logOnce("pb_" + base, "Blocking danger ProcessBuilder: " + base);
                            pb.command("sh", "-c", "exit 1");
                        } else if ("mount".equals(base) || base.endsWith("/mount")) {
                            pb.command("sh", "-c", "echo '/dev/block/dm-0 /system ext4 ro,seclabel,relatime 0 0'");
                            logOnce("pb_mount", "Spoofed ProcessBuilder mount");
                        } else if ("getprop".equals(base) || base.endsWith("/getprop")) {
                            String joined = String.join(" ", cmd);
                            pb.command("sh", "-c", spoofGetPropCmd(joined));
                            logOnce("pb_getprop", "Spoofed ProcessBuilder getprop: " + joined);
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    public String spoofGetPropCmd(String cmd) {
        if (cmd.contains("ro.build.tags")) return "echo release-keys";
        if (cmd.contains("ro.build.type")) return "echo user";
        if (cmd.contains("ro.debuggable")) return "echo 0";
        if (cmd.contains("ro.secure") || cmd.contains("ro.boot.flash.locked")) return "echo 1";
        if (cmd.contains("ro.boot.verifiedbootstate")) return "echo green";
        if (cmd.contains("ro.boot.vbmeta.device_state")) return "echo locked";
        if (cmd.contains("ro.boot.selinux")) return "echo enforcing";
        if (cmd.contains("warranty_bit") || cmd.contains("oem_unlock") || cmd.contains("qemu")) return "echo 0";
        if (cmd.trim().equals("getprop") || cmd.trim().endsWith("/getprop")) {
            return "printf '[ro.build.tags]: [release-keys]\\n[ro.build.type]: [user]\\n[ro.debuggable]: [0]\\n[ro.secure]: [1]\\n[ro.boot.verifiedbootstate]: [green]\\n[ro.boot.flash.locked]: [1]\\n[ro.boot.vbmeta.device_state]: [locked]\\n'";
        }
        return "echo \"\"";
    }

    private void hookSystemProperties(XC_LoadPackage.LoadPackageParam l) {
        XC_MethodHook h = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                String key = (String) p.args[0];
                if (key == null) return;
                switch (key) {
                    case "ro.debuggable":
                        p.setResult("0");
                        break;
                    case "ro.secure":
                    case "ro.boot.flash.locked":
                        p.setResult("1");
                        break;
                    case "ro.build.tags":
                        p.setResult("release-keys");
                        break;
                    case "ro.build.type":
                        p.setResult("user");
                        break;
                    case "ro.boot.verifiedbootstate":
                        p.setResult("green");
                        break;
                    case "ro.boot.vbmeta.device_state":
                        p.setResult("locked");
                        break;
                    case "ro.boot.selinux":
                        p.setResult("enforcing");
                        break;
                    case "ro.boot.warranty_bit":
                    case "ro.warranty_bit":
                    case "sys.oem_unlock_allowed":
                    case "ro.oem_unlock_supported":
                    case "ro.is_emulator":
                        p.setResult("0");
                        break;
                    case "init.svc.magisk_service":
                    case "init.svc.su":
                        p.setResult("");
                        break;
                }
            }
        };
        try {
            Class<?> sp = XposedHelpers.findClass("android.os.SystemProperties", l.classLoader);
            XposedHelpers.findAndHookMethod(sp, "get", String.class, h);
            XposedHelpers.findAndHookMethod(sp, "get", String.class, String.class, h);
            XposedHelpers.findAndHookMethod(sp, "getInt", String.class, Integer.TYPE, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    String key = (String) p.args[0];
                    if ("ro.debuggable".equals(key) || "service.adb.root".equals(key) || "ro.kernel.qemu".equals(key)) {
                        p.setResult(0);
                    } else if ("ro.secure".equals(key) || "ro.adb.secure".equals(key)) {
                        p.setResult(1);
                    }
                }
            });
            XposedHelpers.findAndHookMethod(sp, "getBoolean", String.class, Boolean.TYPE, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    String key = (String) p.args[0];
                    if ("ro.debuggable".equals(key) || "ro.kernel.qemu".equals(key)) {
                        p.setResult(false);
                    } else if ("ro.secure".equals(key)) {
                        p.setResult(true);
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookBuildFields() {
        try {
            XposedHelpers.setStaticObjectField(Build.class, "TAGS", "release-keys");
            XposedHelpers.setStaticObjectField(Build.class, "TYPE", "user");
            XposedHelpers.setStaticObjectField(Build.class, "USER", "android-build");
            XposedHelpers.setStaticObjectField(Build.class, "HOST", "wpge6.hot.corp.google.com");
            if (Build.FINGERPRINT != null) {
                XposedHelpers.setStaticObjectField(Build.class, "FINGERPRINT",
                        Build.FINGERPRINT.replace("test-keys", "release-keys").replace("userdebug", "user"));
            }
        } catch (Throwable ignored) {
        }
    }

    private void hookEmulatorFields() {
        try {
            XposedHelpers.setStaticObjectField(Build.class, "MODEL", "Pixel 3");
            XposedHelpers.setStaticObjectField(Build.class, "MANUFACTURER", "Google");
            XposedHelpers.setStaticObjectField(Build.class, "BRAND", "google");
            XposedHelpers.setStaticObjectField(Build.class, "DEVICE", "blueline");
            XposedHelpers.setStaticObjectField(Build.class, "PRODUCT", "blueline");
            XposedHelpers.setStaticObjectField(Build.class, "HARDWARE", "blueline");
            XposedHelpers.setStaticObjectField(Build.class, "BOARD", "blueline");
            XposedHelpers.setStaticObjectField(Build.class, "FINGERPRINT",
                    "google/blueline/blueline:12/SP1A.210812.016.C2/8618562:user/release-keys");
        } catch (Throwable ignored) {
        }
    }

    private void hookSELinux(XC_LoadPackage.LoadPackageParam l) {
        try {
            Class<?> sel = XposedHelpers.findClass("android.os.SELinux", l.classLoader);
            XposedHelpers.findAndHookMethod(sel, "isSELinuxEnabled", XC_MethodReplacement.returnConstant(true));
            XposedHelpers.findAndHookMethod(sel, "isSELinuxEnforced", XC_MethodReplacement.returnConstant(true));
        } catch (Throwable ignored) {
        }
    }

    private void hookPackageManager(XC_LoadPackage.LoadPackageParam l, final boolean hideRootPkgs,
                                    final boolean clearDebugFlag, final boolean spoofInstaller) {
        XC_MethodHook hook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                if (hideRootPkgs) {
                    String pkg = (String) p.args[0];
                    if (isRootPkg(pkg)) {
                        p.setThrowable(new PackageManager.NameNotFoundException(pkg));
                    }
                }
            }

            @Override
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                if (clearDebugFlag && p.getResult() != null) {
                    Object res = p.getResult();
                    if (res instanceof ApplicationInfo) {
                        ((ApplicationInfo) res).flags &= ~ApplicationInfo.FLAG_DEBUGGABLE;
                    } else if (res instanceof PackageInfo) {
                        PackageInfo pi = (PackageInfo) res;
                        if (pi.applicationInfo != null) {
                            pi.applicationInfo.flags &= ~ApplicationInfo.FLAG_DEBUGGABLE;
                        }
                    }
                }
            }
        };
        try {
            Class<?> pm = XposedHelpers.findClass("android.app.ApplicationPackageManager", l.classLoader);
            XposedHelpers.findAndHookMethod(pm, "getPackageInfo", String.class, Integer.TYPE, hook);
            XposedHelpers.findAndHookMethod(pm, "getApplicationInfo", String.class, Integer.TYPE, hook);
            if (Build.VERSION.SDK_INT >= 33) {
                try {
                    Class<?> pif = XposedHelpers.findClass("android.content.pm.PackageManager$PackageInfoFlags", null);
                    Class<?> aif = XposedHelpers.findClass("android.content.pm.PackageManager$ApplicationInfoFlags", null);
                    XposedHelpers.findAndHookMethod(pm, "getPackageInfo", String.class, pif, hook);
                    XposedHelpers.findAndHookMethod(pm, "getApplicationInfo", String.class, aif, hook);
                } catch (Throwable ignored) {
                }
            }
            if (hideRootPkgs) {
                XposedHelpers.findAndHookMethod(pm, "getLaunchIntentForPackage", String.class, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(XC_MethodHook.MethodHookParam p) {
                        String pkg = (String) p.args[0];
                        if (isRootPkg(pkg)) {
                            p.setResult(null);
                        }
                    }
                });
                XposedHelpers.findAndHookMethod(pm, "getInstalledPackages", Integer.TYPE, new XC_MethodHook() {
                    @Override
                    @SuppressWarnings("unchecked")
                    protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                        List<PackageInfo> list = (List<PackageInfo>) p.getResult();
                        if (list == null) return;
                        Iterator<PackageInfo> it = list.iterator();
                        while (it.hasNext()) {
                            if (isRootPkg(it.next().packageName)) {
                                it.remove();
                            }
                        }
                    }
                });
                XposedHelpers.findAndHookMethod(pm, "getInstalledApplications", Integer.TYPE, new XC_MethodHook() {
                    @Override
                    @SuppressWarnings("unchecked")
                    protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                        List<ApplicationInfo> list = (List<ApplicationInfo>) p.getResult();
                        if (list == null) return;
                        Iterator<ApplicationInfo> it = list.iterator();
                        while (it.hasNext()) {
                            if (isRootPkg(it.next().packageName)) {
                                it.remove();
                            }
                        }
                    }
                });
            }
            if (spoofInstaller) {
                XposedHelpers.findAndHookMethod(pm, "getInstallerPackageName", String.class,
                        XC_MethodReplacement.returnConstant("com.android.vending"));
            }
        } catch (Throwable ignored) {
        }
    }

    private void hookMockLocation() {
        try {
            XposedHelpers.findAndHookMethod(Location.class, "isFromMockProvider", XC_MethodReplacement.returnConstant(false));
            if (Build.VERSION.SDK_INT >= 31) {
                XposedHelpers.findAndHookMethod(Location.class, "isMock", XC_MethodReplacement.returnConstant(false));
            }
            logOnce("mock_loc", "Mock location spoofed to false");
        } catch (Throwable ignored) {
        }
    }

    private void hookVpnDetection() {
        try {
            XposedHelpers.findAndHookMethod(NetworkCapabilities.class, "hasTransport", Integer.TYPE, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    if (Integer.valueOf(4).equals(p.args[0])) {
                        p.setResult(false);
                    }
                }
            });
            XposedHelpers.findAndHookMethod(NetworkInterface.class, "getName", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    String name = (String) p.getResult();
                    if (name != null && (name.startsWith("tun") || name.startsWith("ppp"))) {
                        p.setResult("rmnet_data0");
                    }
                }
            });
            logOnce("vpn_hide", "VPN transport/interface hiding active");
        } catch (Throwable ignored) {
        }
    }

    private boolean classExists(ClassLoader cl, String name) {
        try {
            Class.forName(name, false, cl);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private void hookRootBeer(XC_LoadPackage.LoadPackageParam l) {
        for (String clsName : new String[]{
                "com.scottyab.rootbeer.RootBeer",
                "com.scottyab.rootbeer.a",
                "com.scottyab.rootbeer.b"
        }) {
            try {
                Class<?> rb = XposedHelpers.findClass(clsName, l.classLoader);
                for (Method m : rb.getDeclaredMethods()) {
                    if (m.getReturnType() == Boolean.TYPE) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(false));
                    }
                }
                logOnce("rb_" + clsName, "Hooked RootBeer class: " + clsName);
            } catch (Throwable ignored) {
            }
        }
        try {
            Class<?> rbn = XposedHelpers.findClass("com.scottyab.rootbeer.RootBeerNative", l.classLoader);
            for (Method m : rbn.getDeclaredMethods()) {
                if ("checkForRoot".equals(m.getName()) && m.getReturnType() == Integer.TYPE) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(0));
                } else if (m.getReturnType() == Boolean.TYPE) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(false));
                }
            }
            logOnce("rb_native", "Hooked RootBeerNative.checkForRoot -> 0");
        } catch (Throwable ignored) {
        }
    }

    private void hookJailMonkey(XC_LoadPackage.LoadPackageParam l) {
        try {
            Class<?> jm = XposedHelpers.findClass("com.gantix.JailMonkey.JailMonkeyModule", l.classLoader);
            XposedHelpers.findAndHookMethod(jm, "getConstants", new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    Object result = p.getResult();
                    if (result instanceof Map) {
                        Map<String, Object> map = new HashMap<>((Map<String, Object>) result);
                        map.put("isJailBroken", false);
                        map.put("canMockLocation", false);
                        map.put("trustFall", true);
                        map.put("isDebuggedMode", false);
                        map.put("hookDetected", false);
                        map.put("AdbEnabled", false);
                        p.setResult(map);
                        logOnce("jailmonkey", "JailMonkey constants spoofed (isJailBroken=false)");
                    }
                }
            });
            for (Method m : jm.getDeclaredMethods()) {
                if (m.getReturnType() == Boolean.TYPE) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(false));
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> jmHelper = XposedHelpers.findClass("com.gantix.JailMonkey.a", l.classLoader);
            for (Method m : jmHelper.getDeclaredMethods()) {
                if (m.getReturnType() == Boolean.TYPE) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(false));
                }
            }
            logOnce("jm_helper", "Hooked JailMonkey helper com.gantix.JailMonkey.a");
        } catch (Throwable ignored) {
        }
    }

    private void hookSettings() {
        XC_MethodHook h = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                String k = (String) p.args[1];
                if ("adb_enabled".equals(k) || "development_settings_enabled".equals(k)
                        || "allow_mock_location".equals(k) || "adb_wifi_enabled".equals(k)) {
                    p.setResult(0);
                }
            }
        };
        XC_MethodHook hStr = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                String k = (String) p.args[1];
                if ("adb_enabled".equals(k) || "development_settings_enabled".equals(k)
                        || "allow_mock_location".equals(k) || "adb_wifi_enabled".equals(k)) {
                    p.setResult("0");
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(Settings.Secure.class, "getInt", ContentResolver.class, String.class, Integer.TYPE, h);
            XposedHelpers.findAndHookMethod(Settings.Global.class, "getInt", ContentResolver.class, String.class, Integer.TYPE, h);
            XposedHelpers.findAndHookMethod(Settings.Secure.class, "getInt", ContentResolver.class, String.class, h);
            XposedHelpers.findAndHookMethod(Settings.Global.class, "getInt", ContentResolver.class, String.class, h);
            XposedHelpers.findAndHookMethod(Settings.Secure.class, "getString", ContentResolver.class, String.class, hStr);
            XposedHelpers.findAndHookMethod(Settings.Global.class, "getString", ContentResolver.class, String.class, hStr);
        } catch (Throwable ignored) {
        }
    }

    private void hookAntiSelfDestruct() {
        try {
            XposedHelpers.findAndHookMethod("android.app.ActivityManager", null, "clearApplicationUserData",
                    XC_MethodReplacement.returnConstant(false));
            Class<?> ams = XposedHelpers.findClass("android.app.IActivityManager$Stub$Proxy", null);
            XposedHelpers.findAndHookMethod(ams, "clearApplicationUserData",
                    String.class, "android.content.pm.IPackageDataObserver", Integer.TYPE, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(XC_MethodHook.MethodHookParam p) {
                    logOnce("self_destruct", "BLOCKED clearApplicationUserData via Binder for: " + p.args[0]);
                    return true;
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookBufferedReader() {
        try {
            XposedHelpers.findAndHookMethod("java.io.BufferedReader", null, "readLine", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    String line = (String) p.getResult();
                    if (line == null || line.length() > 512) return;
                    String lower = line.toLowerCase();
                    if (lower.startsWith("tracerpid:") && !lower.equals("tracerpid:\t0") && !lower.equals("tracerpid: 0")) {
                        p.setResult("TracerPid:\t0");
                        logOnce("tracerpid", "Spoofed TracerPid to 0");
                        return;
                    }
                    for (String tok : StealthVault.mapsTokens()) {
                        if (lower.contains(tok)) {
                            p.setResult("00000000-00000000 r--p 00000000 00:00 0");
                            return;
                        }
                    }
                    if (lower.contains(" /system ") || lower.contains(" /vendor ") || lower.contains(" /product ")) {
                        if (lower.contains("rw,") || lower.contains(",rw")) {
                            p.setResult(line.replace("rw,", "ro,").replace(",rw", ",ro"));
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookRunningProcesses() {
        try {
            XposedHelpers.findAndHookMethod("android.app.ActivityManager", null, "getRunningAppProcesses", new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    List<ActivityManager.RunningAppProcessInfo> list = (List<ActivityManager.RunningAppProcessInfo>) p.getResult();
                    if (list == null) return;
                    Iterator<ActivityManager.RunningAppProcessInfo> it = list.iterator();
                    while (it.hasNext()) {
                        String n = it.next().processName;
                        if (n != null && (isRootPkg(n) || n.contains("magisk") || n.contains("xposed")
                                || n.contains("kernelsu") || n.contains("frida"))) {
                            it.remove();
                        }
                    }
                }
            });
            XposedHelpers.findAndHookMethod("android.app.ActivityManager", null, "getRunningServices", Integer.TYPE, new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    List<ActivityManager.RunningServiceInfo> list = (List<ActivityManager.RunningServiceInfo>) p.getResult();
                    if (list == null) return;
                    Iterator<ActivityManager.RunningServiceInfo> it = list.iterator();
                    while (it.hasNext()) {
                        ActivityManager.RunningServiceInfo rsi = it.next();
                        String pkg = rsi.service != null ? rsi.service.getPackageName() : "";
                        if (isRootPkg(pkg) || pkg.contains("magisk") || pkg.contains("xposed") || pkg.contains("frida")) {
                            it.remove();
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private void hookSystemGetProperty() {
        try {
            XposedHelpers.findAndHookMethod(System.class, "getProperty", String.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam p) {
                    String k = (String) p.args[0];
                    if (k != null && (k.equals("java.class.path") || k.contains("bootclasspath"))) {
                        String v = (String) p.getResult();
                        if (v != null && (v.contains("XposedBridge.jar") || v.contains("magisk"))) {
                            p.setResult(v.replace("XposedBridge.jar", ""));
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    public boolean isRootPath(String p) {
        if (p == null) return false;
        for (String rp : StealthVault.rootPaths()) {
            if (p.contains(rp)) return true;
        }
        return false;
    }

    public boolean isSuPath(String p) {
        if (p == null) return false;
        return p.equals("su") || p.endsWith("/su") || p.contains("/su ");
    }

    public boolean isRootPkg(String pkg) {
        if (pkg == null) return false;
        for (String rp : StealthVault.rootPkgs()) {
            if (pkg.equals(rp)) return true;
        }
        return false;
    }

    private boolean cfg(String pkg, String k, boolean def) {
        return ConfigManager.readForPackageFromHook(pkg, k, def);
    }

    public void logOnce(String id, String m) {
        if (!this.quietLogs || this.loggedOnce.add(id)) {
            XposedBridge.log(TAG + " " + m);
            try { android.util.Log.i("RootBypass", m); } catch (Throwable ignored) {}
        }
    }
}
