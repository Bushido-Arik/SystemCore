package com.android.systemcore;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import com.android.systemcore.agent.AgentActivity;
import com.android.systemcore.agent.OfflineAIAssistant;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class MainActivity extends Activity {
    private static final int BG_DARK = Color.parseColor("#070B12");
    private static final int BG_CARD = Color.parseColor("#0F1623");
    private static final int BG_CARD_ALT = Color.parseColor("#131C2E");
    private static final int BORDER_SUBTLE = Color.parseColor("#1E293B");
    private static final int ACCENT_CYAN = Color.parseColor("#38BDF8");
    private static final int ACCENT_EMERALD = Color.parseColor("#34D399");
    private static final int ACCENT_AMBER = Color.parseColor("#FBBF24");
    private static final int ACCENT_RED = Color.parseColor("#F87171");
    private static final int TEXT_PRIMARY = Color.parseColor("#F1F5F9");
    private static final int TEXT_MUTED = Color.parseColor("#64748B");

    private ConfigManager cfg;
    private Handler refreshHandler;
    private TextView statusCard;
    private TextView telemetryCard;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        this.refreshHandler = new Handler(Looper.getMainLooper());
        try {
            this.cfg = new ConfigManager(this);
            buildUI();
            startAutoRefresh();
            checkRootOnStartup();
        } catch (Throwable t) {
            showError(t);
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (this.refreshHandler != null) {
            this.refreshHandler.removeCallbacksAndMessages(null);
        }
    }

    private void startAutoRefresh() {
        this.refreshHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                try {
                    MainActivity.this.refreshStatus();
                } catch (Throwable ignored) {
                }
                MainActivity.this.refreshHandler.postDelayed(this, 2000L);
            }
        }, 2000L);
    }

    public void refreshStatus() {
        try {
            this.cfg = new ConfigManager(this);
        } catch (Throwable ignored) {
        }
        boolean frameworkActive = isXposedInstalled();
        boolean moduleHooked = isModuleActive();
        boolean worldPrefs = this.cfg != null && this.cfg.isWorldReadablePrefs();

        if (this.statusCard != null) {
            StringBuilder sb = new StringBuilder();
            sb.append(frameworkActive ? "● FRAMEWORK   LSPosed / Xposed DETECTED\n" : "○ FRAMEWORK   LSPosed / Xposed NOT FOUND\n");
            if (moduleHooked) {
                sb.append("● MODULE      ACTIVE & READY\n");
                this.statusCard.setBackground(makeCard(Color.parseColor("#072219"), ACCENT_EMERALD, 14, 1));
                this.statusCard.setTextColor(ACCENT_EMERALD);
            } else {
                sb.append("○ MODULE      INACTIVE (check LSPosed scope)\n");
                int bg = frameworkActive ? Color.parseColor("#241B05") : Color.parseColor("#260B0E");
                int fg = frameworkActive ? ACCENT_AMBER : ACCENT_RED;
                this.statusCard.setBackground(makeCard(bg, fg, 14, 1));
                this.statusCard.setTextColor(fg);
            }
            sb.append("● BRIDGE      ").append(worldPrefs ? "XSharedPreferences (World-Readable)" : "File Fallback");
            this.statusCard.setText(sb.toString());
        }

        if (this.telemetryCard != null && this.cfg != null) {
            String target = this.cfg.getString(ConfigManager.TARGET_PKG, "");
            boolean hasProfile = !target.isEmpty() && this.cfg.hasPackageProfile(target);
            String lastTarget = this.cfg.getString(ConfigManager.LAST_TARGET, "none");
            String hookCount = this.cfg.getString(ConfigManager.HOOK_COUNT, "0");
            String lastTime = this.cfg.getString(ConfigManager.LAST_HOOK_TIME, "--:--:--");
            String hitSsl = this.cfg.getString(ConfigManager.HIT_SSL, "0");
            String hitRoot = this.cfg.getString(ConfigManager.HIT_ROOT, "0");
            String hitRasp = this.cfg.getString(ConfigManager.HIT_RASP, "0");
            String events = this.cfg.getString(ConfigManager.HOOK_EVENTS, "");
            StringBuilder tb = new StringBuilder();
            tb.append("TARGET   ").append(lastTarget).append("\n");
            tb.append("HOOKS    ").append(hookCount).append(" active   |   LAST RUN  ").append(lastTime).append("\n");
            tb.append("HITS     SSL: ").append(hitSsl).append("  |  ROOT: ").append(hitRoot).append("  |  RASP: ").append(hitRasp).append("\n");
            tb.append("PROFILE  ").append(hasProfile ? "AI DETECTED (" + target + ")" : "DEFAULT / ALL").append("\n");
            tb.append(OfflineAIAssistant.getQuickHealthHint(this.cfg));
            if (!events.isEmpty()) {
                tb.append("\n\nRECENT EVENTS\n").append(events);
            } else {
                tb.append("\n\nWaiting for target app execution...");
            }
            this.telemetryCard.setText(tb.toString());
        }
    }

    private void buildUI() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG_DARK);
        root.setPadding(dp(16), dp(32), dp(16), dp(44));

        ScrollView scrollView = new ScrollView(this);
        scrollView.setBackgroundColor(BG_DARK);
        scrollView.addView(root);
        setContentView(scrollView);

        // Futuristic Header Bar
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, 0, 0, dp(14));

        LinearLayout titleBox = new LinearLayout(this);
        titleBox.setOrientation(LinearLayout.VERTICAL);
        titleBox.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        TextView title = new TextView(this);
        title.setText("SYSTEM CORE");
        title.setTextSize(21.0f);
        title.setTextColor(TEXT_PRIMARY);
        title.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        title.setLetterSpacing(0.08f);
        titleBox.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("com.android.systemcore  //  INSTRUMENTATION ENGINE");
        subtitle.setTextSize(10.5f);
        subtitle.setTextColor(ACCENT_CYAN);
        subtitle.setTypeface(Typeface.MONOSPACE);
        titleBox.addView(subtitle);
        header.addView(titleBox);

        TextView verBadge = new TextView(this);
        verBadge.setText("v" + ConfigManager.APP_VERSION);
        verBadge.setTextSize(11.0f);
        verBadge.setTextColor(ACCENT_CYAN);
        verBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        verBadge.setBackground(makeCard(Color.parseColor("#0C2338"), ACCENT_CYAN, 20, 1));
        verBadge.setPadding(dp(10), dp(4), dp(10), dp(4));
        header.addView(verBadge);
        root.addView(header);

        // Status Card
        this.statusCard = new TextView(this);
        this.statusCard.setTextSize(12.0f);
        this.statusCard.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        this.statusCard.setPadding(dp(14), dp(14), dp(14), dp(14));
        this.statusCard.setLineSpacing(dp(4), 1.0f);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(-1, -2);
        slp.setMargins(0, 0, 0, dp(10));
        this.statusCard.setLayoutParams(slp);
        root.addView(this.statusCard);

        // Live Telemetry Card
        addSectionHeader(root, "LIVE TELEMETRY");
        this.telemetryCard = new TextView(this);
        this.telemetryCard.setTextSize(11.0f);
        this.telemetryCard.setTypeface(Typeface.MONOSPACE);
        this.telemetryCard.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 14, 1));
        this.telemetryCard.setTextColor(Color.parseColor("#CBD5E1"));
        this.telemetryCard.setPadding(dp(14), dp(12), dp(14), dp(12));
        this.telemetryCard.setLineSpacing(dp(3), 1.0f);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(-1, -2);
        tlp.setMargins(0, dp(4), 0, dp(10));
        this.telemetryCard.setLayoutParams(tlp);
        root.addView(this.telemetryCard);

        refreshStatus();

        // Action Row: Verify + AI Agent
        LinearLayout topActions = new LinearLayout(this);
        topActions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams talp = new LinearLayout.LayoutParams(-1, -2);
        talp.setMargins(0, 0, 0, dp(8));
        topActions.setLayoutParams(talp);

        TextView diagBtn = makePillButton("LOGS & DIAGNOSTICS", Color.parseColor("#0D2235"), ACCENT_CYAN, this::showDiagnosticsDialog);
        LinearLayout.LayoutParams dLp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        dLp.setMargins(0, 0, dp(6), 0);
        diagBtn.setLayoutParams(dLp);
        topActions.addView(diagBtn);

        TextView aiBtn = makePillButton("AI BYPASS AGENT", Color.parseColor("#0A2920"), ACCENT_EMERALD, () -> {
            try {
                startActivity(new Intent(this, AgentActivity.class));
            } catch (Throwable e) {
                toast("Agent error: " + e.getMessage());
            }
        });
        LinearLayout.LayoutParams aLp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        aLp.setMargins(dp(6), 0, 0, 0);
        aiBtn.setLayoutParams(aLp);
        topActions.addView(aiBtn);
        root.addView(topActions);

        // Runtime Log Controls Row: Clear View + Delete All Logs
        LinearLayout logActions = new LinearLayout(this);
        logActions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lalp = new LinearLayout.LayoutParams(-1, -2);
        lalp.setMargins(0, 0, 0, dp(14));
        logActions.setLayoutParams(lalp);

        TextView clearViewBtn = makePillButton("CLEAR RUNTIME VIEW", BG_CARD, ACCENT_AMBER, () -> {
            if (this.cfg != null) {
                this.cfg.set(ConfigManager.HOOK_EVENTS, "");
                refreshStatus();
                toast("Runtime event view cleared");
            }
        });
        LinearLayout.LayoutParams cvLp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        cvLp.setMargins(0, 0, dp(6), 0);
        clearViewBtn.setLayoutParams(cvLp);
        logActions.addView(clearViewBtn);

        TextView deleteLogsBtn = makePillButton("DELETE ALL LOGS", Color.parseColor("#240D10"), ACCENT_RED, this::deleteAllRuntimeLogs);
        LinearLayout.LayoutParams dlLp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        dlLp.setMargins(dp(6), 0, 0, 0);
        deleteLogsBtn.setLayoutParams(dlLp);
        logActions.addView(deleteLogsBtn);
        root.addView(logActions);

        // Target Package Card
        addSectionHeader(root, "TARGET SCOPE");
        addPackagePicker(root);

        LinearLayout targetTools = new LinearLayout(this);
        targetTools.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams ttlp = new LinearLayout.LayoutParams(-1, -2);
        ttlp.setMargins(0, 0, 0, dp(10));
        targetTools.setLayoutParams(ttlp);

        TextView profilesBtn = makePillButton("SAVED PROFILES", BG_CARD_ALT, ACCENT_CYAN, this::showSavedProfilesDialog);
        LinearLayout.LayoutParams pfLp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        pfLp.setMargins(0, 0, dp(6), 0);
        profilesBtn.setLayoutParams(pfLp);
        targetTools.addView(profilesBtn);

        TextView proxyCheckBtn = makePillButton("PROXY CHECK", BG_CARD_ALT, ACCENT_AMBER, this::showProxyCheckDialog);
        LinearLayout.LayoutParams pcLp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        pcLp.setMargins(dp(6), 0, 0, 0);
        proxyCheckBtn.setLayoutParams(pcLp);
        targetTools.addView(proxyCheckBtn);
        root.addView(targetTools);

        TextView integrityBtn = makePillButton("INTEGRITY / TEE CHECK", BG_CARD_ALT, ACCENT_CYAN, this::showIntegrityCheckDialog);
        LinearLayout.LayoutParams itLp = new LinearLayout.LayoutParams(-1, -2);
        itLp.setMargins(0, 0, 0, dp(8));
        integrityBtn.setLayoutParams(itLp);
        root.addView(integrityBtn);

        TextView launchTargetBtn = makePillButton("FORCE-STOP & LAUNCH TARGET", BG_CARD_ALT, ACCENT_EMERALD, this::forceStopAndLaunchTarget);
        LinearLayout.LayoutParams ltlp = new LinearLayout.LayoutParams(-1, -2);
        ltlp.setMargins(0, 0, 0, dp(10));
        launchTargetBtn.setLayoutParams(ltlp);
        root.addView(launchTargetBtn);

        // Execution Settings Card
        addSectionHeader(root, "EXECUTION ENGINE");
        LinearLayout execCard = makeCardContainer();
        addSwitch(execCard, "Lazy Hooks (post-init attach)", ConfigManager.LAZY_HOOKS, true);
        addSwitch(execCard, "Smart Detected-Only (no overlap)", ConfigManager.SMART_DETECT_ONLY, true);
        addSwitch(execCard, "Quiet Logs (deduplicate flood)", ConfigManager.QUIET_LOGS, true);
        root.addView(execCard);

        // Collapsible SSL Module Card
        LinearLayout sslBody = makeCardContainer();
        addSwitch(sslBody, "OkHttp3 CertificatePinner", ConfigManager.SSL_OKHTTP3, true);
        addSwitch(sslBody, "OkHttp2 CertificatePinner", ConfigManager.SSL_OKHTTP2, false);
        addSwitch(sslBody, "TrustManagerImpl (Conscrypt)", ConfigManager.SSL_TRUSTMGR, true);
        addSwitch(sslBody, "WebViewClient SSL errors", ConfigManager.SSL_WEBVIEW, true);
        addSwitch(sslBody, "Network Security Config", ConfigManager.SSL_NSC, true);
        addSwitch(sslBody, "Conscrypt Socket + Engine", ConfigManager.SSL_CONSCRYPT, true);
        addSwitch(sslBody, "Chromium Cronet Pinning", ConfigManager.SSL_CRONET, false);
        addSwitch(sslBody, "React Native OkHttp Bridge", ConfigManager.SSL_REACT_NATIVE, false);
        addSwitch(sslBody, "Kotlin Ktor SSL", ConfigManager.SSL_KTOR, false);
        addSwitch(sslBody, "BouncyCastle / SpongyCastle", ConfigManager.SSL_BOUNCYCASTLE, false);
        addSwitch(sslBody, "Apache HttpClient", ConfigManager.SSL_APACHE, false);
        addSwitch(sslBody, "Volley HurlStack", ConfigManager.SSL_VOLLEY, false);
        addSwitch(sslBody, "TrustKit + Android-Pinning", ConfigManager.SSL_TRUSTKIT, false);
        addSwitch(sslBody, "Flutter / Cordova", ConfigManager.SSL_FLUTTER, false);
        addSwitch(sslBody, "Hide User CA Certs (AndroidCAStore)", ConfigManager.SSL_HIDE_USER_CA, true);
        addSwitch(sslBody, "Global TrustManager (proxy-unsafe)", ConfigManager.SSL_GLOBAL_TM, false);
        addCollapsibleModule(root, "SSL PINNING BYPASS", ACCENT_CYAN, ConfigManager.SSL_MASTER, sslBody, false);

        // Collapsible Root Module Card
        LinearLayout rootBody = makeCardContainer();
        addSwitch(rootBody, "File.exists / canExecute / maps", ConfigManager.ROOT_FILE, true);
        addSwitch(rootBody, "Runtime.exec / ProcessBuilder", ConfigManager.ROOT_EXEC, true);
        addSwitch(rootBody, "Build.TAGS / FINGERPRINT", ConfigManager.ROOT_BUILD, true);
        addSwitch(rootBody, "SystemProperties", ConfigManager.ROOT_SYSPROP, true);
        addSwitch(rootBody, "PackageManager (Magisk/KSU/APatch)", ConfigManager.ROOT_PM, true);
        addSwitch(rootBody, "RootBeer + RootTools + JailMonkey", ConfigManager.ROOT_ROOTBEER, true);
        addSwitch(rootBody, "ApplicationInfo FLAG_DEBUGGABLE", ConfigManager.ROOT_APPINFO, true);
        addSwitch(rootBody, "SELinux Enforcing Spoof", ConfigManager.ROOT_SELINUX, true);
        addSwitch(rootBody, "Emulator Fields (Pixel 3)", ConfigManager.ROOT_EMULATOR, true);
        addSwitch(rootBody, "Mock Location Hide", ConfigManager.ROOT_MOCK_LOC, false);
        addSwitch(rootBody, "VPN / tun0 Interface Hide", ConfigManager.ROOT_VPN_HIDE, false);
        addSwitch(rootBody, "Play Store Installer Spoof", ConfigManager.ROOT_INSTALLER, false);
        addCollapsibleModule(root, "ROOT & ENVIRONMENT", ACCENT_EMERALD, ConfigManager.ROOT_MASTER, rootBody, false);

        // Collapsible RASP Module Card
        LinearLayout raspBody = makeCardContainer();
        addSwitch(raspBody, "Appdome ThreatCast", ConfigManager.RASP_APPDOME, false);
        addSwitch(raspBody, "Guardsquare DexGuard", ConfigManager.RASP_GUARDSQ, false);
        addSwitch(raspBody, "Protect.ai SDK", ConfigManager.RASP_PROTECT, false);
        addSwitch(raspBody, "Promon SHIELD", ConfigManager.RASP_PROMON, false);
        addSwitch(raspBody, "Zimperium zIAP", ConfigManager.RASP_ZIMPERIUM, false);
        addSwitch(raspBody, "Talsec / FreeRASP", ConfigManager.RASP_TALSEC, false);
        addSwitch(raspBody, "Google Play PairIP", ConfigManager.RASP_PAIRIP, false);
        addSwitch(raspBody, "LIAPP / AppSealing", ConfigManager.RASP_LIAPP, false);
        addSwitch(raspBody, "FortyTwo Labs RASP", ConfigManager.RASP_FORTYTWO, false);
        addSwitch(raspBody, "Approov App Attestation", ConfigManager.RASP_APPROOV, false);
        addSwitch(raspBody, "Licel DexProtector", ConfigManager.RASP_DEXPROTECTOR, false);
        addSwitch(raspBody, "nProtect / AppGuard", ConfigManager.RASP_NPROTECT, false);
        addSwitch(raspBody, "DataDome Bot/RASP", ConfigManager.RASP_DATADOME, false);
        addSwitch(raspBody, "Play Integrity + SafetyNet", ConfigManager.RASP_INTEGRITY, true);
        addSwitch(raspBody, "Integrity: Prefer Play Store First", ConfigManager.RASP_INTEGRITY_PLAYSTORE, true);
        addSwitch(raspBody, "Integrity: Alternate Fallback (No Store)", ConfigManager.RASP_INTEGRITY_FALLBACK, true);
        addSwitch(raspBody, "Keystore X.509 Attestation Fallback", ConfigManager.RASP_KEYSTORE_ATTEST, true);
        addSwitch(raspBody, "Frida Port Probe Block", ConfigManager.RASP_FRIDA, true);
        addSwitch(raspBody, "Debugger Detection", ConfigManager.RASP_DEBUGGER, true);
        addSwitch(raspBody, "FLAG_SECURE Removal", ConfigManager.RASP_FLAGSECURE, true);
        addSwitch(raspBody, "StackTrace Xposed Scrub", ConfigManager.RASP_STACKTRACE, false);
        addSwitch(raspBody, "Verimatrix VMXAgent", ConfigManager.RASP_VERIMATRIX, false);
        addSwitch(raspBody, "Arxan / Digital.ai RASP", ConfigManager.RASP_ARXAN, false);
        addSwitch(raspBody, "OneSpan Mobile Security", ConfigManager.RASP_ONESPAN, false);
        addCollapsibleModule(root, "RASP & INTEGRITY", ACCENT_AMBER, ConfigManager.RASP_MASTER, raspBody, false);

        // Presets Grid
        addSectionHeader(root, "QUICK PROFILES");
        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r1lp = new LinearLayout.LayoutParams(-1, -2);
        r1lp.setMargins(0, dp(4), 0, dp(8));
        row1.setLayoutParams(r1lp);

        TextView pProxy = makePillButton("PROXY MODE", BG_CARD_ALT, ACCENT_CYAN, () -> {
            this.cfg.set(ConfigManager.SSL_MASTER, true);
            this.cfg.set(ConfigManager.ROOT_MASTER, true);
            this.cfg.set(ConfigManager.RASP_MASTER, true);
            this.cfg.set(ConfigManager.LAZY_HOOKS, true);
            this.cfg.set(ConfigManager.SMART_DETECT_ONLY, true);
            this.cfg.set(ConfigManager.QUIET_LOGS, true);
            this.cfg.set(ConfigManager.SSL_GLOBAL_TM, false);
            toast("Proxy mode set — restart target app");
            recreate();
        });
        LinearLayout.LayoutParams p1Lp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        p1Lp.setMargins(0, 0, dp(6), 0);
        pProxy.setLayoutParams(p1Lp);
        row1.addView(pProxy);

        TextView pFull = makePillButton("FULL BYPASS", BG_CARD_ALT, ACCENT_EMERALD, () -> {
            this.cfg.set(ConfigManager.SSL_MASTER, true);
            this.cfg.set(ConfigManager.ROOT_MASTER, true);
            this.cfg.set(ConfigManager.RASP_MASTER, true);
            this.cfg.set(ConfigManager.LAZY_HOOKS, true);
            this.cfg.set(ConfigManager.SSL_GLOBAL_TM, true);
            toast("Full bypass set — restart target app");
            recreate();
        });
        LinearLayout.LayoutParams p2Lp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        p2Lp.setMargins(dp(6), 0, 0, 0);
        pFull.setLayoutParams(p2Lp);
        row1.addView(pFull);
        root.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r2lp = new LinearLayout.LayoutParams(-1, -2);
        r2lp.setMargins(0, 0, 0, dp(16));
        row2.setLayoutParams(r2lp);

        TextView pSsl = makePillButton("SSL ONLY", BG_CARD_ALT, TEXT_PRIMARY, () -> {
            this.cfg.set(ConfigManager.SSL_MASTER, true);
            this.cfg.set(ConfigManager.ROOT_MASTER, false);
            this.cfg.set(ConfigManager.RASP_MASTER, false);
            this.cfg.set(ConfigManager.SSL_GLOBAL_TM, false);
            toast("SSL only — restart target app");
            recreate();
        });
        LinearLayout.LayoutParams p3Lp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        p3Lp.setMargins(0, 0, dp(6), 0);
        pSsl.setLayoutParams(p3Lp);
        row2.addView(pSsl);

        TextView pReset = makePillButton("RESET ALL", Color.parseColor("#240D10"), ACCENT_RED, () ->
                new AlertDialog.Builder(this)
                        .setTitle("Reset all settings?")
                        .setMessage("All hook toggles and saved AI profiles will reset.")
                        .setPositiveButton("Reset", (d, w) -> {
                            this.cfg.reset();
                            toast("Reset done — restart target app");
                            recreate();
                        })
                        .setNegativeButton("Cancel", null)
                        .show());
        LinearLayout.LayoutParams p4Lp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        p4Lp.setMargins(dp(6), 0, 0, 0);
        pReset.setLayoutParams(p4Lp);
        row2.addView(pReset);
        root.addView(row2);

        TextView footer = new TextView(this);
        footer.setText("SYSTEM CORE v" + ConfigManager.APP_VERSION + "  //  AUTHORIZED SECURITY TESTING");
        footer.setTextSize(10.0f);
        footer.setTextColor(TEXT_MUTED);
        footer.setTypeface(Typeface.MONOSPACE);
        footer.setGravity(Gravity.CENTER);
        footer.setPadding(0, dp(8), 0, 0);
        root.addView(footer);
    }

    private void addCollapsibleModule(LinearLayout root, final String label, int accentColor,
                                      final String masterKey, final LinearLayout body, boolean startExpanded) {
        LinearLayout wrapper = new LinearLayout(this);
        wrapper.setOrientation(LinearLayout.VERTICAL);
        wrapper.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 14, 1));
        LinearLayout.LayoutParams wlp = new LinearLayout.LayoutParams(-1, -2);
        wlp.setMargins(0, dp(4), 0, dp(10));
        wrapper.setLayoutParams(wlp);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(14), dp(12), dp(14), dp(12));

        final TextView arrow = new TextView(this);
        arrow.setText(startExpanded ? "▾  " : "▸  ");
        arrow.setTextSize(13.0f);
        arrow.setTextColor(accentColor);
        arrow.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        header.addView(arrow);

        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextSize(13.0f);
        tv.setTextColor(TEXT_PRIMARY);
        tv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        header.addView(tv);

        Switch sw = new Switch(this);
        sw.setChecked(this.cfg.getBool(masterKey, true));
        sw.setOnCheckedChangeListener((b, on) -> {
            this.cfg.set(masterKey, on);
            toast((on ? "Enabled: " : "Disabled: ") + label);
        });
        header.addView(sw);

        body.setVisibility(startExpanded ? View.VISIBLE : View.GONE);
        body.setBackground(null);
        body.setPadding(dp(6), 0, dp(6), dp(8));

        header.setOnClickListener(v -> {
            boolean vis = body.getVisibility() == View.VISIBLE;
            body.setVisibility(vis ? View.GONE : View.VISIBLE);
            arrow.setText(vis ? "▸  " : "▾  ");
        });

        wrapper.addView(header);
        wrapper.addView(body);
        root.addView(wrapper);
    }

    private LinearLayout makeCardContainer() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 14, 1));
        box.setPadding(dp(10), dp(8), dp(10), dp(8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(4), 0, dp(10));
        box.setLayoutParams(lp);
        return box;
    }

    private GradientDrawable makeCard(int bgColor, int strokeColor, int radiusDp, int strokeDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(bgColor);
        gd.setCornerRadius(dp(radiusDp));
        gd.setStroke(dp(strokeDp), strokeColor);
        return gd;
    }

    private TextView makePillButton(String label, int bgColor, int accentColor, final Runnable action) {
        TextView btn = new TextView(this);
        btn.setText(label);
        btn.setTextSize(11.5f);
        btn.setTextColor(accentColor);
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setBackground(makeCard(bgColor, accentColor, 12, 1));
        btn.setPadding(dp(10), dp(12), dp(10), dp(12));
        btn.setOnClickListener(v -> action.run());
        return btn;
    }

    private void addSectionHeader(LinearLayout p, String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(11.0f);
        tv.setTextColor(ACCENT_CYAN);
        tv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tv.setLetterSpacing(0.12f);
        tv.setPadding(dp(2), dp(6), 0, dp(2));
        p.addView(tv);
    }

    private void addSwitch(LinearLayout parent, String label, final String key, boolean def) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(8), dp(7), dp(8), dp(7));
        boolean on = this.cfg.getBool(key, def);
        final TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextSize(12.5f);
        tv.setTextColor(on ? TEXT_PRIMARY : TEXT_MUTED);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        row.addView(tv);
        Switch sw = new Switch(this);
        sw.setChecked(on);
        sw.setOnCheckedChangeListener((b, checked) -> {
            this.cfg.set(key, checked);
            tv.setTextColor(checked ? TEXT_PRIMARY : TEXT_MUTED);
        });
        row.addView(sw);
        parent.addView(row);
    }

    private void addPackagePicker(LinearLayout root) {
        String cur = this.cfg.getString(ConfigManager.TARGET_PKG, "");
        TextView tv = new TextView(this);
        tv.setText(cur.isEmpty() ? "ALL SCOPED APPS  (tap to lock target)" : "TARGET: " + cur);
        tv.setTextSize(12.0f);
        tv.setTextColor(cur.isEmpty() ? TEXT_MUTED : ACCENT_CYAN);
        tv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tv.setBackground(makeCard(BG_CARD, cur.isEmpty() ? BORDER_SUBTLE : ACCENT_CYAN, 12, 1));
        tv.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(4), 0, dp(10));
        tv.setLayoutParams(lp);
        tv.setOnClickListener(v -> {
            final EditText et = new EditText(this);
            et.setHint("com.example.app");
            et.setText(this.cfg.getString(ConfigManager.TARGET_PKG, ""));
            new AlertDialog.Builder(this)
                    .setTitle("Target Package")
                    .setView(et)
                    .setPositiveButton("Save", (d, w) -> {
                        String pkg = et.getText().toString().trim();
                        this.cfg.set(ConfigManager.TARGET_PKG, pkg);
                        tv.setText(pkg.isEmpty() ? "ALL SCOPED APPS  (tap to lock target)" : "TARGET: " + pkg);
                        tv.setTextColor(pkg.isEmpty() ? TEXT_MUTED : ACCENT_CYAN);
                        tv.setBackground(makeCard(BG_CARD, pkg.isEmpty() ? BORDER_SUBTLE : ACCENT_CYAN, 12, 1));
                        refreshStatus();
                    })
                    .setNeutralButton("Pick App", (d, w) -> showInstalledAppsPicker(tv))
                    .setNegativeButton("Clear", (d, w) -> {
                        this.cfg.set(ConfigManager.TARGET_PKG, "");
                        tv.setText("ALL SCOPED APPS  (tap to lock target)");
                        tv.setTextColor(TEXT_MUTED);
                        tv.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 12, 1));
                        refreshStatus();
                    })
                    .show();
        });
        root.addView(tv);
    }

    private void showInstalledAppsPicker(TextView targetTv) {
        try {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            List<String> pkgs = new ArrayList<>();
            for (ApplicationInfo ai : apps) {
                if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0 && !ai.packageName.equals(getPackageName())) {
                    pkgs.add(ai.packageName);
                }
            }
            Collections.sort(pkgs);
            String[] items = pkgs.toArray(new String[0]);
            new AlertDialog.Builder(this)
                    .setTitle("Select Target App")
                    .setItems(items, (d, which) -> {
                        String pkg = items[which];
                        this.cfg.set(ConfigManager.TARGET_PKG, pkg);
                        targetTv.setText("TARGET: " + pkg);
                        targetTv.setTextColor(ACCENT_CYAN);
                        targetTv.setBackground(makeCard(BG_CARD, ACCENT_CYAN, 12, 1));
                        refreshStatus();
                    })
                    .show();
        } catch (Throwable t) {
            toast("Unable to list apps: " + t.getMessage());
        }
    }

    private void showDiagnosticsDialog() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);

        LinearLayout titleBar = new LinearLayout(this);
        titleBar.setOrientation(LinearLayout.HORIZONTAL);
        titleBar.setGravity(Gravity.CENTER_VERTICAL);
        titleBar.setPadding(dp(16), dp(12), dp(12), dp(8));

        TextView titleTv = new TextView(this);
        titleTv.setText("Runtime Logs & Diagnostics");
        titleTv.setTextSize(16.0f);
        titleTv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        titleTv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        titleBar.addView(titleTv);

        TextView closeBtn = new TextView(this);
        closeBtn.setText("✕");
        closeBtn.setTextSize(16.0f);
        closeBtn.setTextColor(ACCENT_RED);
        closeBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        closeBtn.setPadding(dp(10), dp(4), dp(6), dp(4));
        titleBar.addView(closeBtn);
        container.addView(titleBar);

        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setText(buildDiagnosticsReport());
        tv.setTextSize(11.5f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setPadding(dp(16), dp(8), dp(16), dp(12));
        sv.addView(tv);
        container.addView(sv);

        AlertDialog dlg = new AlertDialog.Builder(this)
                .setView(container)
                .setPositiveButton("Refresh", null)
                .setNeutralButton("Clear View", (d, w) -> {
                    if (this.cfg != null) {
                        this.cfg.set(ConfigManager.HOOK_EVENTS, "");
                        refreshStatus();
                        toast("Runtime view cleared");
                    }
                })
                .setNegativeButton("Delete Logs", (d, w) -> deleteAllRuntimeLogs())
                .create();
        closeBtn.setOnClickListener(v -> dlg.dismiss());
        dlg.setOnShowListener(di -> dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            tv.setText(buildDiagnosticsReport());
            toast("Logs refreshed");
        }));
        dlg.show();
    }

    private String buildDiagnosticsReport() {
        StringBuilder report = new StringBuilder();
        report.append("=== Self-Check (v").append(ConfigManager.APP_VERSION).append(") ===\n");
        report.append("XposedBridge API: ").append(isXposedInstalled() ? "OK" : "MISSING").append("\n");
        report.append("Module Active: ").append(isModuleActive() ? "YES" : "NO").append("\n");
        report.append("XSharedPrefs Readable: ").append(this.cfg != null && this.cfg.isWorldReadablePrefs() ? "YES" : "NO (using fallback)").append("\n");
        String target = this.cfg != null ? this.cfg.getString(ConfigManager.TARGET_PKG, "") : "";
        report.append("Target Filter: ").append(target.isEmpty() ? "ALL SCOPED APPS" : target).append("\n");
        report.append("Smart Detected-Only: ").append(this.cfg != null && this.cfg.getBool(ConfigManager.SMART_DETECT_ONLY, true) ? "ON" : "OFF").append("\n\n");

        String events = this.cfg != null ? this.cfg.getString(ConfigManager.HOOK_EVENTS, "") : "";
        report.append("=== All Runtime Events ===\n");
        report.append(events.isEmpty() ? "(none recorded yet)\n" : events + "\n");
        report.append("\n=== Full Execution Logcat (CoreSvc / Bypass / LSPosed) ===\n");
        report.append(readHookLogcat());
        return report.toString();
    }

    private void deleteAllRuntimeLogs() {
        if (this.cfg != null) {
            this.cfg.set(ConfigManager.HOOK_EVENTS, "");
            this.cfg.set(ConfigManager.LAST_TARGET, "none");
            this.cfg.set(ConfigManager.HOOK_COUNT, "0");
            this.cfg.set(ConfigManager.HIT_SSL, "0");
            this.cfg.set(ConfigManager.HIT_ROOT, "0");
            this.cfg.set(ConfigManager.HIT_RASP, "0");
            this.cfg.set(ConfigManager.LAST_HOOK_TIME, "--:--:--");
        }
        try {
            Process p = Runtime.getRuntime().exec(new String[]{OfflineAIAssistant.findSuBinary(), "-c", "logcat -c"});
            p.waitFor();
        } catch (Throwable ignored) {
        }
        refreshStatus();
        toast("All runtime logs & counters cleared");
    }

    private void showSavedProfilesDialog() {
        if (this.cfg == null) return;
        List<String> profiles = this.cfg.getSavedProfiles();
        if (profiles.isEmpty()) {
            toast("No saved AI profiles yet — scan an app in AI Bypass Agent first");
            return;
        }
        String[] items = profiles.toArray(new String[0]);
        new AlertDialog.Builder(this)
                .setTitle("Switch Saved AI Profile")
                .setItems(items, (d, which) -> {
                    String pkg = items[which];
                    this.cfg.applySavedProfile(pkg);
                    toast("Switched target & profile to " + pkg);
                    recreate();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showProxyCheckDialog() {
        String result = OfflineAIAssistant.checkProxySetup(this);
        new AlertDialog.Builder(this)
                .setTitle("Burp / mitmproxy Diagnostics")
                .setMessage(result)
                .setPositiveButton("OK", null)
                .show();
    }

    private void showIntegrityCheckDialog() {
        final String target = this.cfg != null ? this.cfg.getString(ConfigManager.TARGET_PKG, "") : "";
        toast("Checking Integrity / TEE...");
        new Thread(() -> {
            String result = OfflineAIAssistant.checkIntegrityEnv(target);
            runOnUiThread(() -> new AlertDialog.Builder(this)
                    .setTitle("Play Integrity & TEE Check")
                    .setMessage(result)
                    .setPositiveButton("Request Root (su)", (d, w) -> {
                        toast("Waiting for su prompt...");
                        new Thread(() -> {
                            String r = OfflineAIAssistant.requestRootAccess();
                            runOnUiThread(() -> {
                                toast(r);
                                if (r.contains("GRANTED")) showIntegrityCheckDialog();
                            });
                        }).start();
                    })
                    .setNeutralButton("Sync TrickyStore", (d, w) -> new Thread(() -> {
                        String res = OfflineAIAssistant.syncTrickyStoreTarget(target);
                        runOnUiThread(() -> toast(res));
                    }).start())
                    .setNegativeButton("Close", null)
                    .show());
        }).start();
    }

    private String readHookLogcat() {
        StringBuilder out = new StringBuilder();
        String su = OfflineAIAssistant.findSuBinary();
        String[] cmds = {
                su + " -c 'logcat -d | grep -iE \"CoreSvc|SSLBypass|RootBypass|RASPBypass|LSPosed|Xposed\"'",
                "logcat -d"
        };
        for (String cmd : cmds) {
            Process p = null;
            try {
                p = Runtime.getRuntime().exec(new String[]{"sh", "-c", cmd});
                BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String line;
                int count = 0;
                while ((line = br.readLine()) != null) {
                    if (line.contains("CoreSvc") || line.contains("SSLBypass") || line.contains("RootBypass")
                            || line.contains("RASPBypass") || line.contains("LSPosed") || line.contains("Xposed")) {
                        out.append(line).append("\n");
                        count++;
                    }
                }
                br.close();
                p.waitFor(2500, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (count > 0) return out.toString();
            } catch (Throwable ignored) {
            } finally {
                if (p != null) {
                    try { p.destroyForcibly(); } catch (Throwable ignored) {}
                }
            }
        }
        return "No matching logcat entries readable from app context.\nRun on PC: adb logcat | grep -E 'CoreSvc|SSLBypass|RootBypass|RASPBypass|LSPosed'";
    }

    private void showError(Throwable t) {
        try {
            TextView tv = new TextView(this);
            tv.setText("Error: " + t.getMessage() + "\n\nThe LSPosed bypass module still works independently.");
            tv.setTextColor(ACCENT_RED);
            tv.setPadding(40, 80, 40, 40);
            tv.setBackgroundColor(BG_DARK);
            setContentView(tv);
        } catch (Throwable ignored) {
        }
    }

    private void forceStopAndLaunchTarget() {
        String pkg = this.cfg != null ? this.cfg.getString(ConfigManager.TARGET_PKG, "") : "";
        if (pkg.isEmpty()) {
            toast("Set a target package first");
            return;
        }
        try {
            Process p = Runtime.getRuntime().exec(new String[]{OfflineAIAssistant.findSuBinary(), "-c", "am force-stop " + pkg});
            p.waitFor();
        } catch (Throwable ignored) {
        }
        try {
            Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(launch);
            } else {
                toast("No launcher activity for " + pkg);
            }
        } catch (Throwable t) {
            toast("Launch error: " + t.getMessage());
        }
    }

    private void checkRootOnStartup() {
        new Thread(() -> OfflineAIAssistant.findSuBinary()).start();
    }

    public void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private boolean isXposedInstalled() {
        try {
            Class.forName("de.robv.android.xposed.XposedBridge");
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    public boolean isModuleActive() {
        return this.cfg != null && this.cfg.getBool(ConfigManager.HOOK_FIRED, false);
    }
}
