package com.android.systemcore.agent;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.ArrayAdapter;
import android.widget.AutoCompleteTextView;
import android.widget.Button;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import com.android.systemcore.ConfigManager;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class AgentActivity extends Activity {
    private static final int BG_DARK = Color.parseColor("#070B12");
    private static final int BG_CARD = Color.parseColor("#0F1623");
    private static final int BORDER_SUBTLE = Color.parseColor("#1E293B");
    private static final int ACCENT_CYAN = Color.parseColor("#38BDF8");
    private static final int ACCENT_EMERALD = Color.parseColor("#34D399");
    private static final int ACCENT_AMBER = Color.parseColor("#FBBF24");

    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean isDestroyedFlag = false;

    private Button analyseBtn;
    private Button applyBtn;
    private Button fridaBtn;
    private Button launchBtn;
    private Button viewerBtn;
    private LinearLayout responseShowerCard;
    private TextView responseShowerText;
    private String lastAiReply = "";
    private LinearLayout chatContainer;
    private ScrollView chatScroll;
    private TextView liveStepBanner;
    private ProgressBar progressBar;
    private AutoCompleteTextView pkgInput;

    private ProtectionDetector.DetectionResult lastDetection;
    private AgentBrain.BypassPlan lastPlan;
    private AppAnalyzer.AppProfile lastProfile;

    private static class AnalysisResult {
        AppAnalyzer.AppProfile profile;
        ProtectionDetector.DetectionResult detection;
        AgentBrain.BypassPlan plan;
        String error;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUI();
        loadAutocompleteAsync();
    }

    @Override
    protected void onDestroy() {
        this.isDestroyedFlag = true;
        this.mainHandler.removeCallbacksAndMessages(null);
        this.executor.shutdownNow();
        super.onDestroy();
    }

    private void buildUI() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG_DARK);

        LinearLayout toolbar = new LinearLayout(this);
        toolbar.setBackgroundColor(Color.parseColor("#0B111C"));
        toolbar.setPadding(dp(14), dp(12), dp(14), dp(12));
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setOrientation(LinearLayout.HORIZONTAL);

        TextView title = new TextView(this);
        title.setText("AI BYPASS AGENT");
        title.setTextSize(15.0f);
        title.setTextColor(ACCENT_CYAN);
        title.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        title.setLetterSpacing(0.06f);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        toolbar.addView(title);

        TextView offlineBadge = new TextView(this);
        offlineBadge.setText("NEURAL OFFLINE • ACTIVE");
        offlineBadge.setTextSize(9.0f);
        offlineBadge.setTextColor(ACCENT_EMERALD);
        offlineBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        offlineBadge.setBackground(makeCard(Color.parseColor("#072219"), ACCENT_EMERALD, 16, 1));
        offlineBadge.setPadding(dp(8), dp(4), dp(8), dp(4));
        toolbar.addView(offlineBadge);

        TextView clearBtn = new TextView(this);
        clearBtn.setText("CLEAR");
        clearBtn.setTextSize(9.5f);
        clearBtn.setTextColor(Color.parseColor("#94A3B8"));
        clearBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        clearBtn.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 12, 1));
        clearBtn.setPadding(dp(8), dp(4), dp(8), dp(4));
        LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(-2, -2);
        cLp.setMargins(dp(8), 0, 0, 0);
        clearBtn.setLayoutParams(cLp);
        clearBtn.setOnClickListener(v -> resetChat());
        toolbar.addView(clearBtn);
        root.addView(toolbar);

        // Live Progress Banner + Horizontal ProgressBar
        this.liveStepBanner = new TextView(this);
        this.liveStepBanner.setVisibility(View.GONE);
        this.liveStepBanner.setTextSize(11.0f);
        this.liveStepBanner.setTextColor(ACCENT_CYAN);
        this.liveStepBanner.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        this.liveStepBanner.setBackgroundColor(Color.parseColor("#0D2235"));
        this.liveStepBanner.setPadding(dp(14), dp(8), dp(14), dp(8));
        root.addView(this.liveStepBanner);

        this.progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        this.progressBar.setIndeterminate(true);
        this.progressBar.setVisibility(View.GONE);
        this.progressBar.setLayoutParams(new LinearLayout.LayoutParams(-1, dp(6)));
        root.addView(this.progressBar);

        this.chatScroll = new ScrollView(this);
        this.chatScroll.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, 1.0f));
        this.chatScroll.setBackgroundColor(BG_DARK);
        this.chatContainer = new LinearLayout(this);
        this.chatContainer.setOrientation(LinearLayout.VERTICAL);
        this.chatContainer.setPadding(dp(12), dp(12), dp(12), dp(12));
        this.chatScroll.addView(this.chatContainer);
        root.addView(this.chatScroll);

        // Sticky AI Response Shower Card (always visible above input when AI replies)
        this.responseShowerCard = new LinearLayout(this);
        this.responseShowerCard.setOrientation(LinearLayout.VERTICAL);
        this.responseShowerCard.setBackground(makeCard(Color.parseColor("#0D2235"), ACCENT_CYAN, 12, 1));
        this.responseShowerCard.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams rsLp = new LinearLayout.LayoutParams(-1, -2);
        rsLp.setMargins(dp(10), dp(4), dp(10), dp(4));
        this.responseShowerCard.setLayoutParams(rsLp);
        this.responseShowerCard.setVisibility(View.GONE);

        LinearLayout rsHeader = new LinearLayout(this);
        rsHeader.setOrientation(LinearLayout.HORIZONTAL);
        rsHeader.setGravity(Gravity.CENTER_VERTICAL);
        TextView rsTitle = new TextView(this);
        rsTitle.setText("AI RESPONSE SHOWER");
        rsTitle.setTextSize(10.0f);
        rsTitle.setTextColor(ACCENT_CYAN);
        rsTitle.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rsTitle.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        rsHeader.addView(rsTitle);

        TextView rsClose = new TextView(this);
        rsClose.setText("✕");
        rsClose.setTextSize(13.0f);
        rsClose.setTextColor(Color.parseColor("#F87171"));
        rsClose.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        rsClose.setPadding(dp(8), dp(2), dp(4), dp(2));
        rsClose.setOnClickListener(v -> this.responseShowerCard.setVisibility(View.GONE));
        rsHeader.addView(rsClose);
        this.responseShowerCard.addView(rsHeader);

        ScrollView rsScroll = new ScrollView(this);
        rsScroll.setLayoutParams(new LinearLayout.LayoutParams(-1, dp(130)));
        this.responseShowerText = new TextView(this);
        this.responseShowerText.setTextSize(11.5f);
        this.responseShowerText.setTextColor(Color.parseColor("#F1F5F9"));
        this.responseShowerText.setTypeface(Typeface.MONOSPACE);
        this.responseShowerText.setPadding(0, dp(4), 0, 0);
        rsScroll.addView(this.responseShowerText);
        this.responseShowerCard.addView(rsScroll);
        root.addView(this.responseShowerCard);

        LinearLayout inputArea = new LinearLayout(this);
        inputArea.setOrientation(LinearLayout.VERTICAL);
        inputArea.setBackgroundColor(Color.parseColor("#0B111C"));
        inputArea.setPadding(dp(12), dp(8), dp(12), dp(14));

        HorizontalScrollView chipScroll = new HorizontalScrollView(this);
        chipScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout chipRow = new LinearLayout(this);
        chipRow.setOrientation(LinearLayout.HORIZONTAL);
        chipRow.setPadding(0, 0, 0, dp(8));
        addChip(chipRow, "Why no traffic?", () -> askAI("why is traffic not showing?"));
        addChip(chipRow, "App crashes", () -> askAI("app crashes on launch"));
        addChip(chipRow, "Flutter / Native", () -> askAI("flutter pinning"));
        addChip(chipRow, "Root detected", () -> askAI("root detected"));
        addChip(chipRow, "Health Check", () -> askAI("status"));
        chipScroll.addView(chipRow);
        inputArea.addView(chipScroll);

        TextView inputLabel = new TextView(this);
        inputLabel.setText("PACKAGE NAME OR TROUBLESHOOTING QUESTION");
        inputLabel.setTextSize(9.5f);
        inputLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        inputLabel.setTextColor(Color.parseColor("#64748B"));
        inputArea.addView(inputLabel);

        this.pkgInput = new AutoCompleteTextView(this);
        this.pkgInput.setHint("com.example.app  or  'why is traffic not showing?'");
        this.pkgInput.setTextColor(Color.parseColor("#F1F5F9"));
        this.pkgInput.setHintTextColor(Color.parseColor("#475569"));
        this.pkgInput.setTextSize(12.5f);
        this.pkgInput.setTypeface(Typeface.MONOSPACE);
        this.pkgInput.setBackground(makeCard(BG_DARK, BORDER_SUBTLE, 10, 1));
        this.pkgInput.setPadding(dp(12), dp(10), dp(12), dp(10));
        this.pkgInput.setThreshold(2);
        LinearLayout.LayoutParams etLp = new LinearLayout.LayoutParams(-1, -2);
        etLp.setMargins(0, dp(4), 0, dp(8));
        this.pkgInput.setLayoutParams(etLp);
        inputArea.addView(this.pkgInput);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        this.analyseBtn = makeBtn("ANALYSE / ASK", "#0D2235", "#38BDF8");
        this.analyseBtn.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        this.analyseBtn.setOnClickListener(v -> handleSubmit());
        btnRow.addView(this.analyseBtn);

        View spacer = new View(this);
        spacer.setLayoutParams(new LinearLayout.LayoutParams(dp(8), -2));
        btnRow.addView(spacer);

        this.applyBtn = makeBtn("APPLY PROFILE", "#072219", "#34D399");
        this.applyBtn.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        this.applyBtn.setEnabled(false);
        this.applyBtn.setAlpha(0.4f);
        this.applyBtn.setOnClickListener(v -> applyPlan());
        btnRow.addView(this.applyBtn);
        inputArea.addView(btnRow);

        LinearLayout btnRow2 = new LinearLayout(this);
        btnRow2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r2Lp = new LinearLayout.LayoutParams(-1, -2);
        r2Lp.setMargins(0, dp(8), 0, 0);
        btnRow2.setLayoutParams(r2Lp);

        this.fridaBtn = makeBtn("GENERATE FRIDA .JS", "#241B05", "#FBBF24");
        this.fridaBtn.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        this.fridaBtn.setVisibility(View.GONE);
        this.fridaBtn.setOnClickListener(v -> showFridaScriptDialog());
        btnRow2.addView(this.fridaBtn);

        View spacer2 = new View(this);
        spacer2.setLayoutParams(new LinearLayout.LayoutParams(dp(8), -2));
        btnRow2.addView(spacer2);

        this.launchBtn = makeBtn("FORCE-STOP & LAUNCH", "#131C2E", "#F1F5F9");
        this.launchBtn.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1.0f));
        this.launchBtn.setVisibility(View.GONE);
        this.launchBtn.setOnClickListener(v -> forceStopAndLaunch());
        btnRow2.addView(this.launchBtn);

        inputArea.addView(btnRow2);

        this.viewerBtn = makeBtn("AI FEATURES & REPLY VIEWER", "#0F1623", "#38BDF8");
        LinearLayout.LayoutParams vLp = new LinearLayout.LayoutParams(-1, -2);
        vLp.setMargins(0, dp(8), 0, 0);
        this.viewerBtn.setLayoutParams(vLp);
        this.viewerBtn.setOnClickListener(v -> showFeaturesAndReplyViewer());
        inputArea.addView(this.viewerBtn);

        root.addView(inputArea);
        setContentView(root);

        showWelcomeMessage();
    }

    private void showWelcomeMessage() {
        agentSay("Neural Offline AI is active 100% locally.\n\n• Enter a package name (e.g. com.example.app) and tap ANALYSE / ASK to scan its real APK, DEX classes, and .so libraries.\n• Or type any troubleshooting question / tap a chip below.", "#E2E8F0");
    }

    private void resetChat() {
        if (this.chatContainer != null) {
            this.chatContainer.removeAllViews();
        }
        this.lastPlan = null;
        this.lastDetection = null;
        this.lastProfile = null;
        this.applyBtn.setEnabled(false);
        this.applyBtn.setAlpha(0.4f);
        this.fridaBtn.setVisibility(View.GONE);
        this.launchBtn.setVisibility(View.GONE);
        showWelcomeMessage();
    }

    private void handleSubmit() {
        if (this.chatContainer == null) return;
        String input = this.pkgInput.getText().toString().trim();
        if (input.isEmpty()) {
            Toast.makeText(this, "Enter a package name or question", Toast.LENGTH_SHORT).show();
            return;
        }
        boolean looksLikePackage = !input.contains(" ") && !input.contains("?") && input.contains(".");
        if (!looksLikePackage) {
            this.pkgInput.setText("");
            askAI(input);
            return;
        }
        startAnalysis(input);
    }

    private void askAI(String question) {
        hideKeyboard();
        userSay(question);
        setProgressBanner("Analyzing config & recent logs...", true);
        this.executor.execute(() -> {
            String answer;
            try {
                answer = OfflineAIAssistant.diagnose(getApplicationContext(), question, this.lastProfile, this.lastDetection);
            } catch (Throwable t) {
                answer = "AI diagnosis error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName());
            }
            final String finalAnswer = answer;
            this.mainHandler.post(() -> {
                if (this.isDestroyedFlag || isFinishing()) return;
                setProgressBanner(null, false);
                this.lastAiReply = finalAnswer;
                if (this.responseShowerText != null && this.responseShowerCard != null) {
                    this.responseShowerText.setText(finalAnswer);
                    this.responseShowerCard.setVisibility(View.VISIBLE);
                }
                agentSay(finalAnswer, "#E2E8F0");
            });
        });
    }

    private void hideKeyboard() {
        try {
            InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null && this.pkgInput != null) {
                imm.hideSoftInputFromWindow(this.pkgInput.getWindowToken(), 0);
            }
        } catch (Throwable ignored) {
        }
    }

    private void showFeaturesAndReplyViewer() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== LATEST AI REPLY ===\n");
        sb.append(this.lastAiReply.isEmpty() ? "(No AI reply yet — tap any option below or ask a question)" : this.lastAiReply);
        sb.append("\n\n=== ALL OFFLINE AI FEATURES ===\n");
        sb.append("1. Real APK + Split-APK Scanner (DEX classes, .so libs)\n");
        sb.append("2. Obfuscated Behavioral String Detector\n");
        sb.append("3. Manifest & network_security_config.xml Inspector\n");
        sb.append("4. 30+ RASP / SSL / Root Signature Engine\n");
        sb.append("5. Detected-Only Profile Builder (zero hook overlap)\n");
        sb.append("6. Frida Native .js Script Generator + Server Launcher\n");
        sb.append("7. X.509 Attestation & User CA Diagnostics\n");
        sb.append("8. Exportable Pentest Scan Report (.txt)\n");

        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setText(sb.toString());
        tv.setTextSize(11.5f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setPadding(dp(16), dp(12), dp(16), dp(12));
        sv.addView(tv);

        new AlertDialog.Builder(this)
                .setTitle("Neural Offline AI • Features & Reply")
                .setView(sv)
                .setPositiveButton("Ask AI Menu", (d, w) -> showQuickAskMenu())
                .setNeutralButton("Copy Reply", (d, w) -> {
                    if (!this.lastAiReply.isEmpty()) {
                        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                        if (cm != null) {
                            cm.setPrimaryClip(ClipData.newPlainText("ai_reply", this.lastAiReply));
                            Toast.makeText(this, "AI reply copied", Toast.LENGTH_SHORT).show();
                        }
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void showQuickAskMenu() {
        String[] topics = {
                "Why is traffic not showing?",
                "App crashes on launch",
                "Flutter / Native pinning",
                "Root detected",
                "X.509 Attestation & Invalid Cert",
                "System Health Check"
        };
        String[] queries = {
                "why is traffic not showing?",
                "app crashes on launch",
                "flutter pinning",
                "root detected",
                "x509 attestation certificate",
                "status"
        };
        new AlertDialog.Builder(this)
                .setTitle("Select AI Diagnostic")
                .setItems(topics, (d, which) -> askAI(queries[which]))
                .show();
    }

    private void startAnalysis(final String pkg) {
        try {
            getPackageManager().getPackageInfo(pkg, 0);
        } catch (PackageManager.NameNotFoundException e) {
            agentError("App not found: " + pkg + "\nMake sure it is installed on this device.");
            return;
        }

        this.applyBtn.setEnabled(false);
        this.applyBtn.setAlpha(0.4f);
        this.fridaBtn.setVisibility(View.GONE);
        this.launchBtn.setVisibility(View.GONE);
        this.lastPlan = null;
        this.analyseBtn.setEnabled(false);

        userSay("Analyse " + pkg);
        agentSay("Starting real APK scan for " + pkg + "...", "#94A3B8");
        setProgressBanner("Initializing APK scanner...", true);

        this.executor.execute(() -> {
            AnalysisResult res = new AnalysisResult();
            try {
                AppAnalyzer analyzer = new AppAnalyzer(getApplicationContext());
                res.profile = analyzer.analyse(pkg, step ->
                        this.mainHandler.post(() -> {
                            if (!this.isDestroyedFlag && !isFinishing()) {
                                setProgressBanner(step, true);
                            }
                        }));

                this.mainHandler.post(() -> {
                    if (!this.isDestroyedFlag && !isFinishing()) {
                        setProgressBanner("Matching protection signatures...", true);
                    }
                });
                ProtectionDetector detector = new ProtectionDetector();
                res.detection = detector.detect(res.profile);

                this.mainHandler.post(() -> {
                    if (!this.isDestroyedFlag && !isFinishing()) {
                        setProgressBanner("Building detected-only bypass plan...", true);
                    }
                });
                AgentBrain brain = new AgentBrain(getApplicationContext());
                res.plan = brain.buildPlan(res.profile, res.detection);
            } catch (Throwable t) {
                res.error = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
            }

            this.mainHandler.post(() -> {
                if (this.isDestroyedFlag || isFinishing()) return;
                setProgressBanner(null, false);
                this.analyseBtn.setEnabled(true);
                if (res.error != null || res.plan == null) {
                    agentError("Analysis failed: " + (res.error != null ? res.error : "unknown error"));
                    return;
                }
                this.lastProfile = res.profile;
                this.lastDetection = res.detection;
                this.lastPlan = res.plan;
                showResults();
            });
        });
    }

    private void setProgressBanner(String text, boolean visible) {
        if (this.liveStepBanner == null || this.progressBar == null) return;
        if (visible && text != null) {
            this.liveStepBanner.setText("⟳  " + text);
            this.liveStepBanner.setVisibility(View.VISIBLE);
            this.progressBar.setVisibility(View.VISIBLE);
        } else {
            this.liveStepBanner.setVisibility(View.GONE);
            this.progressBar.setVisibility(View.GONE);
        }
    }

    public void showResults() {
        appendSection("APP PROFILE (REAL APK SCAN)", "#38BDF8");
        appendLine("Name:      " + this.lastProfile.appLabel);
        appendLine("Package:   " + this.lastProfile.packageName);
        appendLine("Version:   " + this.lastProfile.versionName);
        appendLine("APK path:  " + (this.lastProfile.apkPath.isEmpty() ? "N/A" : this.lastProfile.apkPath));
        appendLine("Size/DEX:  " + this.lastProfile.apkSizeMb + " MB  |  " + this.lastProfile.dexCount + " DEX" + (this.lastProfile.hasSplits ? " + splits" : ""));
        appendLine("Scanned:   " + this.lastProfile.classHints.size() + " classes, " + this.lastProfile.behaviorHints.size() + " strings, " + this.lastProfile.nativeLibs.size() + " .so libs");
        if (!this.lastProfile.nativeLibs.isEmpty()) {
            appendLine("Libs:      " + TextUtils.join(", ", this.lastProfile.nativeLibs.subList(0, Math.min(4, this.lastProfile.nativeLibs.size()))));
        }

        appendSection("PROTECTION ANALYSIS", "#FBBF24");
        appendLine("App type:   " + this.lastDetection.appType);
        String riskCol = riskColor(this.lastDetection.riskLabel);
        appendColorLine(String.format(Locale.US, "Risk score: %.1f/10 (%s)", this.lastDetection.overallRisk, this.lastDetection.riskLabel), riskCol);

        if (this.lastDetection.detections.isEmpty()) {
            appendLine("No known protections detected (baseline hooks selected).");
        } else {
            for (ProtectionDetector.Detection d : this.lastDetection.detections) {
                if (d.confidence >= 0.15f || !d.evidence.isEmpty()) {
                    String bar = confidenceBar(d.confidence);
                    String col = d.confidence >= 0.7f ? "#F87171" : d.confidence >= 0.4f ? "#FBBF24" : "#E2E8F0";
                    appendColorLine(String.format(Locale.US, "  %s %s [%s] (%.0f%%)", bar, d.signature.displayName, d.signature.strength, d.confidence * 100.0f), col);
                    if (!d.evidence.isEmpty()) {
                        appendLine("       Evidence: " + TextUtils.join(", ", d.evidence));
                    }
                }
            }
        }

        appendSection("DETECTED-ONLY PLAN", "#34D399");
        int enabledCount = 0;
        for (AgentBrain.Action action : this.lastPlan.actions) {
            if (action.value) {
                enabledCount++;
                appendLine("+ " + action.reason);
            }
        }

        if (!this.lastPlan.warnings.isEmpty()) {
            appendSection("WARNINGS", "#FBBF24");
            for (String w : this.lastPlan.warnings) {
                appendColorLine(w, "#FBBF24");
            }
        }

        appendAnalysedReportCard();

        agentSay("Analysis complete (" + enabledCount + " modules selected). Tap APPLY PROFILE to save & activate for " + this.lastProfile.packageName + ".", "#34D399");
        this.applyBtn.setEnabled(true);
        this.applyBtn.setAlpha(1.0f);
        if (OfflineAIAssistant.needsNativeFrida(this.lastProfile)) {
            this.fridaBtn.setVisibility(View.VISIBLE);
        }
        this.launchBtn.setVisibility(View.VISIBLE);
        scrollToBottom();
    }

    private void appendAnalysedReportCard() {
        appendSection("WHAT WAS ANALYSED (SCAN REPORT)", "#38BDF8");
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 12, 1));
        int p = dp(12);
        card.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(dp(4), dp(4), dp(4), dp(8));
        card.setLayoutParams(lp);

        StringBuilder sb = new StringBuilder();
        sb.append("• APK: ").append(this.lastProfile.apkPath.isEmpty() ? "N/A" : this.lastProfile.apkPath).append("\n");
        sb.append("• DEX Files: ").append(this.lastProfile.dexCount)
          .append(this.lastProfile.hasSplits ? " (incl. split APKs)" : "").append("\n");
        sb.append("• Classes Inspected: ").append(this.lastProfile.classHints.size()).append("\n");
        sb.append("• Behavior Strings Matched: ").append(this.lastProfile.behaviorHints.size());
        if (!this.lastProfile.behaviorHints.isEmpty()) {
            sb.append(" → ").append(TextUtils.join(", ", this.lastProfile.behaviorHints));
        }
        sb.append("\n• Native (.so) Libs (").append(this.lastProfile.nativeLibs.size()).append("): ");
        if (this.lastProfile.nativeLibs.isEmpty()) {
            sb.append("none");
        } else {
            sb.append(TextUtils.join(", ", this.lastProfile.nativeLibs));
        }
        if (!this.lastProfile.manifestFindings.isEmpty()) {
            sb.append("\n• Manifest / NSC XML:\n");
            for (String mf : this.lastProfile.manifestFindings) {
                sb.append("  - ").append(mf).append("\n");
            }
        }
        if (this.lastDetection != null && !this.lastDetection.agentLog.isEmpty()) {
            sb.append("\n\nSignature Engine Log:\n");
            for (String line : this.lastDetection.agentLog) {
                sb.append("  ").append(line).append("\n");
            }
        }

        final String reportText = sb.toString().trim();
        TextView tv = new TextView(this);
        tv.setText(reportText);
        tv.setTextSize(11.0f);
        tv.setTextColor(Color.parseColor("#CBD5E1"));
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setLineSpacing(dp(2), 1.0f);
        card.addView(tv);

        LinearLayout btnRowCard = new LinearLayout(this);
        btnRowCard.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(-1, -2);
        bLp.setMargins(0, dp(10), 0, 0);
        btnRowCard.setLayoutParams(bLp);

        TextView copyBtn = new TextView(this);
        copyBtn.setText("COPY REPORT");
        copyBtn.setTextSize(10.5f);
        copyBtn.setTextColor(ACCENT_CYAN);
        copyBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        copyBtn.setGravity(Gravity.CENTER);
        copyBtn.setBackground(makeCard(Color.parseColor("#0D2235"), ACCENT_CYAN, 10, 1));
        copyBtn.setPadding(dp(10), dp(8), dp(10), dp(8));
        LinearLayout.LayoutParams c1Lp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        c1Lp.setMargins(0, 0, dp(6), 0);
        copyBtn.setLayoutParams(c1Lp);
        copyBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("systemcore_scan_report", reportText));
                Toast.makeText(this, "Scan report copied to clipboard", Toast.LENGTH_SHORT).show();
            }
        });
        btnRowCard.addView(copyBtn);

        TextView exportBtn = new TextView(this);
        exportBtn.setText("EXPORT .TXT");
        exportBtn.setTextSize(10.5f);
        exportBtn.setTextColor(ACCENT_EMERALD);
        exportBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        exportBtn.setGravity(Gravity.CENTER);
        exportBtn.setBackground(makeCard(Color.parseColor("#072219"), ACCENT_EMERALD, 10, 1));
        exportBtn.setPadding(dp(10), dp(8), dp(10), dp(8));
        LinearLayout.LayoutParams e1Lp = new LinearLayout.LayoutParams(0, -2, 1.0f);
        e1Lp.setMargins(dp(6), 0, 0, 0);
        exportBtn.setLayoutParams(e1Lp);
        exportBtn.setOnClickListener(v -> exportReportToFile(reportText));
        btnRowCard.addView(exportBtn);

        card.addView(btnRowCard);
        this.chatContainer.addView(card);
    }

    private void exportReportToFile(String reportText) {
        String pkg = this.lastProfile != null ? this.lastProfile.packageName : "unknown";
        String fileName = "systemcore_" + pkg + "_report.txt";
        java.io.File outFile = new java.io.File("/sdcard/Download", fileName);
        try {
            try (java.io.FileWriter fw = new java.io.FileWriter(outFile)) {
                fw.write(reportText);
            }
            Toast.makeText(this, "Saved: " + outFile.getAbsolutePath(), Toast.LENGTH_LONG).show();
        } catch (Throwable t) {
            try {
                java.io.File fallback = new java.io.File(getExternalFilesDir(null), fileName);
                try (java.io.FileWriter fw = new java.io.FileWriter(fallback)) {
                    fw.write(reportText);
                }
                Toast.makeText(this, "Saved: " + fallback.getAbsolutePath(), Toast.LENGTH_LONG).show();
            } catch (Throwable t2) {
                Toast.makeText(this, "Export failed: " + t2.getMessage(), Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void applyPlan() {
        if (this.lastPlan == null || this.lastProfile == null) return;
        AgentBrain brain = new AgentBrain(this);
        brain.applyPlan(this.lastPlan, this.lastProfile.packageName);

        ConfigManager cfg = new ConfigManager(this);
        boolean savedOk = cfg.hasPackageProfile(this.lastProfile.packageName);
        boolean worldReadable = cfg.isWorldReadablePrefs();

        LinearLayout confirmCard = new LinearLayout(this);
        confirmCard.setOrientation(LinearLayout.VERTICAL);
        confirmCard.setBackground(makeCard(Color.parseColor("#072219"), ACCENT_EMERALD, 12, 1));
        int p = dp(12);
        confirmCard.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(8), 0, dp(8));
        confirmCard.setLayoutParams(lp);

        TextView head = new TextView(this);
        head.setText(savedOk ? "✓ PROFILE APPLIED & SAVED" : "⚠ PROFILE APPLIED (CHECK PERMISSIONS)");
        head.setTextSize(12.5f);
        head.setTextColor(savedOk ? ACCENT_EMERALD : ACCENT_AMBER);
        head.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        confirmCard.addView(head);

        TextView body = new TextView(this);
        body.setText("Target: " + this.lastProfile.packageName
                + "\nBridge: " + (worldReadable ? "XSharedPreferences (World-Readable)" : "File Fallback")
                + "\nMode: Smart Detected-Only + Lazy Hooks\n\nTap FORCE-STOP & LAUNCH below to run now.");
        body.setTextSize(11.5f);
        body.setTextColor(Color.parseColor("#E2E8F0"));
        body.setTypeface(Typeface.MONOSPACE);
        body.setPadding(0, dp(6), 0, 0);
        confirmCard.addView(body);
        this.chatContainer.addView(confirmCard);

        this.applyBtn.setEnabled(false);
        this.applyBtn.setAlpha(0.4f);
        this.launchBtn.setVisibility(View.VISIBLE);
        Toast.makeText(this, "✓ Profile applied for " + this.lastProfile.packageName, Toast.LENGTH_LONG).show();
        scrollToBottom();
    }

    private void showFridaScriptDialog() {
        String fridaStatus = OfflineAIAssistant.checkFridaServer();
        String script = "// Frida Server Status: " + fridaStatus + "\n\n"
                + OfflineAIAssistant.generateFridaScript(this.lastProfile, this.lastDetection);
        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setText(script);
        tv.setTextSize(11.0f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setPadding(dp(16), dp(12), dp(16), dp(12));
        sv.addView(tv);

        new AlertDialog.Builder(this)
                .setTitle("Frida Native Bypass (.js)")
                .setView(sv)
                .setPositiveButton("Copy Script", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("frida_bypass", script));
                        Toast.makeText(this, "Frida script copied to clipboard", Toast.LENGTH_SHORT).show();
                    }
                })
                .setNeutralButton("Start frida-server", (d, w) -> {
                    this.executor.execute(() -> {
                        String res = OfflineAIAssistant.startFridaServer();
                        this.mainHandler.post(() -> Toast.makeText(this, res, Toast.LENGTH_LONG).show());
                    });
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void forceStopAndLaunch() {
        if (this.lastProfile == null || this.lastProfile.packageName.isEmpty()) return;
        String pkg = this.lastProfile.packageName;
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
                Toast.makeText(this, "No launcher activity found for " + pkg, Toast.LENGTH_SHORT).show();
            }
        } catch (Throwable t) {
            Toast.makeText(this, "Launch error: " + t.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private void addChip(LinearLayout row, String label, Runnable onClick) {
        TextView chip = new TextView(this);
        chip.setText(label);
        chip.setTextSize(10.5f);
        chip.setTextColor(ACCENT_CYAN);
        chip.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        chip.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 16, 1));
        chip.setPadding(dp(10), dp(6), dp(10), dp(6));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.setMargins(0, 0, dp(6), 0);
        chip.setLayoutParams(lp);
        chip.setClickable(true);
        chip.setFocusable(true);
        chip.setOnClickListener(v -> onClick.run());
        row.addView(chip);
    }

    public void agentSay(String msg, String color) {
        if (this.chatContainer == null) return;
        LinearLayout bubble = new LinearLayout(this);
        bubble.setOrientation(LinearLayout.VERTICAL);
        bubble.setBackground(makeCard(BG_CARD, BORDER_SUBTLE, 12, 1));
        int p = dp(12);
        bubble.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(4), dp(24), dp(6));
        bubble.setLayoutParams(lp);
        TextView agentLabel = new TextView(this);
        agentLabel.setText("SYS.CORE AI");
        agentLabel.setTextSize(9.5f);
        agentLabel.setTextColor(ACCENT_CYAN);
        agentLabel.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        bubble.addView(agentLabel);
        TextView tv = new TextView(this);
        tv.setText(msg);
        tv.setTextSize(12.5f);
        tv.setTextColor(Color.parseColor(color));
        tv.setLineSpacing(dp(2), 1.0f);
        tv.setPadding(0, dp(4), 0, 0);
        bubble.addView(tv);
        this.chatContainer.addView(bubble);
        scrollToBottom();
    }

    private void agentError(String msg) {
        agentSay("Error: " + msg, "#F87171");
    }

    private void userSay(String msg) {
        LinearLayout bubble = new LinearLayout(this);
        bubble.setOrientation(LinearLayout.VERTICAL);
        bubble.setBackground(makeCard(Color.parseColor("#0D2235"), ACCENT_CYAN, 12, 1));
        int p = dp(12);
        bubble.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(dp(40), dp(4), 0, dp(6));
        bubble.setLayoutParams(lp);
        TextView tv = new TextView(this);
        tv.setText("YOU  //  " + msg);
        tv.setTextSize(12.5f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextColor(Color.parseColor("#F1F5F9"));
        bubble.addView(tv);
        this.chatContainer.addView(bubble);
        scrollToBottom();
    }

    private void appendSection(String title, String color) {
        TextView tv = new TextView(this);
        tv.setText("\n" + title);
        tv.setTextSize(12.0f);
        tv.setTextColor(Color.parseColor(color));
        tv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tv.setLetterSpacing(0.08f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(dp(6), 0, 0, dp(2));
        tv.setLayoutParams(lp);
        this.chatContainer.addView(tv);
    }

    private void appendLine(String line) {
        appendColorLine(line, "#CBD5E1");
    }

    private void appendColorLine(String line, String color) {
        TextView tv = new TextView(this);
        tv.setText(line);
        tv.setTextSize(11.5f);
        tv.setTextColor(Color.parseColor(color));
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setLineSpacing(dp(2), 1.0f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(dp(8), 0, dp(8), 0);
        tv.setLayoutParams(lp);
        this.chatContainer.addView(tv);
    }

    private GradientDrawable makeCard(int bgColor, int strokeColor, int radiusDp, int strokeDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(bgColor);
        gd.setCornerRadius(dp(radiusDp));
        gd.setStroke(dp(strokeDp), strokeColor);
        return gd;
    }

    private Button makeBtn(String label, String bgHex, String textHex) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setTextColor(Color.parseColor(textHex));
        btn.setBackground(makeCard(Color.parseColor(bgHex), Color.parseColor(textHex), 12, 1));
        btn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        btn.setTextSize(11.5f);
        btn.setPadding(dp(8), dp(10), dp(8), dp(10));
        return btn;
    }

    private void loadAutocompleteAsync() {
        this.executor.execute(() -> {
            try {
                List<ApplicationInfo> apps = getPackageManager().getInstalledApplications(0);
                List<String> pkgs = new ArrayList<>();
                for (ApplicationInfo ai : apps) {
                    if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0 && !ai.packageName.equals(getPackageName())) {
                        pkgs.add(ai.packageName);
                    }
                }
                Collections.sort(pkgs);
                this.mainHandler.post(() -> {
                    if (!this.isDestroyedFlag && !isFinishing() && this.pkgInput != null) {
                        this.pkgInput.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_dropdown_item_1line, pkgs));
                    }
                });
            } catch (Throwable ignored) {
            }
        });
    }

    private String confidenceBar(float conf) {
        int filled = Math.round(5.0f * conf);
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < 5; i++) {
            sb.append(i < filled ? "■" : "·");
        }
        sb.append("]");
        return sb.toString();
    }

    private String riskColor(String label) {
        switch (label) {
            case "EXTREME": return "#F87171";
            case "HIGH": return "#FB923C";
            case "MEDIUM": return "#FBBF24";
            case "LOW": return "#FDE047";
            default: return "#34D399";
        }
    }

    private void scrollToBottom() {
        if (this.chatScroll != null) {
            this.chatScroll.postDelayed(() -> {
                if (!this.isDestroyedFlag && this.chatScroll != null) {
                    this.chatScroll.fullScroll(View.FOCUS_DOWN);
                }
            }, 80L);
        }
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
