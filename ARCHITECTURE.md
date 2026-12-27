# System Core — Architecture

## Overview

**System Core** (`com.android.systemcore`) is an Xposed/LSPosed module and on-device analysis toolkit designed for authorized mobile security testing on rooted Android devices. It separates **configuration & UI** (running in the module's own process) from **runtime hook injection** (running inside target app processes via LSPosed).

```
+-------------------------------------------------------------------+
|                     com.android.systemcore                        |
|                                                                   |
|  +------------------+    +-------------------------------------+  |
|  |   MainActivity   |    |           AI Bypass Agent           |  |
|  |  - App selector  |    |  - AgentActivity (UI)               |  |
|  |  - Module toggles|    |  - AppAnalyzer (APK/DEX scanner)    |  |
|  |  - Hook status   |    |  - ProtectionDetector               |  |
|  +--------+---------+    |  - AgentBrain / AgentKnowledge      |  |
|           |              |  - OfflineAIAssistant               |  |
|           v              +-------------------------------------+  |
|  +------------------+                                             |
|  |  ConfigManager   | <---> SharedPreferences / World-Readable    |
|  +--------+---------+                                             |
|           |                                                       |
|  +--------v---------+                                             |
|  |  ConfigProvider  |  (ContentProvider:                          |
|  |                  |   com.android.systemcore.provider)          |
|  +--------+---------+                                             |
+-----------|-------------------------------------------------------+
            | Cross-process config & live hook telemetry
            v
+-------------------------------------------------------------------+
|                   Target App Process (LSPosed)                    |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  |                        ModuleEntry                          |  |
|  |  - Reads per-app config via ConfigManager / ConfigProvider  |  |
|  |  - Unblocks PixelPropsUtils for Play Store / GMS if needed  |  |
|  |  - Dispatches enabled bypass modules                        |  |
|  +------+--------------------+--------------------+------------+  |
|         |                    |                    |               |
|         v                    v                    v               |
|  +-------------+     +--------------+     +---------------+       |
|  |  SSLBypass  |     |  RootBypass  |     |  RASPBypass   |       |
|  +-------------+     +--------------+     +---------------+       |
|  | - TrustMgr  |     | - StealthVlt |     | - BinderProxy |       |
|  | - OkHttp3   |     | - Os/File/PM |     | - Protectt.ai |       |
|  | - WebView   |     | - Runtime/PB |     | - FreeRASP    |       |
|  | - Conscrypt |     | - RootBeer   |     | - Promon/Arxan|       |
|  | - User CAs  |     | - JailMonkey |     | - LIAPP/PairIP|       |
|  +-------------+     | - ClassHide  |     | - PlayInteg.  |       |
|                      +--------------+     +---------------+       |
|                               |                                   |
|                        +------v------+                            |
|                        |  SafeHook   |                            |
|                        | (guarded    |                            |
|                        |  reflection)|                            |
|                        +-------------+                            |
+-------------------------------------------------------------------+
```

## Components

### 1. Hook Entry & Safety (`hooks/`)
- **`ModuleEntry`**: Implements `IXposedHookLoadPackage`. Loads per-package settings, reports live hook status back to `ConfigProvider`, and coordinates `SSLBypass`, `RootBypass`, and `RASPBypass`. Also unblocks `PixelPropsUtils.onEngineGetCertificateChain` for `com.android.vending` and `com.google.android.gms` when needed for hardware key attestation.
- **`SafeHook`**: Wraps Xposed method hooking with defensive `Throwable` guards and safe return-value defaults (`safeDefault`).

### 2. SSL Pinning Bypass (`ssl/`)
- **`SSLBypass`**: Hooks `TrustManagerImpl`, `X509TrustManager`, `SSLContext`, `HostnameVerifier`, OkHttp3 `CertificatePinner`, Conscrypt, `WebViewClient.onReceivedSslError`, and filters proxy/user CAs from `TrustManagerImpl.getAcceptedIssuers()` where required.

### 3. Root & Environment Bypass (`root/`)
- **`StealthVault`**: Rolling-XOR encoded list of root binaries, paths, packages, properties, and mount indicators.
- **`RootBypass`**: Hooks `java.io.File`, `android.system.Os` syscalls, `PackageManager` package/application queries (including API 33+ overloads), `Runtime.exec` (6 overloads), `ProcessBuilder.start()`, `/proc/mounts` scrubbing, `Build.TAGS`/system properties, `Location` mock-provider flags, `NetworkCapabilities` VPN transport, `RootBeer`, `JailMonkeyModule`, and selective class-hiding (`Class.forName` 3-arg).

### 4. RASP & Integrity Bypass (`rasp/`)
- **`RASPBypass`**:
  - **BinderProxy AIDL Interception**: Hooks `android.os.BinderProxy.transact` to inspect interface descriptors for `ai.protectt.app.security.IIsolatedService`, `IDeviceStateService`, and other non-system `*IIsolatedService*` / `*IRootCheck*` / `*AppSealing*` services.
  - **SDK-Specific Hooks**: Supports Protectt.ai (`SelinuxProbeBridge`, `NativeInteractor`, `VulnerabilityModel`), Talsec FreeRASP (`ThreatListener` callback neutralization), Promon SHIELD, Verimatrix, Arxan/Digital.ai, OneSpan, Zimperium, PairIP, LIAPP/AppSealing/SecShell, FortyTwoLabs, Approov, DexProtector, nProtect/AppGuard, and DataDome.
  - **Play Integrity Dual-Mode**: `RASP_INTEGRITY_PLAYSTORE` and `RASP_INTEGRITY_FALLBACK` allow using the native Play Store service when available with configurable local fallback.
  - **Debugger & Screenshot Flags**: Hooks `Debug.isDebuggerConnected()`, `Debug.waitingForDebugger()`, `Window.setFlags(FLAG_SECURE)`, and stack-trace scrubbing.

### 5. On-Device AI Bypass Agent (`agent/`)
- **`AppAnalyzer`**: Scans installed APKs and split APKs (`classes*.dex`, `AndroidManifest.xml`, native `.so` libraries) on-device.
- **`ProtectionDetector`**: Identifies SSL pinning libraries, root/tamper SDKs, and RASP frameworks present in a target APK.
- **`AgentBrain` / `AgentKnowledge` / `OfflineAIAssistant`**: Recommends per-app toggle profiles offline based on detected protections.
- **`AgentActivity`**: UI for running scans and applying recommended configurations.

### 6. Configuration & IPC (`ConfigManager`, `ConfigProvider`)
- **`ConfigManager`**: Persists per-package toggles (`SSL`, `Root`, `RASP`, `Smart`, `RASP_INTEGRITY_PLAYSTORE`, `RASP_INTEGRITY_FALLBACK`) and live status telemetry.
- **`ConfigProvider`**: Exported `ContentProvider` (`com.android.systemcore.provider`) enabling target processes to read module configuration and report active hook counts.
