# System Core (`com.android.systemcore`)

An Android **Xposed-compatible** security testing module (**LSPosed**, **Vector**, **EdXposed**, **LSPatch**, and similar frameworks) featuring an **on-device AI Bypass Agent** (offline APK/DEX protection scanner and smart profile recommender) alongside configurable **SSL Pinning**, **Root/Environment**, and **RASP** bypass engines.

> **Intended Use**: Designed strictly for authorized mobile application security testing, penetration testing with permission, and good-faith research on your own test devices. See [SECURITY.md](SECURITY.md) and [TERMS_OF_USE.md](TERMS_OF_USE.md) for the security policy and responsible use terms.

---

## Features

- **Per-App Toggle Control**: Independently enable/disable **SSL**, **Root**, **RASP**, and **Smart** hooks per target package from `MainActivity`.
- **SSL Pinning Bypass (`SSLBypass`)**:
  - Java/Android `TrustManagerImpl`, `SSLContext`, `HostnameVerifier`, Conscrypt, OkHttp3 `CertificatePinner`, `WebViewClient`, and `getAcceptedIssuers()` CA filtering.
- **Root & Environment Bypass (`RootBypass`)**:
  - Rolling-XOR obfuscated indicators (`StealthVault`).
  - Hooks `File`, `Os` syscalls, `PackageManager` (including API 33+ `PackageInfoFlags`/`ApplicationInfoFlags`), `Runtime.exec` & `ProcessBuilder`, `/proc/mounts` scrubbing, `Build` & system properties, `RootBeer`, `JailMonkeyModule`, mock location, and VPN transport checks.
- **RASP & Integrity Bypass (`RASPBypass`)**:
  - **BinderProxy AIDL Interception**: R8-independent `BinderProxy.transact` hook for isolated-process root and integrity services.
  - **Runtime RASP Protection Hooks**: Neutralizes anti-tamper, anti-hooking, and integrity callbacks across commercial and custom RASP protections.
  - **Dual-Mode Play Integrity**: Configurable **Play Store first** (`RASP_INTEGRITY_PLAYSTORE`) and **Local Fallback** (`RASP_INTEGRITY_FALLBACK`) switches.
  - **Anti-Debug & Secure Window**: Bypasses `Debug.isDebuggerConnected()`, `FLAG_SECURE`, and scrubs Xposed/LSPosed frames from stack traces.
- **On-Device AI Bypass Agent (`AgentActivity`)**:
  - **Offline APK & Split-APK Scanner (`AppAnalyzer`)**: Inspects `base.apk` and split APKs (`classes*.dex`, `AndroidManifest.xml`, and native `.so` libraries) directly on-device with no cloud upload.
  - **Protection Fingerprinting (`ProtectionDetector`)**: Automatically identifies SSL pinning libraries, root/tamper detectors, and RASP SDKs embedded in the target app.
  - **Smart Bypass Recommendation (`AgentBrain`, `AgentKnowledge`, `OfflineAIAssistant`)**: Maps detected protections to tailored per-app bypass profiles (**SSL**, **Root**, **RASP**, **Smart**, and Play Integrity modes) and applies them in one tap.

---

## Requirements

### Device Requirements
- Rooted Android device (Android 5.0+ / API 21+, tested on Android 14 / API 34) — or non-root via **LSPatch**.
- **Magisk** (Zygisk), **KernelSU**, or **APatch**.
- **LSPosed**, **Vector** (LSPosed fork), **EdXposed**, **LSPatch**, or any Xposed API 93+ compatible framework.
- *(Optional for Play Integrity)* **PlayIntegrityFix** + **TrickyStore** with valid keybox, and target app **excluded** from DenyList/Zygisk hide lists when hooking via LSPosed/Vector.

### Build Requirements (macOS / Linux)
- **JDK 11+** (e.g., Android Studio JBR or OpenJDK 11+).
- **Android SDK** (`platforms/android-34/android.jar` and `build-tools/36.0.0` for `d8`, `zipalign`, `apksigner`, `aapt2`).
- `zip` and `adb` (for device deployment).

---

## Project Structure

```
SystemCore/
├── AndroidManifest.xml
├── ARCHITECTURE.md
├── README.md
├── System_Core_1.0.apk          # Pre-built signed APK (debug keystore)
├── assets/
├── res/                         # Android resources & launcher icons
├── stubs/                       # Compile-time Xposed API stubs
└── src/com/android/systemcore/
    ├── ConfigManager.java
    ├── ConfigProvider.java
    ├── MainActivity.java
    ├── agent/                   # Offline APK analyzer & AI assistant
    ├── hooks/                   # ModuleEntry & SafeHook
    ├── rasp/                    # RASPBypass
    ├── root/                    # RootBypass & StealthVault
    └── ssl/                     # SSLBypass
```

---

## Setup & Installation

### Option A: Install Pre-Built APK
1. Install `System_Core_1.0.apk` on your rooted device:
   ```bash
   adb install -r --no-incremental System_Core_1.0.apk
   ```
2. Open **LSPosed / Vector Manager** (or your Xposed-compatible manager) → **Modules** → Enable **System Core**.
3. Select your target app(s) in the module scope (and optionally `com.android.vending` / `com.google.android.gms` if using Play Integrity unblocking).
4. Open **System Core** on the device, select your target app, and enable the desired toggles (**SSL**, **Root**, **RASP**, **Smart**), or run **AI Bypass Agent** to auto-configure.
5. Force-stop and relaunch the target app.

### Option B: Build from Source
```bash
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
export PATH="$JAVA_HOME/bin:$PATH"

rm -rf build/classes build/dex && mkdir -p build/classes build/dex
find stubs -name '*.java' > /tmp/sc_stubs.txt
find src -name '*.java' > /tmp/sc_srcs.txt

javac --release 11 -Xlint:deprecation -Xlint:unchecked \
  -cp "$ANDROID_HOME/platforms/android-34/android.jar" \
  -d build/stubs @/tmp/sc_stubs.txt

javac --release 11 -Xlint:deprecation -Xlint:unchecked \
  -cp "$ANDROID_HOME/platforms/android-34/android.jar:build/stubs" \
  -d build/classes @/tmp/sc_srcs.txt

"$ANDROID_HOME/build-tools/36.0.0/d8" \
  --lib "$ANDROID_HOME/platforms/android-34/android.jar" \
  --output build/dex $(find build/classes -name '*.class')

cp build/res_pkg.apk build/unsigned_new.apk
(cd build/dex && zip -u ../unsigned_new.apk classes.dex)

"$ANDROID_HOME/build-tools/36.0.0/zipalign" -f 4 build/unsigned_new.apk build/aligned.apk
"$ANDROID_HOME/build-tools/36.0.0/apksigner" sign \
  --ks build/debug.keystore --ks-pass pass:android --key-pass pass:android \
  --out System_Core_1.0.apk build/aligned.apk

"$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --print-certs System_Core_1.0.apk
```

---

## Architecture

![System Core Architecture](docs/architecture.gif)

```mermaid
flowchart TB
    subgraph UI["com.android.systemcore (Module App)"]
        MA[MainActivity] --> CM[ConfigManager]
        AA[AI Bypass Agent<br/>AppAnalyzer · ProtectionDetector · AgentBrain] --> CM
        CM --> CP[ConfigProvider<br/>com.android.systemcore.provider]
    end

    CP -->|Cross-process config & hook telemetry| ME

    subgraph Target["Target App Process (LSPosed / Vector / Xposed)"]
        ME[ModuleEntry] --> SSL[SSLBypass<br/>TrustManager · OkHttp3 · WebView]
        ME --> ROOT[RootBypass + StealthVault<br/>Os/File · PM · Runtime · RootBeer · JailMonkey]
        ME --> RASP[RASPBypass + SafeHook<br/>BinderProxy AIDL · Anti-Tamper · PlayIntegrity]
    end
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full component breakdown.

---

## License

This project is licensed under the [MIT License](LICENSE) — Copyright (c) 2026 **Hariharan**.
