# AI Browser — Security Assessment Report

| | |
|---|---|
| **Assessment date** | 2026-12-02 |
| **Prepared by** | CyberStrike (autonomous offensive security agent) |
| **Classification** | CONFIDENTIAL — authorized testbed |
| **Target product** | AI Browser (Android + Windows Desktop + Windows Private Search Server) |
| **Live target (web)** | `http://10.10.100.242:38441/` (SearXNG 2026.7.28) |
| **Live target (gateway)** | `https://192.168.56.1:18443` (AI Browser Private Search gateway) |
| **Admin dashboard** | `http://127.0.0.1:32145/<admin-secret>/` (loopback only) |
| **Assessment type** | Static (APK, MSI/EXE, Go server) + dynamic (paired gateway) |
| **Status** | Complete for scope; post-auth SSRF internal-fetch step gated |

> **Authorization note.** This report was produced for a user-authorized testbed. The live gateway was paired with a user-provided one-time code. All testing was limited to the artifacts and targets supplied by the user. No persistence, no data exfiltration beyond proof, no destructive action.

---

## Table of contents

1. [Executive summary](#1-executive-summary)
2. [Scope & artifacts](#2-scope--artifacts)
3. [Architecture](#3-architecture)
4. [Methodology & tooling](#4-methodology--tooling)
5. [Findings summary](#5-findings-summary)
6. [Detailed findings — Android APK](#6-detailed-findings--android-apk)
7. [Detailed findings — Desktop EXE](#7-detailed-findings--desktop-exe)
8. [Detailed findings — Search Server EXE](#8-detailed-findings--search-server-exe)
9. [Detailed findings — Web target](#9-detailed-findings--web-target)
10. [Dynamic validation — paired gateway](#10-dynamic-validation--paired-gateway)
11. [False positives & corrections](#11-false-positives--corrections)
12. [Risk assessment](#12-risk-assessment)
13. [Remediation priorities](#13-remediation-priorities)
14. [Appendices](#14-appendices)

---

## 1. Executive summary

The AI Browser suite consists of an Android browser with an on-device LLM, a Windows desktop browser (Java/Compose + WebView2/JCEF), and a Windows "Private Search" companion that runs SearXNG in Docker behind a paired HTTPS gateway.

**Overall security posture: MEDIUM risk.**

Highlights:

- **Strong controls found:** the desktop renderer host is genuinely sandboxed (authenticated named pipe, SHA-256 helper manifest, path containment, no symlinks, suspended `CreateProcessW` + job object). The desktop app lock uses PBKDF2-HMAC-SHA256 with 600,000 iterations, a 32-byte salt, strict schema validation and constant-time comparison. The private-search gateway uses a 256-bit one-time pairing code, LAN-only `privateRemote` enforcement, a 120-request/60-second rate limiter, SHA-256 token hashing and constant-time comparison, plus a strong CSP (`default-src 'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Permissions-Policy`.
- **Real medium issues:** desktop download policy gaps (script/shortcut types not blocked), a PDF-fetch SSRF via DNS rebinding, a post-auth SSRF chain through the gateway's signed media proxy, plaintext AI-chat storage on Android, autofill that trusts an attacker-settable `webDomain`, and an integrity check that fails open.
- **Several original findings are false positives** and are corrected in [§11](#11-false-positives--corrections): "Read Aloud RCE", "Master Lock bypass", "AES-GCM key omits randomized encryption", "No FLAG_SECURE", "allowBackup=false doesn't stop D2D transfer", and "FileProvider scope not visible".
- **A separate SearXNG instance** at `10.10.100.242:38441` was found unauthenticated with config/stats/errors exposure and `X-Forwarded-For` trust. It later became unreachable (`HTTP 000`); the local gateway uses its own Docker SearXNG, a different instance.

### Severity counts (confirmed / reported)

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 0 | — |
| Medium | 9 | AB-01, AB-03, AB-04, AB-05, AB-06, DB-01, DB-02, SV-01, WB-01/02/05 |
| Low | 8 | AB-02, AB-07, DB-03, DB-04, SV-02, SV-03, WB-03, WB-04 |
| Info | 10+ | AB-08…AB-12, DB-05…DB-10, SV-04…SV-07, WB-06 |

> Counts are approximate because several items are defense-in-depth / informational. The authoritative per-finding list is [§5](#5-findings-summary) and [§6](#6-detailed-findings--android-apk)–[§10](#10-dynamic-validation--paired-gateway).

---

## 2. Scope & artifacts

### 2.1 Artifacts analyzed

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `AI-Browser-2.6.7.apk` | 434,120,088 | `fce275d77e87d1c88602d47a0853301cb64f3a463ebbada60210a6a2e4cd03f4` |
| `AI-Browser-Desktop-2.6.12-windows-x64.exe` | 730,131,456 | `889c6d1cac716aded37a772b216594782e23e3f4f00a75bc4a7dd7d2bd51881e` |
| `AI-Browser-Search-Server-2.5.2-windows-x64.exe` | 9,888,256 | `42285d9a9c6aec6bfb5c669826bd32e36b45a1d3621a675d2d3331dd12cd9468` |
| `Browser-Findings.xlsx` | 14,500 | `1a7db89c2231bc4a2638ec65dba2a4129db53cb70cc43828713f430ef31b8792` |
| Carved desktop MSI (`work/desktop/payload2.msi`) | 729,542,656 | — |
| Desktop app JAR (`work/desktop/app.jar`) | 298,599,507 | — |

### 2.2 Live targets

| Target | Service | Notes |
|---|---|---|
| `http://10.10.100.242:38441/` | SearXNG 2026.7.28 on granian 2.7.9 | Exposed backend; JSON-only; later unreachable |
| `https://192.168.56.1:18443` | AI Browser Private Search gateway (Go) | Paired; HTTP/2; self-signed cert SAN `192.168.56.1`, `127.0.0.1` |
| `http://127.0.0.1:32145/<secret>/` | Admin pairing dashboard | Loopback-only; not reachable from the VM |
| `192.168.56.1:7070` | **AnyDesk** (`CN=AnyDesk Client`) | Third-party remote-access tool on the host |
| `192.168.56.1:135` | Microsoft Windows RPC | Normal Windows service |

### 2.3 Android manifest facts (exact)

- Package `com.aibrowser`; `versionName 2.6.7`; `versionCode 24`; `minSdk 29`; `targetSdk 37`; `compileSdk 37` (Android 17 codename).
- `android:usesCleartextTraffic="true"`, `android:networkSecurityConfig="@xml/network_security_config"`.
- Permissions: `INTERNET`, `CAMERA`, `RECORD_AUDIO`, `ACCESS_COARSE_LOCATION`, `ACCESS_FINE_LOCATION`, `POST_NOTIFICATIONS`, `USE_BIOMETRIC`, `USE_FINGERPRINT`, `ACCESS_NETWORK_STATE`, plus the signature permission `com.aibrowser.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`.
- `MainActivity`: `exported="true"`, `launchMode="singleTask"`, `supportsPictureInPicture="true"`, MAIN/LAUNCHER only (the `OPEN_WEB_APP` action is handled in code, not declared).
- `AiBrowserAutofillService`: `exported="true"`, protected by `android.permission.BIND_AUTOFILL_SERVICE`.
- `FileProvider` `com.aibrowser.fileprovider`: `exported="false"`, `grantUriPermissions="true"`, paths limited to `cache-path camera-uploads/`.
- `allowBackup="false"`, `fullBackupContent="false"`, `dataExtractionRules="@xml/data_extraction_rules"`.
- No `android:debuggable`.

`res/xml/network_security_config.xml` (exact):
```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors><certificates src="system" /></trust-anchors>
    </base-config>
</network-security-config>
```

`res/xml/data_extraction_rules.xml` (exact): excludes `root`, `file`, `database`, `sharedpref`, `external` for **both** `cloud-backup` and `device-transfer`.

---

## 3. Architecture

### 3.1 Android app

- Native Android browser (`com.aibrowser`) with a local on-device model (Qwen3 0.6B / LiteRT-LM, `assets/`), ML Kit barcode/text, Room database, OkHttp, and a WebView-based browser.
- Data model (Room, plaintext unless noted):
  - `passwords(id, origin, username, ciphertext BLOB, initializationVector BLOB, createdAt, updatedAt)` — **encrypted** (AndroidKeyStore AES-GCM).
  - `ai_messages(id, conversationId, role, content TEXT, createdAt)` — **plaintext**.
  - `ai_conversations(id, title, provider, sourceUrl, createdAt, updatedAt)`.
  - `downloads(systemId, url, fileName, mimeType, status, bytesDownloaded, totalBytes, localUri, failureReason, createdAt, updatedAt)` — **plaintext**.
  - `history`, `bookmarks`, `tabs`, `tab_groups`, `recently_closed_tabs`, `search_history`, `offline_pages`, `search_workspaces`, `web_apps`, `search_health_samples`.
  - `search_connectors(id, name, baseUrl, categories, certificatePins TEXT, authenticated INTEGER, …)`.
- Crypto: `hg.java` (password vault key `ai_browser_password_vault_v1`) and `ei.java` (search-connector key) use AndroidKeyStore AES/GCM/NoPadding. `hg` encrypts with `cipher.init(ENCRYPT, key)` and stores `cipher.getIV()`; `ei` uses AAD bound to the connector id and explicitly sets `setRandomizedEncryptionRequired(true)`.
- Integrity: `com/aibrowser/runtime/hn7.java` computes a signature hash, checks `FLAG_DEBUGGABLE` and `TracerPid`, and on failure calls `lw.r("Application integrity verification failed.")` — **logs only, does not exit**.

### 3.2 Windows desktop browser

- Java 24 + Compose Desktop (JVM bundled by jpackage; the outer 730 MB EXE is a Java installer whose `.rsrc` contains the MSI; carved CFB/MSI from file offset `0x8ef0c`, size `0x1b401000`).
- **Two browser engines:**
  - **WebView2** (primary; system Edge runtime) via a custom .NET renderer host (`AI.Browser.RendererHost.dll`) and a native helper process.
  - **JCEF** fallback: `jcefmaven` bundle `jcef-d3de827+cef-146.0.10+g8219561+chromium-146.0.7680.179` (Chromium 146.0.7680.179).
- Renderer host security: authenticated named pipe, handshake request id + parent PID, bounded JSON frames, SHA-256 integrity manifest, path containment + no symlinks, `CreateProcessW` suspended + job object, protocol-major check.
- Web↔native bridge: `add_WebMessageReceived` handler **only** parses pointer-lock state (`PointerLockObserver.TryParse`) and emits `pointer-lock-changed`/`pointer-lock-error`. It does **not** execute page-supplied commands. Scripts are executed only from the authenticated pipe.
- Secrets: DPAPI user-scoped (`Crypt32Util.cryptProtectData`) for password vault, AI conversation store, app-lock state and search profile. App lock: PBKDF2-HMAC-SHA256 600k iterations, 32-byte salt, `MessageDigest.isEqual`. Backup: PBKDF2 310k + AES-GCM with AAD `MAGIC`.
- Dependencies: PDFBox 3.0.8, OkHttp/Okio 5.5.0, JNA 5.19.1, Tesseract 5.5.3, OpenCV 4.14.0, ZXing 3.5.4, LiteRT-LM 0.16.1.

### 3.3 Windows Private Search server

- Go 1.26.2, `github.com/aibrowser/windows-companion`.
- Gateway modules: `internal/gateway`, `internal/identity`, `internal/backend`, `internal/tlsidentity`.
- Backend: Docker container `ghcr.io/searxng/searxng:2026.7.28-c01178d03@sha256:5d6d903ab82afa56ee32792d477f36bc63d3e5ca04fcb6947e28a5cfd987fad3`; `valkey 8.1.3-alpine` (`--save "" --appendonly no --maxmemory 128mb allkeys-lru`).
- Embedded `settings.yml`: `use_default_settings: true`; `instance_name: "AI Browser Private Search"`; `search: safe_search: 2, autocomplete: "brave", autocomplete_min: 2, default_lang: "auto", max_page: 20, formats: [json]`; `server: limiter: false, image_proxy: true, method: "GET", default_http_headers: {X-Content-Type-Options: nosniff, X-Download-Options: noopen, X-Robots-Tag: noindex,nofollow, Referrer-Policy: no-referrer}`; `valkey.url: valkey://cache:6379/0`; `preferences.lock: [autocomplete, image_proxy, method]`.
- Gateway security (verified by disassembly, see §8):
  - `handlePair` calls `gateway.privateRemote` first (RFC1918/loopback only), then pairs.
  - `identity.Pair` compares a **32-byte one-time code** (inlined constant-time loop), generates a 32-byte device token via `crypto/rand` (`identity.randomURLToken`), stores `identity.hashToken` (SHA-256), and calls `rotatePairingLocked` so the code is one-time.
  - `identity.Authorize` enforces token length ≤ 0x200 and compares SHA-256 token hashes constant-time.
  - `rateLimiter.Allow`: atomic token bucket, **120 requests / 60 s** (`0xdf8475800` ns, `0x78`).
  - `lanHandler` routes `/config`, `/search`, `/autocompleter`, `/image_proxy` behind `authorized`; only `POST /v1/pair` is unauthenticated.
  - `adminHandler` routes `/`, `/pairing.png`, `/rotate`, `/revoke` on the **loopback** admin listener.
  - Security headers (live): `Content-Security-Policy: default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`.
  - TLS: self-signed `O=AI Browser, CN=AI Browser Private Search`, SAN `IP:192.168.56.1, IP:127.0.0.1`, valid `2026-12-02 09:06:22Z` → `2029-12-02 09:11:22Z`.

### 3.4 Network layout observed

- `192.168.56.1:18443` — gateway (LAN/host-only).
- `127.0.0.1:32145` — admin pairing dashboard (loopback; not reachable from VM).
- `192.168.56.1:32145` — `filtered` from VM (admin bound to loopback).
- `192.168.56.1:7070` — AnyDesk (`CN=AnyDesk Client`).
- `192.168.56.1:135` — MSRPC (Windows).
- `10.10.100.242:38441` — separate SearXNG instance (later `HTTP 000`).

---

## 4. Methodology & tooling

| Phase | Activities | Tools |
|---|---|---|
| Scope & inventory | Hashes, sizes, manifest, package metadata | `sha256sum`, `aapt`, `apktool`, `file` |
| APK static | Manifest, resources, DEX, JADX source, grep sinks | `apktool`, `jadx`, `grep` |
| Desktop unpack | Carve CFB/MSI from jpackage EXE, extract MSI, identify app JAR | Python CFB parser, `7z`, `unzip` |
| Desktop static | JADX Java, `javap`-style review, .NET IL disassembly | `jadx`, `ikdasm`, `monodis`, `strings` |
| Server static | Go pclntab parse, targeted disassembly, string/symbol map | Python pclntab parser, `objdump`, `strings` |
| Web testing | Route enumeration, auth, XFF, image proxy, source review | `curl`, `ffuf`, `nmap`, SearXNG pinned source |
| Dynamic | Pair device, Bearer auth, search/config/image_proxy, HMAC tests | `zbarimg`, `curl`, Python `zlib` |
| CVE research | SearXNG, granian, Chromium/CEF, PDFBox, Go | NVD/GitHub advisories |

### Go symbol recovery

The Go binary's pclntab is at file offset `0x570480`:

```
magic 0xFFFFFFF1, minLC=1, ptrSize=8
nfunc=11144, nfiles=794
funcnameOffset=0x48, cuOffset=0x7e738, filetabOffset=0x834e8
pctabOffset=0x88b10, pclnOffset=0x1c7d90
functab = pclntab + 0x1c7d90
_func = functab + funcoff; nameOff at _func+4; name at funcnametab+nameOff
```

Target functions recovered and disassembled: `handleProxy` (`0x3c85e0`), `signedImageProxyPath` (`0x3ca700`), `rewriteSearchMediaResponse` (`0x3ca9e0`), `handlePair` (`0x3c7f80`), `pairingCode` (`0x3c9800`), `privateRemote` (`0x3c9f20`), `lanHandler` (`0x3c7360`), `adminHandler` (`0x3c7b00`), `rateLimiter.Allow` (`0x3ca3a0`), `identity.Pair` (`0x3aef00`), `identity.Authorize` (`0x3af960`), `identity.randomURLToken` (`0x3b0b80`), `identity.hashToken` (`0x3b0da0`), `identity.sanitizeDeviceName` (`0x3b0ec0`).

---

## 5. Findings summary

| ID | Title | Severity | Confidence | Asset | Status |
|---|---|---|---|---|---|
| AB-01 | Cleartext traffic enabled globally | Medium | Confirmed | APK | Open |
| AB-02 | Exported MainActivity + `OPEN_WEB_APP` forced HTTPS navigation | Low | Confirmed | APK | Open |
| AB-03 | Autofill trusts unverified `webDomain` | Medium | Confirmed | APK | Open |
| AB-04 | Integrity/anti-tamper check fails open | Medium | Confirmed | APK | Open |
| AB-05 | AI chat content stored as plaintext SQLite `TEXT` | Medium | Confirmed | APK | Open |
| AB-06 | AndroidKeyStore keys not bound to user authentication | Low–Medium | Confirmed | APK | Open |
| AB-07 | Search connectors default to empty pins / `authenticated=0` | Low | Confirmed schema | APK | Open |
| AB-08 | `allowBackup` / Android 12+ D2D transfer | Info | **False positive** | APK | Closed |
| AB-09 | Camera/mic/location permissions | Info | Confirmed | APK | By design |
| AB-10 | Deprecated `USE_FINGERPRINT` | Info | Confirmed | APK | Open |
| AB-11 | FileProvider path scope | Info | **False positive** | APK | Closed |
| AB-12 | `singleTask` / `taskAffinity` | Low | Confirmed | APK | Open |
| AB-13 | No FLAG_SECURE | — | **False positive / contradicted** | APK | Closed |
| AB-14 | AES-GCM key omits randomized encryption | — | **False positive** | APK | Closed |
| AB-15 | Read Aloud PowerShell RCE | — | **Not reproduced** | Desktop | Closed |
| AB-16 | Master Lock unlock without password | — | **Not reproduced** | Desktop | Closed |
| AB-17 | Private-tab download metadata plaintext | Low | Confirmed schema | APK | Open |
| DB-01 | Download policy omits script/shortcut types | Medium | Confirmed | Desktop | Open |
| DB-02 | PDF fetch SSRF via DNS rebinding | Medium | Confirmed static | Desktop | Open |
| DB-03 | Bare `powershell.exe` PATH hijack | Low | Confirmed | Desktop | Open |
| DB-04 | DPAPI-only vault not bound to app lock | Low | Confirmed | Desktop | Open |
| DB-05 | Renderer host web-message bridge | — | Negative (pointer-lock only) | Desktop | Closed |
| DB-06 | App lock strength | — | Negative (strong) | Desktop | Closed |
| DB-07 | Backup crypto strength | — | Negative (strong) | Desktop | Closed |
| DB-08 | JCEF/CEF version | Info | Current (Chromium 146) | Desktop | Info |
| DB-09 | Windows user-verification invocation | — | Negative (safe) | Desktop | Closed |
| DB-10 | Web-app shortcut creation | — | Negative (safe args) | Desktop | Closed |
| SV-01 | Post-auth SSRF via signed media proxy + redirect | Medium | Confirmed static + dynamic primitive | Server | Open |
| SV-02 | `X-Forwarded-For` trust (client IP spoofing) | Low | Confirmed | Server/Web | Open |
| SV-03 | `/config` disclosure to paired devices | Low | Confirmed dynamic | Server | Open |
| SV-04 | Pairing/auth hardening | — | Negative (strong) | Server | Closed |
| SV-05 | Admin dashboard exposure | — | Negative (loopback) | Server | Closed |
| SV-06 | TLS identity / pinning | — | Negative (strong) | Server | Closed |
| SV-07 | AnyDesk on 7070 | Info | Confirmed | Host | Info |
| WB-01 | Unauthenticated SearXNG backend exposure | Medium | Confirmed | Web | Open (target down) |
| WB-02 | `/config`, `/stats`, `/stats/errors` information disclosure | Medium | Confirmed | Web | Open (target down) |
| WB-03 | XFF spoofing | Low | Confirmed | Web | Open |
| WB-04 | `image_proxy` latent SSRF (HMAC-gated) | Medium (latent) | Confirmed primitive | Web | Open |
| WB-05 | Limiter disabled + open JSON API / autocompleter | Medium | Confirmed | Web | Open |
| WB-06 | Known CVEs (granian/SearXNG) | — | Negative (granian 2.7.9 patched) | Web | Closed |
| DY-01 | Pairing flow / Bearer access | Info | Confirmed | Gateway | Complete |
| DY-02 | Auth enforced on LAN routes | — | Negative (401) | Gateway | Closed |
| DY-03 | Admin routes not on LAN | — | Negative (404) | Gateway | Closed |
| DY-04 | Image proxy HMAC enforced | — | Negative (400 on tamper) | Gateway | Closed |
| DY-05 | SSRF internal-fetch final step | — | Gated by controlled result | Gateway | Open |

---

## 6. Detailed findings — Android APK

### AB-01 — Cleartext traffic enabled globally

- **Severity:** Medium · **Confidence:** Confirmed
- **Location:** `AndroidManifest.xml` (`android:usesCleartextTraffic="true"`), `res/xml/network_security_config.xml` (`<base-config cleartextTrafficPermitted="true">`).
- **Description:** The app permits cleartext HTTP for all destinations. A browser that renders arbitrary web content and also talks to search/AI backends should default to HTTPS-only; this policy allows downgrade/MITM and mixed-content abuse.
- **Evidence:**
  ```xml
  <application ... android:usesCleartextTraffic="true">
  <base-config cleartextTrafficPermitted="true">
  ```
- **Contradiction:** `strings.xml` (`home_protection_https`) markets "HTTPS-only upgrades", which the manifest contradicts.
- **Impact:** Network attackers on the same Wi-Fi can read/inject HTTP traffic; any HTTP endpoint the app contacts is exposed.
- **Remediation:** Set `usesCleartextTraffic="false"` and `cleartextTrafficPermitted="false"` in the base config; add explicit `domain-config` exceptions only for loopback if needed.

### AB-02 — Exported MainActivity + `OPEN_WEB_APP` forced HTTPS navigation

- **Severity:** Low · **Confidence:** Confirmed
- **Location:** `AndroidManifest.xml` `MainActivity` `android:exported="true"`; `com/aibrowser/app/MainActivity.java` handles `com.aibrowser.action.OPEN_WEB_APP` and calls `loadUrl`.
- **Description:** Any local app can launch the exported `MainActivity` with an explicit intent carrying the `OPEN_WEB_APP` action/extra. The activity forces an attacker-supplied HTTPS URL into the browser. This enables in-browser phishing/forced browsing. The action is **not declared** in the manifest (only MAIN/LAUNCHER); the code still processes it.
- **Evidence (code):**
  ```java
  if ("com.aibrowser.action.OPEN_WEB_APP".equals(intent.getAction())) {
      String url = intent.getStringExtra("url");
      if (url != null && url.startsWith("https://")) { ... loadUrl(url); }
  }
  ```
- **Impact:** A malicious installed app can open arbitrary HTTPS pages in the trusted browser (phishing, drive-by content), and interact with `singleTask` task state.
- **Remediation:** Set `android:exported="false"` unless a deep link is required; if required, use a verified App Link with `autoVerify` and validate the host allow-list; don't accept arbitrary HTTPS URLs.

### AB-03 — Autofill trusts unverified `webDomain`

- **Severity:** Medium · **Confidence:** Confirmed
- **Location:** `com/aibrowser/feature/password/AiBrowserAutofillService.java` — `e(FillContext)` reads `viewNode.getWebDomain()` and looks up stored credentials by `"https://" + host`.
- **Description:** The autofill service keys saved-credential lookup on the `webDomain` supplied in the `AssistStructure` with **no package-name or Digital Asset Links verification**. A malicious app can present a view node with `webDomain="bank.example"`, causing the saved credentials for that site to be offered/filled into the attacker's fields.
- **Evidence (code):**
  ```java
  String host = viewNode.getWebDomain();
  ... repository.u("https://" + host) // returns saved records
  ```
- **Impact:** One tap by the user can hand over stored passwords to a malicious app (local credential phishing).
- **Remediation:** Only autofill web domains for the browser's own package, or verify the caller via `getCallingPackage()`/Digital Asset Links; never trust `webDomain` from an untrusted `AssistStructure`.

### AB-04 — Integrity/anti-tamper check fails open

- **Severity:** Medium · **Confidence:** Confirmed
- **Location:** `com/aibrowser/runtime/hn7.java`; called from `AiBrowserApplication.java:98,104`.
- **Description:** `hn7.a()` computes a signature hash and checks `ApplicationInfo.FLAG_DEBUGGABLE` and `TracerPid`. On mismatch it calls `lw.r("Application integrity verification failed.")` and **continues**. There is no `System.exit`, no `finish`, no kill, and no root/Frida detection beyond `TracerPid`.
- **Evidence (code):**
  ```java
  if (!verified) { lw.r("Application integrity verification failed."); }
  // execution continues
  ```
- **Impact:** A re-signed/tampered APK runs normally; the password vault and autofill remain available. Combined with Frida, the app lock can be bypassed (see AB-06).
- **Remediation:** Fail closed (exit/abort) on integrity failure; use Play Integrity/Key Attestation; add root/Frida/emulator checks; do not rely on client-side checks alone for secrets.

### AB-05 — AI chat content stored as plaintext SQLite `TEXT`

- **Severity:** Medium · **Confidence:** Confirmed
- **Location:** `com/aibrowser/runtime/d7.java:34`, `m85.java:47` — `ai_messages.content TEXT`; `ai_conversations.title/sourceUrl` plaintext.
- **Description:** AI chat content (which may contain pasted secrets, page text, personal data) is stored unencrypted in the Room database. `passwords` is encrypted but `ai_messages` is not.
- **Evidence:**
  ```sql
  CREATE TABLE ai_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversationId TEXT NOT NULL,
    role TEXT NOT NULL, content TEXT NOT NULL, createdAt INTEGER NOT NULL, ...);
  ```
- **Impact:** Anyone with root/backup/forensic access (or a same-device malicious app with database access) can read all AI conversations. `allowBackup=false` + `data_extraction_rules` mitigate cloud/backup exfiltration, but not root/forensics.
- **Remediation:** Encrypt AI chat content with the AndroidKeyStore (per-conversation key or SQLCipher); exclude it from logs and crash reports.

### AB-06 — AndroidKeyStore keys not bound to user authentication

- **Severity:** Low–Medium · **Confidence:** Confirmed
- **Location:** `com/aibrowser/runtime/hg.java:65-71` (vault key `ai_browser_password_vault_v1`), the androidx biometric key, `ei.java` (search-connector key), and the app-lock key.
- **Description:** The keystore keys are created without `setUserAuthenticationRequired(true)` / `setUserAuthenticationParameters(...)`. The app lock (biometric/PIN) is a UI gate, not a cryptographic binding. A Frida-hooked/instrumented process running as the app can use the keys without a biometric prompt; a same-user attacker with app data and code execution can decrypt the vault.
- **Nuance:** The app-lock **password** itself is strong (PBKDF2 600k, salt, constant-time) but does not participate in the vault key.
- **Impact:** "Biometric lock" can be bypassed at the code level; vault confidentiality relies on the OS user boundary, not on biometrics.
- **Remediation:** Require user authentication on the vault/search keys (`setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)`, `setInvalidatedByBiometricEnrollment(true)`, optional StrongBox). Bind the master password to the key derivation.

### AB-07 — Search connectors default to empty pins / `authenticated=0`

- **Severity:** Low · **Confidence:** Confirmed (schema)
- **Location:** `com/aibrowser/runtime/e7.java:53-54`, `m85.java:57,322` — `search_connectors.certificatePins TEXT NOT NULL DEFAULT ''`, `authenticated INTEGER DEFAULT 0`.
- **Description:** User-added private-search connectors default to no certificate pinning and no authentication. The private-search client accepts an `https` endpoint and an optional pin; if the pin is empty, the connection is not pinned.
- **Impact:** A user-configured connector over an untrusted network can be intercepted; default config does not enforce pinning.
- **Remediation:** Require a pin for non-loopback connectors; default `authenticated=1` and verify a server identity; validate the endpoint against a strict `https` host/path policy.

### AB-08 — `allowBackup` / Android 12+ D2D transfer (FALSE POSITIVE)

- **Status:** **Closed — false positive.**
- **Why:** `data_extraction_rules.xml` explicitly excludes `root`, `file`, `database`, `sharedpref`, `external` for **both** `cloud-backup` **and** `device-transfer`. The original claim that `allowBackup=false` doesn't stop Android 12+ D2D transfer is not true for this build.

### AB-09 — Camera/mic/location permissions (Info)

- **Status:** By design for a scanner/voice/AI browser; `uses-feature required=false`. Ensure per-use consent and no background capture.

### AB-10 — Deprecated `USE_FINGERPRINT` (Info)

- **Status:** `USE_FINGERPRINT` is present alongside `USE_BIOMETRIC`; the former is deprecated on modern Android. Low hygiene.

### AB-11 — FileProvider path scope (FALSE POSITIVE)

- **Status:** **Closed — false positive.**
- **Why:** `res/xml/file_paths.xml` scopes the provider to `<cache-path name="camera_uploads" path="camera-uploads/" />` — narrow and safe; no broad storage scope.

### AB-12 — `singleTask` / `taskAffinity` (Low)

- **Description:** `MainActivity` is `launchMode="singleTask"`. On modern Android (targetSdk 37) StrandHogg-style task hijacking is largely mitigated, but `singleTask` still allows task-state manipulation by an explicit intent. Low.

### AB-13 — No FLAG_SECURE (FALSE POSITIVE / CONTRADICTED)

- **Status:** **Closed — contradicted.**
- **Why:** `MainActivity.onCreate` calls `getWindow().addFlags(8192)` (`0x2000 = FLAG_SECURE`); `AppLockPromptActivity` line 96 also adds it; `ag.java:71` adds it. The app applies `FLAG_SECURE` by default (with a code path that clears it in one state — worth a dynamic screenshot test, but the blanket "no FLAG_SECURE" claim is false).

### AB-14 — AES-GCM key omits randomized encryption (FALSE POSITIVE)

- **Status:** **Closed — false positive.**
- **Why:** AndroidKeyStore's `KeyGenParameterSpec.Builder` defaults `setRandomizedEncryptionRequired(true)`. `hg.b(char[])` encrypts with `cipher.init(ENCRYPT, key)` and stores `cipher.getIV()` — the keystore supplies a random IV; callers cannot supply an IV for encryption. The decrypt path accepts the stored IV, which is normal. No nonce reuse.

### AB-15 — Read Aloud PowerShell RCE (NOT REPRODUCED)

- **Status:** **Closed — not reproduced in 2.6.12.**
- **Why:** `WindowsSpeechService.runPowerShell` builds `["powershell.exe","-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command", script, text]`. The page text is passed as a **separate argv** (`$args[0]`), not interpolated into the script. The script is fixed:
  ```powershell
  Add-Type -AssemblyName System.Speech
  $voice = New-Object System.Speech.Synthesis.SpeechSynthesizer
  $voice.Speak($args[0])
  ```
  No command injection. (The bare `powershell.exe` resolution is a separate low issue — DB-03.)

### AB-16 — Master Lock unlock without password (NOT REPRODUCED)

- **Status:** **Closed — not reproduced statically.**
- **Why:** `DesktopAppLockPasswordVerifier` uses PBKDF2-HMAC-SHA256 **600,000** iterations, 32-byte salt, `MessageDigest.isEqual` (constant-time), strict version/algorithm/iteration checks. `DesktopAppLockCoordinator.quickUnlock` requires `ready(MASTER_PASSWORD)`, `quickUnlockEnabled`, no cooldown, and a successful platform authentication. `LEGACY_PLATFORM_ONLY` is an explicit migration mode. Needs a live Windows bypass test to fully close; static evidence contradicts the blanket claim.

### AB-17 — Private-tab download metadata plaintext (Low)

- **Description:** `downloads` stores `url`, `fileName`, `mimeType`, `localUri` as plaintext; `history`/`tabs`/`recently_closed_tabs` also plaintext. If private-tab downloads write to this table, private-tab URLs/file names are persisted.
- **Confidence:** Schema confirmed; private-tab linkage needs dynamic verification.
- **Remediation:** Do not persist private-tab downloads, or encrypt the metadata.

---

## 7. Detailed findings — Desktop EXE

### DB-01 — Download policy omits script/shortcut types

- **Severity:** Medium · **Confidence:** Confirmed
- **Location:** .NET renderer host `DownloadRequestPolicy::.cctor` + `Evaluate`; Java `com/aibrowser/desktop/security/DesktopDownloadPolicy.java:40-61`; `DesktopBrowserController.openDownload`.
- **Description:** The intended "block executable downloads" control lives in the .NET host and blocks by extension only:
  ```
  .apk .appx .bat .cmd .com .dex .exe .jar .js .msi .ps1 .scr .sh
  ```
  It does **not** block `.vbs/.vbe/.wsf/.wsh/.hta/.lnk/.url/.reg/.cpl/.msc/.pif/.msix/.iso/.img/.vhd/.docm/.xlsm`. The Java `DesktopDownloadPolicy` extension `Set` is constructed and discarded (dead code); it only checks PE/ELF/DEX magic and media-content mismatch, and only when the user clicks **Open**.
- **Evidence (Java):**
  ```java
  if (startsWith(nBytes, PE) || startsWith(nBytes, ELF) || startsWith(nBytes, DEX))
      return new DesktopDownloadAssessment(false, "Executable content was blocked.");
  ```
- **Impact:** A malicious site can deliver a `.vbs`/`.hta`/`.wsf` (executes via wscript/mshta), or `.lnk`/`.url`/`.reg` (launch/registry), and one click on Open runs it as the user. A PE renamed `.txt` passes the host (extension) and is only blocked if opened through the browser.
- **Remediation:** Block by extension **and** content (PE/ELF/DEX/shebang/macro), add the missing high-risk extensions, and remove the dead Java set or wire it into a download-completion check.

### DB-02 — PDF fetch SSRF via DNS rebinding

- **Severity:** Medium · **Confidence:** Confirmed static
- **Location:** `com/aibrowser/desktop/document/DesktopPdfSourceResolver.java` (`resolvesOnlyPublicAddresses`, `rebuildHttpsUri`), `DesktopPdfDownloader.java` (`executeDownload`).
- **Description:** Before fetching a PDF for "share PDF with AI", the resolver resolves the host and rejects loopback/link-local/site-local/multicast/ULA. It then rebuilds the URI with the **hostname** (not the validated IP). OkHttp re-resolves the hostname at request time (no IP pinning), so a low-TTL DNS rebinding host can pass the check as public and resolve to `127.0.0.1`/`169.254.169.254`/RFC1918 at fetch time. The downloader disables redirects and requires `application/pdf`/`application/octet-stream` + `%PDF-`, which limits but does not prevent exfiltration of internal PDFs into the AI context.
- **Evidence (code):**
  ```java
  // check: isAnyLocal || isLoopback || isLinkLocal || isSiteLocal || isMulticast || IPv6 ULA
  // rebuild: new URI("https", null, host /* hostname */, port, path, query, null)
  // download: Request.Builder().url(uri.toURL())  // OkHttp re-resolves
  ```
- **Impact:** A malicious page can make the app fetch internal HTTPS documents (intranet doc servers, localhost, metadata if it returns PDF MIME) and feed them to the AI.
- **Remediation:** Pin the validated IP for the connection (custom `Dns`/`SocketFactory`), re-validate the peer on every redirect, and reject private addresses at connect time.

### DB-03 — Bare `powershell.exe` PATH hijack

- **Severity:** Low · **Confidence:** Confirmed
- **Location:** `com/aibrowser/desktop/device/WindowsSpeechService.java:177` and `WindowsWebAppShortcutPublisher.java:64`.
- **Description:** Both use `new ProcessBuilder("powershell.exe", ...)` (bare name) and inherit the environment; `WindowsUserVerification` correctly uses an absolute `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` and clears the environment. A PATH/working-directory hijack can run a rogue `powershell.exe` as the user.
- **Evidence:**
  ```java
  ProcessBuilder("powershell.exe","-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command", script)
  ```
- **Impact:** Local code execution/persistence when Read Aloud/voice/web-app install is used, if PATH is attacker-influenced.
- **Remediation:** Use the absolute path and sanitized environment for all PowerShell invocations.

### DB-04 — DPAPI-only vault not bound to app lock

- **Severity:** Low · **Confidence:** Confirmed
- **Location:** `security/DesktopPasswordVault.java`, `DesktopAiConversationStore.java`, `DesktopAppLockStore.java`.
- **Description:** Data is protected with user-scoped `Crypt32Util.cryptProtectData` only. The master password/Windows Hello is a UI gate, not part of the encryption key. Any process running as the same Windows user can `CryptUnprotectData` the vault, AI chats and app-lock state, bypassing the app lock.
- **Impact:** Same-user malware / a malicious process recovers saved credentials and AI chats without the master password. Protected against other Windows users and offline disk theft (DPAPI user scope).
- **Remediation:** Derive an AES key from the master password (Argon2/PBKDF2) and/or bind the vault to Windows Hello (`NCryptProtectSecret`/`KeyCredentialManager`); add app-specific entropy.

### DB-05 — Renderer host web-message bridge (NEGATIVE)

- **Status:** Closed — no privileged bridge.
- **Evidence:** `OnWebMessageReceived` IL only calls `PointerLockObserver.TryParse` and `EmitSessionEventAsync("pointer-lock-changed"/"pointer-lock-error")`. Scripts are executed only from the authenticated pipe (`ExecuteApplicationScriptAsync`, `ExecuteSensitiveScriptAsync`). No `Process.Start`/file/registry sinks from page messages.

### DB-06 — App lock strength (NEGATIVE)

- **Status:** Closed — strong (PBKDF2 600k, salt, constant-time, strict schema, gated quick unlock).

### DB-07 — Backup crypto strength (NEGATIVE)

- **Status:** Closed — custom format, magic/version, PBKDF2 310k, AES-GCM with AAD `MAGIC`, bounded salt/IV/ciphertext, exact EOF, no path writes.

### DB-08 — JCEF/CEF version (Info)

- **Status:** Bundled `jcef-d3de827+cef-146.0.10+g8219561+chromium-146.0.7680.179` (Chromium 146.0.7680.179). Current at build time; patch cadence matters because JCEF is a rollback engine.

### DB-09 — Windows user-verification invocation (NEGATIVE)

- **Status:** Closed — absolute PowerShell path, environment cleared, fixed script, numeric hwnd/bool arguments; no injection.

### DB-10 — Web-app shortcut creation (NEGATIVE)

- **Status:** Closed — script fixed; destination/name/args passed as separate argv; path normalized/contained; `DesktopWebAppLaunch.encode` enforces `https`. No command injection.

---

## 8. Detailed findings — Search Server EXE

### SV-01 — Post-auth SSRF via signed media proxy + redirect

- **Severity:** Medium · **Confidence:** Confirmed static + dynamic primitive
- **Location:** `gateway.rewriteSearchMediaResponse` (`0x3ca9e0`), `gateway.signedImageProxyPath` (`0x3ca700`), `gateway.(*Server).handleProxy` (`0x3c85e0`); SearXNG `searx/webapp.py` `image_proxy`.
- **Description:** `rewriteSearchMediaResponse` parses `application/json`/`text/json` responses and calls `signedImageProxyPath` for result image URLs. `signedImageProxyPath` accepts any `http://`/`https://` URL with non-empty host, no userinfo, no fragment, length ≤ `0x2000`, and returns:
  ```
  /image_proxy?url=<QueryEscape(url)>&h=<hex(HMAC-SHA256(SearchSecret, url))>
  ```
  The LAN `handleProxy` exposes `/search` and `/image_proxy` behind the paired-device Bearer check. The SearXNG backend `/image_proxy` uses `curl_cffi` with `allow_redirects=True` and performs **no internal-IP/link-local validation** on the initial URL or redirect hops; it enforces only an `image/*`/`binary/octet-stream` Content-Type and a 5 MB cap.
- **Evidence (disassembly):**
  ```
  signedImageProxyPath:
    if len(url)==0 || url==nil || len(url) > 0x2000 -> return ""
    u = url.Parse(url)
    if u.Scheme != "http" && u.Scheme != "https" -> reject
    if u.Host == "" || u.User != nil || u.Fragment != nil -> reject
    h = HMAC-SHA256(SearchSecret, url) hex
    return "/image_proxy?url=" + QueryEscape(url) + "&h=" + h
  rewriteSearchMediaResponse:
    status==200 && body!=nil && Content-Type in {application/json,text/json}
    -> for each result field: signedImageProxyPath(img_src/thumbnail_src)
  ```
- **Dynamic confirmation:** With a paired `sec-test` token, `GET /search?q=logo&format=json&categories=images` returned `img_src` values of the form `/image_proxy?url=...&h=<64-hex>`; fetching a valid signed URL returned `200 image/jpeg` (50 KB). Tampering the `url` while keeping `h` returned `400`, and omitting `h` returned `400` — the HMAC is enforced.
- **Prerequisite for internal fetch:** a search result whose `img_src` is an attacker-controlled redirector (e.g., a public page containing `https://httpbin.org/redirect-to?url=http://127.0.0.1:32145/<secret>/pairing.png`). Normal queries did not yield one; a controlled public page is needed to complete the PoC.
- **Impact:** A paired client can pivot from the search proxy to the host's loopback/LAN/link-local services and read internal image/document services, and enumerate internal ports.
- **Remediation:** Restrict signed media URLs to public destinations and re-validate the final resolved IP at connect time; don't sign untrusted search-result URLs; in SearXNG, block loopback/link-local/RFC1918/ULA on every redirect hop and cap redirects.

### SV-02 — `X-Forwarded-For` trust (client IP spoofing)

- **Severity:** Low · **Confidence:** Confirmed
- **Location:** SearXNG `ProxyFix`/`self_info`; gateway `httputil.ReverseProxy` `SetXForwarded`.
- **Evidence:** `curl -H 'X-Forwarded-For: 8.8.8.8' 'http://10.10.100.242:38441/search?q=ip&format=json'` → `Your IP is: 8.8.8.8` (unspoofed: `172.18.0.1`).
- **Impact:** Log/self_info pollution; bypasses backend IP-based policy (limiter disabled there). Gateway auth/rate limiting use `r.RemoteAddr`, so not bypassed.
- **Remediation:** Trust only the gateway proxy IP; replace (not append) untrusted XFF.

### SV-03 — `/config` disclosure to paired devices

- **Severity:** Low · **Confidence:** Confirmed dynamic
- **Evidence:** Authenticated `GET /config` returned 106,569 bytes: 279 engines, `limiter.enabled=false`, `version 2026.7.28+c01178d03`, `public_instance` etc. No `secret_key`/API keys leaked.
- **Impact:** A paired device learns engine/limiter/deployment configuration. By design for the app's UI, but it is an unnecessary disclosure to every paired device.
- **Remediation:** Return only the subset the app needs; keep `/stats`/`/stats/errors` off the LAN.

### SV-04 — Pairing/auth hardening (NEGATIVE)

- **Status:** Closed — strong.
- **Evidence:** `handlePair` calls `privateRemote` first; `identity.Pair` checks a 32-byte one-time code; `randomURLToken` uses `crypto/rand`; `hashToken` is SHA-256; `Authorize` does constant-time hash comparison; `rotatePairingLocked` rotates the code after pairing; rate limiter 120 req/60 s. Dynamic: `POST /v1/pair` with a valid QR code returned `201` and a 32-byte `access_token`.

### SV-05 — Admin dashboard exposure (NEGATIVE)

- **Status:** Closed — loopback only. `/pairing.png`, `/rotate`, `/revoke` return `404` on the LAN (192.168.56.1:18443) and `32145/tcp` is `filtered` from the VM.

### SV-06 — TLS identity / pinning (NEGATIVE)

- **Status:** Closed — self-signed Ed25519, SAN `192.168.56.1`/`127.0.0.1`, 3-year validity, pinned by the desktop client (`CertificatePinner` + trusted cert). No insecure skip-verify.

### SV-07 — AnyDesk on 7070 (Info)

- **Observation:** `192.168.56.1:7070` presents `CN=AnyDesk Client`. This is a third-party remote-access tool on the host, unrelated to AI Browser. If not intentionally installed, investigate. If intentional, ensure it is patched, password-protected and not exposed beyond the host-only network.

---

## 9. Detailed findings — Web target

> The `10.10.100.242:38441` instance is a **separate** SearXNG deployment (the local gateway uses its own Docker SearXNG). It became unreachable (`HTTP 000`) during testing.

### WB-01 — Unauthenticated SearXNG backend exposure

- **Severity:** Medium · **Confidence:** Confirmed (when reachable)
- **Evidence:** `GET /search?q=test&format=json` → `200` with results, no token. `/config`, `/stats`, `/stats/errors`, `/engine_descriptions.json` → `200`.
- **Description:** The backend is directly reachable and unauthenticated, bypassing the companion gateway's pairing, rate limiting and response sanitization.
- **Remediation:** Bind SearXNG to loopback; front it only with the gateway.

### WB-02 — `/config`, `/stats`, `/stats/errors` information disclosure

- **Severity:** Medium · **Confidence:** Confirmed
- **Evidence:** `/stats/errors` leaked `filename: searx/search/processors/online.py`, `line_no: 207`, `function: _send_http_request`, and log parameters. `/config` returned 279 engines. `/clear_cookies` redirected to internal `https://192.168.1.103:18443/`. `self_info` reported container bridge `172.18.0.1`.
- **Remediation:** Remove/restrict `/stats`, `/stats/errors`, `/config`; set a public `base_url`; disable `self_info`.

### WB-03 — XFF spoofing (Low)

- See SV-02.

### WB-04 — `image_proxy` latent SSRF (HMAC-gated)

- **Severity:** Medium (latent) · **Confidence:** Confirmed primitive
- **Evidence:** SearXNG pinned source `image_proxy` uses `http_stream(..., allow_redirects=True)` with no internal-IP check; `/image_proxy` is enabled. The HMAC (`SEARXNG_SECRET`) was not default/empty; 55-entry wordlist failed; no valid `h` leak; `/image_proxy` returned `400` without a valid `h`.
- **Impact:** If the secret leaks/weakens, arbitrary SSRF to localhost/RFC1918/metadata.
- **Remediation:** Harden the fetcher (public-IP allow-list, re-validate redirects, cap redirects) and disable `image_proxy` if not required.

### WB-05 — Limiter disabled + open JSON API / autocompleter

- **Severity:** Medium · **Confidence:** Confirmed
- **Evidence:** `/config` shows `limiter.enabled=false`; `/search?format=json` is open; `/autocompleter` proxies to Google (`["test", [], [], [], {"google:suggestrelevance": []}]`).
- **Impact:** Resource abuse / open metasearch proxy / outbound-IP and quota abuse; HTML format is disabled (`403`) so no HTML XSS surface.
- **Remediation:** Enable the limiter; require auth; restrict the JSON API and autocompleter.

### WB-06 — Known CVEs (NEGATIVE)

- **Status:** Closed for the in-scope components. SearXNG 2026.7.28 core has no published advisories; granian **2.7.9** is patched for CVE-2026-42544/42545 (fixed 2.7.4). The disruptive worker-abort test was intentionally not run.

---

## 10. Dynamic validation — paired gateway

### 10.1 Pairing

- The QR payload is compressed (`InflaterInputStream`) and base64url-encoded:
  ```
  [u8 endpoint_len][endpoint][32-byte pin][32-byte code][u16 cert_len][cert DER]
  ```
- Decoded values:
  - endpoint: `https://192.168.56.1:18443`
  - pin (standard base64): `CEyfQN+ssABIEyQ0uALpUYLAQIGBCcUE38njO2awVAQ=`
  - one-time code (base64url): `4V7Rj8iAFdL_o5Jb_26x__uCbNk8lwzmUHzDPn1Xs5A`
  - cert length: 449 bytes
- Request:
  ```
  POST /v1/pair
  Content-Type: application/json
  {"code":"4V7Rj8iAFdL_o5Jb_26x__uCbNk8lwzmUHzDPn1Xs5A","device_name":"sec-test"}
  → HTTP/2 201
  {"protocol_version":1,"server_id":"6d8dd6a474ffc1db01bf3687684819ea",
   "server_name":"AI Browser Private Search","access_token":"-glE5iVT…"}
  ```
- The pairing code is rotated after success (one-time).

### 10.2 Authenticated access

| Request | Result |
|---|---|
| `GET /search?q=test&format=json` | `200`, 20 results |
| `GET /search?q=logo&format=json&categories=images` | `200`, 115 image results with signed `/image_proxy` |
| `GET /config` | `200`, 106,569 B, 279 engines, limiter disabled |
| `GET /autocompleter?q=test` | `200` |
| `GET /image_proxy` (valid signed URL) | `200 image/jpeg` (50,156 B) |
| same `url`, tampered `h` / no `h` | `400` |
| `GET /rotate`, `/revoke`, `/pairing.png` with token | `404` (LAN) |

### 10.3 What this proves

- The pairing boundary works; the device token is scoped to search/config/autocomplete/image_proxy.
- The media-rewrite + signed-proxy path is real; the HMAC is enforced.
- The only remaining SSRF step is obtaining a signed URL for an attacker-controlled redirector (requires a controlled search result).

### 10.4 What remains inaccessible

- The **desktop app UI/process/data**: no remote DevTools (9222/9223 filtered), local authenticated pipe, DPAPI profile/token, pinned TLS.
- The **admin dashboard**: loopback-only (`32145/tcp filtered` from the VM). The Netsh portproxy did not expose it (Windows Firewall).

---

## 11. False positives & corrections

| Original claim | Verdict | Evidence |
|---|---|---|
| "Read Aloud → PowerShell RCE" | **False / not reproduced** | Page text is argv `$args[0]`; script fixed; no interpolation |
| "Master Lock unlock without password" | **Not reproduced** | PBKDF2 600k, salt, constant-time; quick unlock gated by `quickUnlockEnabled` + platform auth; `LEGACY_PLATFORM_ONLY` is explicit migration |
| "Password-vault AES-GCM key omits randomized-encryption" | **False** | AndroidKeyStore default `setRandomizedEncryptionRequired(true)`; `cipher.init(ENCRYPT,key)` + `getIV()` |
| "No FLAG_SECURE" | **Contradicted** | `MainActivity`/`AppLockPromptActivity`/`ag.java` add `0x2000` |
| "allowBackup=false doesn't stop D2D transfer" | **False** | `data_extraction_rules` excludes all domains for `device-transfer` |
| "FileProvider path scope not visible" | **False / safe** | `cache-path camera-uploads/` only |
| "Desktop download filter dead code" | **Partially true** | Java extension set is dead; the **host** enforces a 13-extension set, which still misses `.vbs/.hta/.wsf/.lnk/.url/.reg` (DB-01) |
| "Exported MainActivity + OPEN_WEB_APP" | **Partially true** | Activity is exported; the action isn't declared but is handled in code (AB-02) |
| "Private-tab download metadata plaintext" | **Likely true** | `downloads` schema plaintext; private-tab linkage needs dynamic confirmation (AB-17) |

---

## 12. Risk assessment

### Likelihood × impact (confirmed)

| Finding | Likelihood | Impact | Rating |
|---|---|---|---|
| DB-01 download policy gaps | High (one click) | User code execution | Medium |
| DB-02 PDF DNS-rebinding SSRF | Medium (user action + DNS) | Internal document leak | Medium |
| SV-01 gateway post-auth SSRF | Medium (paired device + result) | Internal network access | Medium |
| AB-03 autofill webDomain | Medium (malicious app + tap) | Credential theft | Medium |
| AB-04 integrity fail-open | High (tampered APK) | Bypass of integrity | Medium |
| AB-05 ai_messages plaintext | Medium (root/forensics) | AI chat/PII leak | Medium |
| AB-06 keys not auth-bound | Medium (Frida/root) | Vault decryption | Medium |
| WB-01/02/05 SearXNG exposure | High (when reachable) | Abuse/info/availability | Medium |
| AB-01 cleartext | Medium | MITM of HTTP | Medium |
| DB-03/DB-04, AB-07, SV-02, WB-03 | Low | Local/limited | Low |

**Systemic patterns:** the product's *cryptographic and sandbox* controls are generally stronger than its *policy* controls. The weakest links are (a) download/file-type policy, (b) SSRF at the boundary between paired gateway and local backend, and (c) local data-at-rest protection that is DPAPI-only (not master-lock-bound).

---

## 13. Remediation priorities

### Quick wins (days)

1. **DB-01:** Add the missing high-risk extensions and content-based blocking in `DownloadRequestPolicy`; wire the dead Java set into completion checks.
2. **AB-01:** Disable cleartext globally; allow exceptions only for loopback.
3. **AB-04:** Fail closed on integrity failure (exit) and add Play Integrity/Key Attestation.
4. **SV-01 / WB-04:** Harden the image proxy (public-IP allow-list, re-validate every redirect, cap redirects); do not sign untrusted search-result URLs.
5. **AB-03:** Bind autofill to the browser package / Digital Asset Links.
6. **AB-05:** Encrypt `ai_messages` (AndroidKeyStore/SQLCipher) and stop persisting private-tab metadata.

### Medium term (weeks)

7. **DB-02:** Pin the validated IP for PDF fetches; re-validate redirects/peer.
8. **AB-06:** Require user authentication on vault/search keys; bind the master password to key derivation.
9. **DB-04:** Derive the vault key from the master password / Windows Hello.
10. **DB-03:** Use an absolute PowerShell path and sanitized environment everywhere.
11. **WB-01/02/05:** Bind SearXNG to loopback; restrict `/config`/`/stats`/`/stats/errors`; enable the limiter; require auth.

### Long term (quarter)

12. **SV-01:** Treat the SearXNG backend as an untrusted fetcher: enforce an egress allow-list, run it with no host network access, and add URL/redirect validation.
13. **AB-02/AB-12:** Remove `exported`/`singleTask` where possible; use verified App Links.
14. **AB-10:** Remove deprecated `USE_FINGERPRINT`; standardize on `USE_BIOMETRIC`.
15. **SV-07:** Review AnyDesk exposure/policy on the host.

---

## 14. Appendices

### Appendix A — Exact commands / toolchain

```bash
# APK
aapt dump badging AI-Browser-2.6.7.apk
aapt dump permissions AI-Browser-2.6.7.apk
apktool d -f -s -o work/apk/apktool_out AI-Browser-2.6.7.apk
jadx -d work/jadx --no-res AI-Browser-2.6.7.apk

# Desktop: carve MSI from jpackage EXE (CFB at 0x8ef0c, size 0x1b401000)
python3 -c "import struct; f=open('AI-Browser-Desktop-2.6.12-windows-x64.exe','rb'); f.seek(0x8ef0c); open('work/desktop/payload2.msi','wb').write(f.read(0x1b401000))"
7z x -y -owork/desktop/msi work/desktop/payload2.msi
jadx -d work/desktop/jadx --no-res work/desktop/app.jar
ikdasm work/desktop/msi/file2362f88110ad3872bdf6af20486f561e > /tmp/rh2.il

# Server: pclntab parse + targeted disassembly
# pclntab at 0x570480; nfunc=11144; pclnOffset=0x1c7d90
python3 /path/to/pclntab_parser.py AI-Browser-Search-Server-2.5.2-windows-x64.exe
objdump -D -b binary -m i386:x86-64 -M intel /tmp/fn.bin

# Dynamic gateway
curl -sk https://192.168.56.1:18443/ -i
curl -sk -X POST -H 'Content-Type: application/json' \
  -d '{"code":"<code>","device_name":"sec-test"}' https://192.168.56.1:18443/v1/pair
curl -sk -H "Authorization: Bearer <token>" 'https://192.168.56.1:18443/search?q=logo&format=json&categories=images'
curl -sk -H "Authorization: Bearer <token>" 'https://192.168.56.1:18443/image_proxy?url=<url>&h=<hmac>'

# QR decode
zbarimg -q --raw 'pairing (1).png'
```

### Appendix B — Decoded pairing payload

```
Endpoint        : https://192.168.56.1:18443
Pin (b64)       : CEyfQN+ssABIEyQ0uALpUYLAQIGBCcUE38njO2awVAQ=
Code (b64url)   : 4V7Rj8iAFdL_o5Jb_26x__uCbNk8lwzmUHzDPn1Xs5A
Cert length     : 449 bytes
Compressed len  : 468 bytes (zlib), inflated: 542 bytes
Format          : [u8 endpoint_len][endpoint][32-byte pin][32-byte code][u16 cert_len][cert DER]
```

### Appendix C — Sensitive test materials (REVOKE / ROTATE)

> **Live credentials captured during the authorized test. Revoke/rotate after reading. Do not reuse.**

```
Gateway access_token : -glE5iVT1kKsnMVnce-qClvGFACHCZJ77KmOxde5rNA
Server ID            : 6d8dd6a474ffc1db01bf3687684819ea
Device name          : sec-test
Pairing one-time code: 4V7Rj8iAFdL_o5Jb_26x__uCbNk8lwzmUHzDPn1Xs5A  (consumed/rotated)
Admin dashboard secret: 35sj6LjLuW8nBCx90Zut46barOAucJX_1FngG4N2Jio
Admin dashboard URL  : http://127.0.0.1:32145/35sj6LjLuW8nBCx90Zut46barOAucJX_1FngG4N2Jio/
Evidence token file  : work/access_token.txt
```

**Cleanup:**
- Dashboard → "Paired devices" → **Revoke `sec-test`**.
- `netsh interface portproxy delete v4tov4 listenaddress=192.168.56.1 listenport=32146` (if present).
- Rotate the pairing code if the dashboard remains open.

### Appendix D — Evidence file map

| Path | Contents |
|---|---|
| `work/apk/raw/` | APK unzip (`classes.dex`, `lib/`, `assets/`) |
| `work/apk/apktool_out/` | Decoded manifest/resources |
| `work/jadx/sources/` | APK JADX source |
| `work/desktop/payload2.msi` | Carved MSI |
| `work/desktop/msi/` | Extracted MSI (hashed filenames) |
| `work/desktop/app.jar` | Desktop app JAR |
| `work/desktop/jadx/sources/` | Desktop JADX source |
| `work/server.strings` | Go binary strings |
| `work/web/` | `config.json`, `stats.html`, `stats_errors.json`, `prefs.html`, `images.json` |
| `work/excel_dump.txt` | Original Excel rows |
| `work/access_token.txt` | Live gateway token |
| `pairing (1).png` | Saved pairing QR |

### Appendix E — Dynamic test log (summary)

```
GET  /                         -> 404 (security headers)
GET  /search (no auth)         -> 401 WWW-Authenticate: Bearer
GET  /config (no auth)         -> 401
GET  /autocompleter (no auth)  -> 401
GET  /image_proxy (no auth)    -> 401
GET  /pairing.png (LAN)        -> 404
GET  /rotate, /revoke (LAN)    -> 404
POST /v1/pair {}               -> 401 "pairing code is invalid or expired"
OPTIONS /search                -> 405 (no CORS)
POST /v1/pair valid            -> 201 (access_token)
GET  /search (auth)            -> 200 (20 results)
GET  /search images (auth)     -> 200 (115 results, signed img_src)
GET  /config (auth)            -> 200 (106,569 B)
GET  /autocompleter (auth)     -> 200
GET  /image_proxy valid        -> 200 image/jpeg (50,156 B)
GET  /image_proxy tampered     -> 400
GET  /image_proxy no h         -> 400
GET  /rotate,(auth)            -> 404
```

### Appendix F — Dependency / version inventory

| Component | Version |
|---|---|
| Android targetSdk/compileSdk | 37 (Android 17 codename) |
| Android minSdk | 29 |
| On-device model | Qwen3 0.6B (LiteRT-LM) |
| Desktop JDK | Java 24.0.2 (jpackage) |
| Desktop UI | Compose Desktop |
| WebView2 | system Edge runtime (SDK 1.0.4129.50) |
| JCEF/CEF | jcef-d3de827, CEF 146.0.10, Chromium 146.0.7680.179 |
| PDFBox | 3.0.8 |
| OkHttp/Okio | 5.5.0 |
| JNA | 5.19.1 |
| Tesseract | 5.5.3 |
| OpenCV | 4.14.0 |
| ZXing | 3.5.4 |
| LiteRT-LM | 0.16.1 |
| Go | 1.26.2 |
| SearXNG | 2026.7.28+c01178d03 |
| Valkey | 8.1.3-alpine |
| granian | 2.7.9 |

### Appendix G — Methodology coverage (VRT)

- Active recon / technology profiling: SearXNG version, granian, Go 1.26.2, Docker images, TLS.
- Auth testing: pairing (256-bit one-time), Bearer enforcement, admin loopback, token scope.
- Authorization: gateway routes, admin routes, search/config/image_proxy.
- Input validation: URL parser (AddressInputParser http/https only), preferences (validated), formats (JSON only), traversal (404), image proxy HMAC.
- API security: JSON API, autocompleter, image proxy, signed paths.
- Data protection: DPAPI, PBKDF2, AES-GCM, plaintext Room tables.
- Business logic: download policy, backup restore, app lock, web-app shortcuts.
- Infrastructure: Docker SearXNG/Valkey, gateway, AnyDesk.

### Appendix H — Timeline

| Time | Activity |
|---|---|
| 2026-12-02 12:58 | APK/EXE inventory, APK extraction |
| 13:06–13:14 | APK JADX, desktop MSI carve, server strings |
| 15:07 | Desktop app JAR extraction / JADX |
| 17:16 | Desktop .NET IL, Go pclntab/disassembly |
| 11:53–12:45 | Gateway recon, pairing, authenticated tests |
| 18:14 | Pairing QR saved/decoded |

### Appendix I — Limitations

- Static-only for the desktop UI and the Go binary logic beyond the disassembled functions; dynamic Windows UI testing (download policy, app lock, screenshot) requires a Windows host with the app running and was not performed.
- The post-auth SSRF internal-fetch step requires a controlled public redirector and was not completed; the primitive and HMAC gate are confirmed.
- `10.10.100.242:38441` became unreachable during testing; its findings reflect the earlier live state.
- The `sec-test` token and admin secret are live test materials; revoke/rotate.

---

*End of report.*
