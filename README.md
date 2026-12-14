[English](README.md) | [Русский](README.ru.md)

# LLMSanitizer

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4)](https://github.com/sudmed/LLMSanitizer)
[![.NET](https://img.shields.io/badge/.NET-8.0%20LTS-512BD4)](https://dotnet.microsoft.com/download/dotnet/8.0)
[![Network](https://img.shields.io/badge/Network-100%25%20Offline-2EA043)](#security--privacy)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/sudmed/LLMSanitizer)](https://github.com/sudmed/LLMSanitizer/releases)

**LLMSanitizer** is a portable, 100% offline Windows 10/11 desktop utility for sanitizing logs, configuration files (OpenWrt/UCI, Nginx, YAML, JSON, INI, `.env`, stack traces), and arbitrary text before pasting them into LLMs. It provides an interactive Total Commander–style side-by-side **BEFORE / AFTER** diff view with deterministic replacements and one-click AI response restoration.

![LLMSanitizer Interface](docs/screenshot.png)
*Two-pane synchronized editor (`BEFORE` / `AFTER`) with category-based inline highlighting and the collapsible Replacement Map.*

---

## Why LLMSanitizer?

- **CLI secret scanners are built for CI, not interactive troubleshooting:** Running command-line tools on temporary clipboard snippets gives no visual context and makes it tedious to toggle false positives on the fly.
- **Web-based sanitizers defeat the purpose:** Pasting production configs, private keys, or firewall dumps into a third-party website introduces the exact data exposure risk you are trying to avoid.
- **Blind `[REDACTED]` replacement breaks topology:** Replacing every IP, host, and token with an identical `[REDACTED]` tag destroys relationships between nodes, subnets, and endpoints, preventing the LLM from diagnosing routing or configuration bugs.
- **Deterministic, reversible, human-in-the-loop workflow:** LLMSanitizer maps each unique entity to a consistent placeholder (`<IP_LOCAL_1>`) or syntactically valid RFC fake (`10.255.0.1`), lets you inspect every change side-by-side, and restores real values back into the LLM's suggested fix.

---

## Key Features

### 1. Three-Layer Offline Detection Pipeline (No Heavy ML Models)
- **Layer 1 — Structure-Aware / Key-Value Parser:** Masks only the value while preserving keys, delimiters, and quotes across `key = value`, `key: value`, JSON, YAML, INI, `.env`, OpenWrt/UCI (`option <key> '<val>'`, `list <key> '<val>'`), HTTP headers (`Authorization: Bearer/Basic`, `Cookie`, `Set-Cookie`), connection URIs (`scheme://user:pass@host`), and URL query parameters (`?token=...`, `&api_key=...`). Built-in safeguards ignore boolean flags (`0`, `1`, `true`, `false`, `yes`, `no`, `auto`, `enabled`, `disabled`), empty strings, YAML block scalar indicators (`|`, `>`), and LLM token counter keys (`max_tokens`).
- **Layer 2 — Precision Patterns, Checksum Validators & Anti-Noise:**
  - *Network:* Splits IPv4 into private/CGNAT/link-local (`IP_LOCAL`) vs. public (`IP_PUBLIC`) while preserving CIDR suffixes (`/8`..`/32`) and ignoring software versions (`v1.2.3.4`, `1.2.3.4.5`, `Chrome/120.0.6099.109`). Validates IPv6 via `IPAddress.TryParse` with strict rejection of log timestamps (`14:32:10`) and EUI-64 byte dumps. Detects MAC addresses.
  - *Tokens, Keys & Secret URLs:* Multi-line PEM private keys, JWTs, AWS (`AKIA...`), GitHub (`ghp_...`, `github_pat_...`), GitLab (`glpat-...`), OpenAI/Anthropic (`sk-...`), Slack (`xox...`), Stripe (`sk_live_...`), Telegram Bot tokens, Google API keys, HuggingFace tokens, and URLs containing high-entropy token path segments (`SECRET_URL`).
  - *Domains & Internal Hosts:* Masks internal zones (`*.local`, `*.lan`, `*.internal`, `*.corp`, `*.home`, `*.localdomain`, `*.arpa`, `*.intranet`), user-defined corporate domains (with all subdomains), and optionally all external domains not in the allowlist.
  - *Email, Phones & PII:* Email addresses, international and Russian phone numbers (`+7`, `8 (9XX)...`), bank card numbers (**mandatory Luhn checksum validation**), and optional Russian tax/insurance IDs (**INN** 10/12-digit FNS checksum and **SNILS** PFR checksum, disabled by default).
  - *Custom Rules:* User-defined regular expressions with live syntax validation and instant session-wide manual masking (`Ctrl+M`).
- **Layer 3 — Shannon Entropy Detector:** Optional toggleable scanner for 16–256 character tokens using dual entropy profiles: hex identifiers/hashes (`24+` hex chars, default $H \ge 3.3$) and mixed Base64 secrets (`16+` chars with letters + digits, default $H \ge 4.2$), with anti-noise filtering for Unix/Windows file paths, camelCase identifiers, and kebab-case package names.
- **Deterministic Overlap Resolution:** Overlapping matches across layers are resolved by strict priority (`ManualRule` > `CustomRegex` > `PemBlock` > `KeyValueContext` > `SpecificToken` > `Network/PII` > `Entropy`), then by match length, then by start offset. Matching is case-sensitive for secrets/tokens and case-insensitive for domains, IPv6, and MAC addresses.

### 2. Two Replacement Styles
- **Placeholders (Default):** Explicit tags such as `<IP_LOCAL_1>`, `<IP_PUBLIC_1>`, `<IPV6_1>`, `<MAC_1>`, `<SECRET_URL_1>`, `<TOKEN_1>`, `<PASSWORD_1>`, `<DOMAIN_1>`, `<EMAIL_1>`, `<HASH_1>`.
- **Valid Syntax (RFC Fakes):** Preserves strict JSON, YAML, XML, and UCI parser compatibility using RFC-reserved ranges:
  - `IP_LOCAL` → `10.255.0.1`, `10.255.0.2`, ...
  - `IP_PUBLIC` → `192.0.2.1`..`254` (RFC 5737 `TEST-NET-1`, then `198.51.100.x`, `203.0.113.x`)
  - `IPV6` → `2001:db8::1`, `2001:db8::2`, ... (RFC 3849)
  - `MAC` → `02:00:00:00:00:01`, ...
  - `DOMAIN` / `EMAIL` / `SECRET_URL` → `host1.example.invalid`, `user1@example.invalid`, `https://sanitized1.example.invalid/redacted` (RFC 2606)
  - `TOKEN` / `PASSWORD` / `HASH` → `REDACTED_TOKEN_1`, `REDACTED_PASS_1`, `REDACTED_HASH_1`

### 3. Reversible De-Sanitization ("Restore AI Response")
- Keeps a bidirectional `Original <-> Replaced` table in RAM for the active session.
- Paste the LLM's reply into the **Restore AI Response** dialog (or use the system tray action) to substitute all placeholders and RFC fakes back to your real IPs, URLs, and hostnames. Keys are matched in descending length order without chained re-substitution, preventing `<IP_LOCAL_1>` vs. `<IP_LOCAL_10>` prefix collisions.

### 4. Total Commander–Style Dual-Pane UI
- **AvalonEdit Engine:** High-speed rendering on large logs, line numbering, synchronized vertical and horizontal scrolling, Light and Dark themes, and configurable monospace font size.
- **Category Color Coding:** Coral highlighting for detected secrets in the `BEFORE` pane; pastel category badges and highlights (Network, Token/URL, Password, Domain/Other) in the `AFTER` pane.
- **Diff-Only Mode (`±2` context lines):** Collapses unchanged regions into `--- skipped N lines ---` markers for rapid inspection while **Copy All** always copies the complete sanitized document.
- **Interactive Replacement Map:** Collapsible bottom `DataGrid` listing every unique secret, category badge, replacement, and occurrence count. Uncheck any row to immediately unmask a false positive, double-click to jump to its first occurrence, or right-click to add it to the permanent allowlist.
- **File & Drag-and-Drop Support:** Opens files directly or via Drag & Drop with automatic BOM / UTF-8 / Windows-1251 encoding detection.

### 5. Background Tray Workflow & Performance
- **System Tray Resident:** Closing the window (`[X]`) minimizes the app to the Windows system tray. Includes tray menu actions for one-click silent clipboard sanitization and AI response restoration.
- **Global Hotkey (`Ctrl+Alt+S`):** Configurable Win32 hotkey brings the window to the foreground, pastes clipboard text, and runs sanitization immediately.
- **Single-Instance & Native Speed:** `Mutex` + `NamedPipe` activation prevents duplicate instances. SIMD/Span scanners and compiled DFAs process 10,000-line logs in tens of milliseconds; native Win32 clipboard I/O avoids OLE freeze delays.

---

## Before / After Example

**Input (`BEFORE` — fictional OpenWrt UCI snippet):**
```ini
config proxy 'main'
    option ipv6_support '0'
    option upstream_endpoint '203.0.113.42'
    list lan_bypass_ips '192.168.10.241'
    list lan_bypass_ips '192.168.10.160'
    list subscription_url 'https://sub.example-vpn.test/901234567_DemoSubToken_A1B2C3'
    list subscription_url 'http://127.0.0.1/local_rules.txt'
    option active_node 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
```

**Output (`AFTER` — Valid Syntax mode with Entropy enabled):**
```ini
config proxy 'main'
    option ipv6_support '0'
    option upstream_endpoint '192.0.2.1'
    list lan_bypass_ips '10.255.0.1'
    list lan_bypass_ips '10.255.0.2'
    list subscription_url 'https://sanitized1.example.invalid/redacted'
    list subscription_url 'http://127.0.0.1/local_rules.txt'
    option active_node 'REDACTED_HASH_1'
```

<details>
<summary>Show output in <b>Placeholders</b> mode</summary>

```ini
config proxy 'main'
    option ipv6_support '0'
    option upstream_endpoint '<IP_PUBLIC_1>'
    list lan_bypass_ips '<IP_LOCAL_1>'
    list lan_bypass_ips '<IP_LOCAL_2>'
    list subscription_url '<SECRET_URL_1>'
    list subscription_url 'http://127.0.0.1/local_rules.txt'
    option active_node '<HASH_1>'
```
</details>

Notice that boolean `'0'` and the allowlisted localhost URL `http://127.0.0.1/local_rules.txt` remain untouched, while distinct LAN IPs receive distinct deterministic replacements.

---

## Security & Privacy

- **Zero-Network Architecture:** The codebase contains zero networking APIs (`HttpClient`, `WebRequest`, `Sockets` connections, DNS lookups, telemetry, or auto-updaters). Operation is 100% local and offline, verifiable by auditing the source tree.
- **Zero-Leak (RAM-Only Secrets):** Raw input text, sanitized output, manual session rules, and the `SessionVault` mapping table exist **exclusively in process RAM** and are never written to disk, temp files, or logs. Clicking **Clear** wipes the in-memory vault immediately.
- **Portable Configuration:** Only UI preferences, allowlist entries, custom domain names, and user regex patterns are saved to `config.json` next to the executable (with automatic fallback to `%AppData%\LLMSanitizer\config.json` if the application directory is read-only).
- **ReDoS Protection:** Regular expressions use `RegexOptions.NonBacktracking` DFAs or strict `200 ms` execution timeouts alongside linear `ReadOnlySpan<char>` scanners.

---

## Installation & Build

### Prebuilt Releases
Download the latest binary from the [Releases](https://github.com/sudmed/LLMSanitizer/releases) page:
- **`LLMSanitizer-win-x64-standalone.exe`** (~75 MB) — Self-contained single-file executable. Runs out of the box on clean Windows 10/11 x64 systems without installing .NET.
- **`LLMSanitizer-win-x64-dotnet8.exe`** (~3–5 MB) — Framework-dependent single-file executable. Requires the [.NET 8.0 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/8.0) and offers the fastest startup and smallest footprint.

### Build from Source
**Prerequisites:** Windows 10/11 (x64) and [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0).

```bash
git clone https://github.com/sudmed/LLMSanitizer.git
cd LLMSanitizer

# Run unit tests and 10,000-line performance benchmark
dotnet test -c Release

# Option A: Publish self-contained single-file .exe (no runtime required)
dotnet publish LLMSanitizer.App/LLMSanitizer.App.csproj -c Release -r win-x64 \
  --self-contained true \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:PublishReadyToRun=true

# Option B: Publish lightweight single-file .exe (requires .NET 8 Desktop Runtime)
dotnet publish LLMSanitizer.App/LLMSanitizer.App.csproj -c Release -r win-x64 \
  --self-contained false \
  -p:PublishSingleFile=true \
  -p:PublishReadyToRun=true
```

---

## Keyboard Shortcuts

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `Ctrl+Alt+S` | Global (Windows) | Restore window from tray, paste clipboard text, and sanitize immediately (configurable) |
| `Ctrl+V` | Main Window / Left Pane | Paste text from clipboard and trigger sanitization |
| `Ctrl+M` | Left Pane (selection) | **Mask Everywhere** — mask all occurrences of the selected text in the current session |
| `F3` / `Shift+F3` | Left Pane | Jump to next / previous replacement |
| `Ctrl+C` | Left / Right Pane | Copy selected text fragment |
| `Ctrl+Q` | Main Window | Completely exit the application and release tray icon & global hotkey |
| `[X]` (Close button) | Main Window | Hide window to the Windows system tray |

---

## Project Architecture

```text
LLMSanitizer/
├── LLMSanitizer.Core/       # Platform-independent sanitization engine (.NET 8, zero UI dependencies)
│   ├── Models/              # SecretMatch, SanitizeOptions, SanitizeResult, VaultEntry, CustomRule
│   ├── Detectors/           # Layer 1 (KeyValue), Layer 2 (Network, Token, Domain, PII, Custom), Layer 3 (Entropy)
│   │   └── Validators/      # Luhn, INN (FNS), SNILS (PFR), and URL allowlist/token-path validators
│   └── Engine/              # SanitizationPipeline, OverlapResolver (AVL), SessionVault, DeSanitizer, FakeValueGenerator
├── LLMSanitizer.App/        # Windows desktop client (WPF + AvalonEdit + native Win32/NotifyIcon)
│   ├── Controls/            # SanitizerColorizer (O(log N) line transformer) & DiffViewHelper
│   ├── Services/            # ConfigService, ClipboardService (Win32), GlobalHotkeyService, TrayService, SingleInstanceService
│   ├── Themes/              # LightTheme.xaml & DarkTheme.xaml
│   └── Views/               # MainWindow, SettingsWindow, RestoreDialog
└── LLMSanitizer.Tests/      # xUnit test suite (UCI/JSON/YAML tests, anti-noise, round-trip DeSanitizer, 10k-line benchmark)
```

---

## License & Disclaimer

Distributed under the [MIT License](LICENSE).

**Disclaimer:** LLMSanitizer is an engineering aid designed to substantially reduce the risk of accidental credential and topology leaks when working with LLMs. Automated pattern and entropy detection cannot guarantee 100% coverage of arbitrary domain-specific or unstructured secrets. You remain solely responsible for performing a final visual review of the sanitized output before transmitting sensitive data to any external service.