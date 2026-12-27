[English](README.md) | [Русский](README.ru.md)

# LLM-Sanitizer

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4)](https://github.com/sudmed/LLMSanitizer)
[![.NET](https://img.shields.io/badge/.NET-8.0%20LTS-512BD4)](https://dotnet.microsoft.com/download/dotnet/8.0)
[![Network](https://img.shields.io/badge/Network-100%25%20Offline-2EA043)](#security)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/sudmed/LLMSanitizer)](https://github.com/sudmed/LLMSanitizer/releases)

**LLMSanitizer** is a portable, 100% offline Windows 10/11 desktop utility that helps you quickly strip IP addresses, domains, passwords, tokens, and other sensitive data from logs, configs, and notes before sending them to an LLM (ChatGPT, Claude, Gemini, etc.).

<p align="center"><a href="docs/screenshot-en.png"><img src="docs/screenshot-en.png" alt="LLMSanitizer Interface" width="960"></a></p>

---

## Why Use It

- **Online tools shouldn't see your configs:** Pasting logs with passwords and internal addresses into a third-party website creates the exact leak you are trying to prevent.
- **CLI scanners aren't great for quick chat paste:** When you want to glance over a log, uncheck a couple of false positives, and copy the clean result, a side-by-side window is much faster and safer.
- **Plain `[REDACTED]` breaks context:** If every IP and hostname turns into the same `[REDACTED]` tag, the LLM loses track of which server talks to which. Here, every unique value gets its own numbered replacement, and you can restore the AI's reply back to real values in one click.

---

## Features

### Total Commander–Style Interface
- **Side-by-side BEFORE / AFTER panes** with line numbers, synchronized scrolling, and color-coded highlights.
- **Diff-only mode:** Hides unchanged lines so you can review huge logs quickly. **Copy All** always copies the full sanitized text.
- **Notepad++–style text search (`Ctrl+F`):** Local `Ctrl+F` shortcut automatically fills in the selected text and selects the active **BEFORE** or **AFTER** pane. Supports Match Case, Whole Words, Regular Expressions (with ReDoS-safe 200 ms timeout and live syntax validation), Wrap Around, scope switching (`BEFORE`, `AFTER`, or `Both panes`), live match counter (`3 of 15`), `Enter` / `Shift+Enter` / `Esc` navigation, and a **detachable floating search window (`↗` / `↙`)** that stays above the main app window without covering other programs.
- **Replacement Map:** Collapsible table at the bottom listing every detected secret. Turn off any false positive with a single checkbox, or right-click a row to create wildcard rules.
- **Right-click Allowlist, Blacklist & Wildcard Templates (`*`):** Right-click any selected text — or right-click directly on a detected secret/placeholder **without selecting** — in **both BEFORE and AFTER panes** (in Full and Diff-only modes) to add exact values or open **By template ▸** (also available in the Replacement Map). Up to 5 smart `*` templates are suggested automatically (for UUIDs/tokens, domains like `*.example.net` / `eu*.example.net`, IPv4 subnets `10.20.30.*`, and emails `*@corp.ru`), opening a compact dialog with live match counters for session or permanent Allowlist/Blacklist rules. Both lists can also be edited in Settings.
- **Everyday conveniences:** Drag & Drop files (auto-detects UTF-8 and Windows-1251), Light and Dark themes, tooltips on buttons and filters, and background system tray mode (closing with `[X]` hides the window to the tray; the tray menu lets you sanitize the clipboard or restore an AI reply in one click).

### What It Detects and Masks
- **Network:** Private and public IPv4 addresses (preserving `/24` CIDR masks), IPv6, and MAC addresses (including Cisco format `00ab.cdef.1122`).
- **Domains & hosts:** All real domains except those in the allowlist (Google, GitHub, Apple, Microsoft, etc.), hostnames in shell prompts (`user@host:`), and domains in `search`/`domain` directives. Filenames (`resolv.conf`) and SQL tables (`public.org`) are left untouched.
- **Passwords & credentials:** `key=value` and `key: value` pairs in both English and Russian (`Пароль`, `Пароль ЭЦП`, `Ключ активации`, `Логин`, `Владелец`, `Сертификат`), `email:password` and `login:password` pairs, bracket/dictionary syntax (`gitlab_rails['db_password']`), inline CLI/MikroTik parameters (`user=...`, `serial number`, `software id`), HTTP auth headers, and standalone complex passwords.
- **Tokens, keys & proxy links:** PEM private keys, JWTs, AWS / GitHub / GitLab / OpenAI / Telegram / Stripe / Slack tokens, certificate thumbprints, subscription URLs with tokens, and proxy URIs (`vless://`, `hysteria2://`, `trojan://`, `ss://` — masks the UUID/token and server while keeping query parameters intact).
- **Personal data (PII):** Emails, phone numbers, usernames in home paths (`/home/ivanov`, `C:\Users\ivanov`), bank card numbers (validated by Luhn checksum and card network prefix), plus optional Russian INN and SNILS detectors (can be enabled in Settings).
- **Entropy (optional toggle):** Catches random high-entropy hashes and non-standard tokens that don't match fixed patterns. Off by default; enable whenever needed.
- **Custom rules & wildcards (`*`):** Add your own regular expressions and internal domains in Settings, or use `*` wildcard patterns in both the Allowlist and Blacklist (`?` is treated as a literal character so URLs work safely).

### Two Replacement Styles & AI Reply Restore
- **Placeholders:** `<IP_LOCAL_1>`, `<DOMAIN_1>`, `<PASSWORD_1>`, `<TOKEN_1>`.
- **Valid Syntax:** Uses RFC-reserved test addresses (`10.255.0.1`, `192.0.2.1`, `2001:db8::1`, `host1.example.invalid`, `REDACTED_PASS_1`) so JSON, YAML, XML, and network configs stay syntactically valid.
- **Restore AI Response:** When the LLM sends back a fixed config containing placeholders or fake addresses, click **Restore AI Response**, paste the reply, and your real IPs, domains, and links are put right back in place.

---

## Screenshots

### Text Search (`Ctrl+F`) with Regex Highlighting
<a href="docs/screenshot-search-en.png"><img src="docs/screenshot-search-en.png" alt="LLMSanitizer Text Search" width="680"></a>

### Wildcard Rule Pattern Dialog (`*`)
<a href="docs/screenshot-wildcard-en.png"><img src="docs/screenshot-wildcard-en.png" alt="LLMSanitizer Wildcard Pattern Dialog" width="480"></a>

### Settings & Interface Language
<a href="docs/screenshot-settings-en.png"><img src="docs/screenshot-settings-en.png" alt="LLMSanitizer Settings" width="560"></a>

---

## Before / After Example

**Before (fictional config snippet):**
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

**After (Valid Syntax mode, with Entropy enabled):**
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

The `'0'` flag and localhost address `127.0.0.1` remain untouched, while each unique IP and subscription URL gets its own consistent replacement.

---

## Security

- **100% offline:** Zero network calls, telemetry, or update checks in the codebase. Clickable hyperlinks are disabled inside the editors so you can't accidentally open a URL in your browser.
- **RAM-only secrets:** Your input text, sanitized output, and replacement map stay strictly in memory and are never written to disk. Clicking **Clear** or exiting wipes them immediately.
- **Portable settings:** `config.json` is stored next to the `.exe` (or in `%AppData%\LLMSanitizer\` if the folder is read-only) and saves only your theme, allowlist/blacklist, and custom rules.

---

## Installation & Build

### Download a Ready-Made `.exe`
Grab the latest release for Windows 10/11 (x64) from the [Releases](https://github.com/sudmed/LLMSanitizer/releases) page:

- **`LLMSanitizer-win-x64-standalone.exe`** (~75 MB) — Self-contained executable; runs on any Windows 10/11 PC without installing .NET.
- **`LLMSanitizer-win-x64-dotnet8.exe`** (~3–5 MB) — Lightweight build if you already have [.NET 8.0 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/8.0) installed.

### Build from Source
Requires Windows 10/11 (x64) and [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). Run in PowerShell:

```powershell
git clone https://github.com/sudmed/LLMSanitizer.git
cd LLMSanitizer

# Run unit tests
dotnet test -c Release

# Standalone .exe (no .NET required on target PC)
dotnet publish LLMSanitizer.App\LLMSanitizer.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishReadyToRun=true -o .\dist

# Lightweight .exe (requires .NET 8 Desktop Runtime)
dotnet publish LLMSanitizer.App\LLMSanitizer.App.csproj -c Release -r win-x64 --self-contained false -p:EnableCompressionInSingleFile=false -p:PublishSingleFile=true -p:PublishReadyToRun=true -o .\dist
```

---

## Project Structure

- `LLMSanitizer.Core` — Detection and sanitization engine (pure .NET 8, no UI dependencies).
- `LLMSanitizer.App` — Windows desktop app (WPF + AvalonEdit + system tray).
- `LLMSanitizer.Tests` — Automated tests for configs, logs, false positives, and response restoration.

---

## License & Note

Licensed under the [MIT License](LICENSE).

This tool significantly reduces the chance of leaking secrets, but no automatic filter can guarantee 100% detection of every custom or unusual string. Always give the right pane and Replacement Map a quick visual check before pasting sensitive text into an external AI service.
