# WP Security Architect

[![License: MIT](https://img.shields.io/badge/License-MIT-2563EB.svg)](LICENSE)
[![Version](https://img.shields.io/badge/Version-1.4.0-10B981.svg)](CHANGELOG.md)
[![WordPress](https://img.shields.io/badge/WordPress-6.0%2B%20%7C%207.x-21759B.svg)](#)
[![Cloudflare](https://img.shields.io/badge/Edge-Cloudflare%20WAF%20%26%20DNS-F38020.svg)](#)
[![Agent Skill Standard](https://img.shields.io/badge/AI%20Skill-Model%20Agnostic-0F172A.svg)](#)

**Universal, model-agnostic AI Agent Skill** for **auditing, hardening, and verifying any WordPress website on any hosting stack** — Shared Hosting (`Hostinger`, `cPanel`, `LiteSpeed`), VPS (`Nginx`, `Apache`), Managed WordPress, or Serverless (`Wasmer Edge`).

Works seamlessly across **Antigravity**, **Claude Code**, **OpenAI Codex**, **Cursor**, **Windsurf**, **Cline**, and any frontier AI model (**Gemini, Claude, GPT, DeepSeek, Llama**).

---

## Why This Skill Exists

Generic WordPress security checklists fail in real production deployments:
- They blindly recommend heavy malware scanners (like full-disk Wordfence scans) on resource-constrained serverless hosts with tiny CPU/DB quotas.
- They try to block static files (`readme.html`, `license.txt`) and strip `X-Powered-By` inside PHP snippets — which fails whenever a CDN or static file server answers before PHP boots.
- They accept automated scanner claims at face value without separating **real vulnerabilities** from **false positives** (like `401`-protected MCP routes or custom login rate limiters).
- They ignore internal risks: hardcoded sync secrets, `?key=` query-param tokens, fake backup endpoints, inactive file managers left on disk, and unverified outbound email (`PHP mail()` dropping leads silently).

**`wp-security-architect`** encodes a strict read-only-first workflow, hosting-aware tool selection, Cloudflare Edge rule templates, a zero-dependency Python security scanner, a before/after verification generator, and a WP-CLI server auditor.

---

## Adaptive Access Modes

| Mode | Access Available | What Runs |
| :--- | :--- | :--- |
| **Mode A — Full Server** | `SSH` + `WP-CLI` + filesystem | Core/plugin checksums, `wp-config.php` flags & permissions, admin count, risky plugins, PHP files in `uploads/`, backup archive folders, default role, optional LMS/Woo flags (`scripts/harden_wp_cli.php`). Manual step: web-server rules and error logs. |
| **Mode B — API / MCP** | `WP REST API` / `MCP` / `Cloudflare API` | Plugin inventory, snippet secret scan (`--wp-auth`, HTTPS only). Manual step: contact form/SMTP/Turnstile audit, header/WAF hardening, cache purge. |
| **Mode C — External Only** | Public URL only | Zero-auth recon: TLS redirect, headers, `X-Powered-By`, body-verified sensitive paths + soft-404 canary, `xmlrpc.php`, user enumeration, REST index + route probes, DNS (`SPF`/`DMARC`/`CAA`/`MX`), sitemap/robots. |
| **Mode D — Combined** | Any mix of A + B + Cloudflare | Full layered hardening across Edge, Server, DNS, and WordPress with explicit human approval gates. |

---

## Repository Structure

```text
wp-security-architect/
├── SKILL.md                                  # Master 7-phase security workflow & rules
├── README.md                                 # Documentation & installation (EN + AR)
├── CHANGELOG.md                              # Version history
├── LICENSE                                   # MIT License
├── .gitignore
├── .github/workflows/tests.yml               # CI (Python 3.10 & 3.12 unittest)
├── references/
│   ├── hosting-matrix.md                     # Hostinger / cPanel / VPS Nginx / Wasmer Edge guidance
│   ├── owasp-wp-checklist.md                 # 32-point WordPress + OWASP audit & false-positive guide
│   ├── cloudflare-rules-library.md           # Copy-paste WAF, Challenge, Header & DNS rules
│   └── lms-and-ecommerce-security.md         # Optional LMS / WooCommerce security module
├── scripts/
│   ├── audit_wp_security.py                  # Zero-dependency external + optional WP REST + DNS scanner
│   ├── verify_wp_fixes.py                    # Before/After delta verification report generator
│   └── harden_wp_cli.php                     # Read-only WP-CLI server auditor
└── tests/                                    # Stdlib fixture servers & unittest suite
```

---

## Installation (All AI Coding Agents)

### Windows (PowerShell)

```powershell
# Antigravity
git clone https://github.com/Ahmedhamdy009/wp-security-architect.git "$env:USERPROFILE\.gemini\config\skills\wp-security-architect"

# Claude Code
git clone https://github.com/Ahmedhamdy009/wp-security-architect.git "$env:USERPROFILE\.claude\skills\wp-security-architect"

# OpenAI Codex
git clone https://github.com/Ahmedhamdy009/wp-security-architect.git "$env:USERPROFILE\.codex\skills\wp-security-architect"

# Universal .agents directory (Cursor / multi-agent CLIs)
git clone https://github.com/Ahmedhamdy009/wp-security-architect.git "$env:USERPROFILE\.agents\skills\wp-security-architect"
```

### macOS / Linux (Bash)

```bash
# Antigravity
git clone https://github.com/Ahmedhamdy009/wp-security-architect.git ~/.gemini/config/skills/wp-security-architect

# Claude Code / Codex / Universal .agents
git clone https://github.com/Ahmedhamdy009/wp-security-architect.git ~/.agents/skills/wp-security-architect
```

---

## Built-In CLI Tools

### 1. Security Auditor (`scripts/audit_wp_security.py`)

Zero external dependencies — uses Python standard library only (`urllib`, `ssl`, `json`, `re`).

```bash
# External zero-auth audit + DNS (SPF/DMARC/CAA/MX) + External Action Plan
python scripts/audit_wp_security.py https://example.com --mode external --md audit-report.md --json audit-report.json

# Internal server audit ONLY (reads local JSON from harden_wp_cli.php; no CLI passwords)
python scripts/audit_wp_security.py https://example.com --mode internal --wp-cli-json server-audit.json --md internal-report.md

# Combined audit (external + internal merged into one Unified Action Plan)
python scripts/audit_wp_security.py https://example.com --mode combined --wp-cli-json server-audit.json --md full-report.md --json full-report.json

# Authenticated WP REST audit (HTTPS only; refuses plain http:// with exit code 3)
export WP_AUTH_USER="your_admin"
export WP_AUTH_APP_PASS="xxxx xxxx xxxx xxxx xxxx xxxx"
python scripts/audit_wp_security.py https://example.com --wp-auth --md audit-report.md --json audit-report.json
```

### 2. Before / After Verifier (`scripts/verify_wp_fixes.py`)

Re-runs the live checks and compares against your baseline `audit-report.json`:

```bash
python scripts/verify_wp_fixes.py https://example.com --before audit-report.json --md verification-report.md
```

| Script | Condition | Exit Code |
| :--- | :--- | :--- |
| `audit_wp_security.py` | Clean run (no `FAIL`, no `WARN`) | `0` |
| `audit_wp_security.py` | Warnings only (`WARN` present, no `FAIL`) | `1` |
| `audit_wp_security.py` | Findings (any `FAIL`) | `2` |
| `audit_wp_security.py` | Refused / invalid invocation (`http://` with `--wp-auth`, missing or invalid `--wp-cli-json`) | `3` |
| `audit_wp_security.py` | Unhandled internal error | `4` |
| `verify_wp_fixes.py` | No `REGRESSED` | `0` |
| `verify_wp_fixes.py` | Non-`P1` `REGRESSED` | `1` |
| `verify_wp_fixes.py` | Any `P1 REGRESSED` | `2` |
| `verify_wp_fixes.py` | Refused to run (`http://` with `--wp-auth`) | `3` |
| `verify_wp_fixes.py` | Unhandled internal error | `4` |
| `harden_wp_cli.php` | No `FAIL` | `0` |
| `harden_wp_cli.php` | Any non-`P1` `FAIL` | `1` |
| `harden_wp_cli.php` | Any `P1 FAIL` | `2` |

### 3. WP-CLI Server Auditor (`scripts/harden_wp_cli.php`)

For **Mode A (`SSH + WP-CLI`)** sites — strictly read-only audit reporting `wp-config.php` flags, active/inactive plugins, admin accounts, uploads PHP check, and backup exposure:

```bash
wp --path=/var/www/your-site eval-file scripts/harden_wp_cli.php
wp --path=/var/www/your-site eval-file scripts/harden_wp_cli.php -- --report=json
```

---

## التثبيت والاستخدام السريع (بالعربية)

مهارة عامة مستقلة عن النموذج لفحص وتأمين **أي موقع ووردبريس على أي استضافة** (سواء استضافة مشتركة مثل هوستنجر، أو خادم خاص، أو استضافة سحابية)، وتعمل على **ثلاث طبقات**: السحابة الأمامية، الخادم، وووردبريس.

* **استخدامها مع وكيل الذكاء الاصطناعي:** ثبّت المهارة في مجلد مهارات الوكيل، ثم أعطه رابط الموقع (أو الرابط مع الصلاحيات) واطلب منه الفحص والتأمين باستخدام المهارة: `wp-security-architect`
* **مبدأ الأمان الإلزامي:** فحص للقراءة فقط أولاً، ثم جدول يفصل بين الثغرات الحقيقية والإنذارات الكاذبة، ولا يُنفذ أي تعديل قبل أخذ نسخة احتياطية وموافقة المالك الصريحة.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
