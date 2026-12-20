---
name: wp-security-architect
description: "Universal, model-agnostic WordPress security auditing and hardening skill for ANY WordPress website on ANY hosting stack (Shared/Hostinger/cPanel/LiteSpeed, Managed WP, VPS/Nginx/Apache, or Serverless/Wasmer Edge). Adapts automatically across 4 access modes: Mode A (SSH + WP-CLI), Mode B (WP REST API / Elementor MCP / Cloudflare API), Mode C (External Zero-Auth Audit), and Combined Mode. Enforces a strict read-only-first protocol, false-positive filtering, hosting-aware tooling (never recommending heavy DB/CPU plugins on constrained serverless hosts), backup-first approvals, and before/after live verification reports."
version: "1.4.0"
license: MIT
compatibility:
  models: ["Gemini", "Claude", "GPT/Codex", "DeepSeek", "Llama", "Any Frontier LLM"]
  runtimes: ["Antigravity", "Claude Code", "Codex", "Cursor", "Windsurf", "Cline", "Aider"]
  wordpress: "6.0+ / 7.x"
  hosting: ["Shared (Hostinger/cPanel/LiteSpeed)", "VPS (Nginx/Apache)", "Managed WP", "Serverless (Wasmer Edge)"]
---

# WP Security Architect

Universal, model-agnostic engineering framework for **auditing, hardening, and verifying** any WordPress website across any hosting provider — from a public URL alone up to full SSH/WP-CLI + REST/MCP + Cloudflare Edge automation.

---

## Core Constitution (Non-Negotiable Rules)

1. **Read-Only First — Zero Unapproved Changes**:
   - Never modify, deactivate, delete, or update any file, plugin, snippet, DNS record, or Cloudflare rule during discovery.
   - Always present a prioritized findings table **separating verified vulnerabilities from false positives and overstated scanner claims**, and obtain explicit user approval before modifying anything.
2. **Backup Before Mutation**:
   - Verify a **real, downloadable off-server backup** exists (never trust stub/mock backup endpoints) before any core update, plugin update, snippet edit, or server configuration change.
3. **Never Hardcode or Leak Secrets**:
   - Never embed passwords, API keys, or static tokens inside PHP code, URL query parameters (`?sync_key=`), or public verification reports.
   - Mask credentials in every printed report and recommend `Application Passwords`, environment variables, or one-way hashes (`password_hash` / `hash_hmac`).
4. **Hosting-Aware Hardening (Match Tools to Resources)**:
   - Detect the hosting architecture **before** recommending plugins or server rules. Never recommend heavy DB/CPU malware scanners (e.g., full-disk Wordfence scans) on constrained serverless/Hobby plans without checking CPU/DB quotas.
5. **Edge-First Defense in Depth**:
   - Static files (`readme.html`, `license.txt`, plugin `readme.txt`), server headers (`X-Powered-By`), and brute-force bot floods hit the edge **before PHP boots**. Block them at Cloudflare/CDN/Nginx/Apache rather than relying solely on WordPress PHP snippets.
6. **Verify Everything Live (Before & After)**:
   - Every claimed fix must be proven with live HTTP status codes, response headers, DNS records, or WP-CLI output using `scripts/verify_wp_fixes.py`.

---

## Step 0: Access & Hosting Mode Detection

Inspect available tools and credentials before starting and select the highest-capability mode:

| Mode | Detected Access | Audit & Hardening Strategy |
| :--- | :--- | :--- |
| **Mode A — Full Server Automation** | `SSH` + `WP-CLI` + filesystem | Run `scripts/harden_wp_cli.php` (read-only first): core/plugin checksums (`core_checksums`), `wp-config.php` (`DISALLOW_FILE_EDIT`, `WP_DEBUG_DISPLAY`, permissions), admin count, risky plugin slugs, PHP files in `uploads/`, backup archive presence, default role, and optional Tutor/Woo flags. Manual step: inspect `.htaccess`/Nginx rules and PHP/error logs directly. |
| **Mode B — API / MCP Mode** | `WP REST API` and/or `Elementor MCP` and/or `Cloudflare API` | Run `scripts/audit_wp_security.py --wp-auth`: plugin inventory (`wp_plugins_inventory`, `wp_risky_plugins`), active snippet secret scan (`wp_snippets_audit`). Manual step: inspect contact form anti-spam/SMTP sender headers, Polylang/SEO/Privacy pages, and apply approved API/WAF fixes. |
| **Mode C — External Zero-Auth Audit** | Public URL only (no credentials) | Run `scripts/audit_wp_security.py`: TLS redirect, security headers, `X-Powered-By`, body-verified sensitive path probes, `xmlrpc.php`, user enumeration, REST index + route reachability, `robots.txt`/`sitemap.xml`, DNS (`SPF`/`DMARC`/`CAA`/`MX`). |
| **Mode D — Combined (Hybrid)** | Any mix of A + B + Cloudflare | Combine automated checks/fixes across every available layer and provide exact click-by-click steps only for human-gated actions (e.g., scanning a `2FA` QR code or pasting an external SMTP key). |

### Reading a report
- Do not upgrade an `INFO` to a finding.
- Do not act on an unverified item without manual confirmation.
- Quote the report's `scope_note` in any client-facing summary.
- Present findings using the 3-section structure: `Confirmed Findings` (`FAIL`/`WARN`), `Needs Site-Owner Review` (internal checks such as updates, backups, `2FA`, roles, plugin settings, WAF rules, and `P1`-priority `INFO` items like direct `/wp-login.php` or open `XML-RPC`), and `Improvements & Housekeeping` (low-impact fingerprinting, obsolete headers, SEO/privacy hygiene).
- Always attach the disclaimer label to `header_grade` (`browser header grade only — excludes updates, backups, 2FA`).
- Treat any `rest_index_exposure` result as evidence about the index listing only (routes may still answer).

---

## Seven-Phase Universal Security Workflow

### Phase 1: Baseline Reconnaissance (Strictly Read-Only)
1. Run `python scripts/audit_wp_security.py <url> --json audit-report.json --md audit-report.md` (add `--wp-auth` only when authorized credentials are supplied via environment variables).
   If `target_cms` reports `target does not look like WordPress; path checks are not meaningful`, stop and inform the user rather than continuing with WordPress-specific advice.
2. Classify the hosting stack from response headers, plugin inventory, and server behavior (`Hostinger/LiteSpeed`, `cPanel/Apache`, `Nginx/VPS`, `Wasmer Edge/Serverless`, `Cloudflare` proxy).
3. Consult `references/hosting-matrix.md` to decide which controls belong at the Edge vs Web Server vs WordPress Plugin layer. If the site runs an LMS, membership, or e-commerce stack (`Tutor LMS`, `LearnDash`, `WooCommerce`), also consult the optional module `references/lms-and-ecommerce-security.md`.

### Phase 2: False-Positive Triage & Secret Review
Before escalating any finding (especially when reviewing third-party AI or automated scan reports):
- Verify every claimed issue against live responses (`HTTP` status, body content, headers, DNS).
- Mark already-mitigated items accurately (e.g., custom login rate limiters that external scanners cannot see without sending failed logins, or `401`-protected MCP/OAuth routes).
- Inspect custom code/snippets (when authorized) for **hidden internal risks**: hardcoded secrets, `?key=` query-param auth, fake backup stubs, unvalidated `wp_upload_bits()`, and missing capability checks (`current_user_can()`).

### Phase 3: Present Prioritized Plan & Obtain Explicit Approval
Present one structured table grouping findings into:
- **P1 (Critical / High)**: Outdated WP core with CVEs (verified internally), public config leaks (e.g., `/wp-json/wasmer/v1/liveconfig`), hardcoded secrets, exposed backups, or active file-manager/DB-admin plugins. *(Never report `2FA` status as a confirmed `P1` from an external scan — route it to `Needs Site-Owner Review`.)*
- **P2 (Medium / Operational)**: Outdated plugins, inactive plugins left on disk, contact forms missing CAPTCHA/Turnstile or verified `SMTP`, `DMARC p=none`, missing `Privacy Policy`, broken social/SEO links.
- **P3 (Hardening / Hygiene)**: `X-Powered-By`, static `readme.html`/`license.txt`, missing `CAA` record, `CSP Report-Only`, non-404 missing asset routes, `/sitemap.xml` redirect to `/sitemap_index.xml`.

### Phase 4: Edge, Network & DNS Hardening First
Read `references/cloudflare-rules-library.md`:
1. Block sensitive config/documentation routes at Cloudflare WAF (`Block`).
2. Protect `/wp-login.php` with `Managed Challenge` (or Rate Limiting) at the edge.
3. Strip `X-Powered-By` and add missing security headers via Transform Rules.
4. Ensure TLS 1.2/1.3, HSTS, valid SSL, and `CAA` record matching active CA(s).

### Phase 5: WordPress Core, Plugins, Auth & Form Hardening
1. **Update gate (per Core Constitution rules 1–2):** Confirm a real, downloadable off-server backup exists, test on staging where available, obtain explicit user approval, update one plugin at a time, and run a smoke test after each update before updating WordPress Core, themes, or the next plugin (never leave inactive file managers or unused plugins on disk).
2. Enable `2FA` (`TOTP` + saved backup codes) — choose lightweight `WP 2FA` on constrained serverless hosts or `Wordfence` only when host CPU/DB resources allow it.
3. Deactivate browser file managers (`WP File Manager`) when not actively in use.
4. Configure **Cloudflare Turnstile** (or reCAPTCHA) on all contact/login forms.
5. Configure **verified outbound SMTP/API email** (e.g., `FluentSMTP` + `Resend` / `Postmark` / `Brevo` / `SES`) using a domain sender address (`contact@domain.com`), confirm real Inbox delivery, then upgrade `DMARC` from `p=none` to `p=quarantine` (and later `p=reject`).

### Phase 6: Internal Code & Site Hygiene
1. Rotate any hardcoded/predictable sync secrets, disable URL query-parameter authentication (`?sync_key=`), enforce header-only auth or native WordPress `Application Passwords`.
2. Ensure `/wp-content/uploads/` blocks PHP execution (server rule in Mode A) and verify backup directories return `403` or are empty.
3. Publish bilingual/localized `Privacy Policy` pages linked in the footer near forms, fix broken external/social links, and redirect `/sitemap.xml` -> `/sitemap_index.xml` (`301`).

### Phase 7: Before/After Live Verification & Handover Report
1. Run `python scripts/verify_wp_fixes.py <url> --before audit-report.json --md verification-report.md`.
2. Confirm every production route (`/` and localized equivalents, blog, single posts, forms, login challenge) still returns expected status codes with zero regressions.
3. Deliver a concise client/reviewer handover `.md` report (with **zero secrets**) and a personal migration/maintenance runbook `.txt` note.
