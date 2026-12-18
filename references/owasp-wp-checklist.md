# WordPress OWASP & Hardening Checklist

Use this prioritized checklist to audit any WordPress site systematically without missing high-impact risks or wasting time on false positives.

## Priority Definitions

- **P1 (Critical / Immediate):** Active exposure of secrets, admin takeover risk, broken authentication, unauthenticated config leaks, or remote code execution vectors. Fix immediately.
- **P2 (High / Hardening):** Information disclosure, spam/abuse vectors, missing edge defenses, email deliverability/spoofing risks, or stale core/plugins. Fix in the current sprint.
- **P3 (Best Practice / Hygiene):** Privacy/legal links, canonical sitemap redirects, optional CSP tightening, and long-term maintenance hygiene.

---

## P1 — Critical Security Controls

- [ ] **No hardcoded secrets in snippets or themes** — Search custom snippets (`Code Snippets`, `functions.php`, `mu-plugins`) for static API keys, webhook tokens, or DB passwords. Replace with rotated, high-entropy random tokens stored in environment variables or dedicated config constants.
- [ ] **No authentication secrets in URL query strings** — Reject `?sync_key=`, `?token=`, or `?api_key=` on custom REST/admin endpoints. Require HTTP headers (e.g., `X-Custom-Key`) and verify with `hash_equals()`.
- [ ] **Enforce 2FA for all Administrator accounts** — Activate `WP 2FA` (or equivalent TOTP plugin) with offline backup codes.
- [ ] **Protect `/wp-login.php`** — Apply `Cloudflare Managed Challenge` or host-level rate limiting + `Turnstile`/captcha.
- [ ] **Remove dangerous file-manager plugins** — Uninstall unused `file-manager-advanced`, `wp-file-manager`, or duplicate database editors. If temporarily required, keep deactivated and delete immediately after use.
- [ ] **Block sensitive dotfiles and configs** — Confirm `/.env`, `/.git/config`, `/wp-config.php`, and `/wp-config.php.bak` return `403` or `404` (never `200`).
- [ ] **Block host-specific diagnostic endpoints** — Confirm routes such as `/wp-json/wasmer/v1/liveconfig` or debug status pages return `403`/`404`.
- [ ] **Verify real off-server backups** — Confirm backup handlers are not stubs/mocks and at least one recent full archive (DB + `wp-content`) is downloadable and restorable off-server.
- [ ] **No PHP execution in `wp-content/uploads/`** — Confirm `.php` files inside uploads are blocked at server/edge level.
- [ ] **Validate all custom file uploads** — Restrict MIME types, file extensions, sizes, and verify nonces/capabilities (`current_user_can()` + `check_admin_referer()` / `permission_callback`).

---

## P2 — High-Value Hardening

- [ ] **Keep WordPress Core, active plugins, and active theme updated** — Remove unused default plugins (`Hello Dolly`, inactive themes except one fallback).
- [ ] **Block version-disclosure files at the edge** — Return `403`/`404` for `/readme.html`, `/license.txt`, and `/wp-content/plugins/*/readme.txt`.
- [ ] **Strip `X-Powered-By` response header** — Remove PHP/framework version fingerprints via Cloudflare Transform Rule or server config.
- [ ] **Baseline HTTP Security Headers** — Verify presence of:
  - `Strict-Transport-Security` (HSTS)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: SAMEORIGIN` (or `DENY`)
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `Permissions-Policy` (restrict unneeded camera/mic/geolocation APIs)
- [ ] **Disable or restrict `xmlrpc.php`** — Block if Jetpack/mobile app XML-RPC is unused.
- [ ] **Prevent user enumeration** — Check `/wp-json/wp/v2/users` and `/?author=1`. Restrict anonymous enumeration if exposing admin usernames.
- [ ] **Protect public forms against bots** — Deploy `Cloudflare Turnstile` (Managed or Invisible) on contact, newsletter, comment, and login forms.
- [ ] **Authenticated outbound email** — Install `FluentSMTP` + verified transactional provider (`Resend`, `Postmark`, `SES`, `Brevo`, `Mailgun`). Confirm `From Email` matches the site domain and arrives in Inbox.
- [ ] **Upgrade DNS email authentication** — Verify `SPF` (and `DKIM` — DKIM needs the provider's selector; not checked by the script: ask the client for it), then upgrade `_dmarc` from `p=none` to `p=quarantine; sp=quarantine`.
- [ ] **Add DNS `CAA` record** — Restrict certificate issuance to your authorized CA(s) (e.g., `0 issue "letsencrypt.org"`).
- [ ] **Disable in-admin file editing** — Set `define('DISALLOW_FILE_EDIT', true);` in `wp-config.php`.
- [ ] **Disable `WP_DEBUG_DISPLAY` in production** — Log errors to a non-public file (`WP_DEBUG_LOG`), never render stack traces to visitors.

---

## P3 — Privacy, SEO & Operational Hygiene

- [ ] **Publish bilingual / localized Privacy Policy** — Ensure `/privacy-policy/` (and translated equivalents) exist, return `200`, and are linked in the global footer across all templates.
- [ ] **Fix broken or mismatched social/contact links** — Compare footer/header links across language versions to catch typos or dead URLs.
- [ ] **Canonical sitemap redirect** — Redirect `/sitemap.xml` (`301`) to `/sitemap_index.xml` when using `Rank Math` or `Yoast SEO`.
- [ ] **Verify `robots.txt`** — Confirm `/wp-admin/` is disallowed (allowing `admin-ajax.php`) and `Sitemap:` points to the canonical index URL.
- [ ] **Consistent HTTPS canonicalization** — Verify `http://` and non-canonical `www`/apex host redirect cleanly (`301`) to a single `https://` origin.
- [ ] **Content-Security-Policy (CSP)** — Start in `Content-Security-Policy-Report-Only` mode before enforcing, especially on Elementor/GTM sites where inline scripts are common.

---

## Optional Module — Custom Sync / Automation REST APIs (Conditional)

> **Applies only if** the site uses custom REST APIs, webhooks, or external automation integrations (such as Google Sheets sync, custom CRM connectors, or headless publishing scripts). Skip if the site uses standard WordPress only.

- [ ] **State-changing routes accept `POST`/`PUT`/`DELETE` only** — Never register `GET` on routes that trigger backups, purge caches, block IPs, upload files, or mutate content (prevents accidental triggers via links, crawlers, or prefetching).
- [ ] **Audit `permission_callback` on every custom route** — Verify every non-public route enforces a real auth/capability check (no omitted callback and no accidental `__return_true` on data or write endpoints).
- [ ] **Header-only API key authentication** — Reject secrets passed via URL query strings (`?sync_key=`, `?token=`, `?api_key=`). Compare header secrets with `hash_equals()`.
- [ ] **Filter anonymous `/wp-json/` index discovery** — Use the `rest_index` filter (only when `! is_user_logged_in()`) to strip internal/sensitive namespaces (sync APIs, MCP, Code Snippets, backup plugins, hosting diagnostics) from the public directory without breaking authenticated clients or direct auth-gated routes — this hides names only; the routes still answer, so restrict the route itself.
- [ ] **Validate outbound demo / portfolio links** — Check all external showcase links for valid TLS certificates (no expired certs or hostname mismatches).

---

## False-Positive Triage Guide

Automated external scanners frequently flag benign WordPress behaviors. Verify each finding before reporting or changing production code:

| Common Scanner Flag | Why It Is Often a False Positive | How to Confirm |
| :--- | :--- | :--- |
| **`401 Unauthorized` on `/wp-json/...` (MCP / OAuth / custom API)** | Intentional auth gate returning `401` to anonymous callers is **correct security behavior**. | Verify an unauthenticated request returns `401`/`403` and no sensitive data in the JSON body. |
| **"No Rate Limiting Detected" on `/wp-login.php`** | External probes may only see `200` or Cloudflare challenge without actually hitting the threshold. | Check `cf-mitigated: challenge` header or Cloudflare Security Events; verify `WP 2FA` + app lockout. |
| **Missing `alt` text on `<img>` tags with `data:image/svg+xml`** | Caching/lazy-load plugins (`WP Rocket`, `LiteSpeed`) inject base64 SVG placeholders before hydration. | Inspect `data-lazy-src` and the real `alt` attribute on the original `<img>` element. |
| **Exposed plugin slug in HTML/CSS asset URLs** | Public WordPress themes/plugins must serve CSS/JS from `/wp-content/plugins/<slug>/`. | Normal unless `readme.txt` exposes exact vulnerable version numbers or directory listing is enabled. |
| **Inactive plugin flagged as "High Risk"** | Deactivated plugins do not execute PHP hooks during normal page requests. | Still recommend deleting unused plugins (especially file managers) to eliminate disk/supply-chain risk. |
| **Missing `CSP` header flagged as Critical** | Strict CSP often breaks `Elementor`, `GTM`, or inline theme scripts unless carefully tuned. | Downgrade to **P3**; recommend `Report-Only` rollout rather than blind blocking. |
| **Duplicate `sitemap.xml` returning `404` when `sitemap_index.xml` is `200`** | SEO plugins (`Rank Math`, `Yoast`) use `/sitemap_index.xml` as canonical. | Add a clean `301` redirect from `/sitemap.xml` to `/sitemap_index.xml`. |
