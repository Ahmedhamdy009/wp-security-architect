# Cloudflare Rules Library for WordPress

Copy-paste ready rules for **Cloudflare Free** (Ruleset Engine) and DNS hardening. Replace `example.com` and paths to match your target site.

---

## 1. WAF Custom Rule — Block Sensitive WordPress & Host Paths

- **Path:** `Security` -> `WAF` -> `Custom rules` -> `Create rule`
- **Rule name:** `Block Sensitive WP Paths`
- **Action:** `Block`
- **Expression (click "Edit expression" and paste):**

```text
(http.request.uri.path eq "/readme.html") or
(http.request.uri.path eq "/license.txt") or
(http.request.uri.path eq "/wp-config.php") or
(http.request.uri.path eq "/.env") or
(http.request.uri.path contains "/.git/") or
(http.request.uri.path contains "/wp-content/plugins/" and http.request.uri.path contains "/readme.txt") or
(http.request.uri.path contains "/wp-json/wasmer/v1/liveconfig")
```

> **Optional addition:** Append `or (http.request.uri.path eq "/xmlrpc.php")` if you do not use Jetpack or the WordPress mobile app.

---

## 2. WAF Custom Rule — Protect `/wp-login.php`

- **Path:** `Security` -> `WAF` -> `Custom rules` -> `Create rule`
- **Rule name:** `Protect WP Login`
- **Action:** `Managed Challenge`
- **Expression:**

```text
(http.request.uri.path eq "/wp-login.php")
```

> **Why `Managed Challenge` instead of `Block`?** You keep access from any network/IP without locking yourself out on dynamic IPs, while automated credential-stuffing bots are stopped at the edge. Verification header returned to automated clients: `cf-mitigated: challenge` (typically HTTP `403`).

### Note on `Bot Fight Mode` vs. SEO / AI Search (`AEO` / `GEO`)

On **Cloudflare Free**, `Security` -> `Settings` -> `Bot traffic` -> `Bot Fight Mode` is a blunt toggle that cannot be bypassed by custom WAF Skip rules. Leaving it `ON` can challenge automated uptime monitors, link checkers, API clients, and non-browser AI crawlers even when `robots.txt` invites them. If you already enforce:
- `Managed Challenge` on `/wp-login.php`
- `Block` on sensitive WP paths
- `WP 2FA` on administrator accounts
- `Cloudflare Turnstile` on login and contact forms

…prefer keeping **`Bot Fight Mode` `OFF`** and monitoring legitimate bot access in **`AI Crawl Control` -> `Overview`**.

---

## 3. Transform Rule — Strip `X-Powered-By`

- **Path:** `Rules` -> `Overview` -> `Create rule` -> `Response Header Transform Rule` (or `Rules` -> `Transform Rules` -> `Modify Response Header` -> `Create rule`)
- **Rule name:** `Strip X-Powered-By`
- **When incoming requests match:** `All incoming requests`
- **Then:** `Remove` -> Header name: `X-Powered-By`
- **Click:** `Deploy`

---

## 4. Transform Rule — Add Baseline Security Headers (Optional)

If your origin host does not already set security headers, add them via a second **Response Header Transform Rule** (`Set static`):

| Header Name | Recommended Value |
| :--- | :--- |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |

> **Note:** Enable **HSTS** in Cloudflare under `SSL/TLS` -> `Edge Certificates` -> `HTTP Strict Transport Security (HSTS)` rather than duplicating it manually in a Transform Rule. Start with `Max Age Header: 6 months`, `Apply to subdomains: Off` (unless all subdomains support HTTPS), and `No-Sniff: On`.

---

## 5. Cloudflare Turnstile (Forms & Login Protection)

- **Path:** Account Home -> `Turnstile` -> `Add widget`
- **Widget name:** `example.com`
- **Hostname management:** Add `example.com` and `www.example.com`
- **Widget mode:** `Managed` (recommended balance of UX and security) or `Invisible`
- **WordPress plugin:** `Simple Cloudflare Turnstile` (free, lightweight)
  - Paste `Site Key` and `Secret Key`
  - Enable on: `WordPress Login`, `Password Reset`, `Comments`, and your active form plugin (`Elementor Forms`, `WPForms`, `CF7`, `Fluent Forms`, etc.)

---

## 6. DNS Security Records

### DMARC Rollout (Do NOT skip Stage 1 -> Stage 2)

| Stage | Record Type | Name | Content | When to Use |
| :--- | :--- | :--- | :--- | :--- |
| **1. Monitor** | `TXT` | `_dmarc` | `v=DMARC1; p=none; sp=none; rua=mailto:contact@example.com` | Before SMTP/DKIM is verified |
| **2. Quarantine** | `TXT` | `_dmarc` | `v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:contact@example.com` | **After** `FluentSMTP` + SPF + DKIM pass live test |
| **3. Reject** | `TXT` | `_dmarc` | `v=DMARC1; p=reject; sp=reject; rua=mailto:contact@example.com` | Optional, after 2–4 weeks of clean `rua=` reports |

### CAA Record (Restrict Certificate Issuance)

- **Type:** `CAA`
- **Name:** `@` (root domain)
- **Flags:** `0`
- **Tag:** `issue`
- **CA domain name:** `letsencrypt.org`

> If your host or Cloudflare issues certificates via Google Trust Services or DigiCert, add additional `CAA` records (e.g., `pki.goog` or `digicert.com`) so automated TLS renewals never fail.

---

## 7. Quick Verification Commands (Zero-Browser)

```bash
# 1. Verify blocked sensitive paths return 403
curl -I https://www.example.com/readme.html
curl -I https://www.example.com/license.txt

# 2. Verify Managed Challenge on wp-login.php
curl -I https://www.example.com/wp-login.php | grep -i "HTTP/\|cf-mitigated"

# 3. Verify X-Powered-By is stripped
curl -I https://www.example.com/ | grep -i "x-powered-by" || echo "Clean: header absent"

# 4. Verify DNS DMARC & CAA via Cloudflare DoH
curl -s "https://cloudflare-dns.com/dns-query?name=_dmarc.example.com&type=TXT" -H "accept: application/dns-json"
curl -s "https://cloudflare-dns.com/dns-query?name=example.com&type=CAA" -H "accept: application/dns-json"
```
