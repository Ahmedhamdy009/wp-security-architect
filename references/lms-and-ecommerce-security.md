# LMS, Membership & E-Commerce Security Module (Optional / Conditional)

> **Optional Module — Only applies when the site runs an LMS, membership, or e-commerce stack** (for example: `Tutor LMS`, `LearnDash`, `LifterLMS`, `WooCommerce`, `Easy Digital Downloads`). Skip on standard brochure, portfolio, or blog websites.

This module adds production-tested security checks for platforms handling **paid courses, student accounts, exams, protected media/PDFs, coupons, and payment callbacks** — designed to harden security **without breaking live students, enrollments, checkout flows, or video delivery**.

---

## 1. Backup Directory Exposure on Nginx / Non-Apache Hosts

Many WordPress backup plugins (`WPvivid`, `UpdraftPlus`, `All-in-One WP Migration`) drop an `.htaccess` file (`Deny from all`) inside `wp-content/<backup-dir>/`. **Nginx ignores `.htaccess` completely.**

- **Always verify over live HTTP** that backup folders return `403` or `404` (never `200`).
- **Nginx isolated server-block include (example):**

```nginx
location ~* ^/wp-content/(?:wpvividbackups|updraft|ai1wm-backups|backups)/ {
    deny all;
    access_log off;
    log_not_found off;
}

location ~* ^/wp-content/plugins/.*\.txt$ {
    deny all;
    access_log off;
    log_not_found off;
}
```

- **Verify real archives exist:** A scheduled backup plugin with an empty folder is **not** a backup. Confirm at least one non-empty archive exists **and** configure off-server remote storage (S3, Google Drive, R2, or object storage).

---

## 2. Role, Capability & Account Isolation

- [ ] Default registration role is `subscriber` (or lowest-privilege student/customer role) — never `author`, `editor`, or `administrator`.
- [ ] Self-service instructor/vendor signup buttons are disabled unless intentionally required with manual approval.
- [ ] Public student/member profile directories are disabled (`enable_public_profile = off`) unless required, to prevent student enumeration.
- [ ] Guest checkout is reviewed intentionally (`no` for digital courses/accounts so every enrollment ties to a verified user ID).
- [ ] Custom REST or AJAX endpoints enforce `current_user_can()` + object-ownership checks (IDOR protection) so Student A cannot view Student B's orders, invoices, quiz attempts, or certificates by incrementing an ID.

---

## 3. Anti-Account-Sharing & Admin Authentication

- [ ] **Concurrent session limiting** (e.g., `Loggedin - Limit Active Logins` set to `1` active session for students) prevents credential sharing while avoiding aggressive IP-locking that breaks mobile/CGNAT student networks.
- [ ] **2FA for Administrators** (`Wordfence Login Security` or `WP 2FA`):
  - **Safe rollout:** Never force `require-2fa.administrator = 1` before at least one admin account has enrolled a TOTP secret and saved offline backup codes.
- [ ] **Login path hygiene:** If using a custom login slug (`WPS Hide Login`), confirm `/wp-login.php` returns `404` (and update any automated monitors accordingly).

---

## 4. Protected Video, PDF & Lesson Delivery

- [ ] **Signed / expiring URLs or DRM video streaming** (e.g., `Presto Player` + `Bunny Stream` with `Block Direct URL File Access`, `Allowed Referrers`, and basic DRM — or `VdoCipher` for strict screen-capture deterrence).
- [ ] **Never store paid PDFs or handouts in predictable, indexable paths** if access control is required; verify directory listing is disabled and consider signed/proxied downloads.
- [ ] **Disable full-page caching for logged-in users, carts, checkout, quizzes, and dashboards** (`WP Super Cache` / `LiteSpeed Cache` / `Cloudflare Cache Rules`).

---

## 5. Payments, Coupons & Webhooks

- [ ] **Manual activation / BACS:** Keep order fulfillment strictly gated on manual review (`Pending`/`On Hold` -> `Completed`).
- [ ] **One-time activation coupons (100% discount):** Enforce usage limit `1` per coupon AND `1` per user, restricted to the specific course/product, with high-entropy codes (never sequential like `CODE1`, `CODE2`).
- [ ] **Automated payment gateways (future/active):** Verify HMAC/webhook signatures on every callback before marking orders `Completed`, and exempt webhook endpoints from interactive CAPTCHA/Managed Challenge WAF rules.

---

## 6. REST Index Hygiene & Staging DNS Triage

- **Large `/wp-json/` index responses:** Sites running `WooCommerce` + an LMS + page builders often expose `30–40+` REST namespaces and `2–3 MB` of JSON on anonymous `GET /wp-json/` requests. Consider filtering `rest_index` for unauthenticated visitors to hide internal/admin namespaces (`wordfence/v1`, `wp-site-health/v1`, `mcp`, `elementor-ai/v1`) without breaking logged-in clients or storefront checkout.
- **Wildcard/staging DNS domains (`sslip.io`, `nip.io`, `xip.io`):** Missing `SPF`, `DMARC`, and `CAA` records are expected on temporary wildcard domains; treat them as pre-launch **INFO** notes and enforce them immediately once the production domain is attached.

---

## 7. Server-Level (Mode A) Quick Checks

- `wp-config.php` permissions should be `640` or `600` (never world-readable `644`).
- `DISALLOW_FILE_EDIT` set to `true`; `WP_DEBUG` and `WP_DEBUG_DISPLAY` set to `false` in production.
- `ssh`: `PasswordAuthentication no` (key-only).
- `fail2ban`: Active on VPS hosts exposing SSH/web/panel ports.
- `wp core verify-checksums`: Catch truncated/incomplete core extractions (e.g., long paths truncated at 100 chars by legacy archive tools).
- Control panel / FTP / DB ports: Verify `3306`/`33060` (MySQL) are never exposed publicly in host firewall or cloud security groups; disable FTP (`21`) if SFTP is used exclusively.
