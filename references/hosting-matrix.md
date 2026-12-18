# WordPress Hosting Security Matrix

Security hardening differs fundamentally depending on where WordPress runs. Apply controls at the highest layer your hosting environment actually enforces — never rely on PHP hooks to block static files on edge or static-first servers, and never install heavy database-logging WAF plugins on constrained serverless quotas.

## Quick Comparison Matrix

| Layer / Capability | Shared Hosting (cPanel / LiteSpeed / Hostinger) | Managed WordPress (Kinsta / WP Engine / Cloudways) | VPS / Dedicated (Nginx / Apache) | Serverless / Edge (Wasmer Edge / Containers) |
| :--- | :--- | :--- | :--- | :--- |
| **Static File Blocking (`readme.html`, `license.txt`)** | `.htaccess` + Cloudflare WAF | Host Nginx rules + Cloudflare WAF | Nginx `location` / Apache `.htaccess` + Cloudflare WAF | **Cloudflare WAF mandatory** (edge bypasses PHP) |
| **Hide `X-Powered-By`** | `php.ini` (`expose_php = Off`) or `.htaccess` | Managed automatically or Cloudflare Transform Rule | `expose_php = Off` + `fastcgi_hide_header` | **Cloudflare Transform Rule mandatory** |
| **Core / Plugin Auto-Updates** | Supported (Cron or WP Toolkit) | Managed by host | Supported (WP-CLI + system cron) | Often read-only or ephemeral; update via dashboard/deploy pipeline |
| **Heavy In-App WAF (`Wordfence` / `iThemes`)** | Viable on mid+ tiers (watch inode/CPU limits) | Usually redundant/blocked (host provides WAF) | Viable with tuned DB/memory limits | **Avoid** — can exhaust CPU/DB quotas quickly |
| **Recommended Auth Protection** | `WP 2FA` + Login Rate Limit + Cloudflare Challenge | `WP 2FA` + Host WAF + Cloudflare Challenge | `WP 2FA` + `fail2ban` + Cloudflare Challenge | `WP 2FA` + **Cloudflare Managed Challenge** on `/wp-login.php` |
| **Outbound Email (`PHP mail()`)** | Often throttled or spam-filtered; use SMTP | Frequently disabled; use transactional API | Requires Postfix/DKIM or transactional API | **Silently dropped**; `FluentSMTP` + API/SMTP mandatory |
| **File Editor (`DISALLOW_FILE_EDIT`)** | `wp-config.php` | Usually enforced by host | `wp-config.php` | `wp-config.php` or env config |
| **Cron Execution** | Disable `WP-Cron` + cPanel cron job | Managed server cron | Disable `WP-Cron` + systemd/cron | External uptime/cron pinger or keep-alive |
| **Off-Server Backups** | `UpdraftPlus` / `All-in-One WP Migration` to S3/Drive | Built-in daily snapshots + off-site copy | `restic`/`borg` + DB dump to object storage | **Mandatory external backup** (verify real archive, not stub) |
| **File Manager Plugins** | Remove after use (use cPanel File Manager / SFTP) | Remove (use SFTP) | Remove (use SSH/SFTP) | Deactivate or delete when idle |

## Platform-Specific Playbooks

### 1. Shared Hosting (cPanel / LiteSpeed / Hostinger)

- **Hardening strengths:** Direct `.htaccess` control, built-in `php.ini` editor, native SFTP/SSH (on higher tiers), and reliable auto-updates.
- **Recommended stack:**
  - `Cloudflare` free plan in front (Proxied orange cloud) with WAF rules from `cloudflare-rules-library.md`.
  - `WP 2FA` for all administrator accounts (TOTP + backup codes stored offline).
  - `FluentSMTP` connected to a dedicated transactional email provider (`Resend`, `Postmark`, `AWS SES`, `Brevo`, or `Mailgun`).
  - `LiteSpeed Cache` (if on LiteSpeed) — keep security headers clean and verify cached pages still serve `HSTS` and `X-Frame-Options`.
- **`.htaccess` starter snippet (Apache / LiteSpeed):**

```apache
# Block hidden directories/dotfiles (<FilesMatch> only checks basename, so RedirectMatch handles /.git/config)
RedirectMatch 404 /\.git
RedirectMatch 404 /\.env

# Block sensitive root and config files
<FilesMatch "^(\.env.*|\.git|wp-config\.php|readme\.html|license\.txt|xmlrpc\.php)$">
    Require all denied
</FilesMatch>

# Disable directory listing
Options -Indexes

# Strip X-Powered-By if allowed
<IfModule mod_headers.c>
    Header always unset X-Powered-By
    Header unset X-Powered-By
</IfModule>

# Block PHP execution inside wp-content/uploads
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteRule ^wp-content/uploads/.*\.php$ - [F,L]
</IfModule>
```

### 2. Managed WordPress Hosting

- **Hardening strengths:** Isolated containers, automated daily snapshots, server-level caching and WAF, managed TLS.
- **Watch out for:**
  - Never double-stack conflicting caching or security plugins (`Wordfence` is often banned on managed hosts).
  - Verify whether the host strips `readme.html` and `wp-json/wp/v2/users`; if not, add Cloudflare WAF rules.
  - Ensure staging environments are behind HTTP Basic Auth and `noindex`.

### 3. VPS / Dedicated (Nginx + PHP-FPM)

- **Hardening strengths:** Full control over Nginx, PHP-FPM, firewall (`ufw`), `fail2ban`, and WP-CLI automation.
- **Recommended Nginx server-block rules:**

```nginx
# Hide Nginx & PHP version headers
server_tokens off;
fastcgi_hide_header X-Powered-By;
proxy_hide_header X-Powered-By;

# Block sensitive files
location ~* /(?:readme\.html|license\.txt|wp-config\.php|\.env|\.git) {
    deny all;
    access_log off;
    log_not_found off;
}

# Block plugin readme/changelog files
location ~* ^/wp-content/plugins/.*\.txt$ {
    deny all;
}

# Block XML-RPC unless explicitly required
location = /xmlrpc.php {
    deny all;
    access_log off;
    log_not_found off;
}

# Block PHP execution inside uploads
location ~* ^/wp-content/uploads/.*\.php$ {
    deny all;
}
```

### 4. Serverless / Edge WordPress (e.g., Wasmer Edge)

- **Key constraints:** Low monthly CPU/DB quotas (e.g., 6 CPU-hours/month, 100 MB DB, 1 GB volume on hobby plans), ephemeral or non-standard filesystem routing, and dropped outbound `PHP mail()`.
- **Why edge security is mandatory:**
  - Static files (`readme.html`, `license.txt`, plugin `readme.txt`) are served before WordPress `init` runs.
  - Host diagnostic routes (such as `/wp-json/<host>/v1/liveconfig`) may expose runtime metadata unless blocked at Cloudflare.
  - Heavy security plugins that log every hit to MySQL (`Wordfence` live traffic, aggressive file scanners) can exhaust DB storage and CPU hours within days.
- **Recommended serverless stack:**
  1. `Cloudflare Free` WAF rules (block sensitive paths, `Managed Challenge` on `/wp-login.php`, strip `X-Powered-By`).
  2. `WP 2FA` (zero background scanning overhead).
  3. `Simple Cloudflare Turnstile` on login and public contact forms.
  4. `FluentSMTP` via HTTPS API or SSL SMTP (`465`/`587`).
  5. Regular manual or scheduled off-server backups (`UpdraftPlus` / `All-in-One WP Migration`) verified for real archive size.
- **Migration trigger:** If the site runs commercial forms, frequent editorial publishing, or high traffic, plan a migration to traditional shared hosting (LiteSpeed/cPanel) or a managed VPS where server-level hardening, cron, and full backups operate without tight hobby quotas.

## Outbound Email & DNS Reality Check

- **`Cloudflare Email Routing` is INBOUND ONLY.** It forwards incoming mail to your inbox; it does **not** send outgoing emails from WordPress forms.
- **Never raise `DMARC` to `p=quarantine` or `p=reject` before verifying authenticated outbound SMTP/API delivery.** Otherwise, your own site's contact-form notifications and password resets may be quarantined or dropped.
- **Safe rollout order:**
  1. Verify domain DKIM & SPF with your transactional email provider (`Resend`, `Postmark`, `AWS SES`, `Brevo`, `Mailgun`).
  2. Configure `FluentSMTP` with `From Email` matching your domain (`contact@example.com`).
  3. Send a live test email and verify inbox arrival (not Spam) plus passing `SPF` / `DKIM` headers.
  4. Upgrade `_dmarc` TXT record from `p=none` to `p=quarantine; sp=quarantine`, monitor `rua=` reports, then optionally move to `p=reject`.
