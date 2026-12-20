# Changelog

All notable changes to `wp-security-architect` are documented in this file.

## [1.4.0] - 2026-12-20

### Added
- Value-based HTTP security header grading (`evaluate_csp`, `compute_header_grade`) explicitly labeled `"browser header grade only — excludes updates, backups, 2FA"`.
- `/?author=1` redirect leak check and `/author-sitemap.xml` check for user enumeration.
- REST namespace classification (`core` vs `plugin_or_custom`), `application-passwords` detection, and security-plugin presence routing to `Needs Site-Owner Review`.
- Structured Markdown report sections: `Confirmed Findings`, `Needs Site-Owner Review`, and `Improvements & Housekeeping`.
- Acceptance test suite in `tests/test_v140.py` covering every requirement from the 2026-12-20 two-site trial brief.

### Changed
- `Content-Security-Policy: upgrade-insecure-requests` alone is now `WARN` ("effectively empty"), never `PASS`.
- `X-XSS-Protection` is reported as obsolete `INFO` only; `X-Powered-By` / `X-Platform` / `readme.html` / `license.txt` are low-severity fingerprinting `INFO` notes under Improvements.
- Sensitive paths returning `403`/`401` report `"Not readable from outside (blocked); existence unconfirmed"`; canary/`404` report `"No evidence of exposure"`.
- Login page and XML-RPC (`GET` only, no `POST`) state observable surface without claiming 2FA/rate-limit verdicts.
- Privacy page and form anti-spam checks use `"not visible"` wording instead of `"absent"`.
- Exit codes for `audit_wp_security.py` now cleanly separate CI outcomes: `0` = clean (no `FAIL`/`WARN`), `1` = warnings only (`WARN`, no `FAIL`), `2` = findings (any `FAIL`), `3` = refused / invalid invocation (e.g. `http://` with `--wp-auth`, missing/invalid `--wp-cli-json`), `4` = unhandled internal error. (`verify_wp_fixes.py` also uses `3` for refusal and `4` for internal errors.)
- Unified version string to `1.4.0` in `SKILL.md` and `scripts/harden_wp_cli.php`.

### Fixed
- `evaluate_csp` now returns `WARN` (never `PASS`) for `'unsafe-inline'`, `'unsafe-eval'`, or wildcard `*` in `default-src`/`script-src`/`frame-ancestors`.
- `/wp-json/` index parser validates JSON object and `namespaces` list/element types before inspection so malformed responses never crash before reports are written.
- Authenticated WP REST calls (`--wp-auth`) now follow redirects strictly over `HTTPS` within the same origin host, preventing `Authorization` header leakage on HTTP downgrade or cross-host redirects.
- Failed network probes (`status == 0`) on `/?author=1`, `/author-sitemap.xml`, `oEmbed`, and `/wp-json/` now report `WARN` instead of false `PASS`.
- `--max-seconds` budget is now enforced inside the REST namespace probing loop and before the DNS section.
- DNS checks skip literal IP targets (no bogus `P2 FAIL "DMARC record missing"` on `127.0.0.1`).
- Added `REMEDIATION_MAP` entries for `header_permissions_policy` and `header_content_security_policy`, and populated `evidence` on `wp_risky_plugins` `P1 FAIL`.
- `scripts/harden_wp_cli.php` avoids `GLOB_BRACE` (for musl/Alpine portability) and catches `UnexpectedValueException` when traversing `uploads/`.
- Aligned `SKILL.md` Phase 3 with v1.4.0 (2FA is routed to `Needs Site-Owner Review`, never asserted externally as `P1`).

## [1.3.0] - 2026-12-18

### Added
- Three audit modes: `--mode external` (default), `--mode internal` (`--wp-cli-json <path>` only, zero CLI password flags), and `--mode combined` (merges external + internal).
- Concise one-line `remediation` and prioritized `Action Plan` section (`External`, `Internal`, or `Unified`) in Markdown and JSON reports.
- Safe same-host / `www` redirect following (`301`/`302`/`307`/`308`, max 3 hops) for sensitive path, REST, and oEmbed probes.
- TLS certificate expiry check (`ssl` stdlib), HSTS `max-age` quality check, and lightweight `oEmbed` `author_name` check.
- Unit tests in `tests/test_v130.py` covering modes, action plan, `308` redirect, `verify_wp_fixes.py` HTTP refusal, and WAF homepage handling.

### Fixed
- `verify_wp_fixes.py` now refuses `--wp-auth` over plain `http://` with exit code `2`.
- `harden_wp_cli.php` no longer prints administrator usernames or emails and exits `0`/`1`/`2` based on findings.
- CI matrix updated to Python `3.10` and `3.12` with `fail-fast: false`.
- WAF-challenged homepage (`403`/`503` with `cf-ray` / `cf-mitigated`) reports `INFO` instead of false `P1 FAIL`.

## [1.2.0] - 2026-12-18

### Added
- Soft-404 canary and body-signature verification for all sensitive path probes (`GET`, capped at 64 KB) with per-path SHA-256 hashes.
- Direct route probing for indexed REST namespaces (`rest_routes_reachable`).
- Stdlib `unittest` suite with three fixture servers (`CatchAll200`, `RealFiles`, `ForbiddenAll`) and GitHub Actions CI (`3.9`, `3.12`).
- Scope note, severity legend, `target_cms` detection, `--max-seconds` wall-clock cap, and `core_checksums` check in `harden_wp_cli.php`.

### Changed
- `--wp-auth` refuses plain `http://` targets with exit code `2`.
- Secret masking hides the full value (`*** (len=N)`).
- Meaningful exit codes (`0` = no FAIL, `1` = non-P1 FAIL/REGRESSED, `2` = P1 FAIL/REGRESSED or refused).
- Stable `wp_risky_plugins` check ID and printed `REMOVED=<n>` count in `verify_wp_fixes.py`.
- Parent-domain DNS lookup for `DMARC` and `CAA`; CSP `frame-ancestors` satisfies `X-Frame-Options`; Apache snippet blocks `/.git/*` and `/.env*` with `RedirectMatch 404`.
- `wp_upload_dir( null, false )`, `.phtml`/`.phar` uploads regex with 200 cap, and unified version string `1.2.0`.
- Docs aligned with scripts (removed unimplemented DKIM / log / `.htaccess` script claims; removed host-specific Wasmer probe from universal list).
