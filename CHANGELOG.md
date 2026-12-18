# Changelog

All notable changes to `wp-security-architect` are documented in this file.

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
