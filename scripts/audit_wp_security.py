#!/usr/bin/env python3
"""
wp-security-architect: Zero-dependency WordPress Security Auditor (stdlib only).

Performs read-only external HTTP/TLS/header/path/DNS checks via Cloudflare DoH,
and optionally audits WordPress REST API plugins, users, and custom Code Snippets
when --wp-auth is enabled (credentials read strictly from environment variables).

Usage:
  python audit_wp_security.py https://example.com
  python audit_wp_security.py https://example.com --json audit-report.json --md audit-report.md
  WP_AUTH_USER=admin WP_AUTH_APP_PASS="xxxx xxxx" python audit_wp_security.py https://example.com --wp-auth
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

VERSION = "1.4.0"
USER_AGENT = f"wp-security-architect/{VERSION} (+read-only security audit)"
DEFAULT_TIMEOUT = 15
# Every P1 finding must carry confirmed body evidence; unconfirmed 200 responses become INFO.
P1_REQUIRES_CONFIRMATION = True
SCOPE_NOTE = (
    "External, unauthenticated read-only GET check only. It cannot see updates, backups or restore tests, "
    "2FA enrolment, user roles, plugin settings, WAF rules, database contents, or anything behind a login. "
    "A PASS means the requests below looked fine, not that the site is secure. "
    "Everything internal goes to Needs Site-Owner Review."
)
SEVERITY_LEGEND = (
    "P1 = confirmed exploit-ready exposure or credential leak; "
    "P2 = hardening gap; "
    "P3 = hygiene / low-impact fingerprinting. Every P1 must carry confirmed evidence; anything unconfirmed is INFO."
)
HEADER_GRADE_LABEL = "browser header grade only — excludes updates, backups, 2FA"

CORE_REST_PREFIXES = (
    "wp/v2",
    "oembed/1.0",
    "wp-block-editor/",
    "wp-site-health/",
    "wp-abilities/",
    "wp-navigation/",
    "wp-font-families/",
)

SECURITY_PLUGIN_TOKENS = ("wordfence", "ithemes", "solid-security", "sucuri", "all-in-one-wp-security", "wp-2fa")
HIGH_VALUE_REST_TOKENS = ("mcp", "oauth", "sync", "code-snippets", "ai1wm", "wpforms", "fluent-smtp", "wordfence", "wp-rocket")
VERSION_DISCLOSURE_HEADERS = ("x-powered-by", "x-platform", "x-php-version", "x-php-framework")
LOW_FINGERPRINT_PATH_IDS = ("readme_html", "license_txt", "plugin_elementor_readme", "plugin_wpfm_readme")

SENSITIVE_PATHS = [
    ("readme_html", "/readme.html", "P2", "WordPress version disclosure file"),
    ("license_txt", "/license.txt", "P2", "WordPress license disclosure file"),
    ("env_file", "/.env", "P1", "Environment secrets file"),
    ("git_config", "/.git/config", "P1", "Git repository metadata"),
    ("wp_config_bak", "/wp-config.php.bak", "P1", "WordPress config backup"),
    ("xmlrpc_php", "/xmlrpc.php", "P2", "XML-RPC endpoint"),
    ("plugin_elementor_readme", "/wp-content/plugins/elementor/readme.txt", "P2", "Elementor plugin readme"),
    ("plugin_wpfm_readme", "/wp-content/plugins/wp-file-manager/readme.txt", "P2", "WP File Manager readme"),
    ("backup_wpvivid_dir", "/wp-content/wpvividbackups/", "P1", "WPvivid backup directory (check Nginx deny rule)"),
    ("backup_updraft_dir", "/wp-content/updraft/", "P1", "UpdraftPlus backup directory (check Nginx deny rule)"),
    ("backup_ai1wm_dir", "/wp-content/ai1wm-backups/", "P1", "AI1WM backup directory (check Nginx deny rule)"),
]

REQUIRED_HEADERS = [
    ("strict-transport-security", "P2", "HSTS enforces HTTPS"),
    ("x-content-type-options", "P2", "Prevents MIME sniffing"),
    ("x-frame-options", "P2", "Prevents clickjacking"),
    ("referrer-policy", "P2", "Controls Referer header leakage"),
    ("permissions-policy", "P3", "Restricts browser APIs"),
    ("content-security-policy", "P3", "CSP mitigates XSS (start Report-Only)"),
]

RISKY_PLUGINS = {
    "wp-file-manager",
    "file-manager-advanced",
    "wp-file-manager-pro",
    "filester",
    "ari-adminer",
    "adminer",
}

SECRET_PATTERNS = [
    (re.compile(r"""(?:define\s*\(\s*['"][A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASS)[A-Z0-9_]*['"]\s*,\s*['"])([^'"]{8,})(['"])""", re.I), "hardcoded_secret_constant"),
    (re.compile(r"""get_param\s*\(\s*['"](?:sync_key|api_key|token|secret|key)['"]\s*\)""", re.I), "url_param_secret_auth"),
    (re.compile(r"""\$_GET\s*\[\s*['"](?:sync_key|api_key|token|secret|key)['"]\s*\]""", re.I), "get_superglobal_secret_auth"),
    (re.compile(r"""(?:handle_full_site_backup|mock_backup|stub_backup)""", re.I), "potential_backup_stub"),
]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_ssl_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    follow_redirects: bool = False,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = 200_000,
) -> Dict[str, Any]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, method=method, headers=req_headers)
    handlers: List[Any] = [urllib.request.HTTPSHandler(context=make_ssl_context())]
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes) if method != "HEAD" else b""
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return {
                "ok": True,
                "status": resp.status,
                "headers": hdrs,
                "body": raw.decode("utf-8", errors="replace"),
                "final_url": resp.geturl(),
                "error": None,
            }
    except urllib.error.HTTPError as e:
        raw = b""
        try:
            raw = e.read(min(max_bytes, 65_536)) if method != "HEAD" else b""
        except Exception:
            pass
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return {
            "ok": False,
            "status": e.code,
            "headers": hdrs,
            "body": raw.decode("utf-8", errors="replace"),
            "final_url": getattr(e, "url", url),
            "error": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": 0,
            "headers": {},
            "body": "",
            "final_url": url,
            "error": str(exc),
        }


def _same_site_host(origin_host: str, target_host: str) -> bool:
    o = (origin_host or "").lower().lstrip(".")
    t = (target_host or "").lower().lstrip(".")
    return t == o or t == f"www.{o}" or o == f"www.{t}"


def http_get_same_origin(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = 65_536,
    max_hops: int = 3,
    headers: Optional[Dict[str, str]] = None,
    require_https: bool = False,
) -> Dict[str, Any]:
    """Follow 301/302/307/308 redirects strictly within the same host or its www variant.

    When require_https is True (used for authenticated requests), any redirect
    that downgrades to plain HTTP or leaves the origin host is refused so
    Authorization headers can never leak across schemes or hosts.
    """
    orig_host = urllib.parse.urlparse(url).hostname or ""
    cur_url = url
    for _ in range(max_hops + 1):
        res = http_request(cur_url, method="GET", headers=headers, follow_redirects=False, timeout=timeout, max_bytes=max_bytes)
        if res["status"] not in (301, 302, 307, 308):
            return res
        loc = res["headers"].get("location", "").strip()
        if not loc:
            return res
        next_url = urllib.parse.urljoin(cur_url, loc)
        parsed_cur = urllib.parse.urlparse(cur_url)
        parsed_next = urllib.parse.urlparse(next_url)
        next_host = parsed_next.hostname or ""
        if require_https:
            if parsed_next.scheme.lower() != "https":
                return res
            if (parsed_next.port or 443) != (parsed_cur.port or 443):
                return res
        if not _same_site_host(orig_host, next_host):
            return res
        cur_url = next_url
    return res


def check_tls_expiry(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Optional[Dict[str, Any]]:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter") if cert else None
        if not not_after:
            return None
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        days_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
        return {"days_left": days_left, "expires_utc": expiry.date().isoformat()}
    except Exception as exc:
        return {"error": str(exc)}


def dns_doh_query(name: str, rtype: str, timeout: int = DEFAULT_TIMEOUT) -> Optional[List[str]]:
    """Return list of answers on success (empty if record absent), or None if DoH lookup failed."""
    encoded = urllib.parse.urlencode({"name": name, "type": rtype})
    url = f"https://cloudflare-dns.com/dns-query?{encoded}"
    res = http_request(url, headers={"Accept": "application/dns-json"}, follow_redirects=True, timeout=timeout)
    if res["status"] != 200 or not res["body"]:
        return None
    try:
        data = json.loads(res["body"])
        if not isinstance(data, dict):
            return None
        answers = data.get("Answer") or []
        if not isinstance(answers, list):
            return None
        return [str(a.get("data", "")).strip() for a in answers if isinstance(a, dict) and a.get("data")]
    except json.JSONDecodeError:
        return None


def dns_parent_candidates(host: str) -> List[str]:
    clean = host.strip(".").lower()
    if not clean or clean.replace(".", "").isdigit():
        return [clean] if clean else []
    parts = clean.split(".")
    if len(parts) <= 2:
        return [clean]
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def normalize_base_url(raw_url: str) -> Tuple[str, str]:
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    parsed = urllib.parse.urlparse(raw_url)
    base = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    host = parsed.hostname or parsed.netloc
    apex = host[4:] if host.startswith("www.") else host
    return base, apex


def add_check(
    checks: List[Dict[str, Any]],
    check_id: str,
    category: str,
    priority: str,
    status: str,
    title: str,
    detail: str,
    evidence: str = "",
) -> None:
    checks.append({
        "id": check_id,
        "category": category,
        "priority": priority,
        "status": status,  # PASS | WARN | FAIL | INFO
        "title": title,
        "detail": detail,
        "evidence": evidence,
    })


def mask_value(val: str) -> str:
    if not val:
        return "***"
    return f"*** (len={len(val)})"


def normalize_body_hash(body: str, canary_path: str = "") -> str:
    txt = body
    if canary_path:
        txt = txt.replace(canary_path, "<canary>")
    txt = re.sub(r"\s+", " ", txt).strip().lower()
    return hashlib.sha256(txt.encode("utf-8", errors="ignore")).hexdigest()[:16]


def path_signature(cid: str, body: str, content_type: str, host: str = "") -> Optional[bool]:
    ct = (content_type or "").lower()
    head = body[:256].lower()
    nbytes = len(body.encode("utf-8", errors="ignore"))

    if cid == "env_file":
        if "text/html" in ct or "<html" in head or "<!doctype" in head:
            return False
        if not (16 <= nbytes <= 65536):
            return False
        return bool(re.search(r"(?m)^\s*[A-Z_][A-Z0-9_]*=", body))
    if cid == "git_config":
        return "[core]" in body and "repositoryformatversion" in body
    if cid == "wp_config_bak":
        if "text/html" in ct:
            return False
        return "<?php" in body and ("DB_NAME" in body or "DB_PASSWORD" in body)
    if cid == "readme_html":
        return "<title>wordpress" in body.lower()
    if cid == "license_txt":
        return "GNU GENERAL PUBLIC LICENSE" in body
    if cid in ("plugin_elementor_readme", "plugin_wpfm_readme"):
        return body.lstrip().startswith("=== ") and "Stable tag:" in body
    if cid.startswith("backup_") and cid.endswith("_dir"):
        if not body.strip():
            return False
        has_archive = bool(re.search(r"\b[\w.\-]+\.(?:zip|tar|tar\.gz|tgz|sql|wpress|gz)\b", body, re.I))
        has_marker = "wp-content" in body.lower() or (bool(host) and host.lower() in body.lower())
        return has_archive and has_marker
    if cid == "xmlrpc_php":
        return ("XML-RPC server accepts POST requests only" in body) or ("<?xml" in body and "methodResponse" in body)
    return None


def parse_csp_directives(value: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for raw_part in (value or "").split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def evaluate_csp(csp_val: str) -> Tuple[str, str, str]:
    """Return (status, title, detail) judging CSP by directive value, not presence."""
    if not csp_val or not csp_val.strip():
        return ("INFO", "Header missing: content-security-policy", "No browser rule limiting script or content sources (Content-Security-Policy)")
    directives = parse_csp_directives(csp_val)
    recommended = ("default-src", "script-src", "object-src", "base-uri", "frame-ancestors")
    missing = [d for d in recommended if d not in directives]
    non_upgrade = [d for d in directives if d != "upgrade-insecure-requests"]
    if not non_upgrade:
        return (
            "WARN",
            "CSP present but effectively empty (upgrade-insecure-requests only)",
            f"Only upgrade-insecure-requests is set; missing directives: {', '.join(missing)}",
        )

    risks: List[str] = []
    for dname in ("default-src", "script-src"):
        vals = [v.lower() for v in directives.get(dname, [])]
        if "'unsafe-inline'" in vals:
            risks.append(f"{dname} allows 'unsafe-inline'")
        if "'unsafe-eval'" in vals:
            risks.append(f"{dname} allows 'unsafe-eval'")
        if "*" in vals:
            risks.append(f"{dname} allows wildcard '*'")
    fa_vals = [v.lower() for v in directives.get("frame-ancestors", [])]
    if "*" in fa_vals:
        risks.append("frame-ancestors allows wildcard '*'")

    if risks:
        detail = f"Weak directives: {'; '.join(risks)}"
        if missing:
            detail += f"; missing recommended: {', '.join(missing)}"
        return (
            "WARN",
            "Content-Security-Policy present but overly permissive",
            detail,
        )

    if missing:
        return (
            "PASS",
            "Content-Security-Policy present with source restrictions",
            f"Directives set: {', '.join(sorted(directives.keys()))}; missing recommended: {', '.join(missing)}",
        )
    return (
        "PASS",
        "Content-Security-Policy present with core directives",
        f"Directives set: {', '.join(sorted(directives.keys()))}",
    )


def compute_header_grade(checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute a browser-header-only grade — explicitly excludes updates, backups, 2FA."""
    scoring_ids = (
        "header_strict_transport_security",
        "header_x_content_type_options",
        "header_x_frame_options",
        "header_referrer_policy",
        "header_permissions_policy",
        "header_content_security_policy",
    )
    by_id = {c["id"]: c for c in checks}
    points = 0
    max_points = 0
    for cid in scoring_ids:
        max_points += 2
        c = by_id.get(cid)
        if not c:
            continue
        if c["status"] == "PASS":
            points += 2
        elif c["status"] == "WARN" and cid == "header_content_security_policy":
            points += 0
    pct = round((points / max_points) * 100) if max_points else 0
    if points >= 11:
        grade = "A"
    elif points >= 9:
        grade = "B"
    elif points >= 6:
        grade = "C"
    elif points >= 3:
        grade = "D"
    else:
        grade = "F"
    return {
        "grade": grade,
        "points": points,
        "max_points": max_points,
        "label": HEADER_GRADE_LABEL,
        "percent_headers_only": pct,
    }


def classify_namespace(ns: Any) -> str:
    clean = str(ns if ns is not None else "").strip().lower().lstrip("/")
    for p in CORE_REST_PREFIXES:
        if clean == p.rstrip("/") or clean.startswith(p):
            return "core"
    return "plugin_or_custom"


def audit_external(base_url: str, apex_domain: str, timeout: int, max_seconds: int = 120) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    run_meta: Dict[str, Any] = {}
    t_start = time.monotonic()

    budget_state = {"reported": False}

    def budget_spent(remaining: int = 0) -> bool:
        if max_seconds > 0 and (time.monotonic() - t_start) >= max_seconds:
            if not budget_state["reported"]:
                elapsed = round(time.monotonic() - t_start, 1)
                add_check(checks, "audit_budget", "Availability", "P3", "WARN", f"audit stopped after {elapsed} s; {remaining} checks not run", f"Increase --max-seconds (current: {max_seconds})")
                budget_state["reported"] = True
            return True
        return False

    # 1. HTTP -> HTTPS redirect
    http_url = f"http://{urllib.parse.urlparse(base_url).netloc}/"
    r_http = http_request(http_url, method="HEAD", follow_redirects=False, timeout=timeout)
    loc = r_http["headers"].get("location", "")
    if r_http["status"] in (301, 302, 307, 308) and loc.startswith("https://"):
        add_check(checks, "tls_redirect", "TLS", "P2", "PASS", "HTTP redirects to HTTPS", f"{r_http['status']} -> {loc}")
    elif r_http["status"] == 0:
        add_check(checks, "tls_redirect", "TLS", "P2", "WARN", "HTTP redirect check failed", r_http["error"] or "No response")
    else:
        add_check(checks, "tls_redirect", "TLS", "P2", "FAIL", "HTTP does not cleanly redirect to HTTPS", f"Status {r_http['status']}, Location: {loc}")

    # 2. Homepage & headers
    home = http_request(base_url + "/", method="GET", follow_redirects=True, timeout=timeout)
    hdrs = home["headers"]
    home_waf = home["status"] in (403, 503) and (
        "cf-ray" in hdrs or hdrs.get("cf-mitigated", "").lower() == "challenge"
    )
    if home["status"] == 200:
        add_check(checks, "homepage_status", "Availability", "P1", "PASS", "Homepage responds with 200", f"HTTP {home['status']}", home["final_url"])
    elif home_waf:
        add_check(checks, "homepage_status", "Availability", "P1", "INFO", "Homepage challenged by WAF/edge", f"HTTP {home['status']} with WAF challenge header (not an outage)", home["final_url"])
    else:
        add_check(checks, "homepage_status", "Availability", "P1", "FAIL", "Homepage does not respond with 200", f"HTTP {home['status']}", home["final_url"])

    tls_info = check_tls_expiry(base_url, timeout=timeout)
    if tls_info is not None:
        if "error" in tls_info:
            add_check(checks, "tls_cert_expiry", "TLS", "P2", "WARN", "TLS certificate check failed", tls_info["error"])
        else:
            dleft = tls_info["days_left"]
            if dleft < 14:
                add_check(checks, "tls_cert_expiry", "TLS", "P1", "FAIL", f"TLS certificate expires in {dleft} day(s)", f"Expires {tls_info['expires_utc']}")
            elif dleft < 30:
                add_check(checks, "tls_cert_expiry", "TLS", "P2", "WARN", f"TLS certificate expires in {dleft} day(s)", f"Expires {tls_info['expires_utc']}")
            else:
                add_check(checks, "tls_cert_expiry", "TLS", "P2", "PASS", f"TLS certificate valid ({dleft} days left)", f"Expires {tls_info['expires_utc']}")

    # Low-impact version/platform disclosure headers (fingerprinting improvements, never headline risk)
    disclosed_hdrs = [f"{hn}: {hdrs[hn]}" for hn in VERSION_DISCLOSURE_HEADERS if hdrs.get(hn)]
    if home["status"] == 0:
        add_check(checks, "header_x_powered_by", "Headers", "P3", "WARN", "Header check failed (no homepage response)", home["error"] or "Network error")
    elif not disclosed_hdrs:
        add_check(checks, "header_x_powered_by", "Headers", "P3", "PASS", "No PHP or platform version headers exposed", "X-Powered-By / X-Platform absent")
    else:
        add_check(
            checks,
            "header_x_powered_by",
            "Headers",
            "P3",
            "INFO",
            "Low-impact server fingerprinting header visible",
            "Hides software version hints if stripped at the edge",
            "; ".join(disclosed_hdrs)[:180],
        )

    # Obsolete X-XSS-Protection header: informational only, never counted as protection
    xxss = hdrs.get("x-xss-protection")
    if xxss:
        add_check(
            checks,
            "header_x_xss_protection",
            "Headers",
            "P3",
            "INFO",
            "X-XSS-Protection is obsolete (informational only)",
            "Modern browsers ignore this header; it is never counted as active protection",
            xxss[:80],
        )

    is_https = base_url.startswith("https://")
    csp_val = hdrs.get("content-security-policy", "")
    for hname, prio, desc in REQUIRED_HEADERS:
        val = hdrs.get(hname)
        if hname == "content-security-policy":
            cst, ctitle, cdet = evaluate_csp(csp_val)
            add_check(checks, "header_content_security_policy", "Headers", prio, cst, ctitle, cdet, csp_val[:180])
        elif val and hname == "strict-transport-security":
            m_age = re.search(r"max-age\s*=\s*(\d+)", val, re.I)
            age_val = int(m_age.group(1)) if m_age else 0
            directives_note = []
            if "includesubdomains" in val.lower():
                directives_note.append("includeSubDomains directive present")
            if "preload" in val.lower():
                directives_note.append("preload directive present (actual browser preload-list inclusion not verified)")
            extra_note = f"; {'; '.join(directives_note)}" if directives_note else ""
            if is_https and age_val >= 15_552_000:
                add_check(checks, "header_strict_transport_security", "Headers", prio, "PASS", f"HSTS strong (max-age={age_val}s)", f"{desc}{extra_note}", val[:160])
            elif not is_https:
                add_check(checks, "header_strict_transport_security", "Headers", prio, "WARN", "HSTS ignored over plain HTTP", f"Requires HTTPS; observed max-age={age_val}s{extra_note}", val[:160])
            else:
                add_check(checks, "header_strict_transport_security", "Headers", prio, "WARN", f"Weak HSTS max-age ({age_val}s)", f"Recommend max-age >= 15552000 (180 days; 31536000 preferred){extra_note}", val[:160])
        elif val and hname == "x-content-type-options":
            if val.strip().lower() == "nosniff":
                add_check(checks, "header_x_content_type_options", "Headers", prio, "PASS", "X-Content-Type-Options: nosniff", desc, val[:80])
            else:
                add_check(checks, "header_x_content_type_options", "Headers", prio, "WARN", f"Unexpected X-Content-Type-Options value ({val.strip()})", "Expected exact value: nosniff", val[:80])
        elif val and hname == "x-frame-options":
            vlow = val.strip().lower()
            if vlow in ("deny", "sameorigin"):
                add_check(checks, "header_x_frame_options", "Headers", prio, "PASS", f"X-Frame-Options: {val.strip()}", desc, val[:80])
            else:
                add_check(checks, "header_x_frame_options", "Headers", prio, "WARN", f"Non-standard X-Frame-Options value ({val.strip()})", "Expected DENY or SAMEORIGIN (or CSP frame-ancestors)", val[:80])
        elif val:
            add_check(checks, f"header_{hname.replace('-', '_')}", "Headers", prio, "PASS", f"{hname}: {val.strip()[:60]}", desc, val[:160])
        elif hname == "x-frame-options" and "frame-ancestors" in csp_val.lower():
            add_check(checks, "header_x_frame_options", "Headers", prio, "PASS", "Frame protection covered by CSP frame-ancestors", "X-Frame-Options absent but CSP frame-ancestors is set", csp_val[:160])
        else:
            status = "INFO" if prio == "P3" else "WARN"
            add_check(checks, f"header_{hname.replace('-', '_')}", "Headers", prio, status, f"Header missing: {hname}", desc)

    # Turnstile / anti-spam indicator on homepage (never claim absent if hidden)
    has_turnstile = "cf-turnstile" in home["body"] or "challenges.cloudflare.com/turnstile" in home["body"]
    has_recaptcha = "recaptcha" in home["body"].lower() or "hcaptcha" in home["body"].lower()
    if has_turnstile:
        add_check(checks, "turnstile_detected", "Forms", "P2", "PASS", "Visible anti-spam challenge detected (Cloudflare Turnstile)", "Widget markup found on homepage; server-side token validation needs owner review")
    elif has_recaptcha:
        add_check(checks, "turnstile_detected", "Forms", "P2", "PASS", "Visible anti-spam challenge detected on homepage", "Captcha markup found; server-side validation needs owner review")
    else:
        add_check(
            checks,
            "turnstile_detected",
            "Forms",
            "P2",
            "INFO",
            "No visible anti-spam challenge on homepage",
            "Hidden protection cannot be confirmed or ruled out without submitting, which external mode never does",
        )

    # 3. Sensitive paths (GET + same-origin redirect follow + body signature + soft-404 canary verification)
    canary_path = f"/__wpsa-canary-{secrets.token_hex(4)}"
    r_canary = http_get_same_origin(base_url + canary_path, timeout=timeout, max_bytes=65_536)
    soft_404_host = r_canary["status"] == 200
    canary_hash = normalize_body_hash(r_canary["body"], canary_path) if soft_404_host else ""
    run_meta["canary_path"] = canary_path
    run_meta["soft_404_host"] = soft_404_host
    run_meta["path_hashes"] = {}

    parsed_host = urllib.parse.urlparse(base_url).hostname or apex_domain
    for idx_p, (cid, path, prio, desc) in enumerate(SENSITIVE_PATHS):
        if budget_spent(len(SENSITIVE_PATHS) - idx_p):
            return checks, run_meta
        r = http_get_same_origin(base_url + path, timeout=timeout, max_bytes=65_536)
        st = r["status"]
        ctype = r["headers"].get("content-type", "").split(";")[0].strip()
        body = r["body"]
        nbytes = len(body.encode("utf-8", errors="ignore"))
        bhash = normalize_body_hash(body, path) if st == 200 else ""
        if bhash:
            run_meta["path_hashes"][path] = bhash
        ev = f"HTTP {st}, {ctype or 'unknown'}, {nbytes} B, sha256:{bhash}" if bhash else f"HTTP {st}"

        if st in (401, 403):
            add_check(
                checks,
                f"path_{cid}",
                "Exposure",
                prio,
                "PASS",
                f"Not readable from outside (blocked): {path}",
                f"Blocked externally ({desc}); existence unconfirmed",
                f"HTTP {st}",
            )
        elif st in (404, 410):
            add_check(
                checks,
                f"path_{cid}",
                "Exposure",
                prio,
                "PASS",
                f"No evidence of exposure: {path}",
                f"Returned HTTP {st} ({desc}); file not readable from outside",
                f"HTTP {st}",
            )
        elif st == 200 and soft_404_host and bhash == canary_hash:
            add_check(
                checks,
                f"path_{cid}",
                "Exposure",
                "P3",
                "INFO",
                f"No evidence of exposure (matches canary 404): {path}",
                "Catch-all 200 response matches canary soft-404 body; unverified",
                ev,
            )
        elif st == 200 and cid == "xmlrpc_php":
            sig = path_signature(cid, body, ctype, parsed_host)
            if sig is True:
                add_check(
                    checks,
                    f"path_{cid}",
                    "Exposure",
                    prio,
                    "INFO",
                    "An old service door is open (XML-RPC)",
                    "XML-RPC GET response indicates endpoint is enabled; extra attack surface if unused — owner to confirm need (no POST sent)",
                    ev,
                )
            else:
                add_check(checks, f"path_{cid}", "Exposure", "P3", "INFO", f"200 without expected content: {path}", f"Unverified ({desc}); no POST sent", ev)
        elif st == 200 and cid in LOW_FINGERPRINT_PATH_IDS:
            sig = path_signature(cid, body, ctype, parsed_host)
            if sig is True:
                add_check(
                    checks,
                    f"path_{cid}",
                    "Exposure",
                    "P3",
                    "INFO",
                    f"Low fingerprinting note: {path} readable",
                    f"Reveals standard WordPress/plugin metadata ({desc}); optional cleanup, not a headline risk",
                    ev,
                )
            else:
                add_check(checks, f"path_{cid}", "Exposure", "P3", "INFO", f"No evidence of exposure: {path}", "200 response did not match file signature", ev)
        elif st == 200:
            sig = path_signature(cid, body, ctype, parsed_host)
            if sig is True:
                add_check(checks, f"path_{cid}", "Exposure", prio, "FAIL", f"Exposed: {path}", desc, ev)
            else:
                add_check(
                    checks,
                    f"path_{cid}",
                    "Exposure",
                    "P3",
                    "INFO",
                    f"200 without expected content: {path}",
                    f"Unverified ({desc}); confirm manually before reporting",
                    ev,
                )
        elif st == 405 and cid == "xmlrpc_php":
            add_check(checks, f"path_{cid}", "Exposure", prio, "PASS", f"Not readable from outside (blocked): {path}", "Returned 405 to GET (no POST sent); check Jetpack/mobile app before blocking POST", f"HTTP {st}")
        elif st == 0:
            add_check(checks, f"path_{cid}", "Exposure", prio, "WARN", f"Probe failed: {path}", r["error"] or "Network error")
        else:
            add_check(checks, f"path_{cid}", "Exposure", prio, "INFO", f"Non-standard response: {path}", desc, f"HTTP {st}")

    # 4. Login page surface (state surface, never verdict on 2FA or rate limiting)
    r_login = http_request(base_url + "/wp-login.php", method="GET", follow_redirects=False, timeout=timeout)
    cf_mit = r_login["headers"].get("cf-mitigated", "")
    if cf_mit.lower() == "challenge" or (r_login["status"] in (403, 503) and "cf-ray" in r_login["headers"]):
        add_check(
            checks,
            "wp_login_protection",
            "Auth",
            "P1",
            "PASS",
            "/wp-login.php has challenge/WAF in front",
            "Edge challenge observed; 2FA and rate limiting cannot be verified externally (owner review)",
            f"HTTP {r_login['status']}, cf-mitigated: {cf_mit or 'edge-block'}",
        )
    elif r_login["status"] == 200:
        add_check(
            checks,
            "wp_login_protection",
            "Auth",
            "P1",
            "INFO",
            "/wp-login.php opens as a direct form, no visible challenge",
            "Normal WordPress login surface; 2FA and rate limiting cannot be confirmed or ruled out from outside (owner review)",
            f"HTTP {r_login['status']}",
        )
    else:
        add_check(checks, "wp_login_protection", "Auth", "P1", "INFO", f"/wp-login.php returned HTTP {r_login['status']}", "Verify login path/challenge behavior manually (owner review)")

    # 5. User enumeration (?users, ?author=1, author-sitemap.xml) + oEmbed author-leak probe
    r_users = http_get_same_origin(base_url + "/wp-json/wp/v2/users", timeout=timeout)
    if r_users["status"] in (401, 403, 404):
        add_check(checks, "user_enum_rest", "Auth", "P2", "PASS", "REST user enumeration blocked", f"HTTP {r_users['status']}")
    elif r_users["status"] == 200 and '"slug"' in r_users["body"]:
        add_check(checks, "user_enum_rest", "Auth", "P2", "WARN", "REST user enumeration exposes usernames", "HTTP 200 on /wp-json/wp/v2/users returned user slugs")
    else:
        add_check(checks, "user_enum_rest", "Auth", "P2", "INFO", f"REST users returned HTTP {r_users['status']}", "Review manually if needed")

    r_author = http_request(base_url + "/?author=1", method="GET", follow_redirects=False, timeout=timeout, max_bytes=8192)
    a_loc = r_author["headers"].get("location", "")
    if r_author["status"] == 0:
        add_check(checks, "user_enum_author_query", "Auth", "P2", "WARN", "Author query probe failed (/?author=1)", r_author["error"] or "Network error")
    elif r_author["status"] in (301, 302, 307, 308) and "/author/" in a_loc.lower():
        add_check(checks, "user_enum_author_query", "Auth", "P2", "WARN", "Author query redirect leaks username slug (/?author=1)", f"Redirected to {a_loc}", f"HTTP {r_author['status']} -> {a_loc}")
    else:
        add_check(checks, "user_enum_author_query", "Auth", "P2", "PASS", "No username slug leaked via /?author=1", f"HTTP {r_author['status']}")

    r_asitemap = http_request(base_url + "/author-sitemap.xml", method="GET", follow_redirects=False, timeout=timeout, max_bytes=8192)
    if r_asitemap["status"] == 0:
        add_check(checks, "user_enum_author_sitemap", "Auth", "P2", "WARN", "Author sitemap probe failed (/author-sitemap.xml)", r_asitemap["error"] or "Network error")
    elif r_asitemap["status"] == 200 and "<loc>" in r_asitemap["body"].lower() and "/author/" in r_asitemap["body"].lower():
        add_check(checks, "user_enum_author_sitemap", "Auth", "P2", "INFO", "Author sitemap lists author URLs (/author-sitemap.xml)", "Confirm author slugs do not match privileged login usernames", f"HTTP {r_asitemap['status']}")
    else:
        add_check(checks, "user_enum_author_sitemap", "Auth", "P2", "PASS", "No author sitemap exposure observed", f"HTTP {r_asitemap['status']}")

    oembed_url = f"{base_url}/wp-json/oembed/1.0/embed?" + urllib.parse.urlencode({"url": base_url + "/"})
    r_oembed = http_get_same_origin(oembed_url, timeout=timeout, max_bytes=16_384)
    if r_oembed["status"] == 0:
        add_check(checks, "oembed_author_leak", "Auth", "P3", "WARN", "oEmbed probe failed", r_oembed["error"] or "Network error")
    elif r_oembed["status"] == 200 and '"author_name"' in r_oembed["body"]:
        add_check(checks, "oembed_author_leak", "Auth", "P3", "INFO", "oEmbed endpoint exposes author_name", "Review whether author display name matches an admin login")
    else:
        add_check(checks, "oembed_author_leak", "Auth", "P3", "PASS", "oEmbed does not expose author_name on homepage", f"HTTP {r_oembed['status']}")

    # 5b. Public REST index inventory (classification + anonymous refusal check)
    owner_review_notes: List[str] = []
    rest_inventory: Dict[str, Any] = {"core_namespaces": [], "plugin_or_custom_namespaces": [], "application_passwords_advertised": False, "security_plugins_seen": []}
    r_idx = http_get_same_origin(base_url + "/wp-json/", timeout=timeout, max_bytes=6_000_000)
    if r_idx["status"] == 200 and r_idx["body"]:
        try:
            idx_data = json.loads(r_idx["body"])
            if not isinstance(idx_data, dict):
                raise ValueError(f"Expected JSON object at /wp-json/, got {type(idx_data).__name__}")
            raw_ns = idx_data.get("namespaces")
            if raw_ns is None:
                ns_list: List[str] = []
            elif isinstance(raw_ns, list):
                ns_list = [str(n) for n in raw_ns if isinstance(n, str) and n.strip()]
            else:
                raise ValueError(f"Expected namespaces list at /wp-json/, got {type(raw_ns).__name__}")
            core_ns = [n for n in ns_list if classify_namespace(n) == "core"]
            plugin_ns = [n for n in ns_list if classify_namespace(n) != "core"]
            auth_obj = idx_data.get("authentication")
            app_pw = bool(
                (isinstance(auth_obj, dict) and "application-passwords" in auth_obj)
                or "authorize-application.php" in r_idx["body"]
            )
            sec_ns = [n for n in ns_list if any(tok in n.lower() for tok in SECURITY_PLUGIN_TOKENS)]
            rest_inventory = {
                "total": len(ns_list),
                "core_namespaces": core_ns,
                "plugin_or_custom_namespaces": plugin_ns,
                "application_passwords_advertised": app_pw,
                "security_plugins_seen": sec_ns,
            }
            if app_pw:
                owner_review_notes.append("Application Passwords auth is advertised in /wp-json/; review and revoke any unused application passwords in Users -> Profile.")
            if sec_ns:
                owner_review_notes.append(f"Security plugin namespace(s) detected ({', '.join(sec_ns)}) — presence only; verify rules and settings inside WP Admin.")

            payload_kb = round(len(r_idx["body"].encode("utf-8", errors="ignore")) / 1024, 1)
            sensitive_ns = [n for n in ns_list if any(tok in n.lower() for tok in HIGH_VALUE_REST_TOKENS)]
            if sensitive_ns:
                add_check(
                    checks,
                    "rest_index_exposure",
                    "Exposure",
                    "P3",
                    "INFO",
                    f"REST inventory: {len(ns_list)} namespaces ({len(core_ns)} core, {len(plugin_ns)} plugin/custom, {payload_kb} KB)",
                    "Default WordPress inventory; presence is not a breach. Verify anonymous refusal on private routes",
                    ", ".join(sensitive_ns[:10]),
                )
            else:
                add_check(
                    checks,
                    "rest_index_exposure",
                    "Exposure",
                    "P3",
                    "INFO",
                    f"REST inventory: {len(ns_list)} namespaces ({len(core_ns)} core, {len(plugin_ns)} plugin/custom, {payload_kb} KB)",
                    "Hiding names from /wp-json/ does not block direct route requests",
                )

            # Probe indexed namespace routes directly (capped at 40 alphabetically for determinism)
            sample_ns = sorted(str(n).strip("/") for n in ns_list if str(n).strip("/"))[:40]
            reachable = []
            statuses_preview = []
            stopped_early = False
            for idx_ns, ns in enumerate(sample_ns):
                if budget_spent(len(sample_ns) - idx_ns):
                    stopped_early = True
                    break
                r_ns = http_request(f"{base_url}/wp-json/{ns}/", method="GET", follow_redirects=False, timeout=timeout, max_bytes=4096)
                if r_ns["status"] not in (0, 404):
                    if r_ns["status"] == 200:
                        reachable.append(ns)
                    if len(statuses_preview) < 8:
                        statuses_preview.append(f"{ns}={r_ns['status']}")
            add_check(
                checks,
                "rest_routes_reachable",
                "Exposure",
                "P3",
                "INFO",
                f"{len(reachable)} of {len(sample_ns)} indexed namespaces answer 200 at their route" + (" (stopped early by budget)" if stopped_early else ""),
                "Index/route discovery only — confirm private data endpoints return 401/403 when signed out",
                ", ".join(statuses_preview),
            )
            if any("mcp" in n.lower() for n in ns_list):
                owner_review_notes.append("MCP namespace(s) listed in REST index — verify anonymous callers receive 401/403 on tool endpoints and review token scopes.")
        except (json.JSONDecodeError, ValueError, TypeError, AttributeError) as exc:
            add_check(checks, "rest_index_exposure", "Exposure", "P3", "INFO", "Could not parse /wp-json/ index JSON", f"Unexpected or non-JSON response: {exc}")
    elif r_idx["status"] == 200 and not r_idx["body"]:
        add_check(checks, "rest_index_exposure", "Exposure", "P3", "INFO", "Empty HTTP 200 response at /wp-json/", "Empty body is not evidence that the REST index is protected", "HTTP 200")
    elif r_idx["status"] == 0:
        add_check(checks, "rest_index_exposure", "Exposure", "P3", "WARN", "REST index probe failed (/wp-json/)", r_idx["error"] or "Network error")
    else:
        add_check(checks, "rest_index_exposure", "Exposure", "P3", "PASS", "Public /wp-json/ index not anonymously readable", f"HTTP {r_idx['status']}")

    run_meta["rest_inventory"] = rest_inventory
    run_meta["owner_review_notes"] = owner_review_notes

    # 5c. Target CMS check
    wp_detected = False
    if r_login["status"] in (200, 301, 302, 403, 503) and (
        "wp-login" in r_login["body"].lower()
        or "cf-mitigated" in r_login["headers"]
        or r_login["status"] in (200, 302)
    ):
        wp_detected = True
    if r_idx["status"] == 200 and '"namespaces"' in r_idx["body"]:
        wp_detected = True
    add_check(
        checks,
        "target_cms",
        "Availability",
        "INFO",
        "INFO",
        "WordPress detected" if wp_detected else "target does not look like WordPress; path checks are not meaningful",
        "Detected via /wp-json/ or /wp-login.php" if wp_detected else "Neither /wp-json/ nor /wp-login.php looked WordPress-shaped",
    )

    # 6. Sitemap, robots.txt (SEO/housekeeping only — never security), privacy policy (not visible != absent)
    if budget_spent(7):
        return checks, run_meta
    r_sm = http_request(base_url + "/sitemap.xml", method="HEAD", follow_redirects=False, timeout=timeout)
    if budget_spent(6):
        return checks, run_meta
    r_smi = http_request(base_url + "/sitemap_index.xml", method="HEAD", follow_redirects=False, timeout=timeout)
    if r_sm["status"] == 200 or (r_sm["status"] in (301, 302) and "sitemap" in r_sm["headers"].get("location", "")):
        add_check(checks, "sitemap_xml", "SEO / Housekeeping", "P3", "PASS", "/sitemap.xml resolves cleanly", f"HTTP {r_sm['status']} {r_sm['headers'].get('location', '')}".strip())
    elif r_smi["status"] == 200:
        add_check(checks, "sitemap_xml", "SEO / Housekeeping", "P3", "INFO", "/sitemap.xml missing but /sitemap_index.xml works", "SEO housekeeping: consider 301 redirect from /sitemap.xml to /sitemap_index.xml")
    else:
        add_check(checks, "sitemap_xml", "SEO / Housekeeping", "P3", "INFO", "No standard sitemap visible from outside", f"/sitemap.xml={r_sm['status']}, /sitemap_index.xml={r_smi['status']}")

    if budget_spent(5):
        return checks, run_meta
    r_robots = http_request(base_url + "/robots.txt", method="GET", follow_redirects=True, timeout=timeout)
    add_check(
        checks,
        "robots_txt",
        "SEO / Housekeeping",
        "P3",
        "PASS" if r_robots["status"] == 200 else "INFO",
        "robots.txt present (crawler guidance only, not security)" if r_robots["status"] == 200 else f"robots.txt not visible (HTTP {r_robots['status']})",
        f"HTTP {r_robots['status']}",
    )

    if budget_spent(4):
        return checks, run_meta
    r_priv = http_request(base_url + "/privacy-policy/", method="HEAD", follow_redirects=True, timeout=timeout)
    add_check(
        checks,
        "privacy_policy",
        "Privacy",
        "P3",
        "PASS" if r_priv["status"] == 200 else "INFO",
        "Privacy Policy page visible at /privacy-policy/" if r_priv["status"] == 200 else "No privacy page visible from outside (checked /privacy-policy/)",
        f"HTTP {r_priv['status']}",
    )

    # 7. DNS Security (DoH) — detect wildcard/staging domains and literal IPs, check parent domains for DMARC/CAA
    if budget_spent(4):
        return checks, run_meta
    is_ip_target = bool(apex_domain and apex_domain.replace(".", "").isdigit()) or ":" in apex_domain
    is_staging_dns = is_ip_target or any(apex_domain.lower().endswith(sfx) for sfx in (".sslip.io", ".nip.io", ".xip.io", ".local", ".test"))
    candidates = [] if is_ip_target else dns_parent_candidates(parsed_host)
    txt_apex = [] if is_staging_dns else dns_doh_query(apex_domain, "TXT", timeout=timeout)
    if txt_apex is None:
        add_check(checks, "dns_spf", "DNS", "P2", "WARN", "SPF lookup failed (DoH unreachable)", f"Could not query TXT for {apex_domain}; record presence unconfirmed")
    elif is_staging_dns:
        add_check(checks, "dns_spf", "DNS", "P2", "INFO", "SPF check deferred (staging/wildcard domain)", f"Configure v=spf1 once production domain replaces {apex_domain}")
    else:
        spf_records = [r for r in txt_apex if "v=spf1" in r.lower()]
        if spf_records:
            add_check(checks, "dns_spf", "DNS", "P2", "PASS", "SPF record present", spf_records[0][:160])
        else:
            add_check(checks, "dns_spf", "DNS", "P2", "WARN", "SPF record missing", f"No v=spf1 TXT record on {apex_domain}")

    if budget_spent(3):
        return checks, run_meta
    dmarc_records: List[str] = []
    dmarc_trace: List[str] = []
    dmarc_lookup_failed = False
    if not is_staging_dns:
        for cand in candidates:
            if budget_spent(3):
                return checks, run_meta
            qname = f"_dmarc.{cand}"
            ans = dns_doh_query(qname, "TXT", timeout=timeout)
            if ans is None:
                dmarc_lookup_failed = True
                dmarc_trace.append(f"{qname} (lookup failed)")
                continue
            if ans:
                dmarc_records = ans
                dmarc_trace.append(f"{qname} {ans[0][:80]}")
                break
            dmarc_trace.append(f"{qname} (empty)")
    dmarc_ev = " -> ".join(dmarc_trace)
    if not dmarc_records:
        if is_staging_dns:
            add_check(checks, "dns_dmarc", "DNS", "P2", "INFO", "DMARC check deferred (staging/wildcard domain)", f"Configure _dmarc once production domain replaces {apex_domain}")
        elif dmarc_lookup_failed:
            add_check(checks, "dns_dmarc", "DNS", "P2", "WARN", "DMARC lookup failed (DoH unreachable)", f"Could not query _dmarc for {', '.join(candidates)}; record presence unconfirmed", dmarc_ev)
        else:
            add_check(checks, "dns_dmarc", "DNS", "P2", "FAIL", "DMARC record missing", f"No _dmarc TXT record on {', '.join(candidates)}", dmarc_ev)
    else:
        dmarc_val = dmarc_records[0]
        if "p=reject" in dmarc_val.lower():
            add_check(checks, "dns_dmarc", "DNS", "P2", "PASS", "DMARC enforcing reject policy", dmarc_val[:160], dmarc_ev)
        elif "p=quarantine" in dmarc_val.lower():
            add_check(checks, "dns_dmarc", "DNS", "P2", "PASS", "DMARC enforcing quarantine policy", dmarc_val[:160], dmarc_ev)
        else:
            add_check(checks, "dns_dmarc", "DNS", "P2", "WARN", "DMARC in monitor-only mode (p=none)", "Upgrade to p=quarantine after verifying outbound SMTP/DKIM", dmarc_ev)

    if budget_spent(2):
        return checks, run_meta
    caa_records: List[str] = []
    caa_source = ""
    caa_lookup_failed = False
    if not is_staging_dns:
        for cand in candidates:
            if budget_spent(2):
                return checks, run_meta
            ans = dns_doh_query(cand, "CAA", timeout=timeout)
            if ans is None:
                caa_lookup_failed = True
                continue
            if ans:
                caa_records = ans
                caa_source = cand
                break
    if caa_records:
        add_check(checks, "dns_caa", "DNS", "P2", "PASS", "CAA record present", ", ".join(caa_records)[:160], caa_source)
    elif is_staging_dns:
        add_check(checks, "dns_caa", "DNS", "P2", "INFO", "CAA check deferred (staging/wildcard domain)", f"Add CAA record once production domain replaces {apex_domain}")
    elif caa_lookup_failed:
        add_check(checks, "dns_caa", "DNS", "P2", "WARN", "CAA lookup failed (DoH unreachable)", f"Could not query CAA for {', '.join(candidates)}; record presence unconfirmed")
    else:
        add_check(checks, "dns_caa", "DNS", "P2", "WARN", "CAA record missing", f"Add CAA record (e.g., 0 issue \"letsencrypt.org\") on {apex_domain}")

    if budget_spent(1):
        return checks, run_meta
    mx_records = [] if is_staging_dns else dns_doh_query(apex_domain, "MX", timeout=timeout)
    if mx_records is None:
        add_check(checks, "dns_mx", "DNS", "P3", "WARN", "MX lookup failed (DoH unreachable)", f"Could not query MX for {apex_domain}")
    elif mx_records:
        add_check(checks, "dns_mx", "DNS", "P3", "PASS", "MX records present", ", ".join(mx_records)[:160])
    else:
        add_check(checks, "dns_mx", "DNS", "P3", "INFO", "No MX records on apex", "Normal if domain does not receive email")

    return checks, run_meta


def audit_wp_auth(base_url: str, timeout: int) -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    user = os.environ.get("WP_AUTH_USER", "").strip()
    app_pass = os.environ.get("WP_AUTH_APP_PASS", "").strip()

    if not user or not app_pass:
        add_check(
            checks,
            "wp_auth_skipped",
            "WordPress Auth",
            "INFO",
            "INFO",
            "--wp-auth enabled but env vars missing",
            "Set WP_AUTH_USER and WP_AUTH_APP_PASS to run authenticated plugin/snippet audit",
        )
        return checks

    token = base64.b64encode(f"{user}:{app_pass}".encode("utf-8")).decode("ascii")
    auth_hdr = {"Authorization": f"Basic {token}"}

    # Plugins audit (same-origin HTTPS-only redirects — never leak Authorization header)
    r_plugins = http_get_same_origin(base_url + "/wp-json/wp/v2/plugins", headers=auth_hdr, require_https=True, timeout=timeout, max_bytes=200_000)
    if r_plugins["status"] == 200:
        try:
            plugins = json.loads(r_plugins["body"])
            risky_active = []
            risky_inactive = []
            for p in plugins:
                slug = str(p.get("plugin", "")).split("/")[0].lower()
                st = str(p.get("status", "")).lower()
                if slug in RISKY_PLUGINS:
                    if st == "active":
                        risky_active.append(slug)
                    else:
                        risky_inactive.append(slug)
            add_check(checks, "wp_plugins_inventory", "WordPress Auth", "INFO", "PASS", f"Audited {len(plugins)} plugins", "Plugin inventory retrieved via REST API")
            if risky_active:
                detail = f"Active: {', '.join(risky_active)}"
                if risky_inactive:
                    detail += f"; Inactive: {', '.join(risky_inactive)}"
                add_check(checks, "wp_risky_plugins", "WordPress Auth", "P1", "FAIL", "Active file-manager/DB-admin plugin(s)", detail, detail)
            elif risky_inactive:
                add_check(checks, "wp_risky_plugins", "WordPress Auth", "P2", "WARN", "Inactive risky plugin(s) still on disk", f"Delete when unused: {', '.join(risky_inactive)}")
            else:
                add_check(checks, "wp_risky_plugins", "WordPress Auth", "P1", "PASS", "No risky file-manager plugins found", "Clean")
        except json.JSONDecodeError:
            add_check(checks, "wp_plugins_inventory", "WordPress Auth", "INFO", "WARN", "Could not parse plugins JSON", "Unexpected response")
    else:
        add_check(checks, "wp_plugins_inventory", "WordPress Auth", "INFO", "WARN", f"Plugins endpoint returned HTTP {r_plugins['status']}", "Verify account role/application password")

    # Code Snippets audit (read-only, masks secrets, same-origin HTTPS-only redirects)
    r_snips = http_get_same_origin(base_url + "/wp-json/code-snippets/v1/snippets", headers=auth_hdr, require_https=True, timeout=timeout, max_bytes=200_000)
    if r_snips["status"] == 200:
        try:
            snippets = json.loads(r_snips["body"])
            findings: List[str] = []
            for s in snippets:
                if not s.get("active"):
                    continue
                sid = s.get("id")
                name = s.get("name", f"Snippet {sid}")
                code = str(s.get("code", ""))
                for pattern, label in SECRET_PATTERNS:
                    m = pattern.search(code)
                    if m:
                        if label == "hardcoded_secret_constant":
                            findings.append(f"Snippet #{sid} ({name}): {label} -> {mask_value(m.group(1))}")
                        else:
                            findings.append(f"Snippet #{sid} ({name}): {label}")
            if findings:
                add_check(checks, "wp_snippets_audit", "Code Snippets", "P1", "WARN", f"Review {len(findings)} snippet pattern(s)", "; ".join(findings))
            else:
                add_check(checks, "wp_snippets_audit", "Code Snippets", "P1", "PASS", f"Audited {len(snippets)} snippets with no static secret alerts", "Clean")
        except json.JSONDecodeError:
            add_check(checks, "wp_snippets_audit", "Code Snippets", "INFO", "WARN", "Could not parse snippets JSON", "Unexpected response")
    else:
        add_check(checks, "wp_snippets_audit", "Code Snippets", "INFO", "INFO", "Code Snippets REST API not available", f"HTTP {r_snips['status']}")

    return checks


REMEDIATION_MAP = {
    "tls_redirect": "Force HTTP-to-HTTPS 301 redirect in Cloudflare SSL/TLS or your web server vhost.",
    "tls_cert_expiry": "Renew the TLS certificate via Let's Encrypt/Certbot or your host SSL panel.",
    "homepage_status": "Check origin server availability and error logs via SSH or hosting panel.",
    "header_x_powered_by": "Remove X-Powered-By via Cloudflare Transform Rule or expose_php=Off in php.ini.",
    "header_strict_transport_security": "Enable HSTS with max-age=31536000 in Cloudflare SSL/TLS or web server headers.",
    "header_x_content_type_options": "Add X-Content-Type-Options: nosniff in Cloudflare Transform Rule or web server config.",
    "header_x_frame_options": "Add X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors) in Cloudflare or web server config.",
    "header_referrer_policy": "Add Referrer-Policy: strict-origin-when-cross-origin in Cloudflare or web server config.",
    "header_permissions_policy": "Add Permissions-Policy restricting unused browser APIs (e.g., camera=(), microphone=(), geolocation=()).",
    "header_content_security_policy": "Deploy a strict Content-Security-Policy (start Report-Only) avoiding wildcard '*' and 'unsafe-inline'/'unsafe-eval' in script-src/default-src.",
    "wp_login_protection": "Protect /wp-login.php with Cloudflare Managed Challenge and enable 2FA for admins.",
    "user_enum_rest": "Block anonymous /wp-json/wp/v2/users via security plugin or Cloudflare WAF rule.",
    "privacy_policy": "Publish a /privacy-policy/ page in WordPress Admin -> Pages and link it in the footer.",
    "robots_txt": "Publish or enable robots.txt via WordPress SEO plugin (Rank Math / Yoast / SEO Framework).",
    "sitemap_xml": "Enable XML sitemap in your SEO plugin and 301-redirect /sitemap.xml to /sitemap_index.xml.",
    "dns_spf": "Add a v=spf1 TXT record for your mail sender in your DNS provider.",
    "dns_dmarc": "Add a _dmarc TXT record (start p=none, upgrade to p=quarantine after SMTP/DKIM pass) in DNS.",
    "dns_caa": "Add a CAA record (e.g., 0 issue \"letsencrypt.org\") in your DNS provider.",
    "wp_risky_plugins": "Deactivate and delete file-manager/DB-admin plugins in WordPress Admin -> Plugins.",
    "wp_snippets_audit": "Move hardcoded secrets out of Code Snippets into env vars and rotate the exposed keys.",
}


def get_remediation(cid: str, title: str = "") -> str:
    if cid in REMEDIATION_MAP:
        return REMEDIATION_MAP[cid]
    if cid.startswith("path_backup_"):
        return "Deny public HTTP access to backup folders in Nginx/Apache config or Cloudflare WAF."
    if cid.startswith("path_env_") or cid.startswith("path_git_") or cid.startswith("path_wp_config"):
        return "Block dotfiles and config backups in Nginx/Apache/Cloudflare WAF and rotate any exposed secrets."
    if cid.startswith("path_readme") or cid.startswith("path_license") or cid.startswith("path_plugin_"):
        return "Block static readme/license files in Cloudflare WAF or Nginx/Apache rules."
    t = title.lower()
    if "disallow_file_edit" in t:
        return "Set define('DISALLOW_FILE_EDIT', true); in wp-config.php."
    if "wp_debug_display" in t:
        return "Set define('WP_DEBUG_DISPLAY', false); in wp-config.php."
    if "permissions" in t:
        return "Restrict wp-config.php permissions to 640 or 600 via SSH (chmod 640 wp-config.php)."
    if "uploads" in t:
        return "Inspect and remove PHP/phtml/phar files in wp-content/uploads/ via SSH and deny execution in Nginx/Apache."
    if "checksums" in t:
        return "Reinstall affected core/plugin files via wp core download --force after taking a backup."
    if "administrator count" in t:
        return "Review and downgrade extra administrator accounts in WordPress Admin -> Users."
    if "default user role" in t:
        return "Set default registration role to subscriber in WordPress Admin -> Settings -> General."
    return "Review this item manually in WordPress Admin, DNS, or server config before changing production."


def load_wp_cli_json(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    findings = data.get("findings", []) if isinstance(data, dict) else []
    checks: List[Dict[str, Any]] = []
    for idx, item in enumerate(findings, 1):
        title = str(item.get("title", f"WP-CLI check {idx}"))
        cid = "wpcli_" + re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
        add_check(
            checks,
            cid,
            "Server (WP-CLI)",
            str(item.get("priority", "INFO")),
            str(item.get("status", "INFO")),
            title,
            str(item.get("detail", "")),
        )
    return checks


def build_action_plan(checks: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    order = {"P1": 0, "P2": 1, "P3": 2, "INFO": 3}
    items = [c for c in checks if c["status"] in ("FAIL", "WARN")]
    items.sort(key=lambda c: (order.get(c["priority"], 9), 0 if c["status"] == "FAIL" else 1, c["id"]))
    return [
        {
            "id": c["id"],
            "priority": c["priority"],
            "status": c["status"],
            "title": c["title"],
            "fix": get_remediation(c["id"], c["title"]),
        }
        for c in items
    ]


def summarize(checks: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0}
    for c in checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    return counts


def build_owner_review_list(checks: List[Dict[str, Any]], extra_notes: Optional[List[str]] = None) -> List[str]:
    base_items = [
        "WordPress core, plugin, and theme update status (not visible from outside).",
        "Backups and restore testing (off-server copies cannot be confirmed externally).",
        "Two-factor authentication (2FA) enrolment and login rate-limiting rules.",
        "User roles, administrator accounts, and unused plugin/theme cleanup.",
        "WAF/edge rules, server configuration, and security plugin settings.",
    ]
    seen = set(base_items)
    items = list(base_items)
    for note in (extra_notes or []):
        if note not in seen:
            items.append(note)
            seen.add(note)
    for c in checks:
        cid = c["id"]
        if cid == "wp_login_protection" and "no visible challenge" in c["title"].lower():
            note = f"Confirm whether login rate limiting and 2FA protect /wp-login.php. Fix: {REMEDIATION_MAP['wp_login_protection']}"
            if note not in seen:
                items.append(note)
                seen.add(note)
        elif cid == "path_xmlrpc_php" and "old service door" in c["title"].lower():
            note = "Confirm whether XML-RPC is needed (e.g. Jetpack or mobile app); disable it if unused."
            if note not in seen:
                items.append(note)
                seen.add(note)
        elif cid == "turnstile_detected" and "no visible anti-spam" in c["title"].lower():
            note = "Confirm contact-form spam protection (hidden anti-spam cannot be verified without submitting)."
            if note not in seen:
                items.append(note)
                seen.add(note)
    return items


def build_improvements_list(checks: List[Dict[str, Any]]) -> List[str]:
    items: List[str] = []
    for c in checks:
        cid = c["id"]
        if cid == "header_x_powered_by" and c["status"] == "INFO":
            items.append(f"Strip low-impact version header(s): {c['evidence'] or c['detail']}")
        elif cid == "header_x_xss_protection":
            items.append("Remove obsolete X-XSS-Protection header (modern browsers ignore it).")
        elif cid == "header_content_security_policy" and c["status"] in ("INFO", "WARN"):
            items.append(f"{c['title']} — {c['detail']}")
        elif cid in ("path_readme_html", "path_license_txt", "path_plugin_elementor_readme", "path_plugin_wpfm_readme") and c["status"] == "INFO" and "fingerprinting" in c["title"].lower():
            items.append(f"{c['title']} (low-severity metadata note).")
        elif c["category"] in ("SEO / Housekeeping", "Privacy") and c["status"] == "INFO":
            items.append(f"{c['title']} ({c['category']}).")
    return items


def render_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    hg = report.get("header_grade")
    lines = [
        f"# WordPress Security Audit — `{report['target']}`",
        "",
        f"- **Generated (UTC):** `{report['timestamp']}`",
        f"- **Version:** `{report.get('version', VERSION)}`",
        f"- **Mode:** `{report['mode']}`",
        f"- **Canary:** `{report.get('canary_path', '')}` (`soft_404_host={report.get('soft_404_host', False)}`)",
        f"- **Summary:** `PASS={s['PASS']}` | `WARN={s['WARN']}` | `FAIL={s['FAIL']}` | `INFO={s['INFO']}`",
    ]
    if hg:
        lines.append(f"- **Header Grade:** `{hg['grade']}` ({hg['points']}/{hg['max_points']}) — *{hg['label']}*")
    lines.extend([
        "",
        f"> **Scope:** {report.get('scope_note', SCOPE_NOTE)}",
        f"> **Severity legend:** {report.get('severity_legend', SEVERITY_LEGEND)}",
        "",
        "## Confirmed Findings",
        "",
    ])
    confirmed = [c for c in report["checks"] if c["status"] in ("FAIL", "WARN")]
    if confirmed:
        for c in confirmed:
            ev = f" (`{c['evidence']}`)" if c["evidence"] else ""
            fix = get_remediation(c["id"], c["title"])
            lines.append(f"- **[{c['priority']}] {c['status']} — {c['title']}**{ev}: {c['detail']}. **Fix:** {fix}")
    else:
        lines.append("- No confirmed external `FAIL` or `WARN` findings in this run.")

    lines.extend(["", "## Needs Site-Owner Review", ""])
    owner_items = report.get("owner_review") or []
    if owner_items:
        for note in owner_items:
            lines.append(f"- {note}")
    else:
        lines.append("- Review updates, backups/restore, 2FA, user roles, and plugin/WAF settings inside WP Admin.")

    lines.extend(["", "## Improvements & Housekeeping", ""])
    improv_items = report.get("improvements") or []
    if improv_items:
        for note in improv_items:
            lines.append(f"- {note}")
    else:
        lines.append("- No low-impact fingerprinting or SEO housekeeping notes.")

    lines.extend([
        "",
        "## Full Check Table",
        "",
        "| Priority | Status | Category | Check | Detail | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for c in report["checks"]:
        ev = c["evidence"].replace("|", "\\|")
        det = c["detail"].replace("|", "\\|")
        lines.append(f"| `{c['priority']}` | **{c['status']}** | {c['category']} | {c['title']} | {det} | `{ev}` |" if ev else f"| `{c['priority']}` | **{c['status']}** | {c['category']} | {c['title']} | {det} | — |")
    plan = report.get("action_plan") or []
    heading_map = {
        "external": "External Action Plan",
        "internal": "Internal Action Plan",
        "combined": "Unified Action Plan",
    }
    plan_heading = heading_map.get(report.get("mode", "external").split("+")[0], "Action Plan")
    lines.extend(["", f"## {plan_heading}", ""])
    if plan:
        for item in plan:
            lines.append(f"- **[{item['priority']}] {item['status']}** — {item['title']}: {item['fix']}")
    else:
        lines.append("- No `FAIL` or `WARN` items requiring action in this run.")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency WordPress security auditor.")
    parser.add_argument("url", help="Target WordPress site URL (e.g. https://example.com)")
    parser.add_argument("--mode", choices=("external", "internal", "combined"), default="external", help="Audit mode: external (default), internal (WP-CLI JSON only), or combined")
    parser.add_argument("--wp-cli-json", dest="wp_cli_json", help="Path to local JSON output from harden_wp_cli.php -- --report=json")
    parser.add_argument("--wp-auth", action="store_true", help="Enable authenticated WP REST API checks via WP_AUTH_USER & WP_AUTH_APP_PASS env vars (HTTPS only)")
    parser.add_argument("--json", dest="json_out", help="Write full JSON report to this path")
    parser.add_argument("--md", dest="md_out", help="Write Markdown report to this path")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--max-seconds", type=int, default=120, help="Total wall-clock budget in seconds (default: 120)")
    args = parser.parse_args()

    base_url, apex_domain = normalize_base_url(args.url)
    if args.wp_auth and base_url.startswith("http://"):
        print("refusing to send application passwords over plain HTTP; use https://", file=sys.stderr)
        return 3
    if args.mode == "internal" and not args.wp_cli_json:
        print("--mode internal requires --wp-cli-json <path> (no CLI password flags accepted).", file=sys.stderr)
        return 3

    checks: List[Dict[str, Any]] = []
    run_meta: Dict[str, Any] = {}
    if args.mode in ("external", "combined"):
        ext_checks, run_meta = audit_external(base_url, apex_domain, args.timeout, max_seconds=args.max_seconds)
        checks.extend(ext_checks)
    if args.mode in ("internal", "combined") and args.wp_cli_json:
        try:
            checks.extend(load_wp_cli_json(args.wp_cli_json))
        except Exception as exc:
            print(f"failed to load --wp-cli-json '{args.wp_cli_json}': {exc}", file=sys.stderr)
            return 3
    if args.wp_auth:
        checks.extend(audit_wp_auth(base_url, args.timeout))

    mode_label = args.mode + ("+wp-auth" if args.wp_auth else "")
    action_plan = build_action_plan(checks)
    header_grade = compute_header_grade(checks) if args.mode in ("external", "combined") else None
    owner_review = build_owner_review_list(checks, run_meta.get("owner_review_notes"))
    improvements = build_improvements_list(checks)
    report = {
        "tool": "wp-security-architect",
        "version": VERSION,
        "target": base_url,
        "apex_domain": apex_domain,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": mode_label,
        "canary_path": run_meta.get("canary_path", ""),
        "soft_404_host": run_meta.get("soft_404_host", False),
        "path_hashes": run_meta.get("path_hashes", {}),
        "header_grade": header_grade,
        "rest_inventory": run_meta.get("rest_inventory", {}),
        "owner_review": owner_review,
        "improvements": improvements,
        "scope_note": SCOPE_NOTE,
        "severity_legend": SEVERITY_LEGEND,
        "summary": summarize(checks),
        "action_plan": action_plan,
        "checks": checks,
    }

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    md_text = render_markdown(report)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write(md_text)

    s = report["summary"]
    print(f"Target: {base_url} ({report['mode']})")
    print(f"Summary: PASS={s['PASS']} WARN={s['WARN']} FAIL={s['FAIL']} INFO={s['INFO']}")
    for c in checks:
        if c["status"] in ("FAIL", "WARN"):
            print(f"  [{c['priority']}] {c['status']}: {c['title']} — {c['detail']}")

    if any(c["status"] == "FAIL" for c in checks):
        return 2
    if any(c["status"] == "WARN" for c in checks):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"internal error: {exc}", file=sys.stderr)
        sys.exit(4)
