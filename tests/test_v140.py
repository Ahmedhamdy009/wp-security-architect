import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))
SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import audit_wp_security as auditor  # noqa: E402


def _serve_custom(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


class TestV140BriefAcceptance(unittest.TestCase):
    def test_empty_csp_and_direct_login_and_xmlrpc_and_readme_fingerprinting(self):
        post_seen = {"flag": False}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):
                post_seen["flag"] = True
                self.send_response(405)
                self.end_headers()

            def do_HEAD(self):
                self.do_GET()

            def do_GET(self):
                if self.path == "/":
                    body = b"<html><body><form>contact</form></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Security-Policy", "upgrade-insecure-requests")
                    self.send_header("X-XSS-Protection", "1; mode=block")
                    self.send_header("X-Powered-By", "PHP/8.2")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                if self.path in ("/.env", "/.git/config"):
                    self.send_response(403)
                    self.end_headers()
                    return
                if self.path == "/readme.html":
                    body = b"<html><head><title>WordPress Readme</title></head></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                if self.path == "/xmlrpc.php":
                    body = b"XML-RPC server accepts POST requests only."
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                if self.path == "/wp-login.php":
                    body = b"<html><form id='loginform'>wp-login</form></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                if self.path == "/wp-json/":
                    body = json.dumps({
                        "namespaces": ["wp/v2", "oembed/1.0", "mcp", "wordfence/v1"],
                        "authentication": {"application-passwords": {"endpoints": {}}},
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                if self.path in ("/wp-json/wp/v2/", "/wp-json/oembed/1.0/", "/wp-json/mcp/", "/wp-json/wordfence/v1/"):
                    body = b"{}"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv, url = _serve_custom(Handler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jp = os.path.join(tmp, "r.json")
                mp = os.path.join(tmp, "r.md")
                subprocess.run([sys.executable, SCRIPT, url, "--json", jp, "--md", mp, "--timeout", "3"], capture_output=True, text=True)
                with open(jp, "r", encoding="utf-8") as f:
                    rep = json.load(f)
                with open(mp, "r", encoding="utf-8") as f:
                    md = f.read()

            by_id = {c["id"]: c for c in rep["checks"]}
            self.assertFalse(post_seen["flag"], "External mode must never send POST")
            # 1. Effectively empty CSP -> WARN, never PASS
            self.assertEqual(by_id["header_content_security_policy"]["status"], "WARN")
            self.assertIn("effectively empty", by_id["header_content_security_policy"]["title"].lower())
            # X-XSS-Protection obsolete -> INFO
            self.assertEqual(by_id["header_x_xss_protection"]["status"], "INFO")
            self.assertIn("obsolete", by_id["header_x_xss_protection"]["title"].lower())
            # Header grade disclaimer present
            self.assertIn("excludes updates, backups, 2FA", rep["header_grade"]["label"])
            # 2. Blocked .env/.git -> existence unconfirmed wording
            self.assertIn("not readable from outside", by_id["path_env_file"]["title"].lower())
            self.assertIn("existence unconfirmed", by_id["path_env_file"]["detail"].lower())
            # 3. readme.html -> low fingerprinting INFO, never FAIL
            self.assertEqual(by_id["path_readme_html"]["status"], "INFO")
            self.assertIn("fingerprinting", by_id["path_readme_html"]["title"].lower())
            # 4. REST classification + owner review
            inv = rep["rest_inventory"]
            self.assertEqual(len(inv["core_namespaces"]), 2)
            self.assertEqual(len(inv["plugin_or_custom_namespaces"]), 2)
            self.assertTrue(inv["application_passwords_advertised"])
            owner_text = " ".join(rep["owner_review"]).lower()
            self.assertIn("application passwords", owner_text)
            self.assertIn("wordfence", owner_text)
            self.assertIn("mcp", owner_text)
            # 5. Direct login form -> INFO (no 2FA verdict)
            self.assertEqual(by_id["wp_login_protection"]["status"], "INFO")
            self.assertIn("direct form", by_id["wp_login_protection"]["title"].lower())
            # 6. XML-RPC GET enabled -> INFO, plain language
            self.assertEqual(by_id["path_xmlrpc_php"]["status"], "INFO")
            self.assertIn("xml-rpc", by_id["path_xmlrpc_php"]["title"].lower())
            # 7. Privacy & Turnstile -> not visible wording
            self.assertIn("no privacy page visible", by_id["privacy_policy"]["title"].lower())
            self.assertIn("no visible anti-spam", by_id["turnstile_detected"]["title"].lower())
            # 8. Report structure sections present
            self.assertIn("## Confirmed Findings", md)
            self.assertIn("## Needs Site-Owner Review", md)
            self.assertIn("## Improvements & Housekeeping", md)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_evaluate_csp_unsafe_clean_and_upgrade_only(self):
        # Unsafe CSP policies must NEVER get PASS
        for bad_csp in (
            "default-src * 'unsafe-inline' 'unsafe-eval'",
            "default-src 'self'; script-src 'self' 'unsafe-inline'",
            "default-src 'self'; script-src 'self' 'unsafe-eval'",
            "default-src 'self'; frame-ancestors *",
        ):
            status, title, detail = auditor.evaluate_csp(bad_csp)
            self.assertEqual(status, "WARN", f"Expected WARN for {bad_csp!r}, got {status} ({title})")
            self.assertTrue("weak" in detail.lower() or "permissive" in title.lower())

        # upgrade-insecure-requests alone stays WARN effectively empty
        st_empty, t_empty, _ = auditor.evaluate_csp("upgrade-insecure-requests")
        self.assertEqual(st_empty, "WARN")
        self.assertIn("effectively empty", t_empty.lower())

        # Clean restrictive CSP stays PASS
        clean_csp = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
        st_ok, _, _ = auditor.evaluate_csp(clean_csp)
        self.assertEqual(st_ok, "PASS")

    def test_malformed_wp_json_index_does_not_crash(self):
        payloads = [
            b"[]",
            b'"ok"',
            b"null",
            b"12345",
            b"<html>error</html>",
            b'{"namespaces": 5}',
            b'{"namespaces": "wp/v2"}',
            b'{"namespaces": [{"a": 1}]}',
            b"",
        ]
        for payload in payloads:
            class MalformedHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):  # noqa: A002
                    return

                def do_HEAD(self):
                    self.send_response(404)
                    self.end_headers()

                def do_GET(self):
                    if self.path == "/wp-json/":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return
                    self.send_response(404)
                    self.end_headers()

            srv, url = _serve_custom(MalformedHandler)
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    jp = os.path.join(tmp, "r.json")
                    mp = os.path.join(tmp, "r.md")
                    subprocess.run([sys.executable, SCRIPT, url, "--json", jp, "--md", mp, "--timeout", "3"], capture_output=True, text=True)
                    self.assertTrue(os.path.exists(jp), f"JSON report missing for /wp-json/ body {payload!r}")
                    self.assertTrue(os.path.exists(mp), f"MD report missing for /wp-json/ body {payload!r}")
                    with open(jp, "r", encoding="utf-8") as f:
                        rep = json.load(f)
                    by_id = {c["id"]: c for c in rep["checks"]}
                    self.assertIn("rest_index_exposure", by_id)
                    self.assertNotEqual(by_id["rest_index_exposure"]["status"], "PASS", f"Malformed/empty /wp-json/ body {payload!r} must not report PASS")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_auth_redirect_refuses_http_downgrade_and_cross_host(self):
        leaked = {"auth": None}

        class TargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                leaked["auth"] = self.headers.get("Authorization")
                self.send_response(200)
                self.end_headers()

        tgt_srv, tgt_url = _serve_custom(TargetHandler)

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", tgt_url + "/steal")
                self.end_headers()

        redir_srv, redir_url = _serve_custom(RedirectHandler)
        try:
            res = auditor.http_get_same_origin(
                redir_url + "/wp-json/wp/v2/plugins",
                headers={"Authorization": "Basic c2VjcmV0"},
                require_https=True,
                timeout=3,
            )
            self.assertEqual(res["status"], 302)
            self.assertIsNone(leaked["auth"], "Authorization header leaked across HTTP redirect!")
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            tgt_srv.shutdown()
            tgt_srv.server_close()

    def test_unreachable_probes_do_not_report_pass(self):
        # Pick an unused localhost port quickly by binding and closing
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]
        checks, _ = auditor.audit_external(f"http://127.0.0.1:{dead_port}", "127.0.0.1", timeout=1, max_seconds=15)
        for c in checks:
            self.assertNotEqual(c["status"], "PASS", f"{c['id']} must not report PASS when target is unreachable")

    def test_dns_doh_failure_reports_warn_not_fail(self):
        orig_doh = auditor.dns_doh_query
        auditor.dns_doh_query = lambda name, rtype, timeout=15: None
        try:
            class OkHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):  # noqa: A002
                    return

                def do_HEAD(self):
                    self.send_response(404)
                    self.end_headers()

                def do_GET(self):
                    self.send_response(404)
                    self.end_headers()

            srv, url = _serve_custom(OkHandler)
            try:
                checks, _ = auditor.audit_external(url, "example.com", timeout=2, max_seconds=15)
                by_id = {c["id"]: c for c in checks}
                self.assertEqual(by_id["dns_dmarc"]["status"], "WARN")
                self.assertIn("lookup failed", by_id["dns_dmarc"]["title"].lower())
                self.assertEqual(by_id["dns_spf"]["status"], "WARN")
                self.assertEqual(by_id["dns_caa"]["status"], "WARN")
                self.assertEqual(by_id["dns_mx"]["status"], "WARN")
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            auditor.dns_doh_query = orig_doh


if __name__ == "__main__":
    unittest.main()
