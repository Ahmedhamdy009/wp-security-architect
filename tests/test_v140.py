import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))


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


if __name__ == "__main__":
    unittest.main()
