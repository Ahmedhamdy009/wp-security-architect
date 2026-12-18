import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))
VERIFY_SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "verify_wp_fixes.py"))


class TestV130(unittest.TestCase):
    def test_internal_mode_requires_wp_cli_json(self):
        proc = subprocess.run([sys.executable, SCRIPT, "https://example.com", "--mode", "internal"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--wp-cli-json", proc.stderr)

    def test_internal_mode_merges_wp_cli_json_and_renders_action_plan(self):
        sample = {
            "findings": [
                {"priority": "P1", "status": "FAIL", "title": "PHP Files in uploads/", "detail": "2 found"},
                {"priority": "P2", "status": "PASS", "title": "DISALLOW_FILE_EDIT", "detail": "Enabled"},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            in_json = os.path.join(tmp, "wpcli.json")
            out_json = os.path.join(tmp, "out.json")
            out_md = os.path.join(tmp, "out.md")
            with open(in_json, "w", encoding="utf-8") as f:
                json.dump(sample, f)
            proc = subprocess.run(
                [sys.executable, SCRIPT, "https://example.com", "--mode", "internal", "--wp-cli-json", in_json, "--json", out_json, "--md", out_md],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            with open(out_json, "r", encoding="utf-8") as f:
                rep = json.load(f)
            self.assertEqual(rep["version"], "1.3.0")
            self.assertEqual(rep["mode"], "internal")
            self.assertEqual(len(rep["action_plan"]), 1)
            with open(out_md, "r", encoding="utf-8") as f:
                md = f.read()
            self.assertIn("## Internal Action Plan", md)
            self.assertIn("PHP Files in uploads/", md)

    def test_verify_wp_fixes_refuses_wp_auth_over_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "base.json")
            with open(base, "w", encoding="utf-8") as f:
                json.dump({"checks": []}, f)
            env = os.environ.copy()
            env["WP_AUTH_USER"] = "admin"
            env["WP_AUTH_APP_PASS"] = "abcd efgh ijkl mnop"
            proc = subprocess.run(
                [sys.executable, VERIFY_SCRIPT, "http://127.0.0.1:9", "--before", base, "--wp-auth"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("plain HTTP", proc.stderr)

    def test_same_origin_308_redirect_detects_real_env_exposure(self):
        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_HEAD(self):
                self.do_GET()

            def do_GET(self):
                if self.path == "/.env":
                    self.send_response(308)
                    self.send_header("Location", "/real-env-target")
                    self.end_headers()
                    return
                if self.path == "/real-env-target":
                    body = b"DB_HOST=localhost\nDB_PASSWORD=topsecret\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/":
                    body = b"<html><body>ok</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_json = os.path.join(tmp, "r.json")
                proc = subprocess.run(
                    [sys.executable, SCRIPT, f"http://127.0.0.1:{port}", "--json", out_json, "--timeout", "3"],
                    capture_output=True,
                    text=True,
                )
                with open(out_json, "r", encoding="utf-8") as f:
                    rep = json.load(f)
            by_id = {c["id"]: c for c in rep["checks"]}
            self.assertEqual(by_id["path_env_file"]["status"], "FAIL")
            self.assertEqual(proc.returncode, 2)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
