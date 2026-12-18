import json
import os
import subprocess
import sys
import tempfile
import threading
import http.server
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "audit_wp_security.py"))


class TestRestNamespaces(unittest.TestCase):
    def test_probes_indexed_routes_and_never_passes_index_alone(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_HEAD(self):
                self.do_GET()

            def do_GET(self):
                if self.path == "/wp-json/":
                    body = json.dumps({"namespaces": ["wp/v2", "code-snippets/v1"]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path in ("/wp-json/wp/v2/", "/wp-json/code-snippets/v1/"):
                    body = b"{}"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jp = os.path.join(tmp, "r.json")
                subprocess.run([sys.executable, SCRIPT, f"http://127.0.0.1:{port}", "--json", jp, "--timeout", "3"], capture_output=True, text=True)
                with open(jp, "r", encoding="utf-8") as f:
                    rep = json.load(f)
            by_id = {c["id"]: c for c in rep["checks"]}
            self.assertIn("rest_routes_reachable", by_id)
            self.assertEqual(by_id["rest_routes_reachable"]["status"], "INFO")
            self.assertIn("2 of 2", by_id["rest_routes_reachable"]["title"])
            self.assertNotEqual(by_id["rest_index_exposure"]["status"], "PASS")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
