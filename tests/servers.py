import contextlib
import http.server
import json
import threading
from typing import Iterator, List, Tuple


def _make_handler(mode: str, seen_auth_headers: List[str]):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            auth = self.headers.get("Authorization")
            if auth:
                seen_auth_headers.append(auth)

            if mode == "catchall":
                self._send(200, b"<html><head><title>Not Found</title></head><body>page not found</body></html>")
                return

            if mode == "forbidden":
                if self.path == "/":
                    self._send(200, b"<html><body>home</body></html>")
                elif self.path == "/wp-json/":
                    self._send(200, json.dumps({"namespaces": ["wp/v2"]}).encode(), "application/json")
                elif self.path in ("/robots.txt", "/sitemap.xml", "/privacy-policy/"):
                    self._send(200, b"ok", "text/plain")
                else:
                    self._send(403, b"forbidden", "text/plain")
                return

            if mode == "realfiles":
                if self.path == "/":
                    self._send(200, b"<html><body>home</body></html>")
                elif self.path == "/.env":
                    self._send(200, b"DB_HOST=127.0.0.1\nDB_PASSWORD=supersecretvalue\n", "text/plain")
                elif self.path == "/.git/config":
                    self._send(200, b"[core]\n\trepositoryformatversion = 0\n", "text/plain")
                else:
                    self._send(404, b"not found", "text/plain")
                return

            self._send(404, b"not found", "text/plain")

    return Handler


@contextlib.contextmanager
def run_fixture(mode: str) -> Iterator[Tuple[str, List[str]]]:
    seen_auth_headers: List[str] = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(mode, seen_auth_headers))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", seen_auth_headers
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
