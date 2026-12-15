"""Static + proxy harness mirroring the Caddyfile for browser E2E.

Serves site/ with the same strict CSP/security headers as production
Caddy and reverse-proxies /v1/* to the backend server port, injecting
X-Real-IP like Caddy header_up does.
"""

import http.client
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SITE = os.path.join(ROOT, "site")
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; "
    "form-action 'self'"
)
SECURITY = [
    ("Content-Security-Policy", CSP),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
]
MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
}


def make_handler(backend_port):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep test output clean
            pass

        def _send_headers(self, status, ctype, length=None, extra=()):
            self.send_response(status)
            for key, value in SECURITY:
                self.send_header(key, value)
            self.send_header("Content-Type", ctype)
            if length is not None:
                self.send_header("Content-Length", str(length))
            for key, value in extra:
                self.send_header(key, value)
            self.end_headers()

        def _proxy(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            conn = http.client.HTTPConnection(
                "127.0.0.1", backend_port, timeout=30)
            headers = {"X-Real-IP": "127.0.0.1"}
            for name in ("Authorization", "Content-Type"):
                if self.headers.get(name):
                    headers[name] = self.headers[name]
            conn.request(self.command, self.path, body=body,
                         headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
            extra = []
            retry = resp.getheader("Retry-After")
            if retry:
                extra.append(("Retry-After", retry))
            self._send_headers(
                resp.status,
                resp.getheader("Content-Type") or "application/json",
                len(data), extra)
            self.wfile.write(data)

        def _static_path(self):
            path = self.path.split("?", 1)[0].split("#", 1)[0]
            if path.startswith("/v1/"):
                return None
            candidates = []
            if path in ("/", ""):
                candidates = [os.path.join(SITE, "index.html")]
            elif path.startswith("/d/") and not path.endswith((".js", ".css")):
                candidates = [os.path.join(SITE, "d", "index.html")]
            elif path.startswith("/c/") and not path.endswith((".js", ".css")):
                candidates = [os.path.join(SITE, "c", "index.html")]
            else:
                rel = path.lstrip("/")
                candidates = [os.path.join(SITE, rel)]
            for cand in candidates:
                real = os.path.abspath(cand)
                if os.path.commonpath([real, SITE]) == SITE and os.path.isfile(real):
                    return real
            return False

        def _serve_static(self, head_only=False):
            path_only = self.path.split("?", 1)[0].split("#", 1)[0]
            if path_only in ("/d", "/c"):
                self._send_headers(
                    301, "text/plain; charset=utf-8", 0,
                    [("Location", f"{path_only}/")])
                return
            if path_only == "/index.html":
                self._send_headers(
                    301, "text/plain; charset=utf-8", 0,
                    [("Location", "/")])
                return
            if self.path.startswith("/v1/"):
                self._proxy()
                return
            path = self._static_path()
            if not path:
                self._send_headers(404, "text/plain", 9)
                if not head_only:
                    self.wfile.write(b"not found")
                return
            ext = os.path.splitext(path)[1]
            with open(path, "rb") as fh:
                data = fh.read()
            extra = (
                [("X-Robots-Tag", "noindex, nofollow")]
                if path_only.startswith(("/d/", "/c/"))
                and not path_only.endswith((".js", ".css"))
                else ()
            )
            self._send_headers(
                200, MIME.get(ext, "application/octet-stream"),
                len(data), extra)
            if not head_only:
                self.wfile.write(data)

        def do_GET(self):
            self._serve_static(head_only=False)

        def do_HEAD(self):
            self._serve_static(head_only=True)

        do_POST = _proxy
        do_PUT = _proxy
        do_DELETE = _proxy

    return Handler


class Harness:
    def __init__(self, backend_port):
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(backend_port))
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
