"""A tiny localhost dashboard server, standard library only.

Serves the dashboard page and a /api/stats JSON endpoint. The endpoint calls a
`provider` you pass in — stats.snapshot for a live session, or a fresh
Store().to_snapshot() for stored data. Each request runs in its own thread, so
the stored provider opens its own SQLite connection per call (no cross-thread
sharing). Binds to 127.0.0.1 by default — the dashboard never leaves the machine.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .webdata import build_payload

try:
    from importlib.resources import files as _files
except ImportError:  # pragma: no cover
    _files = None


def _dashboard_html() -> bytes:
    if _files is not None:
        return _files("whatsrunning").joinpath("data/dashboard.html").read_bytes()
    from pathlib import Path  # pragma: no cover
    return (Path(__file__).parent / "data" / "dashboard.html").read_bytes()


class _Handler(BaseHTTPRequestHandler):
    provider = None        # set on the subclass in make_server
    allowed_hosts = None   # Host header values we answer; None = any

    def _host_ok(self) -> bool:
        """Refuse requests whose Host header isn't this machine.

        Without this, any web page you visit could use DNS rebinding (point its
        own domain at 127.0.0.1) and read your network data from the dashboard.
        """
        if self.allowed_hosts is None:
            return True
        return (self.headers.get("Host") or "").lower() in self.allowed_hosts

    def log_message(self, *_args):  # keep the terminal clean
        pass

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self._host_ok():
            self._send(403, "text/plain", b"forbidden")
            return
        if self.path == "/" or self.path.startswith("/?"):
            self._send(200, "text/html; charset=utf-8", _dashboard_html())
        elif self.path.startswith("/api/stats"):
            try:
                payload = build_payload(self.provider())
                self._send(200, "application/json", json.dumps(payload).encode())
            except Exception as e:  # never 500 the dashboard to death
                self._send(200, "application/json",
                           json.dumps({"error": str(e), "devices": []}).encode())
        else:
            self._send(404, "text/plain", b"not found")


def make_server(provider, host: str = "127.0.0.1", port: int = 7777) -> ThreadingHTTPServer:
    handler = type("Handler", (_Handler,), {"provider": staticmethod(provider)})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    if host not in ("0.0.0.0", "", "::"):
        bound = srv.server_address[1]          # the real port, even if 0 was asked
        handler.allowed_hosts = {f"{h}:{bound}" for h in
                                 ("127.0.0.1", "localhost", "[::1]", host.lower())}
    return srv


def serve_blocking(provider, host: str = "127.0.0.1", port: int = 7777) -> None:
    srv = make_server(provider, host, port)
    print(f"  Dashboard: http://{host}:{port}   (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
