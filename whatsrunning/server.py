"""A tiny localhost dashboard server, standard library only.

Serves the dashboard page and the JSON API. API_ROUTES maps "/api/<name>" to
a function `(ctx: ApiContext, query: dict[str, str]) -> JSON-able`; `query`
holds the first value of each query-string parameter. To add an endpoint,
write the function (in its own module if you like) and register it:

    from whatsrunning.server import API_ROUTES
    API_ROUTES["/api/thing"] = my_route

Each request runs in its own thread. ApiContext.open_store() gives a fresh
SQLite connection for that request (connections never cross threads); close
it when done (it's a context manager). In a live session ctx.stats is the
LiveStats being filled by the capture thread.

Binds to 127.0.0.1 by default, and answers only requests whose Host header
is this machine (DNS-rebinding defense) — the dashboard never leaves it.
"""

from __future__ import annotations

import json
import secrets
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Dict
from urllib.parse import parse_qs, urlsplit

from .webdata import build_payload
from .watchdog.api import api_alerts
from . import insights_api, overview_api

try:
    from importlib.resources import files as _files
except ImportError:  # pragma: no cover
    _files = None


NONCE_PLACEHOLDER = b"__CSP_NONCE__"


def content_security_policy(nonce: str) -> str:
    """The dashboard page's CSP: its own inline script/style (by nonce) and
    same-origin API calls; nothing else loads, nothing frames it."""
    return ("default-src 'none'; "
            f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "img-src 'self' data:; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _dashboard_html() -> bytes:
    if _files is not None:
        return _files("whatsrunning").joinpath("data/dashboard.html").read_bytes()
    from pathlib import Path as _P  # pragma: no cover
    return (_P(__file__).parent / "data" / "dashboard.html").read_bytes()


class ApiContext:
    """What an API route can use.

    stats       LiveStats of the running session, or None (stored mode)
    network_id  the live session's network, or the --network chosen for `ui`
                (None = most recently seen network)
    db_path     the SQLite file (None = the default ~/.whatsrunning/data.db)
    live        True in a live session
    demo        True when serving the synthetic `ui --demo` dataset
    """

    def __init__(self, stats=None, network_id: str | None = None,
                 db_path: Path | str | None = None,
                 snapshot_fn: Callable[[], dict] | None = None, demo: bool = False):
        self.stats = stats
        self.demo = demo            # serving the synthetic `ui --demo` dataset
        self.network_id = network_id
        self.db_path = db_path
        self._snapshot_fn = snapshot_fn

    @property
    def live(self) -> bool:
        return self.stats is not None

    @contextmanager
    def open_store(self):
        from .store import Store
        s = Store(self.db_path)
        try:
            yield s
        finally:
            s.close()

    def resolve_network(self, store, query: dict) -> str | None:
        """?network=<id> if given, else this context's network, else the latest."""
        return query.get("network") or self.network_id or store.latest_network_id()

    def snapshot(self, network_id: str | None = None) -> dict:
        if self._snapshot_fn is not None:
            return self._snapshot_fn()
        if self.stats is not None and not network_id:
            return self.stats.snapshot()
        with self.open_store() as s:
            return s.to_snapshot(network_id or self.network_id)


def _int(query: dict, name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(query.get(name, default))))
    except (TypeError, ValueError):
        return default


def _float(query: dict, name: str, default: float) -> float:
    try:
        return float(query[name])
    except (KeyError, TypeError, ValueError):
        return default


def api_stats(ctx: ApiContext, query: dict):
    """The dashboard's main payload (see webdata.build_payload)."""
    snap = ctx.snapshot(query.get("network"))
    payload = build_payload(snap)
    payload["network_id"] = snap.get("network_id", ctx.network_id)
    return payload


def api_networks(ctx: ApiContext, query: dict):
    with ctx.open_store() as s:
        nets = s.networks()
    current = ctx.network_id if ctx.live else (ctx.network_id or (nets[0]["id"] if nets else None))
    for n in nets:
        n["current"] = n["id"] == current
    return {"networks": nets, "current": current, "live": ctx.live,
            "demo": getattr(ctx, "demo", False)}


def _label_events(events: list) -> list:
    """Add the knowledge base's company / category / risk for each event's host."""
    from . import knowledge
    for e in events:
        lab = knowledge.classify(e.get("host") or "")
        e["company"], e["category"], e["risk"] = lab.company, lab.category, lab.risk
    return events


def api_events(ctx: ApiContext, query: dict):
    """?mac=&limit=&network= — newest-first connection feed. Each event also
    carries the knowledge base's company / category / risk for its host."""
    limit = _int(query, "limit", 100, 1, 1000)
    mac = query.get("mac") or None
    if ctx.live and not query.get("network"):
        return {"events": _label_events(ctx.stats.recent_events(limit=limit, mac=mac)),
                "live": True}
    with ctx.open_store() as s:
        nid = ctx.resolve_network(s, query)
        events = s.recent_events(nid, limit=limit, mac=mac) if nid else []
    return {"events": _label_events(events), "network_id": nid, "live": False}


def api_timeline(ctx: ApiContext, query: dict):
    """?mac=&since=&network=&bucket= — per-minute bytes for one device (default
    last 24h). With `bucket` (seconds, a multiple of 60) the minutes are summed
    into buckets and empty buckets are filled with zeros."""
    mac = (query.get("mac") or "").strip().lower()
    if not mac:
        return {"error": "mac is required", "points": []}
    since = _float(query, "since", time.time() - 86400)
    with ctx.open_store() as s:
        nid = ctx.resolve_network(s, query)
        points = s.device_timeline(nid, mac, since) if nid else []
    if ctx.live and nid == ctx.network_id:
        # add what hasn't been flushed to disk yet
        ip_mac = ctx.stats.ip_to_mac()
        by_minute = {p["minute"]: p for p in points}
        for (ip, minute), (up, down) in ctx.stats.peek_buckets().items():
            if ip_mac.get(ip) != mac or minute < int(since // 60):
                continue
            p = by_minute.setdefault(minute, {"minute": minute, "ts": minute * 60,
                                              "bytes_up": 0, "bytes_down": 0})
            p["bytes_up"] += up
            p["bytes_down"] += down
        points = sorted(by_minute.values(), key=lambda p: p["minute"])
    bucket = int(_float(query, "bucket", 0)) // 60 * 60
    if bucket:
        now = time.time()
        bucket = max(bucket, int((now - since) / 2000) // 60 * 60 or 60)
        start = int(since // bucket) * bucket
        sums = {t: [0, 0] for t in range(start, int(now) + 1, bucket)}
        for p in points:
            t = p["ts"] // bucket * bucket
            if t in sums:
                sums[t][0] += p["bytes_up"]
                sums[t][1] += p["bytes_down"]
        return {"mac": mac, "network_id": nid, "since": since, "bucket": bucket,
                "points": [{"ts": t, "bytes_up": v[0], "bytes_down": v[1]}
                           for t, v in sorted(sums.items())]}
    return {"mac": mac, "network_id": nid, "since": since, "points": points}


API_ROUTES: Dict[str, Callable[[ApiContext, dict], object]] = {
    "/api/stats": api_stats,
    "/api/networks": api_networks,
    "/api/events": api_events,
    "/api/timeline": api_timeline,
    "/api/alerts": api_alerts,
    **insights_api.ROUTES,      # /api/apps, /api/companies, /api/privacy, /api/digest
    **overview_api.ROUTES,      # /api/overview, /api/household, /api/device_info
}

# Writes. Each is `fn(ctx, body: dict) -> (status, JSON-able)`. Only reached
# by same-origin requests from the dashboard (see _Handler._same_origin).
from .devices import api_device_post  # noqa: E402

API_POST_ROUTES: Dict[str, Callable[[ApiContext, dict], tuple]] = {
    "/api/device": api_device_post,
}
_MAX_POST = 8192


class _Handler(BaseHTTPRequestHandler):
    context: ApiContext = None   # type: ignore[assignment]  # set in make_server
    allowed_hosts = None         # Host header values we answer; None = any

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

    def _send(self, code: int, ctype: str, body: bytes, csp: str | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         csp or "default-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self._host_ok():
            self._send(403, "text/plain", b"forbidden")
            return
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(18)
            page = _dashboard_html().replace(NONCE_PLACEHOLDER, nonce.encode())
            self._send(200, "text/html; charset=utf-8", page, csp=content_security_policy(nonce))
            return
        route = API_ROUTES.get(parts.path)
        if route is None:
            self._send(404, "text/plain", b"not found")
            return
        query = {k: v[0] for k, v in parse_qs(parts.query).items() if v}
        try:
            body = route(self.context, query)
        except Exception as e:  # never 500 the dashboard to death
            body = {"error": str(e)}
            if parts.path == "/api/stats":
                body["devices"] = []
        self._send(200, "application/json", json.dumps(body, default=str).encode())

    def _same_origin(self) -> bool:
        """A write must come from the dashboard page itself.

        Browsers send Sec-Fetch-Site and/or Origin on POST; a request from
        another site (or one with neither header) is refused, so no web page
        can change your device notes behind your back.
        """
        site = self.headers.get("Sec-Fetch-Site")
        origin = self.headers.get("Origin")
        if site is None and origin is None:
            return False
        if site is not None and site.strip().lower() != "same-origin":
            return False
        if origin is not None:
            host = (self.headers.get("Host") or "").strip().lower()
            if not host or origin.strip().lower() != f"http://{host}":
                return False
        return True

    def do_POST(self) -> None:
        if not self._host_ok() or not self._same_origin():
            self._send(403, "text/plain", b"forbidden")
            return
        route = API_POST_ROUTES.get(urlsplit(self.path).path)
        if route is None:
            self._send(404, "text/plain", b"not found")
            return
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._send(415, "text/plain", b"expected application/json")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > _MAX_POST:
            self._send(413, "text/plain", b"too large")
            return
        try:
            data = json.loads(self.rfile.read(length) or b"null")
        except ValueError:
            self._send(400, "application/json", b'{"error": "invalid JSON"}')
            return
        try:
            status, body = route(self.context, data)
        except Exception as e:  # noqa: BLE001
            status, body = 500, {"error": str(e)}
        self._send(status, "application/json", json.dumps(body, default=str).encode())


def make_server(provider, host: str = "127.0.0.1", port: int = 7777) -> ThreadingHTTPServer:
    """`provider` is an ApiContext, or (legacy) a zero-arg snapshot callable."""
    ctx = provider if isinstance(provider, ApiContext) else ApiContext(snapshot_fn=provider)
    handler = type("Handler", (_Handler,), {"context": ctx})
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
