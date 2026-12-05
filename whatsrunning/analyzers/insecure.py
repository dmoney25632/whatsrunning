"""Plaintext / insecure protocols a device uses.

  telnet (23)                 any connection attempt
  FTP (21)                    a login (USER/PASS) without first asking for TLS
  POP3 (110), IMAP (143),     a login command before STARTTLS / STLS
  SMTP (25, 587)
  HTTP (80)                   a request with an Authorization header, or a
                              POST to a login-like path

Metadata only: just the first bytes of client-to-server segments are looked
at, to recognise a command or request line. Nothing from them is stored but
the protocol, the host name and (for HTTP) the path without its query
string — never bodies, user names or passwords. Each (device, protocol,
remote) alerts once.
"""

from __future__ import annotations

import re
from collections import OrderedDict

from scapy.layers.inet import IP, TCP

from .base import clean_host, is_lan

_MAIL = {110: "POP3", 143: "IMAP", 25: "SMTP", 587: "SMTP"}
_LOGIN_RE = re.compile(rb"^(?:[A-Za-z0-9.]+ )?(USER|PASS|LOGIN|AUTH|AUTHENTICATE)\b", re.I)
_TLS_RE = re.compile(rb"^(?:[A-Za-z0-9.]+ )?(STARTTLS|STLS|AUTH TLS|AUTH SSL)\b", re.I)
_HTTP_RE = re.compile(rb"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S{1,2048}) HTTP/1\.[01]\r\n")
_LOGIN_PATH_RE = re.compile(r"(log-?in|sign-?in|auth|session|passw|account|wp-login|user)", re.I)
_MAX_FLOWS = 1024
_PEEK = 4096


class InsecureProtocolAnalyzer:
    name = "insecure_protocols"

    def __init__(self):
        self._tls_flows: "OrderedDict[tuple, bool]" = OrderedDict()   # flows that upgraded

    def _alert(self, ctx, ip, key, detail):
        ctx.stats.add_alert("insecure_protocol", ip, detail, "warn",
                            key=("insecure_protocol", ip) + key)

    def _remote(self, ctx, dst):
        return ctx.stats.hostname_for(dst) or dst

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or TCP not in pkt:
            return
        src, dst = pkt[IP].src, pkt[IP].dst
        if not is_lan(src):
            return
        tcp = pkt[TCP]
        dport = tcp.dport
        if dport == 23:
            if int(tcp.flags) & 0x12 == 0x02:          # SYN without ACK: a new connection
                self._alert(ctx, src, ("telnet", dst),
                            f"opened a telnet connection to {self._remote(ctx, dst)} — telnet "
                            "sends everything, passwords included, unencrypted; anyone on "
                            "the path can read it")
            return
        if dport not in (21, 80) and dport not in _MAIL:
            return
        payload = bytes(tcp.payload)[:_PEEK]
        if not payload:
            return
        flow = (src, tcp.sport, dst, dport)
        if dport == 80:
            self._http(ctx, src, dst, payload)
            return
        if _TLS_RE.match(payload):
            self._tls_flows[flow] = True
            while len(self._tls_flows) > _MAX_FLOWS:
                self._tls_flows.popitem(last=False)
            return
        if flow in self._tls_flows or not _LOGIN_RE.match(payload):
            return
        proto = "FTP" if dport == 21 else _MAIL[dport]
        what = "files" if dport == 21 else "email"
        self._alert(ctx, src, (proto, dst),
                    f"logged in to {proto} at {self._remote(ctx, dst)} without encryption — "
                    f"the {what} password crosses the network in plain text; switch the "
                    "app to the TLS/SSL option")

    def _http(self, ctx, src, dst, payload: bytes) -> None:
        m = _HTTP_RE.match(payload)
        if not m:
            return
        method = m.group(1).decode()
        path = m.group(2).decode("ascii", "replace").split("?", 1)[0].split("#", 1)[0][:200]
        head = payload.split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")[1:]
        host_hdr = None
        auth_scheme = None
        for line in lines:
            name, _, value = line.partition(b":")
            lname = name.strip().lower()
            if lname == b"host":
                host_hdr = clean_host(value.strip().split(b":")[0])
            elif lname == b"authorization":
                auth_scheme = (value.strip().split(b" ", 1)[0][:20]
                               .decode("ascii", "replace") or "unknown")
        host = host_hdr or self._remote(ctx, dst)
        if auth_scheme:
            weak = auth_scheme.lower() == "basic"
            self._alert(ctx, src, ("http_auth", host),
                        f"sent a password-protected request to http://{host} over plain HTTP "
                        f"({auth_scheme} auth) — "
                        + ("the password is readable by anyone on the path"
                           if weak else "the login can be intercepted or replayed"))
        elif method == "POST" and _LOGIN_PATH_RE.search(path):
            self._alert(ctx, src, ("http_login", host),
                        f"submitted what looks like a login form to http://{host}{path} over "
                        "plain HTTP — the password is sent unencrypted")
