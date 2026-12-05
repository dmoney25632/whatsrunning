"""Scanning: a device probing many hosts or ports in a short window.

What this laptop can see while redirecting: ARP requests (broadcast, so a
device sweeping the LAN asks "who has ...?" for every address), and the
device's TCP connection attempts that pass through it. Signals, within
watchdog.lan_scan_window_s seconds (default 60):

  * ARP requests for >= lan_scan_hosts distinct LAN addresses,
  * TCP SYNs to >= lan_scan_hosts distinct LAN hosts,
  * TCP SYNs to >= lan_scan_ports distinct ports on one host,
  * TCP SYNs to >= internet_scan_hosts distinct internet hosts on one
    non-web port (worm-like spreading, e.g. infected cameras hunting for
    other telnet devices).

Packet timestamps (pkt.time) drive the window, so replayed captures and
tests behave the same as live ones. Each (device, signal) alerts once.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether

from .base import is_lan

_WEB_PORTS = {80, 443, 8080, 8443}
_MAX_TRACKED = 4096     # events kept per (device, signal) at most


class _Window:
    """Distinct values seen within the last `span` seconds."""

    __slots__ = ("span", "events", "counts")

    def __init__(self, span: float):
        self.span = span
        self.events: deque = deque()
        self.counts: dict = defaultdict(int)

    def add(self, ts: float, value) -> int:
        self.events.append((ts, value))
        self.counts[value] += 1
        while self.events and (ts - self.events[0][0] > self.span
                               or len(self.events) > _MAX_TRACKED):
            _, old = self.events.popleft()
            self.counts[old] -= 1
            if self.counts[old] <= 0:
                del self.counts[old]
        return len(self.counts)


class ScanAnalyzer:
    name = "lan_scan"

    def __init__(self):
        self._windows: dict = {}
        self._cfg = None

    def _settings(self, ctx):
        if self._cfg is None:
            from ..watchdog import settings
            self._cfg = settings(ctx.config)
        return self._cfg

    def _window(self, key, span):
        w = self._windows.get(key)
        if w is None:
            if len(self._windows) > 20000:
                self._windows.clear()
            w = self._windows[key] = _Window(span)
        return w

    def __call__(self, pkt, ctx) -> None:
        s = self._settings(ctx)
        span = float(s["lan_scan_window_s"])
        ts = float(getattr(pkt, "time", 0) or 0) or time.time()

        if ARP in pkt:
            arp = pkt[ARP]
            if arp.op != 1:
                return
            src, target = arp.psrc, arp.pdst
            if (not is_lan(src) or src in (ctx.gateway_ip, ctx.our_ip) or src == target
                    or src == "0.0.0.0"):
                return
            mac = (pkt[Ether].src.lower() if Ether in pkt else None)
            if mac and mac == ctx.gateway_mac:
                return
            n = self._window((src, "arp"), span).add(ts, target)
            if n >= int(s["lan_scan_hosts"]):
                self._alert(ctx, src, "arp",
                            f"asked for {n} different addresses on your network within "
                            f"{int(span)}s — it is sweeping the LAN for devices", mac=mac)
            return

        if IP not in pkt or TCP not in pkt:
            return
        tcp = pkt[TCP]
        if int(tcp.flags) & 0x12 != 0x02:          # only fresh SYNs
            return
        src, dst = pkt[IP].src, pkt[IP].dst
        if not is_lan(src) or src == ctx.our_ip:
            return
        port = int(tcp.dport)
        if is_lan(dst):
            n = self._window((src, "lan_hosts"), span).add(ts, dst)
            if n >= int(s["lan_scan_hosts"]):
                self._alert(ctx, src, "lan_hosts",
                            f"tried to connect to {n} different devices on your network "
                            f"within {int(span)}s — it is scanning the LAN")
        n = self._window((src, "ports", dst), span).add(ts, port)
        if n >= int(s["lan_scan_ports"]):
            self._alert(ctx, src, ("ports", dst),
                        f"probed {n} different ports on {dst} within {int(span)}s — "
                        "a port scan")
        if not is_lan(dst) and port not in _WEB_PORTS:
            n = self._window((src, "inet", port), span).add(ts, dst)
            if n >= int(s["internet_scan_hosts"]):
                self._alert(ctx, src, ("inet", port),
                            f"tried port {port} on {n} different internet hosts within "
                            f"{int(span)}s — worm-like scanning")

    @staticmethod
    def _alert(ctx, ip, signal, what, mac=None):
        ctx.stats.add_alert(
            "scan", ip,
            f"{what}. Unless you are running a network tool on it, this is how "
            "malware looks for its next target",
            "warn", mac=mac, key=("scan", ip, signal))
