"""Threat intel: a device contacting a known-malicious IP or hostname.

Checks DNS questions, TLS SNI and every flow's remote IP against the feeds
downloaded by `whatsrunning threat-update` (see watchdog/threats.py). With
no feeds on disk it does nothing. Each (device, indicator) alerts once.
"""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP

from .base import clean_host, is_lan
from .tls import extract_sni

_WHY = ("a device talking to known malware infrastructure may be infected "
        "— check it, update it, or reset it")


class ThreatIntelAnalyzer:
    name = "threat_intel"

    def __init__(self, intel=None):
        self.intel = intel          # ThreatIntel, loaded on first packet if None

    def _load(self, ctx):
        from ..watchdog import settings, threats
        s = settings(ctx.config)
        self.intel = threats.load(allowlist=s["threat_allowlist"])

    def _alert(self, ctx, ip, what, indicator, feed):
        ctx.stats.add_alert("threat_intel", ip,
                            f"{what} {indicator} (listed by {feed}) — {_WHY}",
                            "high", key=("threat_intel", ip, indicator))

    def __call__(self, pkt, ctx) -> None:
        if self.intel is None:
            self._load(ctx)
        intel = self.intel
        if not intel or IP not in pkt:
            return
        src, dst = pkt[IP].src, pkt[IP].dst
        src_lan, dst_lan = is_lan(src), is_lan(dst)
        if src_lan and not dst_lan:
            feed = intel.match_ip(dst)
            if feed:
                self._alert(ctx, src, "contacted", dst, feed)
        elif dst_lan and not src_lan:
            feed = intel.match_ip(src)
            if feed:
                self._alert(ctx, dst, "exchanged traffic with", src, feed)
        if not src_lan or not intel.hosts:
            return
        if UDP in pkt and pkt[UDP].dport == 53 and DNS in pkt and DNSQR in pkt \
                and pkt[DNS].qr == 0:
            host = clean_host(pkt[DNSQR].qname)
            feed = intel.match_host(host) if host else None
            if feed:
                self._alert(ctx, src, "looked up", host, feed)
        elif TCP in pkt and pkt[TCP].dport == 443:
            payload = bytes(pkt[TCP].payload)
            if payload[:1] == b"\x16":
                host = extract_sni(payload)
                feed = intel.match_host(host) if host else None
                if feed:
                    self._alert(ctx, src, "opened HTTPS to", host, feed)
