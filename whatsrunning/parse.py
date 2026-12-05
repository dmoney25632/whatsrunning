"""Turn captured packets into records in LiveStats, via the analyzers.

PacketProcessor is the sniffer's `prn`. It does the filtering every analyzer
relies on, then hands each surviving packet to every analyzer in turn (see
analyzers/__init__.py: DNS queries and answers, TLS SNI, byte accounting,
plus whatever is registered there).

We never store packet payloads. HTTPS contents stay encrypted and unread; the
server name in the TLS handshake is sent unencrypted by the device itself.
"""

from __future__ import annotations

from collections import Counter

from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

from . import analyzers as _analyzers
from .analyzers.base import CaptureContext, clean_host, is_broadcast, is_lan  # noqa: F401
from .analyzers.tls import extract_sni as _extract_sni, hello_len as _hello_len  # noqa: F401
from .stats import LiveStats

# Back-compat aliases for the old private helpers.
_is_lan = is_lan
_is_broadcast = is_broadcast


class PacketProcessor:
    """Callable passed to the sniffer as prn. Runs in the capture thread.

    While redirecting, every packet crosses this interface twice: once as it
    arrives from the device (or router), and again when this Mac's kernel
    forwards it on, re-sent from our own MAC. Counting both would double every
    byte and lookup, so frames sent *from our MAC* are skipped — that drops the
    forwarded copies and this Mac's own outbound traffic. Packets to/from this
    Mac's IP are skipped too, so the Mac never shows up as a monitored device.

    Each analyzer runs inside its own try/except: an analyzer that raises is
    counted in `errors[name]` (last message in `last_error[name]`) and capture
    continues with the next analyzer and the next packet.
    """

    def __init__(self, stats: LiveStats, our_mac: str | None = None,
                 our_ip: str | None = None, analyzers: list | None = None,
                 gateway_ip: str | None = None, gateway_mac: str | None = None,
                 network_id: str | None = None, config: dict | None = None,
                 on_new_device=None, taps: list | None = None):
        self.stats = stats
        self.ctx = CaptureContext(stats, our_ip=our_ip, our_mac=our_mac,
                                  gateway_ip=gateway_ip, gateway_mac=gateway_mac,
                                  network_id=network_id, config=config,
                                  on_new_device=on_new_device)
        self.our_mac = self.ctx.our_mac
        self.our_ip = our_ip
        self.analyzers = (_analyzers.build(config=config) if analyzers is None
                          else list(analyzers))
        # Packet taps run on every surviving packet, after the de-dup filtering
        # the analyzers rely on (so they get exactly one copy per packet). Used
        # by `spoof --pcap` to record full packets; a tap error never stops
        # capture.
        self.taps = list(taps or [])
        self.errors: Counter = Counter()
        self.last_error: dict = {}

    def __call__(self, pkt) -> None:
        if self.our_mac and Ether in pkt and pkt[Ether].src.lower() == self.our_mac:
            return
        if IP in pkt and self.our_ip and self.our_ip in (pkt[IP].src, pkt[IP].dst):
            return
        self.stats.bump_packets()
        for tap in self.taps:
            try:
                tap(pkt)
            except Exception as e:  # a broken tap must never stop capture
                self.errors["tap"] += 1
                self.last_error["tap"] = f"{type(e).__name__}: {e}"
        for analyzer in self.analyzers:
            try:
                analyzer(pkt, self.ctx)
            except Exception as e:  # one broken analyzer must never stop capture
                name = _analyzers.analyzer_name(analyzer)
                self.errors[name] += 1
                self.last_error[name] = f"{type(e).__name__}: {e}"
