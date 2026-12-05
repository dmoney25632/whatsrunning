"""The analyzer contract, the context analyzers get, and shared helpers.

An analyzer is any callable `(pkt, ctx) -> None`. It runs in the capture
thread, once per packet that survived PacketProcessor's filtering (forwarded
duplicates and this machine's own traffic are already gone). It records
what it learns through `ctx.stats` (a LiveStats) and must be fast; it may
raise — PacketProcessor catches and counts the error per analyzer, and
capture carries on.

Metadata only: analyzers must never store payload contents.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Dict, Optional

try:  # Protocol is 3.8+, fine on 3.9
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

from scapy.layers.inet import IP


class Analyzer(Protocol):
    """Structural type: anything callable as analyzer(pkt, ctx)."""

    def __call__(self, pkt: Any, ctx: "CaptureContext") -> None: ...


class CaptureContext:
    """What an analyzer can see besides the packet.

    stats        LiveStats to record into (record_dns, record_sni, record_flow,
                 record_dns_answer, record_event, set_fact, add_alert, learn_mac)
    our_ip       this machine's IPv4 address (str or None)
    our_mac      this machine's MAC, lowercase (str or None)
    gateway_ip   the router's IP (str or None)
    gateway_mac  the router's MAC, lowercase (str or None)
    network_id   id of the network being monitored (router MAC) or None
    config       the loaded config dict (see config.py); {} if none
    client_hello (pkt, device ip, ClientHello bytes) set by tls_sni for the
                 current packet when it completes a hello (read by ja4)
    """

    def __init__(self, stats, our_ip: Optional[str] = None, our_mac: Optional[str] = None,
                 gateway_ip: Optional[str] = None, gateway_mac: Optional[str] = None,
                 network_id: Optional[str] = None, config: Optional[Dict] = None):
        self.stats = stats
        self.our_ip = our_ip
        self.our_mac = (our_mac or "").lower() or None
        self.gateway_ip = gateway_ip
        self.gateway_mac = (gateway_mac or "").lower() or None
        self.network_id = network_id
        self.config = config or {}
        self.client_hello = None

    def is_lan(self, ip: str) -> bool:
        return is_lan(ip)

    def device_ip_for(self, pkt) -> Optional[str]:
        """The local device a packet belongs to: its LAN-side IPv4 address.

        Upload (LAN -> elsewhere) gives the source, download gives the
        destination; LAN-to-LAN gives the source. None if neither end is on
        the LAN (or the packet has no IPv4 layer).
        """
        if IP not in pkt:
            return None
        src, dst = pkt[IP].src, pkt[IP].dst
        if is_lan(src) and src != self.our_ip:
            return src
        if is_lan(dst) and dst != self.our_ip:
            return dst
        return None


AnalyzerFactory = Callable[[], Callable[[Any, CaptureContext], None]]


# A hostname: letters, digits, hyphen, underscore, dots. Anything else (a
# device can put arbitrary bytes in a DNS query) is dropped rather than stored
# or shown, so names can never carry markup or terminal escape codes.
_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


def clean_host(raw) -> Optional[str]:
    """Normalize a hostname from the wire, or None if it isn't a sane one."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("ascii")
        except UnicodeDecodeError:
            return None
    host = (raw or "").strip().lower().rstrip(".")
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        return None
    return host


def is_lan(ip: str) -> bool:
    return (ip.startswith("192.168.") or ip.startswith("10.")
            or any(ip.startswith(f"172.{n}.") for n in range(16, 32)))


def is_broadcast(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return a.is_multicast or a == ipaddress.IPv4Address("255.255.255.255")
