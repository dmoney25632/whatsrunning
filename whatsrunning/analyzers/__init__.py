"""Packet analyzers — the extension point for anything learned from traffic.

DEFAULT_ANALYZERS is a list of *factories*. PacketProcessor calls each one
once to get an analyzer, a callable `(pkt, ctx) -> None` (see base.py for
the CaptureContext). A class with `__call__(self, pkt, ctx)` is its own
factory; for a stateless function `fn`, register `lambda: fn`.

Give each analyzer a `name` attribute (defaults to the class/function name):
it's used for per-analyzer error counts and for the config feature toggle
`config["features"][name] = False`.

To add one: write `analyzers/<thing>.py`, then add one line below.
Order matters only if one analyzer reads what another records for the same
packet (DNS responses run before flows so new flows can carry the name).
"""

from __future__ import annotations

from .base import Analyzer, AnalyzerFactory, CaptureContext  # noqa: F401
from .dns import DnsQueryAnalyzer, DnsResponseAnalyzer
from .dns_bypass import DnsBypassAnalyzer
from .flows import FlowAnalyzer
from .insecure import InsecureProtocolAnalyzer
from .scan import ScanAnalyzer
from .threat import ThreatIntelAnalyzer
from .ipv6 import Ipv6Analyzer
from .quic import QuicSniAnalyzer
from .tls import TlsSniAnalyzer
from .ja4 import Ja4Analyzer
from .mdns import MdnsAnalyzer
from .dhcp import DhcpAnalyzer
from .ssdp import SsdpAnalyzer
from .netbios import NetbiosAnalyzer
from .identify import IdentityAnalyzer

DEFAULT_ANALYZERS: list = [
    DnsQueryAnalyzer,
    DnsResponseAnalyzer,
    TlsSniAnalyzer,
    Ja4Analyzer,          # reads the hello tls_sni just reassembled
    FlowAnalyzer,
    Ipv6Analyzer,         # IPv6 DNS/SNI/flows, attributed by MAC
    QuicSniAnalyzer,      # HTTP/3 site names
    ThreatIntelAnalyzer,
    DnsBypassAnalyzer,
    InsecureProtocolAnalyzer,
    ScanAnalyzer,
    MdnsAnalyzer,
    DhcpAnalyzer,
    SsdpAnalyzer,
    NetbiosAnalyzer,
    IdentityAnalyzer,     # periodically turns the facts above into kind / os
]


def analyzer_name(obj) -> str:
    return getattr(obj, "name", None) or getattr(obj, "__name__", None) or type(obj).__name__


def build(factories=None, config: dict | None = None) -> list:
    """Instantiate analyzers, skipping any whose feature toggle is off."""
    features = (config or {}).get("features", {}) or {}
    out = []
    for f in (DEFAULT_ANALYZERS if factories is None else factories):
        if features.get(analyzer_name(f), True) is False:
            continue
        out.append(f())
    return out
