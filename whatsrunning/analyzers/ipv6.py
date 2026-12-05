"""IPv6 traffic attribution — the IPv6 analogue of dns/tls/flows combined.

IPv4 analyzers tell a device from the internet by its address (192.168.x.x is
local, everything else is remote). That can't work for IPv6: home devices get
globally routable addresses, so both ends of a connection look "global". So
here direction and ownership come from the Ethernet MAC instead (see
`CaptureContext.attribute_v6`): a frame from a device MAC is that device's
upload, a frame from the router's MAC is a download for whichever device owns
the destination address.

Everything learned is recorded under the device's IPv4 key when its MAC is
known, so one device stays one row even though LiveStats is IP-keyed. The
metadata extracted (looked-up names, TLS SNI, byte counts) is exactly what the
IPv4 analyzers extract; payloads are never stored.

This analyzer does nothing on networks without IPv6 — there simply are no
IPv6 packets to attribute.
"""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import TCP, UDP

try:
    from scapy.layers.inet6 import IPv6
except Exception:  # pragma: no cover
    IPv6 = None  # type: ignore

from .base import clean_host, is_broadcast6, is_lan6
from .dns import _A, _AAAA, _answers
from .tls import TlsSniAnalyzer


class Ipv6Analyzer:
    """IPv6 DNS, TLS SNI and byte accounting, attributed to devices by MAC."""

    name = "ipv6"

    def __init__(self):
        # Reuse the IPv4 SNI reassembler's segment logic for IPv6 flows too.
        self._sni = TlsSniAnalyzer()

    def __call__(self, pkt, ctx) -> None:
        if IPv6 is None or IPv6 not in pkt:
            return
        device_key, remote, up = ctx.attribute_v6(pkt)
        if device_key is None:
            return

        # DNS responses first (so a new flow can carry the resolved name), then
        # the device's own DNS questions, SNI, and byte accounting.
        if UDP in pkt and DNS in pkt:
            self._dns(pkt, ctx, device_key, up)
        if up and TCP in pkt and pkt[TCP].dport == 443:
            payload = bytes(pkt[TCP].payload)
            if payload:
                name = self._sni.sni_from_segment(
                    (pkt[IPv6].src, pkt[TCP].sport, pkt[IPv6].dst), payload)
                if name:
                    ctx.stats.record_sni(device_key, name, remote_ip=remote, remote_port=443)

        if is_broadcast6(remote) or is_lan6(remote):
            return   # local chatter (mDNS, NDP, SSDP) — not internet traffic
        proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "ip"
        port = 0
        if TCP in pkt:
            port = pkt[TCP].dport if up else pkt[TCP].sport
        elif UDP in pkt:
            port = pkt[UDP].dport if up else pkt[UDP].sport
        size = len(pkt)
        if up:
            ctx.stats.record_flow(device_key, remote, port, proto, up=size, down=0)
        else:
            ctx.stats.record_flow(device_key, remote, port, proto, up=0, down=size)

    def _dns(self, pkt, ctx, device_key, up) -> None:
        dns = pkt[DNS]
        if up and pkt[UDP].dport == 53 and dns.qr == 0 and dns.qdcount and DNSQR in pkt:
            qname = clean_host(pkt[DNSQR].qname)
            if qname:
                ctx.stats.record_dns(device_key, qname)
        elif not up and pkt[UDP].sport == 53 and dns.qr == 1 and dns.ancount and DNSQR in pkt:
            qname = clean_host(pkt[DNSQR].qname)
            if qname:
                for rr in _answers(dns):
                    if getattr(rr, "type", None) in (_A, _AAAA):
                        rdata = getattr(rr, "rdata", None)
                        if isinstance(rdata, str) and rdata:
                            ctx.stats.record_dns_answer(rdata, qname)
