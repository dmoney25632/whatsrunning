"""DNS: which names each device looks up, and which IPs those names resolve to."""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP

from .base import clean_host, is_lan

_A, _AAAA = 1, 28


class DnsQueryAnalyzer:
    """A DNS question (UDP/53) from a LAN device -> stats.record_dns."""

    name = "dns_query"

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or UDP not in pkt or pkt[UDP].dport != 53 or DNS not in pkt:
            return
        dns = pkt[DNS]
        if dns.qr != 0 or not dns.qdcount or DNSQR not in pkt:
            return
        src = pkt[IP].src
        qname = clean_host(pkt[DNSQR].qname)
        if qname and is_lan(src):
            ctx.stats.record_dns(src, qname)


def _answers(dns) -> list:
    """Answer records, across scapy versions (list in 2.6+, chained before)."""
    an = dns.an
    if an is None:
        return []
    if isinstance(an, list):
        return an
    out = []
    for i in range(int(dns.ancount or 0)):
        try:
            out.append(an[i])
        except Exception:
            break
    return out


class DnsResponseAnalyzer:
    """A DNS answer to a LAN device -> remote IP -> name (stats.record_dns_answer).

    The name recorded is the one the device asked for (the question), not the
    CNAME target, so 'nflxvideo.net' maps to the CDN IP it resolved to.
    """

    name = "dns_response"

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or UDP not in pkt or pkt[UDP].sport != 53 or DNS not in pkt:
            return
        dns = pkt[DNS]
        if dns.qr != 1 or not dns.ancount or DNSQR not in pkt:
            return
        if not is_lan(pkt[IP].dst):
            return
        qname = clean_host(pkt[DNSQR].qname)
        if not qname:
            return
        for rr in _answers(dns):
            if getattr(rr, "type", None) in (_A, _AAAA):
                rdata = getattr(rr, "rdata", None)
                if isinstance(rdata, str) and rdata:
                    ctx.stats.record_dns_answer(rdata, qname)
