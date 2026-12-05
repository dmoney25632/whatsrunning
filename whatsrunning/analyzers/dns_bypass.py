"""DNS bypass: a device resolving names somewhere other than your network.

Three signals, each `info` (these are usually privacy features or vendor
hard-coding, not attacks) and each raised once per device:
  * plain DNS (port 53) to an internet resolver instead of the router or a
    LAN resolver (e.g. a TV hard-coded to 8.8.8.8) — skipped for resolvers in
    watchdog.allowed_resolvers;
  * DNS-over-TLS / DNS-over-QUIC (port 853) to anywhere;
  * DNS-over-HTTPS: TLS to a well-known DoH hostname, or HTTPS to a
    well-known public-resolver IP.
Encrypted DNS hides which names a device looks up, so whatsrunning sees less.
"""

from __future__ import annotations

from scapy.layers.inet import IP, TCP, UDP

from .base import is_lan
from .tls import extract_sni

DOH_HOSTS = frozenset({
    "dns.google", "dns.google.com", "dns64.dns.google",
    "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
    "1dot1dot1dot1.cloudflare-dns.com", "one.one.one.one", "security.cloudflare-dns.com",
    "family.cloudflare-dns.com",
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
    "doh.opendns.com", "doh.familyshield.opendns.com",
    "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard-dns.com", "dns.adguard.com",
    "doh.dns.sb", "dns.controld.com", "freedns.controld.com", "doh.mullvad.net",
    "dns.mullvad.net", "doh.libredns.gr", "dns.alidns.com", "doh.pub",
})

# Public resolvers that also answer DoH on 443 at the same address.
DOH_IPS = frozenset({
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "76.76.2.0", "76.76.10.0", "45.90.28.0", "45.90.30.0", "185.228.168.9",
})

_LESS = "whatsrunning can't see which sites it looks up"


class DnsBypassAnalyzer:
    name = "dns_bypass"

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt:
            return
        src, dst = pkt[IP].src, pkt[IP].dst
        if not is_lan(src) or is_lan(dst):
            return
        stats = ctx.stats
        if TCP in pkt:
            dport = pkt[TCP].dport
        elif UDP in pkt:
            dport = pkt[UDP].dport
        else:
            return

        if dport == 53:
            allowed = (ctx.config.get("watchdog") or {}).get("allowed_resolvers") or ()
            if dst in allowed:
                return
            stats.add_alert(
                "dns_bypass", src,
                f"sends DNS straight to {dst} instead of your router — it skips any "
                "filtering or parental controls set on the router (add the resolver to "
                "watchdog.allowed_resolvers if this is expected)",
                "info", key=("dns_bypass", src, "plain"))
        elif dport == 853:
            stats.add_alert(
                "dns_bypass", src,
                f"uses encrypted DNS (DNS-over-TLS to {dst}) — private, but {_LESS} "
                "and router DNS filtering is bypassed",
                "info", key=("dns_bypass", src, "dot"))
        elif dport == 443:
            host = None
            if TCP in pkt:
                payload = bytes(pkt[TCP].payload)
                if payload[:1] == b"\x16":
                    host = extract_sni(payload)
            if (host and host in DOH_HOSTS) or (dst in DOH_IPS and (host is None
                                                                    or host in DOH_HOSTS)):
                via = host or dst
                stats.add_alert(
                    "dns_bypass", src,
                    f"uses encrypted DNS (DNS-over-HTTPS via {via}) — private, but {_LESS} "
                    "and router DNS filtering is bypassed",
                    "info", key=("dns_bypass", src, "doh"))
