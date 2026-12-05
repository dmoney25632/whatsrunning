"""Turn captured packets into meaningful records, fed into LiveStats.

For each packet we work out which device it belongs to and record:
  - DNS queries   (which names a device looked up)
  - TLS SNI       (the site name sent in the clear when an HTTPS session opens)
  - flow bytes    (how much went up / down, to where)

We never store packet payloads. HTTPS contents stay encrypted and unread; the
server name in the TLS handshake is sent unencrypted by the device itself.
"""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP

from .stats import LiveStats


class PacketProcessor:
    """Callable passed to the sniffer as prn. Runs in the capture thread."""

    def __init__(self, stats: LiveStats):
        self.stats = stats

    def __call__(self, pkt) -> None:
        self.stats.bump_packets()
        if IP not in pkt:
            return
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        size = len(pkt)

        # DNS query (usually UDP/53): record the question against the asker.
        if UDP in pkt and pkt[UDP].dport == 53 and DNS in pkt:
            dns = pkt[DNS]
            if dns.qr == 0 and dns.qdcount:
                try:
                    qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                    if qname and _is_lan(src):
                        self.stats.record_dns(src, qname)
                except Exception:
                    pass

        # TLS ClientHello on 443: pull the SNI (the destination site name).
        if TCP in pkt and pkt[TCP].dport == 443:
            payload = bytes(pkt[TCP].payload)
            if payload:
                name = _extract_sni(payload)
                if name and _is_lan(src):
                    self.stats.record_sni(src, name)

        self._account(src, dst, pkt, size)

    def _account(self, src: str, dst: str, pkt, size: int) -> None:
        proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "ip"
        src_local, dst_local = _is_lan(src), _is_lan(dst)
        if src_local and not dst_local:
            port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
            self.stats.record_flow(src, dst, port, proto, up=size, down=0)
        elif dst_local and not src_local:
            port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
            self.stats.record_flow(dst, src, port, proto, up=0, down=size)


def _is_lan(ip: str) -> bool:
    return (ip.startswith("192.168.") or ip.startswith("10.")
            or any(ip.startswith(f"172.{n}.") for n in range(16, 32)))


def _extract_sni(payload: bytes) -> str | None:
    """Minimal TLS ClientHello SNI parser. Returns the host name or None.

    Walks the handshake just far enough to reach the server_name extension.
    Bounds-checked throughout; malformed input yields None, never an error.
    """
    try:
        if len(payload) < 43 or payload[0] != 0x16:  # 0x16 = TLS handshake
            return None
        if payload[5] != 0x01:  # 0x01 = ClientHello
            return None
        p = 43  # skip record header, handshake header, version, random
        sid_len = payload[p]; p += 1 + sid_len          # session id
        cs_len = int.from_bytes(payload[p:p+2], "big"); p += 2 + cs_len  # cipher suites
        comp_len = payload[p]; p += 1 + comp_len         # compression methods
        if p + 2 > len(payload):
            return None
        ext_total = int.from_bytes(payload[p:p+2], "big"); p += 2
        end = min(len(payload), p + ext_total)
        while p + 4 <= end:
            etype = int.from_bytes(payload[p:p+2], "big")
            elen = int.from_bytes(payload[p+2:p+4], "big")
            p += 4
            if etype == 0x0000:  # server_name
                name_len = int.from_bytes(payload[p+3:p+5], "big")
                name = payload[p+5:p+5+name_len]
                return name.decode(errors="ignore") or None
            p += elen
    except Exception:
        return None
    return None
