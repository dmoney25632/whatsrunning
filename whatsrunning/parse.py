"""Turn captured packets into meaningful records, fed into LiveStats.

For each packet we work out which device it belongs to and record:
  - DNS queries   (which names a device looked up)
  - TLS SNI       (the site name sent in the clear when an HTTPS session opens)
  - flow bytes    (how much went up / down, to where)

We never store packet payloads. HTTPS contents stay encrypted and unread; the
server name in the TLS handshake is sent unencrypted by the device itself.
"""

from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from .stats import LiveStats


class PacketProcessor:
    """Callable passed to the sniffer as prn. Runs in the capture thread.

    While redirecting, every packet crosses this interface twice: once as it
    arrives from the device (or router), and again when this Mac's kernel
    forwards it on, re-sent from our own MAC. Counting both would double every
    byte and lookup, so frames sent *from our MAC* are skipped — that drops the
    forwarded copies and this Mac's own outbound traffic. Packets to/from this
    Mac's IP are skipped too, so the Mac never shows up as a monitored device.
    """

    def __init__(self, stats: LiveStats, our_mac: str | None = None,
                 our_ip: str | None = None):
        self.stats = stats
        self.our_mac = (our_mac or "").lower() or None
        self.our_ip = our_ip
        # Partial TLS ClientHellos waiting for their next segment, per TCP flow.
        self._hello_bufs: "OrderedDict[tuple, bytearray]" = OrderedDict()

    def __call__(self, pkt) -> None:
        if self.our_mac and Ether in pkt and pkt[Ether].src.lower() == self.our_mac:
            return
        if IP not in pkt:
            self.stats.bump_packets()
            return
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        if self.our_ip and self.our_ip in (src, dst):
            return
        self.stats.bump_packets()
        size = len(pkt)

        # DNS query (usually UDP/53): record the question against the asker.
        if UDP in pkt and pkt[UDP].dport == 53 and DNS in pkt:
            dns = pkt[DNS]
            if dns.qr == 0 and dns.qdcount:
                try:
                    qname = clean_host(pkt[DNSQR].qname)
                    if qname and _is_lan(src):
                        self.stats.record_dns(src, qname)
                except Exception:
                    pass

        # TLS ClientHello on 443: pull the SNI (the destination site name).
        if TCP in pkt and pkt[TCP].dport == 443 and _is_lan(src):
            payload = bytes(pkt[TCP].payload)
            if payload:
                key = (src, pkt[TCP].sport, dst)
                name = self._sni_from_segment(key, payload)
                if name:
                    self.stats.record_sni(src, name)

        self._account(src, dst, pkt, size)

    def _sni_from_segment(self, key: tuple, payload: bytes) -> str | None:
        """SNI from a ClientHello, reassembling it if it spans TCP segments.

        Modern clients (post-quantum key shares, many extensions) often send a
        ClientHello bigger than one segment, and with randomized extension
        order the server_name can land in the second one. So when a hello is
        incomplete we hold its bytes (bounded) until the rest arrives.
        """
        buf = self._hello_bufs.pop(key, None)
        if buf is not None:
            buf += payload
            payload = bytes(buf)
        need = _hello_len(payload)
        if need is None:
            return None
        if len(payload) < need:
            if len(payload) <= _MAX_HELLO:
                self._hello_bufs[key] = bytearray(payload)
                while len(self._hello_bufs) > _MAX_PENDING:
                    self._hello_bufs.popitem(last=False)
            return None
        return _extract_sni(payload)

    def _account(self, src: str, dst: str, pkt, size: int) -> None:
        if _is_broadcast(src) or _is_broadcast(dst):
            return   # local chatter (mDNS, SSDP, DHCP) — not internet traffic
        proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "ip"
        src_local, dst_local = _is_lan(src), _is_lan(dst)
        if src_local and not dst_local:
            port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
            self.stats.record_flow(src, dst, port, proto, up=size, down=0)
        elif dst_local and not src_local:
            port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
            self.stats.record_flow(dst, src, port, proto, up=0, down=size)


_MAX_HELLO = 16384 + 5     # one TLS record, at most
_MAX_PENDING = 512         # flows with a half-received hello, at most

# A hostname: letters, digits, hyphen, underscore, dots. Anything else (a
# device can put arbitrary bytes in a DNS query) is dropped rather than stored
# or shown, so names can never carry markup or terminal escape codes.
_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


def clean_host(raw) -> str | None:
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


def _hello_len(payload: bytes) -> int | None:
    """Total bytes of the TLS record if this starts a ClientHello, else None."""
    if len(payload) < 6 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    return 5 + int.from_bytes(payload[3:5], "big")


def _is_broadcast(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return a.is_multicast or a == ipaddress.IPv4Address("255.255.255.255")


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
                if p + 5 + name_len > len(payload):
                    return None          # truncated — never return half a name
                return clean_host(payload[p+5:p+5+name_len])
            p += elen
    except Exception:
        return None
    return None
