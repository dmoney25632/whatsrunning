"""TLS SNI: the site name a device sends in the clear when opening HTTPS.

Only the server_name field of the ClientHello is read; the encrypted session
that follows is never looked at.
"""

from __future__ import annotations

from collections import OrderedDict

from scapy.layers.inet import IP, TCP

from .base import clean_host, is_lan

_MAX_HELLO = 16384 + 5     # one TLS record, at most
_MAX_PENDING = 512         # flows with a half-received hello, at most


class TlsSniAnalyzer:
    """ClientHello on TCP/443 from a LAN device -> stats.record_sni."""

    name = "tls_sni"

    def __init__(self):
        # Partial TLS ClientHellos waiting for their next segment, per TCP flow.
        self._hello_bufs: "OrderedDict[tuple, bytearray]" = OrderedDict()

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or TCP not in pkt or pkt[TCP].dport != 443:
            return
        src, dst = pkt[IP].src, pkt[IP].dst
        if not is_lan(src):
            return
        payload = bytes(pkt[TCP].payload)
        if not payload:
            return
        hello = self.hello_from_segment((src, pkt[TCP].sport, dst), payload)
        if hello is None:
            return
        # Expose the complete hello to analyzers that run after this one
        # for the same packet (e.g. ja4); never stored.
        ctx.client_hello = (pkt, src, hello)
        name = extract_sni(hello)
        if name:
            ctx.stats.record_sni(src, name, remote_ip=dst, remote_port=443)

    def sni_from_segment(self, key: tuple, payload: bytes) -> str | None:
        """SNI from a ClientHello, reassembling it if it spans TCP segments."""
        hello = self.hello_from_segment(key, payload)
        return extract_sni(hello) if hello is not None else None

    def hello_from_segment(self, key: tuple, payload: bytes) -> bytes | None:
        """The complete ClientHello record, reassembling it across segments.

        Modern clients (post-quantum key shares, many extensions) often send a
        ClientHello bigger than one segment, and with randomized extension
        order the server_name can land in the second one. So when a hello is
        incomplete we hold its bytes (bounded) until the rest arrives.
        """
        buf = self._hello_bufs.pop(key, None)
        if buf is not None:
            buf += payload
            payload = bytes(buf)
        need = hello_len(payload)
        if need is None:
            return None
        if len(payload) < need:
            if len(payload) <= _MAX_HELLO:
                self._hello_bufs[key] = bytearray(payload)
                while len(self._hello_bufs) > _MAX_PENDING:
                    self._hello_bufs.popitem(last=False)
            return None
        return payload


def hello_len(payload: bytes) -> int | None:
    """Total bytes of the TLS record if this starts a ClientHello, else None."""
    if len(payload) < 6 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    return 5 + int.from_bytes(payload[3:5], "big")


def extract_sni(payload: bytes) -> str | None:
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
