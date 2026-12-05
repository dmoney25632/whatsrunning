"""NetBIOS name service (UDP 137): Windows (and Samba) machine names.

A Windows PC registers its name by broadcast when it joins the network and
answers name queries for it. From a registration / refresh, or a positive
answer, whose address is the sender's own:

  netbios_name   e.g. "DESKTOP-4F2K9QX"

Only unique workstation / server names (suffix 0x00 / 0x20) are kept; group
names (workgroups, domains) are ignored.
"""

from __future__ import annotations

import re
import struct

from scapy.layers.inet import IP, UDP

from .base import is_lan
from .passive import sender_mac

_NAME_OK = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_REGISTER_OPS = (5, 8, 9)          # registration, refresh (8 and 9 are both used)


def _decode_name(data: bytes, p: int):
    """First-level-encoded NetBIOS name at p -> (name, suffix, next p)."""
    if p + 34 > len(data) or data[p] != 0x20 or data[p + 33] != 0:
        return None
    enc = data[p + 1:p + 33]
    raw = bytearray()
    for i in range(0, 32, 2):
        hi, lo = enc[i] - 0x41, enc[i + 1] - 0x41
        if not (0 <= hi <= 15 and 0 <= lo <= 15):
            return None
        raw.append((hi << 4) | lo)
    return bytes(raw[:15]), raw[15], p + 34


def parse_nbns(data: bytes):
    """(name, ip) a NetBIOS packet asserts for its owner, or None."""
    if len(data) < 12:
        return None
    flags, qd, an, _ns, ar = struct.unpack(">HHHHH", data[2:12])
    is_resp, opcode = flags >> 15, (flags >> 11) & 0xF
    decoded = _decode_name(data, 12)
    if decoded is None:
        return None
    name, suffix, p = decoded
    if not is_resp and opcode in _REGISTER_OPS and qd == 1 and ar >= 1:
        p += 4                                   # question type + class
        if p < len(data) and data[p] & 0xC0 == 0xC0:
            p += 2                               # compressed pointer to the name
        else:
            nxt = _decode_name(data, p)
            if nxt is None:
                return None
            p = nxt[2]
    elif not (is_resp and opcode == 0 and an >= 1):
        return None
    if p + 10 + 6 > len(data):
        return None
    rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[p:p + 10])
    if rtype != 0x0020 or rdlen < 6:
        return None
    nb_flags = int.from_bytes(data[p + 10:p + 12], "big")
    ip = ".".join(str(b) for b in data[p + 12:p + 16])
    if nb_flags & 0x8000 or suffix not in (0x00, 0x20):
        return None                              # a group name, or a service we don't name by
    try:
        text = name.decode("ascii").rstrip(" ")
    except UnicodeDecodeError:
        return None
    if not _NAME_OK.match(text) or text == "*":
        return None
    return text, ip


class NetbiosAnalyzer:
    """NetBIOS name registrations / answers -> netbios_name fact."""

    name = "netbios"

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or UDP not in pkt:
            return
        if pkt[UDP].sport != 137 and pkt[UDP].dport != 137:
            return
        src = pkt[IP].src
        if not is_lan(src):
            return
        found = parse_nbns(bytes(pkt[UDP].payload))
        if found is None or found[1] != src:
            return
        ctx.stats.set_fact(src, "netbios_name", found[0], "netbios",
                           mac=sender_mac(pkt, ctx, src))
