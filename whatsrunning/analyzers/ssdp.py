"""SSDP / UPnP (UDP 1900): the software banner devices announce.

Smart TVs, streamers, speakers, printers and routers multicast NOTIFY
messages (and answer M-SEARCH) with headers such as

    SERVER: Roku/9.4.0 UPnP/1.0 Roku/9.4.0
    NT:     urn:schemas-upnp-org:device:MediaRenderer:1

Learned per device:
  ssdp_server   the SERVER header
  ssdp_type     the UPnP device types it announces ("MediaRenderer,...")

Strictly passive: the LOCATION URL (a device description document) is never
fetched.
"""

from __future__ import annotations

import re

from scapy.layers.inet import IP, UDP

from .base import is_broadcast, is_lan
from .passive import BoundedDict, clean_label, sender_mac

_MAX_BYTES = 4096
_MAX_TYPES = 8
_DEVICE_TYPE = re.compile(r"urn:[A-Za-z0-9.-]{1,64}:device:([A-Za-z0-9_.-]{1,48}):\d+")
_DIAL = re.compile(r"urn:dial-multiscreen-org:service:dial:\d+", re.I)


def parse_headers(data: bytes):
    """(start line, {lower-case header: value}) or None if not SSDP."""
    text = data[:_MAX_BYTES].decode("latin-1")
    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")
    start = lines[0].strip().upper()
    if not (start.startswith("NOTIFY ") or start.startswith("HTTP/1.1 200")):
        return None
    headers = {}
    for line in lines[1:40]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if k and k not in headers:
            headers[k] = v.strip()
    return start, headers


class SsdpAnalyzer:
    """SSDP announcements / search responses from LAN devices -> facts."""

    name = "ssdp"

    def __init__(self):
        self._types = BoundedDict()          # ip -> set of device types

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or UDP not in pkt:
            return
        if pkt[UDP].sport != 1900 and pkt[UDP].dport != 1900:
            return
        src = pkt[IP].src
        if not is_lan(src) or is_broadcast(src):
            return
        parsed = parse_headers(bytes(pkt[UDP].payload))
        if parsed is None:
            return
        start, h = parsed
        if start.startswith("NOTIFY") and "byebye" in h.get("nts", "").lower():
            return
        mac = sender_mac(pkt, ctx, src)
        server = clean_label(h.get("server"), 128)
        if server:
            ctx.stats.set_fact(src, "ssdp_server", server, "ssdp", mac=mac)
        found = set()
        for field in ("nt", "st", "usn"):
            v = h.get(field, "")
            found.update(_DEVICE_TYPE.findall(v))
            if _DIAL.search(v):
                found.add("dial")
        if found:
            cur = self._types.get(src) or set()
            new = (cur | found)
            if new != cur and len(cur) < _MAX_TYPES:
                new = set(sorted(new)[:_MAX_TYPES])
                self._types[src] = new
                ctx.stats.set_fact(src, "ssdp_type", ",".join(sorted(new)), "ssdp", mac=mac)
