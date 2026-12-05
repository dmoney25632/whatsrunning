"""DHCP (UDP 67/68): what a device says about itself when it asks for an address.

From client messages (DISCOVER / REQUEST / INFORM), keyed by the client's
hardware address (chaddr):

  dhcp_hostname      option 12, e.g. "Daytons-iPhone"
  dhcp_vendor_class  option 60, e.g. "MSFT 5.0", "android-dhcp-14"
  dhcp_fingerprint   option 55 (parameter request list) as "1,121,3,6,15,..."
                     — the order is characteristic of the OS's DHCP client

The client's IP comes from ciaddr, else its requested address (option 50),
else the packet's source, else an address already known for its MAC. If
none is known yet, the facts wait (bounded) for the server's ACK.
"""

from __future__ import annotations

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP

from .base import is_lan
from .passive import BoundedDict, clean_hostname, clean_label

_BAD_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}
_ACK = 5
_MAX_PRL = 64


def _opts(pkt) -> dict:
    out = {}
    if DHCP not in pkt:
        return out
    for opt in pkt[DHCP].options or []:
        if isinstance(opt, tuple) and len(opt) >= 2:
            out.setdefault(opt[0], opt[1])
    return out


def _mac(chaddr) -> str | None:
    raw = bytes(chaddr or b"")[:6]
    if len(raw) != 6:
        return None
    mac = ":".join(f"{b:02x}" for b in raw)
    return None if mac in _BAD_MACS else mac


def _ip(value) -> str | None:
    if isinstance(value, bytes) and len(value) == 4:
        value = ".".join(str(b) for b in value)
    if isinstance(value, str) and value != "0.0.0.0" and is_lan(value):
        return value
    return None


def fingerprint(prl) -> str | None:
    if isinstance(prl, int):
        prl = [prl]
    if isinstance(prl, (bytes, bytearray)):
        prl = list(prl)
    try:
        nums = [int(x) for x in list(prl)[:_MAX_PRL]]
    except (TypeError, ValueError):
        return None
    if not nums or any(n < 0 or n > 255 for n in nums):
        return None
    return ",".join(str(n) for n in nums)


class DhcpAnalyzer:
    """DHCP client options -> device facts."""

    name = "dhcp"

    def __init__(self):
        self._pending = BoundedDict(256)     # mac -> {key: value} awaiting an IP

    def __call__(self, pkt, ctx) -> None:
        if UDP not in pkt or BOOTP not in pkt:
            return
        if {pkt[UDP].sport, pkt[UDP].dport} - {67, 68}:
            return
        boot = pkt[BOOTP]
        mac = _mac(boot.chaddr)
        if mac is None:
            return
        opts = _opts(pkt)
        if boot.op == 2:                       # server reply: learn the address
            if opts.get("message-type") == _ACK and mac in self._pending:
                ip = _ip(boot.yiaddr)
                if ip:
                    self._store(ctx, ip, mac, self._pending.pop(mac))
            return
        if boot.op != 1:
            return
        facts = {}
        host = clean_hostname(opts.get("hostname"))
        if host:
            facts["dhcp_hostname"] = host
        vendor = clean_label(opts.get("vendor_class_id"), 128)
        if vendor:
            facts["dhcp_vendor_class"] = vendor
        fp = fingerprint(opts.get("param_req_list"))
        if fp:
            facts["dhcp_fingerprint"] = fp
        if not facts:
            return
        src = pkt[IP].src if IP in pkt else None
        ip = (_ip(boot.ciaddr) or _ip(opts.get("requested_addr")) or _ip(src)
              or self._known_ip(ctx, mac))
        if ip and ip != ctx.our_ip:
            self._store(ctx, ip, mac, facts)
        elif not ip:
            self._pending[mac] = facts

    @staticmethod
    def _known_ip(ctx, mac: str) -> str | None:
        for ip, m in ctx.stats.ip_to_mac().items():
            if m == mac:
                return ip
        return None

    @staticmethod
    def _store(ctx, ip: str, mac: str, facts: dict) -> None:
        for key, value in facts.items():
            ctx.stats.set_fact(ip, key, value, "dhcp", mac=mac)
