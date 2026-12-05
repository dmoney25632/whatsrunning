"""Byte accounting: how much each device sends to / receives from where.

Also learns each device's MAC from the frames it sends, so devices keep one
identity (their MAC) even when their IP changes.
"""

from __future__ import annotations

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from .base import is_broadcast, is_lan

_BAD_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


class FlowAnalyzer:
    """LAN <-> internet IPv4 packets -> stats.record_flow (and learn_mac)."""

    name = "flows"

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt:
            return
        src, dst = pkt[IP].src, pkt[IP].dst
        if is_broadcast(src) or is_broadcast(dst):
            return   # local chatter (mDNS, SSDP, DHCP) — not internet traffic
        size = len(pkt)
        proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "ip"
        src_local, dst_local = is_lan(src), is_lan(dst)
        if src_local and not dst_local:
            if Ether in pkt:
                mac = (pkt[Ether].src or "").lower()
                if mac and mac not in _BAD_MACS and mac != ctx.gateway_mac:
                    ctx.stats.learn_mac(src, mac)
            port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
            ctx.stats.record_flow(src, dst, port, proto, up=size, down=0)
        elif dst_local and not src_local:
            port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
            ctx.stats.record_flow(dst, src, port, proto, up=0, down=size)
