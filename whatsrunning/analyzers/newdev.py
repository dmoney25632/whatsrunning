"""Devices that join mid-session.

Only devices present at startup are redirected by default. This analyzer
watches for a device the monitor isn't already following — seen via ARP
(request or reply) or a DHCP exchange from a MAC that isn't the router, this
machine, or an existing target — and hands it to `ctx.on_new_device(ip, mac)`,
which `spoof` wires to the Monitor so the device is redirected from then on
(and restored at teardown). The existing `new_device` alert is raised once the
newly-followed device's traffic is captured (see LiveStats.record_flow).

Enabled only when `spoof` sets `ctx.on_new_device` (i.e. unless --no-follow-new).
"""

from __future__ import annotations

from scapy.layers.dhcp import BOOTP
from scapy.layers.l2 import ARP, Ether

from .base import _BAD_MACS


class NewDeviceAnalyzer:
    """ARP/DHCP from an unknown MAC -> ctx.on_new_device(ip, mac)."""

    name = "new_device"

    def __init__(self):
        self._handled: set = set()      # MACs we've already reported this session

    def __call__(self, pkt, ctx) -> None:
        if ctx.on_new_device is None:
            return
        mac, ip = self._source(pkt)
        if not mac or mac in _BAD_MACS or not ip or ip == "0.0.0.0":
            return
        if mac in self._handled or mac == ctx.our_mac or mac == ctx.gateway_mac:
            return
        # Already a known/followed device? (LiveStats carries every target.)
        if mac in set(ctx.stats.ip_to_mac().values()):
            return
        self._handled.add(mac)
        ctx.on_new_device(ip, mac)

    @staticmethod
    def _source(pkt):
        """(mac, ip) of the device that sent this ARP/DHCP frame, or (None, None)."""
        if ARP in pkt:
            arp = pkt[ARP]
            return (arp.hwsrc or "").lower(), arp.psrc
        if BOOTP in pkt and Ether in pkt:
            return (pkt[Ether].src or "").lower(), getattr(pkt[BOOTP], "ciaddr", None)
        return None, None
