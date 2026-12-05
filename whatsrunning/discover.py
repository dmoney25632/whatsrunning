"""Find the devices on the network by asking "who has this IP?" (ARP).

An ARP scan is a normal, benign discovery step: the same question your own
Mac asks every time it talks to another device. It does not redirect or
capture anyone's traffic — it just builds the inventory you then choose from.
"""

from __future__ import annotations

from dataclasses import dataclass

from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

from . import vendors


@dataclass
class Device:
    ip: str
    mac: str
    vendor: str

    @property
    def label(self) -> str:
        return self.vendor or "unknown device"


def scan(cidr: str, iface: str, timeout: int = 3) -> list[Device]:
    """Return the devices that answer an ARP sweep of the subnet."""
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
    answered, _ = srp(request, iface=iface, timeout=timeout, verbose=False)
    seen: dict[str, Device] = {}
    for _sent, received in answered:
        ip, mac = received.psrc, received.hwsrc
        if ip not in seen:
            seen[ip] = Device(ip=ip, mac=mac, vendor=vendors.lookup(mac))
    return sorted(seen.values(), key=lambda d: tuple(int(p) for p in d.ip.split(".")))
