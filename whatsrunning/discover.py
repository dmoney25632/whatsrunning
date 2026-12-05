"""Find the devices on the network by asking "who has this IP?" (ARP).

An ARP scan is a normal, benign discovery step: the same question your own
Mac asks every time it talks to another device. It does not redirect or
capture anyone's traffic — it just builds the inventory you then choose from.
A best-effort reverse-DNS lookup gives devices a friendly name when the local
router provides one.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass

from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

from . import vendors


@dataclass
class Device:
    ip: str
    mac: str
    vendor: str
    name: str = ""

    @property
    def label(self) -> str:
        return self.name or self.vendor or "unknown device"


def _reverse_name(ip: str, timeout: float = 0.5) -> str:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        host = socket.gethostbyaddr(ip)[0]
        # strip a trailing ".local"/".lan"/domain for readability
        return host.split(".")[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)


def scan(cidr: str, iface: str, timeout: int = 3, resolve_names: bool = True) -> list[Device]:
    """Return the devices that answer an ARP sweep of the subnet."""
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
    answered, _ = srp(request, iface=iface, timeout=timeout, verbose=False)
    seen: dict[str, Device] = {}
    for _sent, received in answered:
        ip, mac = received.psrc, received.hwsrc
        if ip not in seen:
            seen[ip] = Device(ip=ip, mac=mac, vendor=vendors.lookup(mac))
    devices = sorted(seen.values(), key=lambda d: tuple(int(p) for p in d.ip.split(".")))
    if resolve_names:
        for d in devices:
            d.name = _reverse_name(d.ip)
    return devices
