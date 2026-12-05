"""Find the devices on the network by asking "who has this IP?" (ARP).

An ARP scan is a normal, benign discovery step: the same question your own
Mac asks every time it talks to another device. It does not redirect or
capture anyone's traffic — it just builds the inventory you then choose from.
A best-effort reverse-DNS lookup gives devices a friendly name when the local
router provides one.
"""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, wait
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


# Sweeping more than this many addresses takes minutes and floods the network.
MAX_SCAN_PREFIX = 22   # i.e. at most a /22 (1,024 addresses)


def _reverse_name(ip: str) -> str:
    try:
        host = socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    # strip a trailing ".local"/".lan"/domain for readability
    from .parse import clean_host
    return (clean_host(host) or "").split(".")[0]


def _resolve_names(devices: list[Device], timeout: float = 3.0) -> None:
    """Reverse-DNS every device in parallel, giving up after `timeout` total.

    gethostbyaddr ignores socket timeouts, so one silent device used to stall
    discovery for seconds each; lookups now run side by side with a deadline.
    """
    if not devices:
        return
    pool = ThreadPoolExecutor(max_workers=min(32, len(devices)))
    futures = {pool.submit(_reverse_name, d.ip): d for d in devices}
    done, _ = wait(futures, timeout=timeout)
    for f in done:
        futures[f].name = f.result()
    pool.shutdown(wait=False)


def scan_range(cidr: str, local_ip: str | None = None) -> str:
    """The range to sweep: the subnet, or the /22 around this Mac if it's huge."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen >= MAX_SCAN_PREFIX or not local_ip:
        return str(net)
    return str(ipaddress.ip_network(f"{local_ip}/{MAX_SCAN_PREFIX}", strict=False))


def scan(cidr: str, iface: str, timeout: int = 3, resolve_names: bool = True,
         passes: int = 2) -> list[Device]:
    """Return the devices that answer an ARP sweep of the subnet.

    Two passes, because sleeping phones and IoT gear often miss the first ask.
    """
    seen: dict[str, Device] = {}
    for _ in range(passes):
        request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
        answered, _ = srp(request, iface=iface, timeout=timeout, verbose=False)
        for _sent, received in answered:
            ip, mac = received.psrc, received.hwsrc
            if ip not in seen:
                seen[ip] = Device(ip=ip, mac=mac, vendor=vendors.lookup(mac))
    devices = sorted(seen.values(), key=lambda d: tuple(int(p) for p in d.ip.split(".")))
    if resolve_names:
        _resolve_names(devices)
    return devices
