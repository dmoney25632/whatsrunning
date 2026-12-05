"""OS-independent pieces of the platform layer.

NetworkInfo (what `detect_network()` returns), the hotspot heuristic, a
scapy-based route lookup that works anywhere scapy does, and small helpers
for running commands and sysctl on POSIX systems.
"""

from __future__ import annotations

import ipaddress
import subprocess
from dataclasses import dataclass


@dataclass
class NetworkInfo:
    interface: str          # e.g. "en0"
    local_ip: str           # this machine's IP on the network
    gateway_ip: str         # the router
    netmask_prefix: int     # e.g. 24
    cidr: str               # e.g. "192.168.1.0/24"
    ssid: str | None        # Wi-Fi name, if on Wi-Fi and the OS reveals it
    host_count: int         # how many addresses the subnet holds
    is_wifi: bool = False   # the interface is Wi-Fi (even if the name is hidden)
    hotspot: bool = False   # looks like a phone's Personal Hotspot, not a home router

    @property
    def where(self) -> str:
        """Plain-English description of the connection."""
        if self.hotspot:
            return "an iPhone Personal Hotspot"
        if self.is_wifi:
            return f'Wi-Fi "{self.ssid}"' if self.ssid else "Wi-Fi (macOS hides the network name)"
        return "a wired network"


# iOS Personal Hotspot always hands out 172.20.10.0/28 with the phone at .1.
_HOTSPOT_NET = ipaddress.ip_network("172.20.10.0/28")


def looks_like_hotspot(gateway_ip: str, cidr: str) -> bool:
    try:
        return (ipaddress.ip_address(gateway_ip) == ipaddress.ip_address("172.20.10.1")
                and ipaddress.ip_network(cidr, strict=False).subnet_of(_HOTSPOT_NET))
    except ValueError:
        return False


def run(cmd: list[str], timeout: float = 5) -> str:
    """stdout of a command, or "" if it is missing / fails / times out."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def sysctl_get(key: str) -> str | None:
    try:
        out = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or None
    except Exception:
        return None


def sysctl_set(key: str, value: str) -> bool:
    try:
        subprocess.run(["sysctl", "-w", f"{key}={value}"], capture_output=True, timeout=5)
        return sysctl_get(key) == value
    except Exception:
        return False


def detect_via_scapy() -> tuple[str, str, str, int] | None:
    """(iface, ip, gateway, prefix) from scapy's routing table. Cross-platform."""
    try:
        from scapy.config import conf
        iface, local_ip, gateway = conf.route.route("0.0.0.0")
        if not local_ip or local_ip == "0.0.0.0":
            return None
        prefix = 24  # sane default if we can't find the subnet route
        for net_int, mask_int, gw, dev, _out_ip, _metric in conf.route.routes:
            if dev == iface and gw in ("0.0.0.0", "") and net_int != 0 and mask_int != 0:
                if ipaddress.ip_address(local_ip) in ipaddress.ip_network(
                        f"{ipaddress.ip_address(net_int)}/{bin(mask_int).count('1')}",
                        strict=False):
                    prefix = bin(mask_int).count("1")
                    break
        return str(iface), local_ip, (gateway or "0.0.0.0"), prefix
    except Exception:
        return None


def build_info(found, is_wifi, ssid_for) -> NetworkInfo | None:
    """NetworkInfo from (iface, ip, gw, prefix), or None if there's no gateway."""
    if not found:
        return None
    iface, ip, gw, prefix = found
    if not gw or gw == "0.0.0.0":
        return None
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    wifi = bool(is_wifi(iface))
    return NetworkInfo(
        interface=iface,
        local_ip=ip,
        gateway_ip=gw,
        netmask_prefix=prefix,
        cidr=str(net),
        ssid=ssid_for(iface) if wifi else None,
        host_count=net.num_addresses,
        is_wifi=wifi,
        hotspot=looks_like_hotspot(gw, str(net)),
    )
