"""Network detection: which network am I on, my IP, the gateway, the subnet.

Everything here is read-only. It inspects the Mac's own routing table and
interface config. Nothing is sent onto the network from this module.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from dataclasses import dataclass


@dataclass
class NetworkInfo:
    interface: str          # e.g. "en0"
    local_ip: str           # this Mac's IP on the network
    gateway_ip: str         # the router
    netmask_prefix: int     # e.g. 24
    cidr: str               # e.g. "192.168.1.0/24"
    ssid: str | None        # Wi-Fi name, if on Wi-Fi and macOS reveals it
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


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""


def default_route() -> tuple[str | None, str | None]:
    """Return (gateway_ip, interface) from the macOS routing table."""
    out = _run(["route", "-n", "get", "default"])
    gw = iface = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("gateway:"):
            gw = line.split(":", 1)[1].strip()
        elif line.startswith("interface:"):
            iface = line.split(":", 1)[1].strip()
    return gw, iface


def interface_ipv4(iface: str) -> tuple[str | None, int | None]:
    """Return (ip, prefix_len) for an interface, parsed from ifconfig."""
    out = _run(["ifconfig", iface])
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", out)
    if not m:
        return None, None
    ip = m.group(1)
    mask_int = int(m.group(2), 16)
    prefix = bin(mask_int).count("1")
    return ip, prefix


def is_wifi_interface(iface: str) -> bool:
    """True if macOS lists this interface as its Wi-Fi hardware port."""
    out = _run(["networksetup", "-listallhardwareports"])
    port = None
    for line in out.splitlines():
        if line.startswith("Hardware Port:"):
            port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and line.split(":", 1)[1].strip() == iface:
            return port in ("Wi-Fi", "AirPort")
    return False


def current_ssid(iface: str) -> str | None:
    """Wi-Fi network name, or None if wired / unavailable.

    Recent macOS versions redact the SSID from command-line tools unless the
    calling app has Location Services permission, so this often returns None
    even on Wi-Fi. That's cosmetic — nothing else depends on the name.
    """
    for cmd, pat in ((["ipconfig", "getsummary", iface], r"^\s*SSID\s*:\s*(.+)$"),
                     (["networksetup", "-getairportnetwork", iface],
                      r"Current Wi-Fi Network:\s*(.+)")):
        m = re.search(pat, _run(cmd), re.MULTILINE)
        if m:
            name = m.group(1).strip()
            if name and name != "<redacted>":
                return name
    return None


def _detect_via_cli() -> tuple[str, str, str, int] | None:
    """(iface, ip, gateway, prefix) using BSD/macOS CLIs, or None."""
    gw, iface = default_route()
    if not gw or not iface:
        return None
    ip, prefix = interface_ipv4(iface)
    if not ip or prefix is None:
        return None
    return iface, ip, gw, prefix


def _detect_via_scapy() -> tuple[str, str, str, int] | None:
    """(iface, ip, gateway, prefix) from scapy's routing table. Cross-platform.

    Used as a fallback (e.g. on Linux, where the macOS CLIs don't apply).
    """
    try:
        from scapy.config import conf
        iface, local_ip, gateway = conf.route.route("0.0.0.0")
        if not local_ip or local_ip == "0.0.0.0":
            return None
        prefix = 24  # sane default if we can't find the subnet route
        for net_int, mask_int, gw, dev, out_ip, _metric in conf.route.routes:
            if dev == iface and gw in ("0.0.0.0", "") and net_int != 0 and mask_int != 0:
                if ipaddress.ip_address(local_ip) in ipaddress.ip_network(
                        f"{ipaddress.ip_address(net_int)}/{bin(mask_int).count('1')}",
                        strict=False):
                    prefix = bin(mask_int).count("1")
                    break
        return iface, local_ip, (gateway or "0.0.0.0"), prefix
    except Exception:
        return None


def detect() -> NetworkInfo | None:
    """Figure out the network this machine is on. Returns None if offline."""
    found = _detect_via_cli() or _detect_via_scapy()
    if not found:
        return None
    iface, ip, gw, prefix = found
    if not gw or gw == "0.0.0.0":
        return None
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    wifi = is_wifi_interface(iface)
    return NetworkInfo(
        interface=iface,
        local_ip=ip,
        gateway_ip=gw,
        netmask_prefix=prefix,
        cidr=str(net),
        ssid=current_ssid(iface) if wifi else None,
        host_count=net.num_addresses,
        is_wifi=wifi,
        hotspot=looks_like_hotspot(gw, str(net)),
    )
