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
    ssid: str | None        # Wi-Fi name, if on Wi-Fi
    host_count: int         # how many addresses the subnet holds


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


def current_ssid(iface: str) -> str | None:
    """Wi-Fi network name, or None if wired / unavailable."""
    out = _run(["networksetup", "-getairportnetwork", iface])
    m = re.search(r"Current Wi-Fi Network:\s*(.+)", out)
    if m:
        return m.group(1).strip()
    return None


def detect() -> NetworkInfo | None:
    """Figure out the network this Mac is currently on. Returns None if offline."""
    gw, iface = default_route()
    if not gw or not iface:
        return None
    ip, prefix = interface_ipv4(iface)
    if not ip or prefix is None:
        return None
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return NetworkInfo(
        interface=iface,
        local_ip=ip,
        gateway_ip=gw,
        netmask_prefix=prefix,
        cidr=str(net),
        ssid=current_ssid(iface),
        host_count=net.num_addresses,
    )
