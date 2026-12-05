"""macOS implementation of the platform interface."""

from __future__ import annotations

import os
import re
import shutil
import subprocess

from .common import NetworkInfo, build_info, detect_via_scapy, run, sysctl_get, sysctl_set

FORWARD_KEY = "net.inet.ip.forwarding"
# Stop the kernel telling devices "skip me, go straight to the router" (ICMP
# redirect) while traffic passes through, or capture silently fades out.
REDIRECT_KEY = "net.inet.ip.redirect"
# IPv6 equivalents (see monitor6.py). Same reasoning as above, for IPv6.
FORWARD6_KEY = "net.inet6.ip6.forwarding"
REDIRECT6_KEY = "net.inet6.ip6.redirect"


def is_admin() -> bool:
    return os.geteuid() == 0


def admin_hint() -> str:
    return "This needs root to send/capture packets. Re-run with: sudo whatsrunning ..."


def default_route() -> tuple[str | None, str | None]:
    """(gateway_ip, interface) from the macOS routing table."""
    gw = iface = None
    for line in run(["route", "-n", "get", "default"]).splitlines():
        line = line.strip()
        if line.startswith("gateway:"):
            gw = line.split(":", 1)[1].strip()
        elif line.startswith("interface:"):
            iface = line.split(":", 1)[1].strip()
    return gw, iface


def interface_ipv4(iface: str) -> tuple[str | None, int | None]:
    """(ip, prefix_len) for an interface, parsed from ifconfig."""
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", run(["ifconfig", iface]))
    if not m:
        return None, None
    return m.group(1), bin(int(m.group(2), 16)).count("1")


def is_wifi_interface(iface: str) -> bool:
    """True if macOS lists this interface as its Wi-Fi hardware port."""
    port = None
    for line in run(["networksetup", "-listallhardwareports"]).splitlines():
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
        m = re.search(pat, run(cmd), re.MULTILINE)
        if m:
            name = m.group(1).strip()
            if name and name != "<redacted>":
                return name
    return None


def _detect_via_cli() -> tuple[str, str, str, int] | None:
    gw, iface = default_route()
    if not gw or not iface:
        return None
    ip, prefix = interface_ipv4(iface)
    if not ip or prefix is None:
        return None
    return iface, ip, gw, prefix


def detect_network() -> NetworkInfo | None:
    return build_info(_detect_via_cli() or detect_via_scapy(), is_wifi_interface, current_ssid)


def get_forwarding() -> str | None:
    return sysctl_get(FORWARD_KEY)


def set_forwarding(value: str) -> bool:
    return sysctl_set(FORWARD_KEY, value)


def get_redirects() -> str | None:
    return sysctl_get(REDIRECT_KEY)


def set_redirects(value: str) -> bool:
    return sysctl_set(REDIRECT_KEY, value)


def get_forwarding6() -> str | None:
    return sysctl_get(FORWARD6_KEY)


def set_forwarding6(value: str) -> bool:
    return sysctl_set(FORWARD6_KEY, value)


def get_redirects6() -> str | None:
    return sysctl_get(REDIRECT6_KEY)


def set_redirects6(value: str) -> bool:
    return sysctl_set(REDIRECT6_KEY, value)


def default_gateway6(iface: str | None = None) -> str | None:
    """The router's IPv6 address for the default route (usually link-local)."""
    out = run(["route", "-n", "get", "-inet6", "default"])
    gw = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("gateway:"):
            gw = line.split(":", 1)[1].strip()
    if gw:
        # macOS appends the scope as "fe80::1%en0"; keep it off the bare address.
        return gw.split("%", 1)[0]
    return None


def ipv6_neighbors(iface: str | None = None) -> list[tuple[str, str]]:
    """(ipv6, mac) pairs from the macOS neighbor cache (`ndp -an`)."""
    out = []
    for line in run(["ndp", "-an"]).splitlines():
        parts = line.split()
        if len(parts) < 2 or ":" not in parts[0]:
            continue
        addr = parts[0].split("%", 1)[0]
        mac = parts[1].lower()
        if re.match(r"^([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}$", mac):
            out.append((addr, mac))
    return out


def _applescript_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def notify(title: str, body: str) -> None:
    if not shutil.which("osascript"):
        return
    script = f"display notification {_applescript_str(body)} with title {_applescript_str(title)}"
    try:
        subprocess.run(["osascript", "-e", script], capture_output=True, timeout=5)
    except Exception:
        pass
