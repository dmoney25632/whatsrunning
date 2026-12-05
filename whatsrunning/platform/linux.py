"""Linux implementation of the platform interface (best effort)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .common import NetworkInfo, build_info, detect_via_scapy, run, sysctl_get, sysctl_set

FORWARD_KEY = "net.ipv4.ip_forward"
# Linux has a global send_redirects and a per-interface one; a redirect is sent
# only if BOTH are on, so we turn off both for the capture interface and
# restore both. "all" is the primary value get/set report.
REDIRECT_KEY = "net.ipv4.conf.all.send_redirects"
FORWARD6_KEY = "net.ipv6.conf.all.forwarding"
# Linux has no sysctl to stop *sending* ICMPv6 redirects, so redirects6 is a
# no-op here; see monitor6.py. (net.ipv6.conf.all.forwarding above is the one
# that matters for passing IPv6 through this machine.)
REDIRECT6_KEY = None

# The capture interface, remembered during detect_network(), so the redirect
# get/set can also touch net.ipv4.conf.<iface>.send_redirects.
_state: dict = {"iface": None}


def is_admin() -> bool:
    return os.geteuid() == 0


def admin_hint() -> str:
    return "This needs root to send/capture packets. Re-run with: sudo whatsrunning ..."


def is_wifi_interface(iface: str) -> bool:
    return (Path("/sys/class/net") / iface / "wireless").exists()


def current_ssid(iface: str) -> str | None:
    if shutil.which("iwgetid"):
        name = run(["iwgetid", "-r", iface]).strip()
        if name:
            return name
    if shutil.which("nmcli"):
        # active:ssid lines; the connected network has active == "yes".
        for line in run(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"]).splitlines():
            if line.startswith("yes:"):
                name = line.split(":", 1)[1].strip()
                if name:
                    return name
    return None


def detect_network() -> NetworkInfo | None:
    found = detect_via_scapy()
    if found:
        _state["iface"] = found[0]
    return build_info(found, is_wifi_interface, current_ssid)


def get_forwarding() -> str | None:
    return sysctl_get(FORWARD_KEY)


def set_forwarding(value: str) -> bool:
    return sysctl_set(FORWARD_KEY, value)


def _iface_redirect_key(iface: str) -> str:
    return f"net.ipv4.conf.{iface}.send_redirects"


def get_redirects() -> str | None:
    return sysctl_get(REDIRECT_KEY)


def set_redirects(value: str) -> bool:
    ok = sysctl_set(REDIRECT_KEY, value)
    iface = _state.get("iface")
    if iface:
        # Per-interface too; its success doesn't gate the "all" result.
        sysctl_set(_iface_redirect_key(iface), value)
    return ok


def capture_ready() -> bool:
    """libpcap is almost always present on Linux; capture still needs root
    (or CAP_NET_RAW). We report ready and surface the real cause at runtime."""
    return True


def capture_hint() -> str:
    return ("Packet capture needs libpcap and the CAP_NET_RAW capability. "
            "Run with sudo (sudo npx whatsrunning spoof), and on Debian/Ubuntu "
            "install it with: sudo apt install libpcap0.8")


def get_forwarding6() -> str | None:
    return sysctl_get(FORWARD6_KEY)


def set_forwarding6(value: str) -> bool:
    return sysctl_set(FORWARD6_KEY, value)


def get_redirects6() -> str | None:
    return sysctl_get(REDIRECT6_KEY) if REDIRECT6_KEY else None


def set_redirects6(value: str) -> bool:
    return sysctl_set(REDIRECT6_KEY, value) if REDIRECT6_KEY else False


def default_gateway6(iface: str | None = None) -> str | None:
    """The router's IPv6 address for the default route (usually link-local)."""
    for line in run(["ip", "-6", "route", "show", "default"]).splitlines():
        parts = line.split()
        if "via" in parts:
            return parts[parts.index("via") + 1].split("%", 1)[0]
    return None


def ipv6_neighbors(iface: str | None = None) -> list[tuple[str, str]]:
    """(ipv6, mac) pairs from the Linux neighbor table (`ip -6 neigh`)."""
    out = []
    for line in run(["ip", "-6", "neigh", "show"]).splitlines():
        parts = line.split()
        if len(parts) >= 1 and ":" in parts[0] and "lladdr" in parts:
            mac = parts[parts.index("lladdr") + 1].lower()
            out.append((parts[0].split("%", 1)[0], mac))
    return out


def notify(title: str, body: str) -> None:
    if not shutil.which("notify-send"):
        return
    try:
        subprocess.run(["notify-send", title, body], capture_output=True, timeout=5)
    except Exception:
        pass
