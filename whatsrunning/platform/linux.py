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


def notify(title: str, body: str) -> None:
    if not shutil.which("notify-send"):
        return
    try:
        subprocess.run(["notify-send", title, body], capture_output=True, timeout=5)
    except Exception:
        pass
