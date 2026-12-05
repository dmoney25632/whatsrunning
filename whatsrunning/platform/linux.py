"""Linux implementation of the platform interface (best effort)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .common import NetworkInfo, build_info, detect_via_scapy, run, sysctl_get, sysctl_set

FORWARD_KEY = "net.ipv4.ip_forward"
REDIRECT_KEY = "net.ipv4.conf.all.send_redirects"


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
    return None


def detect_network() -> NetworkInfo | None:
    return build_info(detect_via_scapy(), is_wifi_interface, current_ssid)


def get_forwarding() -> str | None:
    return sysctl_get(FORWARD_KEY)


def set_forwarding(value: str) -> bool:
    return sysctl_set(FORWARD_KEY, value)


def get_redirects() -> str | None:
    return sysctl_get(REDIRECT_KEY)


def set_redirects(value: str) -> bool:
    return sysctl_set(REDIRECT_KEY, value)


def notify(title: str, body: str) -> None:
    if not shutil.which("notify-send"):
        return
    try:
        subprocess.run(["notify-send", title, body], capture_output=True, timeout=5)
    except Exception:
        pass
