"""Windows 11 implementation of the platform interface.

Packet capture on Windows goes through Npcap (scapy's libpcap backend). We do
not bundle or install it — its licence forbids redistribution — so when it's
missing we point the user at https://npcap.com instead of failing obscurely.

Network settings are driven through PowerShell (`-NoProfile -NonInteractive`)
and `netsh`:
  - IP forwarding is a per-interface setting (`Set-NetIPInterface -Forwarding`),
    so we remember the capture interface's Windows InterfaceIndex when we detect
    the network and act on that one interface (IPv4, and IPv6 when it's there).
  - ICMP-redirect sending is the global `netsh interface ipv4 ... icmpredirects`.

Admin is required for all of the above and for capture itself, the same as on
macOS/Linux; there's just no `sudo` — the user re-runs from an elevated
terminal.
"""

from __future__ import annotations

import ctypes
import os
import re
import subprocess

from .common import NetworkInfo, build_info, detect_via_scapy

# The capture interface's Windows InterfaceIndex, learned during
# detect_network() and used by the forwarding get/set (which are per-interface
# on Windows). None until a network has been detected.
_state: dict = {"ifindex": None}


def _run(cmd: list[str], timeout: float = 15) -> str:
    """stdout of a command, or "" if it's missing / fails / times out."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout).stdout
    except Exception:
        return ""


def _ps(script: str, timeout: float = 20) -> str:
    """Run a PowerShell snippet non-interactively and return its stdout."""
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                timeout=timeout)


# -- privileges --------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def admin_hint() -> str:
    return ("This needs Administrator rights to capture packets and change "
            "network settings. Open Terminal (or PowerShell) as Administrator, "
            "then run: npx whatsrunning spoof")


# -- packet-capture backend (Npcap) ------------------------------------------
def capture_ready() -> bool:
    """True if Npcap (the libpcap backend scapy needs on Windows) is installed."""
    root = os.environ.get("SystemRoot", r"C:\Windows")
    for dll in (os.path.join(root, "System32", "Npcap", "wpcap.dll"),
                os.path.join(root, "System32", "wpcap.dll")):
        if os.path.exists(dll):
            return True
    # Fall back to asking scapy whether it found a libpcap provider.
    try:
        from scapy.config import conf
        return bool(getattr(conf, "use_pcap", False)) and _scapy_has_pcap()
    except Exception:
        return False


def _scapy_has_pcap() -> bool:
    try:
        from scapy.arch.libpcap import conf as _c  # noqa: F401
        return True
    except Exception:
        return False


def capture_hint() -> str:
    return ("Packet capture on Windows needs Npcap. Install it from "
            "https://npcap.com and keep the default options (you do NOT need "
            '"WinPcap API-compatible mode", nor "Support raw 802.11 traffic"). '
            "Then re-run from an Administrator terminal.")


# -- network detection -------------------------------------------------------
def _ifindex_for_ip(ip: str) -> int | None:
    out = _ps(f"(Get-NetIPAddress -IPAddress '{ip}' -ErrorAction SilentlyContinue"
              " | Select-Object -First 1 -ExpandProperty InterfaceIndex)")
    m = re.search(r"\d+", out)
    return int(m.group(0)) if m else None


def _prefix_for_ip(ip: str) -> int | None:
    out = _ps(f"(Get-NetIPAddress -IPAddress '{ip}' -AddressFamily IPv4 "
              "-ErrorAction SilentlyContinue | Select-Object -First 1 "
              "-ExpandProperty PrefixLength)")
    m = re.search(r"\d+", out)
    return int(m.group(0)) if m else None


def _wlan_interfaces() -> dict[str, str | None]:
    """Map of connected Wi-Fi interface name -> SSID, from netsh."""
    result: dict[str, str | None] = {}
    name = None
    for line in _run(["netsh", "wlan", "show", "interfaces"]).splitlines():
        line = line.strip()
        m = re.match(r"^Name\s*:\s*(.+)$", line)
        if m:
            name = m.group(1).strip()
            result[name] = None
            continue
        m = re.match(r"^SSID\s*:\s*(.+)$", line)
        if m and name is not None:
            result[name] = m.group(1).strip() or None
    return result


def is_wifi_interface(iface: str) -> bool:
    return iface in _wlan_interfaces()


def current_ssid(iface: str) -> str | None:
    return _wlan_interfaces().get(iface)


def detect_network() -> NetworkInfo | None:
    found = detect_via_scapy()
    if not found:
        return None
    iface, ip, gw, prefix = found
    better = _prefix_for_ip(ip)
    if better:
        prefix = better
    _state["ifindex"] = _ifindex_for_ip(ip)
    return build_info((iface, ip, gw, prefix), is_wifi_interface, current_ssid)


# -- IP forwarding (per-interface on Windows) --------------------------------
def _forwarding(ifindex: int | None, family: str) -> str | None:
    if ifindex is None:
        return None
    out = _ps(f"(Get-NetIPInterface -InterfaceIndex {ifindex} -AddressFamily "
              f"{family} -ErrorAction SilentlyContinue | Select-Object -First 1 "
              "-ExpandProperty Forwarding)")
    out = out.strip().lower()
    if "enabled" in out:
        return "1"
    if "disabled" in out:
        return "0"
    return None


def _set_forwarding(ifindex: int | None, family: str, value: str) -> bool:
    if ifindex is None:
        return False
    word = "Enabled" if value == "1" else "Disabled"
    _ps(f"Set-NetIPInterface -InterfaceIndex {ifindex} -AddressFamily {family} "
        f"-Forwarding {word} -ErrorAction SilentlyContinue")
    return _forwarding(ifindex, family) == value


def get_forwarding() -> str | None:
    return _forwarding(_state.get("ifindex"), "IPv4")


def set_forwarding(value: str) -> bool:
    ifindex = _state.get("ifindex")
    # IPv4 only. IPv6 redirection isn't implemented on Windows yet (monitor6
    # stays disabled here), so IPv6 forwarding is left exactly as it was —
    # restoring the IPv4 value onto IPv6 could otherwise change it.
    return _set_forwarding(ifindex, "IPv4", value)


# -- ICMP redirects (global) -------------------------------------------------
def get_redirects() -> str | None:
    for line in _run(["netsh", "interface", "ipv4", "show", "global"]).splitlines():
        m = re.match(r"\s*ICMP Redirects\s*:\s*(\w+)", line, re.IGNORECASE)
        if m:
            return "1" if m.group(1).lower() == "enabled" else "0"
    return None


def set_redirects(value: str) -> bool:
    word = "enabled" if value == "1" else "disabled"
    _run(["netsh", "interface", "ipv4", "set", "global",
          f"icmpredirects={word}"])
    return get_redirects() == value


# -- desktop notifications ---------------------------------------------------
def _ps_str(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def notify(title: str, body: str) -> None:
    """Best-effort toast via the Windows.UI.Notifications WinRT API.

    If the API isn't available (older build, PowerShell locked down) this is a
    silent no-op — notifications are a nicety, never required.
    """
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,"
        "ContentType=WindowsRuntime] | Out-Null;"
        "$t=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
        "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        "$n=$t.GetElementsByTagName('text');"
        f"$n.Item(0).AppendChild($t.CreateTextNode({_ps_str(title)})) | Out-Null;"
        f"$n.Item(1).AppendChild($t.CreateTextNode({_ps_str(body)})) | Out-Null;"
        "$toast=[Windows.UI.Notifications.ToastNotification]::new($t);"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
        "'whatsrunning').Show($toast);")
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, timeout=10)
    except Exception:
        pass


# -- console colours and close handling --------------------------------------
_ENABLE_VT = 0x0004
_STD_OUTPUT = -11


def enable_ansi() -> None:
    """Turn on virtual-terminal processing so ANSI colours render on Windows."""
    try:
        k = ctypes.windll.kernel32  # type: ignore[attr-defined]
        h = k.GetStdHandle(_STD_OUTPUT)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | _ENABLE_VT)
    except Exception:
        pass


# Keep a reference to the ctypes callback, or it gets garbage-collected and the
# OS calls freed memory when the window closes.
_console_handler_ref = None


def install_console_close_handler(callback) -> None:
    """Call `callback()` when the console closes / the user logs off / shuts down.

    Windows has no SIGHUP; it delivers CTRL_CLOSE_EVENT etc. through a handler
    registered with SetConsoleCtrlHandler. We give the handler a moment to run
    the restore before the OS kills the process.
    """
    global _console_handler_ref
    try:
        HANDLER = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint32)
        CLOSE_EVENTS = {2, 5, 6}  # CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN

        def _handler(ctrl_type):
            if ctrl_type in CLOSE_EVENTS:
                try:
                    callback()
                except Exception:
                    pass
            return False  # let default handling (and Ctrl-C/SIGINT) proceed

        _console_handler_ref = HANDLER(_handler)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(  # type: ignore[attr-defined]
            _console_handler_ref, True)
    except Exception:
        pass
