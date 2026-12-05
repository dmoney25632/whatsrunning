"""The capture engine for a network you own.

What it does, in plain terms: it tells each device on your network to send its
internet traffic to this Mac on the way to the router, turns on forwarding so
that traffic still reaches the router normally, and watches it go by. Because
forwarding stays on, nothing on the network loses its connection while this
runs.

Two things make this a *monitor* and not a disruption, and both are
deliberate:
  1. IP forwarding is enabled for the whole session, so every device keeps
     working — traffic is observed in passing, never held or dropped.
  2. On exit (including Ctrl-C or a crash) it RESTORES each device's view of
     the router, so the network is left exactly as it was found.

Run it only on a network you own and administer.
"""

from __future__ import annotations

import platform
import subprocess
import threading
import time

from scapy.arch import get_if_hwaddr
from scapy.layers.l2 import ARP, Ether, getmacbyip
from scapy.sendrecv import AsyncSniffer, sendp

from .discover import Device

# IP-forwarding sysctl key differs by OS.
_FORWARD_KEY = "net.inet.ip.forwarding" if platform.system() == "Darwin" else "net.ipv4.ip_forward"


def _sysctl_get(key: str) -> str | None:
    try:
        out = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or None
    except Exception:
        return None


def _sysctl_set(key: str, value: str) -> bool:
    try:
        subprocess.run(["sysctl", "-w", f"{key}={value}"], capture_output=True, timeout=5)
        return _sysctl_get(key) == value
    except Exception:
        return False


def own_mac(iface: str) -> str:
    """This machine's MAC on the interface — asked of the interface directly."""
    return get_if_hwaddr(iface)


def resolve_mac(ip: str, iface: str, tries: int = 4) -> str | None:
    for _ in range(tries):
        mac = getmacbyip(ip)
        if mac:
            return mac
        time.sleep(0.3)
    return None


class Monitor:
    def __init__(self, iface: str, gateway_ip: str, targets: list[Device],
                 processor, our_mac: str, gateway_mac: str | None = None,
                 interval: float = 2.0):
        self.iface = iface
        self.gateway_ip = gateway_ip
        self.targets = [t for t in targets if t.mac]
        self.processor = processor
        self.our_mac = our_mac
        self.interval = interval
        self._stop = threading.Event()
        self._redirect_thread: threading.Thread | None = None
        self._sniffer: AsyncSniffer | None = None
        self._prev_forwarding: str | None = None
        self.gateway_mac = gateway_mac or resolve_mac(gateway_ip, iface)

    # -- preconditions -----------------------------------------------------
    def preflight(self) -> str | None:
        """Return a human reason we can't safely run, or None if we're good."""
        if not self.our_mac:
            return "could not read this machine's MAC address"
        if not self.gateway_mac:
            return f"could not find the router ({self.gateway_ip}) on the network"
        if not self.targets:
            return "no devices with known MAC addresses to monitor"
        return None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        self._prev_forwarding = _sysctl_get(_FORWARD_KEY)
        if not _sysctl_set(_FORWARD_KEY, "1"):
            raise RuntimeError(
                "Could not enable IP forwarding (need root). Without it, devices "
                "would lose connectivity — refusing to continue."
            )
        self._sniffer = AsyncSniffer(iface=self.iface, prn=self.processor, store=False)
        self._sniffer.start()
        self._redirect_thread = threading.Thread(target=self._redirect_loop, daemon=True)
        self._redirect_thread.start()

    @property
    def stopped(self) -> threading.Event:
        return self._stop

    def stop(self) -> None:
        self._stop.set()

    def teardown(self) -> None:
        """Put the network back exactly as it was. Safe to call more than once."""
        self._stop.set()
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        if self.gateway_mac:
            for target in self.targets:
                self._restore_pair(target)
        if self._prev_forwarding is not None:
            _sysctl_set(_FORWARD_KEY, self._prev_forwarding)
            self._prev_forwarding = None

    # -- internals ---------------------------------------------------------
    def _redirect_loop(self) -> None:
        while not self._stop.is_set():
            for target in self.targets:
                # Tell the device: "the router is at my MAC."
                sendp(Ether(dst=target.mac) /
                      ARP(op=2, pdst=target.ip, hwdst=target.mac,
                          psrc=self.gateway_ip, hwsrc=self.our_mac),
                      iface=self.iface, verbose=False)
                # Tell the router: "that device is at my MAC."
                sendp(Ether(dst=self.gateway_mac) /
                      ARP(op=2, pdst=self.gateway_ip, hwdst=self.gateway_mac,
                          psrc=target.ip, hwsrc=self.our_mac),
                      iface=self.iface, verbose=False)
            self._stop.wait(self.interval)

    def _restore_pair(self, target: Device) -> None:
        # Broadcast the TRUE mappings several times so both sides relearn fast.
        for _ in range(4):
            sendp(Ether(dst="ff:ff:ff:ff:ff:ff") /
                  ARP(op=2, pdst=target.ip, hwdst=target.mac,
                      psrc=self.gateway_ip, hwsrc=self.gateway_mac),
                  iface=self.iface, verbose=False)
            sendp(Ether(dst="ff:ff:ff:ff:ff:ff") /
                  ARP(op=2, pdst=self.gateway_ip, hwdst=self.gateway_mac,
                      psrc=target.ip, hwsrc=target.mac),
                  iface=self.iface, verbose=False)
            time.sleep(0.2)
