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
     the router, and this Mac's forwarding/redirect settings, so the network is
     left exactly as it was found.

Run it only on a network you own and administer.
"""

from __future__ import annotations

import threading
import time

from scapy.arch import get_if_hwaddr
from scapy.layers.l2 import ARP, Ether, getmacbyip
from scapy.sendrecv import AsyncSniffer, sendp

from . import platform
from .discover import Device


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
        self._targets_lock = threading.Lock()
        self.targets = [t for t in targets if t.mac]
        self._target_macs = {t.mac.lower() for t in self.targets}
        self.processor = processor
        self.our_mac = our_mac
        self.interval = interval
        self._stop = threading.Event()
        self._redirect_thread: threading.Thread | None = None
        self._sniffer: AsyncSniffer | None = None
        self._prev_forwarding: str | None = None
        self._prev_redirect: str | None = None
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
        self._prev_forwarding = platform.get_forwarding()
        if not platform.set_forwarding("1"):
            raise RuntimeError(
                "Could not enable IP forwarding (need root). Without it, devices "
                "would lose connectivity — refusing to continue."
            )
        # When a host forwards a packet back out the interface it came in on,
        # the kernel normally sends the device an ICMP redirect ("skip me, go
        # straight to the router"). Devices that obey it stop passing through
        # this machine and capture silently fades out, so redirects are off
        # for the session.
        self._prev_redirect = platform.get_redirects()
        if self._prev_redirect is not None and self._prev_redirect != "0":
            platform.set_redirects("0")   # best effort; capture still works without
        self._sniffer = AsyncSniffer(iface=self.iface, prn=self.processor, store=False)
        self._sniffer.start()
        self._redirect_thread = threading.Thread(target=self._redirect_loop, daemon=True)
        self._redirect_thread.start()

    @property
    def stopped(self) -> threading.Event:
        return self._stop

    def stop(self) -> None:
        self._stop.set()

    def add_target(self, device) -> bool:
        """Follow a device that joined mid-session. Thread-safe; from then on
        the redirect loop includes it and teardown restores it. Returns False
        if it has no MAC or is already a target."""
        mac = (device.mac or "").lower()
        if not mac:
            return False
        with self._targets_lock:
            if mac in self._target_macs:
                return False
            self.targets.append(device)
            self._target_macs.add(mac)
        return True

    def _targets_snapshot(self) -> list:
        with self._targets_lock:
            return list(self.targets)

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
            self._restore_all()
        if self._prev_forwarding is not None:
            platform.set_forwarding(self._prev_forwarding)
            self._prev_forwarding = None
        if self._prev_redirect is not None:
            platform.set_redirects(self._prev_redirect)
            self._prev_redirect = None

    # -- internals ---------------------------------------------------------
    def _redirect_loop(self) -> None:
        while not self._stop.is_set():
            for target in self._targets_snapshot():
                try:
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
                except Exception:
                    # A transient send error (Wi-Fi blip) must not kill the
                    # loop — capture would silently stop while the view looks live.
                    pass
            self._stop.wait(self.interval)

    def _restore_all(self, rounds: int = 4) -> None:
        """Broadcast the TRUE mappings for every device, several rounds.

        Rounds go across all devices before pausing, so restoring takes about
        a second in total regardless of how many devices there are.
        """
        targets = self._targets_snapshot()
        for i in range(rounds):
            for target in targets:
                try:
                    sendp(Ether(dst="ff:ff:ff:ff:ff:ff") /
                          ARP(op=2, pdst=target.ip, hwdst=target.mac,
                              psrc=self.gateway_ip, hwsrc=self.gateway_mac),
                          iface=self.iface, verbose=False)
                    sendp(Ether(dst="ff:ff:ff:ff:ff:ff") /
                          ARP(op=2, pdst=self.gateway_ip, hwdst=self.gateway_mac,
                              psrc=target.ip, hwsrc=target.mac),
                          iface=self.iface, verbose=False)
                except Exception:
                    pass
            if i < rounds - 1:
                time.sleep(0.25)
