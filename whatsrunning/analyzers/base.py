"""The analyzer contract, the context analyzers get, and shared helpers.

An analyzer is any callable `(pkt, ctx) -> None`. It runs in the capture
thread, once per packet that survived PacketProcessor's filtering (forwarded
duplicates and this machine's own traffic are already gone). It records
what it learns through `ctx.stats` (a LiveStats) and must be fast; it may
raise — PacketProcessor catches and counts the error per analyzer, and
capture carries on.

Metadata only: analyzers must never store payload contents.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Dict, Optional

try:  # Protocol is 3.8+, fine on 3.9
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

from scapy.layers.inet import IP

try:
    from scapy.layers.inet6 import IPv6
except Exception:  # pragma: no cover - scapy always ships inet6
    IPv6 = None  # type: ignore

from scapy.layers.l2 import Ether

_BAD_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", ""}


class Analyzer(Protocol):
    """Structural type: anything callable as analyzer(pkt, ctx)."""

    def __call__(self, pkt: Any, ctx: "CaptureContext") -> None: ...


class CaptureContext:
    """What an analyzer can see besides the packet.

    stats        LiveStats to record into (record_dns, record_sni, record_flow,
                 record_dns_answer, record_event, set_fact, add_alert, learn_mac)
    our_ip       this machine's IPv4 address (str or None)
    our_mac      this machine's MAC, lowercase (str or None)
    gateway_ip   the router's IP (str or None)
    gateway_mac  the router's MAC, lowercase (str or None)
    network_id   id of the network being monitored (router MAC) or None
    config       the loaded config dict (see config.py); {} if none
    client_hello (pkt, device ip, ClientHello bytes) set by tls_sni for the
                 current packet when it completes a hello (read by ja4)
    on_new_device  callback(ip, mac) when a device not in the target list is
                 seen mid-session (set by `spoof` unless --no-follow-new); None
                 means "don't follow new devices".

    v6_owner     {IPv6 address -> device MAC}, learned from captured uploads so
                 that downloads (which arrive from the router's MAC) can be
                 attributed back to the right device. Shared by every analyzer
                 on this context.
    """

    def __init__(self, stats, our_ip: Optional[str] = None, our_mac: Optional[str] = None,
                 gateway_ip: Optional[str] = None, gateway_mac: Optional[str] = None,
                 network_id: Optional[str] = None, config: Optional[Dict] = None,
                 on_new_device=None):
        self.stats = stats
        self.our_ip = our_ip
        self.our_mac = (our_mac or "").lower() or None
        self.gateway_ip = gateway_ip
        self.gateway_mac = (gateway_mac or "").lower() or None
        self.network_id = network_id
        self.config = config or {}
        self.client_hello = None
        self.on_new_device = on_new_device
        self.v6_owner: Dict[str, str] = {}

    def is_lan(self, ip: str) -> bool:
        return is_lan(ip)

    def device_ip_for(self, pkt) -> Optional[str]:
        """The local device a packet belongs to: its LAN-side IPv4 address.

        Upload (LAN -> elsewhere) gives the source, download gives the
        destination; LAN-to-LAN gives the source. None if neither end is on
        the LAN (or the packet has no IPv4 layer).
        """
        if IP not in pkt:
            return None
        src, dst = pkt[IP].src, pkt[IP].dst
        if is_lan(src) and src != self.our_ip:
            return src
        if is_lan(dst) and dst != self.our_ip:
            return dst
        return None

    # -- IPv6 attribution --------------------------------------------------
    def _mac_to_ipv4(self, mac: str) -> Optional[str]:
        """The IPv4 address LiveStats already keys this device by, if any.

        Keeping IPv6 activity under the device's IPv4 key means one device is
        one row even though LiveStats is IP-keyed (see the task notes)."""
        mac = (mac or "").lower()
        for ip, m in self.stats.ip_to_mac().items():
            if m == mac and ":" not in ip:
                return ip
        return None

    def attribute_v6(self, pkt):
        """Map an IPv6 packet to (device_key, remote_ip, is_upload).

        Direction comes from the Ethernet MAC, not the IP (home IPv6 addresses
        are globally routable, so address alone can't tell local from remote):
        a frame from a device MAC is an upload; a frame from the router's MAC
        is a download, attributed to whichever device owns the destination
        address (learned from its own uploads). `device_key` is the device's
        IPv4 address when known, else its IPv6 address. Returns (None, None,
        None) when the packet can't be attributed.
        """
        if IPv6 is None or Ether not in pkt or IPv6 not in pkt:
            return None, None, None
        src_mac = (pkt[Ether].src or "").lower()
        s6, d6 = pkt[IPv6].src, pkt[IPv6].dst
        if src_mac not in _BAD_MACS and src_mac != self.our_mac and src_mac != self.gateway_mac:
            # Upload: a device is sending. Remember which device owns this
            # address so the matching downloads can be attributed later.
            self.v6_owner[s6] = src_mac
            return self._key_for_v6(s6, src_mac), d6, True
        if src_mac == self.gateway_mac:
            mac = self.v6_owner.get(d6)
            if mac:
                return self._key_for_v6(d6, mac), s6, False
        return None, None, None

    def _key_for_v6(self, addr: str, mac: str) -> str:
        """LiveStats key for a device seen on IPv6: its IPv4 if known, else the
        IPv6 address (which we then bind to the MAC so storage still merges it
        into the one device row for that MAC)."""
        ipv4 = self._mac_to_ipv4(mac)
        if ipv4:
            return ipv4
        self.stats.learn_mac(addr, mac)
        return addr


AnalyzerFactory = Callable[[], Callable[[Any, CaptureContext], None]]


# A hostname: letters, digits, hyphen, underscore, dots. Anything else (a
# device can put arbitrary bytes in a DNS query) is dropped rather than stored
# or shown, so names can never carry markup or terminal escape codes.
_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


def clean_host(raw) -> Optional[str]:
    """Normalize a hostname from the wire, or None if it isn't a sane one."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("ascii")
        except UnicodeDecodeError:
            return None
    host = (raw or "").strip().lower().rstrip(".")
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        return None
    return host


def is_lan(ip: str) -> bool:
    if ":" in ip:
        return is_lan6(ip)
    return (ip.startswith("192.168.") or ip.startswith("10.")
            or any(ip.startswith(f"172.{n}.") for n in range(16, 32)))


def is_lan6(ip: str) -> bool:
    """IPv6 counterpart of a private LAN address: link-local (fe80::/10) or
    unique-local (fc00::/7). Global addresses are NOT 'LAN' — home devices get
    globally routable IPv6, so direction there is decided by MAC, not address.
    """
    try:
        a = ipaddress.IPv6Address(ip)
    except ValueError:
        return False
    return a.is_link_local or (a.is_private and not a.is_loopback)


def is_broadcast(ip: str) -> bool:
    if ":" in ip:
        return is_broadcast6(ip)
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return a.is_multicast or a == ipaddress.IPv4Address("255.255.255.255")


def is_broadcast6(ip: str) -> bool:
    """IPv6 multicast (ff00::/8) — the local chatter to skip, like IPv4's."""
    try:
        return ipaddress.IPv6Address(ip).is_multicast
    except ValueError:
        return False
