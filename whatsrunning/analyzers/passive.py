"""Helpers shared by the passive name-learning analyzers (mDNS, DHCP, SSDP,
NetBIOS): strict sanitizers for names learned from the network, and the
sending device's MAC.

Anything a device announces about itself is untrusted text. Before it is
stored or shown it goes through one of these:

  clean_label(raw, max_len)     free text (an mDNS instance name like
                                "Dayton's iPhone", an SSDP SERVER header):
                                valid UTF-8 only, control/format/private-use
                                characters dropped, markup characters dropped,
                                whitespace collapsed, length capped
  clean_hostname(raw)           a host name: the same character set as
                                clean_host (letters, digits, - _ .), but the
                                original letter case is kept for display
"""

from __future__ import annotations

import re
import unicodedata
from typing import Optional

from scapy.layers.l2 import Ether

from .base import clean_host

# Characters that could start markup or an escape in some renderer.
_MARKUP = set('<>&"`\\')
_BAD_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


def clean_label(raw, max_len: int = 64) -> Optional[str]:
    """Sanitize free text from the wire; None if nothing printable is left."""
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(raw, str):
        return None
    raw = unicodedata.normalize("NFC", raw[: max_len * 4])
    out = []
    for ch in raw:
        cat = unicodedata.category(ch)
        if cat[0] == "Z" or ch in "\t\n\r":
            out.append(" ")             # any kind of space/separator -> a space
        elif cat[0] == "C" or ch in _MARKUP:
            continue                    # control, format (bidi), private use, unassigned
        else:
            out.append(ch)
    text = " ".join("".join(out).split())
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text or None


def clean_hostname(raw, max_len: int = 63) -> Optional[str]:
    """A host name with its case preserved (clean_host's rules otherwise)."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("ascii")
        except UnicodeDecodeError:
            return None
    if not isinstance(raw, str):
        return None
    lowered = clean_host(raw)
    if not lowered or len(lowered) > max_len:
        return None
    original = raw.strip().rstrip(".")
    return original if original.lower() == lowered else lowered


def sender_mac(pkt, ctx, src_ip: str) -> Optional[str]:
    """The MAC that sent this frame, if it plausibly belongs to `src_ip`.

    Frames the router relays for another address are not attributed to it.
    """
    if Ether not in pkt:
        return None
    mac = (pkt[Ether].src or "").lower()
    if not mac or mac in _BAD_MACS:
        return None
    if ctx.gateway_mac and mac == ctx.gateway_mac and src_ip != ctx.gateway_ip:
        return None
    return mac


class BoundedDict(dict):
    """A dict that forgets everything when it grows past `limit` entries
    (per-device analyzer state must never grow without bound)."""

    def __init__(self, limit: int = 4096):
        super().__init__()
        self.limit = limit

    def __setitem__(self, key, value):
        if key not in self and len(self) >= self.limit:
            self.clear()
        super().__setitem__(key, value)


_HEXRUN = re.compile(r"[0-9a-fA-F]{16,}")


def looks_like_id(name: str) -> bool:
    """True for machine identifiers (UUIDs, long hex) rather than names."""
    return bool(_HEXRUN.search(name.replace("-", "")))
