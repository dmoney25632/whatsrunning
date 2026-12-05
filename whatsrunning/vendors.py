"""Map a MAC address to the maker of the network chip (its OUI prefix).

A small built-in table covers the makers you'll see most on a home network.
It's enough to turn "a4:77:33:..." into "Google" so devices read as names,
not hex. Expand OUI_PREFIXES over time, or load the full IEEE list later.
"""

from __future__ import annotations

# First 3 bytes of the MAC (the OUI), uppercase, no separators -> vendor.
OUI_PREFIXES: dict[str, str] = {
    "A47733": "Google",
    "F4F5E8": "Google",
    "3C5AB4": "Google",
    "D8EB97": "Amazon",
    "44650D": "Amazon",
    "FCA667": "Amazon",
    "ACE4B5": "Amazon (Ring)",
    "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "A4CF12": "Espressif (smart plug/IoT)",
    "246F28": "Espressif (smart plug/IoT)",
    "7CDFA1": "Espressif (smart plug/IoT)",
    "D0038E": "Apple",
    "F0189E": "Apple",
    "A860B6": "Apple",
    "ACBC32": "Apple",
    "001A11": "Google",
    "544249": "Sony",
    "AC5F3E": "Samsung",
    "5CC5D4": "Samsung",
    "8CEA48": "Samsung (SmartThings)",
    "B0A737": "Roku",
    "CC6DA0": "Roku",
    "D8318F": "Roku",
    "001788": "Philips Hue",
    "00178D": "Philips Hue",
    "EC1BBD": "Wyze",
    "2CAA8E": "Wyze",
    "48A6B8": "Sonos",
    "5CAAFD": "Sonos",
    "B8278C": "TP-Link (Kasa/Tapo)",
    "50C7BF": "TP-Link (Kasa/Tapo)",
}


def lookup(mac: str) -> str:
    """Best-effort vendor name for a MAC. Returns '' if unknown."""
    if not mac:
        return ""
    key = mac.upper().replace(":", "").replace("-", "")[:6]
    if key in OUI_PREFIXES:
        return OUI_PREFIXES[key]
    # Locally-administered / randomized MAC (common on modern phones): the
    # second-least-significant bit of the first byte is set.
    try:
        first_byte = int(key[:2], 16)
        if first_byte & 0b10:
            return "randomized MAC (phone privacy)"
    except ValueError:
        pass
    return ""
