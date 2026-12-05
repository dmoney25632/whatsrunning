"""Map a MAC address to the maker of the network chip (its OUI prefix).

A small built-in table covers the makers you'll see most on a home network.
It's enough to turn "a4:77:33:..." into "Google" so devices read as names,
not hex. `whatsrunning oui-update` downloads the full IEEE MA-L registry to
~/.whatsrunning/oui.csv; when it's there, every other maker is named too.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path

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


OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_MIN_ROWS = 1000             # a real MA-L registry has tens of thousands
_oui_db: dict | None = None  # loaded lazily from paths.data_dir()/oui.csv
_oui_path = None             # override (tests); None = the default location

_SUFFIX = re.compile(
    r"[\s,.]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|l\.l\.c|gmbh|"
    r"ag|s\.?a|b\.?v|oy|ab|plc|pty|pte|srl|s\.?r\.?l|s\.?p\.?a|kg|sas|nv|a/s|as|kk)\.?$",
    re.I)


def oui_path() -> Path:
    from .paths import data_dir
    return Path(_oui_path) if _oui_path else data_dir() / "oui.csv"


def short_name(org: str) -> str:
    """'Apple, Inc.' -> 'Apple'; 'Samsung Electronics Co.,Ltd' -> 'Samsung
    Electronics'. Sanitized (the file came from the network) and capped."""
    from .analyzers.passive import clean_label
    name = clean_label(org, 80) or ""
    for _ in range(3):
        trimmed = _SUFFIX.sub("", name).strip(" ,.")
        if trimmed == name or not trimmed:
            break
        name = trimmed
    return name[:48].rstrip()


def parse_oui_csv(fh) -> dict:
    """{OUI hex (6, uppercase): short org name} from the IEEE CSV."""
    out = {}
    reader = csv.reader(fh)
    header = next(reader, None) or []
    cols = [c.strip().lower() for c in header]
    try:
        ai, oi = cols.index("assignment"), cols.index("organization name")
    except ValueError:
        return out
    for row in reader:
        if len(row) <= max(ai, oi):
            continue
        key = row[ai].strip().upper()
        if len(key) == 6 and all(ch in "0123456789ABCDEF" for ch in key):
            name = short_name(row[oi])
            if name:
                out[key] = name
    return out


def load_oui(path=None) -> dict:
    """Load (and cache) the downloaded registry; {} if it isn't there."""
    global _oui_db
    p = Path(path) if path else oui_path()
    try:
        with open(p, newline="", encoding="utf-8", errors="replace") as fh:
            _oui_db = parse_oui_csv(fh)
    except OSError:
        _oui_db = {}
    return _oui_db


def reset_oui(path=None) -> None:
    """Forget the cached registry (and optionally point at another file)."""
    global _oui_db, _oui_path
    _oui_db = None
    _oui_path = path


_MAX_BYTES = 64 * 1024 * 1024    # the real registry is ~4 MB


def update_oui(dest=None, url: str = OUI_URL, opener=None) -> tuple:
    """Download the IEEE MA-L registry to `dest` (default data_dir/oui.csv).

    Written to an unpredictable temporary file (size-capped) and only moved
    into place if it parses as a real registry. Returns (path, number of
    entries).
    """
    import urllib.request

    from . import paths
    dest = Path(dest) if dest else oui_path()
    dest.parent.mkdir(parents=True, exist_ok=True)

    def _validate(tmp: Path) -> int:
        with open(tmp, newline="", encoding="utf-8", errors="replace") as fh:
            n = len(parse_oui_csv(fh))
        if n < _MIN_ROWS:
            raise RuntimeError(f"the download doesn't look like the IEEE registry ({n} entries)")
        return n

    req = urllib.request.Request(url, headers={"User-Agent": "whatsrunning-oui-update"})
    with (opener or urllib.request.urlopen)(req, timeout=120) as resp:
        n = paths.replace_from_stream(dest, resp, _MAX_BYTES, _validate)
    reset_oui(_oui_path)
    return dest, n


def lookup(mac: str) -> str:
    """Best-effort vendor name for a MAC. Returns '' if unknown.

    The friendly built-in table wins, then the full IEEE registry if it has
    been downloaded (`whatsrunning oui-update`), then randomized-MAC detection.
    """
    if not mac:
        return ""
    key = mac.upper().replace(":", "").replace("-", "")[:6]
    if key in OUI_PREFIXES:
        return OUI_PREFIXES[key]
    db = _oui_db if _oui_db is not None else load_oui()
    if key in db:
        return db[key]
    # Locally-administered / randomized MAC (common on modern phones): the
    # second-least-significant bit of the first byte is set.
    try:
        first_byte = int(key[:2], 16)
        if first_byte & 0b10:
            return "randomized MAC (phone privacy)"
    except ValueError:
        pass
    return ""
