"""IP -> country lookup, using a free local database (no API key).

The database is DB-IP's free IP-to-Country Lite dataset (CC-BY 4.0). It is NOT
bundled — it's a few MB — so `whatsrunning geoip-update` downloads it to
~/.whatsrunning/ once. Without it, country lookups return None and the rest of
the tool works unchanged (country just shows as unknown).
"""

from __future__ import annotations

import bisect
import csv
import datetime
import gzip
import ipaddress
import json
import urllib.request
from pathlib import Path

from .paths import data_dir

try:
    from importlib.resources import files as _files
except ImportError:  # pragma: no cover
    _files = None

DB_PATH = data_dir() / "dbip-country-lite.csv.gz"
_DOWNLOAD = "https://download.db-ip.com/free/dbip-country-lite-{ym}.csv.gz"


def _ip4_int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


class GeoDB:
    """Sorted IPv4 ranges for fast country lookup via binary search."""

    def __init__(self, starts: list[int], ends: list[int], codes: list[str]):
        self.starts = starts
        self.ends = ends
        self.codes = codes

    @classmethod
    def from_rows(cls, rows) -> "GeoDB":
        """rows: iterable of (start_ip, end_ip, country_code). IPv6 rows skipped."""
        triples = []
        for start, end, code in rows:
            if ":" in start:  # skip IPv6 ranges; we look up IPv4
                continue
            try:
                triples.append((_ip4_int(start), _ip4_int(end), code))
            except ValueError:
                continue
        triples.sort(key=lambda t: t[0])
        starts = [t[0] for t in triples]
        ends = [t[1] for t in triples]
        codes = [t[2] for t in triples]
        return cls(starts, ends, codes)

    @classmethod
    def load(cls, path: Path = DB_PATH) -> "GeoDB | None":
        if not path.exists():
            return None
        with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as fh:
            return cls.from_rows(csv.reader(fh))

    def country_code(self, ip: str) -> str | None:
        try:
            n = _ip4_int(ip)
        except ValueError:
            return None
        idx = bisect.bisect_right(self.starts, n) - 1
        if 0 <= idx < len(self.starts) and self.starts[idx] <= n <= self.ends[idx]:
            return self.codes[idx]
        return None


def _names() -> dict:
    if _files is not None:
        raw = _files("whatsrunning").joinpath("data/country-names.json").read_text()
    else:  # pragma: no cover
        raw = (Path(__file__).parent / "data" / "country-names.json").read_text()
    return json.loads(raw)


_NAMES = None


def country_name(code: str | None) -> str:
    global _NAMES
    if not code:
        return "unknown"
    if _NAMES is None:
        _NAMES = _names()
    return _NAMES.get(code, code)


MAX_DOWNLOAD = 64 * 1024 * 1024     # the real file is ~5 MB
_MIN_RANGES = 1000                  # the real file has hundreds of thousands


def _validate(path: Path) -> int:
    """Raise unless `path` is a gzip CSV with a plausible number of IPv4 ranges."""
    try:
        gdb = GeoDB.load(path)
    except Exception as e:  # noqa: BLE001  (bad gzip, zlib.error, csv.Error...)
        raise RuntimeError(f"the download is not a valid GeoIP database ({e})") from None
    n = len(gdb.starts) if gdb else 0
    if n < _MIN_RANGES:
        raise RuntimeError(f"the download doesn't look like the GeoIP database ({n} ranges)")
    return n


def update(dest: Path = DB_PATH, opener=None) -> Path:
    """Download the current DB-IP country-lite dataset to `dest`. Returns path.

    Downloads to an unpredictable temp file next to `dest` (capped at
    MAX_DOWNLOAD), checks it parses, then renames it into place — a failed,
    truncated or oversized download (or a captive-portal page) leaves the
    existing database untouched.
    """
    from . import paths
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    opener = opener or urllib.request.urlopen
    today = datetime.date.today()
    # Try this month, then last month (new file appears early each month).
    candidates = [today, (today.replace(day=1) - datetime.timedelta(days=1))]
    last_err: Exception | None = None
    for d in candidates:
        url = _DOWNLOAD.format(ym=d.strftime("%Y-%m"))
        try:
            with opener(url, timeout=60) as resp:
                paths.replace_from_stream(dest, resp, MAX_DOWNLOAD, _validate)
            return dest
        except Exception as e:  # noqa: BLE001
            last_err = e
    raise RuntimeError(f"could not download the GeoIP database: {last_err}")
