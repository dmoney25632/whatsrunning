"""Threat-intelligence feeds: known-bad IPs and hostnames.

`whatsrunning threat-update` downloads each feed in watchdog.settings()
["threat_feeds"] to ~/.whatsrunning/threats/<name>.txt (owned by you even
under sudo). The threat analyzer loads them once per session; with no files
it simply finds nothing.

Accepted line formats (anything else is skipped): a bare IPv4 address, a
bare hostname, a hosts-file line ("0.0.0.0 bad.example"), or a URL (its host
is used). '#' and ';' start comments.
"""

from __future__ import annotations

import ipaddress
import re
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from ..analyzers.base import clean_host
from .. import paths
from ..paths import data_dir

_SINK_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
_MAX_BYTES = 50 * 1024 * 1024
_NAME_RE = re.compile(r"^[a-z0-9_-]{1,40}$")


def threats_dir() -> Path:
    return data_dir() / "threats"


def _ipv4(token: str) -> str | None:
    try:
        return str(ipaddress.IPv4Address(token))
    except ValueError:
        return None


def parse_feed(text: str) -> tuple[set, set]:
    """(ips, hosts) from a feed's text. Never raises on junk lines."""
    ips: set = set()
    hosts: set = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        tokens = line.replace(",", " ").replace("\t", " ").split()
        if len(tokens) >= 2 and tokens[0] in _SINK_IPS:   # hosts-file format
            tokens = tokens[1:2]
        token = tokens[0]
        if "://" in token:
            token = urlsplit(token).hostname or ""
        elif ":" in token and token.count(":") == 1:      # ip:port
            token = token.split(":", 1)[0]
        ip = _ipv4(token)
        if ip:
            if ip not in _SINK_IPS:
                ips.add(ip)
            continue
        host = clean_host(token)
        if host and "." in host:
            hosts.add(host)
    return ips, hosts


class ThreatIntel:
    """In-memory indicator sets. `source_of` says which feed listed one."""

    def __init__(self, ips: dict | None = None, hosts: dict | None = None,
                 allowlist=()):
        self.ips: dict = dict(ips or {})        # ip -> feed name
        self.hosts: dict = dict(hosts or {})    # host -> feed name
        self.allow = {h.lower() for h in allowlist}

    def __bool__(self) -> bool:
        return bool(self.ips or self.hosts)

    def __len__(self) -> int:
        return len(self.ips) + len(self.hosts)

    def add(self, feed: str, ips, hosts) -> None:
        for ip in ips:
            self.ips.setdefault(ip, feed)
        for h in hosts:
            if h not in self.allow:
                self.hosts.setdefault(h, feed)

    def match_ip(self, ip: str) -> str | None:
        return self.ips.get(ip)

    def match_host(self, host: str) -> str | None:
        """Feed name if `host` is listed (exact host only, never a parent)."""
        if not host or host in self.allow:
            return None
        return self.hosts.get(host)


def load(directory: Path | None = None, allowlist=()) -> ThreatIntel:
    """Every *.txt feed in the threats directory; empty if there are none."""
    intel = ThreatIntel(allowlist=allowlist)
    d = Path(directory) if directory is not None else threats_dir()
    try:
        files = sorted(d.glob("*.txt"))
    except OSError:
        return intel
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        ips, hosts = parse_feed(text)
        intel.add(f.stem, ips, hosts)
    return intel


def _fetch(url: str, timeout: float = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "whatsrunning-threat-update"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise RuntimeError("feed is unexpectedly large")
    return data


def update(feeds: dict, directory: Path | None = None, fetch=None) -> dict:
    """Download each feed. Returns {name: {"ok", "ips", "hosts", "error"}}.

    A feed that fails keeps its previous file. Files are written atomically.
    """
    fetch = fetch or _fetch
    if directory is not None:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
    else:
        td = threats_dir()
        d = paths.secure_subdir(td.name, td.parent)   # not a symlink; yours under sudo
    results: dict = {}
    for name, url in feeds.items():
        if not _NAME_RE.match(name or ""):
            results[name] = {"ok": False, "error": "bad feed name", "ips": 0, "hosts": 0}
            continue
        try:
            if not str(url).startswith("https://"):
                raise RuntimeError("feed URLs must be https://")
            text = fetch(url).decode("utf-8", errors="ignore")
            ips, hosts = parse_feed(text)
            # Unpredictable O_EXCL temp name, then rename (never follows a link).
            paths.atomic_write(d / f"{name}.txt",
                               f"# {name} downloaded {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                               + text, mode=0o644)
            results[name] = {"ok": True, "ips": len(ips), "hosts": len(hosts), "error": None}
        except Exception as e:  # noqa: BLE001
            results[name] = {"ok": False, "ips": 0, "hosts": 0, "error": str(e)}
    return results
