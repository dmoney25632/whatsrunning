"""Domain knowledge base: given a hostname, who runs it and what it's for.

This is the layer that turns raw names like 'nflxvideo.net' and
'scribe.logs.roku.com' into "Netflix · video" and "Roku · telemetry", and
lets whatsrunning summarize a device as "60% ads & tracking, 30% video".

The data lives in data/domains.json so it can grow independently of the code
(and ship as its own package later). Matching is most-specific-first: a
hostname is tested from its full form inward, so a rule for 'logs.roku.com'
beats the broader 'roku.com'.

Your own labels live in ~/.whatsrunning/domains.local.json (same shape; written
by `whatsrunning label-domain`) and are merged over the bundled file, so they
win for the same suffix and survive upgrades.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache

try:  # importlib.resources.files is available on 3.9+
    from importlib.resources import files as _files
except ImportError:  # pragma: no cover
    _files = None


@dataclass(frozen=True)
class Label:
    host: str
    company: str       # "" if unknown
    category: str      # category key, e.g. "ads"; "other" if unknown
    risk: str          # low / medium / high / unknown
    matched: str       # the suffix that matched, "" if none

    @property
    def known(self) -> bool:
        return self.category != "other"

    def describe(self) -> str:
        if not self.known:
            return f"{self.host} — unclassified"
        return f"{self.host} — {self.company} · {self.category}"


class KnowledgeBase:
    def __init__(self, data: dict):
        self.categories: dict[str, dict] = data.get("categories", {})
        self.domains: dict[str, dict] = data.get("domains", {})

    def risk_for(self, category: str) -> str:
        return self.categories.get(category, {}).get("risk", "unknown")

    def classify(self, host: str) -> Label:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return Label("", "", "other", "unknown", "")
        labels = host.split(".")
        # Try the full host first, then strip one leading label at a time, so
        # the most specific registered rule wins.
        for i in range(len(labels) - 1):
            suffix = ".".join(labels[i:])
            entry = self.domains.get(suffix)
            if entry:
                cat = entry.get("category", "other")
                return Label(host, entry.get("company", ""), cat,
                             self.risk_for(cat), suffix)
        return Label(host, "", "other", "unknown", "")


def local_path():
    """The user's override file (~/.whatsrunning/domains.local.json)."""
    from .paths import data_dir
    return data_dir() / "domains.local.json"


def _read_local() -> dict:
    try:
        data = json.loads(local_path().read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


@lru_cache(maxsize=1)
def _load() -> KnowledgeBase:
    if _files is not None:
        raw = _files("whatsrunning").joinpath("data/domains.json").read_text()
    else:  # pragma: no cover
        from pathlib import Path
        raw = (Path(__file__).parent / "data" / "domains.json").read_text()
    data = json.loads(raw)
    local = _read_local()
    for section in ("categories", "domains"):
        extra = local.get(section)
        if isinstance(extra, dict):
            data.setdefault(section, {}).update(
                {k.strip().lower().rstrip(".") if section == "domains" else k: v
                 for k, v in extra.items() if isinstance(v, dict)})
    return KnowledgeBase(data)


def reload() -> None:
    """Forget the cached knowledge base (after editing the override file)."""
    _load.cache_clear()


def knowledge_base() -> KnowledgeBase:
    return _load()


def classify(host: str) -> Label:
    """Classify a single hostname. Convenience wrapper over the cached KB."""
    return _load().classify(host)


def category_meta(category: str) -> dict:
    return _load().categories.get(category, {})
