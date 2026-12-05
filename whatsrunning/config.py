"""User settings: a small JSON file at ~/.whatsrunning/config.json.

Missing keys fall back to DEFAULTS, so the file only needs what you change.
A missing or unreadable file means all defaults (never an error).

Keys:
  retention_days         int   events (connection feed) older than this are pruned
  bucket_retention_days  int   per-minute traffic buckets older than this are pruned
  flush_interval         int   seconds between saves while monitoring
  notify                 bool  desktop notifications for alerts (also `spoof --notify`)
  notify_min_severity    str   "info" / "warn" / "high": quietest alert that notifies
  features               dict  name -> bool; False turns a feature off. Analyzer
                               names (see analyzers/__init__.py) are features.
  watchdog               dict  security-watchdog feeds and thresholds (threat feeds,
                               allowed_resolvers, scan / upload-spike / unusual-hours
                               limits, audit ports); any key in watchdog.DEFAULTS
                               (whatsrunning/watchdog/__init__.py, documented there)
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from . import paths
from .paths import data_dir

DEFAULTS: dict = {
    "retention_days": 7,
    "bucket_retention_days": 90,
    "flush_interval": 30,
    "notify": False,
    "notify_min_severity": "warn",
    "features": {},
    "watchdog": {},
}


def config_path() -> Path:
    return data_dir() / "config.json"


def load(path: Path | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    p = path or config_path()
    try:
        raw = json.loads(Path(p).read_text())
    except (OSError, ValueError):
        return cfg
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k == "features" and isinstance(v, dict):
                cfg["features"].update(v)
            else:
                cfg[k] = v
    return cfg


def save(cfg: dict, path: Path | None = None) -> Path:
    p = Path(path or config_path())
    p.parent.mkdir(parents=True, exist_ok=True)
    # Atomic, never follows a symlink at config.json, yours even under sudo.
    paths.atomic_write(p, json.dumps(cfg, indent=2, sort_keys=True) + "\n", mode=0o644)
    return p


def feature_enabled(cfg: dict, name: str, default: bool = True) -> bool:
    return bool((cfg.get("features") or {}).get(name, default))
