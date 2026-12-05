"""Tests for the live aggregator, snapshot/persist, and the live renderer."""

import re

from whatsrunning.stats import LiveStats
from whatsrunning.discover import Device
from whatsrunning.store import Store
from whatsrunning import live


def _strip_ansi(s: str) -> str:
    return re.sub(r"\033\[[0-9;]*m", "", s)


def _seeded() -> LiveStats:
    stats = LiveStats()
    stats.set_devices([Device("192.168.1.21", "ac:5f:3e:00:00:01", "Samsung", "bedroom-tv")])
    for _ in range(10):
        stats.record_sni("192.168.1.21", "samsungacr.com")
    stats.record_sni("192.168.1.21", "ipv4.lax.nflxvideo.net")
    stats.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", up=1000, down=5_000_000)
    stats.bump_packets(42)
    return stats


def test_snapshot_is_independent():
    stats = _seeded()
    snap = stats.snapshot()
    # mutating after snapshot must not change the snapshot
    stats.record_sni("192.168.1.21", "example.com")
    assert "example.com" not in snap["sni"]["192.168.1.21"]
    assert snap["packets"] == 42
    assert snap["bytes_down"]["192.168.1.21"] == 5_000_000


def test_live_render_has_name_and_category():
    out = _strip_ansi(live.render(_seeded().snapshot()))
    assert "bedroom-tv" in out
    assert "Tracking" in out          # samsungacr.com -> tracking
    assert "samsungacr.com" in out
    assert "Netflix" in out


def test_persist_snapshot_roundtrip(tmp_path):
    store = Store(tmp_path / "t.db")
    store.persist_snapshot(_seeded().snapshot())
    from whatsrunning.report import summary
    out = summary(store)
    assert "bedroom-tv" in out
    assert "Netflix" in out
    # 5 MB down should be rendered in the summary
    assert "MB" in out
    store.close()
