"""Tests for the dashboard data layer (payload + stored snapshot)."""

import json

from whatsrunning.stats import LiveStats
from whatsrunning.discover import Device
from whatsrunning.store import Store
from whatsrunning.webdata import build_payload


def _seeded_stats() -> LiveStats:
    s = LiveStats()
    s.set_devices([Device("192.168.1.21", "ac:5f:3e:0:0:1", "Samsung", "living-room-tv")])
    for _ in range(60):
        s.record_sni("192.168.1.21", "ipv4.lax.nflxvideo.net")
    for _ in range(40):
        s.record_sni("192.168.1.21", "samsungacr.com")
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", up=1000, down=5_000_000)
    s.bump_packets(100)
    return s


def test_payload_shape_and_sorting():
    payload = build_payload(_seeded_stats().snapshot())
    assert payload["device_count"] == 1
    assert payload["packets"] == 100
    dev = payload["devices"][0]
    assert dev["name"] == "living-room-tv"
    assert dev["bytes_down"] == 5_000_000
    # breakdown percentages should sum to ~100
    assert abs(sum(b["pct"] for b in dev["breakdown"]) - 100) <= 1
    # top destinations ranked, labeled, and JSON-serializable
    assert dev["top"][0]["name"] == "ipv4.lax.nflxvideo.net"
    assert dev["top"][0]["company"] == "Netflix"
    json.dumps(payload)  # must not raise


def test_payload_flags_high_risk():
    payload = build_payload(_seeded_stats().snapshot())
    cats = {b["category"]: b for b in payload["devices"][0]["breakdown"]}
    assert cats["tracking"]["risk"] == "high"


def test_store_snapshot_feeds_payload(tmp_path):
    store = Store(tmp_path / "t.db")
    store.persist_snapshot(_seeded_stats().snapshot())
    payload = build_payload(store.to_snapshot())
    store.close()
    dev = payload["devices"][0]
    assert dev["name"] == "living-room-tv"
    assert dev["bytes_down"] == 5_000_000
    assert any(t["company"] == "Netflix" for t in dev["top"])
