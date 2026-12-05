"""Tests for the alert engine (new device, new country) and persistence."""

from whatsrunning.stats import LiveStats
from whatsrunning.discover import Device
from whatsrunning.store import Store
from whatsrunning.webdata import build_payload


def _geo(ip):
    return {"8.8.8.8": "US", "203.0.113.5": "IE", "198.51.100.9": "CN"}.get(ip)


def test_new_device_alert_only_for_unknown():
    s = LiveStats()
    s.set_devices([Device("192.168.1.10", "mac", "Vendor", "known")])
    s.configure(geo=_geo, baseline_devices={"192.168.1.10"}, known_countries={})

    s.record_flow("192.168.1.99", "8.8.8.8", 443, "tcp", 100, 200)   # unknown device joins
    s.record_flow("192.168.1.10", "8.8.8.8", 443, "tcp", 10, 10)     # known device, no alert

    alerts = s.snapshot()["alerts"]
    new_dev = [a for a in alerts if a["kind"] == "new_device"]
    assert len(new_dev) == 1 and new_dev[0]["ip"] == "192.168.1.99"


def test_new_country_alert_requires_history_and_dedupes():
    s = LiveStats()
    s.set_devices([Device("192.168.1.10", "mac", "Vendor", "camera")])
    s.configure(geo=_geo, baseline_devices={"192.168.1.10"},
                known_countries={"192.168.1.10": {"US"}})   # has history of US

    s.record_flow("192.168.1.10", "8.8.8.8", 443, "tcp", 1, 1)       # US, known -> no alert
    s.record_flow("192.168.1.10", "198.51.100.9", 443, "tcp", 1, 1)  # CN, new -> alert
    s.record_flow("192.168.1.10", "198.51.100.9", 443, "tcp", 1, 1)  # CN again -> deduped

    cc = [a for a in s.snapshot()["alerts"] if a["kind"] == "new_country"]
    assert len(cc) == 1 and cc[0]["detail"] == "CN"


def test_no_country_alert_without_history():
    s = LiveStats()
    s.set_devices([Device("192.168.1.10", "mac", "V", "d")])
    s.configure(geo=_geo, baseline_devices={"192.168.1.10"}, known_countries={})

    s.record_flow("192.168.1.10", "198.51.100.9", 443, "tcp", 1, 1)  # learning, no alert
    snap = s.snapshot()
    assert not [a for a in snap["alerts"] if a["kind"] == "new_country"]
    assert "CN" in snap["device_countries"]["192.168.1.10"]


def test_persist_countries_and_alerts(tmp_path):
    s = LiveStats()
    s.set_devices([Device("192.168.1.10", "mac", "V", "camera")])
    s.configure(geo=_geo, baseline_devices={"192.168.1.10"},
                known_countries={"192.168.1.10": {"US"}})
    s.record_flow("192.168.1.10", "198.51.100.9", 443, "tcp", 1, 1)  # CN new -> alert

    store = Store(tmp_path / "t.db")
    store.persist_snapshot(s.snapshot())
    assert "CN" in store.known_countries().get("192.168.1.10", set())

    payload = build_payload(store.to_snapshot())
    dev = payload["devices"][0]
    assert any(c["code"] == "CN" for c in dev["countries"])
    assert any(a["kind"] == "new_country" for a in payload["alerts"])
    store.close()
