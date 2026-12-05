"""Behavior alerts judged against stored history (upload spikes, unusual hours,
first contact with a company) and the periodic-check plumbing."""

import calendar
import time

from whatsrunning import checks
from whatsrunning.commands.spoof import PeriodicSaver
from whatsrunning.discover import Device
from whatsrunning.stats import LiveStats
from whatsrunning.store import Store
from whatsrunning.watchdog.behavior import BehaviorWatcher

NID = "cc:cc:cc:cc:cc:cc"
DEV_IP, DEV_MAC = "192.168.1.21", "bb:bb:bb:bb:bb:bb"
OTHER_IP, OTHER_MAC = "192.168.1.22", "dd:dd:dd:dd:dd:dd"
# Monday 2026-11-30 03:00 UTC
T = float(calendar.timegm((2026, 11, 30, 3, 0, 0)))
T_MIN = int(T // 60)


def _store(tmp_path):
    return Store(tmp_path / "t.db")


def _buckets(store, rows):
    store.db.executemany(
        "INSERT OR REPLACE INTO traffic_buckets (network_id, mac, minute, bytes_up, bytes_down) "
        "VALUES (?,?,?,?,?)", [(NID, mac, m, up, down) for mac, m, up, down in rows])
    store.commit()


def _stats():
    s = LiveStats()
    s.set_devices([Device(DEV_IP, DEV_MAC, "Acme", "garage-cam"),
                   Device(OTHER_IP, OTHER_MAC, "Acme", "tv")])
    return s


def _watch(stats, store, cfg=None, start=T):
    return BehaviorWatcher(stats, store, NID, cfg or {}, start=start, localtime=time.gmtime)


def _kinds(stats, kind):
    return [a for a in stats.snapshot()["alerts"] if a["kind"] == kind]


# -- upload spike ----------------------------------------------------------------------

def _upload_history(store, mac=DEV_MAC, windows=50, up=1_000_000):
    # one active minute per 10-minute window, the last `windows` windows before T
    _buckets(store, [(mac, T_MIN - 10 * (i + 1), up, 5000) for i in range(windows)])


def test_upload_spike_alerts_once(tmp_path):
    store = _store(tmp_path)
    _upload_history(store)
    stats = _stats()
    w = _watch(stats, store)
    for k in range(4):
        stats.record_flow(DEV_IP, "203.0.113.5", 443, "tcp", 20_000_000, 0, ts=T + 60 * k)
    w(T + 300)
    w(T + 400)                                      # throttled / deduped
    got = _kinds(stats, "upload_spike")
    assert len(got) == 1 and got[0]["severity"] == "warn" and got[0]["ip"] == DEV_IP
    assert "76.3MB" in got[0]["detail"] and "usual peak" in got[0]["detail"]
    w(T + 500)
    assert len(_kinds(stats, "upload_spike")) == 1
    store.close()


def test_upload_spike_counts_already_saved_minutes(tmp_path):
    store = _store(tmp_path)
    _upload_history(store)
    _buckets(store, [(DEV_MAC, T_MIN + 1, 60_000_000, 0)])     # flushed this session
    stats = _stats()
    stats.record_flow(DEV_IP, "203.0.113.5", 443, "tcp", 1_000_000, 0, ts=T + 180)
    _watch(stats, store)(T + 240)
    assert len(_kinds(stats, "upload_spike")) == 1
    store.close()


def test_no_upload_spike_within_baseline_or_without_history(tmp_path):
    store = _store(tmp_path)
    _upload_history(store)
    _upload_history(store, mac=OTHER_MAC, windows=5)            # too little history
    stats = _stats()
    stats.record_flow(DEV_IP, "203.0.113.5", 443, "tcp", 9_000_000, 0, ts=T + 60)    # < 50MB
    stats.record_flow(OTHER_IP, "203.0.113.5", 443, "tcp", 500_000_000, 0, ts=T + 60)
    _watch(stats, store)(T + 120)
    assert _kinds(stats, "upload_spike") == []
    store.close()


def test_upload_spike_feature_toggle(tmp_path):
    store = _store(tmp_path)
    _upload_history(store)
    stats = _stats()
    stats.record_flow(DEV_IP, "203.0.113.5", 443, "tcp", 900_000_000, 0, ts=T + 60)
    _watch(stats, store, {"features": {"upload_spike": False}})(T + 120)
    assert _kinds(stats, "upload_spike") == []
    store.close()


# -- unusual hours ----------------------------------------------------------------------

def _daytime_history(store, days=14, mac=DEV_MAC):
    rows = []
    day0 = T_MIN - days * 1440 - 180            # midnight UTC, `days` days before T
    for d in range(days):
        for hour in range(8, 20):
            base = day0 + d * 1440 + hour * 60
            rows += [(mac, base + i, 100_000, 100_000) for i in range(10)]
    _buckets(store, rows)


def _activity(stats, start_ts, minutes=6, ip=DEV_IP):
    for i in range(minutes):
        stats.record_flow(ip, "203.0.113.5", 443, "tcp", 60_000, 60_000, ts=start_ts + 60 * i)


def test_unusual_hours_alert(tmp_path):
    store = _store(tmp_path)
    _daytime_history(store)
    stats = _stats()
    _activity(stats, T + 60)                    # Monday 03:01-03:06 UTC
    _watch(stats, store)(T + 420)
    got = _kinds(stats, "unusual_hours")
    assert len(got) == 1 and got[0]["severity"] == "warn"
    assert "Mon 03:00" in got[0]["detail"] and "days of history" in got[0]["detail"]
    store.close()


def test_usual_hours_and_short_history_are_fine(tmp_path):
    store = _store(tmp_path)
    _daytime_history(store)
    _daytime_history(store, days=3, mac=OTHER_MAC)       # not enough history yet
    noon = T + 9 * 3600                                    # Monday 12:00 UTC
    stats = _stats()
    _activity(stats, noon + 60)
    _activity(stats, T + 60, ip=OTHER_IP)
    _watch(stats, store, start=T)(noon + 420)
    _watch(stats, store, start=T)(T + 420)
    assert _kinds(stats, "unusual_hours") == []
    store.close()


def test_unusual_hours_needs_real_activity(tmp_path):
    store = _store(tmp_path)
    _daytime_history(store)
    stats = _stats()
    _activity(stats, T + 60, minutes=3)                    # below min_active_minutes
    _watch(stats, store)(T + 420)
    assert _kinds(stats, "unusual_hours") == []
    store.close()


# -- new company (trusted devices) ---------------------------------------------------------

def _company_history(store):
    store.persist_delta({"devices": {DEV_IP: {"mac": DEV_MAC, "vendor": "", "name": ""},
                                     OTHER_IP: {"mac": OTHER_MAC, "vendor": "", "name": ""}},
                         "dns": {DEV_IP: {"netflix.com": 3}, OTHER_IP: {"netflix.com": 1}}},
                        NID)
    store.set_device_label(NID, DEV_MAC, trusted=True)


def test_new_company_for_trusted_device(tmp_path):
    store = _store(tmp_path)
    _company_history(store)
    stats = _stats()
    stats.record_dns(DEV_IP, "www.netflix.com")          # known company
    stats.record_dns(DEV_IP, "samsungacr.com")           # new: Samsung
    stats.record_sni(DEV_IP, "log-config.samsungacr.com")
    stats.record_dns(OTHER_IP, "samsungacr.com")         # not trusted: never alerts
    w = _watch(stats, store)
    w(T + 60)
    w(T + 200)
    got = _kinds(stats, "new_company")
    assert len(got) == 1 and got[0]["severity"] == "info" and got[0]["ip"] == DEV_IP
    assert "Samsung" in got[0]["detail"] and "first time" in got[0]["detail"]
    store.close()


def test_new_company_needs_history(tmp_path):
    store = _store(tmp_path)
    store.set_device_label(NID, DEV_MAC, trusted=True)    # trusted, but nothing stored yet
    stats = _stats()
    stats.record_dns(DEV_IP, "samsungacr.com")
    _watch(stats, store)(T + 60)
    assert _kinds(stats, "new_company") == []
    store.close()


# -- plumbing -------------------------------------------------------------------------------

def test_check_runner_isolates_failures_and_saver_runs_checks(tmp_path):
    calls = []

    def bad(now):
        raise RuntimeError("boom")

    runner = checks.build(None, None, NID, {}, factories=[
        lambda *a: bad, lambda *a: calls.append, lambda *a: None])
    store = _store(tmp_path)
    saver = PeriodicSaver(LiveStats(), store, NID, None, clock=lambda: 5.0)
    saver.checks = runner
    saver.tick()
    assert calls == [5.0] and runner.errors["bad"] == 1
    store.close()


def test_default_periodic_checks_build(tmp_path):
    store = _store(tmp_path)
    runner = checks.build(LiveStats(), store, NID, {})
    assert any(isinstance(c, BehaviorWatcher) for c in runner.checks)
    runner(time.time())                                    # empty history: no errors
    assert not runner.errors
    store.close()
