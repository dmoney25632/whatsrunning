"""`ui --demo` data generation and the dashboard API additions
(/api/overview, /api/household, /api/device_info, timeline buckets, alert
explanations, event labels, display names in the insights routes)."""

import sqlite3
import time

import pytest

from whatsrunning import demo, server
from whatsrunning.discover import Device
from whatsrunning.stats import LiveStats
from whatsrunning.store import Store

NOW = 1_796_500_000.0          # a fixed Saturday afternoon, for deterministic data
TV = "f4:7b:09:3c:41:20"
CAM = "2c:aa:8e:90:13:07"
TEEN = "6a:1f:c3:77:20:04"


def _dump(path) -> dict:
    db = sqlite3.connect(str(path))
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    out = {t: sorted(map(repr, db.execute(f"SELECT * FROM {t}").fetchall())) for t in tables}
    db.close()
    return out


@pytest.fixture(scope="module")
def demo_db(tmp_path_factory):
    path = tmp_path_factory.mktemp("demo") / "demo.db"
    demo.generate(path)                      # now = the real clock, as `ui --demo` does
    return path


@pytest.fixture()
def ctx(demo_db):
    return server.ApiContext(db_path=demo_db, demo=True)


def _route(ctx, path, **q):
    return server.API_ROUTES[path](ctx, {k: str(v) for k, v in q.items()})


# -- demo generation -----------------------------------------------------------------

def test_demo_is_deterministic_for_a_seed(tmp_path):
    a, b, c = tmp_path / "a.db", tmp_path / "b.db", tmp_path / "c.db"
    sa = demo.generate(a, seed=3, now=NOW)
    sb = demo.generate(b, seed=3, now=NOW)
    demo.generate(c, seed=4, now=NOW)
    assert {k: v for k, v in sa.items() if k != "path"} == {k: v for k, v in sb.items() if k != "path"}
    assert _dump(a) == _dump(b)
    assert _dump(a)["traffic_buckets"] != _dump(c)["traffic_buckets"]


def test_demo_writes_only_to_the_given_fresh_path(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr("whatsrunning.store.DEFAULT_DB", home / ".whatsrunning" / "data.db")
    out = tmp_path / "out"
    out.mkdir()
    demo.generate(out / "demo.db", now=NOW)
    assert not home.exists()                                   # nothing in a data dir
    assert {p.name for p in out.iterdir()} <= {"demo.db", "demo.db-wal", "demo.db-shm"}
    with pytest.raises(FileExistsError):                       # never writes into a db
        demo.generate(out / "demo.db", now=NOW)


def test_demo_dataset_covers_what_the_dashboard_shows(tmp_path):
    path = tmp_path / "d.db"
    info = demo.generate(path, now=NOW)
    assert len(info["networks"]) == 2 and info["devices"] >= 12
    s = Store(path)
    try:
        nets = {n["id"]: n for n in s.networks()}
        assert nets[demo.HOME]["label"] and nets[demo.CABIN]["label"]
        snap = s.to_snapshot(demo.HOME)
        kinds = {m["kind"] for m in snap["devices"].values()}
        assert {"tv", "phone", "tablet", "laptop", "camera", "speaker", "console", "iot"} <= kinds
        sev = {a["severity"] for a in s.query_alerts(None, limit=1000)}
        assert sev == {"info", "warn", "high"}
        # a week+ of per-minute traffic with a daily rhythm (TV busy in the evening)
        minutes = [m for (m,) in s.db.execute(
            "SELECT minute FROM traffic_buckets WHERE network_id=? AND mac=?", (demo.HOME, TV))]
        assert (max(minutes) - min(minutes)) * 60 >= 7 * 86400
        hours = [time.localtime(m * 60).tm_hour for m in minutes]
        assert sum(18 <= h <= 23 for h in hours) > sum(3 <= h <= 6 for h in hours)
        # the connection feed is limited to the last 7 days, like a real install
        oldest = s.db.execute("SELECT MIN(ts) FROM events").fetchone()[0]
        assert oldest >= NOW - 7 * 86400 - 1
        from whatsrunning import insights
        apps = {a["app"] for d in insights.app_usage(s, demo.HOME, now=NOW)["devices"]
                for a in d["apps"]}
        assert {"Netflix", "YouTube", "Roblox", "TikTok"} <= apps
        assert s.db.execute("SELECT COUNT(DISTINCT code) FROM device_countries").fetchone()[0] >= 4
    finally:
        s.close()


def test_ui_demo_flag_is_registered():
    import argparse
    from whatsrunning.commands import ui
    p = argparse.ArgumentParser()
    ui.register(p.add_subparsers())
    args = p.parse_args(["ui", "--demo", "--seed", "3"])
    assert args.demo and args.seed == 3


# -- API additions --------------------------------------------------------------------

def test_networks_and_overview_flag_demo(ctx):
    nets = _route(ctx, "/api/networks")
    assert nets["demo"] is True and len(nets["networks"]) == 2
    ov = _route(ctx, "/api/overview")
    assert ov["demo"] is True and ov["network_id"] == demo.HOME
    assert ov["device_count"] == 11
    assert ov["bytes_today"] == ov["bytes_up_today"] + ov["bytes_down_today"]
    names = {d["name"] for d in ov["top_devices"]}
    assert "Samsung Electronics" not in names              # display names, not makers
    week = Store(ctx.db_path).query_alerts(demo.HOME, since=time.time() - 7 * 86400, limit=1000)
    assert ov["alerts"]["attention"] == sum(a["severity"] in ("warn", "high") for a in week)
    latest = ov["alerts"]["latest"][0]
    assert {"title", "summary", "why", "severity", "name"} <= set(latest)
    for a in ov["top_apps"]:
        assert a["minutes"] > 0 and a["devices"]


def test_overview_for_the_other_network(ctx):
    ov = _route(ctx, "/api/overview", network=demo.CABIN)
    assert ov["network_id"] == demo.CABIN and ov["device_count"] == 3


def test_household_is_continuous_and_adds_up(ctx):
    since = time.time() - 86400
    hh = _route(ctx, "/api/household", since=since, bucket=600)
    assert hh["bucket"] == 600
    ts = [p["ts"] for p in hh["points"]]
    assert all(b - a == 600 for a, b in zip(ts, ts[1:]))
    assert ts[0] <= since < ts[0] + 600
    s = Store(ctx.db_path)
    total = s.db.execute(
        "SELECT SUM(bytes_up + bytes_down) FROM traffic_buckets WHERE network_id=? AND minute>=?",
        (demo.HOME, ts[0] // 60)).fetchone()[0]
    s.close()
    assert sum(p["bytes_up"] + p["bytes_down"] for p in hh["points"]) == total
    assert sum(d["bytes"] for d in hh["devices"]) == total
    # default bucket keeps the series short
    assert len(_route(ctx, "/api/household", since=time.time() - 7 * 86400)["points"]) <= 200


def test_timeline_buckets_are_optional_and_add_up(ctx):
    since = time.time() - 3 * 3600
    raw = _route(ctx, "/api/timeline", mac=CAM, since=since)
    assert "bucket" not in raw and raw["points"] and "minute" in raw["points"][0]
    b = _route(ctx, "/api/timeline", mac=CAM, since=since, bucket=3600)
    assert b["bucket"] == 3600
    assert sum(p["bytes_up"] for p in b["points"]) == sum(p["bytes_up"] for p in raw["points"])
    ts = [p["ts"] for p in b["points"]]
    assert all(y - x == 3600 for x, y in zip(ts, ts[1:]))


def test_device_info_explains_identity(ctx):
    info = _route(ctx, "/api/device_info", mac=TEEN)
    assert info["name"] == "Galaxy-S23" and info["kind"] == "phone"
    assert info["private_mac"] is True
    assert 0 < info["identity"]["confidence"] <= 1 and info["identity"]["label"] in ("low", "medium", "high")
    assert {c["key"] for c in info["clues"]} >= {"dhcp_hostname", "dhcp_vendor_class"}
    assert {c["code"] for c in info["countries"]} >= {"US", "SG"}
    assert info["first_seen"] and info["last_seen"]
    assert _route(ctx, "/api/device_info", mac="00:00:00:00:00:00")["error"]
    assert _route(ctx, "/api/device_info")["error"]


def test_alerts_carry_title_summary_and_why(ctx):
    rows = _route(ctx, "/api/alerts", limit=100)["alerts"]
    by_kind = {a["kind"]: a for a in rows}
    up = by_kind["upload_spike"]
    assert up["title"] == "Unusually large upload"
    assert up["summary"].startswith("uploaded") and " — " not in up["summary"]
    assert up["why"].startswith("Unexpected big uploads")
    assert up["text"] == up["detail"]                          # unchanged field
    nc = by_kind["new_country"]
    assert nc["summary"].startswith("reached a new country") and nc["why"]
    assert by_kind["upload_spike"]["name"] == "Nursery camera"


def test_events_are_labeled(ctx):
    ev = _route(ctx, "/api/events", mac=TV, limit=50)["events"]
    assert ev and all({"company", "category", "risk"} <= set(e) for e in ev)
    assert any(e["company"] == "Samsung" and e["risk"] == "high" for e in ev)


def test_insight_routes_use_display_names(ctx):
    names = {d["name"] for d in _route(ctx, "/api/privacy")["devices"]}
    assert "Living Room TV" in names and "Samsung Electronics" not in names
    apps = {d["mac"]: d["name"] for d in _route(ctx, "/api/apps")["devices"]}
    assert apps[TV] == "Living Room TV"
    d = _route(ctx, "/api/digest")
    assert any(b["name"] == "Living Room TV" for b in d["busiest"])
    assert all({"title", "why"} <= set(a) for a in d["alerts"]["recent"])
    comp = {c["company"]: c for c in _route(ctx, "/api/companies")["companies"]}
    assert "Living Room TV" in comp["Samsung"]["devices"]


def test_stats_devices_carry_maker_and_last_seen(ctx):
    devs = {d["id"]: d for d in _route(ctx, "/api/stats")["devices"]}
    assert devs[TEEN]["maker"].startswith("randomized") and devs[TEEN]["vendor"] == ""
    assert devs[TV]["maker"] == "Samsung Electronics" and devs[TV]["last_seen"]


# -- live sessions ---------------------------------------------------------------------

def test_live_overview_household_and_device_info_include_unsaved_minutes(tmp_path):
    db = tmp_path / "live.db"
    Store(db).close()
    stats = LiveStats()
    stats.set_devices([Device("192.168.1.21", "aa:bb:cc:00:00:01", "Samsung", "living-room-tv")])
    stats.record_sni("192.168.1.21", "ipv4.lax.nflxvideo.net")
    stats.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", up=1000, down=5_000_000)
    ctx = server.ApiContext(stats=stats, network_id="net1", db_path=db)
    ov = _route(ctx, "/api/overview")
    assert ov["live"] is True and ov["bytes_today"] == 5_001_000
    assert ov["top_devices"][0]["name"] == "living-room-tv"
    hh = _route(ctx, "/api/household", since=time.time() - 3600, bucket=60)
    assert sum(p["bytes_down"] for p in hh["points"]) == 5_000_000
    info = _route(ctx, "/api/device_info", mac="aa:bb:cc:00:00:01")
    assert info["name"] == "living-room-tv" and info["ip"] == "192.168.1.21"
    ev = _route(ctx, "/api/events")
    assert ev["live"] and any(e["company"] == "Netflix" for e in ev["events"])
