"""Schema v3: migration, networks, MAC identity, deltas, buckets, events."""

import sqlite3

from whatsrunning.discover import Device
from whatsrunning.stats import LiveStats
from whatsrunning.store import LEGACY, SCHEMA_VERSION, Store

V2_SCHEMA = """
CREATE TABLE devices (ip TEXT PRIMARY KEY, mac TEXT, vendor TEXT, name TEXT,
                      first_seen REAL, last_seen REAL);
CREATE TABLE dns (client_ip TEXT, qname TEXT, count INTEGER, PRIMARY KEY (client_ip, qname));
CREATE TABLE sni (client_ip TEXT, server_name TEXT, count INTEGER,
                  PRIMARY KEY (client_ip, server_name));
CREATE TABLE flows (client_ip TEXT, remote_ip TEXT, remote_port INTEGER, proto TEXT,
                    bytes_up INTEGER, bytes_down INTEGER, first_seen REAL, last_seen REAL,
                    PRIMARY KEY (client_ip, remote_ip, remote_port, proto));
CREATE TABLE device_countries (ip TEXT, code TEXT, first_seen REAL, PRIMARY KEY (ip, code));
CREATE TABLE alerts (ts REAL, kind TEXT, ip TEXT, name TEXT, detail TEXT);
PRAGMA user_version = 2;
"""


def _make_v2(path):
    db = sqlite3.connect(str(path))
    db.executescript(V2_SCHEMA)
    db.execute("INSERT INTO devices VALUES ('192.168.1.21','AC:5F:3E:00:00:01','Samsung','tv',100,200)")
    db.execute("INSERT INTO dns VALUES ('192.168.1.21','ads.example.com',7)")
    db.execute("INSERT INTO dns VALUES ('192.168.1.99','orphan.example.com',2)")
    db.execute("INSERT INTO sni VALUES ('192.168.1.21','nflxvideo.net',3)")
    db.execute("INSERT INTO flows VALUES ('192.168.1.21','9.9.9.9',443,'tcp',10,20,100,200)")
    db.execute("INSERT INTO device_countries VALUES ('192.168.1.21','US',150)")
    db.execute("INSERT INTO alerts VALUES (180,'new_country','192.168.1.21','tv','US')")
    db.commit()
    db.close()


def test_v2_to_v3_migration_keeps_rows(tmp_path):
    path = tmp_path / "old.db"
    _make_v2(path)
    store = Store(path)
    assert store.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert [n["id"] for n in store.networks()] == [LEGACY]

    snap = store.to_snapshot()          # latest network = legacy
    assert snap["network_id"] == LEGACY
    tv = snap["devices"]["192.168.1.21"]
    assert tv["mac"] == "ac:5f:3e:00:00:01" and tv["name"] == "tv"
    assert snap["dns"]["192.168.1.21"]["ads.example.com"] == 7
    assert snap["dns"]["192.168.1.99"]["orphan.example.com"] == 2   # no device -> ip:<addr>
    assert snap["sni"]["192.168.1.21"]["nflxvideo.net"] == 3
    assert snap["flows"]["192.168.1.21"][("9.9.9.9", 443, "tcp")] == [10, 20]
    assert snap["device_countries"]["192.168.1.21"] == ["US"]
    assert snap["alerts"][0]["severity"] == "warn"
    assert store.known_countries_by_mac(LEGACY) == {"ac:5f:3e:00:00:01": {"US"}}
    leftovers = [r[0] for r in store.db.execute(
        "SELECT name FROM sqlite_master WHERE name LIKE '%_v2'")]
    assert leftovers == []
    store.close()

    # Re-opening is a no-op (no double copy).
    store = Store(path)
    assert store.to_snapshot()["dns"]["192.168.1.21"]["ads.example.com"] == 7
    store.close()


def test_fresh_db_is_v3(tmp_path):
    store = Store(tmp_path / "new.db")
    assert store.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert store.networks() == []
    assert store.to_snapshot()["devices"] == {}
    store.close()


def _delta(ip, mac, sni=None, up=0, down=0):
    s = LiveStats()
    s.set_devices([Device(ip, mac, "Vendor", "")])
    for name in sni or []:
        s.record_sni(ip, name)
    if up or down:
        s.record_flow(ip, "9.9.9.9", 443, "tcp", up, down)
    return s.drain()


def test_networks_stay_separate(tmp_path):
    store = Store(tmp_path / "t.db")
    store.persist_delta(_delta("192.168.1.10", "aa:00:00:00:00:01", ["home.example"], up=5),
                        network_id="11:11:11:11:11:11")
    store.persist_delta(_delta("192.168.1.10", "bb:00:00:00:00:02", ["cabin.example"], up=7),
                        network_id="22:22:22:22:22:22")
    home = store.to_snapshot("11:11:11:11:11:11")
    cabin = store.to_snapshot("22:22:22:22:22:22")
    assert home["sni"]["192.168.1.10"] == {"home.example": 1}
    assert cabin["sni"]["192.168.1.10"] == {"cabin.example": 1}
    assert home["bytes_up"]["192.168.1.10"] == 5
    assert cabin["bytes_up"]["192.168.1.10"] == 7
    assert home["devices"]["192.168.1.10"]["mac"] == "aa:00:00:00:00:01"
    assert {n["id"] for n in store.networks()} == {"11:11:11:11:11:11", "22:22:22:22:22:22"}
    store.touch_network("11:11:11:11:11:11", ts=10**10)
    assert store.to_snapshot()["network_id"] == "11:11:11:11:11:11"   # None = most recent
    store.close()


def test_device_identity_follows_mac_across_ip_change(tmp_path):
    store = Store(tmp_path / "t.db")
    nid = "11:11:11:11:11:11"
    store.persist_delta(_delta("192.168.1.10", "AA:00:00:00:00:01", ["a.example"], up=5), nid)
    store.persist_delta(_delta("192.168.1.77", "aa:00:00:00:00:01", ["a.example"], up=6), nid)
    rows = store.db.execute("SELECT mac, ip FROM devices WHERE network_id=?", (nid,)).fetchall()
    assert rows == [("aa:00:00:00:00:01", "192.168.1.77")]
    snap = store.to_snapshot(nid)
    assert snap["sni"]["192.168.1.77"]["a.example"] == 2
    assert snap["bytes_up"]["192.168.1.77"] == 11
    assert "192.168.1.10" not in snap["sni"]
    store.close()


def test_ip_to_mac_mapping_wins_for_unlisted_devices(tmp_path):
    s = LiveStats()
    s.record_dns("192.168.1.50", "x.example")      # no device meta for this IP
    store = Store(tmp_path / "t.db")
    store.persist_delta(s.drain(), "n1", ip_to_mac={"192.168.1.50": "CC:00:00:00:00:03"})
    assert store.db.execute("SELECT mac FROM dns").fetchone()[0] == "cc:00:00:00:00:03"
    store.close()


def test_drain_persist_is_idempotent(tmp_path):
    s = LiveStats()
    s.set_devices([Device("192.168.1.21", "ac:5f:3e:00:00:01", "Samsung", "tv")])
    s.record_sni("192.168.1.21", "nflxvideo.net")
    s.record_dns("192.168.1.21", "ads.example.com")
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 100, 1000)
    s.bump_packets(3)
    store = Store(tmp_path / "t.db")
    sid = store.start_session("n1")
    store.persist_delta(s.drain(), "n1", sid, s.ip_to_mac())
    second = s.drain()
    assert second["sni"] == {} and second["flows"] == {} and second["packets"] == 0
    assert second["events"] == [] and second["buckets"] == {}
    store.persist_delta(second, "n1", sid, s.ip_to_mac())

    # more traffic after a drain is counted once, on top
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 1, 1)
    store.persist_delta(s.drain(), "n1", sid, s.ip_to_mac())

    snap = store.to_snapshot("n1")
    assert snap["sni"]["192.168.1.21"] == {"nflxvideo.net": 1}
    assert snap["dns"]["192.168.1.21"] == {"ads.example.com": 1}
    assert snap["flows"]["192.168.1.21"][("9.9.9.9", 443, "tcp")] == [101, 1001]
    assert snap["packets"] == 3
    # the live snapshot still shows whole-session totals after draining
    live = s.snapshot()
    assert live["bytes_up"]["192.168.1.21"] == 101 and live["packets"] == 3
    store.close()


def test_minute_buckets(tmp_path):
    s = LiveStats()
    s.set_devices([Device("192.168.1.21", "aa:00:00:00:00:01", "", "")])
    t0 = 1_700_000_000.0 - (1_700_000_000 % 60)      # start of a minute
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 10, 100, ts=t0 + 1)
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 5, 50, ts=t0 + 59)
    s.record_flow("192.168.1.21", "8.8.8.8", 443, "tcp", 1, 2, ts=t0 + 61)
    delta = s.drain()
    m = int(t0 // 60)
    assert delta["buckets"] == {("192.168.1.21", m): [15, 150], ("192.168.1.21", m + 1): [1, 2]}
    store = Store(tmp_path / "t.db")
    store.persist_delta(delta, "n1")
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 1, 1, ts=t0 + 70)
    store.persist_delta(s.drain(), "n1")
    tl = store.device_timeline("n1", "AA:00:00:00:00:01", since=t0)
    assert [(p["minute"], p["bytes_up"], p["bytes_down"]) for p in tl] == \
        [(m, 15, 150), (m + 1, 2, 3)]
    assert store.device_timeline("n1", "aa:00:00:00:00:01", since=t0 + 60)[0]["minute"] == m + 1
    store.close()


def test_events_recorded_and_pruned(tmp_path):
    s = LiveStats()
    s.set_devices([Device("192.168.1.21", "aa:00:00:00:00:01", "", "")])
    s.record_dns_answer("9.9.9.9", "video.example")
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 10, 0)
    s.record_flow("192.168.1.21", "9.9.9.9", 443, "tcp", 10, 0)     # same flow: no new event
    s.record_event("192.168.1.21", "custom", host="h", detail="d", extra_field=1)
    delta = s.drain()
    kinds = [e["kind"] for e in delta["events"]]
    assert kinds == ["connect", "custom"]
    assert delta["events"][0]["host"] == "video.example"
    assert '"extra_field": 1' in delta["events"][1]["detail"]

    store = Store(tmp_path / "t.db")
    store.persist_delta(delta, "n1")
    import time
    now = time.time()
    store.db.execute("INSERT INTO events (ts, network_id, mac, kind) VALUES (?,?,?,?)",
                     (now - 8 * 86400, "n1", "aa:00:00:00:00:01", "old"))
    store.db.execute("INSERT INTO events (ts, network_id, mac, kind) VALUES (?,?,?,?)",
                     (now - 1 * 86400, "n1", "aa:00:00:00:00:01", "recent"))
    store.commit()
    assert store.prune_events(keep_days=7, now=now) == 1
    left = [e["kind"] for e in store.recent_events("n1", limit=10)]
    assert left == ["custom", "connect", "recent"]
    assert store.prune_events(keep_days=0.5, now=now) == 1        # configurable
    store.close()


def test_recent_events_filter_and_order(tmp_path):
    store = Store(tmp_path / "t.db")
    for i, mac in enumerate(["aa:00:00:00:00:01", "bb:00:00:00:00:02", "aa:00:00:00:00:01"]):
        store.db.execute("INSERT INTO events (ts, network_id, mac, kind, host) VALUES (?,?,?,?,?)",
                         (100 + i, "n1", mac, "dns", f"h{i}"))
    store.commit()
    assert [e["host"] for e in store.recent_events("n1", limit=10)] == ["h2", "h1", "h0"]
    assert [e["host"] for e in store.recent_events("n1", 10, mac="AA:00:00:00:00:01")] == ["h2", "h0"]
    assert len(store.recent_events("n1", limit=1)) == 1
    store.close()


def test_labels_facts_and_dns_answers(tmp_path):
    s = LiveStats()
    s.set_devices([Device("192.168.1.21", "aa:00:00:00:00:01", "Apple", "")])
    s.set_fact("192.168.1.21", "hostname", "kitchen-ipad", "mdns")
    s.set_fact("192.168.1.21", "hostname", "kitchen-ipad", "mdns")       # no-op repeat
    s.set_fact("192.168.1.99", "dhcp_fp", {"opts": [1, 3, 6]}, "dhcp", mac="DD:00:00:00:00:04")
    s.record_dns_answer("1.2.3.4", "cdn.example")
    delta = s.drain()
    assert len(delta["facts"]) == 2
    assert s.snapshot()["facts"]["192.168.1.21"] == {"hostname": "kitchen-ipad"}

    store = Store(tmp_path / "t.db")
    store.persist_delta(delta, "n1", ip_to_mac=s.ip_to_mac())
    assert store.device_facts("n1", "aa:00:00:00:00:01")[0]["value"] == "kitchen-ipad"
    assert store.device_facts("n1", "dd:00:00:00:00:04")[0]["value"] == '{"opts": [1, 3, 6]}'
    assert store.name_for_ip("n1", "1.2.3.4") == "cdn.example"

    store.set_device_label("n1", "AA:00:00:00:00:01", label="Kitchen iPad", grp="kids",
                           trusted=True)
    store.set_network_label("n1", "Home")
    snap = store.to_snapshot("n1")
    dev = snap["devices"]["192.168.1.21"]
    assert dev["name"] == "Kitchen iPad" and dev["group"] == "kids" and dev["trusted"] is True
    assert snap["facts"]["192.168.1.21"]["hostname"] == "kitchen-ipad"
    store.set_device_label("n1", "aa:00:00:00:00:01", label="")       # clear
    cleared = store.to_snapshot("n1")["devices"]["192.168.1.21"]
    # with no label, the display name falls back to what the device is called
    assert cleared["user_label"] == "" and cleared["name"] == "kitchen-ipad"
    assert store.networks()[0]["label"] == "Home"
    store.close()


def test_session_rows(tmp_path):
    store = Store(tmp_path / "t.db")
    sid = store.start_session("n1", started=100.0)
    store.persist_delta({"packets": 5, "ts": 150.0}, "n1", sid)
    store.end_session(sid, ended=200.0)
    assert store.db.execute("SELECT network_id, started, ended, packets FROM sessions").fetchone() \
        == ("n1", 100.0, 200.0, 5)
    store.close()
