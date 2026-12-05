"""Owner's notes on devices (CLI + POST /api/device) and placeholder merging."""

import http.client
import json
import threading

import pytest

from whatsrunning import cli, devices, server, store as store_mod, vendors
from whatsrunning.stats import LiveStats
from whatsrunning.store import Store

NET = "cc:cc:cc:cc:cc:cc"
MAC = "aa:00:00:00:00:01"
IP = "192.168.1.40"


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "DEFAULT_DB", tmp_path / "data.db")
    vendors.reset_oui(tmp_path / "absent-oui.csv")
    yield
    vendors.reset_oui()


def _seed(path, ip=IP, mac=MAC):
    s = LiveStats()
    s.learn_mac(ip, mac)
    s.set_fact(ip, "dhcp_hostname", "roku-ultra", "dhcp")
    s.record_flow(ip, "9.9.9.9", 443, "tcp", up=5, down=7)
    st = Store(path)
    st.persist_delta(s.drain(), NET, ip_to_mac=s.ip_to_mac())
    return st


# -- placeholder merge -----------------------------------------------------------

def test_placeholder_row_merges_into_mac_row(tmp_path):
    st = Store(tmp_path / "t.db")
    s = LiveStats()
    s.record_dns(IP, "a.example")
    s.record_flow(IP, "9.9.9.9", 443, "tcp", up=10, down=20)
    s.set_fact(IP, "ssdp_server", "Roku/9.4.0", "ssdp")
    st.persist_delta(s.drain(), NET)                         # MAC unknown -> "ip:<addr>"
    assert st.known_device_macs(NET) == {f"ip:{IP}"}
    st.set_device_label(NET, f"ip:{IP}", label="Den TV", grp="Family")

    s.learn_mac(IP, MAC)                                     # the MAC turns up later
    s.record_dns(IP, "a.example")
    s.record_flow(IP, "9.9.9.9", 443, "tcp", up=1, down=2)
    st.persist_delta(s.drain(), NET, ip_to_mac=s.ip_to_mac())

    assert st.known_device_macs(NET) == {MAC}
    db = st.db
    assert db.execute("SELECT count FROM dns WHERE mac=?", (MAC,)).fetchone() == (2,)
    assert db.execute("SELECT bytes_up, bytes_down FROM flows WHERE mac=?", (MAC,)).fetchone() \
        == (11, 22)
    assert db.execute("SELECT SUM(bytes_up) FROM traffic_buckets WHERE mac=?", (MAC,)).fetchone() \
        == (11,)
    for table in ("dns", "flows", "traffic_buckets", "device_facts", "events", "alerts"):
        assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE mac LIKE 'ip:%'").fetchone() == (0,)
    dev = st.to_snapshot(NET)["devices"][IP]
    assert dev["user_label"] == "Den TV" and dev["group"] == "Family" and dev["mac"] == MAC
    assert dev["kind"] == "tv"                                # from the merged ssdp fact
    st.close()


def test_merge_keeps_the_mac_rows_newer_fact(tmp_path):
    st = Store(tmp_path / "t.db")
    st.persist_delta({"ts": 1.0, "devices": {IP: {}},
                      "facts": [{"ip": IP, "key": "dhcp_hostname", "value": "old",
                                 "source": "dhcp", "ts": 1.0}]}, NET)
    st.set_fact(NET, MAC, "dhcp_hostname", "new", "dhcp", ts=5.0)
    st.persist_delta({"ts": 6.0}, NET, ip_to_mac={IP: MAC})
    assert [f["value"] for f in st.device_facts(NET, MAC)] == ["new"]
    st.close()


# -- find / update ---------------------------------------------------------------

def test_find_device_and_update(tmp_path):
    st = _seed(tmp_path / "t.db")
    assert st.find_device(NET, "AA-00-00-00-00-01") == MAC
    assert st.find_device(NET, IP) == MAC
    assert st.find_device(NET, "192.168.1.99") is None
    out = devices.update(st, NET, IP, label="  Living\x1b[31m <Room> TV ", group="Kids", trusted=True)
    assert out == {"id": MAC, "network_id": NET, "user_label": "Living[31m Room TV",
                   "group": "Kids", "trusted": True}
    with pytest.raises(devices.DeviceError):
        devices.update(st, NET, IP, label="\x1b\x07")
    with pytest.raises(devices.DeviceError) as e:
        devices.update(st, NET, "nope", label="x")
    assert e.value.status == 404
    assert devices.update(st, NET, MAC, label="")["user_label"] == ""
    st.close()


def test_devices_cli(tmp_path, capsys):
    _seed(store_mod.DEFAULT_DB).close()
    cli.main(["devices", "rename", IP, "Living Room TV"])
    cli.main(["devices", "--network", NET, "group", MAC, "Family"])
    cli.main(["devices", "trust", MAC])
    capsys.readouterr()
    cli.main(["devices"])
    out = capsys.readouterr().out
    assert "Living Room TV" in out and "Family" in out and MAC in out and IP in out
    assert "TV / streamer" in out and "yes" in out
    cli.main(["devices", "untrust", MAC])
    assert "not trusted" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["devices", "rename", "10.9.9.9", "x"])


# -- POST /api/device ------------------------------------------------------------

def _serve(ctx):
    srv = server.make_server(ctx, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _post(port, body, headers=None, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json",
         "Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin"}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    c.request("POST", "/api/device", body=raw if raw is not None else json.dumps(body), headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data


def test_post_device_sets_label_same_origin_only(tmp_path):
    db = tmp_path / "t.db"
    _seed(db).close()
    stats = LiveStats()
    stats.learn_mac(IP, MAC)
    srv, port = _serve(server.ApiContext(stats=stats, network_id=NET, db_path=db))
    try:
        status, data = _post(port, {"id": MAC, "label": "Den TV", "trusted": True})
        assert status == 200 and json.loads(data)["device"]["user_label"] == "Den TV"
        assert stats.snapshot()["devices"][IP]["user_label"] == "Den TV"   # live view too
        st = Store(db)
        assert st.device_labels(NET)[MAC]["trusted"] is True
        st.close()

        # cross-site, missing headers, wrong host, wrong type, bad input
        assert _post(port, {"id": MAC, "label": "x"}, {"Sec-Fetch-Site": "cross-site"})[0] == 403
        assert _post(port, {"id": MAC, "label": "x"},
                     {"Origin": "http://evil.example", "Sec-Fetch-Site": None})[0] == 403
        assert _post(port, {"id": MAC, "label": "x"},
                     {"Origin": None, "Sec-Fetch-Site": None})[0] == 403
        assert _post(port, {"id": MAC, "label": "x"},
                     {"Host": "evil.example", "Origin": "http://evil.example"})[0] == 403
        assert _post(port, {"id": MAC, "label": "x"}, {"Content-Type": "text/plain"})[0] == 415
        assert _post(port, None, raw="{not json")[0] == 400
        assert _post(port, {"id": MAC})[0] == 400
        assert _post(port, {"id": MAC, "trusted": "yes"})[0] == 400
        assert _post(port, {"id": "10.0.0.9", "label": "x"})[0] == 404
        assert _post(port, None, raw="x" * 9000)[0] == 413
        # only Origin (older browsers) is fine when it matches
        assert _post(port, {"id": IP, "group": "Kids"}, {"Sec-Fetch-Site": None})[0] == 200
        st = Store(db)
        assert st.device_labels(NET)[MAC] == {"user_label": "Den TV", "group": "Kids",
                                              "trusted": True}
        st.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_api_stats_includes_identity(tmp_path):
    db = tmp_path / "t.db"
    _seed(db).close()
    payload = server.api_stats(server.ApiContext(network_id=NET, db_path=db), {})
    dev = payload["devices"][0]
    assert dev["name"] == "roku-ultra"
    assert dev["kind"] == "tv" and dev["os"] == "Roku OS"
    assert {"model", "identity_confidence", "user_label", "group", "trusted"} <= set(dev)
