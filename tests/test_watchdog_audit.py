"""`whatsrunning audit`, `alerts`, `threat-update` and /api/alerts — all offline
(sockets, SSDP, SOAP and HTTP are mocked)."""

import io
import json
import socket
import threading
import time
import urllib.error

import pytest

from whatsrunning import cli, server
from whatsrunning.commands import alerts as alerts_cmd
from whatsrunning.commands import audit as audit_cmd
from whatsrunning.commands import threat_update as threat_cmd
from whatsrunning.discover import Device
from whatsrunning.platform import NetworkInfo
from whatsrunning.stats import LiveStats
from whatsrunning.store import Store
from whatsrunning.watchdog import audit, threats
from whatsrunning.watchdog.api import parse_since, severities_at_least

GW_IP, GW_MAC = "192.168.1.1", "cc:cc:cc:cc:cc:cc"
CAM_IP, CAM_MAC = "192.168.1.30", "bb:bb:bb:bb:bb:bb"
NAS_IP, NAS_MAC = "192.168.1.40", "dd:dd:dd:dd:dd:dd"
DEVICES = [Device(GW_IP, GW_MAC, "Netgear", "router"), Device(CAM_IP, CAM_MAC, "Wyze", "cam"),
           Device(NAS_IP, NAS_MAC, "Synology", "")]


# -- port check -----------------------------------------------------------------------

def _fake_connect(open_set, log=None, inflight=None):
    lock = threading.Lock()

    def connect(addr, timeout):
        if inflight is not None:
            with lock:
                inflight["now"] += 1
                inflight["max"] = max(inflight["max"], inflight["now"])
        try:
            time.sleep(0.002)
            if log is not None:
                log.append((addr, timeout))
            if addr in open_set:
                return io.BytesIO()
            raise ConnectionRefusedError
        finally:
            if inflight is not None:
                with lock:
                    inflight["now"] -= 1
    return connect


def test_scan_ports_polite_and_lan_only():
    log, inflight = [], {"now": 0, "max": 0}
    connect = _fake_connect({(GW_IP, 80), (CAM_IP, 554), (CAM_IP, 23)}, log, inflight)
    res = audit.scan_ports([GW_IP, CAM_IP, "8.8.8.8"], [23, 80, 554, 9100], timeout=0.5,
                           workers=3, connect=connect)
    assert res == {GW_IP: [80], CAM_IP: [23, 554]}
    assert {a[0] for a, _t in log} == {GW_IP, CAM_IP}          # never the internet address
    assert all(t == 0.5 for _a, t in log) and len(log) == 8
    assert inflight["max"] <= 3


def test_port_open_handles_timeouts():
    def slow(addr, timeout):
        raise socket.timeout()
    assert audit.port_open(CAM_IP, 22, connect=slow) is False


# -- UPnP -----------------------------------------------------------------------------

class FakeSock:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []
        self.closed = False

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def recvfrom(self, n):
        if self.replies:
            return self.replies.pop(0)
        raise socket.timeout()

    def close(self):
        self.closed = True


def _ssdp_reply(location, ip):
    return (f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: {location}\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode(), (ip, 1900)


def test_ssdp_discover_keeps_only_honest_lan_locations():
    loc = "http://192.168.1.1:5000/rootDesc.xml"
    sock = FakeSock([_ssdp_reply(loc, GW_IP), _ssdp_reply(loc, GW_IP),        # duplicate
                     _ssdp_reply("http://10.9.9.9/x.xml", GW_IP),               # host mismatch
                     _ssdp_reply("http://8.8.8.8/x.xml", "8.8.8.8")])           # not LAN
    t = [0.0]

    def clock():
        t[0] += 0.5
        return t[0]
    assert audit.ssdp_discover(timeout=3, sock_factory=lambda: sock, clock=clock) == [loc]
    assert sock.closed and len(sock.sent) == 2
    assert all(b"M-SEARCH" in d and a == ("239.255.255.250", 1900) for d, a in sock.sent)


ROOT_DESC = b"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <serviceList><service>
    <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
    <controlURL>/ctl/L3F</controlURL></service></serviceList>
  <deviceList><device><deviceList><device><serviceList>
   <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
     <controlURL>/ctl/IPConn</controlURL></service>
   <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
     <controlURL>http://evil.example.com/ctl</controlURL></service>
  </serviceList></device></deviceList></device></deviceList>
 </device></root>"""


def _mapping_xml(ext, client, internal, desc, proto="TCP"):
    return f"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewRemoteHost></NewRemoteHost><NewExternalPort>{ext}</NewExternalPort>
<NewProtocol>{proto}</NewProtocol><NewInternalPort>{internal}</NewInternalPort>
<NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled>
<NewPortMappingDescription>{desc}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>""".encode()


def test_parse_igd_finds_wan_service_on_same_host():
    loc = "http://192.168.1.1:5000/rootDesc.xml"
    assert audit.parse_igd(ROOT_DESC, loc) == [
        ("urn:schemas-upnp-org:service:WANIPConnection:1", "http://192.168.1.1:5000/ctl/IPConn")]


def _fake_post(entries, calls=None):
    def post(url, body, headers):
        if calls is not None:
            calls.append((url, body, headers))
        idx = int(body.split(b"<NewPortMappingIndex>")[1].split(b"<")[0])
        if idx < len(entries):
            return entries[idx]
        raise urllib.error.HTTPError(url, 500, "SpecifiedArrayIndexInvalid", {}, None)
    return post


def test_port_mappings_soap_until_fault():
    calls = []
    entries = [_mapping_xml(8443, CAM_IP, 443, "Wyze cam"),
               _mapping_xml(32400, NAS_IP, 32400, "Plex")]
    st = "urn:schemas-upnp-org:service:WANIPConnection:1"
    maps = audit.port_mappings(st, "http://192.168.1.1:5000/ctl/IPConn", _fake_post(entries, calls))
    assert [(m["external_port"], m["internal_client"], m["internal_port"], m["description"])
            for m in maps] == [(8443, CAM_IP, 443, "Wyze cam"), (32400, NAS_IP, 32400, "Plex")]
    assert len(calls) == 3
    assert calls[0][2]["SOAPAction"] == f'"{st}#GetGenericPortMappingEntry"'


_REAL_UPNP = audit.upnp_audit


def _upnp(entries=()):
    loc = "http://192.168.1.1:5000/rootDesc.xml"
    return _REAL_UPNP(discover=lambda: [loc], get=lambda url: ROOT_DESC,
                            post=_fake_post(list(entries)))


def test_upnp_audit_and_absent_router():
    res = _upnp([_mapping_xml(8443, CAM_IP, 443, "Wyze cam")])
    assert res["found"] and len(res["mappings"]) == 1
    none = audit.upnp_audit(discover=lambda: [], get=None, post=None)
    assert not none["found"] and none["mappings"] == [] and none["error"] is None


# -- report, persist ----------------------------------------------------------------------

def _report():
    open_ports = {GW_IP: [80, 443], CAM_IP: [23, 554], NAS_IP: [5000, 22]}
    return audit.build_report(DEVICES, open_ports,
                              _upnp([_mapping_xml(8443, CAM_IP, 443, "Wyze cam")]),
                              gateway_ip=GW_IP, network_id=GW_MAC, ts=1000.0)


def test_build_report_alerts_only_risky_things():
    rep = _report()
    kinds = [(a["kind"], a["severity"], a["ip"]) for a in rep["alerts"]]
    assert ("exposed_service", "high", CAM_IP) in kinds          # telnet
    assert ("exposed_service", "warn", CAM_IP) in kinds          # RTSP
    assert ("upnp_enabled", "info", GW_IP) in kinds
    assert ("upnp_mapping", "warn", CAM_IP) in kinds
    assert not [a for a in rep["alerts"] if a["ip"] in (NAS_IP,)]  # SSH/5000: info, no alert
    cam = next(d for d in rep["devices"] if d["ip"] == CAM_IP)
    assert [s["service"] for s in cam["open"]] == ["telnet", "RTSP"]
    telnet = next(a for a in rep["alerts"] if a["severity"] == "high")
    assert "Mirai" in telnet["detail"]
    text = audit.render(rep)
    assert "UPnP on your router: ON (1 port mapping(s))" in text
    assert "internet 8443/TCP -> 192.168.1.30:443" in text and "(router)" in text
    json.dumps(rep)


def test_persist_dedupes_across_runs(tmp_path):
    store = Store(tmp_path / "t.db")
    new = audit.persist(store, _report(), GW_MAC)
    assert len(new) == 4
    rep2 = _report()
    rep2["ts"] = 2000.0
    assert audit.persist(store, rep2, GW_MAC) == []
    stored = store.query_alerts(GW_MAC)
    assert len(stored) == 4 and {a["mac"] for a in stored} >= {CAM_MAC, GW_MAC}
    facts = {f["key"]: f["value"] for f in store.device_facts(GW_MAC, CAM_MAC)}
    assert json.loads(facts["open_ports"]) == [23, 554]
    store.close()


# -- the audit command -----------------------------------------------------------------------

def _info(hotspot=False):
    return NetworkInfo("en0", "192.168.1.5", GW_IP, 24, "192.168.1.0/24", "Home", 254,
                       is_wifi=True, hotspot=hotspot)


@pytest.fixture
def audit_env(tmp_path, monkeypatch):
    path = tmp_path / "t.db"
    monkeypatch.setattr(audit_cmd, "require_admin", lambda: None)
    monkeypatch.setattr(audit_cmd, "detect_or_exit", lambda: _info())
    monkeypatch.setattr(audit_cmd, "Store", lambda: Store(path))
    monkeypatch.setattr(audit_cmd.config, "load", lambda: {})
    monkeypatch.setattr(audit_cmd.paths, "give_back", lambda: None)
    monkeypatch.setattr(audit_cmd.discover, "scan", lambda rng, iface: list(DEVICES))
    monkeypatch.setattr(audit.socket, "create_connection",
                        _fake_connect({(CAM_IP, 23), (GW_IP, 80)}))
    monkeypatch.setattr(audit, "scan_ports", _scan_with_fake(audit.scan_ports))
    monkeypatch.setattr(audit, "upnp_audit", lambda: _upnp())
    monkeypatch.setattr("builtins.input", lambda prompt="": GW_IP)
    return path


def _scan_with_fake(real):
    def scan(ips, ports, timeout=0.8, workers=8):
        return real(ips, ports, timeout, workers,
                    connect=_fake_connect({(CAM_IP, 23), (GW_IP, 80)}))
    return scan


def test_audit_command_text(audit_env, capsys):
    cli.main(["audit"])
    out = capsys.readouterr().out
    assert "own and administer" in out and "23 telnet" in out
    assert "UPnP on your router: ON (0 port mapping(s))" in out
    st = Store(audit_env)
    assert {a["kind"] for a in st.query_alerts(GW_MAC)} == {"exposed_service", "upnp_enabled"}
    st.close()


def test_audit_command_json_and_refusals(audit_env, capsys, monkeypatch):
    cli.main(["audit", "--json"])
    rep = json.loads(capsys.readouterr().out)
    assert rep["network_id"] == GW_MAC and rep["upnp"]["found"]
    monkeypatch.setattr("builtins.input", lambda prompt="": "nope")
    with pytest.raises(SystemExit):
        cli.main(["audit"])
    monkeypatch.setattr(audit_cmd, "detect_or_exit", lambda: _info(hotspot=True))
    with pytest.raises(SystemExit):
        cli.main(["audit"])


def test_audit_help_says_own_network():
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if a.dest == "cmd")
    assert "OWN" in sub.choices["audit"].format_help() or "own" in \
        sub.choices["audit"].format_help()


# -- alerts command, API, threat-update ---------------------------------------------------------

def _seed_alerts(path, now):
    st = Store(path)
    st.add_alert(now - 3 * 86400, "new_device", "192.168.1.9", "phone", "joined the network",
                 network_id=GW_MAC, severity="warn")
    st.add_alert(now - 3600, "dns_bypass", CAM_IP, "cam", "uses encrypted DNS", network_id=GW_MAC,
                 mac=CAM_MAC, severity="info")
    st.add_alert(now - 60, "threat_intel", CAM_IP, "cam", "contacted 203.0.113.66",
                 network_id=GW_MAC, mac=CAM_MAC, severity="high")
    st.add_alert(now - 60, "threat_intel", "10.0.0.2", "x", "other network", network_id="n2",
                 severity="high")
    st.touch_network(GW_MAC, ts=now + 60)
    st.commit()
    st.close()


def test_parse_since_and_severity():
    assert parse_since("24h", now=100000.0) == 100000.0 - 86400
    assert parse_since("30m", now=5000.0) == 3200.0
    assert parse_since(None) is None and parse_since("") is None
    assert parse_since("2026-12-01") == time.mktime((2026, 12, 1, 0, 0, 0, 0, 0, -1))
    with pytest.raises(ValueError):
        parse_since("yesterday-ish")
    assert severities_at_least("warn") == {"warn", "high"}
    assert severities_at_least(None) is None


def test_alerts_command_filters(tmp_path, monkeypatch, capsys):
    path = tmp_path / "t.db"
    _seed_alerts(path, time.time())
    monkeypatch.setattr(alerts_cmd, "Store", lambda: Store(path))
    cli.main(["alerts"])
    out = capsys.readouterr().out
    assert "contacted 203.0.113.66" in out and "joined the network" in out
    assert "other network" not in out
    cli.main(["alerts", "--since", "1d", "--severity", "warn"])
    out = capsys.readouterr().out
    assert "203.0.113.66" in out and "joined" not in out and "encrypted DNS" not in out
    cli.main(["alerts", "--network", "n2", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert [a["detail"] for a in data["alerts"]] == ["other network"]
    cli.main(["alerts", "--kind", "nothing"])
    assert "No alerts matching" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["alerts", "--since", "whenever"])


def _get(port, path):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
    r = c.getresponse()
    return json.loads(r.read())


def test_api_alerts_stored_and_live(tmp_path):
    path = tmp_path / "t.db"
    _seed_alerts(path, time.time())
    live = LiveStats()
    live.set_devices([Device(CAM_IP, CAM_MAC, "Wyze", "cam")])
    live.add_alert("scan", CAM_IP, "probed many ports", "warn")    # not yet saved
    for ctx, expect_live in ((server.ApiContext(db_path=path), False),
                             (server.ApiContext(stats=live, network_id=GW_MAC, db_path=path),
                              True)):
        srv = server.make_server(ctx, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            body = _get(port, "/api/alerts?severity=warn")
            kinds = [a["kind"] for a in body["alerts"]]
            assert body["network_id"] == GW_MAC and body["live"] is expect_live
            assert ("scan" in kinds) is expect_live
            assert "threat_intel" in kinds and "dns_bypass" not in kinds
            assert all("text" in a for a in body["alerts"])
            body = _get(port, f"/api/alerts?since=2h&mac={CAM_MAC}&kind=threat_intel")
            assert [a["detail"] for a in body["alerts"]] == ["contacted 203.0.113.66"]
            assert "error" in _get(port, "/api/alerts?severity=critical")
        finally:
            srv.shutdown()
            srv.server_close()


def test_threat_update_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(threats, "threats_dir", lambda: tmp_path / "threats")
    monkeypatch.setattr(threat_cmd.config, "load", lambda: {})
    monkeypatch.setattr(threat_cmd.paths, "give_back", lambda: None)
    monkeypatch.setattr(threats, "_fetch", lambda url, timeout=60: b"203.0.113.66\n")
    cli.main(["threat-update"])
    out = capsys.readouterr().out
    assert "feodo" in out and "sslbl" in out and "CC0" in out
    assert threats.load().match_ip("203.0.113.66") in ("feodo", "sslbl")
