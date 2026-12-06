"""Analyzers, alert sinks, commands, API routes, config, platform dispatch."""

import http.client
import os
import json
import threading

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from whatsrunning import alerts, analyzers, cli, commands, config, platform, server
from whatsrunning.analyzers.flows import FlowAnalyzer
from whatsrunning.commands.spoof import PeriodicSaver
from whatsrunning.discover import Device
from whatsrunning.parse import PacketProcessor
from whatsrunning.stats import LiveStats
from whatsrunning.store import Store

OUR_MAC = "aa:aa:aa:aa:aa:aa"
OUR_IP = "192.168.1.5"
DEV_MAC = "bb:bb:bb:bb:bb:bb"
GW_MAC = "cc:cc:cc:cc:cc:cc"
DEV_IP = "192.168.1.21"


def _wire(pkt):
    return Ether(bytes(pkt))


def _flow_pkt():
    return _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="9.9.9.9")
                 / TCP(sport=40000, dport=443))


# -- analyzers ---------------------------------------------------------------

def test_default_analyzers_are_factories():
    built = analyzers.build()
    assert len(built) == len(analyzers.DEFAULT_ANALYZERS)
    assert {analyzers.analyzer_name(a) for a in built} >= {
        "dns_query", "dns_response", "tls_sni", "flows"}
    # each processor gets its own (stateful) instances
    assert analyzers.build()[2] is not built[2]


def test_feature_toggle_disables_analyzer():
    built = analyzers.build(config={"features": {"tls_sni": False}})
    assert "tls_sni" not in {analyzers.analyzer_name(a) for a in built}


def test_broken_analyzer_never_stops_capture():
    def broken(pkt, ctx):
        raise ValueError("boom")

    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP,
                           analyzers=[broken, FlowAnalyzer()])
    proc(_flow_pkt())
    proc(_flow_pkt())
    snap = stats.snapshot()
    assert snap["bytes_up"][DEV_IP] == 2 * len(_flow_pkt())
    assert snap["packets"] == 2
    assert proc.errors["broken"] == 2
    assert "boom" in proc.last_error["broken"]


def test_ctx_helpers():
    seen = {}

    def spy(pkt, ctx):
        seen["dev"] = ctx.device_ip_for(pkt)
        seen["lan"] = ctx.is_lan("10.1.2.3"), ctx.is_lan("8.8.8.8")
        seen["ids"] = (ctx.our_ip, ctx.our_mac, ctx.network_id)
        seen["stats"] = ctx.stats

    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC.upper(), our_ip=OUR_IP, analyzers=[spy],
                           network_id="cc:cc:cc:cc:cc:cc")
    proc(_wire(Ether(src=GW_MAC, dst=OUR_MAC) / IP(src="9.9.9.9", dst=DEV_IP) / UDP()))
    assert seen["dev"] == DEV_IP
    assert seen["lan"] == (True, False)
    assert seen["ids"] == (OUR_IP, OUR_MAC, "cc:cc:cc:cc:cc:cc")
    assert seen["stats"] is stats


def test_flow_learns_device_mac():
    stats = LiveStats()
    PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)(_flow_pkt())
    assert stats.ip_to_mac() == {DEV_IP: DEV_MAC}


def test_dns_response_names_later_flows():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    resp = _wire(Ether(src=GW_MAC, dst=OUR_MAC) / IP(src="8.8.8.8", dst=DEV_IP)
                 / UDP(sport=53, dport=5000)
                 / DNS(id=1, qr=1, qd=DNSQR(qname="video.example.com"),
                       an=DNSRR(rrname="video.example.com", type="A", rdata="9.9.9.9")))
    proc(resp)
    assert stats.hostname_for("9.9.9.9") == "video.example.com"
    proc(_flow_pkt())
    connects = [e for e in stats.recent_events() if e["kind"] == "connect"
                and e["remote_ip"] == "9.9.9.9"]
    assert connects and connects[0]["host"] == "video.example.com"
    assert stats.drain()["dns_answers"]["9.9.9.9"][0] == "video.example.com"


# -- LiveStats recorders, alert sinks ------------------------------------------

def test_add_alert_severity_and_dedupe():
    s = LiveStats()
    with pytest.raises(ValueError):
        s.add_alert("x", DEV_IP, "d", severity="critical")
    a = s.add_alert("arp_spoof", DEV_IP, "someone else claims the router", "high", key="arp")
    assert a["severity"] == "high"
    assert s.add_alert("arp_spoof", DEV_IP, "again", "high", key="arp") is None
    assert [x["kind"] for x in s.pop_new_alerts()] == ["arp_spoof"]
    assert s.pop_new_alerts() == []
    assert s.drain()["alerts"][0]["kind"] == "arp_spoof"


def test_alert_sinks_isolated(monkeypatch):
    got = []

    def bad(_a):
        raise RuntimeError("sink down")
    monkeypatch.setattr(alerts, "ALERT_SINKS", [bad, got.append])
    alerts.dispatch([{"kind": "k", "detail": "d", "severity": "info"}])
    assert got and got[0]["kind"] == "k"


def test_notify_sink_respects_severity(monkeypatch):
    sent = []
    monkeypatch.setattr(platform, "notify", lambda t, b: sent.append((t, b)))
    monkeypatch.setattr(alerts, "ALERT_SINKS", [])
    alerts.enable_notify("warn")
    alerts.enable_notify("warn")             # idempotent
    assert len(alerts.ALERT_SINKS) == 1
    alerts.dispatch([{"kind": "x", "name": "tv", "detail": "quiet", "severity": "info"},
                     {"kind": "new_country", "name": "tv", "detail": "US", "severity": "warn"}])
    assert sent == [("whatsrunning", "tv reached a new country: United States")]


def test_periodic_saver_flushes_on_interval(tmp_path):
    clock = [1000.0]
    s = LiveStats()
    s.set_devices([Device(DEV_IP, DEV_MAC, "", "")])
    store = Store(tmp_path / "t.db")
    saver = PeriodicSaver(s, store, "n1", store.start_session("n1"), interval=30,
                          clock=lambda: clock[0])
    s.record_dns(DEV_IP, "a.example")
    saver.tick()                              # prunes on first tick; no flush yet
    assert store.to_snapshot("n1")["dns"] == {}
    clock[0] += 31
    saver.tick()
    assert store.to_snapshot("n1")["dns"][DEV_IP] == {"a.example": 1}
    saver.flush()                             # final flush on exit adds nothing new
    assert store.to_snapshot("n1")["dns"][DEV_IP] == {"a.example": 1}
    store.close()


# -- commands --------------------------------------------------------------------

def test_command_registry():
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if a.dest == "cmd")
    assert set(sub.choices) >= {"detect", "discover", "spoof", "report", "ui", "networks",
                                "geoip-update", "classify"}
    for mod in commands.ALL:
        assert callable(mod.register)
    args = parser.parse_args(["spoof", "--ui", "--notify", "--port", "0"])
    assert args.func.__module__ == "whatsrunning.commands.spoof" and args.notify


def test_new_command_is_one_module():
    class Hello:
        @staticmethod
        def register(subparsers):
            p = subparsers.add_parser("hello")
            p.add_argument("--who", default="world")
            p.set_defaults(func=lambda a: a.who)

    parser = cli.build_parser(commands.ALL + [Hello])
    args = parser.parse_args(["hello", "--who", "you"])
    assert args.func(args) == "you"


def test_classify_runs_through_main(capsys):
    cli.main(["classify", "nflxvideo.net"])
    assert "Netflix" in capsys.readouterr().out


def test_report_command_by_network(tmp_path, monkeypatch, capsys):
    from whatsrunning.commands import report as report_cmd
    path = tmp_path / "t.db"
    st = Store(path)
    st.persist_delta({"dns": {DEV_IP: {"only-here.example": 1}}}, "n1")
    st.persist_delta({"dns": {DEV_IP: {"elsewhere.example": 1}}}, "n2")
    st.close()
    monkeypatch.setattr(report_cmd, "Store", lambda: Store(path))
    cli.main(["report", "--network", "n1"])
    out = capsys.readouterr().out
    assert "only-here.example" in out and "elsewhere.example" not in out


# -- API routes ------------------------------------------------------------------

def _serve(ctx):
    srv = server.make_server(ctx, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _get(port, path, host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Host": host or f"127.0.0.1:{port}"})
    r = c.getresponse()
    body = r.read()
    return r.status, (json.loads(body) if r.status == 200 else body)


def _seed_store(path):
    s = LiveStats()
    s.set_devices([Device(DEV_IP, DEV_MAC, "Samsung", "tv")])
    s.record_dns(DEV_IP, "a.example")
    s.record_flow(DEV_IP, "9.9.9.9", 443, "tcp", 10, 20)
    st = Store(path)
    st.touch_network("cc:cc:cc:cc:cc:cc", gateway_ip="192.168.1.1", label="Home")
    st.persist_delta(s.drain(), "cc:cc:cc:cc:cc:cc", ip_to_mac=s.ip_to_mac())
    st.close()


def test_api_routes_stored_mode(tmp_path):
    path = tmp_path / "t.db"
    _seed_store(path)
    srv, port = _serve(server.ApiContext(db_path=path))
    try:
        code, stats = _get(port, "/api/stats")
        assert code == 200 and stats["devices"][0]["name"] == "tv"
        assert stats["devices"][0]["id"] == DEV_MAC
        assert stats["network_id"] == "cc:cc:cc:cc:cc:cc"

        code, nets = _get(port, "/api/networks")
        assert nets["networks"][0]["id"] == "cc:cc:cc:cc:cc:cc"
        assert nets["networks"][0]["label"] == "Home" and nets["networks"][0]["current"]

        code, ev = _get(port, f"/api/events?mac={DEV_MAC}&limit=5")
        assert {e["kind"] for e in ev["events"]} == {"dns", "connect"}
        assert _get(port, "/api/events?mac=00:00:00:00:00:00")[1]["events"] == []

        code, tl = _get(port, f"/api/timeline?mac={DEV_MAC}&since=0")
        assert sum(p["bytes_down"] for p in tl["points"]) == 20
        assert "error" in _get(port, "/api/timeline")[1]

        assert _get(port, "/api/nope")[0] == 404
        assert _get(port, "/api/networks", host="evil.example.com")[0] == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_api_routes_live_mode(tmp_path):
    path = tmp_path / "t.db"
    _seed_store(path)
    live = LiveStats()
    live.set_devices([Device(DEV_IP, DEV_MAC, "Samsung", "tv")])
    live.record_flow(DEV_IP, "9.9.9.9", 443, "tcp", 1, 2)     # not flushed yet
    ctx = server.ApiContext(stats=live, network_id="cc:cc:cc:cc:cc:cc", db_path=path)
    srv, port = _serve(ctx)
    try:
        assert _get(port, "/api/stats")[1]["devices"][0]["bytes_down"] == 2   # live totals
        ev = _get(port, "/api/events?limit=10")[1]
        assert ev["live"] and ev["events"][0]["kind"] == "connect"
        tl = _get(port, f"/api/timeline?mac={DEV_MAC}&since=0")[1]
        assert sum(p["bytes_down"] for p in tl["points"]) == 22      # stored + pending
    finally:
        srv.shutdown()
        srv.server_close()


def test_api_route_registry_is_extensible(tmp_path, monkeypatch):
    monkeypatch.setitem(server.API_ROUTES, "/api/echo", lambda ctx, q: {"q": q, "live": ctx.live})
    srv, port = _serve(server.ApiContext(db_path=tmp_path / "t.db"))
    try:
        assert _get(port, "/api/echo?a=1&b=2")[1] == {"q": {"a": "1", "b": "2"}, "live": False}
    finally:
        srv.shutdown()
        srv.server_close()


def test_api_route_error_is_json(tmp_path, monkeypatch):
    def broken(ctx, q):
        raise RuntimeError("nope")
    monkeypatch.setitem(server.API_ROUTES, "/api/broken", broken)
    srv, port = _serve(server.ApiContext(db_path=tmp_path / "t.db"))
    try:
        assert _get(port, "/api/broken") == (200, {"error": "nope"})
    finally:
        srv.shutdown()
        srv.server_close()


# -- config, platform ---------------------------------------------------------------

def test_config_defaults_and_roundtrip(tmp_path):
    p = tmp_path / "config.json"
    cfg = config.load(p)
    assert cfg["retention_days"] == 7 and cfg["flush_interval"] == 30
    assert cfg["notify"] is False and cfg["features"] == {}
    cfg["retention_days"] = 3
    cfg["features"]["tls_sni"] = False
    config.save(cfg, p)
    again = config.load(p)
    assert again["retention_days"] == 3 and again["flush_interval"] == 30
    assert not config.feature_enabled(again, "tls_sni")
    assert config.feature_enabled(again, "anything_else")
    p.write_text("{not json")
    assert config.load(p) == config.load(tmp_path / "missing.json")


def test_platform_interface_and_windows_impl():
    from whatsrunning.platform import windows
    for fn in ("is_admin", "admin_hint", "detect_network", "get_forwarding", "set_forwarding",
               "get_redirects", "set_redirects", "notify"):
        assert callable(getattr(platform, fn)) and callable(getattr(windows, fn))
    # Optional (portability) functions with POSIX-safe defaults.
    for fn in ("capture_ready", "capture_hint", "enable_ansi", "install_console_close_handler"):
        assert callable(getattr(platform, fn))
    if os.name != "nt":
        assert windows.is_admin() is False        # no ctypes.windll here
    else:
        assert isinstance(windows.is_admin(), bool)
    assert "Administrator" in windows.admin_hint()
    assert "npcap.com" in windows.capture_hint().lower()
    # No forwarding interface known yet -> None, not an exception (and no crash
    # calling the PowerShell/netsh paths on this non-Windows box).
    windows._state["ifindex"] = None
    assert windows.get_forwarding() is None
    assert windows.notify("t", "b") is None       # best-effort, silent no-op here
    assert isinstance(platform.is_admin(), bool)
