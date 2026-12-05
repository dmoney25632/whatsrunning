"""Security watchdog: threat feeds and the packet analyzers (offline, no root)."""

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from whatsrunning import alerts, analyzers, platform
from whatsrunning.analyzers.base import CaptureContext
from whatsrunning.analyzers.dns_bypass import DnsBypassAnalyzer
from whatsrunning.analyzers.insecure import InsecureProtocolAnalyzer
from whatsrunning.analyzers.scan import ScanAnalyzer
from whatsrunning.analyzers.threat import ThreatIntelAnalyzer
from whatsrunning.parse import PacketProcessor
from whatsrunning.stats import LiveStats
from whatsrunning.watchdog import settings, threats

OUR_MAC = "aa:aa:aa:aa:aa:aa"
OUR_IP = "192.168.1.5"
DEV_MAC = "bb:bb:bb:bb:bb:bb"
GW_MAC = "cc:cc:cc:cc:cc:cc"
GW_IP = "192.168.1.1"
DEV_IP = "192.168.1.21"


def _wire(pkt, ts=None):
    p = Ether(bytes(pkt))
    if ts is not None:
        p.time = ts
    return p


def _ctx(config=None):
    return CaptureContext(LiveStats(), our_ip=OUR_IP, our_mac=OUR_MAC, gateway_ip=GW_IP,
                          gateway_mac=GW_MAC, network_id=GW_MAC, config=config or {})


def _alerts(ctx, kind=None):
    return [a for a in ctx.stats.snapshot()["alerts"] if kind is None or a["kind"] == kind]


def _client_hello(host: bytes) -> bytes:
    sni = (b"\x00\x00" + (len(host) + 5).to_bytes(2, "big") + (len(host) + 3).to_bytes(2, "big")
           + b"\x00" + len(host).to_bytes(2, "big") + host)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
            + len(sni).to_bytes(2, "big") + sni)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _up(dst, dport, payload=b"", flags="PA", sport=40000, src=DEV_IP, ts=None):
    return _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=src, dst=dst)
                 / TCP(sport=sport, dport=dport, flags=flags) / payload, ts)


def _dns_q(name, dst=GW_IP):
    return _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst=dst)
                 / UDP(sport=5353, dport=53) / DNS(id=1, rd=1, qd=DNSQR(qname=name)))


# -- feeds ----------------------------------------------------------------------------

FEODO = """################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)
# DstIP
50.16.16.211
203.0.113.66
# END 2 entries
"""

HOSTS = """# hosts file
127.0.0.1\tlocalhost
0.0.0.0 bad.example.net
0.0.0.0\tgithub.com
http://evil.example.org/payload.exe
198.51.100.7:8080
not a host!!
  ; comment
plain.example.com
"""


def test_parse_feed_formats():
    ips, hosts = threats.parse_feed(FEODO)
    assert ips == {"50.16.16.211", "203.0.113.66"} and hosts == set()
    ips, hosts = threats.parse_feed(HOSTS)
    assert ips == {"198.51.100.7"}
    assert hosts == {"bad.example.net", "github.com", "evil.example.org", "plain.example.com"}
    assert threats.parse_feed("") == (set(), set())


def test_intel_load_allowlist_and_missing_dir(tmp_path):
    d = tmp_path / "threats"
    assert not threats.load(d)                      # no directory -> empty, no error
    d.mkdir()
    (d / "feodo.txt").write_text(FEODO)
    (d / "urlhaus.txt").write_text(HOSTS)
    intel = threats.load(d, allowlist=settings()["threat_allowlist"])
    assert intel.match_ip("50.16.16.211") == "feodo"
    assert intel.match_host("bad.example.net") == "urlhaus"
    assert intel.match_host("github.com") is None           # shared platform, allowlisted
    assert intel.match_host("sub.bad.example.net") is None  # exact host only
    assert intel.match_ip("8.8.8.8") is None


def test_update_writes_feeds_and_keeps_old_on_failure(tmp_path):
    d = tmp_path / "threats"

    def fetch(url):
        if "broken" in url:
            raise OSError("network down")
        return FEODO.encode()

    res = threats.update({"feodo": "https://x.example/feodo.txt"}, d, fetch=fetch)
    assert res["feodo"]["ok"] and res["feodo"]["ips"] == 2
    res = threats.update({"feodo": "https://broken.example/x", "plain": "http://insecure/x",
                          "../evil": "https://x.example/y"}, d, fetch=fetch)
    assert not res["feodo"]["ok"] and "network down" in res["feodo"]["error"]
    assert not res["plain"]["ok"] and not res["../evil"]["ok"]
    assert sorted(p.name for p in d.iterdir()) == ["feodo.txt"]
    assert threats.load(d).match_ip("203.0.113.66") == "feodo"


def test_settings_merge_and_default_feeds():
    s = settings({"watchdog": {"lan_scan_hosts": 5, "bogus": 1,
                               "threat_feeds": {"sslbl": "", "mine": "https://m.example/x"}}})
    assert s["lan_scan_hosts"] == 5 and "bogus" not in s
    assert "feodo" in s["threat_feeds"] and "sslbl" not in s["threat_feeds"]
    assert s["threat_feeds"]["mine"] == "https://m.example/x"
    assert all(u.startswith("https://") for u in settings()["threat_feeds"].values())


# -- threat analyzer -------------------------------------------------------------------

def _intel():
    intel = threats.ThreatIntel(allowlist=["github.com"])
    intel.add("feodo", {"203.0.113.66"}, set())
    intel.add("urlhaus", set(), {"bad.example.net", "github.com"})
    return intel


def test_threat_flow_dns_and_sni_alert_high_once():
    ctx = _ctx()
    a = ThreatIntelAnalyzer(_intel())
    a(_up("203.0.113.66", 443, flags="S"), ctx)
    a(_up("203.0.113.66", 443, flags="A"), ctx)              # same indicator: deduped
    a(_dns_q("bad.example.net"), ctx)
    a(_up("198.51.100.1", 443, _client_hello(b"bad.example.net")), ctx)   # deduped by host
    got = _alerts(ctx, "threat_intel")
    assert len(got) == 2 and {x["severity"] for x in got} == {"high"}
    assert "203.0.113.66" in got[0]["detail"] and "feodo" in got[0]["detail"]
    assert "bad.example.net" in got[1]["detail"] and "infected" in got[1]["detail"]


def test_threat_inbound_and_negatives():
    ctx = _ctx()
    a = ThreatIntelAnalyzer(_intel())
    a(_wire(Ether(src=GW_MAC, dst=OUR_MAC) / IP(src="203.0.113.66", dst=DEV_IP) / TCP()), ctx)
    assert _alerts(ctx, "threat_intel")[0]["ip"] == DEV_IP
    ctx = _ctx()
    a(_up("8.8.8.8", 443, _client_hello(b"good.example.com")), ctx)
    a(_dns_q("github.com"), ctx)
    a(_dns_q("www.bad.example.net"), ctx)
    assert _alerts(ctx) == []


def test_threat_analyzer_silent_without_feeds(tmp_path, monkeypatch):
    monkeypatch.setattr(threats, "threats_dir", lambda: tmp_path / "none")
    ctx = _ctx()
    a = ThreatIntelAnalyzer()
    a(_up("203.0.113.66", 443), ctx)
    assert a.intel is not None and not a.intel and _alerts(ctx) == []


def test_new_analyzers_registered_and_toggleable():
    names = {analyzers.analyzer_name(a) for a in analyzers.build()}
    assert names >= {"threat_intel", "dns_bypass", "insecure_protocols", "lan_scan"}
    off = analyzers.build(config={"features": {"lan_scan": False, "dns_bypass": False}})
    assert {"lan_scan", "dns_bypass"}.isdisjoint(analyzers.analyzer_name(a) for a in off)


def test_threat_alert_reaches_notify_sink(monkeypatch):
    sent = []
    monkeypatch.setattr(platform, "notify", lambda t, b: sent.append(b))
    monkeypatch.setattr(alerts, "ALERT_SINKS", [])
    alerts.enable_notify("high")
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP,
                           analyzers=[ThreatIntelAnalyzer(_intel()), DnsBypassAnalyzer()])
    proc(_dns_q("bad.example.net", dst="8.8.8.8"))     # threat (high) + dns_bypass (info)
    kinds = {a["kind"] for a in stats.snapshot()["alerts"]}
    assert kinds == {"threat_intel", "dns_bypass"}
    alerts.dispatch(stats.pop_new_alerts())
    assert len(sent) == 1 and "bad.example.net" in sent[0]     # info filtered out


# -- DNS bypass ------------------------------------------------------------------------

def test_dns_to_router_or_lan_resolver_is_fine():
    ctx = _ctx()
    a = DnsBypassAnalyzer()
    a(_dns_q("example.com"), ctx)
    a(_dns_q("example.com", dst="192.168.1.2"), ctx)      # a Pi-hole on the LAN
    a(_up("142.250.1.1", 443, _client_hello(b"www.google.com")), ctx)
    assert _alerts(ctx) == []


def test_dns_bypass_plain_dot_doh():
    ctx = _ctx()
    a = DnsBypassAnalyzer()
    a(_dns_q("example.com", dst="8.8.8.8"), ctx)
    a(_dns_q("example.org", dst="8.8.8.8"), ctx)           # deduped
    a(_up("9.9.9.9", 853, flags="S"), ctx)
    a(_up("104.16.248.249", 443, _client_hello(b"mozilla.cloudflare-dns.com")), ctx)
    got = _alerts(ctx, "dns_bypass")
    assert len(got) == 3 and {g["severity"] for g in got} == {"info"}
    assert "8.8.8.8" in got[0]["detail"]
    assert "DNS-over-TLS" in got[1]["detail"] and "can't see" in got[1]["detail"]
    assert "DNS-over-HTTPS" in got[2]["detail"]


def test_dns_bypass_doh_by_ip_and_allowlist():
    ctx = _ctx({"watchdog": {"allowed_resolvers": ["75.75.75.75"]}})
    a = DnsBypassAnalyzer()
    a(_dns_q("example.com", dst="75.75.75.75"), ctx)       # ISP resolver, allowed
    assert _alerts(ctx) == []
    a(_up("1.1.1.1", 443, flags="S"), ctx)
    assert "1.1.1.1" in _alerts(ctx, "dns_bypass")[0]["detail"]


# -- insecure protocols ------------------------------------------------------------------

def test_telnet_connection_warns():
    ctx = _ctx()
    a = InsecureProtocolAnalyzer()
    a(_up("203.0.113.9", 23, flags="S"), ctx)
    a(_up("203.0.113.9", 23, flags="S", sport=40001), ctx)
    got = _alerts(ctx, "insecure_protocol")
    assert len(got) == 1 and got[0]["severity"] == "warn" and "telnet" in got[0]["detail"]


def test_ftp_and_mail_logins_without_tls():
    ctx = _ctx()
    a = InsecureProtocolAnalyzer()
    a(_up("203.0.113.9", 21, b"USER bob\r\n"), ctx)
    a(_up("203.0.113.10", 143, b"a001 LOGIN bob hunter2\r\n", sport=40002), ctx)
    got = _alerts(ctx, "insecure_protocol")
    assert [g["detail"].split(" at ")[0] for g in got] == ["logged in to FTP",
                                                           "logged in to IMAP"]
    assert all("hunter2" not in g["detail"] and "bob" not in g["detail"] for g in got)


def test_mail_after_starttls_is_fine():
    ctx = _ctx()
    a = InsecureProtocolAnalyzer()
    a(_up("203.0.113.11", 587, b"EHLO me\r\n", sport=41000), ctx)
    a(_up("203.0.113.11", 587, b"STARTTLS\r\n", sport=41000), ctx)
    a(_up("203.0.113.11", 587, b"AUTH LOGIN\r\n", sport=41000), ctx)
    a(_up("203.0.113.12", 110, b"STLS\r\n", sport=41001), ctx)
    a(_up("203.0.113.12", 110, b"USER bob\r\n", sport=41001), ctx)
    a(_up("203.0.113.13", 993, b"a LOGIN x y\r\n"), ctx)   # IMAPS: not inspected
    assert _alerts(ctx) == []


def test_http_basic_auth_and_login_post():
    ctx = _ctx()
    a = InsecureProtocolAnalyzer()
    a(_up("203.0.113.20", 80, b"GET /cam/snapshot.jpg?x=1 HTTP/1.1\r\nHost: cam.example.com\r\n"
                              b"Authorization: Basic Ym9iOmh1bnRlcjI=\r\n\r\n"), ctx)
    a(_up("203.0.113.21", 80, b"POST /user/login?next=/ HTTP/1.1\r\nHost: shop.example.com\r\n"
                              b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                              b"user=bob&pass=hunter2", sport=40005), ctx)
    got = _alerts(ctx, "insecure_protocol")
    assert len(got) == 2
    assert "http://cam.example.com" in got[0]["detail"] and "Basic" in got[0]["detail"]
    assert "Ym9i" not in got[0]["detail"]
    assert "http://shop.example.com/user/login" in got[1]["detail"]
    assert "next=" not in got[1]["detail"] and "hunter2" not in got[1]["detail"]


def test_plain_http_browsing_is_fine():
    ctx = _ctx()
    a = InsecureProtocolAnalyzer()
    a(_up("203.0.113.20", 80, b"GET /index.html HTTP/1.1\r\nHost: a.example.com\r\n\r\n"), ctx)
    a(_up("203.0.113.20", 80, b"POST /api/telemetry HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
      ctx)
    a(_up("203.0.113.20", 443, b"\x16\x03\x01junk"), ctx)
    assert _alerts(ctx) == []


# -- scanning --------------------------------------------------------------------------

def _arp_who_has(target, ts, src=DEV_IP, mac=DEV_MAC):
    return _wire(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
                 / ARP(op=1, psrc=src, hwsrc=mac, pdst=target), ts)


def test_arp_sweep_detected():
    ctx = _ctx({"watchdog": {"lan_scan_hosts": 10}})
    a = ScanAnalyzer()
    for i in range(12):
        a(_arp_who_has(f"192.168.1.{100 + i}", 1000.0 + i), ctx)
    got = _alerts(ctx, "scan")
    assert len(got) == 1 and got[0]["severity"] == "warn" and "sweeping" in got[0]["detail"]
    assert got[0]["mac"] == DEV_MAC


def test_slow_or_router_arp_is_fine():
    ctx = _ctx({"watchdog": {"lan_scan_hosts": 10}})
    a = ScanAnalyzer()
    for i in range(30):                                    # one every 10s: never 10 in 60s
        a(_arp_who_has(f"192.168.1.{100 + i}", 1000.0 + 10 * i), ctx)
    for i in range(30):                                    # the router asking is normal
        a(_arp_who_has(f"192.168.1.{100 + i}", 2000.0 + i, src=GW_IP, mac=GW_MAC), ctx)
    assert _alerts(ctx) == []


def test_port_scan_and_worm_like_scan():
    ctx = _ctx({"watchdog": {"lan_scan_ports": 10, "internet_scan_hosts": 10}})
    a = ScanAnalyzer()
    for p in range(1, 13):
        a(_up("203.0.113.50", p, flags="S", ts=1000.0), ctx)
    for i in range(12):
        a(_up(f"198.51.{i}.9", 23, flags="S", ts=1000.0 + i), ctx)
    details = [g["detail"] for g in _alerts(ctx, "scan")]
    assert any("different ports on 203.0.113.50" in d for d in details)
    assert any("port 23 on 10 different internet hosts" in d for d in details)


def test_normal_browsing_is_not_a_scan():
    ctx = _ctx({"watchdog": {"internet_scan_hosts": 10, "lan_scan_hosts": 10}})
    a = ScanAnalyzer()
    for i in range(50):
        a(_up(f"198.51.{i}.9", 443, flags="S", ts=1000.0 + i / 10), ctx)   # web: excluded
        a(_up(f"198.51.{i}.9", 443, flags="A", ts=1000.0 + i / 10), ctx)
    for i in range(12):                                     # LAN SYNs, spread over 10 min
        a(_up(f"192.168.1.{50 + i}", 8009, flags="S", ts=1000.0 + 60 * i), ctx)
    assert _alerts(ctx) == []


def test_lan_host_scan_by_syn():
    ctx = _ctx({"watchdog": {"lan_scan_hosts": 10}})
    a = ScanAnalyzer()
    for i in range(10):
        a(_up(f"192.168.1.{50 + i}", 22, flags="S", ts=1000.0 + i), ctx)
    assert "scanning the LAN" in _alerts(ctx, "scan")[0]["detail"]
