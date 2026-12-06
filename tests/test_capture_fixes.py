"""Regression tests for capture correctness and environment handling.

No root or live network needed: packets are built in memory, sysctl is faked.
"""

import os
import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from whatsrunning import monitor, net, paths
from whatsrunning.parse import PacketProcessor
from whatsrunning.stats import LiveStats

OUR_MAC = "aa:aa:aa:aa:aa:aa"
OUR_IP = "192.168.1.5"
DEV_MAC = "bb:bb:bb:bb:bb:bb"
GW_MAC = "cc:cc:cc:cc:cc:cc"
DEV_IP = "192.168.1.21"


def _wire(pkt):
    """Serialize + re-parse, so the packet looks exactly like a captured one."""
    return Ether(bytes(pkt))


def _upload(src_mac, dst_mac):
    return _wire(Ether(src=src_mac, dst=dst_mac) / IP(src=DEV_IP, dst="8.8.8.8")
                 / UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")))


def test_forwarded_copy_is_not_double_counted():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    proc(_upload(DEV_MAC, OUR_MAC))      # device -> this Mac (spoofed router)
    proc(_upload(OUR_MAC, GW_MAC))       # this Mac's kernel forwards it on
    snap = stats.snapshot()
    assert snap["dns"][DEV_IP]["example.com"] == 1
    assert snap["packets"] == 1
    assert snap["bytes_up"][DEV_IP] == len(_upload(DEV_MAC, OUR_MAC))


def test_download_forwarded_copy_is_not_double_counted():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    pkt = lambda s, d: Ether(src=s, dst=d) / IP(src="1.2.3.4", dst=DEV_IP) / TCP(sport=443, dport=5555)
    proc(pkt(GW_MAC, OUR_MAC))           # router -> this Mac (spoofed device)
    proc(pkt(OUR_MAC, DEV_MAC))          # forwarded to the device
    assert stats.snapshot()["bytes_down"][DEV_IP] == len(pkt(GW_MAC, OUR_MAC))


def test_this_macs_own_traffic_is_ignored():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    proc(Ether(src=GW_MAC, dst=OUR_MAC) / IP(src="1.2.3.4", dst=OUR_IP) / TCP(sport=443, dport=6000))
    snap = stats.snapshot()
    assert OUR_IP not in snap["bytes_down"]
    assert snap["packets"] == 0


def test_hotspot_detection():
    assert net.looks_like_hotspot("172.20.10.1", "172.20.10.0/28")
    assert not net.looks_like_hotspot("192.168.1.1", "192.168.1.0/24")
    assert not net.looks_like_hotspot("172.20.10.1", "172.20.0.0/16")


def test_where_wording():
    base = dict(interface="en0", local_ip="10.0.0.5", gateway_ip="10.0.0.1",
                netmask_prefix=24, cidr="10.0.0.0/24", host_count=256)
    assert net.NetworkInfo(ssid=None, is_wifi=True, **base).where.startswith("Wi-Fi (macOS hides")
    assert net.NetworkInfo(ssid="Home", is_wifi=True, **base).where == 'Wi-Fi "Home"'
    assert net.NetworkInfo(ssid=None, **base).where == "a wired network"


def test_redirects_disabled_then_restored(monkeypatch):
    from whatsrunning import platform
    state = {"fwd": "0", "redir": "1"}
    monkeypatch.setattr(platform, "get_forwarding", lambda: state["fwd"])
    monkeypatch.setattr(platform, "get_redirects", lambda: state["redir"])

    def setter(k):
        def fake_set(v):
            state[k] = v
            return True
        return fake_set
    monkeypatch.setattr(platform, "set_forwarding", setter("fwd"))
    monkeypatch.setattr(platform, "set_redirects", setter("redir"))

    class FakeSniffer:
        def __init__(self, **_kw): pass
        def start(self): pass
        def stop(self): pass
    monkeypatch.setattr(monitor, "AsyncSniffer", FakeSniffer)
    monkeypatch.setattr(monitor, "sendp", lambda *a, **k: None)
    monkeypatch.setattr(monitor.time, "sleep", lambda *_: None)

    from whatsrunning.discover import Device
    m = monitor.Monitor("en0", "192.168.1.1", [Device(DEV_IP, DEV_MAC, "")], None,
                        our_mac=OUR_MAC, gateway_mac=GW_MAC, interval=0.01)
    m.start()
    assert state["fwd"] == "1"
    assert state["redir"] == "0"
    m.teardown()
    assert state["fwd"] == "0"
    assert state["redir"] == "1"


@pytest.mark.skipif(os.name == "nt", reason="sudo/pwd are POSIX-only")
def test_data_dir_uses_invoking_user_under_sudo(monkeypatch, tmp_path):
    import pwd
    me = pwd.getpwuid(__import__("os").getuid())
    monkeypatch.setattr(paths.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", str(me.pw_uid or 501))
    monkeypatch.setenv("SUDO_GID", str(me.pw_gid))

    class P:  # pwd stand-in so the test doesn't depend on a real uid 501
        pw_dir = str(tmp_path)
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: P)
    assert paths.data_dir() == tmp_path / ".whatsrunning"


@pytest.mark.skipif(os.name == "nt", reason="Windows uses %LOCALAPPDATA% (tested in test_portability)")
def test_data_dir_without_sudo(monkeypatch):
    monkeypatch.delenv("SUDO_UID", raising=False)
    from pathlib import Path
    assert paths.data_dir() == Path.home() / ".whatsrunning"


# -- second pass: hostile names, split hellos, shutdown, dashboard ----------

from whatsrunning.parse import clean_host, _extract_sni
from whatsrunning import discover, server
from tests.test_core import _client_hello


def test_clean_host_rejects_markup_and_escapes():
    assert clean_host(b"Example.COM.") == "example.com"
    assert clean_host("<img src=x onerror=alert(1)>") is None
    assert clean_host("evil\x1b[2Jname.com") is None
    assert clean_host(b"\xff\xfe.com") is None
    assert clean_host("a" * 300) is None


def test_hostile_dns_query_is_not_recorded():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    proc(_wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="8.8.8.8")
               / UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="<script>.com"))))
    assert stats.snapshot()["dns"] == {}


def _hello_segments(host: bytes, cut: int):
    hello = _client_hello(host)
    mk = lambda data: _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="1.1.1.1")
                            / TCP(sport=40000, dport=443, flags="PA") / data)
    return mk(hello[:cut]), mk(hello[cut:])


def test_sni_reassembled_across_segments():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    first, second = _hello_segments(b"split.example.com", cut=50)
    proc(first)
    assert stats.snapshot()["sni"] == {}       # not complete yet
    proc(second)
    assert stats.snapshot()["sni"][DEV_IP] == {"split.example.com": 1}


def test_truncated_hello_never_yields_half_a_name():
    hello = _client_hello(b"longname.example.com")
    assert _extract_sni(hello[:-5]) is None


def test_multicast_not_counted_as_internet():
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP)
    proc(_wire(Ether(src=DEV_MAC, dst="01:00:5e:7f:ff:fa") / IP(src=DEV_IP, dst="239.255.255.250")
               / UDP(sport=1900, dport=1900)))
    assert stats.snapshot()["bytes_up"] == {}


def test_scan_range_caps_large_subnets():
    assert discover.scan_range("192.168.1.0/24", "192.168.1.5") == "192.168.1.0/24"
    assert discover.scan_range("10.0.0.0/16", "10.0.37.9") == "10.0.36.0/22"


def test_restore_is_quick_with_many_devices(monkeypatch):
    sleeps = []
    monkeypatch.setattr(monitor, "sendp", lambda *a, **k: None)
    monkeypatch.setattr(monitor.time, "sleep", lambda s: sleeps.append(s))
    from whatsrunning.discover import Device
    targets = [Device(f"192.168.1.{i}", DEV_MAC, "") for i in range(2, 42)]
    m = monitor.Monitor("en0", "192.168.1.1", targets, None,
                        our_mac=OUR_MAC, gateway_mac=GW_MAC)
    m.teardown()
    assert sum(sleeps) < 1.5          # was 0.8s per device (32s for 40)


def test_redirect_loop_survives_send_errors(monkeypatch):
    calls = []

    def flaky(*_a, **_k):
        calls.append(1)
        raise OSError("wifi blip")
    monkeypatch.setattr(monitor, "sendp", flaky)
    from whatsrunning.discover import Device
    m = monitor.Monitor("en0", "192.168.1.1", [Device(DEV_IP, DEV_MAC, "")], None,
                        our_mac=OUR_MAC, gateway_mac=GW_MAC, interval=0)
    orig_wait = m._stop.wait
    m._stop.wait = lambda t: (m._stop.set() if len(calls) >= 2 else None, orig_wait(0))[1]
    m._redirect_loop()                # must return normally, not raise
    assert len(calls) >= 2


def _get(port, host_header):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", "/api/stats", headers={"Host": host_header})
    r = c.getresponse()
    return r.status


def test_dashboard_rejects_foreign_host_header():
    import threading
    srv = server.make_server(lambda: {"devices": {}}, "127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert _get(port, f"127.0.0.1:{port}") == 200
        assert _get(port, f"evil.example.com:{port}") == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_dashboard_escapes_untrusted_strings():
    # The dashboard builds the page from DOM nodes: API strings only ever
    # become text nodes / textContent, never markup (see test_dashboard_ui.py).
    html = server._dashboard_html().decode()
    assert "innerHTML" not in html and "insertAdjacentHTML" not in html
    assert "textContent" in html and "createTextNode" in html
