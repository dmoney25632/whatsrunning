"""Tests for the capture-coverage features: IPv6 redirection + attribution,
QUIC/HTTP3 SNI, mid-session device following, and opt-in pcap recording.

No root or live network: packets are built in memory and serialized with
Ether(bytes(pkt)) so they look captured; sendp/sysctls/writers are faked.
"""

import os

import pytest
import stat

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from whatsrunning import monitor6
from whatsrunning.analyzers.newdev import NewDeviceAnalyzer
from whatsrunning.analyzers.quic import QuicSniAnalyzer
from whatsrunning.discover import Device
from whatsrunning.parse import PacketProcessor
from whatsrunning.pcap import PcapRecorder, _split_devices
from whatsrunning.stats import LiveStats

OUR_MAC = "aa:aa:aa:aa:aa:aa"
OUR_IP = "192.168.1.5"
DEV_MAC = "bb:bb:bb:bb:bb:bb"
GW_MAC = "cc:cc:cc:cc:cc:cc"
DEV_IP = "192.168.1.21"
DEV_V6 = "2601:1::21"
REMOTE_V6 = "2607:f8b0::100"
GW_V6 = "fe80::1"


def _wire(pkt):
    return Ether(bytes(pkt))


def _proc(stats=None, **kw):
    stats = stats or LiveStats()
    kw.setdefault("our_mac", OUR_MAC)
    kw.setdefault("our_ip", OUR_IP)
    kw.setdefault("gateway_mac", GW_MAC)
    return PacketProcessor(stats, **kw), stats


def _known_device(stats):
    """Teach LiveStats the device's IPv4<->MAC mapping (as discovery would)."""
    stats.set_devices([Device(DEV_IP, DEV_MAC, "Acme")])


# =========================================================================
# IPv6 attribution
# =========================================================================

def _v6_up(l4):
    return _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IPv6(src=DEV_V6, dst=REMOTE_V6) / l4)


def _v6_down(l4):
    return _wire(Ether(src=GW_MAC, dst=OUR_MAC) / IPv6(src=REMOTE_V6, dst=DEV_V6) / l4)


def test_ipv6_flow_recorded_under_device_ipv4():
    proc, stats = _proc()
    _known_device(stats)
    proc(_v6_up(TCP(sport=5000, dport=443)))
    snap = stats.snapshot()
    assert DEV_IP in snap["bytes_up"] and snap["bytes_up"][DEV_IP] > 0
    assert DEV_V6 not in snap["bytes_up"]             # one device, one (IPv4) row
    assert any(rip == REMOTE_V6 for rip, _p, _pr in snap["flows"][DEV_IP])


def test_ipv6_download_attributed_after_upload_learned():
    proc, stats = _proc()
    _known_device(stats)
    proc(_v6_up(TCP(sport=5000, dport=443)))           # learns DEV_V6 -> DEV_MAC
    proc(_v6_down(TCP(sport=443, dport=5000)))
    assert stats.snapshot()["bytes_down"][DEV_IP] > 0


def test_ipv6_dns_recorded_under_device_ipv4():
    proc, stats = _proc()
    _known_device(stats)
    proc(_v6_up(UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))))
    assert stats.snapshot()["dns"][DEV_IP] == {"example.com": 1}


def test_ipv6_sni_recorded_under_device_ipv4():
    from tests.test_core import _client_hello
    hello = _client_hello(b"v6.example.com")
    proc, stats = _proc()
    _known_device(stats)
    proc(_v6_up(TCP(sport=5000, dport=443, flags="PA") / hello))
    assert stats.snapshot()["sni"][DEV_IP] == {"v6.example.com": 1}


def test_ipv6_link_local_chatter_not_counted_as_internet():
    proc, stats = _proc()
    _known_device(stats)
    # Device talking to a multicast address (e.g. mDNS) — not internet traffic.
    pkt = _wire(Ether(src=DEV_MAC, dst="33:33:00:00:00:fb")
                / IPv6(src=DEV_V6, dst="ff02::fb") / UDP(sport=5353, dport=5353))
    proc(pkt)
    assert stats.snapshot()["bytes_up"] == {}


def test_ipv6_does_not_disturb_ipv4():
    # A pure IPv4 flow must be recorded exactly as before (IPv6 analyzer skips it).
    proc, stats = _proc()
    pkt = _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="8.8.8.8")
                / UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")))
    proc(pkt)
    assert stats.snapshot()["dns"][DEV_IP] == {"example.com": 1}


def test_ipv6_unknown_mac_keeps_single_row_by_mac():
    # Device seen only on IPv6 (no IPv4 discovered): keyed by its v6 address but
    # bound to its MAC so storage still merges it into one row.
    proc, stats = _proc()
    proc(_v6_up(TCP(sport=5000, dport=443)))
    assert stats.ip_to_mac().get(DEV_V6) == DEV_MAC


# =========================================================================
# QUIC / HTTP3 SNI  (RFC 9001 Appendix A vector)
# =========================================================================

# The keys RFC 9001 Appendix A derives from DCID 0x8394c8f03e515708.
_RFC_DCID = bytes.fromhex("8394c8f03e515708")
_RFC_KEY = "1f369613dd76d5467730efcbe3b1a22d"
_RFC_IV = "fa044b2f42a3fd3b46fb255c"
_RFC_HP = "9f50449e04a0e810283a1e9933adedd2"


def _encode_varint(v: int) -> bytes:
    if v < 64:
        return bytes([v])
    if v < 16384:
        return (v | 0x4000).to_bytes(2, "big")
    return (v | 0x80000000).to_bytes(4, "big")


def _build_quic_initial(host: bytes, dcid: bytes = _RFC_DCID) -> bytes:
    """A protected QUIC v1 Initial carrying a ClientHello with `host` as SNI.

    Encryption is done here with the `cryptography` primitives directly (and
    the Appendix A keys from quic.py), independent of quic.py's *decrypt* path,
    so the decryptor is tested against ciphertext it did not produce.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from tests.test_core import _client_hello
    hs = _client_hello(host)[5:]                    # strip the TLS record header
    crypto = b"\x06" + _encode_varint(0) + _encode_varint(len(hs)) + hs
    plaintext = crypto + b"\x00" * 300              # PADDING frames
    key, iv, hp = QuicSniAnalyzer._initial_keys(0x00000001, dcid)

    pn = 2
    pn_bytes = pn.to_bytes(4, "big")
    header = bytearray(b"\xc3" + (1).to_bytes(4, "big") + bytes([len(dcid)]) + dcid + b"\x00")
    header += _encode_varint(0)                     # token length
    length = 4 + len(plaintext) + 16                # pn + ciphertext + GCM tag
    header += _encode_varint(length)
    pn_offset = len(header)
    header += pn_bytes

    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    ct = AESGCM(key).encrypt(nonce, plaintext, bytes(header))

    sample = ct[0:16]                               # at pn_offset+4 == start of ct (pn_len==4)
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    out = bytearray(header) + ct
    out[0] ^= mask[0] & 0x0F
    for i in range(4):
        out[pn_offset + i] ^= mask[1 + i]
    return bytes(out)


def test_quic_key_derivation_matches_rfc9001():
    key, iv, hp = QuicSniAnalyzer._initial_keys(0x00000001, _RFC_DCID)
    assert key.hex() == _RFC_KEY
    assert iv.hex() == _RFC_IV
    assert hp.hex() == _RFC_HP


def test_quic_initial_sni_extracted():
    q = QuicSniAnalyzer()
    assert q.enabled, "cryptography should be importable in tests"
    name = q._sni_from_datagram(_build_quic_initial(b"example.com"))
    assert name == "example.com"


def test_quic_sni_recorded_through_processor():
    proc, stats = _proc()
    datagram = _build_quic_initial(b"quic.example.com")
    pkt = _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="1.2.3.4")
                / UDP(sport=50000, dport=443) / datagram)
    proc(pkt)
    assert stats.snapshot()["sni"][DEV_IP] == {"quic.example.com": 1}


def test_quic_disabled_without_cryptography(monkeypatch):
    monkeypatch.setattr("whatsrunning.analyzers.quic._HAVE_CRYPTO", False)
    q = QuicSniAnalyzer()
    assert q.enabled is False
    proc, stats = _proc(analyzers=[q])
    pkt = _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="1.2.3.4")
                / UDP(sport=50000, dport=443) / _build_quic_initial(b"example.com"))
    proc(pkt)                                        # must not raise
    assert stats.snapshot()["sni"] == {}


def test_quic_non_initial_udp443_ignored():
    q = QuicSniAnalyzer()
    # Random short-header-looking UDP payload: no long-header bit -> ignored.
    assert q._sni_from_datagram(b"\x40just some app data") is None


# =========================================================================
# Devices that join mid-session
# =========================================================================

def _wire_arp(mac, ip):
    return _wire(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
                 / ARP(op=1, hwsrc=mac, psrc=ip, pdst="192.168.1.1"))


def test_new_device_from_arp_reported_once():
    seen = []
    proc, stats = _proc(analyzers=[NewDeviceAnalyzer()],
                        on_new_device=lambda ip, mac: seen.append((ip, mac)))
    newmac, newip = "de:ad:be:ef:00:01", "192.168.1.99"
    proc(_wire_arp(newmac, newip))
    proc(_wire_arp(newmac, newip))                   # same device again
    assert seen == [(newip, newmac)]


def test_new_device_skips_router_and_self_and_known():
    seen = []
    stats = LiveStats()
    _known_device(stats)                             # DEV_MAC already known
    proc, _ = _proc(stats=stats, analyzers=[NewDeviceAnalyzer()],
                    on_new_device=lambda ip, mac: seen.append((ip, mac)))
    proc(_wire_arp(GW_MAC, "192.168.1.1"))           # router
    proc(_wire_arp(OUR_MAC, OUR_IP))                 # this machine
    proc(_wire_arp(DEV_MAC, DEV_IP))                 # already a target
    assert seen == []


def test_new_device_disabled_without_callback():
    proc, stats = _proc(analyzers=[NewDeviceAnalyzer()])   # on_new_device=None
    proc(_wire_arp("de:ad:be:ef:00:02", "192.168.1.98"))   # must be a no-op
    assert stats.snapshot()["devices"] == {}


def test_monitor_add_target_is_idempotent_and_followed():
    from whatsrunning import monitor
    sent = []
    import whatsrunning.monitor as m
    m.sendp = lambda *a, **k: sent.append(1)         # don't touch the network
    mon = monitor.Monitor("en0", "192.168.1.1", [Device(DEV_IP, DEV_MAC, "")], None,
                           our_mac=OUR_MAC, gateway_mac=GW_MAC)
    assert mon.add_target(Device("192.168.1.99", "de:ad:be:ef:00:03", "")) is True
    assert mon.add_target(Device("192.168.1.99", "de:ad:be:ef:00:03", "")) is False
    assert len(mon._targets_snapshot()) == 2


def test_followed_device_raises_new_device_alert_once():
    # Wiring the callback to the Monitor + learn_mac means the existing
    # record_flow machinery raises new_device exactly once when it sends.
    from whatsrunning import monitor
    monitor.sendp = lambda *a, **k: None
    mon = monitor.Monitor("en0", "192.168.1.1", [], None,
                          our_mac=OUR_MAC, gateway_mac=GW_MAC)
    stats = LiveStats()

    def follow(ip, mac):
        if mon.add_target(Device(ip, mac, "")):
            stats.learn_mac(ip, mac)
    proc, _ = _proc(stats=stats, analyzers=[NewDeviceAnalyzer()], on_new_device=follow)
    newmac, newip = "de:ad:be:ef:00:04", "192.168.1.97"
    proc(_wire_arp(newmac, newip))
    # Now the device sends internet traffic (via the real flow analyzer).
    flow = _wire(Ether(src=newmac, dst=OUR_MAC) / IP(src=newip, dst="8.8.8.8")
                 / TCP(sport=4000, dport=443))
    proc2 = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP, gateway_mac=GW_MAC)
    proc2(flow)
    alerts = [a for a in stats.snapshot()["alerts"] if a["kind"] == "new_device"]
    assert len(alerts) == 1 and alerts[0]["ip"] == newip


# =========================================================================
# Opt-in pcap recording
# =========================================================================

class _FakeWriter:
    def __init__(self):
        self.written = []

    def write(self, pkt):
        self.written.append(pkt)

    def close(self):
        pass


def _eth(src, dst, ip="192.168.1.21"):
    return _wire(Ether(src=src, dst=dst) / IP(src=ip, dst="8.8.8.8") / UDP())


def test_pcap_records_only_selected_devices():
    fw = _FakeWriter()
    rec = PcapRecorder("x.pcap", 500 * 1024 * 1024, devices=[DEV_MAC], writer=fw)
    rec.start()
    rec.tap(_eth(DEV_MAC, OUR_MAC))                  # matches
    rec.tap(_eth("99:99:99:99:99:99", OUR_MAC, ip="192.168.1.50"))  # does not
    rec.close()
    assert rec.packets == 1


def test_pcap_records_all_when_no_filter():
    fw = _FakeWriter()
    rec = PcapRecorder("x.pcap", 500 * 1024 * 1024, writer=fw)
    rec.start()
    rec.tap(_eth(DEV_MAC, OUR_MAC))
    rec.tap(_eth("99:99:99:99:99:99", GW_MAC, ip="10.0.0.9"))
    rec.close()
    assert rec.packets == 2


def test_pcap_size_limit_stops_and_warns_once():
    warnings = []
    fw = _FakeWriter()
    rec = PcapRecorder("x.pcap", 200, warn=warnings.append, writer=fw)  # ~3 packets
    rec.start()
    for _ in range(50):
        rec.tap(_eth(DEV_MAC, OUR_MAC))
    rec.close()
    assert rec.stopped is True
    assert len(warnings) == 1 and "limit" in warnings[0]
    assert 0 < rec.packets < 50


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes; Windows uses ACLs")
def test_pcap_file_created_0600(tmp_path):
    path = tmp_path / "cap.pcap"
    rec = PcapRecorder(path, 500 * 1024 * 1024)      # real PcapWriter
    rec.start()
    rec.tap(_eth(DEV_MAC, OUR_MAC))
    rec.close()
    assert path.exists()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_pcap_give_back_called_under_sudo(tmp_path):
    calls = []
    path = tmp_path / "cap.pcap"
    rec = PcapRecorder(path, 500 * 1024 * 1024, give_back=calls.append)
    rec.start()
    rec.close()
    assert calls and calls[0] == path                # chown attempted on create + close


def test_split_devices_separates_macs_from_ips():
    macs, ips = _split_devices(["bb:bb:bb:bb:bb:bb", "192.168.1.9", "2601:1::9"])
    assert macs == {"bb:bb:bb:bb:bb:bb"}
    assert ips == {"192.168.1.9", "2601:1::9"}


# =========================================================================
# IPv6 Neighbor-Discovery redirection (Monitor6)
# =========================================================================

def _fake_v6_platform(monkeypatch, state):
    monkeypatch.setattr(monitor6.platform, "get_forwarding6", lambda: state["fwd6"])
    monkeypatch.setattr(monitor6.platform, "get_redirects6", lambda: state["redir6"])

    def set_fwd(v):
        state["fwd6"] = v
        return True

    def set_redir(v):
        state["redir6"] = v
        return True
    monkeypatch.setattr(monitor6.platform, "set_forwarding6", set_fwd)
    monkeypatch.setattr(monitor6.platform, "set_redirects6", set_redir)


def test_monitor6_noop_without_ipv6(monkeypatch):
    state = {"fwd6": "0", "redir6": "1"}
    _fake_v6_platform(monkeypatch, state)
    sent = []
    monkeypatch.setattr(monitor6, "sendp", lambda *a, **k: sent.append(1))
    m = monitor6.Monitor6("en0", None, {DEV_MAC}, our_mac=OUR_MAC, gateway_mac=GW_MAC)
    assert m.enabled is False
    m.start()
    m.teardown()
    assert state == {"fwd6": "0", "redir6": "1"}     # nothing touched
    assert sent == []


def test_monitor6_enables_forwarding_and_advertises_then_restores(monkeypatch):
    state = {"fwd6": "0", "redir6": "1"}
    _fake_v6_platform(monkeypatch, state)
    sent = []
    monkeypatch.setattr(monitor6, "sendp", lambda pkt, **k: sent.append(pkt))
    monkeypatch.setattr(monitor6.time, "sleep", lambda *_: None)
    neighbors = [(DEV_V6, DEV_MAC), ("2601:1::22", "77:77:77:77:77:77")]
    m = monitor6.Monitor6("en0", GW_V6, {DEV_MAC}, our_mac=OUR_MAC, gateway_mac=GW_MAC,
                          interval=0.01, neighbors_fn=lambda _i: neighbors)

    # Run one loop pass synchronously instead of spawning the thread.
    m._prev_forwarding6 = monitor6.platform.get_forwarding6()
    monitor6.platform.set_forwarding6("1")
    assert state["fwd6"] == "1"
    m._refresh_neighbors()
    assert set(m._seen) == {DEV_V6}                  # non-target neighbor filtered out
    before = len(sent)
    for dev6, dev_mac in dict(m._seen).items():
        m._na(dev_mac, m.gateway6, dev6, m.gateway6, m.our_mac, router=True)
        m._na(m.gateway_mac, dev6, m.gateway6, dev6, m.our_mac, router=False)
    assert len(sent) - before == 2                   # one NA each way

    m.teardown()
    assert state["fwd6"] == "0" and state["redir6"] == "1"


def test_monitor6_full_start_teardown_cycle(monkeypatch):
    state = {"fwd6": "0", "redir6": "1"}
    _fake_v6_platform(monkeypatch, state)
    monkeypatch.setattr(monitor6, "sendp", lambda *a, **k: None)
    monkeypatch.setattr(monitor6.time, "sleep", lambda *_: None)
    m = monitor6.Monitor6("en0", GW_V6, {DEV_MAC}, our_mac=OUR_MAC, gateway_mac=GW_MAC,
                          interval=0.01, neighbors_fn=lambda _i: [(DEV_V6, DEV_MAC)])
    m.start()
    assert m.enabled and state["fwd6"] == "1"
    m.teardown()
    assert state["fwd6"] == "0"
