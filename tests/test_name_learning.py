"""Passive name learning (mDNS, DHCP, SSDP, NetBIOS) and the JA4 fingerprint.

Packets are built in memory and round-tripped through bytes, as captured.
"""

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR, DNSRRSRV
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from whatsrunning import analyzers
from whatsrunning.analyzers.dhcp import DhcpAnalyzer
from whatsrunning.analyzers.ja4 import Ja4Analyzer, is_grease, ja4, ja4_from_record, parse_client_hello
from whatsrunning.analyzers.mdns import MdnsAnalyzer
from whatsrunning.analyzers.netbios import NetbiosAnalyzer, parse_nbns
from whatsrunning.analyzers.passive import clean_hostname, clean_label
from whatsrunning.analyzers.ssdp import SsdpAnalyzer
from whatsrunning.analyzers.tls import TlsSniAnalyzer
from whatsrunning.parse import PacketProcessor
from whatsrunning.stats import LiveStats

OUR_MAC, OUR_IP = "aa:aa:aa:aa:aa:aa", "192.168.1.5"
GW_MAC, GW_IP = "cc:cc:cc:cc:cc:cc", "192.168.1.1"
DEV_MAC, DEV_IP = "02:11:22:33:44:55", "192.168.1.30"


def _wire(pkt):
    return Ether(bytes(pkt))


def _proc(*analyzer_objs):
    stats = LiveStats()
    proc = PacketProcessor(stats, our_mac=OUR_MAC, our_ip=OUR_IP, gateway_ip=GW_IP,
                           gateway_mac=GW_MAC, analyzers=list(analyzer_objs))
    return stats, proc


def _facts(stats, ip):
    return stats.snapshot()["facts"].get(ip, {})


# -- sanitizers ----------------------------------------------------------------

def test_clean_label_strips_markup_and_escapes():
    assert clean_label("Dayton’s iPhone") == "Dayton’s iPhone"
    assert clean_label(b"<b>Evil</b>\x1b[31m TV\x00") == "bEvil/b[31m TV"
    assert clean_label("a‮b\tc\n d") == "ab c d"          # bidi override dropped
    assert clean_label("x" * 500, 64) == "x" * 64
    assert clean_label(b"\xff\xfe") is None                      # not UTF-8
    assert clean_label("\x1b\x07") is None
    assert clean_hostname(b"Daytons-iPhone") == "Daytons-iPhone"
    assert clean_hostname("bad host<script>") is None


# -- mDNS ------------------------------------------------------------------------

def _mdns(src_ip, src_mac, records):
    return _wire(Ether(src=src_mac, dst="01:00:5e:00:00:fb") / IP(src=src_ip, dst="224.0.0.251")
                 / UDP(sport=5353, dport=5353) / DNS(qr=1, aa=1, qd=[], an=records))


def test_mdns_learns_names_model_and_services():
    stats, proc = _proc(MdnsAnalyzer())
    proc(_mdns(DEV_IP, DEV_MAC, [
        DNSRR(rrname="_airplay._tcp.local.", type="PTR", rdata="Living Room._airplay._tcp.local."),
        DNSRRSRV(rrname="Living Room._airplay._tcp.local.", target="Living-Room.local.", port=7000),
        DNSRR(rrname="Living Room._airplay._tcp.local.", type="TXT",
              rdata=[b"deviceid=AA:BB", b"model=AppleTV11,1"]),
        DNSRR(rrname="Living-Room.local.", type="A", rdata=DEV_IP),
    ]))
    f = _facts(stats, DEV_IP)
    assert f["mdns_name"] == "Living Room"
    assert f["mdns_hostname"] == "Living-Room"
    assert f["mdns_model"] == "AppleTV11,1"
    assert f["mdns_services"] == "_airplay._tcp"
    assert stats.mac_for(DEV_IP) == DEV_MAC


def test_mdns_googlecast_friendly_name_wins_over_id_instance():
    stats, proc = _proc(MdnsAnalyzer())
    inst = "Chromecast-0123456789abcdef0123456789abcdef._googlecast._tcp.local."
    proc(_mdns(DEV_IP, DEV_MAC, [
        DNSRR(rrname="_googlecast._tcp.local.", type="PTR", rdata=inst),
        DNSRR(rrname=inst, type="TXT", rdata=[b"md=Chromecast", b"fn=Kitchen TV", b"ve=05"]),
    ]))
    f = _facts(stats, DEV_IP)
    assert f["mdns_name"] == "Kitchen TV" and f["mdns_model"] == "Chromecast"
    # a lower-priority name later doesn't replace the owner's friendly name
    proc(_mdns(DEV_IP, DEV_MAC, [
        DNSRR(rrname="_spotify-connect._tcp.local.", type="PTR",
              rdata="Something._spotify-connect._tcp.local."),
    ]))
    assert _facts(stats, DEV_IP)["mdns_name"] == "Kitchen TV"
    assert _facts(stats, DEV_IP)["mdns_services"] == "_googlecast._tcp,_spotify-connect._tcp"


def test_mdns_sleep_proxy_answers_are_attributed_to_the_sleeping_device():
    stats, proc = _proc(MdnsAnalyzer())
    proxy_ip, mac_ip = "192.168.1.2", "192.168.1.44"
    inst = "Dayton’s MacBook._smb._tcp.local.".encode()
    proc(_mdns(proxy_ip, "02:00:00:00:00:02", [
        DNSRRSRV(rrname=inst, target="Daytons-MacBook.local.", port=445),
        DNSRR(rrname="Daytons-MacBook.local.", type="A", rdata=mac_ip),
    ]))
    f = _facts(stats, mac_ip)
    assert f["mdns_name"] == "Dayton’s MacBook"
    assert f["mdns_hostname"] == "Daytons-MacBook"
    assert _facts(stats, proxy_ip) == {}
    assert stats.mac_for(mac_ip) is None          # the proxy's MAC isn't the Mac's


def test_mdns_hostile_names_are_sanitized_and_queries_ignored():
    stats, proc = _proc(MdnsAnalyzer())
    evil = b"<img src=x>\x1b[2J._airplay._tcp.local."
    proc(_mdns(DEV_IP, DEV_MAC, [DNSRR(rrname="_airplay._tcp.local.", type="PTR", rdata=evil)]))
    name = _facts(stats, DEV_IP)["mdns_name"]
    assert "<" not in name and "\x1b" not in name
    # questions (qr=0) teach nothing
    stats2, proc2 = _proc(MdnsAnalyzer())
    proc2(_wire(Ether(src=DEV_MAC) / IP(src=DEV_IP, dst="224.0.0.251") / UDP(sport=5353, dport=5353)
                / DNS(qr=0, an=[DNSRR(rrname="x.local.", type="A", rdata=DEV_IP)])))
    assert _facts(stats2, DEV_IP) == {}


# -- DHCP ------------------------------------------------------------------------

def _dhcp(op, mac, options, src="0.0.0.0", dst="255.255.255.255", **boot):
    sport, dport = (68, 67) if op == 1 else (67, 68)
    return _wire(Ether(src=mac if op == 1 else GW_MAC, dst="ff:ff:ff:ff:ff:ff")
                 / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
                 / BOOTP(op=op, chaddr=bytes.fromhex(mac.replace(":", "")), **boot)
                 / DHCP(options=options + ["end"]))


def test_dhcp_request_options_become_facts():
    stats, proc = _proc(DhcpAnalyzer())
    proc(_dhcp(1, DEV_MAC, [("message-type", 3), ("requested_addr", DEV_IP),
                            ("hostname", b"Daytons-iPhone"),
                            ("vendor_class_id", b"MSFT 5.0\x1b[0m"),
                            ("param_req_list", [1, 121, 3, 6, 15, 108, 114, 119, 252])]))
    f = _facts(stats, DEV_IP)
    assert f["dhcp_hostname"] == "Daytons-iPhone"
    assert f["dhcp_vendor_class"] == "MSFT 5.0[0m"
    assert f["dhcp_fingerprint"] == "1,121,3,6,15,108,114,119,252"
    assert stats.mac_for(DEV_IP) == DEV_MAC


def test_dhcp_discover_waits_for_the_ack():
    stats, proc = _proc(DhcpAnalyzer())
    proc(_dhcp(1, DEV_MAC, [("message-type", 1), ("hostname", b"roku-tv")]))
    assert stats.snapshot()["facts"] == {}
    proc(_dhcp(2, DEV_MAC, [("message-type", 5)], src=GW_IP, yiaddr=DEV_IP))
    assert _facts(stats, DEV_IP)["dhcp_hostname"] == "roku-tv"


# -- SSDP ------------------------------------------------------------------------

def _ssdp(text, src=DEV_IP, mac=DEV_MAC):
    return _wire(Ether(src=mac) / IP(src=src, dst="239.255.255.250") / UDP(sport=1900, dport=1900)
                 / Raw(text.replace("\n", "\r\n").encode("latin-1")))


def test_ssdp_server_and_device_type():
    stats, proc = _proc(SsdpAnalyzer())
    proc(_ssdp("NOTIFY * HTTP/1.1\nHOST: 239.255.255.250:1900\n"
               "LOCATION: http://192.168.1.30:8060/\nNTS: ssdp:alive\n"
               "NT: urn:schemas-upnp-org:device:MediaRenderer:1\n"
               "USN: uuid:roku::urn:schemas-upnp-org:device:MediaRenderer:1\n"
               "SERVER: Roku/9.4.0 UPnP/1.0 Roku/9.4.0\x1b]0;x\x07\n\n"))
    proc(_ssdp("NOTIFY * HTTP/1.1\nNTS: ssdp:alive\nNT: urn:dial-multiscreen-org:service:dial:1\n"
               "SERVER: Roku/9.4.0 UPnP/1.0 Roku/9.4.0\n\n"))
    f = _facts(stats, DEV_IP)
    assert f["ssdp_server"].startswith("Roku/9.4.0 UPnP/1.0") and "\x1b" not in f["ssdp_server"]
    assert f["ssdp_type"] == "MediaRenderer,dial"


def test_ssdp_ignores_searches_and_byebye():
    stats, proc = _proc(SsdpAnalyzer())
    proc(_ssdp("M-SEARCH * HTTP/1.1\nST: ssdp:all\nUSER-AGENT: x\n\n"))
    proc(_ssdp("NOTIFY * HTTP/1.1\nNTS: ssdp:byebye\nSERVER: Gone/1\n\n"))
    assert stats.snapshot()["facts"] == {}


# -- NetBIOS ---------------------------------------------------------------------

def _nb_name(name: str, suffix: int = 0x00) -> bytes:
    raw = name.upper().ljust(15).encode() + bytes([suffix])
    return b"\x20" + bytes(c for b in raw for c in (0x41 + (b >> 4), 0x41 + (b & 0xF))) + b"\x00"


def _nb_registration(name, ip, group=False, suffix=0x00):
    hdr = b"\x12\x34" + (0x2910).to_bytes(2, "big") + b"\x00\x01\x00\x00\x00\x00\x00\x01"
    q = _nb_name(name, suffix) + b"\x00\x20\x00\x01"
    rr = (b"\xc0\x0c\x00\x20\x00\x01" + (300000).to_bytes(4, "big") + b"\x00\x06"
          + (0x8000 if group else 0).to_bytes(2, "big") + bytes(int(x) for x in ip.split(".")))
    return hdr + q + rr


def test_netbios_registration_names_the_pc():
    data = _nb_registration("DESKTOP-4F2K9QX", DEV_IP)
    assert parse_nbns(data) == ("DESKTOP-4F2K9QX", DEV_IP)
    assert parse_nbns(_nb_registration("WORKGROUP", DEV_IP, group=True)) is None
    assert parse_nbns(_nb_registration("PC", DEV_IP, suffix=0x1d)) is None
    assert parse_nbns(data[:20]) is None
    stats, proc = _proc(NetbiosAnalyzer())
    proc(_wire(Ether(src=DEV_MAC) / IP(src=DEV_IP, dst="192.168.1.255")
               / UDP(sport=137, dport=137) / Raw(data)))
    assert _facts(stats, DEV_IP)["netbios_name"] == "DESKTOP-4F2K9QX"
    # a registration claiming someone else's address is ignored
    stats2, proc2 = _proc(NetbiosAnalyzer())
    proc2(_wire(Ether(src=DEV_MAC) / IP(src=DEV_IP, dst="192.168.1.255")
                / UDP(sport=137, dport=137) / Raw(_nb_registration("OTHER", "192.168.1.99"))))
    assert stats2.snapshot()["facts"] == {}


# -- JA4 -------------------------------------------------------------------------

def _ext(t, data=b""):
    return t.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _hello(sni="example.com", grease=True):
    # The cipher / extension / signature-algorithm sets of the JA4 spec's
    # Chrome example, shuffled, with GREASE values mixed in.
    ciphers = [0x1302, 0xc02c, 0x1301, 0x002f, 0xcca9, 0x0035, 0x009c, 0x1303, 0xc013,
               0x009d, 0xc014, 0xc02b, 0xc02f, 0xc030, 0xcca8]
    if grease:
        ciphers = [0x0a0a] + ciphers
    name = sni.encode()
    exts = [
        _ext(0x1a1a) if grease else b"",
        _ext(0x0000, (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name),
        _ext(0x0017), _ext(0xff01, b"\x00"), _ext(0x000a, b"\x00\x02\x00\x1d"), _ext(0x000b, b"\x01\x00"),
        _ext(0x0023), _ext(0x0010, b"\x00\x0c\x02h2\x08http/1.1"), _ext(0x0005, b"\x01\x00\x00\x00\x00"),
        _ext(0x000d, b"\x00\x10" + bytes.fromhex("04030804040105030805050108060601")),
        _ext(0x0012), _ext(0x0033, b"\x00\x00"),
        _ext(0x002d, b"\x01\x01"), _ext(0x002b, b"\x06\x2a\x2a\x03\x04\x03\x03"),
        _ext(0x001b, b"\x02\x00\x02"), _ext(0x4469, b"\x00\x03\x02h2"), _ext(0x0015, b"\x00" * 8),
    ]
    ext_bytes = b"".join(exts)
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + (2 * len(ciphers)).to_bytes(2, "big")
            + b"".join(c.to_bytes(2, "big") for c in ciphers) + b"\x01\x00"
            + len(ext_bytes).to_bytes(2, "big") + ext_bytes)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def test_ja4_matches_the_spec_example():
    # FoxIO's published example: t13d1516h2_8daaf6152771_e5627efa2ab1
    assert ja4_from_record(_hello()) == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert ja4_from_record(_hello(grease=False)) == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert is_grease(0xdada) and not is_grease(0x0a1a)


def test_ja4_edge_cases():
    h = parse_client_hello(_hello())
    no_ext = dict(h, extensions=[])
    assert ja4(no_ext) == "t12i1500" + "00_8daaf6152771_000000000000"
    assert parse_client_hello(b"\x16\x03\x01\x00\x05\x01") is None
    assert parse_client_hello(_hello()[:60]) is None
    assert ja4_from_record(b"") is None


def test_ja4_reuses_reassembled_hello_and_keeps_most_common():
    stats, proc = _proc(TlsSniAnalyzer(), Ja4Analyzer())
    rec = _hello()

    def seg(payload, sport):
        return _wire(Ether(src=DEV_MAC, dst=OUR_MAC) / IP(src=DEV_IP, dst="9.9.9.9")
                     / TCP(sport=sport, dport=443, flags="PA") / Raw(payload))

    proc(seg(rec[:100], 40001))             # split across two segments
    assert "ja4" not in _facts(stats, DEV_IP)
    proc(seg(rec[100:], 40001))
    assert _facts(stats, DEV_IP)["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert stats.snapshot()["sni"][DEV_IP] == {"example.com": 1}


def test_new_analyzers_are_registered_in_order():
    names = [analyzers.analyzer_name(a) for a in analyzers.DEFAULT_ANALYZERS]
    for n in ("ja4", "mdns", "dhcp", "ssdp", "netbios", "identity"):
        assert n in names
    assert names.index("ja4") == names.index("tls_sni") + 1
    assert names[-1] == "identity"
