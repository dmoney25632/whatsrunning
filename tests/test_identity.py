"""Device identification, display names, and the OUI vendor database."""

import io
import json
import re

import pytest

from whatsrunning import identity, vendors, webdata
from whatsrunning.analyzers.base import CaptureContext
from whatsrunning.analyzers.identify import IdentityAnalyzer
from whatsrunning.stats import LiveStats

APPLE = "d0:03:8e:00:00:01"       # in the built-in table as "Apple"


@pytest.fixture(autouse=True)
def _no_user_oui_db(tmp_path):
    vendors.reset_oui(tmp_path / "absent-oui.csv")    # never read the real ~/.whatsrunning
    yield
    vendors.reset_oui()


# -- the rule table --------------------------------------------------------------

def test_fingerprint_rules_are_valid():
    raw = identity._load_raw()
    ids = set()
    for r in raw["rules"]:
        assert r["id"] not in ids, r["id"]
        ids.add(r["id"])
        assert r["field"] in identity._FIELDS, r
        re.compile(r["match"])
        assert 0 < r["weight"] <= 1, r
        assert r.get("kind") or r.get("os") or r.get("model"), r
        assert not r.get("kind") or r["kind"] in raw["kinds"], r
    assert len(identity.load_rules()) == len(raw["rules"])


# -- identify --------------------------------------------------------------------

def test_iphone_from_mdns_model():
    who = identity.identify({"mac": APPLE}, {"mdns_model": "iPhone14,2"})
    assert (who["kind"], who["os"], who["model"]) == ("phone", "iOS", "iPhone")
    assert who["confidence"] >= 0.9 and "model-iphone" in who["basis"]


def test_macbook_vague_apple_hint_reinforces_macos():
    who = identity.identify({"mac": APPLE}, {"mdns_model": "MacBookPro18,3",
                                             "dhcp_fingerprint": "1,121,3,6,15,108,114,119,252"})
    assert who["os"] == "macOS" and who["kind"] == "laptop" and who["model"] == "MacBook Pro"
    only_vague = identity.identify({}, {"dhcp_fingerprint": "1,121,3,6,15,119,252,95,44,46"})
    assert only_vague["os"] == "iOS or macOS" and only_vague["os_confidence"] < 0.8


def test_roku_windows_and_printer():
    roku = identity.identify({"vendor": "Roku"}, {"ssdp_server": "Roku/9.4.0 UPnP/1.0"})
    assert (roku["kind"], roku["os"]) == ("tv", "Roku OS") and roku["confidence"] >= 0.9
    pc = identity.identify({}, {"dhcp_vendor_class": "MSFT 5.0",
                                "netbios_name": "DESKTOP-4F2K9QX"})
    assert (pc["kind"], pc["os"]) == ("computer", "Windows")
    printer = identity.identify({}, {"mdns_services": "_ipp._tcp,_uscan._tcp",
                                     "mdns_model": "HP LaserJet MFP M234sdw"})
    assert printer["kind"] == "printer" and printer["model"] == "HP LaserJet MFP M234sdw"


def test_unknown_and_conflicting_evidence_is_not_overclaimed():
    who = identity.identify({"mac": "00:00:5e:00:53:01"}, {})
    assert who["kind"] is None and who["os"] is None and who["confidence"] == 0.0
    weak = identity.identify({"vendor": "Hewlett Packard"}, {})
    assert weak["kind"] == "printer" and weak["confidence"] < 0.5
    torn = identity.identify({}, {"ssdp_server": "Linux UPnP/1.0 Sonos/70.3",
                                  "hostname": "Living Room TV"})
    assert torn["kind"] == "speaker"
    assert torn["kind_confidence"] < identity.identify(
        {}, {"ssdp_server": "Linux UPnP/1.0 Sonos/70.3"})["kind_confidence"]


def test_gateway_role_is_a_router():
    assert identity.identify({}, {"role": "gateway"})["kind"] == "router"


# -- display names ---------------------------------------------------------------

def test_display_name_priority():
    dev = {"mac": APPLE, "vendor": "Apple", "hostname": "daytons-iphone.lan", "user_label": "Mine"}
    facts = {"mdns_name": "Dayton’s iPhone", "dhcp_hostname": "Daytons-iPhone",
             "mdns_hostname": "Daytons-iPhone-2", "netbios_name": "IPHONE"}
    order = ["Mine", "Dayton’s iPhone", "Daytons-iPhone", "Daytons-iPhone-2", "IPHONE",
             "daytons-iphone.lan"]
    for expected in order:
        assert identity.display_name(dev, facts) == expected
        if dev.get("user_label"):
            dev["user_label"] = ""
        else:
            for k in ("mdns_name", "dhcp_hostname", "mdns_hostname", "netbios_name"):
                if facts.pop(k, None):
                    break
            else:
                dev["hostname"] = ""
    assert identity.display_name({"mac": APPLE, "vendor": "Apple"},
                                 {"mdns_model": "iPhone14,2"}) == "iPhone (Apple)"
    assert identity.display_name({"vendor": "Sonos"}, {}) == "Speaker (Sonos)"
    assert identity.display_name({"vendor": "Hewlett Packard"}, {}) == "Hewlett Packard"
    assert identity.display_name({"mac": "00:00:5e:00:53:01"}, {}) == "00:00:5e:00:53:01"
    # a live snapshot's "name" is the reverse-DNS name
    assert identity.display_name({"name": "nas.lan", "vendor": "x"}, {}) == "nas.lan"


def test_payload_and_alerts_use_display_name_and_identity():
    stats = LiveStats()
    stats.set_fact("192.168.1.30", "mdns_model", "AppleTV11,1", "mdns", mac=APPLE)
    stats.set_fact("192.168.1.30", "mdns_name", "Living Room", "mdns")
    stats.record_flow("192.168.1.30", "9.9.9.9", 443, "tcp", up=10, down=20)
    payload = webdata.build_payload(stats.snapshot())
    dev = payload["devices"][0]
    assert dev["name"] == "Living Room"
    assert (dev["kind"], dev["os"], dev["model"]) == ("tv", "tvOS", "Apple TV")
    assert stats.alerts[0]["name"] == "Living Room"        # new_device alert
    stats.set_label(APPLE, label="Den TV")
    assert webdata.build_payload(stats.snapshot())["devices"][0]["name"] == "Den TV"


def test_identity_analyzer_stores_facts_periodically():
    stats = LiveStats()
    ctx = CaptureContext(stats, gateway_ip="192.168.1.1", gateway_mac="cc:cc:cc:cc:cc:cc")
    t = [100.0]
    an = IdentityAnalyzer(interval=10, clock=lambda: t[0])
    stats.set_fact("192.168.1.30", "ssdp_server", "Roku/9.4.0 UPnP/1.0", "ssdp")
    an(None, ctx)
    facts = stats.snapshot()["facts"]
    assert facts["192.168.1.30"]["kind"] == "tv" and facts["192.168.1.30"]["os"] == "Roku OS"
    assert facts["192.168.1.1"]["kind"] == "router"
    stats.set_fact("192.168.1.31", "mdns_model", "iPhone14,2", "mdns")
    an(None, ctx)                                  # too soon: nothing new
    assert "kind" not in stats.snapshot()["facts"]["192.168.1.31"]
    t[0] += 11
    an(None, ctx)
    assert stats.snapshot()["facts"]["192.168.1.31"]["kind"] == "phone"


# -- OUI database ----------------------------------------------------------------

def _oui_csv(rows):
    lines = ["Registry,Assignment,Organization Name,Organization Address"]
    lines += [f'MA-L,{a},"{n}",Somewhere' for a, n in rows]
    return "\n".join(lines) + "\n"


def test_oui_csv_lookup_and_fallbacks(tmp_path):
    p = tmp_path / "oui.csv"
    p.write_text(_oui_csv([("001122", "Acme Widgets, Inc."), ("D0038E", "Apple, Inc."),
                           ("334455", "Evil\x1b[31m<b>Corp Co.,Ltd")]))
    vendors.reset_oui(p)
    assert vendors.lookup("00:11:22:33:44:55") == "Acme Widgets"
    assert vendors.lookup("D0:03:8E:00:00:00") == "Apple"          # built-in still wins
    evil = vendors.lookup("33:44:55:00:00:00")
    assert "\x1b" not in evil and "<" not in evil and evil.startswith("Evil")
    assert vendors.lookup("02:11:22:33:44:55") == "randomized MAC (phone privacy)"
    assert vendors.lookup("00:00:5e:00:53:01") == ""
    assert vendors.short_name("Samsung Electronics Co.,Ltd") == "Samsung Electronics"


def test_oui_update_validates_before_replacing(tmp_path):
    dest = tmp_path / "oui.csv"
    good = _oui_csv([(f"{i:06X}", f"Maker {i} Inc.") for i in range(1200)]).encode()

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

    path, n = vendors.update_oui(dest, opener=lambda req, timeout: Resp(good))
    assert path == dest and n == 1200
    vendors.reset_oui(dest)
    assert vendors.lookup("00:00:05:00:00:00") == "Maker 5"
    with pytest.raises(RuntimeError):
        vendors.update_oui(dest, opener=lambda req, timeout: Resp(b"<html>captive portal</html>"))
    assert dest.read_bytes() == good                        # the old file is kept
    assert not (tmp_path / "oui.csv.part").exists()


def test_fingerprints_json_is_packaged():
    from importlib.resources import files
    assert json.loads(files("whatsrunning").joinpath("data/fingerprints.json").read_text())["rules"]
