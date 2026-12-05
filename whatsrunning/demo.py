"""A realistic, entirely synthetic dataset for `whatsrunning ui --demo`.

generate(path, seed, now) writes a fresh SQLite store at `path` (never the
user's data directory) with two homes, a dozen devices of different kinds,
two weeks of per-minute traffic with daily rhythms (so the weekly digest
has a previous week to compare with), the last 7 days of the connection
feed (the default retention), apps,
companies, countries, identity clues and alerts of every severity. It goes
through the public Store API (persist_delta, set_device_label, sessions), so
the dashboard reads it exactly as it would read a real monitoring history.

Everything is made up: MAC addresses are locally invented, remote addresses
come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), and the same seed + now always produce the same data.
"""

from __future__ import annotations

import random
import time
from collections import Counter, defaultdict
from pathlib import Path

from . import identity
from .store import Store

DEFAULT_SEED = 7

# -- the homes ---------------------------------------------------------------------

HOME = "a0:00:5e:de:00:01"
CABIN = "a0:00:5e:de:00:02"

NETWORKS = [
    {"id": HOME, "label": "Home (demo)", "gateway_ip": "192.168.1.1"},
    {"id": CABIN, "label": "Lake cabin (demo)", "gateway_ip": "10.0.0.1"},
]

# Apps: (stream hosts carrying the bytes, lookup hosts seen at the start)
APPS = {
    "Netflix": (["ipv4-c112.lax.nflxvideo.net", "ipv4-c087.sjc.nflxvideo.net"], ["www.netflix.com"]),
    "YouTube": (["rr3---sn-a5mekn7z.googlevideo.com", "rr1---sn-a5msen7l.googlevideo.com"],
                ["www.youtube.com", "i.ytimg.com"]),
    "Disney+": (["vod-akc-na.dssedge.com"], ["disneyplus.com"]),
    "Roblox": (["c3.rbxcdn.com"], ["roblox.com"]),
    "TikTok": (["v16m.tiktokcdn.com"], ["www.tiktok.com", "tiktokv.com"]),
    "Instagram": (["scontent.cdninstagram.com"], ["instagram.com", "graph.instagram.com"]),
    "Spotify": (["audio-ak.spotifycdn.com"], ["spclient.wg.spotify.com"]),
    "WhatsApp": (["web.whatsapp.com"], ["web.whatsapp.com"]),
    "Snapchat": (["snapchat.com"], ["snapchat.com"]),
    "Discord": (["gateway.discord.gg"], ["discord.com"]),
    "Zoom": (["zoom.us"], ["zoom.us"]),
    "Microsoft Teams": (["teams.microsoft.com"], ["teams.microsoft.com", "login.microsoftonline.com"]),
    "Xbox Live": (["xboxlive.com"], ["xboxlive.com"]),
    "Fortnite / Epic Games": (["fortnite.com"], ["epicgames.com"]),
    "Prime Video": (["primevideo.com"], ["primevideo.com"]),
    "Hulu": (["hulu.com"], ["hulu.com"]),
}

# Each device: identity clues (facts), owner notes, a daily rhythm of app
# sessions, background hosts (telemetry, ads, tracking) and countries.
#   sessions: list of (hours, chance per hour, (min, max) minutes, MB/min down,
#             upload share, {app: weight}, weekend-only/weekday-only or None)
DEVICES = [
    {"net": HOME, "mac": "f4:7b:09:3c:41:20", "ip": "192.168.1.21", "vendor": "Samsung Electronics",
     "facts": {"mdns_name": "Living Room TV", "ssdp_server": "Samsung/Tizen-6.5 UPnP/1.0 SHP, UPnP",
               "mdns_model": "QN65Q80B"},
     "sessions": [((18, 23), 0.7, (40, 150), 28.0, 0.01, {"Netflix": 5, "YouTube": 3, "Disney+": 2}, None),
                  ((9, 13), 0.25, (30, 90), 22.0, 0.01, {"YouTube": 3, "Netflix": 1}, "weekend")],
     "background": ["samsungacr.com", "log-config.samsungacr.com", "ads.samsungads.com", "time.samsungcloudsolution.com"],
     "trackers": ["samsungacr.com", "log-config.samsungacr.com"],
     "countries": [("US", 0), ("KR", 0)]},
    {"net": HOME, "mac": "a4:83:e7:51:9e:02", "ip": "192.168.1.34", "vendor": "Apple, Inc.",
     "facts": {"mdns_name": "Maya's iPad", "mdns_model": "iPad13,1", "dhcp_fingerprint": "1,121,3,6,15,119,252"},
     "group": "Kids",
     "sessions": [((15, 20), 0.6, (20, 75), 6.0, 0.05, {"YouTube": 4, "Roblox": 4, "TikTok": 2}, None),
                  ((9, 12), 0.4, (20, 90), 6.0, 0.05, {"Roblox": 3, "YouTube": 2}, "weekend")],
     "background": ["app-measurement.com", "doubleclick.net", "mesu.apple.com", "time.apple.com"],
     "trackers": ["app-measurement.com", "doubleclick.net"],
     "countries": [("US", 0), ("IE", 0)]},
    {"net": HOME, "mac": "3c:22:fb:10:aa:03", "ip": "192.168.1.40", "vendor": "Apple, Inc.",
     "facts": {"mdns_name": "Alex's iPhone", "mdns_model": "iPhone15,2", "dhcp_fingerprint": "1,121,3,6,15,119,252"},
     "trusted": True,
     "sessions": [((7, 9), 0.6, (10, 30), 2.5, 0.12, {"Instagram": 3, "Spotify": 3, "WhatsApp": 2}, None),
                  ((12, 13), 0.5, (10, 25), 2.5, 0.12, {"Instagram": 2, "WhatsApp": 2}, None),
                  ((19, 23), 0.5, (15, 45), 3.0, 0.10, {"Instagram": 3, "YouTube": 2, "WhatsApp": 1}, None)],
     "background": ["gsp-ssl.ls.apple.com", "icloud.com", "graph.facebook.com", "time.apple.com"],
     "trackers": ["graph.facebook.com"],
     "countries": [("US", 0)]},
    {"net": HOME, "mac": "6a:1f:c3:77:20:04", "ip": "192.168.1.52", "vendor": "",
     "facts": {"dhcp_hostname": "Galaxy-S23", "dhcp_vendor_class": "android-dhcp-14"},
     "group": "Kids",
     "sessions": [((16, 23), 0.65, (15, 60), 3.5, 0.15, {"TikTok": 5, "Snapchat": 3, "Discord": 2}, None),
                  ((0, 2), 0.35, (15, 45), 3.0, 0.15, {"TikTok": 3, "Discord": 2}, None)],
     "background": ["app-measurement.com", "crashlytics.com", "connectivitycheck.gstatic.com",
                    "api.amplitude.com", "pubads.g.doubleclick.net"],
     "trackers": ["app-measurement.com", "api.amplitude.com", "pubads.g.doubleclick.net"],
     "countries": [("US", 0), ("SG", 2)]},
    {"net": HOME, "mac": "8c:8d:28:4e:05:05", "ip": "192.168.1.60", "vendor": "Intel Corporate",
     "facts": {"dhcp_hostname": "LAPTOP-7QK2M9ZX", "dhcp_vendor_class": "MSFT 5.0",
               "netbios_name": "LAPTOP-7QK2M9ZX"},
     "label": "Work laptop", "group": "Work", "trusted": True,
     "sessions": [((9, 17), 0.75, (25, 60), 4.0, 0.35, {"Microsoft Teams": 4, "Zoom": 2}, "weekday")],
     "background": ["settings-win.data.microsoft.com", "windowsupdate.com", "outlook.office365.com",
                    "slack.com", "github.com"],
     "trackers": ["settings-win.data.microsoft.com"],
     "countries": [("US", 0), ("NL", 0), ("IE", 4)]},
    {"net": HOME, "mac": "f0:18:98:2a:61:06", "ip": "192.168.1.61", "vendor": "Apple, Inc.",
     "facts": {"mdns_name": "Sam's MacBook Air", "mdns_model": "MacBookAir10,1",
               "mdns_services": "_companion-link._tcp,_rdlink._tcp"},
     "sessions": [((20, 23), 0.55, (30, 120), 9.0, 0.06, {"YouTube": 3, "Spotify": 2, "Hulu": 1}, None),
                  ((10, 16), 0.3, (20, 60), 5.0, 0.08, {"Spotify": 2, "YouTube": 1}, "weekend")],
     "background": ["icloud.com", "mesu.apple.com", "api.mixpanel.com", "time.apple.com"],
     "trackers": ["api.mixpanel.com"],
     "countries": [("US", 0)]},
    {"net": HOME, "mac": "2c:aa:8e:90:13:07", "ip": "192.168.1.70", "vendor": "Wyze Labs",
     "facts": {"dhcp_hostname": "nursery-cam", "dhcp_vendor_class": "udhcp 1.31.1"},
     "label": "Nursery camera", "group": "Smart home",
     "always": (0.9, 1.4, 0.92),      # (MB/min low, high, upload share): streams all day
     "background": ["api.wyzecam.com", "fw.wyze.com", "iot.us-west-2.amazonaws.com"],
     "trackers": ["api.wyzecam.com"],
     "countries": [("US", 0), ("CN", 1.5)]},
    {"net": HOME, "mac": "48:a6:b8:21:4c:08", "ip": "192.168.1.80", "vendor": "Sonos, Inc.",
     "facts": {"mdns_name": "Kitchen", "mdns_model": "Era", "ssdp_server": "Linux UPnP/1.0 Sonos/79.1",
               "mdns_services": "_sonos._tcp,_spotify-connect._tcp"},
     "sessions": [((7, 9), 0.6, (20, 60), 1.2, 0.01, {"Spotify": 1}, None),
                  ((17, 20), 0.5, (30, 90), 1.2, 0.01, {"Spotify": 1}, None)],
     "background": ["sonos.com", "pool.ntp.org"],
     "trackers": [],
     "countries": [("US", 0)]},
    {"net": HOME, "mac": "7c:ed:8d:55:a1:09", "ip": "192.168.1.90", "vendor": "Microsoft Corporation",
     "facts": {"dhcp_vendor_class": "XBOX 1.0", "dhcp_hostname": "XboxOne"},
     "group": "Kids",
     "sessions": [((16, 21), 0.45, (40, 120), 7.0, 0.08, {"Fortnite / Epic Games": 3, "Roblox": 2, "Xbox Live": 2}, None),
                  ((10, 14), 0.5, (45, 150), 7.0, 0.08, {"Fortnite / Epic Games": 3, "Xbox Live": 1}, "weekend")],
     "background": ["xboxlive.com", "settings-win.data.microsoft.com", "windowsupdate.com"],
     "trackers": ["settings-win.data.microsoft.com"],
     "countries": [("US", 0), ("DE", 3)]},
    {"net": HOME, "mac": "c4:5b:be:0e:7f:10", "ip": "192.168.1.95", "vendor": "Espressif Inc.",
     "facts": {"dhcp_hostname": "tasmota-plug-3", "open_ports": "[23, 80]"},
     "label": "Space heater plug", "group": "Smart home",
     "background": ["a1.tuyaus.com", "mqtt.tuya.com", "pool.ntp.org"],
     "trackers": [],
     "chatty": True,
     "countries": [("US", 0), ("CN", 0)]},
    {"net": HOME, "mac": "5e:31:92:04:b7:11", "ip": "192.168.1.120", "vendor": "",
     "facts": {"dhcp_hostname": "Pixel-8", "dhcp_vendor_class": "android-dhcp-14"},
     "joins_days_ago": 2.2,
     "sessions": [((17, 22), 0.4, (10, 40), 3.0, 0.12, {"YouTube": 2, "Instagram": 2}, None)],
     "background": ["connectivitycheck.gstatic.com", "app-measurement.com"],
     "trackers": ["app-measurement.com"],
     "countries": [("US", 0)]},
    # -- the cabin: only used at the weekend
    {"net": CABIN, "mac": "b0:a7:37:3e:20:21", "ip": "10.0.0.12", "vendor": "Roku, Inc.",
     "facts": {"ssdp_server": "Roku/12.5.0 UPnP/1.0 Roku/12.5.0", "dhcp_hostname": "Roku-Ultra"},
     "sessions": [((19, 23), 0.8, (60, 150), 18.0, 0.01, {"Prime Video": 3, "Netflix": 2, "Hulu": 1}, "weekend"),
                  ((9, 12), 0.4, (30, 90), 15.0, 0.01, {"Netflix": 1, "YouTube": 1}, "weekend")],
     "background": ["scribe.logs.roku.com", "api.roku.com", "ads.roku.com"],
     "trackers": ["scribe.logs.roku.com", "ads.roku.com"],
     "weekend_only": True,
     "countries": [("US", 0)]},
    {"net": CABIN, "mac": "44:65:0d:8a:31:22", "ip": "10.0.0.15", "vendor": "Amazon Technologies Inc.",
     "facts": {"dhcp_hostname": "amazon-4f1a9b2c", "mdns_services": "_amzn-alexa._tcp"},
     "label": "Kitchen Echo",
     "sessions": [((8, 10), 0.5, (10, 40), 0.8, 0.05, {"Spotify": 1}, "weekend")],
     "background": ["avs-alexa-na.amazon.com", "device-metrics-us.amazon.com", "aax.amazon-adsystem.com"],
     "trackers": ["device-metrics-us.amazon.com", "aax.amazon-adsystem.com"],
     "weekend_only": True,
     "countries": [("US", 0)]},
    {"net": CABIN, "mac": "d8:1f:12:6c:09:23", "ip": "10.0.0.30", "vendor": "Tuya Smart Inc.",
     "facts": {"dhcp_hostname": "esp_3c9a1f"},
     "label": "Porch light plug",
     "background": ["a1.tuyaus.com", "mqtt.tuya.com"],
     "trackers": [],
     "chatty": True,
     "weekend_only": True,
     "countries": [("US", 0), ("CN", 0)]},
]

# (hours ago, device mac, kind, severity, detail)
ALERTS = [
    (2.2 * 24, "5e:31:92:04:b7:11", "new_device", "warn", "joined the network"),
    (36, "2c:aa:8e:90:13:07", "new_country", "warn", "CN"),
    (2 * 24, "6a:1f:c3:77:20:04", "new_country", "warn", "SG"),
    (5, "c4:5b:be:0e:7f:10", "threat_intel", "high",
     "contacted 198.51.100.66 (listed by Feodo Tracker) — addresses on this list are used "
     "to control infected devices; a smart plug talking to one may be compromised"),
    (6 * 24, "c4:5b:be:0e:7f:10", "exposed_service", "high",
     "This device accepts telnet connections on port 23 — telnet sends passwords in plain "
     "text and is a favorite way in for botnets"),
    (6 * 24, "c4:5b:be:0e:7f:10", "insecure_protocol", "warn",
     "logged in to 198.51.100.40 with telnet — the password crossed the network unencrypted"),
    (6 * 24 - 1, "7c:ed:8d:55:a1:09", "upnp_mapping", "warn",
     "router forwards internet port 3074/UDP to 192.168.1.90:3074 ('Xbox') — a hole from the "
     "internet straight into your home; remove it in the router's UPnP settings if you don't need it"),
    (30, "2c:aa:8e:90:13:07", "upload_spike", "warn",
     "uploaded 2.1 GB in the last 10 minutes, about 9x its usual peak of 240 MB — unexpected big "
     "uploads can mean a camera streaming out, a cloud backup, or data leaving the house"),
    (26, "6a:1f:c3:77:20:04", "unusual_hours", "warn",
     "is busy at {when}, an hour it is almost never active in 13 days of history — activity at "
     "odd hours can mean someone else is using it or it was compromised"),
    (3 * 24, "f4:7b:09:3c:41:20", "dns_bypass", "info",
     "uses encrypted DNS (DNS-over-HTTPS via dns.google) — private, but whatsrunning sees fewer "
     "site names and router DNS filtering is bypassed"),
    (4 * 24, "8c:8d:28:4e:05:05", "new_company", "info",
     "contacted GitHub (Microsoft) for the first time (github.com) — new for this trusted device; "
     "usually an app update or new feature, worth a look if unexpected"),
    (20, "3c:22:fb:10:aa:03", "new_company", "info",
     "contacted Amplitude for the first time (api.amplitude.com) — new for this trusted device; "
     "usually an app update or new feature, worth a look if unexpected"),
    (40, "d8:1f:12:6c:09:23", "new_country", "warn", "CN"),
]


def _remote_ip(host: str, cache: dict) -> str:
    if host not in cache:
        n = len(cache)
        net = ("203.0.113", "198.51.100", "192.0.2")[n // 250 % 3]
        cache[host] = f"{net}.{n % 250 + 2}"
    return cache[host]


def _in_hours(hour: int, span) -> bool:
    lo, hi = span
    return lo <= hour <= hi


def _day_ok(rule, wday: int) -> bool:
    weekend = wday >= 5
    return rule is None or (rule == "weekend" and weekend) or (rule == "weekday" and not weekend)


class _Sim:
    """Collects one network's synthetic activity, then writes it hour by hour."""

    def __init__(self):
        self.buckets: dict = defaultdict(lambda: [0, 0])     # (ip, minute) -> [up, down]
        self.events: list = []
        self.flows: dict = defaultdict(lambda: [0, 0])       # (hour, ip, rip) -> [up, down]
        self.active_hours: set = set()                       # (hour, ip)

    def traffic(self, ip, minute, up, down, rip):
        b = self.buckets[(ip, minute)]
        b[0] += int(up)
        b[1] += int(down)
        f = self.flows[(minute // 60, ip, rip)]
        f[0] += int(up)
        f[1] += int(down)
        self.active_hours.add((minute // 60, ip))

    def event(self, ts, ip, mac, kind, host, rip, port=443, proto="tcp", nbytes=None):
        self.events.append({"ts": ts, "ip": ip, "mac": mac, "kind": kind, "host": host,
                            "remote_ip": rip, "remote_port": port, "proto": proto,
                            "bytes": nbytes, "detail": None})
        self.active_hours.add((int(ts // 3600), ip))


def _simulate(dev: dict, sim: _Sim, rng: random.Random, start: int, end: int,
              ips: dict) -> None:
    ip, mac = dev["ip"], dev["mac"]
    joined = end - dev.get("joins_days_ago", 99) * 86400
    first_minute = max(start // 60, int(joined // 60))
    last_minute = end // 60
    weekend_only = dev.get("weekend_only")

    def day_allowed(ts):
        return not weekend_only or time.localtime(ts).tm_wday >= 5 or \
            (time.localtime(ts).tm_wday == 4 and time.localtime(ts).tm_hour >= 17)

    # continuous streams (camera)
    if dev.get("always"):
        lo, hi, up_share = dev["always"]
        rip = _remote_ip(dev["background"][-1], ips)
        for minute in range(first_minute, last_minute):
            mb = rng.uniform(lo, hi)
            spike = 9 if (end - 31 * 3600) // 60 <= minute < (end - 31 * 3600) // 60 + 10 else 1
            total = mb * 1024 * 1024 * spike
            sim.traffic(ip, minute, total * up_share, total * (1 - up_share), rip)

    # app sessions
    hour0 = first_minute // 60
    busy_until = 0
    for hour in range(hour0, last_minute // 60 + 1):
        ts = hour * 3600
        if not day_allowed(ts):
            continue
        lt = time.localtime(ts)
        for span, chance, (lmin, lmax), mbpm, up_share, apps, rule in dev.get("sessions", []):
            if not _in_hours(lt.tm_hour, span) or not _day_ok(rule, lt.tm_wday):
                continue
            if rng.random() > chance:
                continue
            m0 = hour * 60 + rng.randrange(0, 50)
            if m0 < busy_until or m0 < first_minute:
                continue
            length = rng.randint(lmin, lmax)
            app = rng.choices(list(apps), weights=list(apps.values()))[0]
            streams, lookups = APPS[app]
            stream = rng.choice(streams)
            rip = _remote_ip(stream, ips)
            for i, h in enumerate(lookups):
                sim.event(m0 * 60 + i, ip, mac, "dns", h, None, 53, "udp")
            sim.event(m0 * 60 + 2, ip, mac, "tls", stream, rip)
            total = 0
            for minute in range(m0, min(m0 + length, last_minute)):
                down = mbpm * 1024 * 1024 * rng.uniform(0.55, 1.25)
                up = down * up_share * rng.uniform(0.7, 1.3)
                sim.traffic(ip, minute, up, down, rip)
                total += up + down
                if (minute - m0) % rng.choice((4, 5, 6, 7)) == 0 and minute > m0:
                    s2 = rng.choice(streams)
                    sim.event(minute * 60 + rng.randrange(60), ip, mac, "tls", s2,
                              _remote_ip(s2, ips))
                if dev.get("trackers") and rng.random() < 0.08:
                    t = rng.choice(dev["trackers"])
                    sim.event(minute * 60 + rng.randrange(60), ip, mac, "tls", t,
                              _remote_ip(t, ips))
            sim.event(m0 * 60 + 3, ip, mac, "connect", stream, rip, nbytes=int(total))
            busy_until = m0 + length

    # background chatter: telemetry, updates, time, trackers
    chatty = dev.get("chatty")
    for hour in range(hour0, last_minute // 60 + 1):
        ts = hour * 3600
        if not day_allowed(ts):
            continue
        n = rng.randint(2, 5) if chatty else (1 if rng.random() < 0.55 else 0)
        for _ in range(n):
            host = rng.choice(dev["background"])
            minute = hour * 60 + rng.randrange(60)
            if minute < first_minute or minute >= last_minute:
                continue
            rip = _remote_ip(host, ips)
            kb = rng.uniform(3, 40) if chatty else rng.uniform(8, 300)
            sim.traffic(ip, minute, kb * 1024 * 0.6, kb * 1024 * 0.4, rip)
            sim.event(minute * 60 + rng.randrange(60), ip, mac, "dns", host, None, 53, "udp")
            sim.event(minute * 60 + rng.randrange(60), ip, mac, "tls", host, rip)


def generate(path, seed: int = DEFAULT_SEED, now: float | None = None, days: int = 14,
             feed_days: float = 7) -> dict:
    """Write the demo dataset to a NEW SQLite file at `path`. Returns a summary.

    Refuses to touch an existing file, so it can never write into real data.
    """
    path = Path(path)
    if path.exists():
        raise FileExistsError(f"{path} already exists; the demo only writes to a fresh file")
    rng = random.Random(seed)
    end = int(now if now is not None else time.time())
    start = (end // 3600) * 3600 - days * 86400
    store = Store(path)
    summary = {"path": str(path), "seed": seed, "networks": [], "devices": 0,
               "events": 0, "minutes": 0, "alerts": 0}
    try:
        for net in NETWORKS:
            nid = net["id"]
            store.touch_network(nid, net["gateway_ip"], label=net["label"], ts=start)
            devs = [d for d in DEVICES if d["net"] == nid]
            sim = _Sim()
            ips: dict = {}
            for d in devs:
                _simulate(d, sim, rng, start, end, ips)
            summary["networks"].append(nid)
            summary["devices"] += len(devs)
            _persist(store, nid, devs, sim, ips, start, end)
            summary["events"] += len(sim.events)
            summary["minutes"] += len(sim.buckets)
        n_alerts = 0
        for hours_ago, mac, kind, sev, detail in ALERTS:
            dev = next(d for d in DEVICES if d["mac"] == mac)
            ts = end - hours_ago * 3600
            if "{when}" in detail:           # an odd hour: the last 2-3am at least a day back
                while time.localtime(ts).tm_hour != 2:
                    ts -= 3600
                detail = detail.replace("{when}", time.strftime("%a %H:00", time.localtime(ts)))
            store.persist_delta({"ts": ts, "alerts": [{
                "ts": ts, "kind": kind, "ip": dev["ip"], "mac": mac, "severity": sev,
                "name": _name(dev), "detail": detail}]}, network_id=dev["net"])
            n_alerts += 1
        summary["alerts"] = n_alerts
        for d in DEVICES:
            if any(k in d for k in ("label", "group", "trusted")):
                store.set_device_label(d["net"], d["mac"], label=d.get("label"),
                                       grp=d.get("group"), trusted=d.get("trusted"))
        store.prune_events(feed_days, now=end)
        store.touch_network(HOME, ts=end)
        store.touch_network(CABIN, ts=end - 86400)
        store.commit()
    finally:
        store.close()
    return summary


def _name(dev: dict) -> str:
    return dev.get("label") or identity.display_name(
        {"mac": dev["mac"], "vendor": dev["vendor"], "ip": dev["ip"]}, dev["facts"])


def _persist(store: Store, nid: str, devs: list, sim: _Sim, ips: dict,
             start: int, end: int) -> None:
    """Write the simulation as hourly deltas, oldest first (like a real session)."""
    by_ip = {d["ip"]: d for d in devs}
    ev_by_hour: dict = defaultdict(list)
    for e in sim.events:
        if start <= e["ts"] < end:
            ev_by_hour[int(e["ts"] // 3600)].append(e)
    bk_by_hour: dict = defaultdict(dict)
    for (ip, minute), v in sim.buckets.items():
        bk_by_hour[minute // 60][(ip, minute)] = v
    fl_by_hour: dict = defaultdict(lambda: defaultdict(dict))
    for (hour, ip, rip), v in sim.flows.items():
        fl_by_hour[hour][ip][(rip, 443, "tcp")] = list(v)
    hours = sorted({h for h, _ in sim.active_hours})
    seen_facts: set = set()
    countries_done: set = set()
    session = None
    last_hour = None
    for hour in hours:
        ts = min(hour * 3600 + 3599, end)
        if session is None or (last_hour is not None and hour - last_hour > 3):
            if session is not None:
                store.end_session(session, last_hour * 3600 + 3599)
            session = store.start_session(nid, hour * 3600)
        last_hour = hour
        events = sorted(ev_by_hour.get(hour, []), key=lambda e: e["ts"])
        active = {ip for h, ip in sim.active_hours if h == hour}
        sni: dict = defaultdict(Counter)
        dns: dict = defaultdict(Counter)
        for e in events:
            if e["kind"] == "tls":
                sni[e["ip"]][e["host"]] += 1
            elif e["kind"] == "dns":
                dns[e["ip"]][e["host"]] += 1
        facts = []
        countries: dict = {}
        for ip in active:
            d = by_ip[ip]
            if ip not in seen_facts:
                seen_facts.add(ip)
                for k, v in d["facts"].items():
                    facts.append({"ip": ip, "mac": d["mac"], "key": k, "value": v,
                                  "source": "demo", "ts": ts})
            for code, days_ago in d.get("countries", []):
                if (ip, code) in countries_done:
                    continue
                if ts >= end - days_ago * 86400 or days_ago == 0:
                    countries_done.add((ip, code))
                    countries.setdefault(ip, []).append(code)
        buckets = bk_by_hour.get(hour, {})
        packets = sum(u + dn for u, dn in buckets.values()) // 1200
        delta = {
            "ts": ts,
            "packets": int(packets),
            "devices": {ip: {"mac": by_ip[ip]["mac"], "vendor": by_ip[ip]["vendor"], "name": ""}
                        for ip in active},
            "last_seen": {ip: ts for ip in active},
            "sni": {ip: dict(c) for ip, c in sni.items()},
            "dns": {ip: dict(c) for ip, c in dns.items()},
            "flows": {ip: dict(v) for ip, v in fl_by_hour.get(hour, {}).items()},
            "device_countries": countries,
            "events": events,
            "facts": facts,
            "buckets": buckets,
            "dns_answers": {rip: [host, ts] for host, rip in ips.items()} if hour == hours[0] else {},
        }
        store.persist_delta(delta, network_id=nid, session_id=session,
                            ip_to_mac={ip: d["mac"] for ip, d in by_ip.items()})
    if session is not None:
        store.end_session(session, min(last_hour * 3600 + 3599, end))
