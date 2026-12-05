# whatsrunning

See what every device on **your own** home network is talking to — from your
laptop, with no router changes and no extra hardware.

It inventories the devices on the network, then (with your explicit
confirmation) observes their traffic in passing and shows you, per device:
which sites and domains they reach, how much data goes up and down, to where,
and when.

## What you can and can't see

Almost all traffic today is HTTPS-encrypted, so whatsrunning reports
**metadata, not contents**:

- ✅ every device (IP, MAC, maker)
- ✅ DNS lookups
- ✅ the site name in HTTPS connections (the TLS SNI field, sent unencrypted)
- ✅ bytes up / down, timing, and which remote host
- ❌ page contents, messages, passwords — these stay encrypted and unread

## Use it only on a network you own

whatsrunning works by telling the devices on your network to route their
traffic through your Mac on the way to the router (ARP-based redirection),
while forwarding keeps everything online. That is a normal way to monitor a
network **you own and administer**. Do not point it at networks you don't
control — on many networks that is against the rules or the law.

It is built to leave the network as it found it: forwarding stays on for the
whole session so nothing drops, and on exit it restores every device's view of
the router.

## Install

The easiest way is **npm** — no Python packaging to deal with:

```bash
npx whatsrunning detect
```

On first run the launcher sets itself up (see
[Run it with npm / npx](#run-it-with-npm--npx) below). You still need
**Python 3.9+** on your PATH and **macOS/Linux**.

Or install the Python engine straight from a checkout with
[pipx](https://pipx.pypa.io) (puts `whatsrunning` on your PATH so
`sudo whatsrunning` works):

```bash
pipx install .
```

Or in a virtual environment for development:

```bash
python3 -m venv .venv
./.venv/bin/pip install -e .
```

## Run it from this checkout (quickest on your own Mac)

```bash
python3 -m venv .venv && ./.venv/bin/pip install -e .   # once
./.venv/bin/whatsrunning detect                          # check you're on home Wi-Fi
sudo ./.venv/bin/whatsrunning spoof --ui                 # monitor + live dashboard
```

Then open <http://127.0.0.1:7777>. Join your **home Wi-Fi** first: `detect`
warns you if the Mac is on a phone's Personal Hotspot, where there are no home
devices to see. Files land in your own `~/.whatsrunning/` and stay owned by
you, even though `spoof` runs under sudo.

## Use

```bash
# 1. See the network you're on (read-only, no root)
whatsrunning detect

# 2. Inventory the devices on it
sudo whatsrunning discover

# 3. Monitor the network (shows the network and asks you to confirm by typing
#    the router's IP, lists the devices, then opens a LIVE view in the terminal)
sudo whatsrunning spoof

# 4. Reprint the summary any time
whatsrunning report

# One-time: download the free GeoIP database for country info + alerts
whatsrunning geoip-update

# Web dashboard for stored data (no root) — then open http://127.0.0.1:7777
whatsrunning ui

# ...or watch it live in the browser while monitoring
sudo whatsrunning spoof --ui

# Look up what any domain is (no root, uses the knowledge base)
whatsrunning classify nflxvideo.net scribe.logs.roku.com samsungacr.com

# List the networks (homes) you've monitored
whatsrunning networks

# List devices with what they are (kind, OS, maker); name / group / trust them
whatsrunning devices
whatsrunning devices rename 192.168.1.21 "Living Room TV"   # MAC or current IP
whatsrunning devices group aa:bb:cc:dd:ee:ff Kids
whatsrunning devices trust aa:bb:cc:dd:ee:ff                # or: untrust

# One-time: download the full IEEE list of device makers (MAC prefixes)
whatsrunning oui-update
```

### The live view

While `spoof` runs, the terminal refreshes once a second with devices sorted by
traffic. Press **Ctrl-C** to stop — it restores the network, saves the session,
and prints the full report. The live view looks like this:

```
whatsrunning  ·  live  ·  3:12 elapsed  ·  18,422 packets  ·  2 devices
Ctrl-C to stop, restore the network, and print the full report.

living-room-tv  192.168.1.21  ↑4.8MB ↓1.1GB
   Video 49%  Tracking 33%  Ads 18%
     60x ipv4.lax.nflxvideo.net            Netflix · video
     40x samsungacr.com                    Samsung · tracking !
     22x ads.samsungads.com                Samsung · ads

Roku  192.168.1.33  ↑781KB ↓42.9MB
   Telemetry 71%  Ads 29%
     30x scribe.logs.roku.com              Roku · telemetry
     12x doubleclick.net                   Google · ads
```

(See [Knowing what each device is](#knowing-what-each-device-is) for where
device names come from. High-privacy categories are flagged in red.)

## Knowing what each device is

Devices describe themselves on the local network all the time, and
whatsrunning listens (passively — it never queries them or fetches anything):

- **mDNS / Bonjour** — host names (`daytons-iphone.local`), service names
  ("Dayton's MacBook Pro", "Living Room" for an AirPlay TV, a Chromecast's own
  name) and model hints (`MacBookPro18,3`, `AppleTV11,1`, a printer's model).
- **DHCP** — the host name a device asks for, its vendor class
  (`MSFT 5.0`, `android-dhcp-14`) and its option list, which is characteristic
  of its OS.
- **SSDP / UPnP** — the software banner TVs, streamers, speakers and routers
  announce (`Roku/9.4.0 UPnP/1.0`).
- **NetBIOS** — Windows PC names.
- **TLS** — a [JA4](https://github.com/FoxIO-LLC/ja4) fingerprint of how the
  device's software opens HTTPS connections (the most common one is kept).

These are broadcast/multicast, so they're picked up even from devices you
aren't monitoring. Everything learned is sanitized (no control characters or
markup) and stored as per-device facts.

A small rules table,
[`whatsrunning/data/fingerprints.json`](whatsrunning/data/fingerprints.json),
combines those clues with the maker of the device's network chip into a
**kind** (phone, laptop, TV, speaker, camera, printer, console, smart-home,
router...), an **OS** guess and a **model** where one was announced, with a
confidence. Weights are deliberately modest and contradicting clues lower the
confidence — a maker alone is a hint, not proof; `devices` marks low-confidence
guesses with `?`. It's plain JSON, so new rules are easy to add.

**How a device's name is chosen** (the same everywhere — live view, report,
dashboard, alerts):

1. your own name for it (`whatsrunning devices rename ...` or the dashboard)
2. its mDNS friendly name ("Dayton's iPhone", "Kitchen TV")
3. its DHCP host name
4. its mDNS host name, then its NetBIOS name
5. reverse DNS from the router
6. "<model or kind> (<maker>)", e.g. "iPhone (Apple)", "Speaker (Sonos)"
7. the maker, then the MAC address

**Makers:** a built-in table names common home-device makers. Run
`whatsrunning oui-update` once to download the full IEEE registry (~35,000
makers, to `~/.whatsrunning/oui.csv`) so every device gets a maker. Phones that
use a private (randomized) Wi-Fi address show as such — no maker can be known.

**Your own notes:** `whatsrunning devices` lists every device on a network
(`--network ID`) with name, kind, OS, maker, MAC, last IP, last seen, group and
trusted. `rename`, `group`, `trust` and `untrust` take a MAC or the current IP;
`""` clears a name or group.

## Countries & alerts

Run `whatsrunning geoip-update` once to download a free IP-to-country database
(DB-IP Lite, CC-BY, no API key — stored in `~/.whatsrunning/`). After that,
each device shows the **countries** it talks to, and whatsrunning raises
**alerts** in the terminal and the dashboard:

- **a new device joined the network** while you were monitoring, and
- **a device reached a country it hasn't reached before** — e.g. "nursery-cam
  reached a new country: China" — judged against that device's history from
  earlier sessions.

Alerts and per-device countries are stored, so the history builds up over time.
Without the GeoIP database everything else still works; country info is just
omitted.

## Web dashboard

`whatsrunning ui` serves a local dashboard (devices sorted by traffic, a
category bar per device, and labeled top destinations) at
`http://127.0.0.1:7777`. It reads the stored data, needs no root, and is bound
to localhost — it never leaves your machine. Add `--ui` to `spoof` to get the
same page updating live while you monitor. Standard-library only; no extra
dependencies.

## Domain knowledge base

The thing that makes the output readable is a curated dataset in
[`whatsrunning/data/domains.json`](whatsrunning/data/domains.json) that maps
domains to the company behind them and what the traffic is for (ads, tracking,
telemetry, video, CDN, ...). Matching is most-specific-first, so
`scribe.logs.roku.com` is labeled telemetry even though `roku.com` is a general
service. Each category carries a privacy-impact risk; content-recognition
tracking (like `samsungacr.com`, where a TV reports what you watch) is flagged.

It's plain JSON — add entries and it immediately improves every report.
`whatsrunning classify <domain>` queries it directly.

Root is required for packet capture and ARP, the same as Wireshark/tcpdump.

## Multiple homes

Each network is stored separately, identified by its router's MAC address,
and devices are identified by their own MAC (so a device that gets a new IP
is still the same device). `whatsrunning networks` lists them (`--label ID
Home` names one); `report` and `ui` take `--network ID` and default to the
most recent. While `spoof` runs, data is saved every 30 seconds, so a crash
loses at most that much. Settings live in `~/.whatsrunning/config.json`
(event retention, save interval, notifications, feature toggles);
`spoof --notify` adds desktop notifications for alerts.

## Architecture

Built so new capabilities land mostly in new files plus a one-line
registration:

- **Analyzers** (`whatsrunning/analyzers/`): each is a callable
  `(pkt, ctx) -> None` run on every captured packet (DNS queries and
  answers, TLS SNI and JA4, byte accounting, mDNS / DHCP / SSDP / NetBIOS
  name learning and device identification ship by default). `ctx` gives
  `stats`, `our_ip`, `our_mac`, `is_lan(ip)`, `device_ip_for(pkt)`. Register
  in `DEFAULT_ANALYZERS`; a failing analyzer is counted and skipped, never
  stops capture.
- **LiveStats** (`stats.py`): the in-memory session. Analyzers record via
  `record_dns/sni/flow`, `record_event`, `set_fact`, `add_alert`;
  `snapshot()` feeds the live views and `drain()` hands the changes to the
  store.
- **Commands** (`whatsrunning/commands/`): one module per subcommand with
  `register(subparsers)`, listed in `commands.ALL`.
- **Platform** (`whatsrunning/platform/`): everything OS-specific (admin
  check, network detection, forwarding/ICMP-redirect sysctls,
  notifications) behind one interface; macOS and Linux implemented.
- **Dashboard API** (`server.py`): `API_ROUTES` maps `/api/<name>` to
  `fn(ctx, query)`. Built in: `/api/stats`, `/api/networks`,
  `/api/events?mac=&limit=`, `/api/timeline?mac=&since=`. Writes go in
  `API_POST_ROUTES` (`fn(ctx, body) -> (status, json)`): `POST /api/device`
  `{"id": MAC|IP, "label"?, "group"?, "trusted"?}` sets your notes on a
  device. POSTs must be JSON and same-origin (`Origin` / `Sec-Fetch-Site`),
  on top of the Host-header check every request gets.
- **Device identity** (`identity.py`): `identify(device, facts)` -> kind /
  os / model / confidence from the rules in `data/fingerprints.json`;
  `display_name(device, facts)` is the one naming function. The passive
  analyzers (`mdns`, `dhcp`, `ssdp`, `netbios`, `ja4`) store facts such as
  `mdns_name`, `mdns_hostname`, `mdns_model`, `mdns_services`,
  `dhcp_hostname`, `dhcp_vendor_class`, `dhcp_fingerprint`, `ssdp_server`,
  `ssdp_type`, `netbios_name`, `ja4`; the `identity` analyzer turns them into
  `kind`, `os`, `model`, `identity_confidence` facts every 10 seconds.
- **Alerts** (`alerts.py`): `ALERT_SINKS` receive every new alert
  (severity info / warn / high).
- **Data model** (`store.py`, SQLite schema v3): `networks`, `devices`
  (per network, keyed by MAC, with your own label / group / trusted flag),
  `device_facts` (open-ended key/value per device), `dns`, `sni`, `flows`,
  `device_countries`, `alerts`, `sessions`, `traffic_buckets` (bytes per
  device per minute), `events` (the connection feed, pruned after 7 days by
  default) and `dns_answers` (remote IP -> name). Older databases are
  upgraded in place; their data becomes the "legacy" network. A device first
  stored as `ip:<addr>` (MAC not yet known) is merged into its MAC's row once
  the MAC is learned.

## Status

v0.5 — laptop-based monitoring with a live terminal view and a local web
dashboard (`detect`, `discover`, `spoof`, `report`, `ui`, `geoip-update`,
`classify`), a curated domain knowledge base, per-device countries, and alerts
for new devices and new destination countries. Data is stored locally in
`~/.whatsrunning/data.db`.

### Known limits (honest ones)

- **WPA3 networks / modern gear** increasingly detect and resist ARP
  redirection; it may be unreliable or not start.
- Routing a whole home through a laptop's Wi-Fi is slower than the real
  router; this is a monitoring tool, not something to leave on permanently.
- **IPv6 traffic isn't redirected.** ARP only covers IPv4, so on networks
  with IPv6 turned on (common with Xfinity and Google Wifi) a share of each
  device's traffic — often big streaming services — goes around the Mac.
- Devices that hard-code their own DNS (some TVs, Chromecasts) reveal less,
  and DNS-over-HTTPS hides lookups (the TLS SNI still shows the resolver).
- **macOS** is the primary target. **Linux** works best-effort (network
  detection falls back to scapy's routing table; forwarding uses
  `net.ipv4.ip_forward`). **Windows** is not supported yet (needs Npcap).

## Publishing a release

Distribution is via **npm**. The npm package bundles the engine wheel, so
refresh it whenever the Python changes, then publish:

```bash
npm/sync-wheel.sh          # rebuild the wheel and copy it into npm/vendor/
cd npm && npm publish       # requires `npm login` first
```

Keep `npm/package.json` version in step with `pyproject.toml`.

## Run it with npm / npx

Prefer npm? There's a launcher package so you can run:

```bash
npx whatsrunning detect
sudo npx whatsrunning spoof
```

The engine itself is **Python** — packet capture needs raw sockets and
`libpcap`, which Node can't do cleanly. So the npm package (in [`npm/`](npm/))
is a thin launcher: on first run it finds Python 3, creates a private
virtualenv under `~/.cache/whatsrunning`, installs the bundled engine wheel, and
from then on just runs it. You still need **Python 3.9+** on your PATH and
**macOS/Linux**. npm and a from-source `pipx install .` wrap the same Python
engine.
