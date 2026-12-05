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
**Python 3.9+** on your PATH. It runs on **macOS, Linux and Windows 11** — see
[Platform support](#platform-support) for the per-OS prerequisites.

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

# Monitor for a fixed time, then stop and restore automatically
sudo whatsrunning spoof --duration 3h
```

### Scheduled, unattended monitoring

Monitor on a timer without sitting at the keyboard:

```bash
# Every day at 18:00, monitor for 3 hours (add --days mon,tue,... to limit days)
sudo whatsrunning schedule add --at 18:00 --duration 3h
whatsrunning schedule list
sudo whatsrunning schedule remove <ID>
```

This installs a job with the OS scheduler — **launchd** on macOS, a **systemd
timer** (or **cron**) on Linux, **Task Scheduler** on Windows — that runs
`spoof --unattended`. For safety, an unattended run only proceeds on a network
whose router you have **confirmed interactively at least once** (by typing the
router IP during a normal `whatsrunning spoof`); otherwise it exits having
changed nothing. Unattended runs open no prompts, write their output to
`logs/` in the data directory, and still restore the network when they finish.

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

(Device names come from the router's reverse-DNS; where it gives none, the
device's maker is shown instead. High-privacy categories are flagged in red.)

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
  answers, TLS SNI, byte accounting ship by default). `ctx` gives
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
  notifications, capture-backend/console/ANSI helpers) behind one interface;
  macOS, Linux and Windows implemented.
- **Dashboard API** (`server.py`): `API_ROUTES` maps `/api/<name>` to
  `fn(ctx, query)`. Built in: `/api/stats`, `/api/networks`,
  `/api/events?mac=&limit=`, `/api/timeline?mac=&since=`.
- **Alerts** (`alerts.py`): `ALERT_SINKS` receive every new alert
  (severity info / warn / high).
- **Data model** (`store.py`, SQLite schema v3): `networks`, `devices`
  (per network, keyed by MAC, with your own label / group / trusted flag),
  `device_facts` (open-ended key/value per device), `dns`, `sni`, `flows`,
  `device_countries`, `alerts`, `sessions`, `traffic_buckets` (bytes per
  device per minute), `events` (the connection feed, pruned after 7 days by
  default) and `dns_answers` (remote IP -> name). Older databases are
  upgraded in place; their data becomes the "legacy" network.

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
- **macOS, Linux and Windows 11** are all supported (see
  [Platform support](#platform-support)). On Windows, packet capture requires
  Npcap; forwarding is per-interface, and some editions may also need the
  "Routing and Remote Access" service for forwarding to take full effect — we
  verify the setting took and otherwise carry on.

## Platform support

Installed the same way everywhere — `npx whatsrunning <cmd>` — on top of
**Python 3.9+**. Packet capture needs elevation on every OS (the same as
Wireshark/tcpdump).

| OS | Prerequisites | Elevation for capture | Notes |
|----|---------------|-----------------------|-------|
| **macOS** | Python 3.9+ | `sudo` | Primary target. SSID may be hidden unless the terminal has Location Services permission (cosmetic). |
| **Linux** | Python 3.9+, `python3-venv`, libpcap | `sudo` (or `CAP_NET_RAW`) | SSID via `iwgetid`/`nmcli`; Wi-Fi via `/sys/class/net`; desktop alerts via `notify-send` if present. |
| **Windows 11** | Python 3.9+ (from python.org, "Add to PATH"), **[Npcap](https://npcap.com)** | Run from an **Administrator** terminal | Install Npcap with its default options — you do **not** need "WinPcap API-compatible mode" or "Support raw 802.11 traffic". |

Npcap is not bundled (its licence forbids redistribution); the launcher
detects it and links the installer if it's missing. On Windows the data
directory is `%LOCALAPPDATA%\whatsrunning`; on macOS/Linux it stays
`~/.whatsrunning`.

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
virtualenv (under `~/.cache/whatsrunning` on macOS/Linux, or
`%LOCALAPPDATA%\whatsrunning\venv` on Windows), installs the bundled engine
wheel, and from then on just runs it. You still need **Python 3.9+** on your
PATH; see [Platform support](#platform-support) for the per-OS prerequisites
(Windows also needs Npcap). npm and a from-source `pipx install .` wrap the
same Python engine.
