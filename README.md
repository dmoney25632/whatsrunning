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
./.venv/bin/pip install -U pip     # needed first on Python 3.9: its bundled pip
./.venv/bin/pip install -e .       # is too old for an editable install of this project
```

## Run it from this checkout (quickest on your own Mac)

```bash
python3 -m venv .venv && ./.venv/bin/pip install -U pip && ./.venv/bin/pip install -e .   # once
./.venv/bin/whatsrunning detect                          # check you're on home Wi-Fi
sudo ./.venv/bin/whatsrunning spoof --ui                 # monitor + live dashboard
```

Then open <http://127.0.0.1:7777>. Join your **home Wi-Fi** first: `detect`
warns you if the Mac is on a phone's Personal Hotspot, where there are no home
devices to see. Files land in your own `~/.whatsrunning/` and stay owned by
you, even though `spoof` runs under sudo. Because root is writing into a
directory you control, it is careful there: it refuses a data directory that is
a symlink or belongs to someone else, never follows symlinks or hard links when
writing or handing files back, and creates its own files (logs, `--pcap`,
exports, downloads) without following links. `--data-dir PATH` (before the
command, e.g. `whatsrunning --data-dir ~/wr report`) or `$WHATSRUNNING_HOME`
uses another data directory.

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

# IPv6 is redirected and new devices are followed by default; opt out with:
sudo whatsrunning spoof --no-ipv6 --no-follow-new

# Save full packets to a Wireshark-readable file (metadata stays the default).
# HTTPS contents stay encrypted. --pcap-max-mb caps the file (default 500);
# --pcap-device (repeatable, IP or MAC) records only some devices.
sudo whatsrunning spoof --pcap ~/home.pcap --pcap-max-mb 200 --pcap-device 192.168.1.21

# Look up what any domain is (no root, uses the knowledge base)
whatsrunning classify nflxvideo.net scribe.logs.roku.com samsungacr.com

# List the networks (homes) you've monitored
whatsrunning networks

# Monitor for a fixed time, then stop and restore automatically
sudo whatsrunning spoof --duration 3h

# List devices with what they are (kind, OS, maker); name / group / trust them
whatsrunning devices
whatsrunning devices rename 192.168.1.21 "Living Room TV"   # MAC or current IP
whatsrunning devices group aa:bb:cc:dd:ee:ff Kids
whatsrunning devices trust aa:bb:cc:dd:ee:ff                # or: untrust

# One-time: download the full IEEE list of device makers (MAC prefixes)
whatsrunning oui-update
```

### Scheduled, unattended monitoring

Monitor on a timer without sitting at the keyboard:

```bash
# Once, on the network you want to monitor: confirm its router interactively.
sudo whatsrunning spoof
# Every day at 18:00, monitor for 3 hours (add --days mon,tue,... to limit days)
sudo whatsrunning schedule add --at 18:00 --duration 3h
whatsrunning schedule list                 # works without sudo
sudo whatsrunning schedule remove <ID>
sudo whatsrunning schedule remove --all    # every job; offers to remove the engine too
```

This installs a job with the OS scheduler — **launchd** on macOS, a **systemd
timer** (or a file in **/etc/cron.d**) on Linux, **Task Scheduler** (as SYSTEM)
on Windows — that runs `spoof --unattended`. For safety, an unattended run only
proceeds on a network whose router you have **confirmed interactively at least
once** (by typing the router IP during a normal `sudo whatsrunning spoof`);
otherwise it exits having changed nothing. `schedule add` checks this for the
network you're on now and refuses (unless `--force`) if it isn't confirmed yet.

**Where its data goes.** The job runs as root/SYSTEM, which has no idea who you
are, so `schedule add` writes your data directory (and, on macOS/Linux, your
user and group id) into the job. Scheduled runs use your normal data, hand
files back to you, and write their output to `logs/` in your data directory
(`scheduled.log` plus one `spoof-*.log` per run). Anything that fails before
Python even starts goes to `/var/log/whatsrunning-<ID>.log` (launchd, cron) or
the systemd journal.

**A root-owned engine.** The job runs as root, so it must not run code you (or
any program running as you) can change — like the npm launcher's venv in
`~/.cache`, or a pipx/project venv. `schedule add` therefore installs a separate
copy of whatsrunning that only root/Administrators can modify, and the job runs
that:

| OS | Engine | Protection |
|---|---|---|
| macOS / Linux | `/usr/local/lib/whatsrunning/venv` (or `/Library/Application Support/whatsrunning`, `/opt/whatsrunning` if `/usr/local/lib` isn't root-only) | owner root, mode 755, nothing group/world-writable |
| Windows | `%ProgramData%\whatsrunning\venv` | owner Administrators; write only Administrators + SYSTEM, Users read |

It is built from the whatsrunning you're running (its dependencies come from
PyPI, so the first `schedule add` needs internet) and refreshed by `schedule add`
whenever that changes — re-run `schedule add` after upgrading. Before writing a
job, `schedule add` checks the engine, the Python it is based on (interpreter
and standard library) and every directory above them, and **refuses** if any of
it is writable by a non-admin user. A Homebrew or per-user Python fails that
check (your user owns it); point `--python` at one that root owns, e.g.
`sudo whatsrunning schedule add --python /usr/bin/python3 ...` (on macOS that is
the Command Line Tools Python; on Windows install Python "for all users").
`schedule list` marks jobs made by older versions, which ran your own Python as
root, as **UNSAFE** — remove and re-add them. `schedule remove --all` removes
every job and offers to delete the engine (`--remove-engine` / `--keep-engine`
skip the question).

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

## Security watchdog

Detection and reporting only — nothing is blocked and no traffic is changed.
While `spoof` runs, whatsrunning also raises these alerts (each with a
severity and a one-line "why this matters", each raised once per device):

| Alert | Severity | When |
|---|---|---|
| `threat_intel` | high | a device looks up, opens HTTPS to, or exchanges traffic with an address on a threat feed |
| `insecure_protocol` | warn | telnet; FTP / POP3 / IMAP / SMTP logins without TLS; HTTP requests with an `Authorization` header or POSTs to login-like paths (only the method, host and path are kept — never bodies or passwords) |
| `scan` | warn | a device ARPs for / connects to many LAN addresses, many ports on one host, or one non-web port on many internet hosts within a minute |
| `upload_spike` | warn | a device's last 10 minutes of upload is far above its own history |
| `unusual_hours` | warn | a device is busy in an hour-of-week where (over ≥ 7 days of history) it almost never is |
| `dns_bypass` | info | a device sends DNS to an internet resolver instead of the router, or uses DNS-over-TLS/HTTPS — which hides its lookups from whatsrunning |
| `new_company` | info | a device you marked *trusted* talks to a company (knowledge base) for the first time |

**Threat feeds.** `whatsrunning threat-update` downloads abuse.ch's
[Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) and
[SSL Blacklist](https://sslbl.abuse.ch/blacklist/) botnet C2 IP lists (CC0,
no account needed) to `~/.whatsrunning/threats/`. Without them the threat
check just stays quiet. URLhaus (malware domains) is not on by default: its
downloads now need a personal abuse.ch Auth-Key and its terms are
non-commercial; add your own export URL under `watchdog.threat_feeds` in
`config.json` to use it. Any hosts-file, plain host/IP or URL list works.

**Audit your own devices.** `sudo whatsrunning audit` (asks you to confirm by
typing the router IP, like `spoof`) does a polite TCP connect check of
common ports on every device — a few at a time, short timeouts, nothing sent
— and explains what each open service means (telnet = weak, RTSP 554 =
camera stream, SMB, RDP, VNC, MQTT...). It also asks the router over UPnP
for its port mappings: each one is a hole from the internet into your home.
Results are stored as device facts and alerts; `--json` prints the report as
JSON. Use it only on a network you own.

**Listing alerts.** `whatsrunning alerts [--network ID] [--since 24h]
[--severity warn] [--kind KIND] [--json]`, or `/api/alerts` on the
dashboard. `spoof --notify` / `audit --notify` send them as desktop
notifications, respecting `notify_min_severity`.

**Tuning.** Every threshold (scan window and counts, upload-spike multiplier
and minimum, unusual-hours rules, audit ports, allowed resolvers) lives under
a `"watchdog"` key in `~/.whatsrunning/config.json`; see
`whatsrunning/watchdog/__init__.py` for the list and defaults. Each detector
can be turned off with `"features": {"<alert name>": false}` (the scan
detector is `lan_scan`, the plaintext one `insecure_protocols`).

## Web dashboard

`whatsrunning ui` serves a local dashboard at `http://127.0.0.1:7777`. It
reads the stored data, needs no root, and is bound to localhost — it never
leaves your machine. Add `--ui` to `spoof` to get the same page updating live
while you monitor (every 2 seconds; stored data refreshes every 30 seconds,
and a hidden browser tab stops polling). Standard-library only; no extra
dependencies.

**Try it without a network:**

```bash
whatsrunning ui --demo          # then open http://127.0.0.1:7777
```

`--demo` generates a realistic, entirely made-up dataset — two homes, a dozen
devices (TV, phones, tablet, laptops, a camera, speakers, a console, smart
plugs), two weeks of per-minute traffic with daily rhythms, apps, companies,
countries and alerts of every severity — into a temporary file that is
deleted when you stop. Your own data is never read or written, and the page
is labeled "Demo data" throughout. `--seed N` picks a different (but
repeatable) dataset.

What each view shows:

- **Overview** — a network switcher (remembered), whether you're watching
  live or stored data, today's headline numbers (devices, traffic today vs.
  yesterday by the same time, alerts needing attention), household traffic
  over the last hour / 24 hours / 7 days, the busiest devices and the apps in
  use today, and the latest alerts.
- **Devices** — every device with its kind icon, maker, last seen, traffic and
  privacy score; search, filter by group / type / trusted, sort any column.
- **Device page** — rename it, set its group, mark it trusted (saved with your
  other notes); what it is (kind, system, model) with an honest confidence
  and the clues behind the guess; its traffic over time; estimated app time;
  what its traffic is for; top destinations with company and category;
  countries (new ones flagged); its alerts and recent connections.
- **Live feed** — every lookup and connection as it happens, filterable by
  device, kind and text, with a pause button.
- **Alerts** — every alert with its severity, a plain-English title and why it
  matters; filter to what needs attention.
- **Privacy** — the companies receiving data from your home, and each
  device's privacy score with the reasons behind it.
- **Weekly digest** — the digest (day / week / 30 days) laid out as a page.

Charts are hand-drawn SVG with hover and keyboard read-outs and a "Show as
table" view; the page follows your system's light or dark mode and works on a
phone. It is one self-contained file — no external scripts, fonts or images —
served with a strict Content-Security-Policy (per-response nonce, nothing
loaded from elsewhere, no framing). Everything shown that came from a device
on the network (names, host names, banners) is inserted as plain text, never
as markup.

## Domain knowledge base

The thing that makes the output readable is a curated dataset in
[`whatsrunning/data/domains.json`](whatsrunning/data/domains.json) that maps
domains to the company behind them and what the traffic is for (ads, tracking,
telemetry, video, CDN, ...). Matching is most-specific-first, so
`scribe.logs.roku.com` is labeled telemetry even though `roku.com` is a general
service. Each category carries a privacy-impact risk; content-recognition
tracking (like `samsungacr.com`, where a TV reports what you watch) is flagged.

It's plain JSON — add entries and it immediately improves every report.
`whatsrunning classify <domain>` queries it directly. It ships with 700+
hand-curated entries covering what home devices actually contact: Apple,
Google, Amazon/Alexa/Ring, Microsoft/Xbox, smart TVs (Samsung, LG, Vizio, Roku,
Hisense, TCL, and their content-recognition trackers), Meta, TikTok, ad and
tracking networks, smart-home vendors, game platforms, CDNs, update servers,
NTP and captive-portal checks.

Your own labels go in `~/.whatsrunning/domains.local.json` (same shape),
merged over the bundled file — yours win and survive upgrades:

```bash
whatsrunning unknown --limit 30          # most-contacted domains it can't label yet
whatsrunning label-domain telemetry.example.com --company Example --category telemetry
whatsrunning label-domain telemetry.example.com --remove
```

Root is required for packet capture and ARP, the same as Wireshark/tcpdump.

## What's happening: apps, companies, privacy, digest

All of these read the stored data (no root) and take `--network ID`.

```bash
whatsrunning apps                         # estimated time per app, per device, per day
whatsrunning apps --device living-room-tv --days 3
whatsrunning companies                    # who gets data from your house
whatsrunning privacy                      # per-device privacy score, with reasons
whatsrunning digest --days 7              # plain-English weekly summary (--json too)
```

**Apps** (Netflix, YouTube, Disney+, Hulu, Max, Prime Video, Spotify, TikTok,
Instagram, Snapchat, WhatsApp, Discord, Roblox, Fortnite, Minecraft, Xbox
Live, PlayStation Network, Steam, Twitch, Zoom, FaceTime/iCloud, ... — see
[`data/apps.json`](whatsrunning/data/apps.json)) are matched only on domains
that belong to that service; shared CDNs (Akamai, CloudFront, Fastly, ...)
never count as an app. The numbers are **estimated active time**: a minute
counts toward an app when the device had traffic that minute and had
contacted the app within the last 5 minutes (or it was the last app touched
in an unbroken run of traffic); a quiet gap of more than 5 minutes ends the
session, and a minute's bytes are split between the apps it counts for.
App time uses the connection feed, so it reaches back `retention_days`
(default 7).

**Companies** totals contacts (DNS lookups + HTTPS connections) and bytes
(flows whose remote IP was named by DNS or TLS) per company across every
device. **Privacy score** (0–100, higher is better) is

    100 − 100 × (1.0·tracking + 0.6·ads + 0.5·telemetry + 0.4·analytics share of contacts)
        − 10 if any high-risk contact (cross-site tracking, TV content recognition)
        − 2 per distinct ad/tracking/telemetry/analytics company (max 20)

clamped to 0–100 (80+ good, 50–79 fair, below 50 poor; at least 5 contacts
needed). Each deduction is printed as a reason, e.g. "59% of contacts are
tracking (Samsung): −59".

**Digest** summarizes the period: total traffic and trend, busiest devices,
top apps per device, new devices, new countries, alerts, privacy-score changes
versus the previous period, and devices active between midnight and 5am.

## Export

```bash
whatsrunning export --what devices|events|traffic|domains|apps \
                    --format csv|json [--since 7d|2024-05-01] [--network ID] -o FILE
```

Without `-o` it writes to stdout. Files written under sudo are owned by you.

## Ask (opt-in, uses the Claude API)

```bash
export ANTHROPIC_API_KEY=...              # read from the environment only, never saved
whatsrunning ask "what did the TV do last night?"
whatsrunning ask --show-context "..."     # print what would be sent; send nothing
whatsrunning ask --model claude-opus-5-5 "anything unusual this week?"
```

This is the **only** feature that sends anything off your machine, and only
when you run it. It sends an **aggregated summary**, and nothing else:

- a generic network name — **"Home 1"** (2, 3... for other networks), not your
  own label or Wi-Fi name; `--include-network-name` sends your label instead
- your **timezone**, when the summary was made and the period it covers
- per device: display name, maker, **your device group** (e.g. "Kids"), bytes
  up/down, bytes per hour, a category mix, top domains with counts, estimated
  app minutes per day and the countries it contacted
- alerts as text (addresses removed) and the names of new devices

Never packets, pcap data, MAC or IP addresses, or local (`.local`/reverse-lookup)
names. It prints a plain-English list of the above followed by the exact
request, and asks before sending (skip with `--yes`). It
talks to the Messages API with the standard library (default model
`claude-sonnet-5-5`; `--model claude-opus-5-5` for deeper questions) and
enables server-side refusal fallbacks on models that support them.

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
  notifications, capture-backend/console/ANSI helpers) behind one interface;
  macOS, Linux and Windows implemented.
- **Dashboard API** (`server.py`): `API_ROUTES` maps `/api/<name>` to
  `fn(ctx, query)`. Built in: `/api/stats`, `/api/networks`,
  `/api/events?mac=&limit=` (each event labeled with company / category),
  `/api/timeline?mac=&since=&bucket=`,
  `/api/alerts?since=&severity=&kind=&mac=` (each with a `title`, `summary`
  and `why`), from `insights_api.py`: `/api/apps?mac=&days=`,
  `/api/companies?days=`, `/api/privacy?days=`, `/api/digest?days=`, and
  from `overview_api.py`: `/api/overview` (today's headline numbers),
  `/api/household?since=&bucket=` (bytes over time across every device) and
  `/api/device_info?mac=` (identity with confidence and its clues, notes,
  first / last seen, countries). Every route takes `network=`. Writes go in
  `API_POST_ROUTES` (`fn(ctx, body) -> (status, json)`): `POST /api/device`
  `{"id": MAC|IP, "label"?, "group"?, "trusted"?}` sets your notes on a
  device. POSTs must be JSON and same-origin (`Origin` / `Sec-Fetch-Site`),
  on top of the Host-header check every request gets.
- **Periodic checks** (`checks.py`): `PERIODIC_CHECKS` factories
  `(stats, store, network_id, config) -> check(now)` run on the main thread
  during `spoof`, for detectors that need stored history (the watchdog's
  behavior alerts live in `watchdog/behavior.py`).
- **Insights** (`insights.py`, `digest.py`, `export.py`, `ask.py`): app
  sessionizing, companies, privacy score, digest, export and the opt-in
  `ask` — all read-only over the store, returning plain dicts.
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

v0.6 — monitoring on macOS, Linux and Windows 11 (via npm) with IPv6 and
HTTP/3 coverage, device identification, app-usage time, privacy scores, a
weekly digest, a security watchdog and audit, scheduled runs, an opt-in `ask`,
and a rebuilt web dashboard (`ui --demo` to try it). Data is stored locally.

### Known issues in 0.6 (read before running `spoof`)

An independent review found problems in the capture/restore path that are not
fixed yet. Until they are:

- **Stop `spoof` with Ctrl-C** and wait for "Network restored". Don't close
  the terminal window or kill the process while it runs: on some paths the
  network restore can be skipped, leaving devices pointed at this computer
  until their ARP/neighbor caches expire (and IP forwarding left on — reboot
  or `sudo sysctl -w net.inet.ip.forwarding=0` on macOS to clear it).
- A malformed packet from a device on the network can stall capture; if
  `spoof` stops responding to Ctrl-C, end it, then reboot the Mac or toggle
  Wi-Fi on the affected devices to clear their caches.
- On **Linux with Docker or ufw**, the firewall may drop forwarded traffic, so
  devices lose internet while `spoof` runs. Use `--no-ipv6` and check your
  FORWARD policy first, or don't run it there yet.
- With `--host 0.0.0.0` the dashboard has no login; keep the default
  (localhost) unless you're on a network you fully trust.

### Known limits (honest ones)

- **WPA3 networks / modern gear** increasingly detect and resist ARP (and
  IPv6 Neighbor Discovery) redirection; it may be unreliable or not start.
- Routing a whole home through a laptop's Wi-Fi is slower than the real
  router; this is a monitoring tool, not something to leave on permanently.
- **IPv6** is redirected too, alongside IPv4, using Neighbor Discovery (the
  IPv6 analogue of ARP) — important on networks with IPv6 on (common with
  Xfinity and Google Wifi), where a share of each device's traffic, often big
  streaming services, would otherwise go around the Mac. It needs an IPv6
  default gateway to exist; on IPv4-only networks it simply does nothing.
  Disable with `spoof --no-ipv6`. Like ARP, ND redirection can be resisted by
  modern gear, and this is only verifiable on a network that actually runs
  IPv6.
- **QUIC / HTTP3** site names are recovered from the (unencrypted-keyed) QUIC
  Initial on UDP/443, so HTTP3 destinations show up like TLS SNI does. Needs
  the `cryptography` package; without it, QUIC names are simply skipped.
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
same Python engine. The launcher upgrades pip in its venv before installing
the engine (Python 3.9's bundled pip is too old), waits for the engine to
finish (so after Ctrl-C the prompt only comes back once the network has been
restored), and passes `kill`/SIGTERM on to it — while not re-sending a Ctrl-C
or hang-up the terminal already delivered to both.
