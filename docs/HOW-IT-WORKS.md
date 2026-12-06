# How it works

[← Back to README](../README.md) · [Setup](SETUP.md) · [Commands](COMMANDS.md)

- [Capture: getting traffic to pass by](#capture-getting-traffic-to-pass-by)
- [What it can and can't see](#what-it-can-and-cant-see)
- [Knowing what each device is](#knowing-what-each-device-is)
- [The domain knowledge base](#the-domain-knowledge-base)
- [Apps, companies and the privacy score](#apps-companies-and-the-privacy-score)
- [Countries and alerts](#countries-and-alerts)
- [Security watchdog](#security-watchdog)
- [The dashboard](#the-dashboard)
- [Scheduled runs](#scheduled-runs)
- [`ask`: what gets sent](#ask-what-gets-sent)
- [Where data lives](#where-data-lives)
- [Known limits](#known-limits)

---

## Capture: getting traffic to pass by

```
            before                                   while monitoring
  ┌────────┐         ┌────────┐          ┌────────┐   ┌──────────┐   ┌────────┐
  │ device │ ──────▶ │ router │          │ device │ ─▶│  laptop  │ ─▶│ router │
  └────────┘         └────────┘          └────────┘   │ (reads   │   └────────┘
                                                      │ metadata)│
                                                      └──────────┘
```

On a home network, each device finds the router by its hardware (MAC)
address. whatsrunning tells each device that the router is at your laptop's
address, and tells the router that each device is at your laptop's address.
It uses **ARP** for IPv4 and **IPv6 Neighbor Discovery** for IPv6. The
traffic then flows through your laptop, which **forwards every packet on**,
so nothing loses its connection.

To keep this safe:

- It only starts after you **type the router's IP** to confirm the network.
- IP forwarding stays on for the whole session. ICMP redirects, which would
  tell devices to skip the laptop, are switched off. Both settings go back
  to how they were afterwards.
- When you stop, it sends the **true** addresses several times. Every device
  goes back to talking to the router directly.
- Devices that join mid-session are followed automatically. Turn this off
  with `--no-follow-new`.

Interrupting a run in other ways can skip the restore. Read the
[known issues](../README.md#known-issues-in-06) first.

## What it can and can't see

Almost all traffic today is encrypted, so whatsrunning reports **metadata,
not contents**:

| ✅ Sees | ❌ Never sees |
|---|---|
| Every device: IP, MAC, maker, what kind of device | Page contents |
| DNS lookups | Messages, emails, photos |
| The site name in HTTPS (TLS SNI) and HTTP/3 (QUIC Initial) connections | Passwords and form data |
| Bytes up and down, timing, remote host and its country | What's inside a video or app |

The opt-in `--pcap` flag saves whole packets to a file for Wireshark.
Encrypted traffic in that file stays encrypted.

## Knowing what each device is

Devices describe themselves on the local network all the time. whatsrunning
listens to that **passively**. It never queries the devices or fetches
anything from them.

- **mDNS / Bonjour** gives host names (`daytons-iphone.local`), friendly
  names ("Living Room" for an AirPlay TV) and model hints (`MacBookPro18,3`,
  `AppleTV11,1`).
- **DHCP** gives the host name a device asks for, its vendor class
  (`MSFT 5.0`, `android-dhcp-14`) and its option list, which is
  characteristic of its OS.
- **SSDP / UPnP** gives the software banner of TVs, streamers, speakers and
  routers (`Roku/9.4.0 UPnP/1.0`).
- **NetBIOS** gives Windows PC names.
- **TLS** gives a [JA4](https://github.com/FoxIO-LLC/ja4) fingerprint of how
  the device's software opens HTTPS connections.

Everything learned is cleaned before it is stored, with no control
characters or markup. A rules table,
[`data/fingerprints.json`](../whatsrunning/data/fingerprints.json), combines
these clues with the maker of the device's network chip. From that it makes
a guess at the device's **kind** (phone, laptop, TV, speaker, camera,
printer, console, smart-home…), **OS** and **model**, each with a
**confidence**. Clues that contradict each other lower the confidence, and a
maker alone is only a hint.

**How a device's name is chosen.** The same order is used everywhere:

1. Your own name for it (`devices rename` or the dashboard)
2. Its mDNS friendly name ("Kitchen TV")
3. Its DHCP host name
4. Its mDNS host name, then its NetBIOS name
5. Reverse DNS from the router
6. "\<model or kind\> (\<maker\>)", such as "iPhone (Apple)"
7. The maker, then the MAC address

Phones that use a private (randomized) Wi-Fi address are labeled as such.
No maker can be known for those. Run `oui-update` once to name every other
maker.

## The domain knowledge base

[`data/domains.json`](../whatsrunning/data/domains.json) is the part that
makes the output readable. It maps **700+ domains** to the company behind
them and what the traffic is for: ads, tracking, telemetry, video, CDN, and
so on. It covers Apple, Google, Amazon/Alexa/Ring, Microsoft/Xbox, smart TVs
(Samsung, LG, Vizio, Roku, Hisense, TCL, and their content-recognition
trackers), Meta, TikTok, ad networks, smart-home vendors, game platforms,
CDNs and more.

The most specific match wins. For example, `scribe.logs.roku.com` is labeled
telemetry even though `roku.com` is a general service. Each category carries
a privacy risk. Content-recognition tracking is flagged as high risk; that's
where a TV reports what you watch, like `samsungacr.com`.

Your own labels go in `~/.whatsrunning/domains.local.json`, using the same
format, and they win over the built-in ones. See
[`unknown`](COMMANDS.md#unknown) and [`label-domain`](COMMANDS.md#label-domain).

## Apps, companies and the privacy score

**Apps.** Definitions are in
[`data/apps.json`](../whatsrunning/data/apps.json). A device only counts as
using an app when it contacts domains that belong to that service. Shared
CDNs (Akamai, CloudFront, Fastly…) never count as an app. The numbers are
**estimated active time**. A minute counts toward an app when two things are
true: the device had traffic that minute, and it contacted the app within
the last 5 minutes. A gap of more than 5 quiet minutes ends the session.

**Companies.** This totals contacts (DNS lookups and HTTPS connections) and
bytes per company, across every device.

<a id="privacy-score"></a>**Privacy score.** It runs from 0 to 100, and
higher is better:

```
100 − 100 × (1.0·tracking + 0.6·ads + 0.5·telemetry + 0.4·analytics share of contacts)
    − 10 if any high-risk contact (cross-site tracking, TV content recognition)
    − 2 per distinct ad/tracking/telemetry/analytics company (max 20)
```

80 and above is good, 50–79 is fair, and below 50 is poor. A device needs at
least 5 contacts to get a score. Every deduction is shown as a reason.

## Countries and alerts

After `geoip-update` (the free DB-IP Lite database, no account needed), each
device shows the countries it talks to. You also get two alerts:

- **New device**: a device joined while you were monitoring.
- **New country**: a device reached a country it hasn't reached before,
  judged against its own history. For example: "nursery-cam reached a new
  country: China".

## Security watchdog

The watchdog only detects and reports. It never blocks or changes traffic.
Each alert has a severity and a one-line "why this matters", and is raised
once per device.

| Alert | Severity | When |
|---|---|---|
| `threat_intel` | high | A device contacts an address on a threat feed (`threat-update`) |
| `insecure_protocol` | warn | Telnet; FTP/POP3/IMAP/SMTP logins without TLS; HTTP logins. Only method, host and path are kept, never passwords |
| `scan` | warn | A device probes many LAN addresses, many ports on one host, or one port across many internet hosts |
| `upload_spike` | warn | A device's last 10 minutes of upload is far above its own history |
| `unusual_hours` | warn | A device is busy at a time of the week when it almost never is (needs 7+ days of history) |
| `dns_bypass` | info | A device uses its own DNS server, or encrypted DNS, which hides its lookups |
| `new_company` | info | A device you marked *trusted* talks to a company for the first time |

Every threshold can be tuned under `"watchdog"` in
`~/.whatsrunning/config.json`. Defaults are in
[`watchdog/__init__.py`](../whatsrunning/watchdog/__init__.py). To turn a
detector off, use `"features": {"<name>": false}`.

**Threat feeds.** `threat-update` downloads abuse.ch's
[Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) and
[SSL Blacklist](https://sslbl.abuse.ch/blacklist/) lists (CC0, no account
needed). You can add other feeds under `watchdog.threat_feeds`.

## The dashboard

`ui` serves a local page at <http://127.0.0.1:7777>. With `spoof --ui`, the
same page updates live. It has these views:

- **Overview**: today's headline numbers, household traffic over an hour, a
  day or a week, the busiest devices, today's apps, and the latest alerts.
- **Devices**: every device with its kind, maker, traffic and privacy score.
  You can search, filter and sort.
- **Device page**: rename, group or trust the device. Shows what it is and
  how sure the guess is, its traffic over time, app time, what its traffic is
  for, top destinations, countries and alerts.
- **Live feed**: every lookup and connection as it happens.
- **Alerts**: each alert with a plain-English reason it matters.
- **Privacy**: the companies receiving data from your home, and each
  device's score.
- **Weekly digest**: the digest as a page.

The page is one self-contained file with no external scripts, fonts or
images. It uses a strict Content-Security-Policy and follows your light or
dark mode. By default it listens on localhost only. It checks the Host header
to block DNS-rebinding, and changes must come from the same page.

## Scheduled runs

`schedule add` installs an OS job that runs `spoof --unattended`. Two
safeguards apply:

- **Confirmed networks only.** An unattended run goes ahead only on a network
  whose router you confirmed by hand at least once. On any other network it
  exits without changing anything.
- **A root-owned engine.** The job runs as root or SYSTEM. It must not run
  code that your normal user account can change, so `schedule add` installs
  a separate copy of whatsrunning that only admins can modify. On macOS and
  Linux that's `/usr/local/lib/whatsrunning/venv`; on Windows it's
  `%ProgramData%\whatsrunning\venv`. If any part of it is writable by a
  normal user, `schedule add` refuses.

A Homebrew or per-user Python fails that check, because your user owns it.
Point `--python` at a Python that root owns:

```bash
sudo npx whatsrunning schedule add --python /usr/bin/python3 --at 18:00 --duration 3h
```

Scheduled runs write their logs to `logs/` in your data folder.

## `ask`: what gets sent

`ask` is the only feature that sends anything off your machine, and only
when you run it. It sends an **aggregated summary** to the Claude API. The
summary contains:

- A generic network name, "Home 1". Use `--include-network-name` to send
  your own label instead.
- Your timezone and the period the summary covers.
- Per device: display name, maker, your group, bytes up and down, a category
  mix, top domains, app minutes per day and countries.
- Alerts as text, with addresses removed, and the names of new devices.

It **never** sends packets, pcap data, MAC or IP addresses, or local names.
It shows you the exact request and asks before sending. Your API key is read
from `ANTHROPIC_API_KEY` and never saved.

## Where data lives

| | macOS / Linux | Windows |
|---|---|---|
| Data (SQLite, config, downloads) | `~/.whatsrunning/` | `%LOCALAPPDATA%\whatsrunning\` |
| Python engine (npm) | `~/.cache/whatsrunning/venv` | `%LOCALAPPDATA%\whatsrunning\venv` |

- Each network is stored separately, keyed by its router's MAC. Devices are
  keyed by their own MAC, so a device that changes IP is still the same
  device.
- Data is saved every 30 seconds while `spoof` runs. The connection feed is
  kept for 7 days (`retention_days` in `config.json`) and per-minute traffic
  totals for 90 days (`bucket_retention_days`).
- Files written while running under `sudo` are handed back to your user.
  Root is careful in your folder: it refuses a data folder that is a symlink
  or owned by someone else, and never follows links when writing.

## Known limits

- **Modern routers and WPA3 networks** increasingly detect and resist ARP and
  Neighbor Discovery redirection. Monitoring may be unreliable there, or may
  not start.
- **Speed.** Routing a whole home through a laptop's Wi-Fi is slower than
  going straight to the router. Use this to monitor for a while, not to leave
  running all the time.
- **IPv6** needs an IPv6 default gateway. On IPv4-only networks it simply
  does nothing. Turn it off with `--no-ipv6`.
- **HTTP/3 (QUIC)** site names need the `cryptography` package, which is
  installed by default. Without it, they're skipped.
- **Devices that hard-code DNS** reveal less: some TVs, Chromecasts, and
  anything using DNS-over-HTTPS. The TLS site name still shows the resolver.
- **Windows** forwarding is per-interface. Some editions also need the
  Routing and Remote Access service. IPv6 redirection isn't implemented on
  Windows yet.
