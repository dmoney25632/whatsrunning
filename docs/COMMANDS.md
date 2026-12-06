# Commands reference

[← Back to README](../README.md) · [Setup](SETUP.md) · [How it works](HOW-IT-WORKS.md)

Every command can be run as `npx whatsrunning <command>`, or as
`whatsrunning <command>` if you installed it from source. Add `--help` to
any command to see its flags.

🔑 marks commands that need admin rights: `sudo` on macOS and Linux, an
Administrator terminal on Windows. Every other command reads stored data and
needs no special rights.

| Monitor | Look at what happened | Manage | Downloads |
|---|---|---|---|
| [`detect`](#detect) | [`ui`](#ui) | [`devices`](#devices) | [`geoip-update`](#downloads) |
| [`discover`](#discover) 🔑 | [`report`](#report) | [`networks`](#networks) | [`oui-update`](#downloads) |
| [`spoof`](#spoof) 🔑 | [`apps`](#apps) | [`label-domain`](#label-domain) | [`threat-update`](#downloads) |
| [`audit`](#audit) 🔑 | [`companies`](#companies) | [`schedule`](#scheduled-monitoring) 🔑 | |
| | [`privacy`](#privacy) | [`export`](#export) | |
| | [`digest`](#digest) | | |
| | [`alerts`](#alerts) | | |
| | [`classify`](#classify) · [`unknown`](#unknown) | | |
| | [`ask`](#ask-opt-in) | | |

**Global option:** `--data-dir PATH` uses a different data folder. Put it
*before* the command, for example `whatsrunning --data-dir ~/wr report`.
`$WHATSRUNNING_HOME` does the same.

Many viewing commands take `--network ID` to choose a home. The ID is the
router's MAC address (see [`networks`](#networks)). Without it, they use the
most recent network.

---

## Monitor

### `detect`

Shows the network you're on: interface, IP, router, Wi-Fi name, and whether
it looks like a phone hotspot. It's read-only.

```bash
npx whatsrunning detect
```

### `discover` 🔑

Lists the devices on the network with an ARP scan. Each device comes with its
IP, MAC, maker and reverse-DNS name.

```bash
sudo npx whatsrunning discover
```

### `spoof` 🔑

The main event. It confirms the network with you, redirects device traffic
through this computer, and shows a live view. Press **Ctrl-C** to stop,
restore the network and print the report.

```bash
sudo npx whatsrunning spoof                    # live view in the terminal
sudo npx whatsrunning spoof --ui               # ...plus the web dashboard
sudo npx whatsrunning spoof --duration 3h      # stop by itself after 3 hours
sudo npx whatsrunning spoof --notify           # desktop notifications for alerts
```

| Flag | What it does |
|---|---|
| `--ui` | Also serves the live dashboard at <http://127.0.0.1:7777> |
| `--host HOST` / `--port PORT` | Where the dashboard listens (default `localhost:7777`) |
| `--duration T` | Stops automatically after `T` (`45s`, `90m`, `3h`) |
| `--notify` | Sends desktop notifications for alerts (warn and above) |
| `--no-ipv6` | Redirects IPv4 only |
| `--no-follow-new` | Doesn't redirect devices that join mid-session |
| `--pcap FILE` | Also saves full packets to a Wireshark-readable file (see below) |
| `--pcap-max-mb N` | Stops recording when the file reaches N MB (default 500) |
| `--pcap-device IP_OR_MAC` | Records only this device. Repeat it for more devices |
| `--unattended` | No prompts or live view. Used by scheduled runs, and only on a network you've confirmed by hand before |

**Full packet capture (opt-in).** Metadata is the default. `--pcap` adds a
`.pcap` file you can open in Wireshark. HTTPS contents in it stay encrypted.

```bash
sudo npx whatsrunning spoof --pcap ~/home.pcap --pcap-max-mb 200 --pcap-device 192.168.1.21
```

### `audit` 🔑

A polite security check of **your own** devices. It does a TCP connect check
of common ports on each device, a few at a time, sending no data. Each open
service gets a plain explanation: telnet, camera streams (RTSP), SMB, RDP,
VNC, MQTT… It also lists your router's UPnP port mappings, and each mapping
is a hole from the internet into your home. Like `spoof`, it asks you to
confirm the router IP first.

```bash
sudo npx whatsrunning audit
sudo npx whatsrunning audit --json
```

---

## Look at what happened

### `ui`

The web dashboard for stored data. It needs no admin rights and listens only
on localhost.

```bash
npx whatsrunning ui                      # http://127.0.0.1:7777
npx whatsrunning ui --demo               # made-up demo data; your data is untouched
npx whatsrunning ui --demo --seed 7      # a different (repeatable) demo dataset
npx whatsrunning ui --port 8080 --network aa:bb:cc:dd:ee:ff
```

### `report`

Prints the stored summary in the terminal: each device, its top domains,
categories, countries and traffic.

```bash
npx whatsrunning report
```

### `apps`

Estimated active time per app (Netflix, YouTube, TikTok, Roblox…), per
device, per day.

```bash
npx whatsrunning apps
npx whatsrunning apps --device "Living Room TV" --days 3
```

### `companies`

Which companies receive data from your house, ranked by contacts and bytes.

```bash
npx whatsrunning companies
```

### `privacy`

A privacy score per device from 0 to 100 (higher is better), with the reason
behind every deduction. The formula is in
[How it works](HOW-IT-WORKS.md#privacy-score).

```bash
npx whatsrunning privacy
```

### `digest`

A plain-English summary of a period. It covers traffic and trend, the busiest
devices, top apps, new devices and countries, alerts, privacy-score changes
and late-night activity.

```bash
npx whatsrunning digest --days 7
npx whatsrunning digest --days 1 --json
```

### `alerts`

Lists the stored alerts from the security watchdog and others.

```bash
npx whatsrunning alerts --since 24h
npx whatsrunning alerts --severity warn
npx whatsrunning alerts --kind threat_intel --json
```

| Flag | |
|---|---|
| `--since WHEN` | `30m`, `24h`, `7d`, or a date like `2026-12-01` |
| `--severity` | Minimum severity: `info`, `warn` or `high` |
| `--kind KIND` | Only one alert type (see [the watchdog](HOW-IT-WORKS.md#security-watchdog)) |
| `--limit N` / `--json` | How many to show, and machine-readable output |

### `classify`

Looks up what any domain is in the knowledge base.

```bash
npx whatsrunning classify nflxvideo.net scribe.logs.roku.com samsungacr.com
```

### `unknown`

The most-contacted domains the knowledge base can't label yet. Use it with
[`label-domain`](#label-domain) to fill the gaps.

```bash
npx whatsrunning unknown --limit 30
npx whatsrunning unknown --all-networks
```

### `ask` (opt-in)

Ask a question about your network in plain English. This is the **only**
feature that sends anything off your machine, and only when you run it. It
sends an aggregated summary to the Claude API. It never sends packets, MAC or
IP addresses, or local names. Before sending, it shows you exactly what will
go out and asks you to confirm.

```bash
export ANTHROPIC_API_KEY=...             # read from the environment, never saved
npx whatsrunning ask "what did the TV do last night?"
npx whatsrunning ask --show-context "..." # print what would be sent; send nothing
npx whatsrunning ask --model claude-opus-5-5 --days 7 "anything unusual this week?"
```

The full list of what is sent is in
[How it works](HOW-IT-WORKS.md#ask-what-gets-sent).

---

## Manage

### `devices`

Lists every device: name, kind, OS, maker, MAC, last IP, last seen, group and
trusted. You can also name, group and trust devices. Each subcommand takes a
MAC or the device's current IP. To clear a name or group, pass `""`.

```bash
npx whatsrunning devices
npx whatsrunning devices rename 192.168.1.21 "Living Room TV"
npx whatsrunning devices group aa:bb:cc:dd:ee:ff Kids
npx whatsrunning devices trust aa:bb:cc:dd:ee:ff      # or: untrust
```

Trusted devices get an extra alert when they talk to a company for the first
time.

### `networks`

Lists every network (home) you've monitored. Each one is stored separately.

```bash
npx whatsrunning networks
npx whatsrunning networks --label aa:bb:cc:dd:ee:ff "Mom's house"
```

### `label-domain`

Adds your own label for a domain. Labels are saved in
`~/.whatsrunning/domains.local.json`. Yours win over the built-in ones and
survive upgrades.

```bash
npx whatsrunning label-domain telemetry.example.com --company Example --category telemetry
npx whatsrunning label-domain telemetry.example.com --remove
```

### `export`

Exports stored data as CSV or JSON.

```bash
npx whatsrunning export --what devices --format csv -o devices.csv
npx whatsrunning export --what events --format json --since 7d -o events.json
```

`--what` can be `devices`, `events`, `traffic`, `domains` or `apps`. Without
`-o`, the export goes to the terminal.

### Scheduled monitoring

Monitors on a timer with nobody at the keyboard. First confirm the network
once by hand, then add a schedule:

```bash
sudo npx whatsrunning spoof                                 # once, to confirm this network's router
sudo npx whatsrunning schedule add --at 18:00 --duration 3h # every day, 6–9 pm
sudo npx whatsrunning schedule add --at 07:00 --duration 1h --days mon,tue,wed,thu,fri
npx whatsrunning schedule list
sudo npx whatsrunning schedule remove <ID>
sudo npx whatsrunning schedule remove --all
```

The job runs through your OS scheduler: **launchd** on macOS, a **systemd
timer** or **cron** on Linux, and **Task Scheduler** on Windows. For safety,
a scheduled run only goes ahead on a network whose router you've confirmed
by hand, and it uses a separate copy of whatsrunning that only admins can
change. [How it works](HOW-IT-WORKS.md#scheduled-runs) has the details.

---

## Downloads

One-time, free downloads into your data folder. None of them needs an
account.

```bash
npx whatsrunning geoip-update    # DB-IP Lite country database (CC-BY)
npx whatsrunning oui-update      # full IEEE list of device makers (~35,000)
npx whatsrunning threat-update   # abuse.ch Feodo Tracker + SSL Blacklist (CC0)
```
