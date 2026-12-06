<p align="center">
  <img src="docs/images/banner.svg" alt="whatsrunning — see what every device on your home network is talking to" width="100%">
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/whatsrunning"><img alt="npm" src="https://img.shields.io/npm/v/whatsrunning?color=2f81f7&label=npm"></a>
  <a href="https://github.com/dmoney25632/whatsrunning/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/dmoney25632/whatsrunning/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="macOS | Linux | Windows 11" src="https://img.shields.io/badge/runs%20on-macOS%20%7C%20Linux%20%7C%20Windows%2011-30363d">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-3776ab">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-3fb950"></a>
</p>

<p align="center">
  <a href="#-quick-start"><b>Quick start</b></a> ·
  <a href="docs/SETUP.md"><b>Setup guide</b></a> ·
  <a href="docs/COMMANDS.md"><b>Commands</b></a> ·
  <a href="docs/HOW-IT-WORKS.md"><b>How it works</b></a> ·
  <a href="#known-issues-in-06"><b>Known issues</b></a>
</p>

---

Your TV, your phone, the smart plug in the kitchen: they all talk to the
internet all day. **whatsrunning** shows you who they talk to, how much, and
when. It runs on a laptop on your own network, with **no router changes and
no extra hardware**.

<p align="center">
  <img src="docs/images/overview.png" alt="whatsrunning dashboard overview" width="900">
</p>

## ✨ What you get

<table>
<tr>
<td width="50%" valign="top">

**📡 Every device, named**<br>
Each device is found and identified: phone, TV, speaker, camera, console.
Names come from what the device announces about itself (mDNS, DHCP, UPnP,
NetBIOS).

**🌐 Where traffic goes**<br>
DNS lookups, HTTPS and HTTP/3 site names, bytes up and down, and countries.
IPv4 and IPv6 are both covered.

**🎬 App time**<br>
Estimated minutes per app, per device, per day: Netflix, YouTube, TikTok,
Roblox, Spotify and more.

</td>
<td width="50%" valign="top">

**🕵️ Privacy score**<br>
The share of each device's traffic that is ads, tracking and telemetry, and
the companies that receive it.

**🚨 Security watchdog**<br>
Alerts for new devices, contact with known-bad addresses, logins sent
without encryption, scanning, upload spikes and activity at odd hours.

**📊 Local dashboard**<br>
A web dashboard that runs live while you monitor. Data is stored in SQLite
on your machine and never leaves it.

</td>
</tr>
</table>

> **Metadata only.** whatsrunning sees *which* sites a device reaches and how
> much data moves. It does not see page contents, messages or passwords;
> HTTPS keeps those encrypted.

## 🚀 Quick start

You need **[Node.js](https://nodejs.org)** (for `npx`) and **Python 3.9+**.
Then:

```bash
npx whatsrunning ui --demo
```

That opens a dashboard full of made-up demo data at
<http://127.0.0.1:7777>, so you can look around before monitoring anything.
To watch **your own** network:

<details open>
<summary><b>🍎 macOS</b></summary>

```bash
npx whatsrunning detect          # check you're on your home Wi-Fi
sudo npx whatsrunning spoof --ui # monitor + live dashboard
```

Open <http://127.0.0.1:7777>. Press **Ctrl-C** in the terminal to stop. The
network is restored before the prompt comes back.

</details>

<details>
<summary><b>🐧 Linux</b></summary>

```bash
sudo apt install python3 python3-venv   # Debian / Ubuntu
npx whatsrunning detect
sudo npx whatsrunning spoof --ui
```

Using Docker or ufw? Read the [known issues](#known-issues-in-06) first.

</details>

<details>
<summary><b>🪟 Windows 11</b></summary>

1. Install **Python 3** from [python.org](https://www.python.org/downloads/)
   and tick **"Add python.exe to PATH"**.
2. Install **[Npcap](https://npcap.com)** with its default options.
3. Open **Terminal as Administrator**:

```powershell
npx whatsrunning detect
npx whatsrunning spoof --ui
```

</details>

The first run takes a minute while it sets up its Python engine. After that
it starts right away. For full step-by-step instructions and fixes for common
problems, see the **[Setup guide](docs/SETUP.md)**.

## 📸 Screenshots

<table>
<tr>
<td width="50%"><img src="docs/images/device.png" alt="Device page"><br><sub><b>Device page.</b> What it is, its privacy score, traffic, apps and destinations.</sub></td>
<td width="50%"><img src="docs/images/privacy.png" alt="Privacy view"><br><sub><b>Privacy.</b> The companies receiving data from your home.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/devices.png" alt="Devices list"><br><sub><b>Devices.</b> Search, filter and sort everything on the network.</sub></td>
<td width="50%"><img src="docs/images/alerts.png" alt="Alerts"><br><sub><b>Alerts.</b> Each alert comes with a plain-English reason it matters.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/feed.png" alt="Live feed"><br><sub><b>Live feed.</b> Every lookup and connection as it happens.</sub></td>
<td width="50%"><img src="docs/images/digest.png" alt="Weekly digest"><br><sub><b>Weekly digest.</b> The week in one page.</sub></td>
</tr>
</table>

## 🧭 Everyday commands

```bash
npx whatsrunning devices            # what's on the network, and what each thing is
npx whatsrunning apps               # time per app, per device, per day
npx whatsrunning privacy            # privacy score per device, with reasons
npx whatsrunning companies          # who gets data from your house
npx whatsrunning digest --days 7    # plain-English weekly summary
npx whatsrunning alerts --since 24h # what needs attention
npx whatsrunning ui                 # dashboard for stored data (no admin needed)
```

All of these read stored data and need no admin rights. The
**[Commands reference](docs/COMMANDS.md)** covers every command, including
scheduled monitoring, exports, device audits and the opt-in `ask`.

## 🔍 How it works (in one paragraph)

whatsrunning asks the devices on your network to send their traffic through
your laptop on its way to the router (ARP for IPv4, Neighbor Discovery for
IPv6). Your laptop forwards everything, so nothing goes offline. While the
traffic passes, it reads only the metadata. A curated knowledge base of 700+
domains turns names like `samsungacr.com` into *"Samsung · TV
content-recognition tracking"*. When you stop, every device's view of the
router is put back. Details are in **[How it works](docs/HOW-IT-WORKS.md)**.

## 🔒 Use it only on a network you own

This is a tool for monitoring **your own** home network. Redirecting traffic
on a network you don't own or run is against the rules on most networks,
and against the law in many places. Before it changes anything, whatsrunning
shows you the network and asks you to type the router's IP address to
confirm.

Nothing leaves your machine. The one exception is the opt-in `ask` command,
and it shows you exactly what it would send before sending it.

## Known issues in 0.6

An independent review found problems in the capture and restore path that
are not fixed yet. Until they are:

- **Stop `spoof` with Ctrl-C** and wait for "Network restored". Don't close
  the terminal window or kill the process while it runs. On some paths the
  network restore can be skipped. Devices then stay pointed at this computer
  until their ARP/neighbor caches expire, and IP forwarding is left on. To
  clear it, reboot, or run `sudo sysctl -w net.inet.ip.forwarding=0` on macOS.
- A malformed packet from a device on the network can stall capture. If
  `spoof` stops responding to Ctrl-C, end it. Then reboot the computer, or
  toggle Wi-Fi on the affected devices to clear their caches.
- On **Linux with Docker or ufw**, the firewall may drop forwarded traffic,
  and devices lose internet while `spoof` runs. Use `--no-ipv6` and check
  your FORWARD policy first, or don't run it there yet.
- With `--host 0.0.0.0` the dashboard has no login. Keep the default
  (localhost) unless you fully trust the network.

There are more honest limits too. Some modern routers resist redirection, and
devices that use encrypted DNS reveal less. See
[Known limits](docs/HOW-IT-WORKS.md#known-limits).

## 📚 Documentation

| Guide | What's in it |
|---|---|
| **[Setup guide](docs/SETUP.md)** | Installing on macOS, Linux and Windows 11, your first run, troubleshooting |
| **[Commands reference](docs/COMMANDS.md)** | Every command and flag, with examples |
| **[How it works](docs/HOW-IT-WORKS.md)** | Capture, device identification, knowledge base, watchdog, privacy score, dashboard, data storage |
| **[Developing](docs/DEVELOPING.md)** | Running from source, tests, architecture, publishing a release |

## 🤝 Contributing

The easiest way to help is the **domain knowledge base**. It's a plain JSON
file, [`whatsrunning/data/domains.json`](whatsrunning/data/domains.json), and
each entry you add makes every report easier to read. To find domains that
still need a label:

```bash
npx whatsrunning unknown --limit 30
```

Device fingerprints
([`data/fingerprints.json`](whatsrunning/data/fingerprints.json)) and app
definitions ([`data/apps.json`](whatsrunning/data/apps.json)) work the same
way. See [Developing](docs/DEVELOPING.md) to run the tests.

## License

[MIT](LICENSE) © 2026 Dayton Runyan
