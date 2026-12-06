# Setup guide

[← Back to README](../README.md) · [Commands](COMMANDS.md) · [How it works](HOW-IT-WORKS.md)

This guide takes you from nothing to a live view of your home network. It
should take about ten minutes.

- [What you need](#what-you-need)
- [macOS](#-macos)
- [Linux](#-linux)
- [Windows 11](#-windows-11)
- [Your first monitoring session](#your-first-monitoring-session)
- [Optional extras](#optional-extras)
- [Troubleshooting](#troubleshooting)
- [Uninstalling](#uninstalling)

---

## What you need

| | |
|---|---|
| **A laptop or desktop** | It needs to be on your home network. Wi-Fi or Ethernet both work. |
| **Node.js 18+** | Provides `npx`, which downloads and runs whatsrunning. Get it from [nodejs.org](https://nodejs.org). |
| **Python 3.9+** | The engine that captures packets is written in Python. |
| **Admin rights** | Watching traffic needs them, the same as Wireshark or tcpdump. Viewing stored data does not. |
| **A network you own** | Only monitor a network you own and run. See [the README](../README.md#-use-it-only-on-a-network-you-own). |

You don't install a package yourself. The first time you run
`npx whatsrunning`, it creates a private Python environment and installs its
engine there. This takes about a minute. Later runs start right away.

---

## 🍎 macOS

**1. Install Node.js and Python** (skip any you already have):

```bash
brew install node python
```

No Homebrew? Download the installers from [nodejs.org](https://nodejs.org)
and [python.org](https://www.python.org/downloads/macos/).

**2. Check it works.** This step is read-only and needs no admin rights:

```bash
npx whatsrunning detect
```

You should see your network: its interface, IP address, router and Wi-Fi
name. If it says you're on a **Personal Hotspot**, join your home Wi-Fi
first. A hotspot has no home devices to see.

**3. Try the dashboard with demo data:**

```bash
npx whatsrunning ui --demo
```

Open <http://127.0.0.1:7777>. Press Ctrl-C when you're done.

**4. Monitor your network:**

```bash
sudo npx whatsrunning spoof --ui
```

Continue at [Your first monitoring session](#your-first-monitoring-session).

> The Wi-Fi name may show as hidden unless your terminal app has Location
> Services permission. This only affects the label; nothing else changes.

---

## 🐧 Linux

**1. Install Node.js and Python.** On Debian or Ubuntu:

```bash
sudo apt install nodejs npm python3 python3-venv
```

On Fedora:

```bash
sudo dnf install nodejs python3
```

The `python3-venv` package matters on Debian and Ubuntu. Without it, the
first run can't create its Python environment.

**2. Check it works:**

```bash
npx whatsrunning detect
```

**3. Monitor:**

```bash
sudo npx whatsrunning spoof --ui
```

If `sudo` can't find `npx` (common with nvm), pass your PATH through:

```bash
sudo env "PATH=$PATH" npx whatsrunning spoof --ui
```

> **Docker or ufw users:** these can set the firewall's FORWARD policy to
> DROP. Devices then lose internet while `spoof` runs. Check first with
> `sudo iptables -S FORWARD | head -1`. If it says `-P FORWARD DROP`, don't
> run `spoof` on that machine yet. See the
> [known issues](../README.md#known-issues-in-06).

---

## 🪟 Windows 11

**1. Install Python 3** from [python.org](https://www.python.org/downloads/windows/).
On the first installer screen, tick **"Add python.exe to PATH"**.

**2. Install Node.js** (LTS) from [nodejs.org](https://nodejs.org).

**3. Install [Npcap](https://npcap.com)**, which Windows needs for packet
capture. The default options are fine. You do **not** need "WinPcap
API-compatible mode" or "Support raw 802.11 traffic".

**4. Open Terminal as Administrator.** Right-click Start, then choose
**Terminal (Admin)**.

**5. Check it works, then monitor:**

```powershell
npx whatsrunning detect
npx whatsrunning spoof --ui
```

There's no `sudo` on Windows; running as Administrator does the same job.
Your data lives in `%LOCALAPPDATA%\whatsrunning`.

> Some Windows editions also need the **Routing and Remote Access** service
> before forwarding fully takes effect. whatsrunning checks that forwarding
> was switched on and tells you if it wasn't.

---

## Your first monitoring session

When you run `spoof`, this happens:

1. **It shows you the network** (router, your IP, Wi-Fi name) and asks you to
   **type the router's IP address** to confirm. This is a safety check, so you
   don't start monitoring the wrong network by mistake.
2. **It lists the devices** it found.
3. **The live view starts.** Devices are sorted by traffic, along with the
   sites each one is reaching. Add `--ui` to also get the web dashboard at
   <http://127.0.0.1:7777>.
4. **Press Ctrl-C to stop.** It restores the network, saves the session and
   prints a full report. **Wait until you see "Network restored"** before
   closing the terminal.

Everything is saved every 30 seconds to `~/.whatsrunning/` (or
`%LOCALAPPDATA%\whatsrunning` on Windows). Afterwards you can look at it with
no admin rights:

```bash
npx whatsrunning ui        # the dashboard
npx whatsrunning report    # a summary in the terminal
npx whatsrunning devices   # what everything is
```

**Tips for a good first session**

- Run it for at least 20–30 minutes while people use their devices. Apps,
  privacy scores and the digest get better as history builds.
- Give devices names you'll recognise:
  `npx whatsrunning devices rename 192.168.1.21 "Living Room TV"`.
- To stop after a set time, use `sudo npx whatsrunning spoof --duration 2h`.

---

## Optional extras

All of these are one-time downloads into your data folder. None needs an
account or an API key.

```bash
npx whatsrunning geoip-update    # countries per device, plus "new country" alerts
npx whatsrunning oui-update      # every device maker (full IEEE list)
npx whatsrunning threat-update   # known-malware address lists for the watchdog
```

To monitor on a schedule (for example every evening at 6 pm), see
[Scheduled monitoring](COMMANDS.md#scheduled-monitoring).

---

## Troubleshooting

<details>
<summary><b>"needs Python 3.9+ on your PATH"</b></summary>

Install Python as shown above, then open a **new** terminal. On Windows,
re-run the Python installer, choose **Modify**, and tick **"Add Python to
environment variables"**. Check with `python3 --version`, or `py -3
--version` on Windows.

</details>

<details>
<summary><b>"could not create a Python virtual environment"</b></summary>

Debian and Ubuntu split this into its own package:
`sudo apt install python3-venv`.

</details>

<details>
<summary><b>"This needs root" / "needs Administrator rights"</b></summary>

`spoof`, `discover` and `audit` capture packets, so they need admin rights.
On macOS and Linux, add `sudo` in front. On Windows, open Terminal as
Administrator. Viewing commands (`ui`, `report`, `devices`, `apps`…) don't
need it.

</details>

<details>
<summary><b>"packet capture on Windows needs Npcap"</b></summary>

Install it from [npcap.com](https://npcap.com), then open a new
Administrator terminal.

</details>

<details>
<summary><b>I only see my own computer / very few devices</b></summary>

- Make sure you're on the home network, not a hotspot or guest network.
  `npx whatsrunning detect` tells you.
- Some routers, mesh systems and WPA3 networks block the redirection
  whatsrunning uses. When that happens, devices still work but their traffic
  doesn't pass through your laptop. See
  [Known limits](HOW-IT-WORKS.md#known-limits).
- Devices asleep on battery (phones, tablets) appear when they wake up.

</details>

<details>
<summary><b>Devices lost internet while monitoring</b></summary>

Stop with **Ctrl-C** and wait for "Network restored". If something went
wrong (the terminal was closed, or the process was killed):

- Toggle Wi-Fi off and on, on the affected devices. Their caches clear right
  away.
- On the monitoring computer, turn forwarding back off. On macOS, run
  `sudo sysctl -w net.inet.ip.forwarding=0`, or just reboot.
- On Linux with Docker or ufw, see the note in the [Linux](#-linux) section.

</details>

<details>
<summary><b>The dashboard won't open</b></summary>

It listens only on `127.0.0.1:7777`, so open it on the same computer. If
another program uses port 7777, choose another port with `--port 8080`.

</details>

<details>
<summary><b>npm shows an old version</b></summary>

`npx` can keep an old copy in its cache. Force the latest with
`npx whatsrunning@latest detect`.

</details>

---

## Uninstalling

```bash
npx whatsrunning schedule remove --all   # only if you set up scheduled runs (needs sudo/admin)
```

Then delete these folders:

| What | macOS / Linux | Windows |
|---|---|---|
| Your data | `~/.whatsrunning` | `%LOCALAPPDATA%\whatsrunning` |
| The engine | `~/.cache/whatsrunning` | `%LOCALAPPDATA%\whatsrunning\venv` |
