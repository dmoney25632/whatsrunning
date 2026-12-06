# whatsrunning

See what every device on **your own** home network is talking to — from your
laptop, with no router changes and no extra hardware.

```bash
npx whatsrunning detect        # show the network you're on
sudo npx whatsrunning discover # list the devices on it
sudo npx whatsrunning spoof    # monitor it live in your terminal
```

Or install it so `whatsrunning` is always on your PATH:

```bash
npm install -g whatsrunning
```

> **0.6 known issues:** stop `spoof` with **Ctrl-C** and wait for "Network
> restored" — don't close the terminal while it runs, or the network restore
> can be skipped. On Linux with Docker/ufw, forwarded traffic may be dropped.
> Details: [Known issues](https://github.com/dmoney25632/whatsrunning#known-issues-in-06-read-before-running-spoof).

## Requires Python 3.9+

whatsrunning's engine is Python — packet capture needs raw sockets and
`libpcap`, which Node can't do cleanly. **This npm package is a launcher.** On
the first run it finds Python 3, creates a private virtual environment
(`~/.cache/whatsrunning` on macOS/Linux, `%LOCALAPPDATA%\whatsrunning\venv` on
Windows), installs the bundled engine into it (needs internet once), and from
then on just runs it. You need:

- **Python 3.9+** on your PATH (`brew install python`;
  `sudo apt install python3 python3-venv`; or python.org on Windows with
  "Add to PATH")
- **macOS, Linux or Windows 11**. On **Windows**, packet capture also needs
  [Npcap](https://npcap.com) — install it with the default options (you do
  **not** need "WinPcap API-compatible mode" or "Support raw 802.11 traffic").

Capture needs elevation, the same as Wireshark/tcpdump: `sudo` on macOS/Linux,
or an **Administrator** terminal on Windows. On macOS/Linux the first `sudo`
run does its own one-time setup; on Windows the setup lives under your user's
`%LOCALAPPDATA%`.

## What it does

- Inventories every device on the network (IP, MAC, maker, name)
- With your explicit confirmation, observes per-device traffic **metadata**:
  DNS lookups, the site name in HTTPS connections (TLS SNI), bytes up/down, and
  timing — then labels each connection (ads, tracking, telemetry, video, ...)
- A live terminal view and a local web dashboard (`whatsrunning ui`)

It reports **names and volumes, not contents** — HTTPS stays encrypted. Use it
only on a network you own and administer.

Full docs and source: https://github.com/dmoney25632/whatsrunning
