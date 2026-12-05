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

## Requires Python 3.9+

whatsrunning's engine is Python — packet capture needs raw sockets and
`libpcap`, which Node can't do cleanly. **This npm package is a launcher.** On
the first run it finds Python 3, creates a private virtual environment under
`~/.cache/whatsrunning`, installs the bundled engine into it (needs internet
once), and from then on just runs it. You need:

- **Python 3.9+** on your PATH (`brew install python`, or
  `sudo apt install python3 python3-venv`)
- **macOS or Linux** (Windows isn't supported yet — it needs Npcap)

Root is required for capture (`sudo`), the same as Wireshark/tcpdump. The first
`sudo` run does its own one-time setup under root's home.

## What it does

- Inventories every device on the network (IP, MAC, maker, name)
- With your explicit confirmation, observes per-device traffic **metadata**:
  DNS lookups, the site name in HTTPS connections (TLS SNI), bytes up/down, and
  timing — then labels each connection (ads, tracking, telemetry, video, ...)
- A live terminal view and a local web dashboard (`whatsrunning ui`)

It reports **names and volumes, not contents** — HTTPS stays encrypted. Use it
only on a network you own and administer.

Full docs and source: https://github.com/dmoney25632/whatsrunning
