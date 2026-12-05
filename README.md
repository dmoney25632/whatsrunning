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

```bash
python3 -m venv .venv
./.venv/bin/pip install -e .
```

## Use

```bash
# 1. See the network you're on (read-only, no root)
whatsrunning detect

# 2. Inventory the devices on it
sudo whatsrunning discover

# 3. Monitor the network (it shows you the network and asks you to confirm
#    by typing the router's IP, then lists the devices and asks again)
sudo whatsrunning spoof

# 4. Reprint the summary any time
whatsrunning report
```

Root is required for packet capture and ARP, the same as Wireshark/tcpdump.

## Status

v0.1 — laptop-based monitoring (`detect`, `discover`, `spoof`, `report`).
Data is stored locally in `~/.whatsrunning/data.db`.

### Known limits (honest ones)

- **WPA3 networks / modern gear** increasingly detect and resist ARP
  redirection; it may be unreliable or not start.
- Routing a whole home through a laptop's Wi-Fi is slower than the real
  router; this is a monitoring tool, not something to leave on permanently.
- Devices that hard-code their own DNS (some TVs, Chromecasts) reveal less.
- macOS and Linux only for now (Windows needs Npcap).
