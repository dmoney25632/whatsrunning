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

# Look up what any domain is (no root, uses the knowledge base)
whatsrunning classify nflxvideo.net scribe.logs.roku.com samsungacr.com
```

A summary looks like this:

```
192.168.1.21  [Samsung TV]  ac:5f:3e:11:22:33
    traffic: 4.8MB up / 1.1GB down
    activity: Video 49%, Tracking! 33%, Ads 18%
    top destinations:
          60x  ipv4.lax.nflxvideo.net           Netflix · video
          40x  samsungacr.com                   Samsung · tracking !
          22x  ads.samsungads.com               Samsung · ads
```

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

## Status

v0.2 — laptop-based monitoring (`detect`, `discover`, `spoof`, `report`,
`classify`) plus a curated domain knowledge base that labels every connection.
Data is stored locally in `~/.whatsrunning/data.db`.

### Known limits (honest ones)

- **WPA3 networks / modern gear** increasingly detect and resist ARP
  redirection; it may be unreliable or not start.
- Routing a whole home through a laptop's Wi-Fi is slower than the real
  router; this is a monitoring tool, not something to leave on permanently.
- Devices that hard-code their own DNS (some TVs, Chromecasts) reveal less.
- macOS and Linux only for now (Windows needs Npcap).
