"""whatsrunning threat-update — download free threat-intelligence feeds."""

from __future__ import annotations

import sys

from .. import config, paths


def run(_args) -> None:
    from ..watchdog import settings, threats
    feeds = settings(config.load())["threat_feeds"]
    if not feeds:
        sys.exit("  No threat feeds configured (watchdog.threat_feeds in config.json).")
    print("\n  Downloading threat-intelligence feeds (abuse.ch, free)...")
    results = threats.update(feeds)
    paths.give_back()
    ok = 0
    for name, r in results.items():
        if r["ok"]:
            ok += 1
            print(f"    {name:<10} {r['ips']:>7,} IPs  {r['hosts']:>7,} hosts")
        else:
            print(f"    {name:<10} failed: {r['error']} (kept the previous copy, if any)")
    print(f"  Saved to {threats.threats_dir()}")
    if ok:
        print("  spoof now raises a HIGH alert when a device contacts a listed address.")
    print("  Feodo Tracker and SSL Blacklist data: abuse.ch, CC0 "
          "(https://abuse.ch/terms-of-use/).")
    if not ok:
        sys.exit(1)


def register(subparsers) -> None:
    p = subparsers.add_parser("threat-update",
                              help="download free threat-intel feeds (known malware addresses)")
    p.set_defaults(func=run)
