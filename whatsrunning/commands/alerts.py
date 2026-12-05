"""whatsrunning alerts — list stored alerts (no root needed)."""

from __future__ import annotations

import json
import sys
import time

from .. import alerts as alerts_mod
from ..store import Store
from ..watchdog.api import parse_since, severities_at_least
from .common import add_network_arg

_MARK = {"high": "!!", "warn": "! ", "info": "- "}


def run(args) -> None:
    try:
        since = parse_since(args.since)
        sevs = severities_at_least(args.severity)
    except ValueError as e:
        sys.exit(f"  {e}")
    store = Store()
    try:
        nid = args.network or store.latest_network_id()
        rows = store.query_alerts(nid, since=since, severities=sevs, kind=args.kind,
                                  limit=args.limit) if nid else []
    finally:
        store.close()
    if args.json:
        print(json.dumps({"network_id": nid, "alerts": rows}, indent=2, default=str))
        return
    if not rows:
        print("  No alerts" + (" matching those filters." if (since or sevs or args.kind)
                               else " recorded yet."))
        return
    print(f"\n  Alerts for network {nid}  (newest first, {len(rows)} shown)\n")
    for a in rows:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(a["ts"] or 0))
        who = a.get("name") or a.get("ip") or "?"
        print(f"  {_MARK.get(a['severity'], '- ')}{when}  {a['severity']:<4}  {who}  "
              f"[{a['kind']}]")
        print(f"       {alerts_mod.alert_text(a)}")
    print()


def register(subparsers) -> None:
    p = subparsers.add_parser("alerts", help="list stored alerts (security watchdog and others)")
    add_network_arg(p)
    p.add_argument("--since", default=None, metavar="WHEN",
                   help="only alerts newer than this: 30m, 24h, 7d, or a date like 2026-12-01")
    p.add_argument("--severity", default=None, choices=("info", "warn", "high"),
                   help="minimum severity to show (default: all)")
    p.add_argument("--kind", default=None, help="only this alert kind (e.g. threat_intel)")
    p.add_argument("--limit", type=int, default=200, help="at most this many (default 200)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=run)
