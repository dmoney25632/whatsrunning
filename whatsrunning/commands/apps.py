"""whatsrunning apps — estimated time per app / service, per device, per day."""

from __future__ import annotations

import json
import sys
import time

from .. import insights
from ..store import Store
from .common import add_network_arg


def _hm(minutes: int) -> str:
    return f"{minutes}m" if minutes < 60 else f"{minutes // 60}h{minutes % 60:02d}m"


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def resolve_device(store, network_id, device: str | None) -> str | None:
    """--device accepts a MAC, an IP, or a device name / label (case-insensitive)."""
    if not device:
        return None
    nid = insights.resolve_network(store, network_id)
    d = device.strip().lower()
    if nid is None:
        return d
    names = insights.device_names(store, nid)
    if d in names:
        return d
    if f"ip:{d}" in names:
        return f"ip:{d}"
    hits = [mac for mac, name in names.items() if name.lower() == d]
    if len(hits) == 1:
        return hits[0]
    for mac, ip in store.db.execute("SELECT mac, ip FROM devices WHERE network_id=?", (nid,)):
        if ip == d:
            return mac
    sys.exit(f"  No device {device!r} on this network (use a MAC, IP or a name from `report`).")


def render(usage: dict) -> str:
    lines = []
    if not usage["devices"]:
        lines.append("  No app activity found in this period.")
        lines.append("  (App time comes from the connection feed, kept for "
                     "`retention_days`, default 7.)")
        return "\n".join(lines)
    lines.append(f"Estimated active time per app -- last {usage['days']:g} day(s)")
    for dev in usage["devices"]:
        lines.append("")
        lines.append(f"{dev['name']}  ({dev['mac']})  total ~{_hm(dev['total_minutes'])}")
        for app in dev["apps"]:
            first = time.strftime("%m-%d %H:%M", time.localtime(app["first"]))
            last = time.strftime("%m-%d %H:%M", time.localtime(app["last"]))
            lines.append(f"    {app['app']:<24} {_hm(app['minutes']):>7}  {_human(app['bytes']):>9}"
                         f"   {first} -> {last}")
            if len(app["days"]) > 1:
                for d in app["days"]:
                    lines.append(f"        {d['date']}  {_hm(d['minutes']):>7}  "
                                 f"{_human(d['bytes']):>9}")
    lines.append("")
    lines.append("Estimate: minutes with traffic while the device was in touch with that app's")
    lines.append("servers (a gap of more than 5 minutes ends a session). Contents stay encrypted.")
    return "\n".join(lines)


def run(args) -> None:
    store = Store()
    try:
        mac = resolve_device(store, args.network, args.device)
        usage = insights.app_usage(store, args.network, mac=mac, days=args.days)
    finally:
        store.close()
    print(json.dumps(usage, indent=2) if args.json else render(usage))


def register(subparsers) -> None:
    p = subparsers.add_parser("apps", help="estimated time per app/service (Netflix, TikTok, ...)")
    add_network_arg(p)
    p.add_argument("--device", default=None, metavar="MAC",
                   help="only this device (MAC, IP or name)")
    p.add_argument("--days", type=float, default=7, help="how far back (default 7)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.set_defaults(func=run)
