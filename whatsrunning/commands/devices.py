"""whatsrunning devices — list devices and keep your own notes on them.

    whatsrunning devices [--network ID]          list
    whatsrunning devices rename MAC|IP "Living Room TV"   ("" clears)
    whatsrunning devices group  MAC|IP Kids               ("" clears)
    whatsrunning devices trust  MAC|IP
    whatsrunning devices untrust MAC|IP
"""

from __future__ import annotations

import argparse
import sys
import time

from .. import devices, identity
from ..store import Store
from .common import add_network_arg


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def _list(store, network_id) -> None:
    rows = devices.listing(store, network_id)
    if not rows:
        print("  No devices recorded yet.")
        return
    print(f"  {'NAME':<28} {'KIND':<16} {'OS':<12} {'VENDOR':<20} {'MAC':<18} "
          f"{'LAST IP':<16} {'LAST SEEN':<16} {'GROUP':<10} TRUSTED")
    for r in rows:
        kind = identity.kind_label(r["kind"]) if r["kind"] else ""
        if kind and r["confidence"] < 0.5:
            kind += "?"
        trusted = {True: "yes", False: "no"}.get(r["trusted"], "")
        print(f"  {r['name'][:28]:<28} {kind[:16]:<16} {r['os'][:12]:<12} "
              f"{r['vendor'][:20]:<20} {r['mac'] or r['id']:<18} {r['ip']:<16} "
              f"{_when(r['last_seen']):<16} {r['group'][:10]:<10} {trusted}")
    print("\n  '?' = a low-confidence guess. Rename with: "
          "whatsrunning devices rename <MAC or IP> \"Name\"")


def run(args) -> None:
    store = Store()
    try:
        action = getattr(args, "action", None)
        if not action:
            _list(store, args.network)
            return
        fields = {
            "rename": {"label": getattr(args, "value", None)},
            "group": {"group": getattr(args, "value", None)},
            "trust": {"trusted": True},
            "untrust": {"trusted": False},
        }[action]
        try:
            out = devices.update(store, args.network, args.device, **fields)
        except devices.DeviceError as e:
            sys.exit(f"  {e}")
        what = {"rename": f"named {out['user_label']!r}" if out["user_label"] else "name cleared",
                "group": f"in group {out['group']!r}" if out["group"] else "group cleared",
                "trust": "trusted", "untrust": "not trusted"}[action]
        print(f"  {out['id']}: {what}")
    finally:
        store.close()


def register(subparsers) -> None:
    p = subparsers.add_parser("devices", help="list devices; name, group and trust them")
    add_network_arg(p)
    sub = p.add_subparsers(dest="action")
    r = sub.add_parser("rename", help="give a device your own name (\"\" clears it)")
    r.add_argument("device", help="MAC address or current IP")
    r.add_argument("value", metavar="NAME")
    g = sub.add_parser("group", help="put a device in a group, e.g. Kids (\"\" clears it)")
    g.add_argument("device", help="MAC address or current IP")
    g.add_argument("value", metavar="GROUP")
    for name, text in (("trust", "mark a device as trusted"),
                       ("untrust", "mark a device as not trusted")):
        t = sub.add_parser(name, help=text)
        t.add_argument("device", help="MAC address or current IP")
    for sp in (r, g) + tuple(sub.choices[n] for n in ("trust", "untrust")):
        # SUPPRESS: don't overwrite a --network given before the action
        sp.add_argument("--network", default=argparse.SUPPRESS, metavar="ID",
                        help="which network (default: the most recent)")
    p.set_defaults(func=run)
