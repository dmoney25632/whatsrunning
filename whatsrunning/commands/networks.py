"""whatsrunning networks — list the networks with stored data (one per router)."""

from __future__ import annotations

import time

from ..store import Store


def run(args) -> None:
    store = Store()
    try:
        if args.label is not None:
            store.set_network_label(args.label[0], args.label[1])
            print(f"  Labeled {args.label[0]} as {args.label[1]!r}")
            return
        nets = store.networks()
    finally:
        store.close()
    if not nets:
        print("  No networks recorded yet.")
        return
    for n in nets:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(n["last_seen"] or 0))
        print(f"  {n['id']:<20} {n['label'] or '':<28} {n['device_count']:>3} devices  "
              f"last seen {when}")


def register(subparsers) -> None:
    p = subparsers.add_parser("networks", help="list networks with stored data")
    p.add_argument("--label", nargs=2, metavar=("ID", "LABEL"), default=None,
                   help="name a network, e.g. --label aa:bb:cc:dd:ee:ff Home")
    p.set_defaults(func=run)
