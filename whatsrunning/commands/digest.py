"""whatsrunning digest — a plain-English summary of the last N days."""

from __future__ import annotations

import json

from .. import digest
from ..store import Store
from .common import add_network_arg


def run(args) -> None:
    store = Store()
    try:
        d = digest.build(store, args.network, days=args.days)
    finally:
        store.close()
    print(json.dumps(d, indent=2) if args.json else digest.render(d))


def register(subparsers) -> None:
    p = subparsers.add_parser("digest", help="plain-English summary of the last N days")
    add_network_arg(p)
    p.add_argument("--days", type=float, default=7, help="period length (default 7)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.set_defaults(func=run)
