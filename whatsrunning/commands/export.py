"""whatsrunning export — stored data as CSV or JSON."""

from __future__ import annotations

import sys
import time

from .. import export
from ..store import Store
from .common import add_network_arg


def run(args) -> None:
    try:
        since = export.parse_since(args.since)
    except ValueError as e:
        sys.exit(f"  {e}")
    store = Store()
    try:
        nid, rows = export.collect(store, args.what, args.network, since)
    finally:
        store.close()
    meta = {"what": args.what, "network_id": nid, "since": since, "exported": time.time()}
    text = export.render(rows, args.format, meta)
    try:
        path = export.write(text, args.output)
    except OSError as e:
        sys.exit(f"  Could not write {args.output}: {e}")
    if path is not None:
        print(f"  Wrote {len(rows)} {args.what} rows to {path}", file=sys.stderr)


def register(subparsers) -> None:
    p = subparsers.add_parser("export", help="export stored data as CSV or JSON")
    add_network_arg(p)
    p.add_argument("--what", choices=export.WHAT, default="devices",
                   help="what to export (default devices)")
    p.add_argument("--format", choices=export.FORMATS, default="csv", help="default csv")
    p.add_argument("--since", default=None,
                   help="only data since: 7d, 12h, 2024-05-01, 2024-05-01T18:00")
    p.add_argument("-o", "--output", default="-", metavar="FILE",
                   help="output file (default: stdout)")
    p.set_defaults(func=run)
