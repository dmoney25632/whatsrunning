"""whatsrunning ui — web dashboard for stored data (no root)."""

from __future__ import annotations

from .. import server
from .common import add_bind_args, add_network_arg


def run(args) -> None:
    ctx = server.ApiContext(network_id=getattr(args, "network", None))
    print("\n  whatsrunning dashboard — showing stored data (~/.whatsrunning/data.db)")
    server.serve_blocking(ctx, args.host, args.port)


def register(subparsers) -> None:
    p = subparsers.add_parser("ui", help="open the web dashboard for stored data (no root)")
    add_bind_args(p)
    add_network_arg(p)
    p.set_defaults(func=run)
