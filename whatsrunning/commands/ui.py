"""whatsrunning ui — web dashboard for stored data (no root)."""

from __future__ import annotations

import shutil
import signal
import tempfile
from pathlib import Path

from .. import server
from .common import add_bind_args, add_network_arg


def run(args) -> None:
    if getattr(args, "demo", False):
        run_demo(args)
        return
    ctx = server.ApiContext(network_id=getattr(args, "network", None))
    print("\n  whatsrunning dashboard — showing stored data (~/.whatsrunning/data.db)")
    server.serve_blocking(ctx, args.host, args.port)


def run_demo(args) -> None:
    """Serve a synthetic dataset from a throwaway SQLite file (never your data)."""
    from .. import demo
    tmp = Path(tempfile.mkdtemp(prefix="whatsrunning-demo-"))

    def _stop(*_):          # SIGTERM: stop like Ctrl-C, so the temp file is removed
        raise KeyboardInterrupt
    try:
        signal.signal(signal.SIGTERM, _stop)
    except (ValueError, AttributeError):   # not the main thread / no SIGTERM
        pass
    try:
        info = demo.generate(tmp / "demo.db", seed=args.seed)
        ctx = server.ApiContext(db_path=info["path"], network_id=getattr(args, "network", None),
                                demo=True)
        print("\n  whatsrunning dashboard — DEMO DATA (synthetic, generated for this run)")
        print(f"  {info['devices']} devices on {len(info['networks'])} networks, kept in a "
              "temporary file that is deleted when you stop.")
        server.serve_blocking(ctx, args.host, args.port)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(subparsers) -> None:
    p = subparsers.add_parser("ui", help="open the web dashboard for stored data (no root)")
    add_bind_args(p)
    add_network_arg(p)
    p.add_argument("--demo", action="store_true",
                   help="show a realistic synthetic dataset instead of your data "
                        "(generated into a temporary file; your own data is never touched)")
    p.add_argument("--seed", type=int, default=7,
                   help="random seed for --demo (same seed, same demo data)")
    p.set_defaults(func=run)
