"""whatsrunning geoip-update — download the free GeoIP country database."""

from __future__ import annotations

import sys

from .. import paths


def run(_args) -> None:
    from .. import geo
    print("\n  Downloading the GeoIP country database (DB-IP lite, free, CC-BY)...")
    try:
        path = geo.update()
    except Exception as e:  # noqa: BLE001
        sys.exit(f"  Failed: {e}")
    paths.give_back()
    gdb = geo.GeoDB.load()
    count = f"{len(gdb.starts):,}" if gdb else "0"
    print(f"  Saved to {path}")
    print(f"  Loaded {count} IPv4 ranges. Country info is now on in spoof/ui/report.")


def register(subparsers) -> None:
    p = subparsers.add_parser("geoip-update", help="download the free GeoIP country database")
    p.set_defaults(func=run)
