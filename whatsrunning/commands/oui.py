"""whatsrunning oui-update — download the full IEEE list of network-chip makers."""

from __future__ import annotations

import sys

from .. import paths, vendors


def run(_args) -> None:
    print("\n  Downloading the IEEE MA-L (OUI) registry from standards-oui.ieee.org...")
    try:
        path, count = vendors.update_oui()
    except Exception as e:  # noqa: BLE001
        sys.exit(f"  Failed: {e}")
    paths.give_back()
    print(f"  Saved {count:,} makers to {path}")
    print("  Devices are now named by maker even when they're not in the built-in table.")


def register(subparsers) -> None:
    p = subparsers.add_parser("oui-update",
                              help="download the full IEEE list of device makers (MAC prefixes)")
    p.set_defaults(func=run)
