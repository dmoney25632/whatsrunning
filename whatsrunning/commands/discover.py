"""whatsrunning discover — list the devices on the network (ARP scan)."""

from __future__ import annotations

from .. import discover
from .common import detect_or_exit, print_network, require_admin, scan_range


def run(_args) -> None:
    require_admin()
    info = detect_or_exit()
    print_network(info)
    print("\n  Scanning for devices...")
    devices = discover.scan(scan_range(info), info.interface)
    print(f"\n  Found {len(devices)} device(s):\n")
    for d in devices:
        tag = " (router)" if d.ip == info.gateway_ip else ""
        print(f"    {d.ip:<16} {d.mac:<18} {d.label}{tag}")


def register(subparsers) -> None:
    p = subparsers.add_parser("discover", help="list devices on the network (ARP scan)")
    p.set_defaults(func=run)
