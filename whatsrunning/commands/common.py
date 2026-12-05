"""Helpers shared by several commands."""

from __future__ import annotations

import sys

from .. import discover, platform
from ..platform import NetworkInfo


def require_admin() -> None:
    if not platform.is_admin():
        sys.exit(platform.admin_hint())


def detect_or_exit() -> NetworkInfo:
    info = platform.detect_network()
    if not info:
        sys.exit("Could not detect a network — are you online?")
    return info


def print_network(info: NetworkInfo) -> None:
    print(f"  You are on {info.where}")
    print(f"  Interface : {info.interface}")
    print(f"  This Mac  : {info.local_ip}")
    print(f"  Router    : {info.gateway_ip}")
    print(f"  Subnet    : {info.cidr}  (~{info.host_count} addresses)")
    if info.hotspot:
        print("\n  ! This Mac is on a phone's Personal Hotspot, not your home network.")
        print("    There are no home devices to see from here — join your home Wi-Fi first.")


def scan_range(info: NetworkInfo) -> str:
    rng = discover.scan_range(info.cidr, info.local_ip)
    if rng != info.cidr:
        print(f"  (subnet is large — scanning the {rng} around this Mac)")
    return rng


def add_network_arg(p) -> None:
    p.add_argument("--network", default=None, metavar="ID",
                   help="which network (router MAC, see `whatsrunning networks`); "
                        "default: the most recent")


def add_bind_args(p) -> None:
    p.add_argument("--host", default="127.0.0.1", help="dashboard bind host (default localhost)")
    p.add_argument("--port", type=int, default=7777, help="dashboard port (default 7777)")
