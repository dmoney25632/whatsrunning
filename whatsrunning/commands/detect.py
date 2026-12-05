"""whatsrunning detect — show the network this machine is on (read-only)."""

from __future__ import annotations

from .common import detect_or_exit, print_network


def run(_args) -> None:
    print_network(detect_or_exit())


def register(subparsers) -> None:
    p = subparsers.add_parser("detect", help="show the network you're on (read-only)")
    p.set_defaults(func=run)
