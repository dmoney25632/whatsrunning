"""whatsrunning report — print the summary from stored data."""

from __future__ import annotations

from .. import report
from ..store import Store
from .common import add_network_arg


def run(args) -> None:
    store = Store()
    try:
        print(report.summary(store, getattr(args, "network", None)))
    finally:
        store.close()


def register(subparsers) -> None:
    p = subparsers.add_parser("report", help="print the stored summary")
    add_network_arg(p)
    p.set_defaults(func=run)
