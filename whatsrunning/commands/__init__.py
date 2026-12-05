"""CLI subcommands. Each module exposes `register(subparsers)`, which adds its
parser(s) with `subparsers.add_parser(...)` and sets `func` via
`set_defaults(func=...)`; `func(args)` runs the command.

To add a command: write `commands/<name>.py`, then add it to ALL below.
"""

from __future__ import annotations

from . import classify, detect, discover, geoip, networks, report, schedule, spoof, ui
from . import alerts, audit, threat_update
from . import apps, ask, companies, digest, export, kb
from . import devices, oui

ALL = [
    detect,
    discover,
    spoof,
    report,
    ui,
    networks,
    geoip,
    classify,
    threat_update,
    audit,
    alerts,
    apps,
    companies,
    digest,
    kb,
    export,
    ask,
    schedule,
    devices,
    oui,
]
