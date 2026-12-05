"""whatsrunning companies / privacy — who gets data from your house."""

from __future__ import annotations

import json

from .. import insights
from ..store import Store
from .apps import _human
from .common import add_network_arg


def render_companies(res: dict, limit: int) -> str:
    rows = res["companies"]
    if not rows:
        return "  No labeled traffic yet."
    lines = ["Who gets data from your house" +
             (f" (last {res['days']:g} days)" if res["days"] else " (all stored data)"), ""]
    lines.append(f"  {'company':<28} {'contacts':>8} {'data':>9} {'devices':>7}  what for")
    for c in rows[:limit]:
        cats = ", ".join(list(c["categories"])[:3])
        flag = " !" if c["risk"] == "high" else ""
        lines.append(f"  {c['company'][:28]:<28} {c['contacts']:>8} {_human(c['bytes']):>9} "
                     f"{c['device_count']:>7}  {cats}{flag}")
    if len(rows) > limit:
        lines.append(f"  ... and {len(rows) - limit} more (--limit)")
    lines.append("")
    if res["unclassified_contacts"]:
        lines.append(f"  {res['unclassified_contacts']} contacts went to domains not in the "
                     "knowledge base (see `whatsrunning unknown`).")
    if res["total_bytes"]:
        pct = 100 * res["unattributed_bytes"] / res["total_bytes"]
        pct_s = "<1" if 0 < pct < 1 else str(round(pct))
        lines.append(f"  {pct_s}% of bytes couldn't be tied to a company (no DNS/TLS name for "
                     "the remote IP).")
    lines.append("  '!' = mostly a high-privacy-impact category (tracking / content recognition).")
    return "\n".join(lines)


def render_privacy(res: dict) -> str:
    if not res["devices"]:
        return "  No traffic recorded yet."
    lines = ["Privacy score per device (100 = nothing sent to ads/tracking/telemetry)", ""]
    for d in res["devices"]:
        score = " --" if d["score"] is None else f"{d['score']:>3}"
        lines.append(f"  {score}  {d['grade']:<15} {d['name']}  ({d['contacts']} contacts)")
        for r in d["reasons"]:
            lines.append(f"         - {r}")
    lines.append("")
    lines.append("  Formula: " + res["formula"])
    return "\n".join(lines)


def run_companies(args) -> None:
    store = Store()
    priv = None
    try:
        res = insights.companies(store, args.network, days=args.days)
        if args.privacy:
            priv = insights.privacy(store, args.network, days=args.days)
    finally:
        store.close()
    if args.json:
        print(json.dumps({"companies": res, "privacy": priv} if priv else res, indent=2))
        return
    print(render_companies(res, args.limit))
    if priv:
        print()
        print(render_privacy(priv))


def run_privacy(args) -> None:
    store = Store()
    try:
        res = insights.privacy(store, args.network, days=args.days)
    finally:
        store.close()
    print(json.dumps(res, indent=2) if args.json else render_privacy(res))


def register(subparsers) -> None:
    p = subparsers.add_parser("companies", help="which companies get data from your house")
    add_network_arg(p)
    p.add_argument("--days", type=float, default=None,
                   help="only the last N days (default: all stored data)")
    p.add_argument("--limit", type=int, default=25, help="rows to show (default 25)")
    p.add_argument("--privacy", action="store_true", help="also show per-device privacy scores")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.set_defaults(func=run_companies)

    q = subparsers.add_parser("privacy", help="per-device privacy score, with the reasons")
    add_network_arg(q)
    q.add_argument("--days", type=float, default=None,
                   help="only the last N days (default: all stored data)")
    q.add_argument("--json", action="store_true", help="print JSON")
    q.set_defaults(func=run_privacy)
