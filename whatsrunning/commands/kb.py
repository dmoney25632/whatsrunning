"""whatsrunning unknown / label-domain — grow the knowledge base from your data.

`unknown` lists the most-contacted domains the knowledge base can't label yet,
grouped by registrable domain, so you can triage them. `label-domain` writes
your own label to ~/.whatsrunning/domains.local.json, which is merged over the
bundled data/domains.json (yours wins).
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict

from .. import knowledge, paths
from ..store import Store
from .common import add_network_arg

# Second-level suffixes under which the registrable domain has three labels.
_TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp",
              "ne.jp", "or.jp", "co.nz", "co.kr", "com.br", "com.cn", "net.cn", "com.mx",
              "co.in", "com.tw", "com.hk", "co.za", "com.sg", "com.tr", "com.ar"}
_LOCAL = (".local", ".lan", ".home", ".arpa", ".internal", ".localdomain")


def base_domain(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def unknown_domains(store, network_id: str | None = None, all_networks: bool = False) -> list:
    """Unclassified domains, grouped by registrable domain, most-contacted first."""
    sql_parts = []
    args: list = []
    nid = None if all_networks else (network_id or store.latest_network_id())
    for table, col in (("dns", "qname"), ("sni", "server_name")):
        q = f"SELECT mac, {col}, count FROM {table}"
        if nid is not None:
            q += " WHERE network_id=?"
            args.append(nid)
        sql_parts.append(q)
    groups: dict = defaultdict(lambda: {"contacts": 0, "devices": set(), "hosts": Counter()})
    for mac, host, c in store.db.execute(" UNION ALL ".join(sql_parts), args):
        h = (host or "").strip().lower().rstrip(".")
        if not h or "." not in h or h.endswith(_LOCAL) or knowledge.classify(h).known:
            continue
        g = groups[base_domain(h)]
        g["contacts"] += c or 0
        g["devices"].add(mac)
        g["hosts"][h] += c or 0
    out = [{"domain": d, "contacts": g["contacts"], "device_count": len(g["devices"]),
            "hosts": [h for h, _ in g["hosts"].most_common(3)]} for d, g in groups.items()]
    out.sort(key=lambda r: (-r["contacts"], r["domain"]))
    return out


def run_unknown(args) -> None:
    store = Store()
    try:
        rows = unknown_domains(store, args.network, args.all_networks)
    finally:
        store.close()
    if args.json:
        print(json.dumps(rows[:args.limit], indent=2))
        return
    if not rows:
        print("  Every contacted domain is labeled. Nice.")
        return
    print(f"  {'contacts':>8} {'devices':>7}  domain  (example hosts)")
    for r in rows[:args.limit]:
        ex = ", ".join(h for h in r["hosts"] if h != r["domain"])
        print(f"  {r['contacts']:>8} {r['device_count']:>7}  {r['domain']}"
              + (f"  ({ex})" if ex else ""))
    if len(rows) > args.limit:
        print(f"  ... {len(rows) - args.limit} more (--limit)")
    print("\n  Label one:  whatsrunning label-domain DOMAIN --company NAME --category CATEGORY")
    print("  Categories: " + ", ".join(k for k in knowledge.knowledge_base().categories
                                        if k != "other"))


def label_domain(host: str, company: str | None, category: str | None,
                 remove: bool = False) -> dict:
    """Add/replace (or remove) an entry in the local override file. Returns it."""
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or "." not in host or " " in host:
        raise ValueError(f"{host!r} doesn't look like a domain name")
    path = knowledge.local_path()
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    domains = data.setdefault("domains", {})
    if remove:
        if domains.pop(host, None) is None:
            raise ValueError(f"{host} has no local label")
        entry = {}
    else:
        cats = knowledge.knowledge_base().categories
        if category not in cats or category == "other":
            raise ValueError(f"unknown category {category!r}; use one of: "
                             + ", ".join(k for k in cats if k != "other"))
        if not company or not company.strip():
            raise ValueError("--company is required")
        entry = {"company": company.strip(), "category": category}
        domains[host] = entry
    data.setdefault("_comment", "Your own domain labels, merged over whatsrunning's bundled "
                                "knowledge base. Edit freely or use `whatsrunning label-domain`.")
    path.parent.mkdir(parents=True, exist_ok=True)
    # Atomic, never follows a symlink, yours even under sudo (fchown'd temp file).
    paths.atomic_write(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode=0o644)
    knowledge.reload()
    return entry


def run_label(args) -> None:
    try:
        label_domain(args.host, args.company, args.category, remove=args.remove)
    except ValueError as e:
        sys.exit(f"  {e}")
    lab = knowledge.classify(args.host)
    if args.remove:
        print(f"  Removed your label for {args.host}; now: {lab.describe()}")
    else:
        print(f"  Saved: {lab.describe()}  (risk: {lab.risk})")
    print(f"  ({knowledge.local_path()})")


def register(subparsers) -> None:
    p = subparsers.add_parser("unknown", help="most-contacted domains the knowledge base "
                                              "can't label yet")
    add_network_arg(p)
    p.add_argument("--all-networks", action="store_true", help="look across every network")
    p.add_argument("--limit", type=int, default=30, help="rows to show (default 30)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.set_defaults(func=run_unknown)

    q = subparsers.add_parser("label-domain", help="label a domain yourself (saved in "
                                                   "~/.whatsrunning/domains.local.json)")
    q.add_argument("host", help="domain suffix, e.g. telemetry.example.com or example.com")
    q.add_argument("--company", default=None, help="who runs it")
    q.add_argument("--category", default=None,
                   help="ads, tracking, telemetry, analytics, video, cdn, services, ...")
    q.add_argument("--remove", action="store_true", help="delete your label for HOST")
    q.set_defaults(func=run_label)
