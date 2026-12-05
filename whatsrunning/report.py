"""Plain-text summaries of what was captured, read back from SQLite.

Uses the knowledge base to label every site and to break each device's
activity down by category (ads, tracking, video, ...).
"""

from __future__ import annotations

from collections import Counter

from .store import Store
from . import identity, vendors, knowledge, geo  # noqa: F401


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def _category_breakdown(names: Counter) -> list[tuple[str, int]]:
    cats: Counter = Counter()
    for name, count in names.items():
        cats[knowledge.classify(name).category] += count
    return cats.most_common()


def _ip_sort(key: str):
    parts = key.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts), key)
    return (1, (), key)


def summary(store: Store, network_id: str | None = None) -> str:
    """Per-device summary for one network (default: the most recent one)."""
    snap = store.to_snapshot(network_id)
    lines: list[str] = []

    keys = set(snap["devices"]) | set(snap["bytes_up"]) | set(snap["bytes_down"]) \
        | set(snap["sni"]) | set(snap["dns"])
    devices = sorted(keys, key=_ip_sort)
    if not devices:
        return "No traffic captured yet."

    lines.append("=" * 68)
    lines.append("whatsrunning — per-device summary")
    lines.append("=" * 68)

    overall_companies: Counter = Counter()

    for ip in devices:
        meta = snap["devices"].get(ip, {})
        mac = meta.get("mac", "")
        who = identity.annotate(dict(meta), snap.get("facts", {}).get(ip))
        label = who["name"]
        up = snap["bytes_up"].get(ip, 0)
        down = snap["bytes_down"].get(ip, 0)

        combined = Counter(snap["sni"].get(ip, {})) + Counter(snap["dns"].get(ip, {}))

        lines.append("")
        lines.append(f"{ip}  [{label}]  {mac}")
        what = [x for x in (identity.kind_label(who["kind"]), who["os"], who["model"]) if x]
        if what:
            lines.append(f"    looks like: {' · '.join(what)}  "
                         f"({identity.confidence_label(who['identity_confidence'])} confidence)")
        lines.append(f"    traffic: {_human(up)} up / {_human(down)} down")

        breakdown = _category_breakdown(combined)
        total = sum(c for _, c in breakdown)
        if total:
            parts = []
            for cat, c in breakdown:
                cmeta = knowledge.category_meta(cat)
                tag = cmeta.get("label", cat)
                risk = cmeta.get("risk", "unknown")
                mark = "!" if risk == "high" else ""
                parts.append(f"{tag}{mark} {round(100*c/total)}%")
            lines.append("    activity: " + ", ".join(parts))

        # Top destinations across both HTTPS (SNI) and DNS lookups.
        top = combined.most_common(8)
        if top:
            lines.append("    top destinations:")
            for name, c in top:
                lab = knowledge.classify(name)
                if lab.known:
                    note = f"{lab.company} · {lab.category}"
                    if lab.risk == "high":
                        note += " !"
                    overall_companies[lab.company] += c
                else:
                    note = "unclassified"
                lines.append(f"        {c:>4}x  {name:<32} {note}")

        codes = snap["device_countries"].get(ip, [])
        if codes:
            names = ", ".join(geo.country_name(c) for c in codes)
            lines.append(f"    countries: {names}")

    alert_rows = [(a["kind"], a["name"], a["detail"]) for a in snap["alerts"][:20]]
    if alert_rows:
        lines.append("")
        lines.append("-" * 68)
        lines.append("Alerts:")
        for kind, name, detail in alert_rows:
            if kind == "new_country":
                lines.append(f"    ! {name} reached a new country: {geo.country_name(detail)}")
            elif kind == "new_device":
                lines.append(f"    + {name} {detail}")
            else:
                lines.append(f"    - {name}: {detail}")

    if overall_companies:
        lines.append("")
        lines.append("-" * 68)
        lines.append("Most-contacted companies (all devices):")
        for company, c in overall_companies.most_common(10):
            lines.append(f"    {c:>5}x  {company}")

    lines.append("")
    lines.append("=" * 68)
    lines.append("'!' = high-privacy-impact category (tracking / content recognition).")
    lines.append("Note: contents stay encrypted. These are names and volumes only.")
    return "\n".join(lines)
