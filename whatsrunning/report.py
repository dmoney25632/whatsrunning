"""Plain-text summaries of what was captured, read back from SQLite.

Uses the knowledge base to label every site and to break each device's
activity down by category (ads, tracking, video, ...).
"""

from __future__ import annotations

from collections import Counter

from .store import Store
from . import vendors, knowledge, geo


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def _names_for(db, table: str, ip: str) -> Counter:
    col = "server_name" if table == "sni" else "qname"
    rows = db.execute(
        f"SELECT {col}, count FROM {table} WHERE client_ip=?", (ip,)
    ).fetchall()
    return Counter({name: c for name, c in rows})


def _category_breakdown(names: Counter) -> list[tuple[str, int]]:
    cats: Counter = Counter()
    for name, count in names.items():
        cats[knowledge.classify(name).category] += count
    return cats.most_common()


def summary(store: Store) -> str:
    db = store.db
    lines: list[str] = []

    devices = db.execute(
        "SELECT ip, mac, vendor, name FROM devices ORDER BY ip"
    ).fetchall()
    flow_ips = {r[0] for r in db.execute("SELECT DISTINCT client_ip FROM flows")}
    known_ips = {d[0] for d in devices}
    for ip in sorted(flow_ips - known_ips):
        devices.append((ip, "", "", ""))

    if not devices:
        return "No traffic captured yet."

    lines.append("=" * 68)
    lines.append("whatsrunning — per-device summary")
    lines.append("=" * 68)

    overall_companies: Counter = Counter()

    for ip, mac, vendor, name in devices:
        label = name or vendor or vendors.lookup(mac) or "unknown device"
        up, down = db.execute(
            "SELECT COALESCE(SUM(bytes_up),0), COALESCE(SUM(bytes_down),0) "
            "FROM flows WHERE client_ip=?", (ip,)
        ).fetchone()

        sni = _names_for(db, "sni", ip)
        dns = _names_for(db, "dns", ip)
        combined = sni + dns

        lines.append("")
        lines.append(f"{ip}  [{label}]  {mac}")
        lines.append(f"    traffic: {_human(up)} up / {_human(down)} down")

        breakdown = _category_breakdown(combined)
        total = sum(c for _, c in breakdown)
        if total:
            parts = []
            for cat, c in breakdown:
                meta = knowledge.category_meta(cat)
                tag = meta.get("label", cat)
                risk = meta.get("risk", "unknown")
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

        codes = [r[0] for r in db.execute(
            "SELECT code FROM device_countries WHERE ip=? ORDER BY code", (ip,))]
        if codes:
            names = ", ".join(geo.country_name(c) for c in codes)
            lines.append(f"    countries: {names}")

    alert_rows = db.execute(
        "SELECT kind, name, detail FROM alerts ORDER BY ts DESC LIMIT 20").fetchall()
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
