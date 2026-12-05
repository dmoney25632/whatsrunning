"""A plain-English summary of the last N days (`whatsrunning digest`).

build() gathers the numbers (JSON-able, also served at /api/digest); render()
turns them into a short readable report. Compares against the N days before
for traffic and privacy changes.
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict

from . import geo, insights

NIGHT_HOURS = range(0, 5)          # midnight to 5am, local time
NIGHT_MIN_MINUTES = 10             # at least this much night activity to mention it
PRIVACY_CHANGE_POINTS = 10         # score change worth mentioning


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _minutes(m: int) -> str:
    return f"{m} min" if m < 60 else f"{m // 60} h {m % 60:02d} min"


def _traffic(store, nid, since, until) -> dict:
    out: Counter = Counter()
    for mac, b in store.db.execute(
            "SELECT mac, SUM(bytes_up + bytes_down) FROM traffic_buckets "
            "WHERE network_id=? AND minute>=? AND minute<? GROUP BY mac",
            (nid, int(since // 60), int(until // 60))):
        out[mac] = b or 0
    return out


def _night_minutes(store, nid, since, until) -> Counter:
    out: Counter = Counter()
    for mac, minute in store.db.execute(
            "SELECT mac, minute FROM traffic_buckets WHERE network_id=? AND minute>=? "
            "AND minute<? AND bytes_up + bytes_down >= ?",
            (nid, int(since // 60), int(until // 60), insights.ACTIVE_BYTES)):
        if time.localtime(minute * 60).tm_hour in NIGHT_HOURS:
            out[mac] += 1
    return out


def build(store, network_id: str | None = None, days: float = 7,
          now: float | None = None, names: dict | None = None) -> dict:
    nid = insights.resolve_network(store, network_id)
    until = now or time.time()
    since = until - days * 86400
    prev_since = since - days * 86400
    out = {"network_id": nid, "days": days, "since": since, "until": until,
           "total_bytes": 0, "previous_total_bytes": 0, "busiest": [], "apps": [],
           "new_devices": [], "new_countries": [], "alerts": {"count": 0, "by_severity": {},
                                                                  "recent": []},
           "privacy_changes": [], "unusual_hours": []}
    if nid is None:
        return out
    names = names if names is not None else insights.device_names(store, nid)

    cur = _traffic(store, nid, since, until)
    prev = _traffic(store, nid, prev_since, since)
    out["total_bytes"] = int(sum(cur.values()))
    out["previous_total_bytes"] = int(sum(prev.values()))
    for mac, b in cur.most_common(5):
        out["busiest"].append({"mac": mac, "name": insights.name_for(names, mac),
                               "bytes": int(b), "previous_bytes": int(prev.get(mac, 0))})

    usage = insights.app_usage(store, nid, days=days, now=until, names=names)
    for dev in usage["devices"]:
        out["apps"].append({"mac": dev["mac"], "name": dev["name"],
                            "top": [{"app": a["app"], "minutes": a["minutes"],
                                     "bytes": a["bytes"]} for a in dev["apps"][:3]]})

    for mac, ip, first in store.db.execute(
            "SELECT mac, ip, first_seen FROM devices WHERE network_id=? AND first_seen>=? "
            "AND first_seen<? ORDER BY first_seen", (nid, since, until)):
        out["new_devices"].append({"mac": mac, "ip": ip, "name": insights.name_for(names, mac),
                                   "first_seen": first})

    for mac, code, first in store.db.execute(
            "SELECT mac, code, first_seen FROM device_countries WHERE network_id=? "
            "AND first_seen>=? AND first_seen<? ORDER BY first_seen", (nid, since, until)):
        out["new_countries"].append({"mac": mac, "name": insights.name_for(names, mac),
                                     "code": code, "country": geo.country_name(code),
                                     "first_seen": first})

    sev: Counter = Counter()
    recent = []
    for ts, kind, severity, name, detail, amac in store.db.execute(
            "SELECT ts, kind, severity, name, detail, mac FROM alerts WHERE network_id=? AND ts>=? "
            "AND ts<? ORDER BY ts DESC", (nid, since, until)):
        sev[severity or "info"] += 1
        if len(recent) < 10:
            text = (f"reached a new country: {geo.country_name(detail)}"
                    if kind == "new_country" else (detail or kind))
            recent.append({"ts": ts, "kind": kind, "severity": severity,
                           "name": names.get(amac) or name, "mac": amac, "text": text})
    out["alerts"] = {"count": sum(sev.values()), "by_severity": dict(sev), "recent": recent}

    now_p = {d["mac"]: d for d in
             insights.privacy(store, nid, days=days, now=until, names=names)["devices"]}
    was_p = {d["mac"]: d for d in
             insights.privacy(store, nid, days=days, now=since, names=names)["devices"]}
    for mac, d in now_p.items():
        if d["score"] is None:
            continue
        before = was_p.get(mac, {}).get("score")
        if before is None or abs(d["score"] - before) >= PRIVACY_CHANGE_POINTS:
            out["privacy_changes"].append({"mac": mac, "name": d["name"], "score": d["score"],
                                           "previous": before, "grade": d["grade"],
                                           "reasons": d["reasons"][:3]})
    out["privacy_changes"].sort(key=lambda c: (c["previous"] is None,
                                               -(abs(c["score"] - (c["previous"] or 0)))))

    night = _night_minutes(store, nid, since, until)
    night_prev = _night_minutes(store, nid, prev_since, since)
    for mac, m in night.most_common():
        before = night_prev.get(mac, 0)
        if m >= NIGHT_MIN_MINUTES and (before == 0 or m >= 2 * before):
            out["unusual_hours"].append({"mac": mac, "name": insights.name_for(names, mac),
                                         "night_minutes": m, "previous_night_minutes": before})
    return out


def render(d: dict) -> str:
    days = d["days"]
    span = f"{days:g} day" + ("" if days == 1 else "s")
    lines = []
    if d["network_id"] is None:
        return "No data recorded yet -- run `sudo whatsrunning spoof` first."
    when = time.strftime("%b %d", time.localtime(d["since"])) + " - " + \
        time.strftime("%b %d", time.localtime(d["until"]))
    lines.append(f"whatsrunning digest -- the last {span} ({when})")
    lines.append("")
    total, before = d["total_bytes"], d["previous_total_bytes"]
    trend = ""
    if before:
        pct = round(100 * (total - before) / before)
        trend = f" ({'up' if pct >= 0 else 'down'} {abs(pct)}% from the {span} before)"
    lines.append(f"Your network moved {_human(total)}{trend}.")
    if d["busiest"]:
        parts = [f"{b['name']} ({_human(b['bytes'])})" for b in d["busiest"][:3]]
        lines.append("Busiest devices: " + ", ".join(parts) + ".")

    if d["apps"]:
        lines.append("")
        lines.append("What they were used for (estimated active time):")
        for dev in d["apps"][:8]:
            parts = [f"{a['app']} {_minutes(a['minutes'])}" for a in dev["top"]]
            lines.append(f"  - {dev['name']}: " + ", ".join(parts))

    lines.append("")
    if d["new_devices"]:
        names = ", ".join(n["name"] for n in d["new_devices"][:8])
        more = len(d["new_devices"]) - 8
        lines.append(f"New devices ({len(d['new_devices'])}): {names}"
                     + (f" and {more} more" if more > 0 else "") + ".")
    else:
        lines.append("No new devices joined.")
    if d["new_countries"]:
        by_dev: dict = defaultdict(list)
        for c in d["new_countries"]:
            by_dev[c["name"]].append(c["country"])
        lines.append("New countries: " + "; ".join(
            f"{n} reached {', '.join(cs)}" for n, cs in by_dev.items()) + ".")
    else:
        lines.append("No device reached a new country.")

    a = d["alerts"]
    if a["count"]:
        sev = ", ".join(f"{v} {k}" for k, v in sorted(a["by_severity"].items()))
        lines.append(f"Alerts: {a['count']} ({sev}).")
        for r in a["recent"][:5]:
            lines.append(f"  - {r['name'] or ''}: {r['text']}".replace("  - : ", "  - "))
    else:
        lines.append("No alerts.")

    if d["privacy_changes"]:
        lines.append("")
        lines.append("Privacy changes:")
        for c in d["privacy_changes"][:6]:
            if c["previous"] is None:
                head = f"{c['name']}: privacy score {c['score']} ({c['grade']}), newly scored"
            else:
                word = "improved" if c["score"] > c["previous"] else "worsened"
                head = (f"{c['name']}: privacy score {word} {c['previous']} -> {c['score']} "
                        f"({c['grade']})")
            lines.append(f"  - {head}")
            for r in c["reasons"][:2]:
                lines.append(f"      {r}")

    if d["unusual_hours"]:
        lines.append("")
        lines.append("Unusual hours (active between midnight and 5am):")
        for u in d["unusual_hours"][:6]:
            prev = u["previous_night_minutes"]
            ctx = f"vs {prev} min the {span} before" if prev else "none the period before"
            lines.append(f"  - {u['name']}: {_minutes(u['night_minutes'])} ({ctx})")

    lines.append("")
    lines.append("Names and volumes only -- contents stay encrypted. "
                 "App time is an estimate from contacts + traffic.")
    return "\n".join(lines)
