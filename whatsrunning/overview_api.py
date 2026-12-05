"""Dashboard API routes for the overview and device pages (registered in
server.API_ROUTES).

  /api/overview?network=                headline numbers for today: devices,
                                        traffic, alerts needing attention, top
                                        devices and apps, latest alerts
  /api/household?since=&bucket=&network=
                                        bytes over time across every device,
                                        in buckets of `bucket` seconds
  /api/device_info?mac=&network=        one device: identity with confidence,
                                        the clues behind it, notes, first / last
                                        seen, countries with first contact

In a live session the minutes not yet flushed to disk are added, like
/api/timeline does. Every string here can come from a device on the network;
the dashboard treats it as untrusted text.
"""

from __future__ import annotations

import time
from collections import defaultdict

from . import geo, identity, insights, vendors
from .alerts import alert_explain, alert_text
from .webdata import build_payload

ATTENTION = ("warn", "high")
MAX_POINTS = 2000

# Identity clues shown on the device page, in this order, with friendly labels.
CLUES = [
    ("mdns_name", "Bonjour name"),
    ("mdns_model", "Model identifier"),
    ("mdns_hostname", "Bonjour host name"),
    ("dhcp_hostname", "Host name (DHCP)"),
    ("netbios_name", "Windows (NetBIOS) name"),
    ("dhcp_vendor_class", "DHCP vendor class"),
    ("ssdp_server", "UPnP banner"),
    ("ssdp_type", "UPnP device type"),
    ("mdns_services", "Bonjour services"),
    ("hap_category", "HomeKit category"),
    ("dhcp_fingerprint", "DHCP option list"),
    ("ja4", "TLS fingerprint (JA4)"),
    ("open_ports", "Open ports (from `audit`)"),
]
_MAX_CLUE = 200


def _float(query: dict, name: str, default: float) -> float:
    try:
        return float(query[name])
    except (KeyError, TypeError, ValueError):
        return default


def _midnight(now: float) -> float:
    lt = time.localtime(now)
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))


def _nid(ctx, store, query):
    return ctx.resolve_network(store, query)


def _is_live(ctx, nid) -> bool:
    return ctx.live and nid == ctx.network_id


def _minute_bytes(ctx, store, nid, since: float, until: float | None = None) -> dict:
    """{device key: {minute: [up, down]}} in [since, until), live minutes included."""
    first = int(since // 60)
    last = int((until if until is not None else time.time() + 60) // 60)
    out: dict = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for mac, minute, up, down in store.db.execute(
            "SELECT mac, minute, bytes_up, bytes_down FROM traffic_buckets "
            "WHERE network_id=? AND minute>=? AND minute<?", (nid, first, last)):
        b = out[mac][minute]
        b[0] += up or 0
        b[1] += down or 0
    if _is_live(ctx, nid):
        ip_mac = ctx.stats.ip_to_mac()
        for (ip, minute), (up, down) in ctx.stats.peek_buckets().items():
            if first <= minute < last:
                b = out[ip_mac.get(ip) or f"ip:{ip}"][minute]
                b[0] += up
                b[1] += down
    return out


def _devices(ctx, query) -> list:
    """The dashboard's device list (same as /api/stats) for name / kind lookups."""
    return build_payload(ctx.snapshot(query.get("network")))["devices"]


def api_overview(ctx, query: dict):
    now = time.time()
    today = _midnight(now)
    devices = _devices(ctx, query)
    by_id = {d["id"] or d["ip"]: d for d in devices}
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        out = {"network_id": nid, "live": ctx.live, "demo": getattr(ctx, "demo", False),
               "generated": now, "since": today, "device_count": len(devices),
               "active_today": 0, "bytes_up_today": 0, "bytes_down_today": 0,
               "bytes_today": 0, "bytes_yesterday_by_now": 0,
               "alerts": {"attention": 0, "by_severity": {}, "latest": []},
               "top_devices": [], "top_apps": []}
        if nid is None:
            return out
        per_dev = _minute_bytes(ctx, s, nid, today - 86400)
        cut = int(today // 60)
        cut_y = int((now - 86400) // 60)
        totals = []
        for mac, minutes in per_dev.items():
            up = sum(v[0] for m, v in minutes.items() if m >= cut)
            down = sum(v[1] for m, v in minutes.items() if m >= cut)
            out["bytes_yesterday_by_now"] += sum(v[0] + v[1] for m, v in minutes.items()
                                                 if m < cut and m <= cut_y)
            if up + down:
                totals.append((up + down, up, down, mac))
        out["active_today"] = len(totals)
        out["bytes_up_today"] = sum(t[1] for t in totals)
        out["bytes_down_today"] = sum(t[2] for t in totals)
        out["bytes_today"] = out["bytes_up_today"] + out["bytes_down_today"]
        totals.sort(reverse=True)
        for total, up, down, mac in totals[:6]:
            d = by_id.get(mac, {})
            out["top_devices"].append({"id": mac, "name": d.get("name") or mac,
                                       "kind": d.get("kind", ""), "bytes": total,
                                       "bytes_up": up, "bytes_down": down})

        names = {i: d.get("name") or i for i, d in by_id.items()}
        usage = insights.app_usage(s, nid, days=max(1 / 24, (now - today) / 86400), now=now,
                                   names=names)
        apps: dict = {}
        for dev in usage["devices"]:
            for a in dev["apps"]:
                e = apps.setdefault(a["app"], {"app": a["app"], "category": a["category"],
                                               "minutes": 0, "bytes": 0, "devices": []})
                e["minutes"] += a["minutes"]
                e["bytes"] += a["bytes"]
                e["devices"].append({"id": dev["mac"], "name": dev["name"],
                                     "minutes": a["minutes"]})
        out["top_apps"] = sorted(apps.values(), key=lambda a: -a["minutes"])[:8]

        week = s.query_alerts(nid, since=now - 7 * 86400, limit=100000)
    if _is_live(ctx, nid):
        week += [dict(a) for a in ctx.stats.snapshot().get("alerts", [])
                 if (a.get("ts") or 0) >= now - 7 * 86400]
        seen, uniq = set(), []
        for a in sorted(week, key=lambda a: -(a.get("ts") or 0)):
            k = (round(float(a.get("ts") or 0), 3), a.get("kind"), a.get("ip"), a.get("detail"))
            if k not in seen:
                seen.add(k)
                uniq.append(a)
        week = uniq
    sev: dict = defaultdict(int)
    for a in week:
        sev[a.get("severity") or "info"] += 1
    out["alerts"]["by_severity"] = dict(sev)
    out["alerts"]["attention"] = sum(sev.get(x, 0) for x in ATTENTION)
    for a in week[:5]:
        row = {k: a.get(k) for k in ("ts", "kind", "severity", "mac", "ip")}
        row["name"] = names.get(a.get("mac")) or a.get("name") or ""
        row["text"] = alert_text(a)
        row.update(alert_explain(a))
        out["alerts"]["latest"].append(row)
    return out


def api_household(ctx, query: dict):
    """?since=&bucket=&network= — total bytes per bucket across every device.

    since    epoch seconds (default 24 hours ago)
    bucket   seconds per point, a multiple of 60 (default: about 150 points)
    Gaps are filled with zeros so the series is continuous.
    """
    now = time.time()
    since = _float(query, "since", now - 86400)
    since = max(since, now - 400 * 86400)
    span = max(60.0, now - since)
    bucket = int(_float(query, "bucket", 0) // 60 * 60) or int(max(60, span / 150) // 60 * 60)
    bucket = max(bucket, int(span / MAX_POINTS // 60 * 60) or 60)
    start = int(since // bucket) * bucket
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        per_dev = _minute_bytes(ctx, s, nid, start) if nid else {}
    pts = {}
    for t in range(start, int(now) + 1, bucket):
        pts[t] = [0, 0]
    dev_totals: dict = defaultdict(int)
    for mac, minutes in per_dev.items():
        for minute, (up, down) in minutes.items():
            t = (minute * 60) // bucket * bucket
            if t in pts:
                pts[t][0] += up
                pts[t][1] += down
                dev_totals[mac] += up + down
    return {"network_id": nid, "since": since, "until": now, "bucket": bucket,
            "live": ctx.live,
            "points": [{"ts": t, "bytes_up": v[0], "bytes_down": v[1]}
                       for t, v in sorted(pts.items())],
            "devices": [{"id": m, "bytes": b} for m, b in
                        sorted(dev_totals.items(), key=lambda kv: -kv[1])]}


def api_device_info(ctx, query: dict):
    """?mac=&network= — everything about one device except its traffic."""
    ref = (query.get("mac") or query.get("id") or "").strip().lower()
    if not ref:
        return {"error": "mac is required"}
    snap = ctx.snapshot(query.get("network"))
    meta, key_ip = None, None
    for ip, m in snap.get("devices", {}).items():
        if ref in ((m.get("id") or "").lower(), (m.get("mac") or "").lower(), ip):
            meta, key_ip = dict(m), ip
            break
    if meta is None:
        return {"error": "no such device on this network", "id": ref}
    facts = dict(snap.get("facts", {}).get(key_ip) or {})
    dev_id = meta.get("id") or meta.get("mac") or ref
    first_seen = None
    countries = []
    stored_c: dict = {}
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        if nid:
            row = s.db.execute("SELECT first_seen, last_seen FROM devices "
                               "WHERE network_id=? AND mac=?", (nid, dev_id)).fetchone()
            if row:
                first_seen = row[0]
            stored_c = {code: first for code, first in s.db.execute(
                "SELECT code, first_seen FROM device_countries WHERE network_id=? AND mac=?",
                (nid, dev_id))}
            for f in s.device_facts(nid, dev_id):
                facts.setdefault(f["key"], f["value"])
    for code in sorted(set(stored_c) | set(snap.get("device_countries", {}).get(key_ip) or [])):
        countries.append({"code": code, "name": geo.country_name(code),
                          "first_seen": stored_c.get(code)})
    if "name" in meta and "hostname" not in meta:   # live snapshot: name is rDNS
        meta["hostname"] = meta.get("name") or ""
    ident = identity.identify(meta, facts)
    name = identity.display_name(meta, facts, ident)
    mac = meta.get("mac") or ""
    maker = meta.get("vendor") or (vendors.lookup(mac) if mac else "")
    clues = []
    for k, label in CLUES:
        v = facts.get(k)
        if v:
            v = str(v)
            clues.append({"key": k, "label": label,
                          "value": v if len(v) <= _MAX_CLUE else v[:_MAX_CLUE] + "…"})
    return {
        "id": dev_id, "mac": mac, "ip": meta.get("ip") or key_ip, "name": name,
        "network_id": nid,
        "maker": maker, "private_mac": maker.startswith("randomized"),
        "user_label": meta.get("user_label", ""), "group": meta.get("group", ""),
        "trusted": meta.get("trusted"),
        "kind": ident["kind"] or "", "kind_label": identity.kind_label(ident["kind"]),
        "os": ident["os"] or "", "model": ident["model"] or "",
        "identity": {"confidence": ident["confidence"],
                     "label": identity.confidence_label(ident["confidence"]),
                     "kind_confidence": ident["kind_confidence"],
                     "os_confidence": ident["os_confidence"],
                     "basis": ident["basis"]},
        "clues": clues,
        "first_seen": first_seen,
        "last_seen": snap.get("last_seen", {}).get(key_ip),
        "countries": countries,
    }


ROUTES = {
    "/api/overview": api_overview,
    "/api/household": api_household,
    "/api/device_info": api_device_info,
}
