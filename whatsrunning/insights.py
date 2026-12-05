"""Turning stored traffic into "what's happening": app time, companies, privacy.

Everything here reads the SQLite store (no capture, no root) and returns plain
JSON-able dicts, shared by the CLI commands and the dashboard API.

App & service usage ("estimated active time")
---------------------------------------------
We never see inside connections, so "watched Netflix for 47 minutes" is an
estimate built from two stored signals:

  * app touches   -- connection-feed events (DNS lookups, TLS names, new
                     connections) whose host belongs to an app in
                     data/apps.json. Shared CDNs never identify an app.
  * active minutes -- per-device minutes with at least ACTIVE_BYTES of traffic
                     (traffic_buckets).

Per device, walking its touch/active minutes in order:

  1. A gap of more than GAP_MINUTES with neither traffic nor touches ends the
     session; nothing carries across it.
  2. A minute is attributed to every app touched within the last GAP_MINUTES,
     plus the app touched most recently in the session (so a long stream that
     only looked its server up once keeps counting while traffic continues).
  3. That minute's bytes are split evenly between the apps it is attributed to.

Results are grouped per local calendar day. Events are pruned after
`retention_days` (default 7), so app time only reaches back that far.

Companies & privacy score
-------------------------
"Contacts" are DNS lookups + TLS connections (the same counts `report` uses),
labeled by the knowledge base. Bytes per company come from flows whose remote
IP was named by a DNS answer or TLS SNI.

Privacy score (0-100, higher = less data leaving for ads/tracking), per device:

    penalty = 100 * (1.0*tracking + 0.6*ads + 0.5*telemetry + 0.4*analytics)
              (each term is that category's share of the device's contacts)
            + 10 if the device contacted any high-risk category
              (cross-site tracking / TV content recognition)
            + 2 per distinct ads/tracking/telemetry/analytics company (max 20)
    score   = clamp(100 - penalty, 0, 100), rounded

Grades: 80+ good, 50-79 fair, below 50 poor. A device needs MIN_CONTACTS
contacts to be scored. Every penalty is returned as a reason line.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from functools import lru_cache

from . import knowledge, vendors

try:
    from importlib.resources import files as _files
except ImportError:  # pragma: no cover
    _files = None

GAP_MINUTES = 5          # a quiet gap longer than this ends a session
ACTIVE_BYTES = 2048      # a minute with at least this much traffic counts as active
MIN_CONTACTS = 5         # contacts needed before a device gets a privacy score

PRIVACY_WEIGHTS = {"tracking": 1.0, "ads": 0.6, "telemetry": 0.5, "analytics": 0.4}
HIGH_RISK_PENALTY = 10
PER_COMPANY_PENALTY = 2
COMPANY_PENALTY_CAP = 20

SHARED_INFRA = ("akamai", "cloudfront.net", "fastly", "amazonaws.com", "googleapis.com",
                "gstatic.com", "fbcdn.net", "edgekey.net", "edgesuite.net", "azureedge.net",
                "cloudflare")


# -- app matching -------------------------------------------------------------

class AppMatcher:
    """Most-specific-first suffix match of a hostname to an app name."""

    def __init__(self, data: dict):
        self.apps: dict = data.get("apps", {})
        self.exclude = {s.lower() for s in data.get("exclude", [])}
        self.suffixes: dict = {}
        for name, meta in self.apps.items():
            for dom in meta.get("domains", []):
                self.suffixes[dom.lower()] = name

    def category(self, app: str) -> str:
        return self.apps.get(app, {}).get("category", "other")

    def match(self, host: str | None) -> str | None:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return None
        labels = host.split(".")
        for i in range(len(labels) - 1):
            suffix = ".".join(labels[i:])
            if suffix in self.exclude:
                return None
            app = self.suffixes.get(suffix)
            if app:
                return app
        return None


@lru_cache(maxsize=1)
def app_matcher() -> AppMatcher:
    if _files is not None:
        raw = _files("whatsrunning").joinpath("data/apps.json").read_text()
    else:  # pragma: no cover
        from pathlib import Path
        raw = (Path(__file__).parent / "data" / "apps.json").read_text()
    return AppMatcher(json.loads(raw))


def app_for(host: str | None) -> str | None:
    return app_matcher().match(host)


# -- store helpers ----------------------------------------------------------------

def resolve_network(store, network_id: str | None) -> str | None:
    return network_id or store.latest_network_id()


def device_names(store, network_id: str) -> dict:
    """{device key: display name} -- your label, else hostname, else maker."""
    out = {}
    for mac, ip, vendor, name, ulabel in store.db.execute(
            "SELECT mac, ip, vendor, name, user_label FROM devices WHERE network_id=?",
            (network_id,)):
        real_mac = "" if mac.startswith("ip:") else mac
        out[mac] = (ulabel or name or vendor or (vendors.lookup(real_mac) if real_mac else "")
                    or ip or mac)
    return out


def display_names(store, network_id: str) -> dict:
    """{device key: the display name used everywhere (identity.display_name)}.

    Used by the dashboard API; the CLI and `ask` keep device_names()."""
    snap = store.to_snapshot(network_id)
    return {meta.get("id") or k: meta.get("name") or k for k, meta in snap["devices"].items()}


def name_for(names: dict, mac: str) -> str:
    return names.get(mac) or (mac[3:] if mac.startswith("ip:") else mac)


def dns_answer_map(store, network_id: str) -> dict:
    return dict(store.db.execute(
        "SELECT ip, name FROM dns_answers WHERE network_id=?", (network_id,)).fetchall())


def iter_event_hosts(store, network_id: str, since: float, until: float,
                     mac: str | None = None):
    """Yield (ts, mac, host) for feed events in [since, until) with a known host."""
    answers = dns_answer_map(store, network_id)
    sql = ("SELECT ts, mac, host, remote_ip FROM events WHERE network_id=? AND ts>=? AND ts<?")
    args: list = [network_id, since, until]
    if mac:
        sql += " AND mac=?"
        args.append(mac.strip().lower())
    for ts, m, host, rip in store.db.execute(sql + " ORDER BY ts", args):
        host = host or (answers.get(rip) if rip else None)
        if host:
            yield ts, m, host


def load_buckets(store, network_id: str, since: float, until: float,
                 mac: str | None = None) -> dict:
    """{mac: {minute: bytes}} for [since, until)."""
    sql = ("SELECT mac, minute, bytes_up, bytes_down FROM traffic_buckets "
           "WHERE network_id=? AND minute>=? AND minute<?")
    args: list = [network_id, int(since // 60), int(until // 60) + 1]
    if mac:
        sql += " AND mac=?"
        args.append(mac.strip().lower())
    out: dict = defaultdict(dict)
    for m, minute, up, down in store.db.execute(sql, args):
        if minute * 60 < until:
            out[m][minute] = (up or 0) + (down or 0)
    return out


def _day(minute: int) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(minute * 60))


# -- sessionizing -------------------------------------------------------------------

def attribute_minutes(touches, buckets: dict, gap: int = GAP_MINUTES,
                      active_bytes: int = ACTIVE_BYTES) -> dict:
    """One device's minutes -> apps. See the module docstring for the rules.

    touches  iterable of (minute, app)
    buckets  {minute: bytes}
    returns  {app: {minute: attributed bytes}}
    """
    by_minute: dict = defaultdict(set)
    for minute, app in touches:
        by_minute[int(minute)].add(app)
    active = {m for m, b in buckets.items() if b >= active_bytes}
    last_touch: dict = {}
    foreground = None
    prev = None
    out: dict = defaultdict(dict)
    for m in sorted(set(by_minute) | active):
        if prev is not None and m - prev > gap:
            last_touch.clear()
            foreground = None
        prev = m
        now_apps = by_minute.get(m)
        if now_apps:
            for app in now_apps:
                last_touch[app] = m
            if foreground not in now_apps:
                foreground = sorted(now_apps)[0]
        apps = {a for a, t in last_touch.items() if m - t <= gap}
        if foreground:
            apps.add(foreground)
        if not apps:
            continue
        share = buckets.get(m, 0) / len(apps)
        for a in apps:
            out[a][m] = share
    return out


def app_usage(store, network_id: str | None = None, mac: str | None = None,
              days: float = 7, now: float | None = None, names: dict | None = None) -> dict:
    """Estimated active time per app, per device, per local day.

    `names` ({device key: name}) overrides device_names() for the "name" fields."""
    nid = resolve_network(store, network_id)
    until = now or time.time()
    since = until - days * 86400
    result = {"network_id": nid, "since": since, "until": until, "days": days,
              "estimate": "estimated active time from app contacts + per-minute traffic",
              "devices": []}
    if nid is None:
        return result
    matcher = app_matcher()
    touches: dict = defaultdict(list)
    for ts, m, host in iter_event_hosts(store, nid, since, until, mac):
        app = matcher.match(host)
        if app:
            touches[m].append((int(ts // 60), app))
    buckets = load_buckets(store, nid, since, until, mac) if touches else {}
    names = names if names is not None else device_names(store, nid)
    for m in sorted(touches):
        per_app = attribute_minutes(touches[m], buckets.get(m, {}))
        apps = []
        for app, minutes in per_app.items():
            daily: dict = {}
            for minute, b in minutes.items():
                d = daily.setdefault(_day(minute), {"date": _day(minute), "minutes": 0,
                                                    "bytes": 0.0, "first": minute, "last": minute})
                d["minutes"] += 1
                d["bytes"] += b
                d["first"] = min(d["first"], minute)
                d["last"] = max(d["last"], minute)
            day_rows = []
            for d in sorted(daily.values(), key=lambda x: x["date"]):
                day_rows.append({"date": d["date"], "minutes": d["minutes"],
                                 "bytes": int(round(d["bytes"])), "first": d["first"] * 60,
                                 "last": d["last"] * 60 + 60})
            apps.append({"app": app, "category": matcher.category(app),
                         "minutes": len(minutes), "bytes": int(round(sum(minutes.values()))),
                         "first": min(minutes) * 60, "last": max(minutes) * 60 + 60,
                         "days": day_rows})
        if not apps:
            continue
        apps.sort(key=lambda a: (-a["minutes"], a["app"]))
        result["devices"].append({"mac": m, "name": name_for(names, m), "apps": apps,
                                  "total_minutes": sum(a["minutes"] for a in apps)})
    result["devices"].sort(key=lambda d: (-d["total_minutes"], d["name"]))
    return result


def app_usage_rows(usage: dict) -> list:
    """Flatten app_usage() into one row per device/app/day (for export)."""
    rows = []
    for dev in usage["devices"]:
        for app in dev["apps"]:
            for d in app["days"]:
                rows.append({"mac": dev["mac"], "device": dev["name"], "date": d["date"],
                             "app": app["app"], "category": app["category"],
                             "minutes": d["minutes"], "bytes": d["bytes"],
                             "first": d["first"], "last": d["last"]})
    return rows


# -- contacts, companies, privacy --------------------------------------------------

def contact_counts(store, network_id: str, since: float | None = None,
                   until: float | None = None) -> dict:
    """{mac: Counter(host -> contacts)}.

    With no window: lifetime DNS + TLS counts. With a window: connection-feed
    events in it (one per lookup / TLS name / new connection; limited by event
    retention).
    """
    out: dict = defaultdict(Counter)
    if since is None and until is None:
        for table, col in (("dns", "qname"), ("sni", "server_name")):
            for mac, host, c in store.db.execute(
                    f"SELECT mac, {col}, count FROM {table} WHERE network_id=?", (network_id,)):
                out[mac][host] += c or 0
        return out
    for _ts, mac, host in iter_event_hosts(store, network_id, since or 0,
                                           until or time.time() + 1):
        out[mac][host] += 1
    return out


def companies(store, network_id: str | None = None, days: float | None = None,
              now: float | None = None, names: dict | None = None) -> dict:
    """Who gets data from the house: per company, across all devices."""
    nid = resolve_network(store, network_id)
    until = now or time.time()
    since = until - days * 86400 if days else None
    result = {"network_id": nid, "days": days, "companies": [], "unclassified_contacts": 0,
              "unattributed_bytes": 0, "total_bytes": 0}
    if nid is None:
        return result
    names = names if names is not None else device_names(store, nid)
    agg: dict = {}

    def entry(company):
        return agg.setdefault(company, {"company": company, "contacts": 0, "bytes_up": 0,
                                        "bytes_down": 0, "devices": set(),
                                        "categories": Counter(), "hosts": Counter()})

    counts = contact_counts(store, nid, since, until if since else None)
    for mac, hosts in counts.items():
        for host, c in hosts.items():
            lab = knowledge.classify(host)
            if not lab.known or not lab.company:
                result["unclassified_contacts"] += c
                continue
            e = entry(lab.company)
            e["contacts"] += c
            e["devices"].add(mac)
            e["categories"][lab.category] += c
            e["hosts"][lab.matched] += c

    answers = dns_answer_map(store, nid)
    sql = "SELECT mac, remote_ip, bytes_up, bytes_down FROM flows WHERE network_id=?"
    args: list = [nid]
    if since:
        sql += " AND COALESCE(last_seen, 0) >= ?"
        args.append(since)
    for mac, rip, up, down in store.db.execute(sql, args):
        total = (up or 0) + (down or 0)
        result["total_bytes"] += total
        lab = knowledge.classify(answers.get(rip, ""))
        if not lab.known or not lab.company:
            result["unattributed_bytes"] += total
            continue
        e = entry(lab.company)
        e["bytes_up"] += up or 0
        e["bytes_down"] += down or 0
        e["devices"].add(mac)

    for e in agg.values():
        cats = e["categories"]
        top_cat = cats.most_common(1)[0][0] if cats else ""
        result["companies"].append({
            "company": e["company"],
            "contacts": e["contacts"],
            "bytes_up": e["bytes_up"], "bytes_down": e["bytes_down"],
            "bytes": e["bytes_up"] + e["bytes_down"],
            "device_count": len(e["devices"]),
            "devices": sorted(name_for(names, m) for m in e["devices"]),
            "categories": dict(cats.most_common()),
            "main_category": top_cat,
            "risk": knowledge.category_meta(top_cat).get("risk", "unknown") if top_cat else "unknown",
            "top_domains": [h for h, _ in e["hosts"].most_common(5)],
        })
    result["companies"].sort(key=lambda c: (-c["contacts"], -c["bytes"], c["company"]))
    return result


def score_device(hosts: Counter) -> dict:
    """Privacy score for one device's contacts (see module docstring)."""
    total = sum(hosts.values())
    cats: Counter = Counter()
    companies_by_cat: dict = defaultdict(Counter)
    high = Counter()
    for host, c in hosts.items():
        lab = knowledge.classify(host)
        cats[lab.category] += c
        if lab.category in PRIVACY_WEIGHTS and lab.company:
            companies_by_cat[lab.category][lab.company] += c
        if lab.risk == "high":
            high[lab.company or lab.matched or host] += c
    shares = {cat: (cats[cat] / total if total else 0.0) for cat in cats}
    out = {"contacts": total, "shares": {k: round(v, 4) for k, v in shares.items()},
           "score": None, "grade": "not enough data", "reasons": [], "penalties": []}
    if total < MIN_CONTACTS:
        out["reasons"].append(f"only {total} contacts seen (need {MIN_CONTACTS}) -- not scored")
        return out
    penalty = 0.0
    for cat, w in PRIVACY_WEIGHTS.items():
        share = shares.get(cat, 0.0)
        if share <= 0:
            continue
        p = 100 * w * share
        penalty += p
        who = ", ".join(c for c, _ in companies_by_cat[cat].most_common(3))
        label = knowledge.category_meta(cat).get("label", cat).lower()
        out["penalties"].append({"reason": cat, "points": round(p, 1)})
        out["reasons"].append(f"{round(100 * share)}% of contacts are {label}"
                              f"{' (' + who + ')' if who else ''}: -{p:.0f}")
    if high:
        penalty += HIGH_RISK_PENALTY
        who = ", ".join(c for c, _ in high.most_common(3))
        out["penalties"].append({"reason": "high_risk", "points": HIGH_RISK_PENALTY})
        out["reasons"].append(f"contacts a high-risk category (tracking / content "
                              f"recognition: {who}): -{HIGH_RISK_PENALTY}")
    trackers = set()
    for cat in PRIVACY_WEIGHTS:
        trackers.update(companies_by_cat[cat])
    if trackers:
        p = min(COMPANY_PENALTY_CAP, PER_COMPANY_PENALTY * len(trackers))
        penalty += p
        out["penalties"].append({"reason": "companies", "points": p})
        n = len(trackers)
        out["reasons"].append(f"{n} different ad/tracking/telemetry/analytics "
                              f"compan{'y' if n == 1 else 'ies'}: -{p}")
    score = int(round(max(0.0, min(100.0, 100 - penalty))))
    out["score"] = score
    out["grade"] = "good" if score >= 80 else "fair" if score >= 50 else "poor"
    out["tracker_companies"] = sorted(trackers)
    if not out["penalties"]:
        out["reasons"].append("no ads, tracking, telemetry or analytics contacts seen")
    return out


def privacy(store, network_id: str | None = None, days: float | None = None,
            now: float | None = None, names: dict | None = None) -> dict:
    """Per-device privacy scores with the reasoning behind each."""
    nid = resolve_network(store, network_id)
    until = now or time.time()
    since = until - days * 86400 if days else None
    result = {"network_id": nid, "days": days, "formula": PRIVACY_FORMULA, "devices": []}
    if nid is None:
        return result
    names = names if names is not None else device_names(store, nid)
    counts = contact_counts(store, nid, since, until if since else None)
    for mac, hosts in counts.items():
        row = score_device(hosts)
        row.update({"mac": mac, "name": name_for(names, mac)})
        result["devices"].append(row)
    result["devices"].sort(key=lambda d: (d["score"] is None, d["score"] if d["score"]
                                          is not None else 0, d["name"]))
    return result


PRIVACY_FORMULA = (
    "score = 100 - [100 x (1.0 x tracking + 0.6 x ads + 0.5 x telemetry + 0.4 x analytics share "
    "of contacts)] - 10 if any high-risk (tracking / content-recognition) contact - 2 per "
    "distinct ad/tracking/telemetry/analytics company (max 20); clamped 0-100. "
    "80+ good, 50-79 fair, <50 poor.")
