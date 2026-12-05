"""Export stored data as CSV or JSON (`whatsrunning export`).

What can be exported (one network at a time):

  devices  one row per device: identity, your labels, totals, countries
  events   the connection feed (hosts filled in from DNS answers)
  traffic  bytes per device per minute
  domains  per device, every DNS / TLS name with counts and its label
  apps     estimated app time per device per day (see insights.py)
"""

from __future__ import annotations

import csv
import datetime
import io
import json
import re
import time
from pathlib import Path

from . import insights, knowledge, paths

WHAT = ("devices", "events", "traffic", "domains", "apps")
FORMATS = ("csv", "json")


def parse_since(value: str | None, now: float | None = None) -> float | None:
    """'7d', '12h', '30m', '2024-05-01', '2024-05-01T18:00', or unix seconds."""
    if value is None or value == "":
        return None
    now = now or time.time()
    v = value.strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([dhm])", v, re.I)
    if m:
        n, unit = float(m.group(1)), m.group(2).lower()
        return now - n * {"d": 86400, "h": 3600, "m": 60}[unit]
    try:
        return float(v)
    except ValueError:
        pass
    try:
        return datetime.datetime.fromisoformat(v).timestamp()
    except ValueError:
        raise ValueError(f"can't read --since {value!r}; use e.g. 7d, 12h, 2024-05-01 "
                         "or 2024-05-01T18:00") from None


def _iso(ts) -> str:
    if ts is None:
        return ""
    return datetime.datetime.fromtimestamp(float(ts)).isoformat(timespec="seconds")


def _devices(store, nid, since):
    names = insights.device_names(store, nid)
    totals = {m: (u or 0, d or 0) for m, u, d in store.db.execute(
        "SELECT mac, SUM(bytes_up), SUM(bytes_down) FROM flows WHERE network_id=? GROUP BY mac",
        (nid,))}
    countries: dict = {}
    for mac, code in store.db.execute(
            "SELECT mac, code FROM device_countries WHERE network_id=? ORDER BY code", (nid,)):
        countries.setdefault(mac, []).append(code)
    sql = ("SELECT mac, ip, vendor, name, user_label, grp, trusted, first_seen, last_seen "
           "FROM devices WHERE network_id=?")
    args: list = [nid]
    if since is not None:
        sql += " AND COALESCE(last_seen, 0) >= ?"
        args.append(since)
    rows = []
    for mac, ip, vendor, name, ulabel, grp, trusted, first, last in store.db.execute(
            sql + " ORDER BY ip", args):
        up, down = totals.get(mac, (0, 0))
        rows.append({"mac": mac, "ip": ip or "", "name": insights.name_for(names, mac),
                     "vendor": vendor or "", "hostname": name or "", "user_label": ulabel or "",
                     "group": grp or "", "trusted": "" if trusted is None else bool(trusted),
                     "first_seen": _iso(first), "last_seen": _iso(last),
                     "bytes_up": up, "bytes_down": down,
                     "countries": " ".join(countries.get(mac, []))})
    return rows


def _events(store, nid, since):
    names = insights.device_names(store, nid)
    answers = insights.dns_answer_map(store, nid)
    rows = []
    for ts, mac, kind, host, rip, rport, proto, b, detail in store.db.execute(
            "SELECT ts, mac, kind, host, remote_ip, remote_port, proto, bytes, detail "
            "FROM events WHERE network_id=? AND ts >= ? ORDER BY ts",
            (nid, since if since is not None else 0)):
        rows.append({"ts": ts, "time": _iso(ts), "mac": mac,
                     "device": insights.name_for(names, mac), "kind": kind,
                     "host": host or answers.get(rip, "") or "", "remote_ip": rip or "",
                     "remote_port": "" if rport is None else rport, "proto": proto or "",
                     "bytes": "" if b is None else b, "detail": detail or ""})
    return rows


def _traffic(store, nid, since):
    names = insights.device_names(store, nid)
    rows = []
    for mac, minute, up, down in store.db.execute(
            "SELECT mac, minute, bytes_up, bytes_down FROM traffic_buckets "
            "WHERE network_id=? AND minute >= ? ORDER BY minute, mac",
            (nid, int((since or 0) // 60))):
        rows.append({"ts": minute * 60, "time": _iso(minute * 60), "mac": mac,
                     "device": insights.name_for(names, mac),
                     "bytes_up": up or 0, "bytes_down": down or 0})
    return rows


def _domains(store, nid, since):
    names = insights.device_names(store, nid)
    rows = []
    for source, table, col in (("dns", "dns", "qname"), ("tls", "sni", "server_name")):
        sql = (f"SELECT mac, {col}, count, first_seen, last_seen FROM {table} "
               "WHERE network_id=?")
        args: list = [nid]
        if since is not None:
            sql += " AND COALESCE(last_seen, 0) >= ?"
            args.append(since)
        for mac, host, c, first, last in store.db.execute(sql, args):
            lab = knowledge.classify(host)
            rows.append({"mac": mac, "device": insights.name_for(names, mac), "host": host,
                         "source": source, "count": c or 0, "company": lab.company,
                         "category": lab.category, "risk": lab.risk,
                         "first_seen": _iso(first), "last_seen": _iso(last)})
    rows.sort(key=lambda r: (r["device"], -r["count"], r["host"]))
    return rows


def _apps(store, nid, since, now=None):
    now = now or time.time()
    days = (now - since) / 86400 if since is not None else 30
    rows = insights.app_usage_rows(insights.app_usage(store, nid, days=days, now=now))
    for r in rows:
        r["first"] = _iso(r["first"])
        r["last"] = _iso(r["last"])
    return rows


_BUILDERS = {"devices": _devices, "events": _events, "traffic": _traffic,
             "domains": _domains, "apps": _apps}


def collect(store, what: str, network_id: str | None = None,
            since: float | None = None) -> tuple:
    """Return (network_id, rows) for one kind of export."""
    if what not in _BUILDERS:
        raise ValueError(f"--what must be one of {', '.join(WHAT)}")
    nid = insights.resolve_network(store, network_id)
    if nid is None:
        return None, []
    return nid, _BUILDERS[what](store, nid, since)


def render(rows: list, fmt: str, meta: dict | None = None) -> str:
    if fmt == "json":
        return json.dumps({**(meta or {}), "count": len(rows), "rows": rows},
                          indent=2, default=str) + "\n"
    if fmt != "csv":
        raise ValueError(f"--format must be one of {', '.join(FORMATS)}")
    buf = io.StringIO()
    fields: list = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    w = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    if fields:
        w.writerow({f: csv_safe(f) for f in fields})
        w.writerows({k: csv_safe(v) for k, v in r.items()} for r in rows)
    return buf.getvalue()


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    """Defuse spreadsheet formula injection in a CSV cell.

    Hostnames, DHCP names and DNS names come from devices on the network, so
    a cell like `=HYPERLINK(...)` could run as a formula when the CSV is opened
    in Excel/Sheets/Numbers. Text starting with = + - @ tab or CR gets a
    leading single quote; numbers are left alone. A bare CR inside a cell is
    turned into LF so the csv writer quotes the cell (it only quotes for the
    "\\n" line terminator) and the row can't be split by a CR-aware reader.
    """
    if not isinstance(value, str):
        return value
    if value.startswith(_FORMULA_START):
        value = "'" + value
    if "\r" in value:
        value = value.replace("\r\n", "\n").replace("\r", "\n")
    return value


def write(text: str, out: str) -> Path | None:
    """Write to a file (0600, owned by you even under sudo), or stdout for '-'."""
    if out == "-":
        import sys
        sys.stdout.write(text)
        return None
    p = Path(out).expanduser()
    # Under sudo this runs as root: never follow a symlink at `out`, refuse a
    # hard-linked file, and hand the open descriptor back to you.
    with paths.open_private(p, mode=0o600) as fh:
        fh.write(text.encode("utf-8"))
    return p
