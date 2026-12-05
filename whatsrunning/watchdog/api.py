"""Listing alerts: shared by `whatsrunning alerts` and /api/alerts."""

from __future__ import annotations

import datetime
import re
import time

from ..stats import SEVERITIES

_REL_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([smhdw])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_since(value, now: float | None = None) -> float | None:
    """'30m' / '24h' / '7d' / '2w' ago, an ISO date or datetime, or epoch seconds.

    None or "" -> None. Raises ValueError on anything else.
    """
    if value is None or str(value).strip() == "":
        return None
    v = str(value).strip().lower()
    now = time.time() if now is None else now
    m = _REL_RE.match(v)
    if m:
        return now - float(m.group(1)) * _UNIT[m.group(2)]
    try:
        f = float(v)
        if f > 1e8:
            return f
    except ValueError:
        pass
    try:
        dt = datetime.datetime.fromisoformat(str(value).strip())
    except ValueError:
        raise ValueError(f"can't read --since {value!r}: use e.g. 24h, 7d or 2026-12-01")
    return dt.timestamp()


def severities_at_least(minimum: str | None):
    """('warn') -> {'warn', 'high'}; None/'' -> None (all)."""
    if not minimum:
        return None
    minimum = minimum.lower()
    if minimum not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
    return set(SEVERITIES[SEVERITIES.index(minimum):])


def _key(a: dict) -> tuple:
    return (round(float(a.get("ts") or 0), 3), a.get("kind"), a.get("ip"), a.get("detail"))


def api_alerts(ctx, query: dict):
    """?network=&since=&severity=&kind=&mac=&limit= — newest-first alerts.

    `severity` is the minimum (info / warn / high). In a live session the
    current session's not-yet-saved alerts are included.
    """
    try:
        since = parse_since(query.get("since"))
        sevs = severities_at_least(query.get("severity"))
    except ValueError as e:
        return {"error": str(e), "alerts": []}
    try:
        limit = max(1, min(1000, int(query.get("limit", 200))))
    except (TypeError, ValueError):
        limit = 200
    kind = query.get("kind") or None
    mac = (query.get("mac") or "").strip().lower() or None
    with ctx.open_store() as s:
        nid = ctx.resolve_network(s, query)
        rows = s.query_alerts(nid, since=since, severities=sevs, kind=kind, mac=mac,
                              limit=limit) if nid else []
        if rows:                           # name devices as they're known now
            from ..insights import display_names
            names = display_names(s, nid)
            for a in rows:
                a["name"] = names.get(a.get("mac")) or a.get("name")
    if ctx.live and nid == ctx.network_id:
        seen = {_key(a) for a in rows}
        for a in ctx.stats.snapshot().get("alerts", []):
            if _key(a) in seen:
                continue
            if since is not None and (a.get("ts") or 0) < since:
                continue
            if sevs and a.get("severity") not in sevs:
                continue
            if kind and a.get("kind") != kind:
                continue
            if mac and (a.get("mac") or "") != mac:
                continue
            rows.append(dict(a, network_id=nid))
        rows.sort(key=lambda a: a.get("ts") or 0, reverse=True)
        rows = rows[:limit]
    from ..alerts import alert_explain, alert_text
    for a in rows:
        a["text"] = alert_text(a)
        a.update(alert_explain(a))         # title / summary / why, for the dashboard
    return {"alerts": rows, "network_id": nid, "live": ctx.live}
