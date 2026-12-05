"""Dashboard API routes for insights (registered in server.API_ROUTES).

  /api/apps?mac=&days=&network=       estimated app time per device per day
  /api/companies?days=&network=       who gets data from the house
  /api/privacy?days=&network=         per-device privacy scores with reasons
  /api/digest?days=&network=          the digest's numbers (see digest.build)

`days` defaults to 7 for apps/digest; companies/privacy default to all stored
data (pass days to limit them to the connection feed of that window).
"""

from __future__ import annotations

from . import digest, insights
from .alerts import alert_explain


def _days(query: dict, default):
    try:
        v = float(query["days"])
    except (KeyError, TypeError, ValueError):
        return default
    return max(1 / 24, min(v, 366))


def _nid(ctx, store, query):
    return query.get("network") or ctx.network_id or store.latest_network_id()


def _names(store, nid):
    """The display names the rest of the dashboard uses (identity.display_name)."""
    return insights.display_names(store, nid) if nid else {}


def api_apps(ctx, query: dict):
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        return insights.app_usage(s, nid, mac=(query.get("mac") or None),
                                  days=_days(query, 7), names=_names(s, nid))


def api_companies(ctx, query: dict):
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        return insights.companies(s, nid, days=_days(query, None), names=_names(s, nid))


def api_privacy(ctx, query: dict):
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        return insights.privacy(s, nid, days=_days(query, None), names=_names(s, nid))


def api_digest(ctx, query: dict):
    with ctx.open_store() as s:
        nid = _nid(ctx, s, query)
        d = digest.build(s, nid, days=_days(query, 7), names=_names(s, nid))
    d["text"] = digest.render(d)
    for a in d["alerts"]["recent"]:          # title / summary / why, for the dashboard
        a.update(alert_explain(a, a.get("text") or ""))
    return d


ROUTES = {
    "/api/apps": api_apps,
    "/api/companies": api_companies,
    "/api/privacy": api_privacy,
    "/api/digest": api_digest,
}
