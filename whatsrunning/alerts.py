"""Where alerts go once they're raised (besides the live view and the store).

ALERT_SINKS is a list of callables; each receives every new alert dict:
    {"ts", "kind", "ip", "mac", "name", "detail", "severity"}
By default it's empty — the live terminal view and dashboard already show
alerts. `spoof --notify` (or config "notify": true) adds `notify_sink`, a
desktop notification via platform.notify.

dispatch() runs on the main thread (from the live-view loop), never in the
capture thread, and a failing sink never affects the others.
"""

from __future__ import annotations

from typing import Callable, List

from . import geo, platform
from .stats import SEVERITIES

ALERT_SINKS: List[Callable[[dict], None]] = []


def alert_text(alert: dict) -> str:
    """One-line human description, shared by every place that shows alerts."""
    kind, detail = alert.get("kind"), alert.get("detail") or ""
    if kind == "new_country":
        return f"reached a new country: {geo.country_name(detail)}"
    return detail


def dispatch(alerts: list) -> None:
    for alert in alerts:
        for sink in list(ALERT_SINKS):
            try:
                sink(alert)
            except Exception:
                pass


def _rank(severity: str) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else 0


def make_notify_sink(min_severity: str = "warn") -> Callable[[dict], None]:
    def notify_sink(alert: dict) -> None:
        if _rank(alert.get("severity", "info")) < _rank(min_severity):
            return
        platform.notify("whatsrunning", f"{alert.get('name', '')} {alert_text(alert)}".strip())
    notify_sink.is_notify_sink = True  # type: ignore[attr-defined]
    return notify_sink


notify_sink = make_notify_sink("warn")


def enable_notify(min_severity: str = "warn") -> None:
    if not any(getattr(s, "is_notify_sink", False) for s in ALERT_SINKS):
        ALERT_SINKS.append(make_notify_sink(min_severity))
