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


# Plain-English heading and "why it matters" per alert kind, for the dashboard.
# An alert's own detail often carries a specific reason after " — "; that wins.
ALERT_INFO = {
    "new_device": ("A new device joined",
                   "Every device on your network can see and reach the others. If you don't "
                   "recognize it, it may be a guest — or someone using your Wi-Fi."),
    "new_country": ("Talking to a new country",
                    "A device reaching a country it never contacted before can be a normal "
                    "update server — or an app or device sending data somewhere unexpected."),
    "threat_intel": ("Contact with a known bad address",
                     "The address is on a public list of servers used to control infected "
                     "devices. The device may be compromised."),
    "insecure_protocol": ("Unencrypted login",
                          "Passwords sent without encryption can be read by anyone on the "
                          "path between the device and the server."),
    "scan": ("Scanning other devices",
             "Probing many addresses or ports is how malware looks for its next target."),
    "upload_spike": ("Unusually large upload",
                     "Unexpected big uploads can mean a camera streaming out, a cloud backup, "
                     "or data leaving the house."),
    "unusual_hours": ("Busy at an unusual hour",
                      "Activity when a device is normally idle can mean someone else is "
                      "using it, or that it was compromised."),
    "dns_bypass": ("Skipping your router's DNS",
                   "Private for the device, but filtering or parental controls set on the "
                   "router no longer apply, and whatsrunning sees fewer site names."),
    "new_company": ("A trusted device contacted a new company",
                    "Usually an app update or a new feature; worth a look if you don't expect it."),
    "exposed_service": ("Open service on your network",
                        "A service that accepts connections is a way in for anyone who can "
                        "reach the device."),
    "upnp_enabled": ("UPnP is on",
                     "Any program at home can open ports from the internet without asking you."),
    "upnp_mapping": ("Router forwards a port from the internet",
                     "A port forward is a hole from the internet straight into your home."),
}


def alert_explain(alert: dict, text: str | None = None) -> dict:
    """{"title", "summary", "why"} — a heading, what happened, why it matters.
    `text` is the alert's alert_text() if the caller already has it."""
    kind = alert.get("kind") or ""
    title, why = ALERT_INFO.get(kind, (kind.replace("_", " ").capitalize() or "Alert", ""))
    summary = text if text is not None else alert_text(alert)
    if " — " in summary:
        summary, specific = summary.split(" — ", 1)
        why = specific[:1].upper() + specific[1:] if specific else why
    return {"title": title, "summary": summary, "why": why}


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
