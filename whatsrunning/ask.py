"""Opt-in: ask Claude a question about your network (`whatsrunning ask`).

This is the one feature that sends anything off your machine, so it is built
to send as little as possible and to show you exactly what that is:

  * Only an AGGREGATED summary is sent: your timezone and the period covered,
    a generic network name ("Home 1" -- your own label / Wi-Fi name only with
    --include-network-name), device display names, makers and your device
    groups, categories, top domains with counts, estimated app minutes, byte
    totals and hourly byte buckets, countries contacted, alerts as text and
    the names of new devices. Never packets, pcap data, MAC or IP addresses.
  * The full request text is printed before sending, and nothing is sent
    without your confirmation (or --yes). --show-context prints it and stops.
  * The API key comes only from the ANTHROPIC_API_KEY environment variable.
    It is never stored, logged or printed.

Talks to the Claude Messages API over the standard library (urllib); no SDK.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict

from . import geo, insights, knowledge

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2026-10-21"
DEFAULT_MODEL = "claude-sonnet-5-5"
DEEP_MODEL = "claude-opus-5-5"
MAX_TOKENS = 16000
TIMEOUT_S = 300
# Models that accept server-side refusal fallbacks; a declined request is
# retried on a fallback model inside the same call instead of just stopping.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_MODELS = {"claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5",
                   "claude-fable-5-2", "claude-fable-5-1"}
MAX_DEVICES = 25
TOP_DOMAINS = 10

SYSTEM_PROMPT = (
    "You answer questions about the user's own home network. You get an aggregated, "
    "metadata-only summary produced by whatsrunning, a monitor running on the user's laptop: "
    "device names, which domains/companies each device contacted and how often, estimated app "
    "time, bytes per hour and alerts. Contents of traffic are encrypted and were never seen, so "
    "never claim to know what was watched, said or typed beyond what domain names imply. App "
    "time is an estimate from contacts plus traffic. Times are local to the user. If the summary "
    "doesn't support an answer, say so and say what would help (e.g. monitoring during that "
    "time). Answer in plain English, briefly, and point to the numbers you used."
)

_ADDR = re.compile(r"^(?:ip:)?(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{2}(?::[0-9a-f]{2}){5}|.*:.*:.*)$",
                   re.I)
_ADDR_IN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", re.I)


_LOCAL_SUFFIXES = (".local", ".lan", ".home", ".arpa", ".internal", ".localdomain", ".home.arpa")


def _shareable_host(host: str) -> bool:
    """Public domain names only: no LAN names, reverse lookups or embedded addresses."""
    h = (host or "").lower().rstrip(".")
    return bool(h) and "." in h and not h.endswith(_LOCAL_SUFFIXES) \
        and not _ADDR_IN.search(h) and not re.search(r"\d+-\d+-\d+-\d+", h)


class AskError(Exception):
    """A problem talking to the API, with a message fit to show the user."""


def _local(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _safe_name(name: str, vendor: str, n: int) -> str:
    """Never send an address as a name."""
    if not name or _ADDR.match(name.strip()):
        return f"{vendor or 'unknown'} device #{n}"
    return name


def _generic_network_name(store, nid: str) -> str:
    """'Home N' by the order networks were first seen (no label, no SSID)."""
    ids = [r[0] for r in store.db.execute(
        "SELECT id FROM networks ORDER BY COALESCE(first_seen, 0), id")]
    return f"Home {ids.index(nid) + 1 if nid in ids else 1}"


def build_context(store, network_id: str | None = None, days: float = 2,
                  now: float | None = None, include_network_name: bool = False) -> dict:
    """The aggregated summary that `ask` sends. No packets, no MAC/IP addresses.

    The network's own label (often the Wi-Fi name) is sent only with
    include_network_name; otherwise it is called "Home 1" (2, 3... for others).
    """
    nid = insights.resolve_network(store, network_id)
    until = now or time.time()
    since = until - days * 86400
    ctx: dict = {
        "generated_at": _local(until),
        "timezone": time.strftime("%Z", time.localtime(until)),
        "period": {"from": _local(since), "to": _local(until), "days": days},
        "note": "metadata only; app minutes are estimates; bytes are totals per device",
        "devices": [], "alerts": [], "new_devices": [],
    }
    if nid is None:
        ctx["note"] = "no data recorded yet"
        return ctx
    if include_network_name:
        label = store.db.execute("SELECT label FROM networks WHERE id=?", (nid,)).fetchone()
        ctx["network"] = (label[0] if label and label[0] else "home network")
    else:
        ctx["network"] = _generic_network_name(store, nid)

    meta = {mac: (vendor or "", grp or "") for mac, vendor, grp in store.db.execute(
        "SELECT mac, vendor, grp FROM devices WHERE network_id=?", (nid,))}
    names = insights.device_names(store, nid)
    buckets = insights.load_buckets(store, nid, since, until)
    up_down: dict = defaultdict(lambda: [0, 0])
    for mac, minute, up, down in store.db.execute(
            "SELECT mac, minute, bytes_up, bytes_down FROM traffic_buckets WHERE network_id=? "
            "AND minute>=? AND minute<?", (nid, int(since // 60), int(until // 60) + 1)):
        up_down[mac][0] += up or 0
        up_down[mac][1] += down or 0
    contacts = insights.contact_counts(store, nid, since, until)
    usage = {d["mac"]: d for d in insights.app_usage(store, nid, days=days, now=until)["devices"]}
    countries: dict = defaultdict(list)
    for mac, code in store.db.execute(
            "SELECT mac, code FROM device_countries WHERE network_id=?", (nid,)):
        countries[mac].append(geo.country_name(code))

    macs = set(buckets) | set(contacts) | set(usage)
    ranked = sorted(macs, key=lambda m: -(sum(up_down[m]) + sum(contacts[m].values())))
    safe: dict = {}
    for i, mac in enumerate(ranked[:MAX_DEVICES], 1):
        vendor, grp = meta.get(mac, ("", ""))
        name = _safe_name(insights.name_for(names, mac), vendor, i)
        safe[mac] = name
        hosts: Counter = contacts.get(mac, Counter())
        cats: Counter = Counter()
        for host, c in hosts.items():
            cats[knowledge.classify(host).category] += c
        total = sum(cats.values())
        hourly: Counter = Counter()
        for minute, b in buckets.get(mac, {}).items():
            hourly[time.strftime("%Y-%m-%d %H:00", time.localtime(minute * 60))] += b
        dev = {
            "name": name,
            "maker": vendor,
            "group": grp,
            "bytes_up": up_down[mac][0], "bytes_down": up_down[mac][1],
            "activity_by_category_pct": {c: round(100 * n / total) for c, n in cats.most_common()}
            if total else {},
            "top_domains": [],
            "apps_estimated": [],
            "bytes_by_hour": dict(sorted(hourly.items())),
            "countries_ever_contacted": sorted(countries.get(mac, [])),
        }
        shareable = Counter({h: c for h, c in hosts.items() if _shareable_host(h)})
        for host, c in shareable.most_common(TOP_DOMAINS):
            lab = knowledge.classify(host)
            dev["top_domains"].append({"domain": host, "contacts": c,
                                       "company": lab.company or None,
                                       "category": lab.category})
        for app in usage.get(mac, {}).get("apps", []):
            dev["apps_estimated"].append({
                "app": app["app"], "minutes": app["minutes"], "bytes": app["bytes"],
                "by_day": [{"date": d["date"], "minutes": d["minutes"],
                            "first": _local(d["first"]), "last": _local(d["last"])}
                           for d in app["days"]]})
        ctx["devices"].append(dev)

    for ts, kind, mac, detail in store.db.execute(
            "SELECT ts, kind, mac, detail FROM alerts WHERE network_id=? AND ts>=? AND ts<? "
            "ORDER BY ts DESC LIMIT 20", (nid, since, until)):
        who = safe.get(mac) or _safe_name(insights.name_for(names, mac), "", 0)
        text = (f"reached a new country: {geo.country_name(detail)}"
                if kind == "new_country" else (detail or kind))
        text = _ADDR_IN.sub("[address]", text)
        ctx["alerts"].append({"time": _local(ts), "device": who, "kind": kind, "text": text})
    for mac, in store.db.execute(
            "SELECT mac FROM devices WHERE network_id=? AND first_seen>=? AND first_seen<?",
            (nid, since, until)):
        ctx["new_devices"].append(safe.get(mac) or _safe_name(insights.name_for(names, mac),
                                                              meta.get(mac, ("", ""))[0], 0))
    return ctx


def build_request(question: str, context: dict, model: str = DEFAULT_MODEL) -> dict:
    """The exact JSON body sent to the Messages API."""
    user = ("Here is the aggregated summary of my home network (JSON):\n<network_summary>\n"
            + json.dumps(context, indent=1, sort_keys=False)
            + "\n</network_summary>\n\nMy question: " + question.strip())
    body = {
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user}],
    }
    if model in FALLBACK_MODELS:
        body["fallbacks"] = "default"
    return body


def _headers(api_key: str, body: dict) -> dict:
    h = {"content-type": "application/json", "x-api-key": api_key,
         "anthropic-version": API_VERSION}
    if "fallbacks" in body:
        h["anthropic-beta"] = FALLBACK_BETA
    return h


# Indirection so tests can mock the HTTP layer.
_urlopen = urllib.request.urlopen


def send(body: dict, api_key: str, timeout: float = TIMEOUT_S) -> str:
    """POST the request; return Claude's answer text. Raises AskError."""
    if not api_key:
        raise AskError("ANTHROPIC_API_KEY is not set.")
    req = urllib.request.Request(API_URL, data=json.dumps(body).encode("utf-8"),
                                 headers=_headers(api_key, body), method="POST")
    try:
        with _urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read().decode("utf-8")).get("error", {})
        except Exception:
            err = {}
        msg = err.get("message") or e.reason or "request failed"
        kind = err.get("type") or "error"
        hint = ""
        if e.code == 401:
            hint = " -- check that ANTHROPIC_API_KEY is a valid key"
        elif e.code == 404:
            hint = " -- check the --model name"
        elif e.code == 429:
            hint = " -- rate limited; try again shortly"
        raise AskError(f"Claude API error {e.code} ({kind}): {msg}{hint}") from None
    except urllib.error.URLError as e:
        raise AskError(f"Could not reach api.anthropic.com: {e.reason}") from None
    except (OSError, ValueError) as e:
        raise AskError(f"Request to the Claude API failed: {e}") from None

    if data.get("stop_reason") == "refusal":
        raise AskError("Claude declined to answer this question.")
    text = "\n".join(b.get("text", "") for b in data.get("content", [])
                     if b.get("type") == "text").strip()
    if not text:
        raise AskError("The Claude API returned no answer text.")
    if data.get("stop_reason") == "max_tokens":
        text += "\n\n(answer was cut off at the length limit)"
    return text


def sent_summary(context: dict) -> list:
    """Plain-English list of every kind of information in `context`."""
    devs = context.get("devices") or []
    groups = sorted({d.get("group") for d in devs if d.get("group")})
    return [
        f"network name: {context.get('network', '(none)')!r}"
        + ("" if context.get("network_name_included")
           else " (generic; --include-network-name sends your own label / Wi-Fi name)"),
        f"your timezone ({context.get('timezone', '')}), when this was generated and the "
        "period covered",
        f"{len(devs)} device(s): display names, makers"
        + (f", your device groups ({', '.join(groups)})" if groups else ", device groups")
        + ", bytes up/down, bytes per hour, category mix, top domains with counts, "
        "estimated app minutes per day, countries contacted",
        f"{len(context.get('alerts') or [])} alert(s) as text (addresses removed), "
        f"{len(context.get('new_devices') or [])} new device name(s)",
        "never sent: packets, pcap data, MAC or IP addresses, local (.local / LAN) names; "
        "the API key only as the x-api-key header",
    ]


def preview(body: dict, context: dict | None = None) -> str:
    """Human-readable dump of exactly what will be sent (minus the key header).

    With `context`, it starts with a plain-English list of what that contains.
    """
    lines = [f"POST {API_URL}", f"model: {body['model']}",
             "headers: content-type, anthropic-version, x-api-key (from ANTHROPIC_API_KEY, not shown)"
             + (", anthropic-beta" if "fallbacks" in body else "")]
    if context is not None:
        lines += ["", "--- what this includes ---"] + [f"  * {ln}" for ln in sent_summary(context)]
    lines += ["", "--- system ---", body["system"], "", "--- message ---",
              body["messages"][0]["content"]]
    return "\n".join(lines)
