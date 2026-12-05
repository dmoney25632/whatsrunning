"""The live terminal view shown while `spoof` runs.

Refreshes in place every second from a LiveStats snapshot: devices sorted by
traffic, each with a plain-English category breakdown and its top
destinations. Ctrl-C stops it cleanly (the caller then tears down + persists).
"""

from __future__ import annotations

import time
from collections import Counter

from . import knowledge, geo, platform
from .identity import display_name
from .report import _human

_CLEAR = "\033[H\033[2J"   # cursor home + clear screen
_DIM = "\033[2m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_RESET = "\033[0m"


def _elapsed(started: float) -> str:
    s = int(time.time() - started)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return f"{h:d}:{m:02d}:{s:02d}" if h else f"{m:d}:{s:02d}"


def _device_name(meta: dict, facts: dict | None = None) -> str:
    return display_name(meta, facts)


def _breakdown(sni: dict, dns: dict) -> list[tuple[str, int]]:
    cats: Counter = Counter()
    for names in (sni, dns):
        for name, c in names.items():
            cats[knowledge.classify(name).category] += c
    return cats.most_common()


def render(snap: dict, max_devices: int = 12) -> str:
    out: list[str] = []
    out.append(f"{_BOLD}whatsrunning{_RESET}  ·  live  ·  "
               f"{_elapsed(snap['started'])} elapsed  ·  "
               f"{snap['packets']:,} packets  ·  "
               f"{len(snap['devices'])} devices")
    out.append(f"{_DIM}Ctrl-C to stop, restore the network, and print the full report.{_RESET}")

    recent = list(reversed(snap.get("alerts", [])))[:5]
    if recent:
        out.append("")
        out.append(f"{_BOLD}Alerts{_RESET}")
        for a in recent:
            if a["kind"] == "new_country":
                out.append(f"  {_RED}!{_RESET} {a['name']} reached a new country: "
                           f"{geo.country_name(a['detail'])}")
            elif a["kind"] == "new_device":
                out.append(f"  {_RED}+{_RESET} {a['name']} {a['detail']}")
            else:
                mark = "!" if a.get("severity") == "high" else "-"
                out.append(f"  {mark} {a['name']}: {a['detail']}")
    out.append("")

    ips = set(snap["devices"]) | set(snap["bytes_up"]) | set(snap["bytes_down"])
    ranked = sorted(ips, key=lambda ip: snap["bytes_up"].get(ip, 0)
                    + snap["bytes_down"].get(ip, 0), reverse=True)

    for ip in ranked[:max_devices]:
        meta = snap["devices"].get(ip, {})
        name = _device_name(meta, snap.get("facts", {}).get(ip))
        up = snap["bytes_up"].get(ip, 0)
        down = snap["bytes_down"].get(ip, 0)
        out.append(f"{_BOLD}{name}{_RESET}  {_DIM}{ip}{_RESET}  "
                   f"↑{_human(up)} ↓{_human(down)}")

        sni = snap["sni"].get(ip, {})
        dns = snap["dns"].get(ip, {})
        breakdown = _breakdown(sni, dns)
        total = sum(c for _, c in breakdown)
        if total:
            parts = []
            for cat, c in breakdown[:5]:
                meta_cat = knowledge.category_meta(cat)
                tag = meta_cat.get("label", cat)
                hot = meta_cat.get("risk") == "high"
                pct = f"{round(100 * c / total)}%"
                parts.append(f"{_RED}{tag} {pct}{_RESET}" if hot else f"{tag} {pct}")
            out.append("   " + "  ".join(parts))

        top = Counter(sni) + Counter(dns)
        for dest, c in top.most_common(3):
            lab = knowledge.classify(dest)
            note = f"{lab.company} · {lab.category}" if lab.known else ""
            flag = f" {_RED}!{_RESET}" if lab.risk == "high" else ""
            out.append(f"   {_DIM}{c:>4}x{_RESET} {dest:<34}{_DIM}{note}{_RESET}{flag}")
        codes = snap.get("device_countries", {}).get(ip, [])
        if codes:
            names = ", ".join(geo.country_name(c) for c in codes)
            out.append(f"   {_DIM}countries:{_RESET} {names}")
        out.append("")

    if len(ranked) > max_devices:
        out.append(f"{_DIM}... and {len(ranked) - max_devices} more (shown in the final report){_RESET}")
    return "\n".join(out)


def run_live(stats, stop_event, interval: float = 1.0, on_tick=None) -> None:
    """Render until stop_event is set or Ctrl-C. Caller handles teardown.

    on_tick(), if given, runs on this (main) thread after every frame — the
    caller uses it for periodic saving and alert dispatch.
    """
    platform.enable_ansi()   # Windows consoles need VT processing turned on
    try:
        while not stop_event.is_set():
            frame = render(stats.snapshot())
            print(_CLEAR + frame, end="", flush=True)
            if on_tick is not None:
                on_tick()
            stop_event.wait(interval)
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        print(_RESET)
