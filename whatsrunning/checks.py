"""Periodic main-thread checks during `spoof` — the extension point for
detectors that need the store (history, baselines) rather than one packet.

PERIODIC_CHECKS is a list of factories `(stats, store, network_id, config)
-> check | None`; a check is a callable `check(now: float) -> None` run from
the live-view loop (about once a second — throttle yourself). Checks run on
the main thread, so they may use `store` freely; raise alerts through
`stats.add_alert` so they reach the views, the store and ALERT_SINKS. A
failing check is counted in `errors` and never stops monitoring.
"""

from __future__ import annotations

from collections import Counter

from .watchdog.behavior import BehaviorWatcher

PERIODIC_CHECKS: list = [
    BehaviorWatcher.create,
]


class CheckRunner:
    def __init__(self, checks):
        self.checks = [c for c in checks if c is not None]
        self.errors: Counter = Counter()

    def __call__(self, now: float) -> None:
        for check in self.checks:
            try:
                check(now)
            except Exception:  # noqa: BLE001 — a broken check never stops monitoring
                self.errors[getattr(check, "name", None) or getattr(check, "__name__", None)
                            or type(check).__name__] += 1


def build(stats, store, network_id, config=None, factories=None) -> CheckRunner:
    out = []
    for f in (PERIODIC_CHECKS if factories is None else factories):
        try:
            out.append(f(stats, store, network_id, config or {}))
        except Exception:  # noqa: BLE001
            pass
    return CheckRunner(out)
