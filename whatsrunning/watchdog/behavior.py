"""Behavior alerts judged against each device's own stored history.

Runs as a periodic main-thread check during `spoof` (see checks.py), every
watchdog.check_interval_s seconds. History is everything stored *before*
this session started (traffic_buckets, dns, sni, devices.trusted), loaded
once at session start; this session's activity is read back from the store
plus LiveStats' not-yet-saved buckets.

  upload_spike   the last 10 minutes of upload is far above the device's own
                 95th-percentile 10-minute upload (thresholds in
                 watchdog.DEFAULTS). Once per device per day. warn.
  unusual_hours  the device is active in an hour-of-week where, over >= 7
                 days of history, it is almost never active. Once per device
                 per day. warn.
  new_company    a *trusted* device (devices.trusted, set by you) contacts a
                 company (knowledge base) it never contacted before. info.
Devices without enough history are only learned, never alerted on.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict

from .. import config as config_mod
from .. import knowledge
from ..report import _human
from . import settings

_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MIN_HISTORY_ACTIVE_MINUTES = 60   # unusual_hours needs a device that is used at all


def _p95(values: list) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    return float(v[min(len(v) - 1, int(math.ceil(0.95 * len(v))) - 1)])


class BehaviorWatcher:
    name = "behavior"

    def __init__(self, stats, store, network_id: str, config: dict | None = None,
                 start: float | None = None, localtime=time.localtime):
        config = config or {}
        self.stats = stats
        self.store = store
        self.network_id = network_id
        self.s = settings(config)
        self.localtime = localtime
        self.on = {f: config_mod.feature_enabled(config, f)
                   for f in ("upload_spike", "unusual_hours", "new_company")}
        self.start_min = int((start if start is not None else time.time()) // 60)
        self.interval = float(self.s["check_interval_s"])
        self.last_check = 0.0
        self._seen_names: dict = defaultdict(set)    # ip -> names already classified
        self._load_history()

    @classmethod
    def create(cls, stats, store, network_id, config):
        return cls(stats, store, network_id, config) if network_id else None

    # -- history ---------------------------------------------------------------
    def _how(self, utc_hour: int) -> int:
        lt = self.localtime(utc_hour * 3600)
        return lt.tm_wday * 24 + lt.tm_hour

    def _load_history(self) -> None:
        db, nid, before = self.store.db, self.network_id, self.start_min
        active = int(self.s["unusual_hours_active_bytes"])
        self.span_days: dict = {}
        for mac, lo, hi in db.execute(
                "SELECT mac, MIN(minute), MAX(minute) FROM traffic_buckets "
                "WHERE network_id=? AND minute < ? GROUP BY mac", (nid, before)):
            self.span_days[mac] = (hi - lo) / 1440.0
        self.hour_hist: dict = defaultdict(lambda: defaultdict(int))   # mac -> how -> minutes
        self.active_total: dict = defaultdict(int)
        for mac, h, n in db.execute(
                "SELECT mac, minute / 60, COUNT(*) FROM traffic_buckets "
                "WHERE network_id=? AND minute < ? AND bytes_up + bytes_down >= ? "
                "GROUP BY mac, minute / 60", (nid, before, active)):
            self.hour_hist[mac][self._how(int(h))] += n
            self.active_total[mac] += n
        windows: dict = defaultdict(list)
        for mac, _w, up in db.execute(
                "SELECT mac, minute / 10, SUM(bytes_up) FROM traffic_buckets "
                "WHERE network_id=? AND minute < ? GROUP BY mac, minute / 10 "
                "HAVING SUM(bytes_up + bytes_down) > 0", (nid, before)):
            windows[mac].append(up or 0)
        self.upload_p95 = {mac: _p95(v) for mac, v in windows.items()}
        self.upload_windows = {mac: len(v) for mac, v in windows.items()}

        self.trusted = {r[0] for r in db.execute(
            "SELECT mac FROM devices WHERE network_id=? AND trusted=1", (nid,))}
        self.companies: dict = defaultdict(set)
        self.has_names: set = set()
        for table, col in (("dns", "qname"), ("sni", "server_name")):
            for mac, name in db.execute(
                    f"SELECT mac, {col} FROM {table} WHERE network_id=?", (nid,)):
                if mac not in self.trusted:
                    continue
                self.has_names.add(mac)
                company = knowledge.classify(name).company
                if company:
                    self.companies[mac].add(company)

    # -- this session ------------------------------------------------------------
    def _recent(self, since_min: int) -> dict:
        """{mac: {minute: [up, down]}} for minutes >= since_min (stored + pending)."""
        out: dict = defaultdict(lambda: defaultdict(lambda: [0, 0]))
        lo = max(since_min, self.start_min)
        for mac, minute, up, down in self.store.db.execute(
                "SELECT mac, minute, bytes_up, bytes_down FROM traffic_buckets "
                "WHERE network_id=? AND minute >= ?", (self.network_id, lo)):
            b = out[mac][minute]
            b[0] += up or 0
            b[1] += down or 0
        ip_mac = self.stats.ip_to_mac()
        for (ip, minute), (up, down) in self.stats.peek_buckets().items():
            mac = ip_mac.get(ip) or f"ip:{ip}"
            if minute >= lo:
                b = out[mac][minute]
                b[0] += up
                b[1] += down
        return out

    def __call__(self, now: float) -> None:
        if now - self.last_check < self.interval:
            return
        self.last_check = now
        mac_ip = {m: ip for ip, m in self.stats.ip_to_mac().items()}
        now_min = int(now // 60)
        hour_start = (now_min // 60) * 60
        if self.on["upload_spike"] or self.on["unusual_hours"]:
            recent = self._recent(min(now_min - 9, hour_start))
            for mac, minutes in recent.items():
                ip = mac_ip.get(mac) or (mac[3:] if mac.startswith("ip:") else None)
                if not ip:
                    continue
                if self.on["upload_spike"]:
                    self._check_upload(mac, ip, minutes, now_min, now)
                if self.on["unusual_hours"]:
                    self._check_hours(mac, ip, minutes, hour_start, now)
        if self.on["new_company"] and self.trusted:
            self._check_companies()

    def _day(self, now: float) -> str:
        return time.strftime("%Y-%m-%d", self.localtime(now))

    def _check_upload(self, mac, ip, minutes, now_min, now) -> None:
        if self.upload_windows.get(mac, 0) < int(self.s["upload_spike_min_windows"]):
            return
        up10 = sum(v[0] for m, v in minutes.items() if now_min - 9 <= m <= now_min)
        base = self.upload_p95.get(mac, 0.0)
        threshold = max(float(self.s["upload_spike_multiplier"]) * base,
                        float(self.s["upload_spike_min_bytes"]))
        if up10 < threshold:
            return
        usual = (f"about {up10 / base:.0f}x its usual peak of {_human(base)}" if base > 0
                 else "when it normally uploads almost nothing")
        self.stats.add_alert(
            "upload_spike", ip,
            f"uploaded {_human(up10)} in the last 10 minutes, {usual} — unexpected big "
            "uploads can mean a camera streaming out, a cloud backup, or data leaving the house",
            "warn", mac=mac if not mac.startswith("ip:") else None,
            key=("upload_spike", mac, self._day(now)))

    def _check_hours(self, mac, ip, minutes, hour_start, now) -> None:
        days = self.span_days.get(mac, 0.0)
        if days < float(self.s["unusual_hours_min_days"]):
            return
        if self.active_total.get(mac, 0) < _MIN_HISTORY_ACTIVE_MINUTES:
            return
        active = int(self.s["unusual_hours_active_bytes"])
        cur = sum(1 for m, (up, down) in minutes.items()
                  if hour_start <= m < hour_start + 60 and up + down >= active)
        if cur < int(self.s["unusual_hours_min_active_minutes"]):
            return
        how = self._how(hour_start // 60)
        weeks = max(days / 7.0, 1.0)
        if self.hour_hist[mac].get(how, 0) / weeks > float(self.s["unusual_hours_max_per_week"]):
            return
        label = f"{_DAYS[how // 24]} {how % 24:02d}:00"
        self.stats.add_alert(
            "unusual_hours", ip,
            f"is busy at {label}, an hour it is almost never active in {round(days)} days of "
            "history — activity at odd hours can mean someone else is using it or it "
            "was compromised",
            "warn", mac=mac if not mac.startswith("ip:") else None,
            key=("unusual_hours", mac, self._day(now)))

    def _check_companies(self) -> None:
        snap = self.stats.snapshot()
        ip_mac = self.stats.ip_to_mac()
        for table in ("dns", "sni"):
            for ip, names in snap.get(table, {}).items():
                mac = ip_mac.get(ip)
                if mac not in self.trusted or mac not in self.has_names:
                    continue
                seen = self._seen_names[ip]
                for name in names:
                    if name in seen:
                        continue
                    seen.add(name)
                    company = knowledge.classify(name).company
                    if not company or company in self.companies[mac]:
                        continue
                    self.companies[mac].add(company)
                    self.stats.add_alert(
                        "new_company", ip,
                        f"contacted {company} for the first time ({name}) — new for this "
                        "trusted device; usually an app update or new feature, worth a look "
                        "if unexpected",
                        "info", mac=mac, key=("new_company", mac, company))
