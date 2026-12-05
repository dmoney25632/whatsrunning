"""Thread-safe, in-memory aggregate of what's been seen so far.

The capture thread writes here on every packet; the main thread reads a
consistent snapshot to render the live view, and periodically drains the
*changes* since the last drain to persist them (Store.persist_delta). A
single lock guards all of it — snapshots and deltas are plain copies, so
readers never touch live structures while the sniffer is mutating them.

Everything is keyed by the device's IP here (that's what packets carry);
`learn_mac` / `ip_to_mac()` let the store key devices by MAC instead.

Two views, kept side by side:
  snapshot()  session totals (live terminal view, dashboard)
  drain()     only what changed since the previous drain (persistence)

It also tracks per-device countries (via an injected geo lookup) and raises
alerts: a device joining the network, or a device reaching a country it has
not reached before (judged against history passed in by the caller).
Analyzers can raise their own alerts, record connection-feed events and set
device facts through the generic recorders below.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter, defaultdict, deque

_MAX_ALERTS = 200            # kept in memory for the live views
_MAX_RECENT_EVENTS = 2000    # kept in memory for the live views
_MAX_PENDING_EVENTS = 50000  # undrained events; oldest dropped beyond this
_EVENT_DEDUPE_S = 60         # dns/tls events for the same (device, host)
_FLOW_IDLE_S = 300           # a flow quiet this long logs a new "connect" event
_EVENT_FIELDS = ("host", "remote_ip", "remote_port", "proto", "bytes", "detail")
SEVERITIES = ("info", "warn", "high")


def _norm_mac(mac) -> str:
    return (mac or "").strip().lower()


class LiveStats:
    def __init__(self):
        self._lock = threading.Lock()
        self.started = time.time()
        self.packets = 0
        self.devices: dict[str, dict] = {}
        self.bytes_up: dict[str, int] = defaultdict(int)
        self.bytes_down: dict[str, int] = defaultdict(int)
        self.sni: dict[str, Counter] = defaultdict(Counter)
        self.dns: dict[str, Counter] = defaultdict(Counter)
        self.flows: dict[str, dict] = defaultdict(dict)
        self.last_seen: dict[str, float] = {}
        self.facts: dict[str, dict] = defaultdict(dict)   # ip -> (key, source) -> (value, ts)
        self.remote_names: dict[str, str] = {}            # remote ip -> hostname
        self._remote_from_sni: set = set()                # remote ips named by SNI (preferred)
        self.events: deque = deque(maxlen=_MAX_RECENT_EVENTS)
        self.labels: dict[str, dict] = {}                 # mac -> the owner's label/group/trusted

        # geo + alerts
        self.geo = None                                   # callable ip -> code|None
        self.device_countries: dict[str, set] = defaultdict(set)
        self.alerts: list[dict] = []
        self._baseline_devices: set = set()               # IPs present at start => not "new"
        self._baseline_macs: set = set()                  # MACs known from history
        self._known_countries: dict[str, set] = {}        # ip -> codes seen historically
        self._known_countries_mac: dict[str, set] = {}    # mac -> codes seen historically
        self._alerted_new_dev: set = set()
        self._alerted_country: set = set()                # (ip, code)
        self._alert_keys: set = set()                     # add_alert(key=...) dedupe
        self._sink_queue: list[dict] = []                 # alerts not yet sent to sinks

        self._flow_seen: dict[tuple, float] = {}          # (ip, rip, port, proto) -> last ts
        self._event_seen: dict[tuple, float] = {}         # (ip, kind, host) -> last ts
        self._reset_delta()

    # -- configuration -----------------------------------------------------
    def configure(self, geo=None, baseline_devices=None, known_countries=None,
                  baseline_macs=None, known_countries_by_mac=None) -> None:
        with self._lock:
            self.geo = geo
            if baseline_devices:
                self._baseline_devices |= set(baseline_devices)
            if known_countries:
                self._known_countries = {ip: set(cs) for ip, cs in known_countries.items()}
            if baseline_macs:
                self._baseline_macs |= {_norm_mac(m) for m in baseline_macs} - {""}
            if known_countries_by_mac:
                self._known_countries_mac = {_norm_mac(m): set(cs)
                                             for m, cs in known_countries_by_mac.items()}

    def set_devices(self, devices) -> None:
        with self._lock:
            for d in devices:
                self.devices[d.ip] = {"mac": _norm_mac(d.mac), "vendor": d.vendor,
                                      "name": getattr(d, "name", "")}
                self._baseline_devices.add(d.ip)   # known at start, never "new"
                self._d_dirty.add(d.ip)

    def set_labels(self, labels: dict) -> None:
        """The owner's notes per MAC: {mac: {"user_label", "group", "trusted"}}."""
        with self._lock:
            for mac, fields in (labels or {}).items():
                self.labels[_norm_mac(mac)] = dict(fields)

    def set_label(self, mac: str, label: str | None = None, grp: str | None = None,
                  trusted: bool | None = None) -> None:
        """Update one device's notes (None leaves a field unchanged)."""
        with self._lock:
            cur = self.labels.setdefault(_norm_mac(mac), {})
            if label is not None:
                cur["user_label"] = label
            if grp is not None:
                cur["group"] = grp
            if trusted is not None:
                cur["trusted"] = bool(trusted)

    # -- identity ------------------------------------------------------------
    def learn_mac(self, ip: str, mac: str) -> None:
        """Record that `ip` is currently used by the device with `mac`."""
        mac = _norm_mac(mac)
        if not mac:
            return
        with self._lock:
            self._learn_mac(ip, mac)

    def _learn_mac(self, ip: str, mac: str) -> None:
        meta = self.devices.get(ip)
        if meta is not None and meta.get("mac") == mac:
            return
        if meta is None or meta.get("mac"):
            # unknown IP, or the IP moved to a different device: start fresh
            from . import vendors
            self.devices[ip] = {"mac": mac, "vendor": vendors.lookup(mac), "name": ""}
        else:
            meta["mac"] = mac
        self._d_dirty.add(ip)

    def mac_for(self, ip: str) -> str | None:
        with self._lock:
            return self.devices.get(ip, {}).get("mac") or None

    def ip_to_mac(self) -> dict:
        with self._lock:
            return {ip: m["mac"] for ip, m in self.devices.items() if m.get("mac")}

    def hostname_for(self, remote_ip: str) -> str | None:
        """Best name for a remote IP: TLS SNI if seen, else a DNS answer."""
        with self._lock:
            return self.remote_names.get(remote_ip)

    # -- recording ---------------------------------------------------------
    def record_sni(self, ip: str, name: str, remote_ip: str | None = None,
                   remote_port: int | None = None) -> None:
        with self._lock:
            now = time.time()
            self.sni[ip][name] += 1
            self._d_sni[ip][name] += 1
            self._touch(ip, now)
            if remote_ip:
                self.remote_names[remote_ip] = name
                self._remote_from_sni.add(remote_ip)
            self._event_deduped(ip, "tls", now, host=name, remote_ip=remote_ip,
                                remote_port=remote_port, proto="tcp")

    def record_dns(self, ip: str, name: str) -> None:
        with self._lock:
            now = time.time()
            self.dns[ip][name] += 1
            self._d_dns[ip][name] += 1
            self._touch(ip, now)
            self._event_deduped(ip, "dns", now, host=name, proto="udp", remote_port=53)

    def record_dns_answer(self, remote_ip: str, name: str, ts: float | None = None) -> None:
        """A DNS response said `name` resolves to `remote_ip` (network-wide)."""
        with self._lock:
            now = ts or time.time()
            if remote_ip not in self._remote_from_sni:
                self.remote_names[remote_ip] = name
            self._d_dns_answers[remote_ip] = [name, now]

    def record_flow(self, ip: str, remote_ip: str, remote_port: int,
                    proto: str, up: int, down: int, ts: float | None = None) -> None:
        with self._lock:
            now = ts or time.time()
            key = (remote_ip, remote_port, proto)
            cur = self.flows[ip].get(key, [0, 0])
            cur[0] += up
            cur[1] += down
            self.flows[ip][key] = cur
            d = self._d_flows[ip].setdefault(key, [0, 0])
            d[0] += up
            d[1] += down
            b = self._d_buckets.setdefault((ip, int(now // 60)), [0, 0])
            b[0] += up
            b[1] += down
            self.bytes_up[ip] += up
            self.bytes_down[ip] += down
            self._touch(ip, now)

            fkey = (ip, remote_ip, remote_port, proto)
            last = self._flow_seen.get(fkey)
            self._flow_seen[fkey] = now
            if last is None or now - last > _FLOW_IDLE_S:
                self._event(ip, "connect", now, host=self.remote_names.get(remote_ip),
                            remote_ip=remote_ip, remote_port=remote_port, proto=proto,
                            bytes=up + down)

            mac = self.devices.get(ip, {}).get("mac")
            if (ip not in self._baseline_devices and ip not in self._alerted_new_dev
                    and not (mac and mac in self._baseline_macs)):
                self._alerted_new_dev.add(ip)
                self._add_alert("new_device", ip, "joined the network", "warn")

            if self.geo is not None:
                code = self.geo(remote_ip)
                if code:
                    if code not in self.device_countries[ip]:
                        self.device_countries[ip].add(code)
                        self._d_countries[ip].add(code)
                    known = self._known_countries.get(ip)
                    if known is None:
                        known = self._known_countries_mac.get(
                            self.devices.get(ip, {}).get("mac") or "")
                    if (known is not None and code not in known
                            and (ip, code) not in self._alerted_country):
                        self._alerted_country.add((ip, code))
                        self._add_alert("new_country", ip, code, "warn")

    def bump_packets(self, n: int = 1) -> None:
        with self._lock:
            self.packets += n
            self._d_packets += n

    def record_event(self, ip: str, kind: str, **fields) -> dict:
        """Append to the connection feed (events table).

        Known fields: host, remote_ip, remote_port, proto, bytes, detail, plus
        `mac` (if the analyzer knows it better than the IP mapping) and `ts`.
        Any other keyword is folded into `detail` as JSON. Returns the event.
        """
        with self._lock:
            ts = fields.pop("ts", None) or time.time()
            mac = fields.pop("mac", None)
            extra = {k: fields.pop(k) for k in list(fields) if k not in _EVENT_FIELDS}
            if extra:
                if fields.get("detail") is not None:
                    extra["detail"] = fields["detail"]
                fields["detail"] = json.dumps(extra, sort_keys=True, default=str)
            if mac:
                self._learn_mac(ip, _norm_mac(mac))
            return self._event(ip, kind, ts, **fields)

    def set_fact(self, ip: str, key: str, value, source: str, mac: str | None = None) -> None:
        """Remember an attribute of a device (hostname, OS guess, fingerprint...).

        One value per (device, key, source); setting the same value again is a
        no-op. Non-string values are stored as JSON.
        """
        if not isinstance(value, str):
            value = json.dumps(value, sort_keys=True, default=str)
        with self._lock:
            if mac:
                self._learn_mac(ip, _norm_mac(mac))
            cur = self.facts[ip].get((key, source))
            if cur is not None and cur[0] == value:
                return
            now = time.time()
            self.facts[ip][(key, source)] = (value, now)
            self._d_facts.append({"ip": ip, "mac": _norm_mac(mac) or None, "key": key,
                                  "value": value, "source": source, "ts": now})
            self._d_dirty.add(ip)

    def add_alert(self, kind: str, ip: str, detail: str, severity: str = "info",
                  mac: str | None = None, key=None) -> dict | None:
        """Raise an alert. `key` (any hashable) dedupes it for this session:
        a second alert with the same key is dropped and None is returned."""
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        with self._lock:
            if key is not None:
                if key in self._alert_keys:
                    return None
                self._alert_keys.add(key)
            if mac:
                self._learn_mac(ip, _norm_mac(mac))
            return self._add_alert(kind, ip, detail, severity)

    # -- internal (lock held) ----------------------------------------------
    def _touch(self, ip: str, now: float) -> None:
        self.last_seen[ip] = now
        self._d_dirty.add(ip)

    def _event(self, ip: str, kind: str, ts: float, **fields) -> dict:
        ev = {"ts": ts, "ip": ip, "mac": self.devices.get(ip, {}).get("mac") or None,
              "kind": kind}
        for f in _EVENT_FIELDS:
            ev[f] = fields.get(f)
        self.events.append(ev)
        self._d_events.append(ev)
        if len(self._d_events) > _MAX_PENDING_EVENTS:
            drop = len(self._d_events) - _MAX_PENDING_EVENTS
            del self._d_events[:drop]
            self._d_events_dropped += drop
        return ev

    def _event_deduped(self, ip: str, kind: str, now: float, **fields) -> None:
        k = (ip, kind, fields.get("host"))
        last = self._event_seen.get(k)
        if last is not None and now - last < _EVENT_DEDUPE_S:
            return
        self._event_seen[k] = now
        if len(self._event_seen) > 20000:   # forget stale entries
            cutoff = now - _EVENT_DEDUPE_S
            self._event_seen = {kk: t for kk, t in self._event_seen.items() if t >= cutoff}
        self._event(ip, kind, now, **fields)

    def _latest_facts(self, ip: str) -> dict:
        latest: dict = {}
        for (key, _src), (value, ts) in self.facts.get(ip, {}).items():
            if key not in latest or ts >= latest[key][1]:
                latest[key] = (value, ts)
        return {k: v for k, (v, _t) in latest.items()}

    def _labeled(self, meta: dict) -> dict:
        out = dict(meta)
        out.update(self.labels.get(meta.get("mac") or "", {}))
        return out

    def _add_alert(self, kind: str, ip: str, detail: str, severity: str = "info") -> dict:
        from .identity import display_name
        meta = self.devices.get(ip, {})
        name = display_name({**self._labeled(meta), "ip": ip}, self._latest_facts(ip))
        alert = {"ts": time.time(), "kind": kind, "ip": ip, "mac": meta.get("mac") or None,
                 "name": name, "detail": detail, "severity": severity}
        self.alerts.append(alert)
        if len(self.alerts) > _MAX_ALERTS:
            self.alerts = self.alerts[-_MAX_ALERTS:]
        self._d_alerts.append(dict(alert))
        self._sink_queue.append(dict(alert))
        return dict(alert)

    def _reset_delta(self) -> None:
        self._d_packets = 0
        self._d_dirty: set = set()
        self._d_dns: dict = defaultdict(Counter)
        self._d_sni: dict = defaultdict(Counter)
        self._d_flows: dict = defaultdict(dict)
        self._d_countries: dict = defaultdict(set)
        self._d_alerts: list = []
        self._d_events: list = []
        self._d_events_dropped = 0
        self._d_facts: list = []
        self._d_buckets: dict = {}
        self._d_dns_answers: dict = {}

    # -- reading -----------------------------------------------------------
    def drain(self) -> dict:
        """Everything recorded since the previous drain(), then forget it.

        Same keys as snapshot() for the shared parts (devices, dns, sni, flows,
        device_countries, alerts, last_seen; all IP-keyed, counts are deltas),
        plus:
          buckets      {(ip, minute): [bytes_up, bytes_down]}, minute = ts // 60
          events       [event dict]   (see record_event)
          facts        [{"ip","mac","key","value","source","ts"}]
          dns_answers  {remote_ip: [name, ts]}
          events_dropped  int (overflowed before this drain)
        `devices` holds only devices touched since the last drain.
        """
        with self._lock:
            dirty = self._d_dirty
            out = {
                "ts": time.time(),
                "packets": self._d_packets,
                "devices": {ip: dict(self.devices.get(ip) or {"mac": "", "vendor": "", "name": ""})
                            for ip in dirty},
                "last_seen": {ip: self.last_seen[ip] for ip in dirty if ip in self.last_seen},
                "dns": {ip: dict(c) for ip, c in self._d_dns.items()},
                "sni": {ip: dict(c) for ip, c in self._d_sni.items()},
                "flows": {ip: {k: list(v) for k, v in rem.items()}
                          for ip, rem in self._d_flows.items()},
                "device_countries": {ip: sorted(cs) for ip, cs in self._d_countries.items()},
                "alerts": self._d_alerts,
                "events": self._d_events,
                "events_dropped": self._d_events_dropped,
                "facts": self._d_facts,
                "buckets": {k: list(v) for k, v in self._d_buckets.items()},
                "dns_answers": dict(self._d_dns_answers),
            }
            self._reset_delta()
            return out

    def peek_buckets(self) -> dict:
        """Undrained per-minute byte buckets {(ip, minute): [up, down]}."""
        with self._lock:
            return {k: list(v) for k, v in self._d_buckets.items()}

    def pop_new_alerts(self) -> list[dict]:
        """Alerts raised since the last call (for alert sinks)."""
        with self._lock:
            out, self._sink_queue = self._sink_queue, []
            return out

    def recent_events(self, limit: int = 100, mac: str | None = None,
                      ip: str | None = None) -> list[dict]:
        """Newest-first events from this session (in memory, bounded)."""
        mac = _norm_mac(mac)
        with self._lock:
            out = []
            for ev in reversed(self.events):
                if mac and (ev.get("mac") or "") != mac:
                    continue
                if ip and ev.get("ip") != ip:
                    continue
                out.append(dict(ev))
                if len(out) >= limit:
                    break
            return out

    def identity_inputs(self) -> dict:
        """{ip: (device meta, latest facts)} for every device with facts."""
        with self._lock:
            return {ip: (dict(self.devices.get(ip) or {}), self._latest_facts(ip))
                    for ip in self.facts}

    def snapshot(self) -> dict:
        with self._lock:
            facts = {ip: self._latest_facts(ip) for ip in self.facts}
            return {
                "started": self.started,
                "packets": self.packets,
                "devices": {ip: self._labeled(m) for ip, m in self.devices.items()},
                "bytes_up": dict(self.bytes_up),
                "bytes_down": dict(self.bytes_down),
                "sni": {ip: dict(c) for ip, c in self.sni.items()},
                "dns": {ip: dict(c) for ip, c in self.dns.items()},
                "flows": {ip: {k: list(v) for k, v in rem.items()}
                          for ip, rem in self.flows.items()},
                "last_seen": dict(self.last_seen),
                "device_countries": {ip: sorted(cs) for ip, cs in self.device_countries.items()},
                "alerts": [dict(a) for a in self.alerts],
                "facts": facts,
            }
