"""Thread-safe, in-memory aggregate of what's been seen so far.

The capture thread writes here on every packet; the main thread reads a
consistent snapshot to render the live view and, at the end, to persist.
A single lock guards all of it — snapshots are plain copies, so the renderer
never touches live structures while the sniffer is mutating them.

It also tracks per-device countries (via an injected geo lookup) and raises
alerts: a device joining the network, or a device reaching a country it has
not reached before (judged against history passed in by the caller).
"""

from __future__ import annotations

import threading
import time
from collections import Counter, defaultdict

_MAX_ALERTS = 200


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

        # geo + alerts
        self.geo = None                                   # callable ip -> code|None
        self.device_countries: dict[str, set] = defaultdict(set)
        self.alerts: list[dict] = []
        self._baseline_devices: set = set()               # present at start => not "new"
        self._known_countries: dict[str, set] = {}        # ip -> codes seen historically
        self._alerted_new_dev: set = set()
        self._alerted_country: set = set()                # (ip, code)

    # -- configuration -----------------------------------------------------
    def configure(self, geo=None, baseline_devices=None, known_countries=None) -> None:
        with self._lock:
            self.geo = geo
            if baseline_devices:
                self._baseline_devices |= set(baseline_devices)
            if known_countries:
                self._known_countries = {ip: set(cs) for ip, cs in known_countries.items()}

    def set_devices(self, devices) -> None:
        with self._lock:
            for d in devices:
                self.devices[d.ip] = {"mac": d.mac, "vendor": d.vendor,
                                      "name": getattr(d, "name", "")}
                self._baseline_devices.add(d.ip)   # known at start, never "new"

    # -- recording ---------------------------------------------------------
    def record_sni(self, ip: str, name: str) -> None:
        with self._lock:
            self.sni[ip][name] += 1
            self.last_seen[ip] = time.time()

    def record_dns(self, ip: str, name: str) -> None:
        with self._lock:
            self.dns[ip][name] += 1
            self.last_seen[ip] = time.time()

    def record_flow(self, ip: str, remote_ip: str, remote_port: int,
                    proto: str, up: int, down: int) -> None:
        with self._lock:
            key = (remote_ip, remote_port, proto)
            cur = self.flows[ip].get(key, [0, 0])
            cur[0] += up
            cur[1] += down
            self.flows[ip][key] = cur
            self.bytes_up[ip] += up
            self.bytes_down[ip] += down
            self.last_seen[ip] = time.time()

            if ip not in self._baseline_devices and ip not in self._alerted_new_dev:
                self._alerted_new_dev.add(ip)
                self._add_alert("new_device", ip, "joined the network")

            if self.geo is not None:
                code = self.geo(remote_ip)
                if code:
                    self.device_countries[ip].add(code)
                    known = self._known_countries.get(ip)
                    if (known is not None and code not in known
                            and (ip, code) not in self._alerted_country):
                        self._alerted_country.add((ip, code))
                        self._add_alert("new_country", ip, code)

    def bump_packets(self, n: int = 1) -> None:
        with self._lock:
            self.packets += n

    # -- internal ----------------------------------------------------------
    def _add_alert(self, kind: str, ip: str, detail: str) -> None:
        meta = self.devices.get(ip, {})
        name = meta.get("name") or meta.get("vendor") or ip
        self.alerts.append({"ts": time.time(), "kind": kind, "ip": ip,
                            "name": name, "detail": detail})
        if len(self.alerts) > _MAX_ALERTS:
            self.alerts = self.alerts[-_MAX_ALERTS:]

    # -- snapshot ----------------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "started": self.started,
                "packets": self.packets,
                "devices": {ip: dict(m) for ip, m in self.devices.items()},
                "bytes_up": dict(self.bytes_up),
                "bytes_down": dict(self.bytes_down),
                "sni": {ip: dict(c) for ip, c in self.sni.items()},
                "dns": {ip: dict(c) for ip, c in self.dns.items()},
                "flows": {ip: {k: list(v) for k, v in rem.items()}
                          for ip, rem in self.flows.items()},
                "last_seen": dict(self.last_seen),
                "device_countries": {ip: sorted(cs) for ip, cs in self.device_countries.items()},
                "alerts": [dict(a) for a in self.alerts],
            }
