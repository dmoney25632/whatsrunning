"""Thread-safe, in-memory aggregate of what's been seen so far.

The capture thread writes here on every packet; the main thread reads a
consistent snapshot to render the live view and, at the end, to persist.
A single lock guards all of it — snapshots are plain copies, so the renderer
never touches live structures while the sniffer is mutating them.
"""

from __future__ import annotations

import threading
import time
from collections import Counter, defaultdict


class LiveStats:
    def __init__(self):
        self._lock = threading.Lock()
        self.started = time.time()
        self.packets = 0
        self.devices: dict[str, dict] = {}                 # ip -> {mac, vendor, name}
        self.bytes_up: dict[str, int] = defaultdict(int)
        self.bytes_down: dict[str, int] = defaultdict(int)
        self.sni: dict[str, Counter] = defaultdict(Counter)
        self.dns: dict[str, Counter] = defaultdict(Counter)
        # ip -> {(remote_ip, remote_port, proto): [up, down]}
        self.flows: dict[str, dict] = defaultdict(dict)
        self.last_seen: dict[str, float] = {}

    def set_devices(self, devices) -> None:
        with self._lock:
            for d in devices:
                self.devices[d.ip] = {"mac": d.mac, "vendor": d.vendor,
                                      "name": getattr(d, "name", "")}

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

    def bump_packets(self, n: int = 1) -> None:
        with self._lock:
            self.packets += n

    def snapshot(self) -> dict:
        """A deep-enough copy that the caller can read without the lock."""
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
            }
