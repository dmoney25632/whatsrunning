"""Local SQLite storage. Everything stays on your machine in one file.

Counts are aggregated (one row per name with a running count), so the whole
of a monitoring session persists compactly and `report` reads it back fast.
All access is expected from a single thread (the main thread); the live
capture thread writes to the in-memory aggregator in stats.py instead.
"""

from __future__ import annotations

import sqlite3
import time
from collections import defaultdict
from pathlib import Path

from .paths import data_dir

DEFAULT_DB = data_dir() / "data.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    ip TEXT PRIMARY KEY,
    mac TEXT,
    vendor TEXT,
    name TEXT,
    first_seen REAL,
    last_seen REAL
);
CREATE TABLE IF NOT EXISTS dns (
    client_ip TEXT,
    qname TEXT,
    count INTEGER,
    PRIMARY KEY (client_ip, qname)
);
CREATE TABLE IF NOT EXISTS sni (
    client_ip TEXT,
    server_name TEXT,
    count INTEGER,
    PRIMARY KEY (client_ip, server_name)
);
CREATE TABLE IF NOT EXISTS flows (
    client_ip TEXT,
    remote_ip TEXT,
    remote_port INTEGER,
    proto TEXT,
    bytes_up INTEGER,
    bytes_down INTEGER,
    first_seen REAL,
    last_seen REAL,
    PRIMARY KEY (client_ip, remote_ip, remote_port, proto)
);
CREATE TABLE IF NOT EXISTS device_countries (
    ip TEXT,
    code TEXT,
    first_seen REAL,
    PRIMARY KEY (ip, code)
);
CREATE TABLE IF NOT EXISTS alerts (
    ts REAL,
    kind TEXT,
    ip TEXT,
    name TEXT,
    detail TEXT
);
"""


SCHEMA_VERSION = 2  # bump when the stored shape changes incompatibly


class Store:
    def __init__(self, path: Path = DEFAULT_DB):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript(SCHEMA)
        self._migrate()
        self.db.commit()

    def _migrate(self) -> None:
        """Upgrade a database created by an older version.

        Pre-0.3 used an incompatible devices/sni/dns shape (devices keyed by
        MAC, no name column; sni/dns without count + primary key). Those tables
        pre-date aggregation and can't be adapted in place, so they're rebuilt.
        Captured metadata is re-gathered on the next run; nothing precious is
        lost. flows/device_countries/alerts are forward-compatible and kept.
        """
        if self.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION:
            return
        cols = [r[1] for r in self.db.execute("PRAGMA table_info(devices)")]
        if cols and "name" not in cols:   # legacy, incompatible layout
            for t in ("devices", "sni", "dns"):
                self.db.execute(f"DROP TABLE IF EXISTS {t}")
            self.db.executescript(SCHEMA)
        self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def upsert_device(self, ip: str, mac: str, vendor: str, name: str = "") -> None:
        now = time.time()
        self.db.execute(
            """INSERT INTO devices (ip, mac, vendor, name, first_seen, last_seen)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET
                 mac=excluded.mac, vendor=excluded.vendor,
                 name=COALESCE(NULLIF(excluded.name,''), devices.name),
                 last_seen=excluded.last_seen""",
            (ip, mac, vendor, name, now, now),
        )

    def add_dns(self, client_ip: str, qname: str, count: int = 1) -> None:
        self.db.execute(
            """INSERT INTO dns (client_ip, qname, count) VALUES (?,?,?)
               ON CONFLICT(client_ip, qname) DO UPDATE SET count = count + excluded.count""",
            (client_ip, qname, count),
        )

    def add_sni(self, client_ip: str, server_name: str, count: int = 1) -> None:
        self.db.execute(
            """INSERT INTO sni (client_ip, server_name, count) VALUES (?,?,?)
               ON CONFLICT(client_ip, server_name) DO UPDATE SET count = count + excluded.count""",
            (client_ip, server_name, count),
        )

    def add_flow_bytes(self, client_ip: str, remote_ip: str, remote_port: int,
                       proto: str, up: int, down: int) -> None:
        now = time.time()
        self.db.execute(
            """INSERT INTO flows (client_ip, remote_ip, remote_port, proto,
                                  bytes_up, bytes_down, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(client_ip, remote_ip, remote_port, proto) DO UPDATE SET
                 bytes_up = bytes_up + excluded.bytes_up,
                 bytes_down = bytes_down + excluded.bytes_down,
                 last_seen = excluded.last_seen""",
            (client_ip, remote_ip, remote_port, proto, up, down, now, now),
        )

    def add_country(self, ip: str, code: str) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO device_countries (ip, code, first_seen) VALUES (?,?,?)",
            (ip, code, time.time()),
        )

    def add_alert(self, ts: float, kind: str, ip: str, name: str, detail: str) -> None:
        self.db.execute(
            "INSERT INTO alerts (ts, kind, ip, name, detail) VALUES (?,?,?,?,?)",
            (ts, kind, ip, name, detail),
        )

    def known_device_ips(self) -> set:
        return {r[0] for r in self.db.execute("SELECT ip FROM devices")}

    def known_countries(self) -> dict:
        out: dict = {}
        for ip, code in self.db.execute("SELECT ip, code FROM device_countries"):
            out.setdefault(ip, set()).add(code)
        return out

    def persist_snapshot(self, snap: dict) -> None:
        """Write a whole LiveStats snapshot (see stats.py) in one transaction."""
        for ip, meta in snap["devices"].items():
            self.upsert_device(ip, meta.get("mac", ""), meta.get("vendor", ""),
                               meta.get("name", ""))
        for ip, names in snap["sni"].items():
            for name, c in names.items():
                self.add_sni(ip, name, c)
        for ip, names in snap["dns"].items():
            for name, c in names.items():
                self.add_dns(ip, name, c)
        for ip, remotes in snap["flows"].items():
            for (rip, rport, proto), (up, down) in remotes.items():
                self.add_flow_bytes(ip, rip, rport, proto, up, down)
        for ip, codes in snap.get("device_countries", {}).items():
            for code in codes:
                self.add_country(ip, code)
        for a in snap.get("alerts", []):
            self.add_alert(a["ts"], a["kind"], a["ip"], a["name"], a["detail"])
        self.commit()

    def to_snapshot(self) -> dict:
        """Read the stored data back into the same shape as LiveStats.snapshot()."""
        devices = {}
        for ip, mac, vendor, name in self.db.execute(
                "SELECT ip, mac, vendor, name FROM devices"):
            devices[ip] = {"mac": mac or "", "vendor": vendor or "", "name": name or ""}
        bytes_up: dict = defaultdict(int)
        bytes_down: dict = defaultdict(int)
        flows: dict = defaultdict(dict)
        for ip, rip, rport, proto, up, down in self.db.execute(
                "SELECT client_ip, remote_ip, remote_port, proto, bytes_up, bytes_down FROM flows"):
            bytes_up[ip] += up
            bytes_down[ip] += down
            flows[ip][(rip, rport, proto)] = [up, down]
        sni: dict = defaultdict(dict)
        for ip, name, c in self.db.execute("SELECT client_ip, server_name, count FROM sni"):
            sni[ip][name] = c
        dns: dict = defaultdict(dict)
        for ip, name, c in self.db.execute("SELECT client_ip, qname, count FROM dns"):
            dns[ip][name] = c
        countries: dict = defaultdict(list)
        for ip, code in self.db.execute("SELECT ip, code FROM device_countries"):
            countries[ip].append(code)
        alerts = [
            {"ts": ts, "kind": kind, "ip": ip, "name": name, "detail": detail}
            for ts, kind, ip, name, detail in self.db.execute(
                "SELECT ts, kind, ip, name, detail FROM alerts ORDER BY ts DESC LIMIT 200")
        ]
        return {
            "started": None, "packets": 0,
            "devices": devices,
            "bytes_up": dict(bytes_up), "bytes_down": dict(bytes_down),
            "sni": {k: dict(v) for k, v in sni.items()},
            "dns": {k: dict(v) for k, v in dns.items()},
            "flows": {k: dict(v) for k, v in flows.items()},
            "last_seen": {},
            "device_countries": {k: sorted(v) for k, v in countries.items()},
            "alerts": alerts,
        }

    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.close()
