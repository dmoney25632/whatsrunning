"""Local SQLite storage. Everything stays on your machine in one file."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

DEFAULT_DB = Path.home() / ".whatsrunning" / "data.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT,
    vendor TEXT,
    first_seen REAL,
    last_seen REAL
);
CREATE TABLE IF NOT EXISTS dns (
    ts REAL,
    client_ip TEXT,
    qname TEXT
);
CREATE TABLE IF NOT EXISTS sni (
    ts REAL,
    client_ip TEXT,
    server_name TEXT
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
"""


class Store:
    def __init__(self, path: Path = DEFAULT_DB):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript(SCHEMA)
        self.db.commit()

    def upsert_device(self, mac: str, ip: str, vendor: str) -> None:
        now = time.time()
        self.db.execute(
            """INSERT INTO devices (mac, ip, vendor, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, last_seen=excluded.last_seen""",
            (mac, ip, vendor, now, now),
        )

    def add_dns(self, client_ip: str, qname: str) -> None:
        self.db.execute("INSERT INTO dns (ts, client_ip, qname) VALUES (?,?,?)",
                        (time.time(), client_ip, qname))

    def add_sni(self, client_ip: str, server_name: str) -> None:
        self.db.execute("INSERT INTO sni (ts, client_ip, server_name) VALUES (?,?,?)",
                        (time.time(), client_ip, server_name))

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

    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.close()
