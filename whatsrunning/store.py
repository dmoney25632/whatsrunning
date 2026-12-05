"""Local SQLite storage. Everything stays on your machine in one file.

Data model (schema v3):

  networks          one row per home network, id = the router's MAC (lowercase)
  devices           per network, identified by MAC (so an IP change is the same
                    device); user_label / grp / trusted are the owner's own notes
  device_facts      open-ended key/value facts about a device (hostname from
                    mDNS, DHCP fingerprint, OS guess...), one value per source
  dns, sni          per-device lookup / HTTPS-name counts
  flows             per-device byte totals per (remote ip, port, proto)
  device_countries  countries each device has reached
  alerts            with severity (info / warn / high)
  sessions          one row per monitoring run
  traffic_buckets   per-device bytes per minute (minute = unix_ts // 60)
  events            the connection feed (dns / tls / connect / analyzer events),
                    pruned after `retention_days`
  dns_answers       remote IP -> hostname learned from DNS responses

A device whose MAC was never learned is keyed "ip:<address>".

Counts are aggregated, so a session persists compactly. Each Store wraps one
SQLite connection: use it from one thread only (the dashboard server opens a
fresh Store per request).
"""

from __future__ import annotations

import sqlite3
import time
from collections import defaultdict
from pathlib import Path

from .paths import data_dir

DEFAULT_DB = data_dir() / "data.db"
LEGACY = "legacy"            # network id for data recorded before v3
SCHEMA_VERSION = 3           # bump when the stored shape changes incompatibly

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (
    id TEXT PRIMARY KEY,
    label TEXT,
    gateway_ip TEXT,
    first_seen REAL,
    last_seen REAL,
    confirmed INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
    network_id TEXT,
    mac TEXT,
    ip TEXT,
    vendor TEXT,
    name TEXT,
    user_label TEXT,
    grp TEXT,
    trusted INTEGER,
    first_seen REAL,
    last_seen REAL,
    PRIMARY KEY (network_id, mac)
);
CREATE INDEX IF NOT EXISTS devices_ip ON devices (network_id, ip);
CREATE TABLE IF NOT EXISTS device_facts (
    network_id TEXT,
    mac TEXT,
    key TEXT,
    value TEXT,
    source TEXT,
    ts REAL,
    PRIMARY KEY (network_id, mac, key, source)
);
CREATE TABLE IF NOT EXISTS dns (
    network_id TEXT,
    mac TEXT,
    qname TEXT,
    count INTEGER,
    first_seen REAL,
    last_seen REAL,
    PRIMARY KEY (network_id, mac, qname)
);
CREATE TABLE IF NOT EXISTS sni (
    network_id TEXT,
    mac TEXT,
    server_name TEXT,
    count INTEGER,
    first_seen REAL,
    last_seen REAL,
    PRIMARY KEY (network_id, mac, server_name)
);
CREATE TABLE IF NOT EXISTS flows (
    network_id TEXT,
    mac TEXT,
    remote_ip TEXT,
    remote_port INTEGER,
    proto TEXT,
    bytes_up INTEGER,
    bytes_down INTEGER,
    first_seen REAL,
    last_seen REAL,
    PRIMARY KEY (network_id, mac, remote_ip, remote_port, proto)
);
CREATE TABLE IF NOT EXISTS device_countries (
    network_id TEXT,
    mac TEXT,
    code TEXT,
    first_seen REAL,
    PRIMARY KEY (network_id, mac, code)
);
CREATE TABLE IF NOT EXISTS alerts (
    ts REAL,
    network_id TEXT,
    mac TEXT,
    ip TEXT,
    kind TEXT,
    severity TEXT,
    name TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS alerts_net_ts ON alerts (network_id, ts);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    network_id TEXT,
    started REAL,
    ended REAL,
    packets INTEGER
);
CREATE TABLE IF NOT EXISTS traffic_buckets (
    network_id TEXT,
    mac TEXT,
    minute INTEGER,
    bytes_up INTEGER,
    bytes_down INTEGER,
    PRIMARY KEY (network_id, mac, minute)
);
CREATE TABLE IF NOT EXISTS events (
    ts REAL,
    network_id TEXT,
    mac TEXT,
    kind TEXT,
    host TEXT,
    remote_ip TEXT,
    remote_port INTEGER,
    proto TEXT,
    bytes INTEGER,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS events_net_ts ON events (network_id, ts);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE TABLE IF NOT EXISTS dns_answers (
    network_id TEXT,
    ip TEXT,
    name TEXT,
    last_seen REAL,
    PRIMARY KEY (network_id, ip)
);
"""

_V2_TABLES = ("devices", "dns", "sni", "flows", "device_countries", "alerts")
_EVENT_COLS = ("host", "remote_ip", "remote_port", "proto", "bytes", "detail")


def _norm_mac(mac) -> str:
    return (mac or "").strip().lower()


def _ip_of_key(mac: str) -> str:
    return mac[3:] if mac.startswith("ip:") else mac


def _default_severity(kind: str) -> str:
    return "warn" if kind in ("new_country", "new_device") else "info"


class Store:
    def __init__(self, path: Path | str | None = None):
        path = Path(path) if path is not None else DEFAULT_DB
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(str(path), timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")   # readers don't block the writer
        except sqlite3.DatabaseError:
            pass
        self._known_networks: set = set()
        self._migrate()
        self._ensure_extra_columns()
        self.db.commit()

    # -- schema --------------------------------------------------------------
    def _create_schema(self) -> None:
        for stmt in SCHEMA.split(";"):
            if stmt.strip():
                self.db.execute(stmt)

    def _ensure_extra_columns(self) -> None:
        """Additive columns that don't warrant a schema-version bump.

        `networks.confirmed` records that the owner confirmed this router's MAC
        interactively (by typing its IP), which later gates unattended runs.
        Added in place so existing v3 databases pick it up without a migration.
        """
        if "confirmed" not in self._cols("networks"):
            self.db.execute("ALTER TABLE networks ADD COLUMN confirmed INTEGER")

    def _cols(self, table: str) -> list[str]:
        return [r[1] for r in self.db.execute(f"PRAGMA table_info({table})")]

    def _migrate(self) -> None:
        """Create the schema, upgrading older databases in place.

        v2 (devices keyed by IP, no networks) -> v3: every existing row is
        kept and assigned network "legacy"; devices are re-keyed by MAC and
        per-IP rows are mapped onto their device's MAC ("ip:<addr>" if none).
        Pre-0.3 databases (devices without a name column; sni/dns without
        counts) can't be adapted, so those three tables are dropped as before.
        """
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version >= SCHEMA_VERSION:
            self._create_schema()
            return
        # One explicit transaction, so a failed upgrade leaves the v2 file as it was.
        self.db.commit()
        self.db.isolation_level = None
        self.db.execute("BEGIN")
        try:
            self._upgrade()
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        finally:
            self.db.isolation_level = ""

    def _upgrade(self) -> None:
        tables = {r[0] for r in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        dcols = self._cols("devices") if "devices" in tables else []
        if dcols and "name" not in dcols:          # pre-0.3, incompatible layout
            for t in ("devices", "sni", "dns"):
                self.db.execute(f"DROP TABLE IF EXISTS {t}")
            tables -= {"devices", "sni", "dns"}
        old = [t for t in _V2_TABLES if t in tables and "network_id" not in self._cols(t)]
        for t in old:
            self.db.execute(f"DROP TABLE IF EXISTS {t}_v2")
            self.db.execute(f"ALTER TABLE {t} RENAME TO {t}_v2")
        self._create_schema()
        if old:
            self._copy_v2(set(old))
            for t in old:
                self.db.execute(f"DROP TABLE {t}_v2")
        self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _copy_v2(self, old: set) -> None:
        nid = LEGACY
        ip2mac: dict = {}
        stamps: list = []
        if "devices" in old:
            for ip, mac, vendor, name, first, last in self.db.execute(
                    "SELECT ip, mac, vendor, name, first_seen, last_seen FROM devices_v2 "
                    "ORDER BY COALESCE(last_seen, 0)").fetchall():
                key = _norm_mac(mac) or f"ip:{ip}"
                ip2mac[ip] = key
                stamps += [t for t in (first, last) if t]
                self.db.execute(
                    """INSERT INTO devices (network_id, mac, ip, vendor, name, first_seen, last_seen)
                       VALUES (?,?,?,?,?,?,?)
                       ON CONFLICT(network_id, mac) DO UPDATE SET
                         ip=excluded.ip,
                         vendor=COALESCE(NULLIF(excluded.vendor,''), devices.vendor),
                         name=COALESCE(NULLIF(excluded.name,''), devices.name),
                         first_seen=MIN(COALESCE(devices.first_seen, excluded.first_seen),
                                        COALESCE(excluded.first_seen, devices.first_seen)),
                         last_seen=excluded.last_seen""",
                    (nid, key, ip, vendor, name, first, last))

        def k(ip):
            return ip2mac.get(ip) or f"ip:{ip}"

        for table, col in (("dns", "qname"), ("sni", "server_name")):
            if table in old:
                for ip, name, c in self.db.execute(
                        f"SELECT client_ip, {col}, count FROM {table}_v2").fetchall():
                    self.db.execute(
                        f"""INSERT INTO {table} (network_id, mac, {col}, count) VALUES (?,?,?,?)
                            ON CONFLICT(network_id, mac, {col}) DO UPDATE SET
                              count = count + excluded.count""",
                        (nid, k(ip), name, c or 0))
        if "flows" in old:
            for ip, rip, rport, proto, up, down, first, last in self.db.execute(
                    "SELECT client_ip, remote_ip, remote_port, proto, bytes_up, bytes_down, "
                    "first_seen, last_seen FROM flows_v2").fetchall():
                stamps += [t for t in (first, last) if t]
                self._upsert_flow(nid, k(ip), rip, rport, proto, up or 0, down or 0,
                                  first, last)
        if "device_countries" in old:
            for ip, code, first in self.db.execute(
                    "SELECT ip, code, first_seen FROM device_countries_v2").fetchall():
                self.db.execute(
                    "INSERT OR IGNORE INTO device_countries (network_id, mac, code, first_seen) "
                    "VALUES (?,?,?,?)", (nid, k(ip), code, first))
        if "alerts" in old:
            for ts, kind, ip, name, detail in self.db.execute(
                    "SELECT ts, kind, ip, name, detail FROM alerts_v2").fetchall():
                stamps += [ts] if ts else []
                self.db.execute(
                    "INSERT INTO alerts (ts, network_id, mac, ip, kind, severity, name, detail) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (ts, nid, k(ip), ip, kind, _default_severity(kind), name, detail))
        had_rows = any(self.db.execute(f"SELECT 1 FROM {t} WHERE network_id=? LIMIT 1", (nid,))
                       .fetchone() for t in ("devices", "dns", "sni", "flows", "alerts"))
        if had_rows:
            first = min(stamps) if stamps else time.time()
            last = max(stamps) if stamps else first
            self.db.execute(
                "INSERT OR IGNORE INTO networks (id, label, gateway_ip, first_seen, last_seen) "
                "VALUES (?,?,?,?,?)", (nid, "Earlier data (before networks were tracked)",
                                       None, first, last))

    # -- networks ------------------------------------------------------------
    def touch_network(self, network_id: str, gateway_ip: str | None = None,
                      label: str | None = None, ts: float | None = None) -> None:
        """Create or refresh a network. An existing label is never overwritten."""
        now = ts or time.time()
        self.db.execute(
            """INSERT INTO networks (id, label, gateway_ip, first_seen, last_seen)
               VALUES (?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
                 last_seen=MAX(COALESCE(networks.last_seen, 0), excluded.last_seen),
                 gateway_ip=COALESCE(excluded.gateway_ip, networks.gateway_ip),
                 label=COALESCE(networks.label, excluded.label)""",
            (network_id, label, gateway_ip, now, now))
        self._known_networks.add(network_id)

    def _ensure_network(self, network_id: str) -> None:
        if network_id not in self._known_networks:
            self.db.execute(
                "INSERT OR IGNORE INTO networks (id, first_seen, last_seen) VALUES (?,?,?)",
                (network_id, time.time(), time.time()))
            self._known_networks.add(network_id)

    def set_network_label(self, network_id: str, label: str | None) -> None:
        self._ensure_network(network_id)
        self.db.execute("UPDATE networks SET label=? WHERE id=?", (label, network_id))
        self.db.commit()

    def confirm_network(self, network_id: str) -> None:
        """Record that the owner confirmed this router interactively.

        Only a confirmed network may be monitored unattended (scheduled runs).
        """
        self._ensure_network(network_id)
        self.db.execute("UPDATE networks SET confirmed=1 WHERE id=?", (network_id,))
        self.db.commit()

    def network_confirmed(self, network_id: str) -> bool:
        row = self.db.execute("SELECT confirmed FROM networks WHERE id=?",
                              (network_id,)).fetchone()
        return bool(row and row[0])

    def networks(self) -> list[dict]:
        """All networks, most recently seen first."""
        counts = dict(self.db.execute(
            "SELECT network_id, COUNT(*) FROM devices GROUP BY network_id").fetchall())
        return [{"id": i, "label": label, "gateway_ip": gw, "first_seen": first,
                 "last_seen": last, "device_count": counts.get(i, 0)}
                for i, label, gw, first, last in self.db.execute(
                    "SELECT id, label, gateway_ip, first_seen, last_seen FROM networks "
                    "ORDER BY COALESCE(last_seen, 0) DESC, id")]

    def latest_network_id(self) -> str | None:
        row = self.db.execute(
            "SELECT id FROM networks ORDER BY COALESCE(last_seen, 0) DESC, id LIMIT 1").fetchone()
        return row[0] if row else None

    def _nid(self, network_id: str | None) -> str | None:
        return network_id or self.latest_network_id()

    # -- sessions ------------------------------------------------------------
    def start_session(self, network_id: str, started: float | None = None) -> int:
        self._ensure_network(network_id)
        cur = self.db.execute(
            "INSERT INTO sessions (network_id, started, ended, packets) VALUES (?,?,?,0)",
            (network_id, started or time.time(), None))
        self.db.commit()
        return int(cur.lastrowid)

    def end_session(self, session_id: int, ended: float | None = None) -> None:
        self.db.execute("UPDATE sessions SET ended=? WHERE id=?",
                        (ended or time.time(), session_id))
        self.db.commit()

    # -- devices -------------------------------------------------------------
    def _mac_for_ip(self, network_id: str, ip: str) -> str | None:
        row = self.db.execute(
            "SELECT mac FROM devices WHERE network_id=? AND ip=? "
            "ORDER BY COALESCE(last_seen, 0) DESC LIMIT 1", (network_id, ip)).fetchone()
        return row[0] if row else None

    def _key(self, network_id: str, ip: str, mac: str | None = None) -> str:
        return _norm_mac(mac) or self._mac_for_ip(network_id, ip) or f"ip:{ip}"

    def upsert_device(self, ip: str, mac: str, vendor: str, name: str = "",
                      network_id: str = LEGACY, ts: float | None = None) -> str:
        """Insert/refresh a device (keyed by MAC). Returns its device key."""
        self._ensure_network(network_id)
        now = ts or time.time()
        key = self._key(network_id, ip, mac)
        self.db.execute(
            """INSERT INTO devices (network_id, mac, ip, vendor, name, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(network_id, mac) DO UPDATE SET
                 ip=excluded.ip,
                 vendor=COALESCE(NULLIF(excluded.vendor,''), devices.vendor),
                 name=COALESCE(NULLIF(excluded.name,''), devices.name),
                 last_seen=MAX(COALESCE(devices.last_seen, 0), excluded.last_seen)""",
            (network_id, key, ip, vendor or "", name or "", now, now))
        return key

    def set_device_label(self, network_id: str, mac: str, label: str | None = None,
                         grp: str | None = None, trusted: bool | None = None) -> None:
        """Set the owner's notes on a device. None leaves a field unchanged;
        pass "" to clear label/grp."""
        mac = _norm_mac(mac)
        self._ensure_network(network_id)
        self.db.execute(
            "INSERT OR IGNORE INTO devices (network_id, mac, first_seen, last_seen) "
            "VALUES (?,?,?,?)", (network_id, mac, time.time(), time.time()))
        if label is not None:
            self.db.execute("UPDATE devices SET user_label=? WHERE network_id=? AND mac=?",
                            (label or None, network_id, mac))
        if grp is not None:
            self.db.execute("UPDATE devices SET grp=? WHERE network_id=? AND mac=?",
                            (grp or None, network_id, mac))
        if trusted is not None:
            self.db.execute("UPDATE devices SET trusted=? WHERE network_id=? AND mac=?",
                            (1 if trusted else 0, network_id, mac))
        self.db.commit()

    def set_fact(self, network_id: str, mac: str, key: str, value: str, source: str,
                 ts: float | None = None) -> None:
        self.db.execute(
            """INSERT INTO device_facts (network_id, mac, key, value, source, ts)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(network_id, mac, key, source) DO UPDATE SET
                 value=excluded.value, ts=excluded.ts""",
            (network_id, _norm_mac(mac), key, value, source, ts or time.time()))

    def device_facts(self, network_id: str, mac: str) -> list[dict]:
        return [{"key": k, "value": v, "source": s, "ts": t} for k, v, s, t in self.db.execute(
            "SELECT key, value, source, ts FROM device_facts WHERE network_id=? AND mac=? "
            "ORDER BY key, ts DESC", (network_id, _norm_mac(mac)))]

    def find_device(self, network_id: str | None, ref: str) -> str | None:
        """The device key for a MAC (any case, ':' or '-'), a stored key
        ("ip:<addr>"), or a current IP; None if no such device here."""
        nid = self._nid(network_id)
        ref = (ref or "").strip().lower()
        if not nid or not ref:
            return None
        cand = ref.replace("-", ":") if len(ref) == 17 and ref.count("-") == 5 else ref
        if self.db.execute("SELECT 1 FROM devices WHERE network_id=? AND mac=?",
                           (nid, cand)).fetchone():
            return cand
        return self._mac_for_ip(nid, ref)

    def device_labels(self, network_id: str) -> dict:
        """{mac: {"user_label", "group", "trusted"}} for devices with any set."""
        return {mac: {"user_label": ul or "", "group": g or "",
                      "trusted": None if t is None else bool(t)}
                for mac, ul, g, t in self.db.execute(
                    "SELECT mac, user_label, grp, trusted FROM devices WHERE network_id=? AND "
                    "(user_label IS NOT NULL OR grp IS NOT NULL OR trusted IS NOT NULL)",
                    (network_id,))}

    def _merge_placeholder(self, nid: str, ip: str, mac: str) -> None:
        """Fold a device stored as "ip:<addr>" (MAC unknown then) into its
        MAC row: counts and bytes are summed, the newer fact wins, the owner's
        notes are kept, then the placeholder is removed. Caller commits."""
        ph = f"ip:{ip}"
        db = self.db
        for table, col in (("dns", "qname"), ("sni", "server_name")):
            db.execute(
                f"""INSERT INTO {table} (network_id, mac, {col}, count, first_seen, last_seen)
                    SELECT network_id, ?, {col}, count, first_seen, last_seen FROM {table}
                    WHERE network_id=? AND mac=?
                    ON CONFLICT(network_id, mac, {col}) DO UPDATE SET
                      count = {table}.count + excluded.count,
                      first_seen = MIN(COALESCE({table}.first_seen, excluded.first_seen),
                                       COALESCE(excluded.first_seen, {table}.first_seen)),
                      last_seen = MAX(COALESCE({table}.last_seen, 0),
                                      COALESCE(excluded.last_seen, 0))""", (mac, nid, ph))
        for rip, rport, proto, up, down, first, last in db.execute(
                "SELECT remote_ip, remote_port, proto, bytes_up, bytes_down, first_seen, last_seen "
                "FROM flows WHERE network_id=? AND mac=?", (nid, ph)).fetchall():
            self._upsert_flow(nid, mac, rip, rport, proto, up or 0, down or 0, first, last)
        db.execute(
            """INSERT INTO traffic_buckets (network_id, mac, minute, bytes_up, bytes_down)
               SELECT network_id, ?, minute, bytes_up, bytes_down FROM traffic_buckets
               WHERE network_id=? AND mac=?
               ON CONFLICT(network_id, mac, minute) DO UPDATE SET
                 bytes_up = traffic_buckets.bytes_up + excluded.bytes_up,
                 bytes_down = traffic_buckets.bytes_down + excluded.bytes_down""",
            (mac, nid, ph))
        db.execute(
            "INSERT OR IGNORE INTO device_countries (network_id, mac, code, first_seen) "
            "SELECT network_id, ?, code, first_seen FROM device_countries "
            "WHERE network_id=? AND mac=?", (mac, nid, ph))
        db.execute(
            """INSERT INTO device_facts (network_id, mac, key, value, source, ts)
               SELECT network_id, ?, key, value, source, ts FROM device_facts
               WHERE network_id=? AND mac=?
               ON CONFLICT(network_id, mac, key, source) DO UPDATE SET
                 value = excluded.value, ts = excluded.ts
               WHERE COALESCE(excluded.ts, 0) > COALESCE(device_facts.ts, 0)""",
            (mac, nid, ph))
        for table in ("dns", "sni", "flows", "traffic_buckets", "device_countries",
                      "device_facts"):
            db.execute(f"DELETE FROM {table} WHERE network_id=? AND mac=?", (nid, ph))
        for table in ("alerts", "events"):
            db.execute(f"UPDATE {table} SET mac=? WHERE network_id=? AND mac=?", (mac, nid, ph))
        row = db.execute("SELECT ip, vendor, name, user_label, grp, trusted, first_seen, last_seen "
                         "FROM devices WHERE network_id=? AND mac=?", (nid, ph)).fetchone()
        if row is not None:
            p_ip, vendor, name, ulabel, grp, trusted, first, last = row
            db.execute(
                "INSERT OR IGNORE INTO devices (network_id, mac, ip, first_seen, last_seen) "
                "VALUES (?,?,?,?,?)", (nid, mac, p_ip or ip, first, last))
            db.execute(
                """UPDATE devices SET
                     vendor = COALESCE(NULLIF(vendor, ''), ?),
                     name = COALESCE(NULLIF(name, ''), ?),
                     user_label = COALESCE(user_label, ?),
                     grp = COALESCE(grp, ?),
                     trusted = COALESCE(trusted, ?),
                     first_seen = MIN(COALESCE(first_seen, ?), COALESCE(?, first_seen)),
                     last_seen = MAX(COALESCE(last_seen, 0), COALESCE(?, 0))
                   WHERE network_id=? AND mac=?""",
                (vendor, name, ulabel, grp, trusted, first, first, last, nid, mac))
            db.execute("DELETE FROM devices WHERE network_id=? AND mac=?", (nid, ph))

    def known_device_macs(self, network_id: str) -> set:
        return {r[0] for r in self.db.execute(
            "SELECT mac FROM devices WHERE network_id=?", (network_id,))}

    def known_device_ips(self, network_id: str | None = None) -> set:
        nid = self._nid(network_id)
        return {r[0] for r in self.db.execute(
            "SELECT ip FROM devices WHERE network_id=? AND ip IS NOT NULL", (nid,))}

    def known_countries_by_mac(self, network_id: str) -> dict:
        out: dict = {}
        for mac, code in self.db.execute(
                "SELECT mac, code FROM device_countries WHERE network_id=?", (network_id,)):
            out.setdefault(mac, set()).add(code)
        return out

    def known_countries(self, network_id: str | None = None) -> dict:
        """{device ip: {country codes}} for a network (default: most recent)."""
        nid = self._nid(network_id)
        ips = dict(self.db.execute(
            "SELECT mac, ip FROM devices WHERE network_id=?", (nid,)).fetchall())
        out: dict = {}
        for mac, codes in self.known_countries_by_mac(nid).items():
            out.setdefault(ips.get(mac) or _ip_of_key(mac), set()).update(codes)
        return out

    # -- writing counts (IP-based convenience; resolve to the device's MAC) ---
    def add_dns(self, client_ip: str, qname: str, count: int = 1,
                network_id: str = LEGACY, mac: str | None = None) -> None:
        self._ensure_network(network_id)
        self._upsert_name("dns", "qname", network_id, self._key(network_id, client_ip, mac),
                          qname, count, time.time())

    def add_sni(self, client_ip: str, server_name: str, count: int = 1,
                network_id: str = LEGACY, mac: str | None = None) -> None:
        self._ensure_network(network_id)
        self._upsert_name("sni", "server_name", network_id,
                          self._key(network_id, client_ip, mac), server_name, count, time.time())

    def add_flow_bytes(self, client_ip: str, remote_ip: str, remote_port: int,
                       proto: str, up: int, down: int, network_id: str = LEGACY,
                       mac: str | None = None) -> None:
        self._ensure_network(network_id)
        now = time.time()
        self._upsert_flow(network_id, self._key(network_id, client_ip, mac),
                          remote_ip, remote_port, proto, up, down, now, now)

    def add_country(self, ip: str, code: str, network_id: str = LEGACY,
                    mac: str | None = None) -> None:
        self._ensure_network(network_id)
        self.db.execute(
            "INSERT OR IGNORE INTO device_countries (network_id, mac, code, first_seen) "
            "VALUES (?,?,?,?)", (network_id, self._key(network_id, ip, mac), code, time.time()))

    def add_alert(self, ts: float, kind: str, ip: str, name: str, detail: str,
                  network_id: str = LEGACY, mac: str | None = None,
                  severity: str | None = None) -> None:
        self._ensure_network(network_id)
        self.db.execute(
            "INSERT INTO alerts (ts, network_id, mac, ip, kind, severity, name, detail) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (ts, network_id, self._key(network_id, ip, mac), ip, kind,
             severity or _default_severity(kind), name, detail))

    def _upsert_name(self, table: str, col: str, nid: str, mac: str, name: str,
                     count: int, now: float) -> None:
        self.db.execute(
            f"""INSERT INTO {table} (network_id, mac, {col}, count, first_seen, last_seen)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(network_id, mac, {col}) DO UPDATE SET
                  count = count + excluded.count, last_seen = excluded.last_seen""",
            (nid, mac, name, count, now, now))

    def _upsert_flow(self, nid, mac, rip, rport, proto, up, down, first, last) -> None:
        self.db.execute(
            """INSERT INTO flows (network_id, mac, remote_ip, remote_port, proto,
                                  bytes_up, bytes_down, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(network_id, mac, remote_ip, remote_port, proto) DO UPDATE SET
                 bytes_up = bytes_up + excluded.bytes_up,
                 bytes_down = bytes_down + excluded.bytes_down,
                 last_seen = MAX(COALESCE(flows.last_seen, 0), COALESCE(excluded.last_seen, 0))""",
            (nid, mac, rip, rport, proto, up, down, first, last))

    # -- bulk writes from LiveStats -------------------------------------------
    def persist_delta(self, delta: dict, network_id: str | None = None,
                      session_id: int | None = None, ip_to_mac: dict | None = None) -> None:
        """Write one LiveStats.drain() result in a single transaction.

        Counts and bytes are *added*, so each drain must be persisted once.
        IP-keyed data is mapped to device MACs via `ip_to_mac`, then the
        delta's own device table, then the IP's last-known device here,
        else "ip:<addr>". Also accepts a LiveStats.snapshot() (the keys it
        lacks are skipped). A device stored earlier as "ip:<addr>" whose MAC
        is now known is merged into its MAC row first (_merge_placeholder).
        """
        nid = network_id or LEGACY
        now = delta.get("ts") or time.time()
        macs = {ip: _norm_mac(m) for ip, m in (ip_to_mac or {}).items() if _norm_mac(m)}
        for ip, meta in delta.get("devices", {}).items():
            if ip not in macs and _norm_mac(meta.get("mac")):
                macs[ip] = _norm_mac(meta.get("mac"))
        cache: dict = {}

        def key(ip, mac=None):
            m = _norm_mac(mac)
            if m:
                return m
            if ip not in cache:
                cache[ip] = macs.get(ip) or self._key(nid, ip)
            return cache[ip]

        last_seen = delta.get("last_seen", {})
        learned = dict(macs)
        for item in list(delta.get("facts", [])) + list(delta.get("alerts", [])):
            if _norm_mac(item.get("mac")) and item.get("ip"):
                learned.setdefault(item["ip"], _norm_mac(item["mac"]))
        with self.db:
            self.touch_network(nid, ts=now)
            # devices first stored as "ip:<addr>" whose MAC is now known
            for (ph,) in self.db.execute(
                    "SELECT mac FROM devices WHERE network_id=? AND mac LIKE 'ip:%'",
                    (nid,)).fetchall():
                if learned.get(ph[3:]):
                    self._merge_placeholder(nid, ph[3:], learned[ph[3:]])
            for ip, meta in delta.get("devices", {}).items():
                self.upsert_device(ip, key(ip), meta.get("vendor", ""), meta.get("name", ""),
                                   network_id=nid, ts=last_seen.get(ip) or now)
            for ip, names in delta.get("sni", {}).items():
                for name, c in names.items():
                    self._upsert_name("sni", "server_name", nid, key(ip), name, c, now)
            for ip, names in delta.get("dns", {}).items():
                for name, c in names.items():
                    self._upsert_name("dns", "qname", nid, key(ip), name, c, now)
            for ip, remotes in delta.get("flows", {}).items():
                for (rip, rport, proto), (up, down) in remotes.items():
                    self._upsert_flow(nid, key(ip), rip, rport, proto, up, down, now, now)
            for ip, codes in delta.get("device_countries", {}).items():
                for code in codes:
                    self.db.execute(
                        "INSERT OR IGNORE INTO device_countries (network_id, mac, code, first_seen) "
                        "VALUES (?,?,?,?)", (nid, key(ip), code, now))
            for a in delta.get("alerts", []):
                self.db.execute(
                    "INSERT INTO alerts (ts, network_id, mac, ip, kind, severity, name, detail) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (a["ts"], nid, key(a["ip"], a.get("mac")), a["ip"], a["kind"],
                     a.get("severity") or _default_severity(a["kind"]),
                     a.get("name"), a.get("detail")))
            for (ip, minute), (up, down) in delta.get("buckets", {}).items():
                self.db.execute(
                    """INSERT INTO traffic_buckets (network_id, mac, minute, bytes_up, bytes_down)
                       VALUES (?,?,?,?,?)
                       ON CONFLICT(network_id, mac, minute) DO UPDATE SET
                         bytes_up = bytes_up + excluded.bytes_up,
                         bytes_down = bytes_down + excluded.bytes_down""",
                    (nid, key(ip), int(minute), up, down))
            self.db.executemany(
                "INSERT INTO events (ts, network_id, mac, kind, host, remote_ip, remote_port, "
                "proto, bytes, detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(e["ts"], nid, key(e["ip"], e.get("mac")), e["kind"],
                  *(e.get(c) for c in _EVENT_COLS)) for e in delta.get("events", [])])
            for f in delta.get("facts", []):
                self.set_fact(nid, key(f["ip"], f.get("mac")), f["key"], f["value"],
                              f["source"], f.get("ts"))
            for rip, (name, ts) in delta.get("dns_answers", {}).items():
                self.db.execute(
                    """INSERT INTO dns_answers (network_id, ip, name, last_seen) VALUES (?,?,?,?)
                       ON CONFLICT(network_id, ip) DO UPDATE SET
                         name=excluded.name, last_seen=excluded.last_seen""",
                    (nid, rip, name, ts))
            if session_id is not None:
                self.db.execute(
                    "UPDATE sessions SET packets = COALESCE(packets, 0) + ?, ended = ? WHERE id=?",
                    (int(delta.get("packets", 0) or 0), now, session_id))

    def persist_snapshot(self, snap: dict, network_id: str | None = None) -> None:
        """Write a whole LiveStats.snapshot() (adds its totals; use once)."""
        self.persist_delta(snap, network_id=network_id)

    # -- retention -------------------------------------------------------------
    def prune_events(self, keep_days: float = 7, now: float | None = None) -> int:
        """Delete events older than keep_days. Returns how many were removed."""
        cutoff = (now or time.time()) - keep_days * 86400
        with self.db:
            return self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount

    def prune_buckets(self, keep_days: float = 90, now: float | None = None) -> int:
        cutoff = int(((now or time.time()) - keep_days * 86400) // 60)
        with self.db:
            return self.db.execute(
                "DELETE FROM traffic_buckets WHERE minute < ?", (cutoff,)).rowcount

    # -- reading ---------------------------------------------------------------
    def name_for_ip(self, network_id: str, ip: str) -> str | None:
        row = self.db.execute("SELECT name FROM dns_answers WHERE network_id=? AND ip=?",
                              (network_id, ip)).fetchone()
        return row[0] if row else None

    def device_timeline(self, network_id: str, mac: str, since: float | None = None) -> list[dict]:
        """Per-minute bytes for one device, oldest first.

        [{"minute": int, "ts": minute*60, "bytes_up": int, "bytes_down": int}]
        """
        first = int(since // 60) if since else 0
        return [{"minute": m, "ts": m * 60, "bytes_up": up, "bytes_down": down}
                for m, up, down in self.db.execute(
                    "SELECT minute, bytes_up, bytes_down FROM traffic_buckets "
                    "WHERE network_id=? AND mac=? AND minute >= ? ORDER BY minute",
                    (network_id, _norm_mac(mac), first))]

    def recent_events(self, network_id: str, limit: int = 100,
                      mac: str | None = None) -> list[dict]:
        """Newest-first connection-feed events for a network (optionally one device)."""
        sql = ("SELECT ts, mac, kind, host, remote_ip, remote_port, proto, bytes, detail "
               "FROM events WHERE network_id=?")
        args: list = [network_id]
        if mac:
            sql += " AND mac=?"
            args.append(_norm_mac(mac))
        sql += " ORDER BY ts DESC, rowid DESC LIMIT ?"
        args.append(int(limit))
        return [{"ts": ts, "mac": m, "kind": kind, "host": host, "remote_ip": rip,
                 "remote_port": rport, "proto": proto, "bytes": b, "detail": detail}
                for ts, m, kind, host, rip, rport, proto, b, detail in self.db.execute(sql, args)]

    def query_alerts(self, network_id: str | None = None, since: float | None = None,
                     severities=None, kind: str | None = None, mac: str | None = None,
                     limit: int = 500) -> list[dict]:
        """Newest-first stored alerts. network_id None = every network."""
        sql = ("SELECT ts, network_id, mac, ip, kind, severity, name, detail FROM alerts "
               "WHERE 1=1")
        args: list = []
        if network_id:
            sql += " AND network_id=?"
            args.append(network_id)
        if since is not None:
            sql += " AND ts >= ?"
            args.append(float(since))
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if mac:
            sql += " AND mac=?"
            args.append(_norm_mac(mac))
        sql += " ORDER BY ts DESC, rowid DESC"
        out = []
        for ts, nid, m, ip, k, sev, name, detail in self.db.execute(sql, args):
            sev = sev or _default_severity(k)
            if severities and sev not in severities:
                continue
            out.append({"ts": ts, "network_id": nid, "mac": m, "ip": ip, "kind": k,
                        "severity": sev, "name": name, "detail": detail})
            if len(out) >= limit:
                break
        return out

    def _empty_snapshot(self, nid=None) -> dict:
        return {"started": None, "packets": 0, "network_id": nid, "devices": {},
                "bytes_up": {}, "bytes_down": {}, "sni": {}, "dns": {}, "flows": {},
                "last_seen": {}, "device_countries": {}, "alerts": [], "facts": {}}

    def to_snapshot(self, network_id: str | None = None) -> dict:
        """Stored data for one network in the shape of LiveStats.snapshot().

        network_id None = the most recently seen network. Keys are each
        device's last-known IP (a device whose IP was since taken by a newer
        device is keyed by its MAC instead). Device meta adds "id" (the device
        key used by the API), "user_label", "group", "trusted", "hostname"
        (reverse DNS), "ip", and from identity.annotate: "name" (the display
        name), "kind", "os", "model", "identity_confidence".
        """
        nid = self._nid(network_id)
        if nid is None:
            return self._empty_snapshot()
        rows = self.db.execute(
            "SELECT mac, ip, vendor, name, user_label, grp, trusted, first_seen, last_seen "
            "FROM devices WHERE network_id=? ORDER BY COALESCE(last_seen, 0) DESC",
            (nid,)).fetchall()
        keys: dict = {}
        taken: set = set()
        devices: dict = {}
        last_seen: dict = {}
        for mac, ip, vendor, name, ulabel, grp, trusted, _first, last in rows:
            k = ip if ip and ip not in taken else _ip_of_key(mac)
            if k in taken:
                k = mac
            taken.add(k)
            keys[mac] = k
            devices[k] = {"mac": "" if mac.startswith("ip:") else mac, "id": mac,
                          "vendor": vendor or "", "name": ulabel or name or "",
                          "hostname": name or "", "user_label": ulabel or "",
                          "group": grp or "", "trusted": None if trusted is None else bool(trusted),
                          "ip": ip or ""}
            if last:
                last_seen[k] = last

        def k(mac):
            if mac not in keys:
                keys[mac] = _ip_of_key(mac)
            return keys[mac]

        bytes_up: dict = defaultdict(int)
        bytes_down: dict = defaultdict(int)
        flows: dict = defaultdict(dict)
        for mac, rip, rport, proto, up, down in self.db.execute(
                "SELECT mac, remote_ip, remote_port, proto, bytes_up, bytes_down FROM flows "
                "WHERE network_id=?", (nid,)):
            bytes_up[k(mac)] += up or 0
            bytes_down[k(mac)] += down or 0
            flows[k(mac)][(rip, rport, proto)] = [up or 0, down or 0]
        sni: dict = defaultdict(dict)
        for mac, name, c in self.db.execute(
                "SELECT mac, server_name, count FROM sni WHERE network_id=?", (nid,)):
            sni[k(mac)][name] = c
        dns: dict = defaultdict(dict)
        for mac, name, c in self.db.execute(
                "SELECT mac, qname, count FROM dns WHERE network_id=?", (nid,)):
            dns[k(mac)][name] = c
        countries: dict = defaultdict(list)
        for mac, code in self.db.execute(
                "SELECT mac, code FROM device_countries WHERE network_id=?", (nid,)):
            countries[k(mac)].append(code)
        facts: dict = defaultdict(dict)
        for mac, fkey, value in self.db.execute(
                "SELECT mac, key, value FROM device_facts WHERE network_id=? ORDER BY ts",
                (nid,)):
            facts[k(mac)][fkey] = value          # newest wins
        from .identity import annotate
        for x, meta in devices.items():          # display name, kind / os / model
            annotate(meta, facts.get(x))
        alerts = [
            {"ts": ts, "kind": kind, "ip": ip, "mac": mac, "name": name, "detail": detail,
             "severity": sev or _default_severity(kind)}
            for ts, kind, ip, mac, name, detail, sev in self.db.execute(
                "SELECT ts, kind, ip, mac, name, detail, severity FROM alerts "
                "WHERE network_id=? ORDER BY ts DESC LIMIT 200", (nid,))
        ]
        for a in alerts:                         # name devices as they're known now
            a["name"] = devices.get(keys.get(a["mac"]), {}).get("name") or a["name"]
        started, packets = self.db.execute(
            "SELECT MIN(started), COALESCE(SUM(packets), 0) FROM sessions WHERE network_id=?",
            (nid,)).fetchone()
        return {
            "started": None, "packets": packets or 0, "network_id": nid,
            "first_session": started,
            "devices": devices,
            "bytes_up": dict(bytes_up), "bytes_down": dict(bytes_down),
            "sni": {x: dict(v) for x, v in sni.items()},
            "dns": {x: dict(v) for x, v in dns.items()},
            "flows": {x: dict(v) for x, v in flows.items()},
            "last_seen": last_seen,
            "device_countries": {x: sorted(v) for x, v in countries.items()},
            "alerts": alerts,
            "facts": {x: dict(v) for x, v in facts.items()},
        }

    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.close()
