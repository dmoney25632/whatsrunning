"""whatsrunning spoof — monitor the network you're on (confirms with you first).

Safety, in order of priority:
  1. the network is always restored on exit (Ctrl-C, closed terminal, kill);
  2. a second Ctrl-C can't abort that restore halfway;
  3. what was captured is saved every `flush_interval` seconds, so a crash
     loses at most that much, and once more after the restore.
"""

from __future__ import annotations

import signal
import sys
import threading
import time

from .. import alerts, config, discover, paths
from ..store import Store
from .common import add_bind_args, detect_or_exit, print_network, require_admin, scan_range

_PRUNE_EVERY = 3600.0


class PeriodicSaver:
    """Moves LiveStats changes into the Store; runs on the main thread only."""

    def __init__(self, stats, store, network_id: str, session_id: int | None,
                 interval: float = 30.0, retention_days: float = 7,
                 bucket_retention_days: float = 90, clock=time.time):
        self.stats = stats
        self.store = store
        self.network_id = network_id
        self.session_id = session_id
        self.interval = interval
        self.retention_days = retention_days
        self.bucket_retention_days = bucket_retention_days
        self.clock = clock
        self.last_flush = clock()
        self.last_prune = 0.0
        self.last_error: Exception | None = None
        self.checks = None          # checks.CheckRunner: periodic main-thread detectors

    def flush(self) -> None:
        delta = self.stats.drain()
        self.store.persist_delta(delta, self.network_id, self.session_id, self.stats.ip_to_mac())
        self.last_flush = self.clock()

    def prune(self) -> None:
        self.store.prune_events(self.retention_days)
        self.store.prune_buckets(self.bucket_retention_days)
        self.last_prune = self.clock()

    def tick(self) -> None:
        alerts.dispatch(self.stats.pop_new_alerts())
        now = self.clock()
        if now - self.last_flush >= self.interval:
            self.flush()
        if now - self.last_prune >= _PRUNE_EVERY:
            self.prune()
        if self.checks is not None:
            self.checks(now)


def run(args) -> None:
    require_admin()
    # Lazy imports: only pull in the capture engine when actually monitoring.
    from .. import live, monitor as mon_mod
    from ..monitor import Monitor
    from ..parse import PacketProcessor
    from ..stats import LiveStats

    cfg = config.load()
    info = detect_or_exit()

    print("\n  whatsrunning is about to monitor THIS network:\n")
    print_network(info)
    print("\n  It will watch traffic on a network you own and administer, and")
    print("  will restore every device's settings when you stop (Ctrl-C).")
    if info.hotspot:
        sys.exit("\n  Refusing to monitor a phone hotspot. Join your home Wi-Fi and re-run.")
    if input("\n  Monitor this network? Type the router IP to confirm: ").strip() != info.gateway_ip:
        sys.exit("  Not confirmed — nothing was changed.")

    print("\n  Discovering devices...")
    devices = discover.scan(scan_range(info), info.interface)
    by_ip = {d.ip: d for d in devices}
    our_mac = mon_mod.own_mac(info.interface)
    gateway_mac = (by_ip[info.gateway_ip].mac if info.gateway_ip in by_ip
                   else mon_mod.resolve_mac(info.gateway_ip, info.interface))
    if not gateway_mac:
        sys.exit(f"  Can't start safely: could not find the router ({info.gateway_ip}) "
                 "on the network. Nothing was changed.")
    network_id = gateway_mac.lower()     # each home is told apart by its router
    targets = [d for d in devices if d.ip not in (info.gateway_ip, info.local_ip)]

    print(f"  Will monitor {len(targets)} device(s) (router and this Mac excluded):")
    for d in targets:
        print(f"    {d.ip:<16} {d.label}")
    if input("\n  Start? [y/N]: ").strip().lower() != "y":
        sys.exit("  Cancelled — nothing was changed.")

    stats = LiveStats()
    stats.set_devices(devices)

    # GeoIP + alert baseline (this network's history from prior sessions).
    from .. import geo
    gdb = geo.GeoDB.load()
    store = Store()
    store.touch_network(network_id, gateway_ip=info.gateway_ip, label=info.ssid)
    stats.configure(geo=(gdb.country_code if gdb else None),
                    baseline_devices=store.known_device_ips(network_id),
                    baseline_macs=store.known_device_macs(network_id),
                    known_countries_by_mac=store.known_countries_by_mac(network_id))
    if gdb is None:
        print("  (no GeoIP data yet — run `whatsrunning geoip-update` for country info)")
    if args.notify or cfg.get("notify"):
        alerts.enable_notify(cfg.get("notify_min_severity", "warn"))

    processor = PacketProcessor(stats, our_mac=our_mac, our_ip=info.local_ip,
                                gateway_ip=info.gateway_ip, gateway_mac=gateway_mac,
                                network_id=network_id, config=cfg)
    mon = Monitor(info.interface, info.gateway_ip, targets, processor,
                  our_mac=our_mac, gateway_mac=gateway_mac)

    problem = mon.preflight()
    if problem:
        store.close()
        sys.exit(f"  Can't start safely: {problem}. Nothing was changed.")

    session_id = store.start_session(network_id)
    saver = PeriodicSaver(stats, store, network_id, session_id,
                          interval=float(cfg.get("flush_interval", 30)),
                          retention_days=float(cfg.get("retention_days", 7)),
                          bucket_retention_days=float(cfg.get("bucket_retention_days", 90)))
    from .. import checks as checks_mod
    saver.checks = checks_mod.build(stats, store, network_id, cfg)

    srv = None
    if args.ui:
        from .. import server
        ctx = server.ApiContext(stats=stats, network_id=network_id)
        srv = server.make_server(ctx, args.host, args.port)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"  Live dashboard: http://{args.host}:{args.port}")

    # Ctrl-C, closing the terminal (SIGHUP) and `kill` (SIGTERM) all stop the
    # session and fall through to the restore below. A signal that lands
    # while a save is being written is held until the save finishes, so the
    # database never gets half a flush.
    guard = {"busy": False, "pending": False}

    def _interrupt(_sig, _frame):
        if guard["busy"]:
            guard["pending"] = True
            return
        raise KeyboardInterrupt

    stop_signals = [s for s in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None))
                    if s is not None]
    for sig in stop_signals:
        signal.signal(sig, _interrupt)

    def on_tick():
        guard["busy"] = True
        try:
            saver.tick()
        except Exception as e:  # a failed save must never stop monitoring
            saver.last_error = e
        finally:
            guard["busy"] = False
        if guard["pending"]:
            guard["pending"] = False
            raise KeyboardInterrupt

    try:
        mon.start()
        live.run_live(stats, mon.stopped, on_tick=on_tick)   # renders until Ctrl-C
    except KeyboardInterrupt:
        mon.stop()
    except RuntimeError as e:
        print(f"\n  {e}")
    finally:
        # Don't let an impatient second Ctrl-C abort the restore halfway.
        for sig in stop_signals:
            signal.signal(sig, signal.SIG_IGN)
        print("\n  Stopping — restoring the network...")
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        mon.teardown()
        try:
            saver.flush()
            store.end_session(session_id)
        except Exception as e:  # noqa: BLE001
            print(f"  (could not save the last few seconds: {e})")
        store.close()
        paths.give_back()
        print(f"  Done. Network restored. Saved to {paths.data_dir() / 'data.db'}\n")
        from . import report as report_cmd
        args.network = network_id
        report_cmd.run(args)


def register(subparsers) -> None:
    p = subparsers.add_parser("spoof", help="monitor this network (confirms with you first)")
    p.add_argument("--ui", action="store_true", help="also serve the live web dashboard")
    p.add_argument("--notify", action="store_true",
                   help="desktop notifications for alerts (warn and above)")
    add_bind_args(p)
    p.set_defaults(func=run)
