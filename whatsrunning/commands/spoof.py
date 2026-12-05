"""whatsrunning spoof — monitor the network you're on (confirms with you first).

Safety, in order of priority:
  1. the network is always restored on exit (Ctrl-C, closed terminal, kill);
  2. a second Ctrl-C can't abort that restore halfway;
  3. what was captured is saved every `flush_interval` seconds, so a crash
     loses at most that much, and once more after the restore.
"""

from __future__ import annotations

import re
import signal
import sys
import threading
import time

from .. import alerts, analyzers, config, discover, paths, platform, vendors
from ..discover import Device
from ..store import Store
from .common import add_bind_args, detect_or_exit, print_network, require_admin, scan_range

_PRUNE_EVERY = 3600.0


def parse_duration(text: str | None) -> float | None:
    """Seconds from "3h" / "90m" / "45s" / "2h30m" / "120" (bare = seconds).

    Returns None for a missing value; raises ValueError for an unparseable one.
    """
    if text is None:
        return None
    s = str(text).strip().lower()
    if not s:
        return None
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return float(s)
    total = 0.0
    matched = False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)\s*([hms])", s):
        total += float(num) * {"h": 3600, "m": 60, "s": 1}[unit]
        matched = True
    if not matched or re.sub(r"\d+(?:\.\d+)?\s*[hms]", "", s).strip():
        raise ValueError(f"could not understand duration {text!r} (try 3h, 90m, 45s)")
    return total


def _unattended_log() -> object:
    """Open (and return) a new timestamped log file for an unattended run.

    Unattended runs have no terminal to watch, so everything they print goes
    to data_dir()/logs/ instead. The file is line-buffered so a `tail -f`
    keeps up. It is created as root inside a directory the user controls, so
    the logs dir must be a real directory (not a symlink) and the file gets a
    fresh, unpredictable name opened O_CREAT|O_EXCL|O_NOFOLLOW; under sudo the
    open descriptor is handed back to the user (fchown).
    """
    import secrets
    try:
        paths.check_data_dir()
        logs = paths.secure_subdir("logs")
        name = time.strftime("spoof-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".log"
        f = paths.open_private(logs / name, binary=False, buffering=1)
    except OSError as e:
        sys.exit(f"  Unattended run: can't open a log file ({e}). Nothing was changed.")
    sys.stdout = f
    sys.stderr = f
    return f


def _monitor_quietly(stats, stop_event, on_tick=None, interval: float = 1.0) -> None:
    """Like live.run_live but with no terminal UI — for unattended runs.

    Drains stats and runs on_tick() (periodic save + alert dispatch) every
    `interval` seconds until stop_event is set or Ctrl-C.
    """
    try:
        while not stop_event.is_set():
            stats.snapshot()        # advances counters the same way the live view does
            if on_tick is not None:
                on_tick()
            stop_event.wait(interval)
    except KeyboardInterrupt:
        stop_event.set()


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

    unattended = getattr(args, "unattended", False)
    if unattended:
        _unattended_log()
        print(f"\n  whatsrunning unattended run — {time.strftime('%Y-%m-%d %H:%M:%S')}")

    # Capture needs a working backend (Npcap on Windows, libpcap elsewhere).
    if not platform.capture_ready():
        sys.exit("\n  " + platform.capture_hint())

    try:
        duration = parse_duration(getattr(args, "duration", None))
    except ValueError as e:
        sys.exit(f"  {e}")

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
    if not unattended:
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
    if not unattended:
        if input("\n  Start? [y/N]: ").strip().lower() != "y":
            sys.exit("  Cancelled — nothing was changed.")

    stats = LiveStats()
    stats.set_devices(devices)

    # GeoIP + alert baseline (this network's history from prior sessions).
    from .. import geo
    gdb = geo.GeoDB.load()
    store = Store()
    store.touch_network(network_id, gateway_ip=info.gateway_ip, label=info.ssid)
    # An unattended run is allowed ONLY on a network whose router the owner
    # confirmed interactively before; otherwise it changes nothing and exits.
    if unattended:
        if not store.network_confirmed(network_id):
            store.close()
            sys.exit("  This network has not been confirmed interactively — "
                     "run `whatsrunning spoof` once and confirm it first. "
                     "Nothing was changed.")
    else:
        store.confirm_network(network_id)
    stats.configure(geo=(gdb.country_code if gdb else None),
                    baseline_devices=store.known_device_ips(network_id),
                    baseline_macs=store.known_device_macs(network_id),
                    known_countries_by_mac=store.known_countries_by_mac(network_id))
    stats.set_labels(store.device_labels(network_id))     # your names for devices
    if gdb is None:
        print("  (no GeoIP data yet — run `whatsrunning geoip-update` for country info)")
    if args.notify or cfg.get("notify"):
        alerts.enable_notify(cfg.get("notify_min_severity", "warn"))

    # Follow devices that join mid-session (unless --no-follow-new): add a
    # NewDeviceAnalyzer and point ctx.on_new_device at the running Monitor.
    anlz = analyzers.build(config=cfg)
    if args.follow_new:
        from ..analyzers.newdev import NewDeviceAnalyzer
        anlz.append(NewDeviceAnalyzer())
    processor = PacketProcessor(stats, our_mac=our_mac, our_ip=info.local_ip,
                                gateway_ip=info.gateway_ip, gateway_mac=gateway_mac,
                                network_id=network_id, config=cfg, analyzers=anlz)
    mon = Monitor(info.interface, info.gateway_ip, targets, processor,
                  our_mac=our_mac, gateway_mac=gateway_mac)

    # IPv6 redirection (unless --no-ipv6); does nothing if the network has none.
    mon6 = None
    if args.ipv6:
        from ..monitor6 import Monitor6
        mon6 = Monitor6(info.interface, platform.default_gateway6(info.interface),
                        {d.mac for d in targets}, our_mac=our_mac, gateway_mac=gateway_mac)

    if args.follow_new:
        def _follow_new(ip: str, mac: str) -> None:
            dev = Device(ip=ip, mac=mac, vendor=vendors.lookup(mac))
            if mon.add_target(dev):
                stats.learn_mac(ip, mac)
                if mon6 is not None:
                    mon6.target_macs.add((mac or "").lower())
        processor.ctx.on_new_device = _follow_new

    # Opt-in full-packet recording (default stays metadata-only).
    recorder = None
    if args.pcap:
        from ..pcap import PcapRecorder
        recorder = PcapRecorder(args.pcap, int(args.pcap_max_mb) * 1024 * 1024,
                                devices=args.pcap_device, give_back=paths.give_back)
        recorder.start()
        processor.taps = [recorder.tap]
        scope = (f" for {len(args.pcap_device)} device(s)" if args.pcap_device else "")
        print(f"\n  ! Recording FULL packets{scope} to {args.pcap} (limit {args.pcap_max_mb} MB).")
        print("    HTTPS contents stay encrypted — only envelopes and cleartext are readable.")

    problem = mon.preflight()
    if problem:
        if recorder is not None:
            recorder.close()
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

    # The network restore + final save, run exactly once however we stop:
    # Ctrl-C / signal (via the finally below), the duration timer, or — on
    # Windows, which has no SIGHUP — the console window being closed. A lock
    # keeps the console-close thread from racing a save already in progress.
    restore_lock = threading.Lock()
    restored = {"done": False}
    timer: threading.Timer | None = None

    def _restore() -> None:
        with restore_lock:
            if restored["done"]:
                return
            restored["done"] = True
            for sig in stop_signals:   # an impatient second Ctrl-C can't abort this
                try:
                    signal.signal(sig, signal.SIG_IGN)
                except (ValueError, OSError):
                    pass              # not on the main thread (console-close path)
            if timer is not None:
                timer.cancel()
            print("\n  Stopping — restoring the network...")
            if srv is not None:
                srv.shutdown()
                srv.server_close()
            if mon6 is not None:
                mon6.teardown()        # IPv6 first: put neighbor caches back
            mon.teardown()
            if recorder is not None:
                recorder.close()
                print(f"  Saved {recorder.packets} packet(s) to {args.pcap}")
            try:
                saver.flush()
                store.end_session(session_id)
            except Exception as e:  # noqa: BLE001
                print(f"  (could not save the last few seconds: {e})")
            store.close()
            paths.give_back()
            print(f"  Done. Network restored. Saved to {paths.data_dir() / 'data.db'}\n")

    def on_tick():
        if restored["done"]:
            raise KeyboardInterrupt
        guard["busy"] = True
        try:
            with restore_lock:
                saver.tick()
        except KeyboardInterrupt:
            raise
        except Exception as e:  # a failed save must never stop monitoring
            saver.last_error = e
        finally:
            guard["busy"] = False
        if guard["pending"]:
            guard["pending"] = False
            raise KeyboardInterrupt

    # Windows has no SIGHUP; register a console control handler so closing the
    # window / logging off runs the same restore (a no-op on POSIX).
    platform.install_console_close_handler(_restore)

    try:
        mon.start()
        if mon6 is not None:
            mon6.start()
            if mon6.enabled:
                print("  IPv6 traffic is being redirected too.")
        if duration is not None:
            timer = threading.Timer(duration, mon.stop)
            timer.daemon = True
            timer.start()
            print(f"  Monitoring for {int(duration)}s, then stopping automatically.")
        loop = _monitor_quietly if unattended else live.run_live
        loop(stats, mon.stopped, on_tick=on_tick)   # runs until stop / Ctrl-C
    except KeyboardInterrupt:
        mon.stop()
    except RuntimeError as e:
        print(f"\n  {e}")
    finally:
        _restore()
        if not unattended:
            from . import report as report_cmd
            args.network = network_id
            report_cmd.run(args)


def register(subparsers) -> None:
    p = subparsers.add_parser("spoof", help="monitor this network (confirms with you first)")
    p.add_argument("--ui", action="store_true", help="also serve the live web dashboard")
    p.add_argument("--notify", action="store_true",
                   help="desktop notifications for alerts (warn and above)")
    p.add_argument("--duration", default=None, metavar="T",
                   help="stop automatically after this long (e.g. 3h, 90m, 45s)")
    p.add_argument("--unattended", action="store_true",
                   help="run with no prompts or live view (for scheduled runs); "
                        "allowed only on a network confirmed interactively first")
    p.add_argument("--no-ipv6", dest="ipv6", action="store_false",
                   help="don't redirect IPv6 (IPv4 only)")
    p.add_argument("--no-follow-new", dest="follow_new", action="store_false",
                   help="don't start redirecting devices that join mid-session")
    p.add_argument("--pcap", metavar="FILE", default=None,
                   help="also record full packets to a pcap file (Wireshark-readable); "
                        "default is metadata-only")
    p.add_argument("--pcap-max-mb", type=int, default=500, metavar="N",
                   help="stop recording after the pcap reaches N MB (default 500)")
    p.add_argument("--pcap-device", action="append", default=[], metavar="IP_OR_MAC",
                   help="record only this device (repeatable); default records all")
    add_bind_args(p)
    p.set_defaults(func=run, ipv6=True, follow_new=True)
