"""Command-line entry point.

Subcommands:
  whatsrunning detect    show the network this Mac is on (read-only)
  whatsrunning discover  list the devices on the network (ARP scan)
  whatsrunning spoof     monitor the network you're on (asks you to confirm first)
  whatsrunning report    print the summary from stored data
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading

from . import net, discover, report, knowledge, paths
from .store import Store


def _require_root() -> None:
    if os.geteuid() != 0:
        sys.exit("This needs root to send/capture packets. Re-run with: sudo whatsrunning ...")


def _print_network(info: net.NetworkInfo) -> None:
    print(f"  You are on {info.where}")
    print(f"  Interface : {info.interface}")
    print(f"  This Mac  : {info.local_ip}")
    print(f"  Router    : {info.gateway_ip}")
    print(f"  Subnet    : {info.cidr}  (~{info.host_count} addresses)")
    if info.hotspot:
        print("\n  ! This Mac is on a phone's Personal Hotspot, not your home network.")
        print("    There are no home devices to see from here — join your home Wi-Fi first.")


def _scan_range(info: net.NetworkInfo) -> str:
    rng = discover.scan_range(info.cidr, info.local_ip)
    if rng != info.cidr:
        print(f"  (subnet is large — scanning the {rng} around this Mac)")
    return rng


def cmd_detect(_args) -> None:
    info = net.detect()
    if not info:
        sys.exit("Could not detect a network — are you online?")
    _print_network(info)


def cmd_discover(_args) -> None:
    _require_root()
    info = net.detect()
    if not info:
        sys.exit("Could not detect a network — are you online?")
    _print_network(info)
    print("\n  Scanning for devices...")
    devices = discover.scan(_scan_range(info), info.interface)
    print(f"\n  Found {len(devices)} device(s):\n")
    for d in devices:
        tag = " (router)" if d.ip == info.gateway_ip else ""
        print(f"    {d.ip:<16} {d.mac:<18} {d.label}{tag}")


def cmd_spoof(args) -> None:
    _require_root()
    # Lazy imports: only pull in the capture engine when actually monitoring.
    from . import live, monitor as mon_mod
    from .monitor import Monitor
    from .parse import PacketProcessor
    from .stats import LiveStats

    info = net.detect()
    if not info:
        sys.exit("Could not detect a network — are you online?")

    print("\n  whatsrunning is about to monitor THIS network:\n")
    _print_network(info)
    print("\n  It will watch traffic on a network you own and administer, and")
    print("  will restore every device's settings when you stop (Ctrl-C).")
    if info.hotspot:
        sys.exit("\n  Refusing to monitor a phone hotspot. Join your home Wi-Fi and re-run.")
    if input("\n  Monitor this network? Type the router IP to confirm: ").strip() != info.gateway_ip:
        sys.exit("  Not confirmed — nothing was changed.")

    print("\n  Discovering devices...")
    devices = discover.scan(_scan_range(info), info.interface)
    by_ip = {d.ip: d for d in devices}
    our_mac = mon_mod.own_mac(info.interface)
    gateway_mac = by_ip[info.gateway_ip].mac if info.gateway_ip in by_ip else None
    targets = [d for d in devices if d.ip not in (info.gateway_ip, info.local_ip)]

    print(f"  Will monitor {len(targets)} device(s) (router and this Mac excluded):")
    for d in targets:
        print(f"    {d.ip:<16} {d.label}")
    if input("\n  Start? [y/N]: ").strip().lower() != "y":
        sys.exit("  Cancelled — nothing was changed.")

    stats = LiveStats()
    stats.set_devices(devices)

    # GeoIP + alert baseline (history from prior sessions).
    from . import geo
    gdb = geo.GeoDB.load()
    base = Store()
    stats.configure(geo=(gdb.country_code if gdb else None),
                    baseline_devices=base.known_device_ips(),
                    known_countries=base.known_countries())
    base.close()
    if gdb is None:
        print("  (no GeoIP data yet — run `whatsrunning geoip-update` for country info)")

    processor = PacketProcessor(stats, our_mac=our_mac, our_ip=info.local_ip)
    mon = Monitor(info.interface, info.gateway_ip, targets, processor,
                  our_mac=our_mac, gateway_mac=gateway_mac)

    problem = mon.preflight()
    if problem:
        sys.exit(f"  Can't start safely: {problem}. Nothing was changed.")

    srv = None
    if args.ui:
        from . import server
        srv = server.make_server(stats.snapshot, args.host, args.port)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"  Live dashboard: http://{args.host}:{args.port}")

    # Closing the terminal (SIGHUP) or `kill` (SIGTERM) must still restore the
    # network, so treat them like Ctrl-C and fall through to teardown below.
    def _as_interrupt(_sig, _frame):
        raise KeyboardInterrupt
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _as_interrupt)

    store = Store()
    try:
        mon.start()
        live.run_live(stats, mon.stopped)   # renders until Ctrl-C
    except KeyboardInterrupt:
        mon.stop()
    except RuntimeError as e:
        print(f"\n  {e}")
    finally:
        # Don't let an impatient second Ctrl-C abort the restore halfway.
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        print("\n  Stopping — restoring the network...")
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        mon.teardown()
        store.persist_snapshot(stats.snapshot())
        store.close()
        paths.give_back()
        print(f"  Done. Network restored. Saved to {paths.data_dir() / 'data.db'}\n")
        cmd_report(args)


def cmd_report(_args) -> None:
    store = Store()
    try:
        print(report.summary(store))
    finally:
        store.close()


def cmd_ui(args) -> None:
    from . import server

    def provider():
        s = Store()                     # own connection per request thread
        try:
            return s.to_snapshot()
        finally:
            s.close()

    print("\n  whatsrunning dashboard — showing stored data (~/.whatsrunning/data.db)")
    server.serve_blocking(provider, args.host, args.port)


def cmd_geoip_update(_args) -> None:
    from . import geo
    print("\n  Downloading the GeoIP country database (DB-IP lite, free, CC-BY)...")
    try:
        path = geo.update()
    except Exception as e:  # noqa: BLE001
        sys.exit(f"  Failed: {e}")
    paths.give_back()
    gdb = geo.GeoDB.load()
    count = f"{len(gdb.starts):,}" if gdb else "0"
    print(f"  Saved to {path}")
    print(f"  Loaded {count} IPv4 ranges. Country info is now on in spoof/ui/report.")


def cmd_classify(args) -> None:
    for host in args.domains:
        lab = knowledge.classify(host)
        if lab.known:
            meta = knowledge.category_meta(lab.category)
            print(f"  {host}")
            print(f"      company : {lab.company}")
            print(f"      category: {lab.category} ({meta.get('desc','')})")
            print(f"      risk    : {lab.risk}")
            print(f"      matched : {lab.matched}")
        else:
            print(f"  {host}\n      unclassified")


def main() -> None:
    parser = argparse.ArgumentParser(prog="whatsrunning",
                                     description="See what devices on your own network are talking to.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("detect", help="show the network you're on (read-only)")
    sub.add_parser("discover", help="list devices on the network (ARP scan)")
    p_spoof = sub.add_parser("spoof", help="monitor this network (confirms with you first)")
    p_spoof.add_argument("--ui", action="store_true", help="also serve the live web dashboard")
    p_spoof.add_argument("--host", default="127.0.0.1", help="dashboard bind host (default localhost)")
    p_spoof.add_argument("--port", type=int, default=7777, help="dashboard port (default 7777)")
    sub.add_parser("report", help="print the stored summary")
    p_ui = sub.add_parser("ui", help="open the web dashboard for stored data (no root)")
    p_ui.add_argument("--host", default="127.0.0.1", help="bind host (default localhost)")
    p_ui.add_argument("--port", type=int, default=7777, help="port (default 7777)")
    sub.add_parser("geoip-update", help="download the free GeoIP country database")
    p_classify = sub.add_parser("classify", help="look up what a domain is (uses the knowledge base)")
    p_classify.add_argument("domains", nargs="+", help="one or more hostnames")

    args = parser.parse_args()
    {
        "detect": cmd_detect,
        "discover": cmd_discover,
        "spoof": cmd_spoof,
        "report": cmd_report,
        "ui": cmd_ui,
        "geoip-update": cmd_geoip_update,
        "classify": cmd_classify,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
