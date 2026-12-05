"""whatsrunning audit — check YOUR OWN devices for exposed services and the
router for UPnP holes opened from the internet (confirms with you first)."""

from __future__ import annotations

import contextlib
import json
import sys

from .. import alerts, config, discover, paths
from ..store import Store
from ..watchdog import audit, settings
from .common import detect_or_exit, print_network, require_admin, scan_range


def run(args) -> None:
    require_admin()
    cfg = config.load()
    # With --json, everything conversational goes to stderr so stdout is pure JSON.
    with contextlib.redirect_stdout(sys.stderr if args.json else sys.stdout):
        report = _audit(cfg, args)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(audit.render(report))


def _audit(cfg: dict, args) -> dict:
    s = settings(cfg)
    info = detect_or_exit()
    print("\n  whatsrunning is about to audit the devices on THIS network:\n")
    print_network(info)
    print("\n  It checks which common services each device answers on (a plain TCP")
    print("  connect, a few at a time) and lists your router's UPnP port mappings.")
    print("  Only do this on a network you own and administer.")
    if info.hotspot:
        sys.exit("\n  Refusing to audit a phone hotspot. Join your home Wi-Fi and re-run.")
    if input("\n  Audit this network? Type the router IP to confirm: ").strip() != info.gateway_ip:
        sys.exit("  Not confirmed — nothing was checked.")

    print("\n  Discovering devices...")
    devices = [d for d in discover.scan(scan_range(info), info.interface)
               if d.ip != info.local_ip]
    gw = next((d for d in devices if d.ip == info.gateway_ip), None)
    if gw is None or not gw.mac:
        sys.exit(f"  Could not find the router ({info.gateway_ip}) on the network.")
    network_id = gw.mac.lower()
    ports = [int(p) for p in s["audit_ports"]]
    print(f"  Checking {len(ports)} common ports on {len(devices)} device(s)...")
    open_ports = audit.scan_ports([d.ip for d in devices], ports,
                                  timeout=float(s["audit_timeout_s"]),
                                  workers=int(s["audit_workers"]))
    print("  Looking for the router's UPnP service...")
    upnp = audit.upnp_audit()
    report = audit.build_report(devices, open_ports, upnp, gateway_ip=info.gateway_ip,
                                network_id=network_id)

    store = Store()
    try:
        store.touch_network(network_id, gateway_ip=info.gateway_ip, label=info.ssid)
        new = audit.persist(store, report, network_id)
    finally:
        store.close()
        paths.give_back()
    if args.notify or cfg.get("notify"):
        alerts.enable_notify(cfg.get("notify_min_severity", "warn"))
        alerts.dispatch(new)
    return report


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "audit",
        help="check YOUR OWN network's devices for exposed services and UPnP holes "
             "(admin; confirms first)",
        description="Security audit of the network you own: a polite TCP connect check of "
                    "common ports on each device, plus your router's UPnP port mappings. "
                    "Use it only on a network you own and administer.")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--notify", action="store_true",
                   help="desktop notifications for new findings")
    p.set_defaults(func=run)
