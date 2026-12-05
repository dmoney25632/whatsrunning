"""whatsrunning schedule — run unattended monitoring on a timer.

    schedule add --at 18:00 --duration 3h [--days mon,tue,...] [--force]
    schedule list
    schedule remove ID | --all [--remove-engine | --keep-engine]

Uses the OS scheduler (launchd / systemd timer or cron / Task Scheduler). A
scheduled run is `spoof --unattended`, which only proceeds on a network whose
router you confirmed interactively first, logs to <data dir>/logs/, and
restores everything at the end. Installing or removing a job changes a
system-level scheduler, so it needs admin/root.

The job runs as root/SYSTEM, so it runs a root-owned copy of whatsrunning
(see engine.py) — never the Python environment you launched this from, which
programs running as you could modify.
"""

from __future__ import annotations

import os
import re
import sys

from .. import engine, paths, platform, schedule
from .common import require_admin


def _gateway_mac(info) -> str | None:
    """The router's MAC (how networks are identified), or None."""
    try:
        from ..monitor import resolve_mac
        return resolve_mac(info.gateway_ip, info.interface)
    except Exception:  # noqa: BLE001
        return None


def network_status(data_dir) -> tuple[bool, str]:
    """(confirmed?, description) for the network this machine is on now."""
    info = platform.detect_network()
    if not info:
        return False, "could not detect the current network"
    db = data_dir / "data.db"
    if not db.exists():
        return False, f"no whatsrunning data yet in {data_dir}"
    from ..store import Store
    store = Store(db)
    try:
        mac = _gateway_mac(info)
        if mac:
            ok = store.network_confirmed(mac.lower())
        else:      # router not answering ARP right now: match by its IP
            ok = store.db.execute("SELECT 1 FROM networks WHERE gateway_ip=? AND confirmed=1",
                                  (info.gateway_ip,)).fetchone() is not None
    finally:
        store.close()
    where = getattr(info, "ssid", None) or info.gateway_ip
    return ok, f"the current network ({where}, router {info.gateway_ip})"


def _owner() -> str:
    ids = paths._sudo_ids()
    return f"{ids[0]}:{ids[1]}" if ids else ""


def _add(args) -> None:
    require_admin()
    try:
        hour, minute = schedule.parse_time(args.at)
        days = schedule.parse_days(args.days)
        from .spoof import parse_duration
        duration = re.sub(r"\s+", "", args.duration or "")
        if parse_duration(duration) is None:
            sys.exit("  --duration is required for a scheduled run (e.g. 3h)")
    except ValueError as e:
        sys.exit(f"  {e}")

    data_dir = paths.data_dir()          # yours, even under sudo
    try:
        paths.check_data_dir(data_dir)
    except OSError as e:
        sys.exit(f"  {e}")
    if os.name != "nt" and not _owner() and hasattr(os, "geteuid") and os.geteuid() == 0:
        print("  Note: not run via sudo, so the scheduled run will use root's own data "
              f"directory ({data_dir}).")

    confirmed, where = network_status(data_dir)
    if not confirmed:
        print(f"\n  ! {where} has not been confirmed interactively yet.")
        print("    A scheduled run only monitors a network whose router you confirmed by")
        print("    hand, so on this network it would do nothing. Run this once first:")
        print("        sudo whatsrunning spoof        (Windows: as Administrator)")
        print("    and type the router IP when asked.")
        if not args.force:
            sys.exit("  Not scheduled. (Use --force to schedule anyway, e.g. for a "
                     "different network.)")
        print("  --force: scheduling anyway.")

    try:
        py = engine.ensure_engine(python=getattr(args, "python", None))
    except (engine.EngineError, OSError) as e:
        sys.exit(f"  Not scheduled: {e}")

    run = schedule.ScheduledRun(hour=hour, minute=minute, duration=duration, days=days,
                                engine_python=str(py), data_dir=str(data_dir),
                                owner=_owner())
    try:
        schedule.backend().add(run)
    except Exception as e:  # noqa: BLE001
        sys.exit(f"  Could not schedule the run: {e}")
    when = f"at {run.at}" + (f" on {','.join(days)}" if days else " every day")
    print(f"  Scheduled {run.id}: monitor {when} for {run.duration} (unattended).")
    print(f"  Engine : {py} (root-owned copy; reinstalled by `schedule add` after upgrades)")
    print(f"  Data   : {data_dir}   Logs: {data_dir / 'logs'}")
    print(f"  Backend: {schedule.backend().name}.  "
          f"Remove with: whatsrunning schedule remove {run.id}")


def _list(_args) -> None:
    runs = schedule.backend().list()
    if not runs:
        print("  No scheduled runs.")
        if os.name == "nt" and not platform.is_admin():
            print("  (Scheduled runs belong to SYSTEM; run from an Administrator prompt "
                  "to be sure you see them all.)")
        elif schedule.backend().name == "cron" and not schedule.CronBackend().dir.is_dir() \
                and not platform.is_admin():
            print("  (Jobs live in root's crontab here; run with sudo to see them.)")
        return
    want = str(engine.venv_python())
    print(f"  {'ID':<10} {'AT':<6} {'DAYS':<16} {'DURATION':<9} ENGINE")
    for r in runs:
        prog = r.get("program", "")
        status = ("root-owned" if prog == want
                  else "UNSAFE: runs user-writable code as root; remove and re-add"
                  if prog else "?")
        print(f"  {r['id']:<10} {r.get('at', ''):<6} "
              f"{(r.get('days') or 'every day'):<16} {r.get('duration', ''):<9} {status}")


def _ask(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _remove(args) -> None:
    require_admin()
    b = schedule.backend()
    if args.all:
        ids = [r["id"] for r in b.list()]
        for run_id in ids:
            if b.remove(run_id):
                print(f"  Removed scheduled run {run_id}.")
        if not ids:
            print("  No scheduled runs.")
        if engine.engine_root().exists():
            if args.keep_engine:
                return
            root = engine.engine_root()
            if args.remove_engine or _ask(f"  Also remove the system engine at {root}? [y/N] "):
                engine.remove_engine()
                print(f"  Removed {root}.")
            else:
                print(f"  Kept the system engine at {root}.")
        return
    if not args.id:
        sys.exit("  Give a run id (see `whatsrunning schedule list`) or --all.")
    if b.remove(args.id):
        print(f"  Removed scheduled run {args.id}.")
        if not b.list() and engine.engine_root().exists():
            print("  No scheduled runs left. `whatsrunning schedule remove --all` also "
                  "offers to remove the system engine.")
    else:
        sys.exit(f"  No scheduled run with id {args.id}.")


def run(args) -> None:
    {"add": _add, "list": _list, "remove": _remove}[args.schedule_cmd](args)


def register(subparsers) -> None:
    p = subparsers.add_parser("schedule", help="run unattended monitoring on a timer")
    sub = p.add_subparsers(dest="schedule_cmd", required=True)

    a = sub.add_parser("add", help="add a scheduled unattended run")
    a.add_argument("--at", required=True, metavar="HH:MM", help="start time, 24-hour")
    a.add_argument("--duration", required=True, metavar="T",
                   help="how long to monitor (e.g. 3h, 90m)")
    a.add_argument("--days", default=None, metavar="mon,tue,...",
                   help="days of the week to run (default: every day)")
    a.add_argument("--force", action="store_true",
                   help="schedule even if the current network hasn't been confirmed "
                        "interactively yet")
    a.add_argument("--python", default=None, metavar="PATH",
                   help="Python to build the root-owned engine from (must be one only "
                        "root/Administrators can modify; default: the one running now)")

    sub.add_parser("list", help="list scheduled runs")

    r = sub.add_parser("remove", help="remove a scheduled run by id (or --all)")
    r.add_argument("id", nargs="?", default=None, help="the id shown by `schedule list`")
    r.add_argument("--all", action="store_true",
                   help="remove every scheduled run (and offer to remove the system engine)")
    g = r.add_mutually_exclusive_group()
    g.add_argument("--remove-engine", action="store_true",
                   help="with --all: also remove the root-owned engine without asking")
    g.add_argument("--keep-engine", action="store_true",
                   help="with --all: keep the root-owned engine without asking")

    p.set_defaults(func=run)
