"""whatsrunning schedule — run unattended monitoring on a timer.

    schedule add --at 18:00 --duration 3h [--days mon,tue,...]
    schedule list
    schedule remove ID

Uses the OS scheduler (launchd / systemd timer or cron / Task Scheduler). A
scheduled run is `spoof --unattended`, which only proceeds on a network whose
router you confirmed interactively first, logs to data_dir()/logs/, and
restores everything at the end. Installing or removing a job changes a
system-level scheduler, so it needs admin/root.
"""

from __future__ import annotations

import sys

from .. import schedule
from .common import require_admin


def _add(args) -> None:
    require_admin()
    try:
        hour, minute = schedule.parse_time(args.at)
        days = schedule.parse_days(args.days)
        from .spoof import parse_duration
        if parse_duration(args.duration) is None:
            sys.exit("  --duration is required for a scheduled run (e.g. 3h)")
    except ValueError as e:
        sys.exit(f"  {e}")

    run = schedule.ScheduledRun(hour=hour, minute=minute, duration=args.duration, days=days)
    try:
        schedule.backend().add(run)
    except Exception as e:  # noqa: BLE001
        sys.exit(f"  Could not schedule the run: {e}")
    when = f"at {run.at}" + (f" on {','.join(days)}" if days else " every day")
    print(f"  Scheduled {run.id}: monitor {when} for {run.duration} (unattended).")
    print(f"  Backend: {schedule.backend().name}.  Remove with: whatsrunning schedule remove {run.id}")
    print("  Note: unattended runs only work on a network you've confirmed "
          "interactively with `whatsrunning spoof`.")


def _list(_args) -> None:
    runs = schedule.backend().list()
    if not runs:
        print("  No scheduled runs.")
        return
    print(f"  {'ID':<10} {'AT':<6} {'DAYS':<16} DURATION")
    for r in runs:
        print(f"  {r['id']:<10} {r.get('at', ''):<6} "
              f"{(r.get('days') or 'every day'):<16} {r.get('duration', '')}")


def _remove(args) -> None:
    require_admin()
    if schedule.backend().remove(args.id):
        print(f"  Removed scheduled run {args.id}.")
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

    sub.add_parser("list", help="list scheduled runs")

    r = sub.add_parser("remove", help="remove a scheduled run by id")
    r.add_argument("id", help="the id shown by `schedule list`")

    p.set_defaults(func=run)
