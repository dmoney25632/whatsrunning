"""Command-line entry point.

The subcommands live in whatsrunning/commands/ (one module each, registered
in commands.ALL). Run `whatsrunning -h` for the list.

Global options (before the subcommand) are applied *before* any command module
is imported, because several modules resolve file locations at import time:

  --data-dir PATH   use PATH as the data directory (sets $WHATSRUNNING_HOME)
  --owner UID:GID   (POSIX) hand files back to this user, as if run via sudo
                    by them (sets SUDO_UID/SUDO_GID; scheduled jobs use it)
  --job-log         send all output to logs/scheduled.log in the data dir
                    (scheduled jobs: there is no terminal to print to)
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time

GLOBAL_WITH_VALUE = ("--data-dir", "--owner")
GLOBAL_FLAGS = ("--job-log",)


def build_parser(modules=None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="whatsrunning",
                                     description="See what devices on your own network are talking to.")
    parser.add_argument("--data-dir", metavar="PATH", default=None,
                        help="data directory (default ~/.whatsrunning; "
                             "%%LOCALAPPDATA%%\\whatsrunning on Windows)")
    parser.add_argument("--owner", metavar="UID:GID", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--job-log", action="store_true", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="cmd", required=True)
    if modules is None:
        from . import commands
        modules = commands.ALL
    for mod in modules:
        mod.register(sub)
    return parser


def split_globals(argv: list[str]) -> tuple[dict, list[str]]:
    """Pull the leading global options off argv. Returns (options, rest)."""
    opts: dict = {}
    rest = list(argv)
    while rest:
        a = rest[0]
        name, eq, val = a.partition("=")
        if name in GLOBAL_WITH_VALUE:
            if eq:
                rest = rest[1:]
            elif len(rest) > 1:
                val, rest = rest[1], rest[2:]
            else:
                break
            opts[name] = val
        elif a in GLOBAL_FLAGS:
            opts[a] = True
            rest = rest[1:]
        else:
            break
    return opts, rest


def apply_globals(opts: dict) -> None:
    """Set the environment the rest of whatsrunning reads (paths.py)."""
    if opts.get("--data-dir"):
        os.environ["WHATSRUNNING_HOME"] = os.path.abspath(
            os.path.expanduser(opts["--data-dir"]))
    owner = opts.get("--owner")
    if owner:
        m = re.fullmatch(r"(\d+):(\d+)", owner)
        if not m:
            sys.exit("  --owner must be UID:GID")
        os.environ["SUDO_UID"], os.environ["SUDO_GID"] = m.group(1), m.group(2)


def _start_job_log() -> None:
    """Redirect stdout/stderr to <data dir>/logs/scheduled.log (opened safely)."""
    from . import paths
    paths.check_data_dir()
    logs = paths.secure_subdir("logs")
    f = paths.open_private(logs / "scheduled.log", append=True, binary=False, buffering=1)
    sys.stdout = f
    sys.stderr = f
    print(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} scheduled run: "
          f"{' '.join(sys.argv[1:])}")


def main(argv=None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    opts, rest = split_globals(argv)
    apply_globals(opts)
    if opts.get("--job-log"):
        try:
            _start_job_log()
        except OSError as e:
            sys.exit(f"  whatsrunning: can't open the job log: {e}")
    from . import paths
    try:
        paths.check_data_dir()
    except OSError as e:
        sys.exit(f"  whatsrunning: {e}")
    args = build_parser().parse_args(rest)
    args.func(args)


if __name__ == "__main__":
    main()
