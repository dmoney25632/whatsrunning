"""Scheduled, unattended monitoring runs across macOS, Linux and Windows.

`whatsrunning schedule add --at 18:00 --duration 3h [--days mon,tue]` installs
a recurring job with the OS scheduler that runs:

    whatsrunning spoof --unattended --duration <D>

which only proceeds on a network the owner confirmed interactively (see
commands/spoof.py), logs to data_dir()/logs/, and restores everything at the
end.

Backends:
  - macOS   launchd LaunchDaemon (/Library/LaunchDaemons, runs as root)
  - Linux   systemd system timer when systemctl is present, else root cron
  - Windows Task Scheduler via schtasks, with highest privileges

The time/day parsing and the config-text generation are pure functions so they
can be unit-tested without touching the real scheduler; the install/list/remove
methods are thin wrappers over subprocess/files that tests mock.
"""

from __future__ import annotations

import plistlib
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass, field

WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
LABEL_PREFIX = "whatsrunning"


def engine_argv() -> list[str]:
    """How to invoke the whatsrunning CLI for a scheduled run."""
    return [sys.executable, "-m", "whatsrunning"]


def parse_time(text: str) -> tuple[int, int]:
    """"18:00" / "8:05" -> (hour, minute). Raises ValueError if malformed."""
    m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*", text or "")
    if not m:
        raise ValueError(f"--at must be HH:MM (24-hour), not {text!r}")
    h, mi = int(m.group(1)), int(m.group(2))
    if not (0 <= h <= 23 and 0 <= mi <= 59):
        raise ValueError(f"--at out of range: {text!r}")
    return h, mi


def parse_days(text: str | None) -> list[str]:
    """"mon,tue" -> ["mon","tue"]; None/"" -> [] (meaning every day).

    Accepts any case and full names (monday). Raises ValueError on an unknown
    day. The result is ordered Mon..Sun with duplicates removed.
    """
    if not text:
        return []
    out: set[str] = set()
    for part in text.split(","):
        d = part.strip().lower()[:3]
        if not d:
            continue
        if d not in WEEKDAYS:
            raise ValueError(f"unknown day {part!r} (use mon,tue,wed,thu,fri,sat,sun)")
        out.add(d)
    return [d for d in WEEKDAYS if d in out]


@dataclass
class ScheduledRun:
    hour: int
    minute: int
    duration: str            # as the user typed it, e.g. "3h"
    days: list[str] = field(default_factory=list)   # [] = every day
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = uuid.uuid4().hex[:8]

    @property
    def label(self) -> str:
        return f"{LABEL_PREFIX}-{self.id}"

    @property
    def at(self) -> str:
        return f"{self.hour:02d}:{self.minute:02d}"

    def spoof_args(self) -> list[str]:
        return ["spoof", "--unattended", "--duration", self.duration]

    def argv(self) -> list[str]:
        return engine_argv() + self.spoof_args()


# -- content generators (pure, unit-tested) ----------------------------------
def launchd_plist(run: ScheduledRun) -> bytes:
    cal: list[dict] | dict
    base = {"Hour": run.hour, "Minute": run.minute}
    if run.days:
        # launchd weekday: Sun=0, Mon=1 ... Sat=6
        wd = {d: (0 if d == "sun" else WEEKDAYS.index(d) + 1) for d in WEEKDAYS}
        cal = [dict(base, Weekday=wd[d]) for d in run.days]
    else:
        cal = base
    plist = {
        "Label": f"com.{LABEL_PREFIX}.{run.id}",
        "ProgramArguments": run.argv(),
        "StartCalendarInterval": cal,
        "RunAtLoad": False,
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": "/dev/null",
    }
    return plistlib.dumps(plist)


def systemd_units(run: ScheduledRun) -> tuple[str, str]:
    """(service_text, timer_text) for a systemd system timer."""
    exec_line = " ".join(run.argv())
    service = (
        "[Unit]\n"
        f"Description=whatsrunning unattended monitor ({run.id})\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={exec_line}\n")
    days = ("Mon Tue Wed Thu Fri Sat Sun" if not run.days
            else " ".join(d.capitalize() for d in run.days))
    on_cal = f"{days} *-*-* {run.at}:00"
    timer = (
        "[Unit]\n"
        f"Description=whatsrunning unattended monitor timer ({run.id})\n\n"
        "[Timer]\n"
        f"OnCalendar={on_cal}\n"
        "Persistent=false\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n")
    return service, timer


def cron_line(run: ScheduledRun) -> str:
    dow = "*" if not run.days else ",".join(
        str(0 if d == "sun" else WEEKDAYS.index(d) + 1) for d in run.days)
    cmd = " ".join(run.argv())
    return f"{run.minute} {run.hour} * * {dow} {cmd}  # {run.label}"


def schtasks_args(run: ScheduledRun) -> list[str]:
    """`schtasks /Create ...` arguments (run with highest privileges)."""
    tr = subprocess.list2cmdline(run.argv())
    args = ["schtasks", "/Create", "/TN", run.label, "/TR", tr,
            "/ST", run.at, "/RL", "HIGHEST", "/F"]
    if run.days:
        args += ["/SC", "WEEKLY", "/D", ",".join(d.upper() for d in run.days)]
    else:
        args += ["/SC", "DAILY"]
    return args


# -- backends (install / list / remove) --------------------------------------
import os                                        # noqa: E402
import shutil                                    # noqa: E402
from pathlib import Path                          # noqa: E402


def _run(cmd: list[str]) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def _duration_from_argv(argv: list[str]) -> str:
    for i, a in enumerate(argv):
        if a == "--duration" and i + 1 < len(argv):
            return argv[i + 1]
    return ""


class LaunchdBackend:
    """macOS launchd LaunchDaemon (runs as root at the scheduled time)."""

    name = "launchd"
    dir = Path("/Library/LaunchDaemons")

    def _path(self, run_id: str) -> Path:
        return self.dir / f"com.{LABEL_PREFIX}.{run_id}.plist"

    def add(self, run: ScheduledRun) -> str:
        path = self._path(run.id)
        path.write_bytes(launchd_plist(run))
        os.chmod(path, 0o644)
        _run(["launchctl", "load", "-w", str(path)])
        return run.id

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob(f"com.{LABEL_PREFIX}.*.plist")):
            try:
                data = plistlib.loads(p.read_bytes())
            except Exception:  # noqa: BLE001
                continue
            cal = data.get("StartCalendarInterval")
            first = cal[0] if isinstance(cal, list) and cal else (cal or {})
            at = f"{first.get('Hour', 0):02d}:{first.get('Minute', 0):02d}"
            days = ""
            if isinstance(cal, list):
                names = {0: "sun", 7: "sun", 1: "mon", 2: "tue", 3: "wed",
                         4: "thu", 5: "fri", 6: "sat"}
                days = ",".join(names.get(c.get("Weekday"), "?") for c in cal)
            out.append({"id": p.stem.split(".")[-1], "at": at, "days": days,
                        "duration": _duration_from_argv(data.get("ProgramArguments", []))})
        return out

    def remove(self, run_id: str) -> bool:
        path = self._path(run_id)
        if not path.exists():
            return False
        _run(["launchctl", "unload", "-w", str(path)])
        path.unlink()
        return True


class SystemdBackend:
    """Linux systemd system timer (needs root to write /etc/systemd/system)."""

    name = "systemd"
    dir = Path("/etc/systemd/system")

    @staticmethod
    def available() -> bool:
        return bool(shutil.which("systemctl"))

    def _unit(self, run_id: str) -> str:
        return f"{LABEL_PREFIX}-{run_id}"

    def add(self, run: ScheduledRun) -> str:
        service, timer = systemd_units(run)
        unit = self._unit(run.id)
        (self.dir / f"{unit}.service").write_text(service)
        (self.dir / f"{unit}.timer").write_text(timer)
        _run(["systemctl", "daemon-reload"])
        _run(["systemctl", "enable", "--now", f"{unit}.timer"])
        return run.id

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob(f"{LABEL_PREFIX}-*.timer")):
            run_id = p.stem[len(LABEL_PREFIX) + 1:]
            text = p.read_text()
            m = re.search(r"OnCalendar=(.+)", text)
            at, days = "", ""
            if m:
                cal = m.group(1).strip()
                tm = re.search(r"(\d{2}:\d{2}):\d{2}", cal)
                at = tm.group(1) if tm else ""
                dm = re.match(r"([A-Za-z ,]+?)\s+\*-", cal)
                if dm and "Mon Tue Wed Thu Fri Sat Sun" not in dm.group(1):
                    days = ",".join(d.lower() for d in dm.group(1).split())
            svc = self.dir / f"{LABEL_PREFIX}-{run_id}.service"
            dur = ""
            if svc.exists():
                em = re.search(r"--duration\s+(\S+)", svc.read_text())
                dur = em.group(1) if em else ""
            out.append({"id": run_id, "at": at, "days": days, "duration": dur})
        return out

    def remove(self, run_id: str) -> bool:
        unit = self._unit(run_id)
        timer = self.dir / f"{unit}.timer"
        service = self.dir / f"{unit}.service"
        if not timer.exists() and not service.exists():
            return False
        _run(["systemctl", "disable", "--now", f"{unit}.timer"])
        for p in (timer, service):
            if p.exists():
                p.unlink()
        _run(["systemctl", "daemon-reload"])
        return True


class CronBackend:
    """Root crontab fallback for Linux without systemd."""

    name = "cron"

    def _read(self) -> list[str]:
        code, out, _ = _run(["crontab", "-l"])
        return out.splitlines() if code == 0 else []

    def _write(self, lines: list[str]) -> None:
        text = "\n".join(lines) + "\n"
        try:
            p = subprocess.run(["crontab", "-"], input=text, text=True,
                               capture_output=True, timeout=30)
            if p.returncode != 0:
                raise RuntimeError(p.stderr.strip() or "crontab write failed")
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(str(e))

    def add(self, run: ScheduledRun) -> str:
        lines = [ln for ln in self._read() if f"# {run.label}" not in ln]
        lines.append(cron_line(run))
        self._write(lines)
        return run.id

    def list(self) -> list[dict]:
        out = []
        for ln in self._read():
            m = re.search(rf"# ({LABEL_PREFIX}-(\w+))\s*$", ln)
            if not m:
                continue
            fields = ln.split()
            at = f"{int(fields[1]):02d}:{int(fields[0]):02d}" if len(fields) > 1 else ""
            out.append({"id": m.group(2), "at": at,
                        "days": "" if fields[4] == "*" else fields[4],
                        "duration": _duration_from_argv(fields)})
        return out

    def remove(self, run_id: str) -> bool:
        label = f"{LABEL_PREFIX}-{run_id}"
        lines = self._read()
        kept = [ln for ln in lines if f"# {label}" not in ln]
        if len(kept) == len(lines):
            return False
        self._write(kept)
        return True


class SchtasksBackend:
    """Windows Task Scheduler via schtasks (highest privileges)."""

    name = "schtasks"

    def add(self, run: ScheduledRun) -> str:
        code, _out, err = _run(schtasks_args(run))
        if code != 0:
            raise RuntimeError(err.strip() or "schtasks /Create failed")
        return run.id

    def list(self) -> list[dict]:
        code, out, _ = _run(["schtasks", "/Query", "/FO", "LIST"])
        if code != 0:
            return []
        out_runs = []
        for block in out.split("\n\n"):
            m = re.search(rf"TaskName:\s*\\?({LABEL_PREFIX}-(\w+))", block)
            if m:
                out_runs.append({"id": m.group(2), "at": "", "days": "", "duration": ""})
        return out_runs

    def remove(self, run_id: str) -> bool:
        code, _out, _err = _run(["schtasks", "/Delete", "/TN",
                                 f"{LABEL_PREFIX}-{run_id}", "/F"])
        return code == 0


def backend():
    """The scheduler backend for this OS."""
    if sys.platform == "darwin":
        return LaunchdBackend()
    if sys.platform.startswith("win"):
        return SchtasksBackend()
    return SystemdBackend() if SystemdBackend.available() else CronBackend()
