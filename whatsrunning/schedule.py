"""Scheduled, unattended monitoring runs across macOS, Linux and Windows.

`whatsrunning schedule add --at 18:00 --duration 3h [--days mon,tue]` installs
a recurring job with the OS scheduler that runs:

    <engine python> -m whatsrunning --data-dir <your data dir> [--owner UID:GID]
        --job-log spoof --unattended --duration <D>

which only proceeds on a network the owner confirmed interactively (see
commands/spoof.py), logs to <data dir>/logs/, and restores everything at the
end. The job runs as root/SYSTEM, so:

  * <engine python> is the root-owned engine (engine.py), never the user's
    own venv — code a non-root process can modify must not run as root;
  * --data-dir and --owner tell it whose data directory to use and whom to
    hand files back to (there is no SUDO_UID in a scheduler's environment);
  * --job-log sends its output to <data dir>/logs/scheduled.log. Anything
    before Python starts goes to a root-only log (/var/log/whatsrunning-<id>.log
    for launchd and cron; the journal for systemd).

Backends:
  - macOS   launchd LaunchDaemon (/Library/LaunchDaemons, runs as root)
  - Linux   systemd system timer when systemctl is present, else
            /etc/cron.d (root crontab if there is no /etc/cron.d)
  - Windows Task Scheduler via schtasks, with highest privileges

The time/day parsing and the config-text generation are pure functions so they
can be unit-tested without touching the real scheduler; the install/list/remove
methods are thin wrappers over subprocess/files that tests mock.
"""

from __future__ import annotations

import plistlib
import re
import shlex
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
    engine_python: str = ""  # the root-owned engine's python ("" = this interpreter)
    data_dir: str = ""       # the scheduling user's data directory
    owner: str = ""          # "UID:GID" to hand files back to (POSIX)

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

    def global_args(self) -> list[str]:
        out: list[str] = []
        if self.data_dir:
            out += ["--data-dir", self.data_dir]
        if self.owner:
            out += ["--owner", self.owner]
        if self.data_dir or self.owner:
            out.append("--job-log")
        return out

    def argv(self) -> list[str]:
        base = ([self.engine_python, "-m", "whatsrunning"] if self.engine_python
                else engine_argv())
        return base + self.global_args() + self.spoof_args()


def system_log(run: ScheduledRun) -> str:
    """Root-only log for output from before Python starts (launchd / cron)."""
    return f"/var/log/{LABEL_PREFIX}-{run.id}.log"


# -- quoting -------------------------------------------------------------------
def _no_newlines(arg: str) -> str:
    if "\n" in arg or "\r" in arg or "\0" in arg:
        raise ValueError(f"argument contains a line break: {arg!r}")
    return arg


def systemd_quote(arg: str) -> str:
    """Quote one ExecStart= argument per systemd.service(5) / systemd.syntax(7).

    `%` starts a specifier (-> `%%`) and `$` an environment variable (-> `$$`);
    anything with whitespace, quotes, backslashes or `;` goes in double quotes
    with backslash and double quote escaped.
    """
    a = _no_newlines(str(arg)).replace("%", "%%").replace("$", "$$")
    if a and not re.search(r"[\s\"'\\;]", a):
        return a
    return '"' + a.replace("\\", "\\\\").replace('"', '\\"') + '"'


def cron_command(argv: list[str]) -> str:
    """A cron command line: shell-quoted, and `%` (newline in cron) escaped."""
    return " ".join(shlex.quote(_no_newlines(a)) for a in argv).replace("%", "\\%")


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
        # The engine itself logs to <data dir>/logs (--job-log). This root-only
        # file catches anything from before Python starts (e.g. a missing engine).
        "StandardOutPath": system_log(run),
        "StandardErrorPath": system_log(run),
    }
    return plistlib.dumps(plist)


def systemd_units(run: ScheduledRun) -> tuple[str, str]:
    """(service_text, timer_text) for a systemd system timer."""
    exec_line = " ".join(systemd_quote(a) for a in run.argv())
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


def _cron_when(run: ScheduledRun) -> str:
    dow = "*" if not run.days else ",".join(
        str(0 if d == "sun" else WEEKDAYS.index(d) + 1) for d in run.days)
    return f"{run.minute} {run.hour} * * {dow}"


def cron_line(run: ScheduledRun, user: str | None = None) -> str:
    """A crontab line; with `user`, the /etc/cron.d form (has a user field)."""
    cmd = cron_command(run.argv()) + f" >>{system_log(run)} 2>&1"
    who = f" {user}" if user else ""
    return f"{_cron_when(run)}{who} {cmd}  # {run.label}"


SCHTASKS_TR_MAX = 261


def schtasks_args(run: ScheduledRun) -> list[str]:
    """`schtasks /Create ...` arguments: runs as SYSTEM with highest privileges.

    /TR is one command line (quoted with Windows rules, so paths with spaces
    work); Task Scheduler limits it to 261 characters.
    """
    tr = subprocess.list2cmdline([_no_newlines(a) for a in run.argv()])
    if len(tr) > SCHTASKS_TR_MAX:
        raise ValueError(f"the task's command line is {len(tr)} characters; Task Scheduler "
                         f"allows {SCHTASKS_TR_MAX}. Use a shorter --data-dir path.")
    args = ["schtasks", "/Create", "/TN", run.label, "/TR", tr,
            "/ST", run.at, "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"]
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


def _write_root_file(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write a scheduler file atomically (root-owned dirs; no partial files)."""
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class LaunchdBackend:
    """macOS launchd LaunchDaemon (runs as root at the scheduled time).

    /Library/LaunchDaemons is world-readable, so `list` works without sudo.
    """

    name = "launchd"
    dir = Path("/Library/LaunchDaemons")

    def _path(self, run_id: str) -> Path:
        return self.dir / f"com.{LABEL_PREFIX}.{run_id}.plist"

    def add(self, run: ScheduledRun) -> str:
        path = self._path(run.id)
        _write_root_file(path, launchd_plist(run), 0o644)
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
            argv = data.get("ProgramArguments", [])
            out.append({"id": p.stem.split(".")[-1], "at": at, "days": days,
                        "duration": _duration_from_argv(argv),
                        "program": argv[0] if argv else ""})
        return out

    def remove(self, run_id: str) -> bool:
        path = self._path(run_id)
        if not path.exists():
            return False
        _run(["launchctl", "unload", "-w", str(path)])
        path.unlink()
        return True


class SystemdBackend:
    """Linux systemd system timer (needs root to write /etc/systemd/system).

    Unit files there are world-readable, so `list` works without sudo.
    """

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
        _write_root_file(self.dir / f"{unit}.service", service.encode())
        _write_root_file(self.dir / f"{unit}.timer", timer.encode())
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
            dur, program = "", ""
            if svc.exists():
                em = re.search(r"^ExecStart=(.*)$", svc.read_text(), re.M)
                if em:
                    argv = systemd_split(em.group(1))
                    dur = _duration_from_argv(argv)
                    program = argv[0] if argv else ""
            out.append({"id": run_id, "at": at, "days": days, "duration": dur,
                        "program": program})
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
    """Linux without systemd: one root-owned file per job in /etc/cron.d.

    /etc/cron.d is world-readable, so `list` works without sudo. Systems
    without /etc/cron.d fall back to root's crontab (`crontab -u root`), which
    only root can read. Jobs an older version put in root's crontab are still
    listed (when run as root) and removable.
    """

    name = "cron"
    dir = Path("/etc/cron.d")

    def _crond(self) -> bool:
        return self.dir.is_dir()

    def _file(self, run_id: str) -> Path:
        return self.dir / f"{LABEL_PREFIX}-{run_id}"

    def _read(self) -> list[str]:
        code, out, _ = _run(["crontab", "-u", "root", "-l"])
        return out.splitlines() if code == 0 else []

    def _write(self, lines: list[str]) -> None:
        text = "\n".join(lines) + "\n"
        try:
            p = subprocess.run(["crontab", "-u", "root", "-"], input=text, text=True,
                               capture_output=True, timeout=30)
            if p.returncode != 0:
                raise RuntimeError(p.stderr.strip() or "crontab write failed")
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(str(e))

    def add(self, run: ScheduledRun) -> str:
        if self._crond():
            _write_root_file(self._file(run.id), (
                "# whatsrunning scheduled run (managed by `whatsrunning schedule`)\n"
                + cron_line(run, user="root") + "\n").encode(), 0o644)
            return run.id
        lines = [ln for ln in self._read() if f"# {run.label}" not in ln]
        lines.append(cron_line(run))
        self._write(lines)
        return run.id

    @staticmethod
    def _parse(ln: str, has_user: bool) -> dict | None:
        m = re.search(rf"#\s*({LABEL_PREFIX}-(\w+))\s*$", ln)
        if not m or ln.lstrip().startswith("#"):
            return None
        body = ln[:m.start()]
        try:
            fields = shlex.split(body.replace("\\%", "%"))
        except ValueError:
            fields = body.split()
        if len(fields) < 6:
            return None
        cmd = fields[6:] if has_user else fields[5:]
        try:
            at = f"{int(fields[1]):02d}:{int(fields[0]):02d}"
        except ValueError:
            at = ""
        return {"id": m.group(2), "at": at,
                "days": "" if fields[4] == "*" else fields[4],
                "duration": _duration_from_argv(cmd),
                "program": cmd[0] if cmd else ""}

    def list(self) -> list[dict]:
        out = []
        if self._crond():
            for p in sorted(self.dir.glob(f"{LABEL_PREFIX}-*")):
                try:
                    lines = p.read_text().splitlines()
                except OSError:
                    continue
                for ln in lines:
                    entry = self._parse(ln, has_user=True)
                    if entry:
                        out.append(entry)
        seen = {e["id"] for e in out}
        for ln in self._read():
            entry = self._parse(ln, has_user=False)
            if entry and entry["id"] not in seen:
                out.append(entry)
        return out

    def remove(self, run_id: str) -> bool:
        removed = False
        f = self._file(run_id)
        if self._crond() and os.path.lexists(f):
            f.unlink()
            removed = True
        label = f"{LABEL_PREFIX}-{run_id}"
        lines = self._read()
        kept = [ln for ln in lines if f"# {label}" not in ln]
        if len(kept) != len(lines):
            self._write(kept)
            removed = True
        return removed


class SchtasksBackend:
    """Windows Task Scheduler via schtasks (as SYSTEM, highest privileges).

    Listing SYSTEM tasks may need an elevated prompt.
    """

    name = "schtasks"

    def add(self, run: ScheduledRun) -> str:
        code, _out, err = _run(schtasks_args(run))
        if code != 0:
            raise RuntimeError(err.strip() or "schtasks /Create failed")
        return run.id

    def list(self) -> list[dict]:
        code, out, _ = _run(["schtasks", "/Query", "/FO", "LIST", "/V"])
        if code != 0:
            return []
        out_runs = []
        seen = set()
        for block in re.split(r"\r?\n\s*\r?\n", out):
            m = re.search(rf"TaskName:\s*\\?({LABEL_PREFIX}-(\w+))", block)
            if not m or m.group(2) in seen:
                continue
            seen.add(m.group(2))
            tr = re.search(r"Task To Run:\s*(.+)", block)
            argv = windows_split(tr.group(1).strip()) if tr else []
            st = re.search(r"Start Time:\s*(\d{1,2}:\d{2})", block)
            out_runs.append({"id": m.group(2), "at": st.group(1) if st else "", "days": "",
                             "duration": _duration_from_argv(argv),
                             "program": argv[0] if argv else ""})
        return out_runs

    def remove(self, run_id: str) -> bool:
        code, _out, _err = _run(["schtasks", "/Delete", "/TN",
                                 f"{LABEL_PREFIX}-{run_id}", "/F"])
        return code == 0


def systemd_split(line: str) -> list[str]:
    """Inverse of systemd_quote over a whole ExecStart= value."""
    out, cur, i, quoted, have = [], [], 0, False, False
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            have = True
            continue
        if c == '"':
            quoted = not quoted
            have = True
        elif c.isspace() and not quoted:
            if have:
                out.append("".join(cur))
            cur, have = [], False
        else:
            cur.append(c)
            have = True
        i += 1
    if have:
        out.append("".join(cur))
    return [a.replace("%%", "%").replace("$$", "$") for a in out]


def windows_split(line: str) -> list[str]:
    """Split a Windows command line (as list2cmdline builds it) into arguments."""
    out, cur, i, quoted, have = [], [], 0, False, False
    while i < len(line):
        c = line[i]
        if c == "\\":
            j = i
            while j < len(line) and line[j] == "\\":
                j += 1
            n = j - i
            if j < len(line) and line[j] == '"':
                cur.append("\\" * (n // 2))
                if n % 2:
                    cur.append('"')
                    i = j + 1
                else:
                    i = j
                have = True
                continue
            cur.append("\\" * n)
            i = j
            have = True
            continue
        if c == '"':
            quoted = not quoted
            have = True
        elif c in " \t" and not quoted:
            if have:
                out.append("".join(cur))
            cur, have = [], False
        else:
            cur.append(c)
            have = True
        i += 1
    if have:
        out.append("".join(cur))
    return out


def backend():
    """The scheduler backend for this OS."""
    if sys.platform == "darwin":
        return LaunchdBackend()
    if sys.platform.startswith("win"):
        return SchtasksBackend()
    return SystemdBackend() if SystemdBackend.available() else CronBackend()
