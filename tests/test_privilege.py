"""Privilege boundaries, scheduled runs and root-safe file handling.

No root, no network: elevation is simulated by patching platform.is_admin and
setting SUDO_UID/SUDO_GID to the current user, and every scheduler / pip /
icacls call is mocked.
"""

import csv
import gzip
import io
import json
import os
import plistlib
import shlex
import shutil
import stat
import subprocess
import time
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from whatsrunning import cli, engine, export, geo, paths, schedule
from whatsrunning.commands import schedule as schedule_cmd

POSIX = os.name != "nt"
posix_only = pytest.mark.skipif(not POSIX, reason="POSIX permissions / symlinks")


@pytest.fixture
def sudo(monkeypatch):
    """Pretend we run under sudo, invoked by the current (non-root) user."""
    if not POSIX or os.getuid() == 0:
        pytest.skip("needs a non-root POSIX user")
    monkeypatch.setattr(paths.platform, "is_admin", lambda: True)
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("SUDO_GID", str(os.getgid()))
    chowned = []
    real_fchown = os.fchown

    def rec_fchown(fd, uid, gid):
        st = os.fstat(fd)
        chowned.append((st.st_dev, st.st_ino))
        return real_fchown(fd, uid, gid)
    monkeypatch.setattr(os, "fchown", rec_fchown)
    return chowned


def _ino(p):
    st = os.lstat(p)
    return (st.st_dev, st.st_ino)


# == data dir selection (H5) =================================================
def test_whatsrunning_home_overrides_data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("WHATSRUNNING_HOME", str(tmp_path / "d"))
    assert paths.data_dir() == tmp_path / "d"
    monkeypatch.setattr(paths, "_is_windows", lambda: True)      # wins on Windows too
    assert paths.data_dir() == tmp_path / "d"


def test_cli_global_options_set_env(monkeypatch, tmp_path):
    monkeypatch.setenv("WHATSRUNNING_HOME", "")
    monkeypatch.setenv("SUDO_UID", "")
    monkeypatch.setenv("SUDO_GID", "")
    opts, rest = cli.split_globals(["--data-dir", str(tmp_path), "--owner=501:20",
                                    "--job-log", "spoof", "--unattended", "--duration", "3h"])
    assert rest == ["spoof", "--unattended", "--duration", "3h"]
    cli.apply_globals(opts)
    assert os.environ["WHATSRUNNING_HOME"] == str(tmp_path)
    assert (os.environ["SUDO_UID"], os.environ["SUDO_GID"]) == ("501", "20")
    with pytest.raises(SystemExit):
        cli.apply_globals({"--owner": "root"})
    # options after the subcommand are not globals
    assert cli.split_globals(["export", "--data-dir", "x"]) == ({}, ["export", "--data-dir", "x"])


def test_cli_job_log_writes_to_user_data_dir(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("WHATSRUNNING_HOME", "")
    out, err = sys.stdout, sys.stderr
    try:
        cli.main(["--data-dir", str(tmp_path / "home"), "--job-log", "classify", "nflxvideo.net"])
        sys.stdout.flush()
    finally:
        f = sys.stdout
        sys.stdout, sys.stderr = out, err
        f.close()
    log = tmp_path / "home" / "logs" / "scheduled.log"
    text = log.read_text()
    assert "scheduled run" in text and "Netflix" in text
    if POSIX:
        assert stat.S_IMODE(os.stat(log).st_mode) == 0o600


# == M4: elevated writes into the user's data dir ===========================
@posix_only
def test_check_data_dir_creates_it_owned_by_user(sudo, tmp_path):
    d = tmp_path / "a" / ".whatsrunning"
    assert paths.check_data_dir(d) == d
    assert d.is_dir() and os.stat(d).st_uid == os.getuid()
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


@posix_only
def test_check_data_dir_refuses_symlinked_dir(sudo, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = tmp_path / ".whatsrunning"
    link.symlink_to(target)
    with pytest.raises(paths.UnsafePathError, match="symlink"):
        paths.check_data_dir(link)


@posix_only
def test_check_data_dir_refuses_other_owner(sudo, monkeypatch, tmp_path):
    monkeypatch.setenv("SUDO_UID", str(os.getuid() + 4242))   # "you" are someone else
    with pytest.raises(paths.UnsafePathError, match="another user"):
        paths.check_data_dir(tmp_path)


@posix_only
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_check_data_dir_refuses_planted_database(sudo, tmp_path, kind):
    d = tmp_path / "dd"
    d.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("important")
    if kind == "symlink":
        (d / "data.db").symlink_to(victim)
    else:
        os.link(victim, d / "data.db-journal")
    with pytest.raises(paths.UnsafePathError):
        paths.check_data_dir(d)


def test_check_data_dir_noop_when_not_elevated(monkeypatch, tmp_path):
    monkeypatch.setattr(paths.platform, "is_admin", lambda: False)
    paths.check_data_dir(tmp_path / "missing")
    assert not (tmp_path / "missing").exists()


@posix_only
def test_give_back_never_follows_symlinks_or_hardlinks(sudo, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret"
    secret.write_text("x")
    hard_target = tmp_path / "hard-target"
    hard_target.write_text("y")
    d = tmp_path / "dd"
    d.mkdir()
    (d / "ok.txt").write_text("mine")
    (d / "link-file").symlink_to(secret)
    (d / "link-dir").symlink_to(outside)
    os.link(hard_target, d / "hardlinked")
    paths.give_back(d)
    assert _ino(d / "ok.txt") in sudo and _ino(d) in sudo
    assert _ino(secret) not in sudo and _ino(outside) not in sudo
    assert _ino(hard_target) not in sudo                    # nlink > 1: skipped

    sudo.clear()
    link_root = tmp_path / "link-root"
    link_root.symlink_to(outside)
    paths.give_back(link_root)                               # data dir is a symlink
    assert sudo == []


@posix_only
def test_open_private_refuses_links_and_hands_fd_back(sudo, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    link = tmp_path / "out.csv"
    link.symlink_to(victim)
    with pytest.raises(paths.UnsafePathError):
        paths.open_private(link)
    hard = tmp_path / "hard.csv"
    os.link(victim, hard)
    with pytest.raises(paths.UnsafePathError):
        paths.open_private(hard)
    assert victim.read_text() == "keep me"                  # never truncated

    new = tmp_path / "new.csv"
    with paths.open_private(new) as fh:
        fh.write(b"hello")
    assert new.read_bytes() == b"hello" and _ino(new) in sudo
    assert stat.S_IMODE(os.stat(new).st_mode) == 0o600
    with paths.open_private(new) as fh:                     # existing plain file: truncated
        fh.write(b"hi")
    assert new.read_bytes() == b"hi"


@posix_only
def test_atomic_write_replaces_symlink_instead_of_following(sudo, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    dest = tmp_path / "config.json"
    dest.symlink_to(victim)
    paths.atomic_write(dest, "{}\n", mode=0o644)
    assert victim.read_text() == "keep me"
    assert not dest.is_symlink() and dest.read_text() == "{}\n"
    assert _ino(dest) in sudo
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


@posix_only
def test_unattended_log_is_fresh_and_not_followed(sudo, monkeypatch, tmp_path):
    from whatsrunning.commands import spoof
    monkeypatch.setenv("WHATSRUNNING_HOME", str(tmp_path / "home"))
    out, err = sys.stdout, sys.stderr
    try:
        f1 = spoof._unattended_log()
        f2 = spoof._unattended_log()
    finally:
        sys.stdout, sys.stderr = out, err
    f1.close()
    f2.close()
    logs = sorted((tmp_path / "home" / "logs").iterdir())
    assert len(logs) == 2                                    # fresh, unpredictable names
    for f in logs:
        assert f.name.startswith("spoof-") and len(f.stem.split("-")[-1]) == 8
        assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
        assert _ino(f) in sudo

    # a logs dir that is a symlink is refused (nothing written through it)
    home2 = tmp_path / "home2"
    home2.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (home2 / "logs").symlink_to(elsewhere)
    monkeypatch.setenv("WHATSRUNNING_HOME", str(home2))
    try:
        with pytest.raises(SystemExit):
            spoof._unattended_log()
    finally:
        sys.stdout, sys.stderr = out, err
    assert list(elsewhere.iterdir()) == []


@posix_only
def test_pcap_refuses_existing_symlink(tmp_path):
    from whatsrunning.pcap import PcapRecorder
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    link = tmp_path / "cap.pcap"
    link.symlink_to(victim)
    rec = PcapRecorder(link, 1024 * 1024)
    with pytest.raises(SystemExit):
        rec.start()
    assert victim.read_text() == "keep me"


# == L6: CSV formula injection ==============================================
def test_csv_cells_are_defused():
    rows = [{"name": "=HYPERLINK(\"http://x\")", "host": "+1", "a": "-2", "b": "@SUM(A1)",
             "c": "\tx", "d": "\rx", "n": -5, "ok": "tv.example"}]
    text = export.render(rows, "csv")
    row = next(csv.DictReader(io.StringIO(text, newline="")))
    for key in ("name", "host", "a", "b", "c", "d"):
        assert row[key].startswith("'"), key
    assert row["n"] == "-5" and row["ok"] == "tv.example"
    assert json.loads(export.render(rows, "json"))["rows"][0]["name"].startswith("=")


@posix_only
def test_export_write_refuses_symlink(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    out = tmp_path / "out.csv"
    out.symlink_to(victim)
    with pytest.raises(OSError):
        export.write("a,b\n", str(out))
    assert victim.read_text() == "keep me"
    ok = export.write("a,b\n", str(tmp_path / "real.csv"))
    assert ok.read_text() == "a,b\n"


# == L5: GeoIP download =====================================================
def _geo_gz(n):
    buf = io.StringIO()
    w = csv.writer(buf)
    for i in range(n):
        w.writerow([f"10.{i // 256}.{i % 256}.0", f"10.{i // 256}.{i % 256}.255", "US"])
    return gzip.compress(buf.getvalue().encode())


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def test_geo_update_validates_and_keeps_old_db(tmp_path, monkeypatch):
    dest = tmp_path / "geo.csv.gz"
    good = _geo_gz(1500)
    geo.update(dest, opener=lambda url, timeout: _Resp(good))
    assert dest.read_bytes() == good

    with pytest.raises(RuntimeError):                         # captive portal page
        geo.update(dest, opener=lambda url, timeout: _Resp(b"<html>login</html>"))
    assert dest.read_bytes() == good

    def boom(url, timeout):
        class R(_Resp):
            def read(self, n=-1):
                raise OSError("connection reset")
        return R(b"")
    with pytest.raises(RuntimeError):
        geo.update(dest, opener=boom)
    assert dest.read_bytes() == good                          # not truncated

    monkeypatch.setattr(geo, "MAX_DOWNLOAD", 1000)
    with pytest.raises(RuntimeError, match="larger"):
        geo.update(dest, opener=lambda url, timeout: _Resp(_geo_gz(1500)))
    assert dest.read_bytes() == good
    assert [p.name for p in tmp_path.iterdir()] == ["geo.csv.gz"]   # no temp files left


# == H5 / L8: job definitions ================================================
def _run(**kw):
    base = dict(hour=18, minute=0, duration="3h", days=["mon"], id="abc123",
                engine_python="/usr/local/lib/whatsrunning/venv/bin/python",
                data_dir="/Users/Jane Doe/my data/.whatsrunning", owner="501:20")
    base.update(kw)
    return schedule.ScheduledRun(**base)


def test_job_argv_carries_data_dir_owner_and_job_log():
    argv = _run().argv()
    assert argv[:3] == ["/usr/local/lib/whatsrunning/venv/bin/python", "-m", "whatsrunning"]
    assert argv[3:9] == ["--data-dir", "/Users/Jane Doe/my data/.whatsrunning",
                         "--owner", "501:20", "--job-log", "spoof"]
    opts, rest = cli.split_globals(argv[3:])
    assert opts["--data-dir"] == "/Users/Jane Doe/my data/.whatsrunning"
    assert rest == ["spoof", "--unattended", "--duration", "3h"]


def test_launchd_plist_logs_and_spaces():
    p = plistlib.loads(schedule.launchd_plist(_run()))
    assert p["ProgramArguments"] == _run().argv()            # array: spaces are safe
    assert p["StandardOutPath"] != "/dev/null"
    assert p["StandardOutPath"].startswith("/var/log/")


def test_systemd_quoting_round_trips():
    run = _run(data_dir='/home/jane/odd "dir" 100%$HOME\\x')
    service, _ = schedule.systemd_units(run)
    line = next(ln for ln in service.splitlines() if ln.startswith("ExecStart="))
    assert '"/home/jane/odd \\"dir\\" 100%%$$HOME\\\\x"' in line
    assert schedule.systemd_split(line[len("ExecStart="):]) == run.argv()
    assert schedule.systemd_quote("plain") == "plain"
    with pytest.raises(ValueError):
        schedule.systemd_quote("a\nb")


def test_cron_line_quoting_round_trips():
    run = _run(data_dir="/home/jane/my dir/50%")
    line = schedule.cron_line(run, user="root")
    assert "\\%" in line and line.split()[5] == "root"
    body = line[:line.index("  # whatsrunning-")]
    fields = shlex.split(body.replace("\\%", "%"))
    assert fields[6:6 + len(run.argv())] == run.argv()
    assert ">>/var/log/whatsrunning-abc123.log" in line


def test_schtasks_runs_as_system_and_quotes_spaces():
    run = _run(engine_python=r"C:\ProgramData\whatsrunning\venv\Scripts\python.exe",
               data_dir=r"C:\Users\Jane Doe\AppData\Local\whatsrunning", owner="")
    args = schedule.schtasks_args(run)
    assert args[args.index("/RU") + 1] == "SYSTEM"
    tr = args[args.index("/TR") + 1]
    assert '"C:\\Users\\Jane Doe\\AppData\\Local\\whatsrunning"' in tr
    assert schedule.windows_split(tr) == run.argv()
    with pytest.raises(ValueError, match="261"):
        schedule.schtasks_args(_run(data_dir="C:\\" + "x" * 300, owner=""))


@posix_only
def test_cron_d_backend_listable_without_root(monkeypatch, tmp_path):
    monkeypatch.setattr(schedule, "_run", lambda cmd: (1, "", "no crontab"))
    b = schedule.CronBackend()
    b.dir = tmp_path
    b.add(_run(id="c1"))
    f = tmp_path / "whatsrunning-c1"
    assert f.exists() and stat.S_IMODE(os.stat(f).st_mode) == 0o644
    listed = b.list()
    assert listed == [{"id": "c1", "at": "18:00", "days": "1", "duration": "3h",
                       "program": "/usr/local/lib/whatsrunning/venv/bin/python"}]
    assert b.remove("c1") is True and not f.exists()
    assert b.remove("c1") is False


def test_cron_backend_still_finds_legacy_root_crontab_jobs(monkeypatch, tmp_path):
    table = {"lines": ["0 7 * * * /home/u/.cache/whatsrunning/venv/bin/python -m whatsrunning "
                       "spoof --unattended --duration 1h  # whatsrunning-old1"]}
    b = schedule.CronBackend()
    b.dir = tmp_path
    monkeypatch.setattr(b, "_read", lambda: list(table["lines"]))
    monkeypatch.setattr(b, "_write", lambda lines: table.__setitem__("lines", list(lines)))
    listed = b.list()
    assert listed[0]["id"] == "old1" and listed[0]["program"].startswith("/home/u/.cache")
    assert b.remove("old1") is True and table["lines"] == []


def test_systemd_backend_lists_program(monkeypatch, tmp_path):
    monkeypatch.setattr(schedule, "_run", lambda cmd: (0, "", ""))
    b = schedule.SystemdBackend()
    b.dir = tmp_path
    b.add(_run(id="s1", data_dir="/home/jane/with space"))
    entry = b.list()[0]
    assert entry["program"] == "/usr/local/lib/whatsrunning/venv/bin/python"
    assert entry["duration"] == "3h"


def test_schtasks_list_parses_task_to_run(monkeypatch):
    run = _run(engine_python=r"C:\ProgramData\whatsrunning\venv\Scripts\python.exe",
               data_dir=r"C:\Users\Jane Doe\AppData\Local\whatsrunning", owner="")
    tr = subprocess.list2cmdline(run.argv())
    out = ("Folder: \\\r\nHostName: PC\r\nTaskName: \\whatsrunning-abc123\r\n"
           f"Start Time: 18:00:00\r\nTask To Run: {tr}\r\n\r\n")
    monkeypatch.setattr(schedule, "_run", lambda cmd: (0, out, ""))
    entry = schedule.SchtasksBackend().list()[0]
    assert entry["id"] == "abc123" and entry["duration"] == "3h"
    assert entry["program"] == run.engine_python and entry["at"] == "18:00"


# == H5 / H6: `schedule add|list|remove` =====================================
class _FakeBackend:
    name = "fake"

    def __init__(self):
        self.runs = {}

    def add(self, run):
        self.runs[run.id] = run
        return run.id

    def list(self):
        return [{"id": i, "at": r.at, "days": "", "duration": r.duration,
                 "program": r.argv()[0]} for i, r in self.runs.items()]

    def remove(self, run_id):
        return self.runs.pop(run_id, None) is not None


@pytest.fixture
def sched(monkeypatch, tmp_path):
    fb = _FakeBackend()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("WHATSRUNNING_HOME", str(home))
    monkeypatch.setattr(schedule_cmd, "require_admin", lambda: None)
    monkeypatch.setattr(schedule, "backend", lambda: fb)
    monkeypatch.setattr(schedule_cmd.platform, "detect_network", lambda: SimpleNamespace(
        gateway_ip="192.168.1.1", interface="en0", ssid="HomeNet"))
    monkeypatch.setattr(schedule_cmd, "_gateway_mac", lambda info: "AA:BB:CC:DD:EE:FF")
    calls = []
    eng = tmp_path / "eng" / "venv" / "bin" / "python"
    monkeypatch.setattr(engine, "ensure_engine", lambda **kw: calls.append(1) or eng)
    monkeypatch.setattr(engine, "engine_root", lambda: tmp_path / "eng")
    return SimpleNamespace(backend=fb, home=home, engine_calls=calls, engine_python=eng,
                           tmp=tmp_path)


def _args(**kw):
    base = dict(schedule_cmd="add", at="18:00", duration="3h", days=None, force=False)
    base.update(kw)
    return SimpleNamespace(**base)


def test_schedule_add_refuses_unconfirmed_network(sched, capsys):
    with pytest.raises(SystemExit) as e:
        schedule_cmd.run(_args())
    assert "Not scheduled" in str(e.value)
    assert "sudo whatsrunning spoof" in capsys.readouterr().out
    assert sched.backend.runs == {} and sched.engine_calls == []


def test_schedule_add_force_and_confirmed(sched, monkeypatch):
    from whatsrunning.store import Store
    schedule_cmd.run(_args(force=True))                       # warned, but scheduled
    assert len(sched.backend.runs) == 1

    st = Store(sched.home / "data.db")
    st.touch_network("aa:bb:cc:dd:ee:ff", gateway_ip="192.168.1.1")
    st.confirm_network("aa:bb:cc:dd:ee:ff")
    st.close()
    sched.backend.runs.clear()
    monkeypatch.setenv("SUDO_UID", "")
    schedule_cmd.run(_args(duration="2h 30m"))
    (run,) = sched.backend.runs.values()
    argv = run.argv()
    assert argv[0] == str(sched.engine_python)               # the root-owned engine
    assert argv[argv.index("--data-dir") + 1] == str(sched.home)
    assert "--job-log" in argv and run.duration == "2h30m"

    # router not answering ARP: fall back to the confirmed router IP
    monkeypatch.setattr(schedule_cmd, "_gateway_mac", lambda info: None)
    assert schedule_cmd.network_status(sched.home)[0] is True


def test_schedule_add_stops_if_engine_unsafe(sched, monkeypatch):
    monkeypatch.setattr(schedule_cmd, "network_status", lambda d: (True, "here"))

    def bad(**kw):
        raise engine.EngineError("/opt/homebrew/bin/python3 is owned by uid 501, not root")
    monkeypatch.setattr(engine, "ensure_engine", bad)
    with pytest.raises(SystemExit, match="owned by uid 501"):
        schedule_cmd.run(_args())
    assert sched.backend.runs == {}


def test_schedule_list_flags_unsafe_jobs(sched, monkeypatch, capsys):
    monkeypatch.setattr(engine, "venv_python", lambda root=None: sched.engine_python)
    sched.backend.runs["good"] = schedule.ScheduledRun(
        hour=1, minute=0, duration="1h", id="good", engine_python=str(sched.engine_python))
    sched.backend.runs["old"] = schedule.ScheduledRun(
        hour=2, minute=0, duration="1h", id="old", engine_python="/home/u/venv/bin/python")
    schedule_cmd.run(SimpleNamespace(schedule_cmd="list"))
    out = capsys.readouterr().out
    good = next(ln for ln in out.splitlines() if ln.strip().startswith("good"))
    old = next(ln for ln in out.splitlines() if ln.strip().startswith("old"))
    assert "root-owned" in good and "UNSAFE" in old


def test_schedule_remove_all_offers_engine_removal(sched, monkeypatch, capsys):
    (sched.tmp / "eng").mkdir()
    removed = []
    monkeypatch.setattr(engine, "remove_engine", lambda: removed.append(1) or True)
    for i in ("a", "b"):
        sched.backend.runs[i] = schedule.ScheduledRun(hour=1, minute=0, duration="1h", id=i)
    rm = dict(schedule_cmd="remove", id=None, all=True, remove_engine=False, keep_engine=False)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    schedule_cmd.run(SimpleNamespace(**rm))
    assert sched.backend.runs == {} and removed == []
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    schedule_cmd.run(SimpleNamespace(**rm))
    assert removed == [1]
    schedule_cmd.run(SimpleNamespace(**dict(rm, remove_engine=True)))
    assert removed == [1, 1]


# == H6: the root-owned engine ================================================
TRUSTED = (0, os.getuid()) if POSIX else (0,)


@posix_only
def test_posix_problems_flags_writable_paths(tmp_path):
    tree = tmp_path / "eng"
    (tree / "venv" / "lib").mkdir(parents=True)
    f = tree / "venv" / "lib" / "mod.py"
    f.write_text("x")
    for p in (tree, tree / "venv", tree / "venv" / "lib"):
        os.chmod(p, 0o755)
    os.chmod(f, 0o644)
    assert engine.posix_problems([], trees=[tree], trusted_uids=TRUSTED) == []

    os.chmod(f, 0o664)
    probs = engine.posix_problems([], trees=[tree], trusted_uids=TRUSTED)
    assert any("mod.py" in p and "group" in p for p in probs) or os.getgid() == 0
    os.chmod(f, 0o646)
    assert any("every user" in p for p in engine.posix_problems([], trees=[tree],
                                                                trusted_uids=TRUSTED))
    os.chmod(f, 0o644)

    evil = tmp_path / "evil"
    evil.mkdir()
    os.chmod(evil, 0o777)
    (tree / "venv" / "python").symlink_to(evil)           # link out to a writable dir
    assert any(str(evil) in p for p in engine.posix_problems([], trees=[tree],
                                                             trusted_uids=TRUSTED))
    # owner must be trusted
    assert engine.posix_problems([f], trusted_uids=(0,)) != []


@posix_only
def test_posix_problems_allows_sticky_ancestors(tmp_path):
    sticky = tmp_path / "tmpdir"
    sticky.mkdir()
    os.chmod(sticky, 0o1777)
    child = sticky / "eng"
    child.mkdir()
    os.chmod(child, 0o755)
    assert engine.posix_problems([child], trusted_uids=TRUSTED) == []


def test_windows_problems():
    admin_only = [{"path": "C:\\ProgramData\\whatsrunning", "owner": "S-1-5-32-544",
                   "rules": [{"sid": "S-1-5-32-544", "type": "Allow", "rights": 2032127},
                             {"sid": "S-1-5-18", "type": "Allow", "rights": 2032127},
                             {"sid": "S-1-5-32-545", "type": "Allow", "rights": 1179817}]}]
    assert engine.windows_problems(None, acls=admin_only) == []
    users_write = [dict(admin_only[0], rules=admin_only[0]["rules"]
                        + [{"sid": "S-1-5-32-545", "type": "Allow", "rights": 0x6}])]
    assert "writable by S-1-5-32-545" in engine.windows_problems(None, acls=users_write)[0]
    user_owner = [dict(admin_only[0], owner="S-1-5-21-1-2-3-1001")]
    assert "owned by" in engine.windows_problems(None, acls=user_owner)[0]
    deny = [dict(admin_only[0], rules=[{"sid": "S-1-1-0", "type": "Deny", "rights": 0x6}])]
    assert engine.windows_problems(None, acls=deny) == []


def test_windows_lockdown_commands(monkeypatch, tmp_path):
    cmds = []
    monkeypatch.setattr(engine, "_run", lambda cmd, timeout=600, env=None:
                        cmds.append(cmd) or (0, "", ""))
    engine.windows_lockdown(tmp_path)
    flat = [" ".join(c) for c in cmds]
    assert any("/setowner *S-1-5-32-544" in c for c in flat)
    grant = next(c for c in cmds if "/inheritance:r" in c)
    assert "*S-1-5-32-545:(OI)(CI)RX" in grant and "*S-1-5-32-544:(OI)(CI)F" in grant
    assert not any("S-1-5-32-545:(OI)(CI)F" in c or "S-1-5-32-545:(OI)(CI)M" in c for c in flat)


def test_build_wheel_is_installable(tmp_path):
    whl = engine.build_wheel(tmp_path)
    with zipfile.ZipFile(whl) as z:
        names = z.namelist()
        assert "whatsrunning/cli.py" in names and "whatsrunning/data/domains.json" in names
        assert not any("__pycache__" in n for n in names)
        record = z.read(next(n for n in names if n.endswith("/RECORD"))).decode()
        for row in csv.reader(io.StringIO(record)):
            if row[1]:
                assert row[1] == engine._record_hash(z.read(row[0]))
    target = tmp_path / "site"
    r = subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps", "--no-index",
                        "-q", "--target", str(target), str(whl)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert (target / "whatsrunning" / "engine.py").exists()


def test_ensure_engine_installs_verifies_and_skips_when_current(monkeypatch, tmp_path):
    root = tmp_path / "eng"
    monkeypatch.setattr(engine, "engine_root", lambda: root)
    monkeypatch.setattr(engine, "_make_root", lambda r: r.mkdir(exist_ok=True))
    monkeypatch.setattr(engine, "_posix_lockdown", lambda r: None)
    monkeypatch.setattr(engine, "windows_lockdown", lambda r: None)
    monkeypatch.delenv("WHATSRUNNING_WHEEL", raising=False)
    problems = {"list": []}
    monkeypatch.setattr(engine, "verify", lambda r=None: list(problems["list"]))
    cmds = []

    def fake_run(cmd, timeout=600, env=None):
        cmds.append(cmd)
        assert not any(k.startswith(("PIP_", "PYTHON")) for k in (env or {}))
        if cmd[1:3] == ["-m", "venv"]:
            py = engine.venv_python(root)
            py.parent.mkdir(parents=True)
            py.write_text("")
        return 0, "", ""

    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")
    py = engine.ensure_engine(log=lambda m: None, run=fake_run)
    assert py == engine.venv_python(root)
    assert [c[1:3] for c in cmds] == [["-m", "venv"], ["-m", "pip"], ["-m", "pip"]]
    assert all("--isolated" in c for c in cmds[1:])
    assert cmds[2][-1].endswith(".whl")
    assert (root / engine.MARKER).exists()

    cmds.clear()
    engine.ensure_engine(log=lambda m: None, run=fake_run)    # up to date: no reinstall
    assert cmds == []

    problems["list"] = ["/x is writable by every user"]
    with pytest.raises(engine.EngineError, match="writable"):
        engine.ensure_engine(log=lambda m: None, run=fake_run)


def test_ensure_engine_reports_pip_failure(monkeypatch, tmp_path):
    root = tmp_path / "eng"
    monkeypatch.setattr(engine, "engine_root", lambda: root)
    monkeypatch.setattr(engine, "_make_root", lambda r: r.mkdir(exist_ok=True))
    monkeypatch.setattr(engine, "verify", lambda r=None: [])
    with pytest.raises(engine.EngineError, match="could not create"):
        engine.ensure_engine(log=lambda m: None, run=lambda cmd, env=None: (1, "", "boom"))


@posix_only
def test_engine_root_skips_unsafe_location(monkeypatch):
    calls = []

    def fake_problems(paths_, must_exist=True, **kw):
        calls.append(str(paths_[0]))
        return ["/usr/local/lib is owned by uid 501"] if "usr/local" in str(paths_[0]) else []
    monkeypatch.setattr(engine, "posix_problems", fake_problems)
    assert "usr/local" not in str(engine.engine_root())


# == L10: ask ================================================================
def test_ask_preview_lists_everything_sent():
    from whatsrunning import ask
    ctx = {"timezone": "PST", "network": "Home 1",
           "devices": [{"name": "tv", "group": "Kids"}], "alerts": [], "new_devices": []}
    body = ask.build_request("q", ctx)
    text = ask.preview(body, ctx)
    for word in ("Home 1", "--include-network-name", "timezone (PST)", "Kids",
                 "device groups", "never sent"):
        assert word in text, word
    assert body == ask.build_request("q", ctx)               # request format unchanged


# == L7: npm launcher signal handling ========================================
NODE = shutil.which("node")
LAUNCHER = Path(__file__).resolve().parents[1] / "npm" / "bin" / "whatsrunning.js"


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_launcher_signal_policy():
    out = subprocess.run([NODE, "-e", (
        f"const m=require({json.dumps(str(LAUNCHER))});"
        "console.log(JSON.stringify([m.forwardedSignals('win32',true),"
        "m.forwardedSignals('linux',true),m.forwardedSignals('linux',false)]))")],
        capture_output=True, text=True, check=True).stdout
    win, tty, notty = json.loads(out)
    assert win == []                                   # console group already gets them
    assert tty == ["SIGTERM"]                          # terminal sends INT/HUP to the group
    assert set(notty) == {"SIGINT", "SIGTERM", "SIGHUP"}


@pytest.mark.skipif(not NODE or not POSIX, reason="needs node on POSIX")
def test_launcher_forwards_sigterm_and_waits(tmp_path):
    fake = tmp_path / "fakepy.sh"
    marker = tmp_path / "got"
    fake.write_text("#!/bin/sh\n"
                    f"trap 'echo TERM >> {marker}; sleep 0.5; echo done >> {marker}; exit 7' TERM\n"
                    "echo ready\n"
                    "while :; do sleep 0.1; done\n")
    fake.chmod(0o755)
    script = (f"require({json.dumps(str(LAUNCHER))}).runEngine("
              f"{json.dumps(str(fake))}, [], null)")
    p = subprocess.Popen([NODE, "-e", script], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    # "ready" comes from the child, which can print before the launcher has
    # registered its signal handlers on a slow CI machine. Give it a moment.
    time.sleep(1.0)
    p.terminate()                                       # SIGTERM to the launcher only
    assert p.wait(timeout=10) == 7                      # child's exit code, after it finished
    assert marker.read_text().split() == ["TERM", "done"]


@posix_only
def test_verify_checks_base_python_without_running_it(monkeypatch, tmp_path):
    root = tmp_path / "eng"
    subprocess.run([engine.base_python(), "-m", "venv", "--without-pip",
                    str(engine.venv_dir(root))], check=True)
    exe, prefix, trees = engine.venv_base(root)
    assert exe == Path(os.path.realpath(engine.base_python()))
    assert Path(os.path.realpath(sys.base_prefix)) == Path(os.path.realpath(prefix))
    assert any(t.name.startswith("python3") and (t / "os.py").exists() for t in trees)
    seen = []
    monkeypatch.setattr(engine, "posix_problems",
                        lambda paths_, trees=(), **kw: seen.append((list(paths_), list(trees)))
                        or [])
    monkeypatch.setattr(engine.subprocess, "run", lambda *a, **k: pytest.fail("executed"))
    assert engine.verify(root) == []
    (chain, t1), (_, t2) = seen
    assert engine.venv_python(root) in chain and exe in chain
    assert t1 == [root] and t2 == trees
