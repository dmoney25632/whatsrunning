"""The root-owned engine that scheduled runs execute.

A scheduled run executes as root (launchd / systemd / cron) or SYSTEM (Task
Scheduler). If that job ran the Python the user happens to use — an npm
launcher venv under ~/.cache, a pipx or project venv — anything running as
the user could edit that code and have it run as root at the next scheduled
time. So `schedule add` installs a private copy of whatsrunning that only
root/Administrators can modify, and scheduled jobs run *that*:

  macOS / Linux  /usr/local/lib/whatsrunning/venv  (owner root, mode 755, no
                 group/world-writable file anywhere in the tree). If
                 /usr/local/lib is itself writable by a non-root user (e.g. an
                 old Homebrew setup), /Library/Application Support/whatsrunning
                 (macOS) or /opt/whatsrunning (Linux) is used instead.
  Windows        %ProgramData%\\whatsrunning\\venv, owner Administrators, ACL
                 limited to Administrators + SYSTEM (full) and Users (read).

The package is installed from the code that is running right now (a wheel is
built from the installed package files, or the npm launcher's bundled wheel is
reused when $WHATSRUNNING_WHEEL points at it). Its dependencies come from PyPI,
with pip in isolated mode (no user config or cache).

Before a job is written, `verify()` checks the interpreter, the Python it is
based on (executable, standard library) and the whole engine tree, and refuses
if anything a non-admin user could modify is in the chain.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MARKER = ".installed"
_FALLBACK_REQUIRES = ["scapy>=2.5", "cryptography>=3.4"]

# Windows SIDs allowed to hold write access to the engine and its Python.
_WIN_TRUSTED = {
    "S-1-5-18",                       # SYSTEM
    "S-1-5-32-544",                   # BUILTIN\Administrators
    "S-1-3-0",                        # CREATOR OWNER (inherit-only; owner is admin)
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
}
# FileSystemRights bits that allow changing a file/dir or its ACL/owner.
_WIN_WRITE_BITS = (0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000
                   | 0x10000000 | 0x40000000)


class EngineError(Exception):
    """The system engine can't be installed or isn't safe; message is user-facing."""


def _is_windows() -> bool:
    return os.name == "nt"


# -- locations ----------------------------------------------------------------
def _posix_candidates() -> list[Path]:
    first = Path("/usr/local/lib/whatsrunning")
    if sys.platform == "darwin":
        return [first, Path("/Library/Application Support/whatsrunning")]
    return [first, Path("/opt/whatsrunning")]


def engine_root() -> Path:
    if _is_windows():
        base = os.environ.get("ProgramData") or r"C:\ProgramData"
        return Path(base) / "whatsrunning"
    cands = _posix_candidates()
    for c in cands:
        if not posix_problems([c], must_exist=False):
            return c
    return cands[0]


def venv_dir(root: Path | None = None) -> Path:
    return (root or engine_root()) / "venv"


def venv_python(root: Path | None = None) -> Path:
    v = venv_dir(root)
    return v / "Scripts" / "python.exe" if _is_windows() else v / "bin" / "python"


def installed() -> bool:
    return venv_python().exists()


def base_python() -> str:
    """The real interpreter behind the running one (not a user venv's link)."""
    if _is_windows():
        exe = getattr(sys, "_base_executable", "") or sys.executable
        if sys.prefix != sys.base_prefix and Path(exe).parent == Path(sys.executable).parent:
            exe = str(Path(sys.base_prefix) / "python.exe")
        return exe
    real = os.path.realpath(sys.executable)
    if sys.prefix != sys.base_prefix and real.startswith(os.path.realpath(sys.prefix) + os.sep):
        # a --copies venv: find the base interpreter by version
        ver = f"python{sys.version_info[0]}.{sys.version_info[1]}"
        for name in (ver, f"python{sys.version_info[0]}"):
            cand = Path(sys.base_prefix) / "bin" / name
            if cand.exists():
                return os.path.realpath(cand)
    return real


def venv_base(root: Path | None = None) -> tuple[Path, Path, list[Path]]:
    """(base interpreter, base prefix, stdlib dirs) behind the engine's venv.

    Read from pyvenv.cfg and the venv's interpreter link without running
    anything, so it can be checked before the engine is ever executed.
    """
    vdir = venv_dir(root)
    cfg = {}
    for line in (vdir / "pyvenv.cfg").read_text().splitlines():
        k, eq, v = line.partition("=")
        if eq:
            cfg[k.strip().lower()] = v.strip()
    ver = cfg.get("version") or cfg.get("version_info") or ""
    mm = ".".join(ver.split(".")[:2])
    if not cfg.get("home") or not mm:
        raise ValueError(f"{vdir / 'pyvenv.cfg'} has no home/version")
    if _is_windows():
        prefix = Path(cfg["home"])
        exe = prefix / "python.exe"
        trees = [p for p in (prefix / "Lib", prefix / "DLLs") if p.exists()]
        return exe, prefix, trees
    exe = Path(os.path.realpath(venv_python(root)))
    if exe.parent == venv_python(root).parent:          # a --copies venv
        exe = Path(os.path.realpath(Path(cfg["home"]) / f"python{mm}"))
    prefix = exe.parent.parent
    trees = [p for p in (prefix / "lib" / f"python{mm}",) if p.exists()]
    return exe, prefix, trees


# -- POSIX permission checks ---------------------------------------------------
def _mode_problem(p: Path, st: os.stat_result, trusted_uids) -> str | None:
    if st.st_uid not in trusted_uids:
        return f"{p} is owned by uid {st.st_uid}, not root"
    if stat.S_ISLNK(st.st_mode):
        return None         # link perms are meaningless; its dir + target are checked
    sticky_dir = stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX
    if st.st_mode & stat.S_IWOTH and not sticky_dir:
        return f"{p} is writable by every user"
    if st.st_mode & stat.S_IWGRP and st.st_gid != 0 and not sticky_dir:
        return f"{p} is writable by group {st.st_gid}"
    return None


def posix_problems(paths, trees=(), trusted_uids=(0,), must_exist: bool = True,
                   lstat=os.lstat, prune=()) -> list[str]:
    """Everything in the chain a non-root user could modify, as messages.

    For each path: the path itself, every ancestor directory, and — for any
    symlink met — the target's chain too. For each tree: every file and
    directory below it (symlinks are not descended; their targets are checked).
    Owner must be in `trusted_uids`; nothing group-writable (unless group 0) or
    world-writable (sticky directories like /tmp excepted). Directories named
    in `prune` are not descended into (e.g. the base Python's site-packages,
    which the engine's venv doesn't use).
    """
    problems: list[str] = []
    seen: set = set()

    def check_chain(p: Path, depth: int = 0) -> None:
        p = Path(os.path.abspath(p))
        parts = [p] + list(p.parents)
        for q in reversed(parts):           # / first, then down to p
            key = str(q)
            if key in seen:
                continue
            seen.add(key)
            try:
                st = lstat(q)
            except FileNotFoundError:
                if must_exist:
                    problems.append(f"{q} does not exist")
                return
            except OSError as e:
                problems.append(f"{q}: {e}")
                return
            msg = _mode_problem(q, st, trusted_uids)
            if msg:
                problems.append(msg)
            if stat.S_ISLNK(st.st_mode) and depth < 20:
                try:
                    target = os.readlink(q)
                except OSError:
                    continue
                check_chain(Path(q.parent, target), depth + 1)

    for p in paths:
        check_chain(Path(p))
    for tree in trees:
        tree = Path(tree)
        check_chain(tree)
        for dirpath, dirnames, filenames in os.walk(tree, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in prune]
            for name in dirnames + filenames:
                q = Path(dirpath) / name
                if str(q) in seen:
                    continue
                seen.add(str(q))
                try:
                    st = lstat(q)
                except OSError:
                    continue
                msg = _mode_problem(q, st, trusted_uids)
                if msg:
                    problems.append(msg)
                if stat.S_ISLNK(st.st_mode):
                    check_chain(Path(os.path.realpath(q)))
    return problems


# -- Windows ACL checks -----------------------------------------------------------
_PS_ACL = r"""
$ErrorActionPreference = 'Stop'
$sidT = [System.Security.Principal.SecurityIdentifier]
$out = @()
foreach ($p in @(%s)) {
  $a = Get-Acl -LiteralPath $p
  $rules = @()
  foreach ($r in $a.GetAccessRules($true, $true, $sidT)) {
    $rules += @{ sid = $r.IdentityReference.Value; type = [string]$r.AccessControlType;
                 rights = [int64]$r.FileSystemRights }
  }
  $out += @{ path = $p; owner = $a.GetOwner($sidT).Value; rules = $rules }
}
ConvertTo-Json -Depth 5 -InputObject @($out)
"""


def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _run(cmd: list, timeout: float = 600, env=None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def windows_acls(paths) -> list[dict]:
    script = _PS_ACL % ", ".join(_ps_quote(p) for p in paths)
    code, out, err = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          timeout=120)
    if code != 0:
        raise EngineError(f"could not read file permissions: {err.strip() or out.strip()}")
    data = json.loads(out or "[]")
    return data if isinstance(data, list) else [data]


def windows_problems(paths, acls=None) -> list[str]:
    """Anything in `paths` that a non-admin could modify (owner or an Allow ACE)."""
    acls = acls if acls is not None else windows_acls(paths)
    problems = []
    for entry in acls:
        p = entry.get("path")
        if entry.get("owner") not in _WIN_TRUSTED:
            problems.append(f"{p} is owned by {entry.get('owner')}, not Administrators/SYSTEM")
        for r in entry.get("rules") or []:
            if (r.get("type") == "Allow" and r.get("sid") not in _WIN_TRUSTED
                    and int(r.get("rights") or 0) & _WIN_WRITE_BITS):
                problems.append(f"{p} is writable by {r.get('sid')}")
    return problems


def windows_lockdown(root: Path) -> None:
    """Owner Administrators; only Administrators/SYSTEM may write; Users may read."""
    steps = [
        ["icacls", str(root), "/reset", "/T", "/C", "/Q"],
        ["icacls", str(root), "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"],
        ["icacls", str(root), "/inheritance:r", "/grant:r",
         "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX",
         "/T", "/C", "/Q"],
    ]
    for cmd in steps:
        code, out, err = _run(cmd, timeout=300)
        if code != 0:
            raise EngineError(f"`{' '.join(cmd[:3])} ...` failed: {err.strip() or out.strip()}")


# -- verify -----------------------------------------------------------------------
def verify(root: Path | None = None) -> list[str]:
    """Problems that make the engine at `root` unsafe to run as root ([] = safe).

    Checks the engine tree, its interpreter link, the base interpreter it
    points to (and every ancestor directory of each), the base prefix's
    top-level files (e.g. the macOS framework library) and the standard
    library — without executing any of it.
    """
    root = root or engine_root()
    py = venv_python(root)
    if not py.exists():
        return [f"{py} does not exist"]
    try:
        exe, prefix, trees = venv_base(root)
    except (OSError, ValueError) as e:
        return [f"can't tell which Python the engine uses: {e}"]
    if _is_windows():
        check = [root, venv_dir(root), py, venv_dir(root) / "Lib" / "site-packages",
                 prefix, exe] + trees
        return windows_problems([str(p) for p in check])
    chain = [py, exe]
    try:
        chain += [p for p in prefix.iterdir() if not p.is_dir()]
    except OSError:
        pass
    return (posix_problems(chain, trees=[root])
            + posix_problems([], trees=trees, prune=("site-packages", "dist-packages")))


SAFE_PYTHON_HINT = (
    "Scheduled runs need a Python that only root/Administrators can modify. "
    "Pick one with --python, e.g. `sudo whatsrunning schedule add --python /usr/bin/python3 ...` "
    "(macOS: the Command Line Tools python; Windows: python.org installed \"for all users\")."
)


# -- build the wheel from the running package --------------------------------------
def _record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def _metadata() -> tuple[str, str, str]:
    """(version, METADATA text, entry_points text) of the running package."""
    from . import __version__ as fallback_version
    try:
        from importlib.metadata import PackageNotFoundError, distribution
        try:
            dist = distribution("whatsrunning")
            meta = dist.read_text("METADATA") or ""
            eps = dist.read_text("entry_points.txt") or ""
            if meta:
                return dist.version, meta, eps
        except PackageNotFoundError:
            pass
    except ImportError:  # pragma: no cover
        pass
    meta = ("Metadata-Version: 2.1\nName: whatsrunning\n"
            f"Version: {fallback_version}\nRequires-Python: >=3.9\n"
            + "".join(f"Requires-Dist: {r}\n" for r in _FALLBACK_REQUIRES))
    eps = "[console_scripts]\nwhatsrunning = whatsrunning.cli:main\n"
    return fallback_version, meta, eps


def build_wheel(out_dir: Path, package_dir: Path | None = None) -> Path:
    """Build a pure-Python wheel of the running whatsrunning package into out_dir."""
    pkg = Path(package_dir or Path(__file__).resolve().parent)
    version, meta, eps = _metadata()
    dist_info = f"whatsrunning-{version}.dist-info"
    files: list[tuple[str, bytes]] = []
    for path in sorted(pkg.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(pkg)
        if "__pycache__" in rel.parts or path.suffix in (".pyc", ".pyo"):
            continue
        files.append(("whatsrunning/" + rel.as_posix(), path.read_bytes()))
    wheel_meta = ("Wheel-Version: 1.0\nGenerator: whatsrunning-engine\n"
                  "Root-Is-Purelib: true\nTag: py3-none-any\n")
    files += [(f"{dist_info}/METADATA", meta.encode()),
              (f"{dist_info}/WHEEL", wheel_meta.encode())]
    if eps:
        files.append((f"{dist_info}/entry_points.txt", eps.encode()))
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    for name, data in files:
        w.writerow([name, _record_hash(data), len(data)])
    w.writerow([f"{dist_info}/RECORD", "", ""])
    files.append((f"{dist_info}/RECORD", buf.getvalue().encode()))
    out = Path(out_dir) / f"whatsrunning-{version}-py3-none-any.whl"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            z.writestr(name, data)
    return out


def _file_digest(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _content_digest(wheel: Path) -> str:
    """Digest of a wheel's file contents (independent of zip timestamps)."""
    h = hashlib.sha256()
    with zipfile.ZipFile(wheel) as z:
        for name in sorted(z.namelist()):
            if name.endswith("/RECORD"):
                continue
            h.update(name.encode() + b"\0" + hashlib.sha256(z.read(name)).digest())
    return h.hexdigest()


# -- install ------------------------------------------------------------------------
def _clean_env() -> dict:
    """Environment for pip/venv as root: no PYTHON*/PIP_* knobs from the user."""
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("PYTHON", "PIP_", "VIRTUAL_ENV"))}


def _posix_lockdown(root: Path) -> None:
    """root:0 owner, no group/world write anywhere in the tree (links untouched)."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [""] + dirnames + filenames:
            p = Path(dirpath) / name if name else Path(dirpath)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                os.lchown(p, 0, 0)
                continue
            os.lchown(p, 0, 0)
            os.chmod(p, stat.S_IMODE(st.st_mode) & ~0o022)


def _make_root(root: Path) -> None:
    if _is_windows():
        # Users may create folders in %ProgramData%: refuse a planted junction.
        if os.path.lexists(root):
            st = os.lstat(root)
            if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                raise EngineError(f"{root} is a link/junction, not a folder. Delete it from "
                                  "an Administrator prompt and retry.")
        if root.exists() and not (root / MARKER).exists() and any(root.iterdir()):
            problems = windows_problems([str(root)])
            if problems:
                raise EngineError(f"{root} already exists and isn't locked down "
                                  f"({problems[0]}). Delete it from an Administrator prompt "
                                  "and retry.")
        root.mkdir(parents=True, exist_ok=True)
        windows_lockdown(root)
        return
    problems = posix_problems([root.parent], must_exist=False)
    if problems:
        raise EngineError(f"can't install the system engine under {root.parent}: "
                          f"{problems[0]}.")
    missing = []
    cur = root.parent
    while not os.path.lexists(cur):
        missing.append(cur)
        cur = cur.parent
    for d in reversed(missing):           # e.g. /usr/local/lib on a fresh Mac
        os.mkdir(d, 0o755)
        os.chown(d, 0, 0)
        os.chmod(d, 0o755)
    if os.path.lexists(root):
        st = os.lstat(root)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
            raise EngineError(f"{root} exists but isn't a root-owned directory. "
                              "Remove it (sudo rm -rf) and retry.")
    else:
        os.mkdir(root, 0o755)
    os.chown(root, 0, 0)
    os.chmod(root, 0o755)


def ensure_engine(log=print, run=None, python: str | None = None) -> Path:
    """Install or update the root-owned engine; verify it. Returns its python.

    `python` is the interpreter to build the engine's venv from (default: the
    one behind the running whatsrunning). Raises EngineError (with a
    user-facing message) if it can't be installed or if anything in the chain
    is writable by a non-admin user.
    """
    run = run or _run
    base = python or base_python()
    root = engine_root()
    _make_root(root)
    old_umask = os.umask(0o022)
    work = Path(tempfile.mkdtemp(prefix=".build-", dir=str(root)))
    try:
        given = os.environ.get("WHATSRUNNING_WHEEL", "")
        if given and Path(given).is_file() and given.endswith(".whl"):
            wheel = work / Path(given).name
            shutil.copyfile(given, wheel)
        else:
            wheel = build_wheel(work)
        want = _content_digest(wheel)
        marker = root / MARKER
        py = venv_python(root)
        current = marker.read_text().strip() if marker.exists() else ""
        same_base = True
        if python and py.exists():
            try:
                same_base = (os.path.realpath(venv_base(root)[0])
                             == os.path.realpath(python))
            except (OSError, ValueError):
                same_base = False
        if current == want and py.exists() and same_base:
            problems = verify(root)
            if not problems:
                return py
            log("  The system engine's permissions changed; reinstalling it.")
        log(f"  Installing the root-owned engine for scheduled runs into {venv_dir(root)} ...")
        env = _clean_env()
        vdir = venv_dir(root)
        if marker.exists():
            marker.unlink()          # only rewritten once the new engine verifies
        if vdir.exists():
            shutil.rmtree(vdir)
        for cmd, what in (
                ([base, "-m", "venv", str(vdir)], "create the engine's venv"),
                ([str(py), "-m", "pip", "--isolated", "install", "--no-cache-dir", "-q",
                  "--upgrade", "pip"], "upgrade pip in the engine"),
                ([str(py), "-m", "pip", "--isolated", "install", "--no-cache-dir", "-q",
                  str(wheel)], "install whatsrunning into the engine (needs internet)")):
            code, out, err = run(cmd, env=env)
            if code != 0:
                raise EngineError(f"could not {what}: {(err or out).strip()[-500:]}")
        if _is_windows():
            windows_lockdown(root)
        else:
            shutil.rmtree(work, ignore_errors=True)
            _posix_lockdown(root)
        problems = verify(root)
        if problems:
            raise EngineError("the system engine isn't safe to run as root: "
                              + "; ".join(problems[:5])
                              + (" ..." if len(problems) > 5 else "") + ".\n  "
                              + SAFE_PYTHON_HINT)
        marker.write_text(want + "\n")
        if not _is_windows():
            os.chmod(marker, 0o644)
        return py
    finally:
        os.umask(old_umask)
        shutil.rmtree(work, ignore_errors=True)


def remove_engine() -> bool:
    root = engine_root()
    if not root.exists():
        return False
    shutil.rmtree(root)
    return True
