"""Where whatsrunning keeps its files, and keeping them owned by you.

Capture needs root, so `spoof` runs under sudo. Left alone, that would create
~/.whatsrunning (or root's home) owned by root, and later non-root commands
(`ui`, `report`, `geoip-update`) would fail to write there. So when running
under sudo we resolve the *invoking* user's home and hand ownership of
everything we write back to them.

Writing as root into a directory the user controls is dangerous: the user (or
anything running as the user) could plant a symlink or hard link there and
have root write to, or chown, a file elsewhere. So when elevated:

  * `check_data_dir()` (run by the CLI before any command) insists the data
    directory is a real directory owned by the invoking user — creating it
    with that owner if missing — and that the files root will open there
    (the database and its journals) are plain, singly-linked files;
  * `give_back()` walks with directory file descriptors, never follows or
    descends into symlinks, chowns by fd (or lchown) and skips hard-linked
    files and files owned by anyone else;
  * files root creates go through `open_private()` / `atomic_write()`, which
    use O_NOFOLLOW, O_EXCL temp names and fstat checks, then fchown the open
    file descriptor.

`WHATSRUNNING_HOME` overrides the data directory (scheduled jobs set it, via
the global `--data-dir` option, to the data directory of the user who
scheduled them).
"""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from pathlib import Path

from . import platform

ENV_HOME = "WHATSRUNNING_HOME"

# Files root opens by name in the data dir (sqlite creates the journals).
_ROOT_OPENED = ("data.db", "data.db-journal", "data.db-wal", "data.db-shm")

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class UnsafePathError(OSError):
    """A path root was about to write through is not safe to use."""


def _is_windows() -> bool:
    return os.name == "nt"


def _sudo_ids() -> tuple[int, int] | None:
    """(uid, gid) of the user who ran sudo, or None if not running via sudo."""
    if _is_windows() or not platform.is_admin():   # no sudo/chown on Windows
        return None
    try:
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        return None
    return (uid, gid) if uid != 0 else None


def elevated() -> bool:
    """Running as root/Administrator (so writes need the extra care)."""
    try:
        return bool(platform.is_admin())
    except Exception:  # noqa: BLE001
        return False


def user_home() -> Path:
    ids = _sudo_ids()
    if ids is not None:
        try:
            import pwd
            return Path(pwd.getpwuid(ids[0]).pw_dir)
        except (ImportError, KeyError):
            pass
    return Path.home()


def data_dir() -> Path:
    """Where whatsrunning keeps its files.

    $WHATSRUNNING_HOME if set (scheduled jobs use it). Otherwise Windows:
    %LOCALAPPDATA%\\whatsrunning (per-user app data, no dotfile in the home
    root); macOS/Linux: ~/.whatsrunning, as before.
    """
    override = os.environ.get(ENV_HOME, "").strip()
    if override:
        return Path(os.path.abspath(os.path.expanduser(override)))
    if _is_windows():
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "whatsrunning"
        return user_home() / "AppData" / "Local" / "whatsrunning"
    return user_home() / ".whatsrunning"


# -- checks ---------------------------------------------------------------
def _is_link(st: os.stat_result) -> bool:
    """A symlink, or (Windows) any reparse point such as a junction."""
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE)


def _check_existing_file(p: Path, st: os.stat_result, ids) -> str | None:
    if _is_link(st):
        return f"{p} is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return f"{p} is not a regular file"
    if st.st_nlink > 1:
        return f"{p} has other hard links"
    if ids is not None and st.st_uid not in (0, ids[0]):
        return f"{p} is owned by another user (uid {st.st_uid})"
    return None


def check_data_dir(path: Path | None = None) -> Path:
    """Make sure the data dir is safe for an elevated process to write into.

    Does nothing unless elevated. Under sudo (POSIX): the directory must be a
    real directory (not a symlink) owned by the invoking user — it is created
    with that owner if missing; a root-owned one (left by an older version) is
    handed back — and not writable by others. The database files root opens by
    name must be plain files with a single link. On Windows (Administrator):
    no junctions/symlinks. Raises UnsafePathError with a clear message.
    """
    p = Path(path) if path is not None else data_dir()
    if not elevated():
        return p
    ids = _sudo_ids()
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        _make_dirs(p, ids)
        st = os.lstat(p)
    if _is_link(st):
        raise UnsafePathError(
            f"the data directory {p} is a symlink. whatsrunning won't write through it as "
            f"root. Move it aside (or point --data-dir at a real directory) and retry.")
    if not stat.S_ISDIR(st.st_mode):
        raise UnsafePathError(f"the data directory {p} is not a directory.")
    if ids is not None:
        if st.st_uid not in (0, ids[0]):
            raise UnsafePathError(
                f"the data directory {p} belongs to another user (uid {st.st_uid}), "
                "not to you. Refusing to write there as root.")
        if st.st_mode & stat.S_IWOTH and not st.st_mode & stat.S_ISVTX:
            raise UnsafePathError(f"the data directory {p} is writable by every user; "
                                  f"run `chmod o-w {p}` and retry.")
        if st.st_uid == 0:          # left root-owned by an older version: hand it back
            _fchown_path(p, ids, directory=True)
    for name in _ROOT_OPENED:
        f = p / name
        try:
            fst = os.lstat(f)
        except FileNotFoundError:
            continue
        problem = _check_existing_file(f, fst, ids)
        if problem:
            raise UnsafePathError(f"{problem}; refusing to open it as root. Move it aside "
                                  "and retry.")
    return p


def _make_dirs(p: Path, ids) -> None:
    """mkdir -p, giving every directory we create to the invoking user."""
    missing = []
    cur = p
    while not os.path.lexists(cur):
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for d in reversed(missing):
        os.mkdir(d, 0o700)
        if ids is not None:
            os.lchown(d, *ids)


def secure_subdir(name: str, base: Path | None = None) -> Path:
    """data_dir()/name, created if missing, refused if it is a symlink.

    Under sudo it is created (or handed back) owned by the invoking user.
    """
    root = Path(base) if base is not None else data_dir()
    ids = _sudo_ids()
    if not root.exists():
        _make_dirs(root, ids)
    d = root / name
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        os.mkdir(d, 0o700)
        if ids is not None:
            os.lchown(d, *ids)
        st = os.lstat(d)
    if _is_link(st) or not stat.S_ISDIR(st.st_mode):
        raise UnsafePathError(f"{d} is not a real directory (symlink?); move it aside and retry.")
    if ids is not None and st.st_uid not in (0, ids[0]):
        raise UnsafePathError(f"{d} is owned by another user (uid {st.st_uid}).")
    return d


# -- writing as root, safely ----------------------------------------------
def _fchown_fd(fd: int, ids) -> None:
    if ids is None:
        return
    try:
        os.fchown(fd, *ids)
    except OSError:
        pass


def _fchown_path(p: Path, ids, directory: bool = False) -> None:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    if directory:
        flags |= _O_DIRECTORY
    try:
        fd = os.open(str(p), flags)
    except OSError:
        return
    try:
        _fchown_fd(fd, ids)
    finally:
        os.close(fd)


def open_private(path, *, append: bool = False, mode: int = 0o600, binary: bool = True,
                 encoding: str = "utf-8", buffering: int = -1):
    """Open `path` for writing without following symlinks; return a file object.

    Creates the file (with `mode`) if missing. An existing path must be a plain
    file with a single link (and, under sudo, owned by you or root) — otherwise
    UnsafePathError and nothing is changed. Truncates only after those checks
    pass (unless `append`). Under sudo the open file descriptor is fchown'd to
    the invoking user.
    """
    p = Path(path)
    ids = _sudo_ids()
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        st = None
    if st is not None:
        problem = _check_existing_file(p, st, ids)
        if problem:
            raise UnsafePathError(f"refusing to write {p}: {problem}")
    flags = os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_CLOEXEC
    if append:
        flags |= os.O_APPEND
    if st is None:
        flags |= os.O_EXCL        # we expect to create it: lose any race loudly
    try:
        fd = os.open(str(p), flags, mode)
    except FileExistsError:
        raise UnsafePathError(f"refusing to write {p}: it appeared while opening") from None
    except OSError as e:
        if _O_NOFOLLOW and e.errno in (errno.ELOOP, errno.EMLINK):   # O_NOFOLLOW hit a link
            raise UnsafePathError(f"refusing to write {p}: it is a symlink") from None
        raise
    try:
        fst = os.fstat(fd)
        problem = _check_existing_file(p, fst, ids)
        if problem:
            raise UnsafePathError(f"refusing to write {p}: {problem}")
        _fchown_fd(fd, ids)
        if not append:
            os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    if binary:
        return os.fdopen(fd, "ab" if append else "wb", buffering=buffering)
    return os.fdopen(fd, "a" if append else "w", buffering=buffering, encoding=encoding)


def atomic_write(dest, data, mode: int = 0o600) -> Path:
    """Write `data` (bytes or str) to `dest` via an unpredictable O_EXCL temp file
    in the same directory, then rename it into place. Under sudo the temp file is
    fchown'd to the invoking user before the rename. A symlink at `dest` is
    replaced, never followed.
    """
    dest = Path(dest)
    tmp = tempfile.NamedTemporaryFile(dir=str(dest.parent), prefix=f".{dest.name}.",
                                      suffix=".tmp", delete=False)
    try:
        with tmp:
            tmp.write(data.encode("utf-8") if isinstance(data, str) else data)
            tmp.flush()
            os.fsync(tmp.fileno())
            if _is_windows():
                os.chmod(tmp.name, mode)
            else:
                os.fchmod(tmp.fileno(), mode)
            _fchown_fd(tmp.fileno(), _sudo_ids())
        os.replace(tmp.name, dest)
    except BaseException:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
        raise
    return dest


def private_tempfile(directory, prefix: str, suffix: str = ".tmp"):
    """(file object, path) of a new O_EXCL temp file in `directory`, owned by you."""
    tmp = tempfile.NamedTemporaryFile(dir=str(directory), prefix=prefix, suffix=suffix,
                                      delete=False)
    _fchown_fd(tmp.fileno(), _sudo_ids())
    return tmp, Path(tmp.name)


def replace_from_stream(dest, stream, max_bytes: int, validate=None, mode: int = 0o644):
    """Download-style replace: copy `stream` (has .read(n)) into an O_EXCL temp
    file next to `dest`, at most `max_bytes` (more -> RuntimeError), run
    `validate(temp_path)` (raise to reject), then rename over `dest`.

    A failed or oversized download, or one that doesn't validate, leaves the
    existing `dest` untouched and removes the temp file. Returns validate's
    result (or None).
    """
    dest = Path(dest)
    tmp, tmp_path = private_tempfile(dest.parent, prefix=f".{dest.name}.", suffix=".part")
    try:
        total = 0
        with tmp:
            while True:
                chunk = stream.read(1 << 16)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise RuntimeError(f"download is larger than {max_bytes // (1024 * 1024)} MB; "
                                       "refusing it")
                tmp.write(chunk)
            tmp.flush()
            os.fsync(tmp.fileno())
        result = validate(tmp_path) if validate is not None else None
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return result


def give_back(path: Path | None = None) -> None:
    """If running under sudo, hand the data dir (or `path`) back to the real user.

    Never follows or descends into symlinks: walks with directory file
    descriptors (os.fwalk), opens each entry with O_NOFOLLOW and fchowns the
    descriptor. Skips symlinks, hard-linked files, non-regular files and
    anything owned by a third user. A `path` that is itself a symlink is left
    alone.
    """
    ids = _sudo_ids()
    if ids is None:
        return
    root = Path(path) if path is not None else data_dir()
    try:
        st = os.lstat(root)
    except OSError:
        return
    if _is_link(st):
        return
    if stat.S_ISREG(st.st_mode):
        _give_back_file(str(root), None, ids)
        return
    if not stat.S_ISDIR(st.st_mode):
        return
    if not hasattr(os, "fwalk"):     # pragma: no cover - every POSIX Python has it
        return
    for _dirpath, _dirs, files, dirfd in os.fwalk(str(root), follow_symlinks=False):
        try:
            dst = os.fstat(dirfd)
            if dst.st_uid in (0, ids[0]):
                os.fchown(dirfd, *ids)
        except OSError:
            pass
        for name in files:
            _give_back_file(name, dirfd, ids)


def _give_back_file(name: str, dirfd, ids) -> None:
    try:
        fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK,
                     dir_fd=dirfd)
    except OSError:
        return          # symlink (ELOOP), vanished, or unreadable: leave it alone
    try:
        st = os.fstat(fd)
        if (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                and st.st_uid in (0, ids[0])):
            os.fchown(fd, *ids)
    except OSError:
        pass
    finally:
        os.close(fd)
