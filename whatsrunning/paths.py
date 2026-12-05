"""Where whatsrunning keeps its files, and keeping them owned by you.

Capture needs root, so `spoof` runs under sudo. Left alone, that would create
~/.whatsrunning (or root's home) owned by root, and later non-root commands
(`ui`, `report`, `geoip-update`) would fail to write there. So when running
under sudo we resolve the *invoking* user's home and hand ownership of
everything we write back to them.
"""

from __future__ import annotations

import os
from pathlib import Path

from . import platform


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

    Windows: %LOCALAPPDATA%\\whatsrunning (per-user app data, no dotfile in the
    home root). macOS/Linux: ~/.whatsrunning, as before.
    """
    if _is_windows():
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "whatsrunning"
        return user_home() / "AppData" / "Local" / "whatsrunning"
    return user_home() / ".whatsrunning"


def give_back(path: Path | None = None) -> None:
    """If running under sudo, chown the data dir (and its files) to the real user."""
    ids = _sudo_ids()
    if ids is None:
        return
    root = path or data_dir()
    if not root.exists():
        return
    targets = [root] + (list(root.rglob("*")) if root.is_dir() else [])
    for p in targets:
        try:
            os.chown(p, *ids)
        except OSError:
            pass
