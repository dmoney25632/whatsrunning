"""Network detection — a thin re-export of the platform layer.

New code should call `whatsrunning.platform.detect_network()` directly.
"""

from __future__ import annotations

from . import platform as _platform
from .platform import NetworkInfo, looks_like_hotspot  # noqa: F401


def detect() -> NetworkInfo | None:
    """Figure out the network this machine is on. Returns None if offline."""
    return _platform.detect_network()
