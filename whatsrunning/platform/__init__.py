"""Everything OS-specific lives behind this one interface.

    is_admin() -> bool                  running with packet-capture privileges?
    admin_hint() -> str                 how to re-run elevated
    detect_network() -> NetworkInfo | None
    get_forwarding() -> str | None      current IPv4 forwarding value ("0"/"1")
    set_forwarding(value: str) -> bool  True if the value stuck
    get_redirects() -> str | None       ICMP-redirect sending ("0"/"1")
    set_redirects(value: str) -> bool
    notify(title: str, body: str) -> None   desktop notification, best effort

The implementation is chosen from sys.platform: darwin.py, linux.py (also
used for other POSIX systems), windows.py. Call these through the package
(`from whatsrunning import platform; platform.is_admin()`) so tests can
monkeypatch them. Don't call os.geteuid() anywhere else — Windows lacks it.
"""

from __future__ import annotations

import sys

from .common import NetworkInfo, looks_like_hotspot  # noqa: F401  (re-exported)

if sys.platform == "darwin":
    from . import darwin as impl
elif sys.platform.startswith("win"):
    from . import windows as impl
else:
    from . import linux as impl

NAME = impl.__name__.rsplit(".", 1)[-1]   # "darwin" / "linux" / "windows"


def is_admin() -> bool:
    return impl.is_admin()


def admin_hint() -> str:
    return impl.admin_hint()


def detect_network() -> NetworkInfo | None:
    return impl.detect_network()


def get_forwarding() -> str | None:
    return impl.get_forwarding()


def set_forwarding(value: str) -> bool:
    return impl.set_forwarding(value)


def get_redirects() -> str | None:
    return impl.get_redirects()


def set_redirects(value: str) -> bool:
    return impl.set_redirects(value)


def notify(title: str, body: str) -> None:
    impl.notify(title, body)
