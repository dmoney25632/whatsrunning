"""Windows implementation of the platform interface — not done yet.

Every function except is_admin() raises NotImplementedError. Capture on
Windows will need Npcap; forwarding is the IPEnableRouter registry value /
`Set-NetIPInterface -Forwarding`.
"""

from __future__ import annotations

from .common import NetworkInfo

_TODO = "Windows support coming"


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def admin_hint() -> str:
    raise NotImplementedError(_TODO)


def detect_network() -> NetworkInfo | None:
    raise NotImplementedError(_TODO)


def get_forwarding() -> str | None:
    raise NotImplementedError(_TODO)


def set_forwarding(value: str) -> bool:
    raise NotImplementedError(_TODO)


def get_redirects() -> str | None:
    raise NotImplementedError(_TODO)


def set_redirects(value: str) -> bool:
    raise NotImplementedError(_TODO)


def notify(title: str, body: str) -> None:
    raise NotImplementedError(_TODO)
