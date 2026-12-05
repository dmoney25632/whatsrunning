"""Your own notes on devices — name, group, trusted — shared by the
`devices` command and the dashboard's POST /api/device.

A device is referred to by its MAC, its stored key ("ip:<addr>" for one
whose MAC was never learned) or its current IP. Labels and groups are
sanitized like names from the network (no control characters or markup,
at most 64 characters), since they are shown in the terminal and browser.
"""

from __future__ import annotations

from .analyzers.passive import clean_label

MAX_LABEL = 64


class DeviceError(ValueError):
    """A request that can't be applied (unknown device, bad value)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def clean_user_text(value, field: str = "label") -> str:
    """'' clears; anything else must still say something once sanitized."""
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        raise DeviceError(f"{field} must be a string")
    text = clean_label(value, MAX_LABEL)
    if not text:
        raise DeviceError(f"{field} has no printable characters")
    return text


def resolve(store, network_id: str | None, ref: str) -> tuple:
    """(network id, device key) or DeviceError(404)."""
    nid = network_id or store.latest_network_id()
    key = store.find_device(nid, ref) if nid else None
    if not key:
        raise DeviceError(f"no device {ref!r} on this network "
                          "(see `whatsrunning devices`)", status=404)
    return nid, key


def update(store, network_id: str | None, ref: str, label=None, group=None,
           trusted=None, stats=None) -> dict:
    """Apply the owner's notes (None = leave unchanged). Also updates a live
    session's LiveStats when given. Returns the device's notes after."""
    nid, key = resolve(store, network_id, ref)
    label = None if label is None else clean_user_text(label, "label")
    group = None if group is None else clean_user_text(group, "group")
    if trusted is not None and not isinstance(trusted, bool):
        raise DeviceError("trusted must be true or false")
    store.set_device_label(nid, key, label=label, grp=group, trusted=trusted)
    if stats is not None and not key.startswith("ip:"):
        stats.set_label(key, label=label, grp=group, trusted=trusted)
    notes = store.device_labels(nid).get(key, {"user_label": "", "group": "", "trusted": None})
    return {"id": key, "network_id": nid, **notes}


def listing(store, network_id: str | None = None) -> list:
    """Every device of a network with its name and identity, newest first."""
    snap = store.to_snapshot(network_id)
    rows = []
    for k, meta in snap["devices"].items():
        rows.append({
            "id": meta.get("id") or k, "name": meta.get("name", ""),
            "kind": meta.get("kind", ""), "os": meta.get("os", ""),
            "model": meta.get("model", ""), "vendor": meta.get("vendor", ""),
            "mac": meta.get("mac", ""), "ip": meta.get("ip", ""),
            "last_seen": snap["last_seen"].get(k), "group": meta.get("group", ""),
            "trusted": meta.get("trusted"),
            "confidence": meta.get("identity_confidence", 0.0),
        })
    rows.sort(key=lambda r: -(r["last_seen"] or 0))
    return rows


def api_device_post(ctx, body: dict) -> tuple:
    """POST /api/device {"id": MAC|key|IP, "label"?, "group"?, "trusted"?,
    "network"?} -> (status, JSON). Writes through a fresh Store."""
    if not isinstance(body, dict):
        return 400, {"error": "expected a JSON object"}
    ref = body.get("id") or body.get("mac") or body.get("ip")
    if not isinstance(ref, str) or not ref.strip():
        return 400, {"error": "id is required"}
    if not any(f in body for f in ("label", "group", "trusted")):
        return 400, {"error": "nothing to change (label, group or trusted)"}
    try:
        with ctx.open_store() as store:
            network = body.get("network") if isinstance(body.get("network"), str) else None
            nid = network or ctx.network_id or store.latest_network_id()
            stats = ctx.stats if (ctx.live and nid == ctx.network_id) else None
            out = update(store, nid, ref, label=body.get("label"), group=body.get("group"),
                         trusted=body.get("trusted"), stats=stats)
    except DeviceError as e:
        return e.status, {"error": str(e)}
    return 200, {"ok": True, "device": out}
