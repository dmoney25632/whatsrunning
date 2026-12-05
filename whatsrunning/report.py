"""Plain-text summaries of what was captured, read back from SQLite."""

from __future__ import annotations

from .store import Store
from . import vendors


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def summary(store: Store) -> str:
    db = store.db
    lines: list[str] = []

    devices = db.execute(
        "SELECT ip, mac, vendor FROM devices ORDER BY ip"
    ).fetchall()
    # Also include any client IPs seen in flows even if not in the device table.
    flow_ips = {r[0] for r in db.execute("SELECT DISTINCT client_ip FROM flows")}
    known_ips = {d[0] for d in devices}
    for ip in sorted(flow_ips - known_ips):
        devices.append((ip, "", ""))

    if not devices:
        return "No traffic captured yet."

    lines.append("=" * 64)
    lines.append("whatsrunning — per-device summary")
    lines.append("=" * 64)

    for ip, mac, vendor in devices:
        label = vendor or vendors.lookup(mac) or "unknown device"
        up, down = db.execute(
            "SELECT COALESCE(SUM(bytes_up),0), COALESCE(SUM(bytes_down),0) "
            "FROM flows WHERE client_ip=?", (ip,)
        ).fetchone()
        lines.append("")
        lines.append(f"{ip}  [{label}]  {mac}")
        lines.append(f"    traffic: {_human(up)} up / {_human(down)} down")

        tops = db.execute(
            "SELECT server_name, COUNT(*) c FROM sni WHERE client_ip=? "
            "GROUP BY server_name ORDER BY c DESC LIMIT 8", (ip,)
        ).fetchall()
        if tops:
            lines.append("    top sites (from TLS SNI):")
            for name, c in tops:
                lines.append(f"        {c:>4}x  {name}")

        dns_names = db.execute(
            "SELECT qname, COUNT(*) c FROM dns WHERE client_ip=? "
            "GROUP BY qname ORDER BY c DESC LIMIT 8", (ip,)
        ).fetchall()
        if dns_names:
            lines.append("    top DNS lookups:")
            for name, c in dns_names:
                lines.append(f"        {c:>4}x  {name}")

    lines.append("")
    lines.append("=" * 64)
    lines.append("Note: contents stay encrypted. These are names and volumes only.")
    return "\n".join(lines)
