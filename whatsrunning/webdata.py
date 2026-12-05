"""Turn a stats snapshot into the JSON the dashboard consumes.

Shared by the live view (`spoof --ui`) and the stored view (`ui`), so both
render identically. Pure/serializable — easy to test.
"""

from __future__ import annotations

import time
from collections import Counter

from . import identity, knowledge, geo, vendors


def build_payload(snap: dict) -> dict:
    devices = []
    ips = set(snap.get("devices", {})) | set(snap.get("bytes_up", {})) | set(snap.get("bytes_down", {}))
    for ip in ips:
        meta = snap.get("devices", {}).get(ip, {})
        up = snap.get("bytes_up", {}).get(ip, 0)
        down = snap.get("bytes_down", {}).get(ip, 0)
        combined = Counter(snap.get("sni", {}).get(ip, {})) + Counter(snap.get("dns", {}).get(ip, {}))

        cats: Counter = Counter()
        classified: list[tuple[int, str, knowledge.Label]] = []
        for name, c in combined.items():
            lab = knowledge.classify(name)
            cats[lab.category] += c
            classified.append((c, name, lab))

        total = sum(cats.values())
        breakdown = []
        for cat, c in cats.most_common():
            m = knowledge.category_meta(cat)
            breakdown.append({
                "category": cat,
                "label": m.get("label", cat),
                "risk": m.get("risk", "unknown"),
                "count": c,
                "pct": round(100 * c / total) if total else 0,
            })

        classified.sort(key=lambda t: t[0], reverse=True)
        top = [{
            "name": name,
            "count": c,
            "company": lab.company,
            "category": lab.category,
            "risk": lab.risk,
            "known": lab.known,
        } for c, name, lab in classified[:10]]

        codes = snap.get("device_countries", {}).get(ip, [])
        countries = [{"code": c, "name": geo.country_name(c)} for c in codes]

        who = identity.annotate(dict(meta), snap.get("facts", {}).get(ip))

        devices.append({
            "ip": ip,
            "name": who["name"],
            "kind": who["kind"],
            "os": who["os"],
            "model": who["model"],
            "identity_confidence": who["identity_confidence"],
            "user_label": meta.get("user_label", ""),
            "group": meta.get("group", ""),
            "trusted": meta.get("trusted"),
            "vendor": meta.get("vendor", ""),
            # the maker to show: the stored vendor, else the OUI table (which also
            # recognizes private / randomized addresses)
            "maker": meta.get("vendor") or (vendors.lookup(meta.get("mac") or "")
                                            if meta.get("mac") else ""),
            "last_seen": snap.get("last_seen", {}).get(ip),
            "mac": meta.get("mac", ""),
            "id": meta.get("id") or meta.get("mac") or "",   # device key for /api/events, /api/timeline
            "bytes_up": up,
            "bytes_down": down,
            "bytes_total": up + down,
            "breakdown": breakdown,
            "top": top,
            "countries": countries,
        })

    devices.sort(key=lambda d: d["bytes_total"], reverse=True)

    alerts = []
    for a in sorted(snap.get("alerts", []), key=lambda x: x.get("ts", 0), reverse=True)[:50]:
        if a.get("kind") == "new_country":
            text = f"reached a new country: {geo.country_name(a.get('detail'))}"
        else:
            text = a.get("detail", "")
        alerts.append({**a, "text": text})

    return {
        "generated": time.time(),
        "started": snap.get("started"),
        "packets": snap.get("packets", 0),
        "device_count": len(devices),
        "devices": devices,
        "alerts": alerts,
    }
