"""What each device is, and what to call it.

identify(device, facts)
    Combines what a device has revealed about itself — the maker of its
    network chip (OUI), mDNS model/services, DHCP vendor class and parameter
    list, SSDP server banner, host names, JA4 — into a guess of its `kind`
    (phone, laptop, tv, speaker, camera, printer, console, iot, router...),
    `os` and `model`, with a confidence in [0, 1]. Rules-based, driven by
    data/fingerprints.json; nothing is learned or sent anywhere.

    Each matching rule adds its weight to the answer it suggests; weights
    for the same answer combine as 1 - prod(1 - w). The best answer's
    confidence is reduced by half of the runner-up's, so contradicting clues
    show up as low confidence instead of a confident wrong guess. An OS
    answer of the form "A or B" ("iOS or macOS") only narrows things down:
    it reinforces A or B when one of them is also suggested.

display_name(device, facts)
    The one name used everywhere (live view, report, dashboard, alerts):
      your label > mDNS friendly name > DHCP host name > mDNS host name
      > NetBIOS name > a generic `hostname` fact > reverse DNS
      > "<model or kind> (<vendor>)" > vendor > MAC

`device` is a device meta dict as found in LiveStats/Store snapshots
(mac, vendor, name, and in stored data hostname / user_label); `facts` is
that device's {key: value} facts.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import vendors

try:
    from importlib.resources import files as _files
except ImportError:  # pragma: no cover
    _files = None

# Fact keys written by the passive analyzers (signals) and by identification.
HOSTNAME_KEYS = ("dhcp_hostname", "mdns_hostname", "netbios_name", "mdns_name", "hostname")
OUTPUT_KEYS = ("kind", "os", "model", "identity_confidence")
_FIELDS = ("vendor", "role", "mdns_model", "mdns_services", "hap_category",
           "dhcp_vendor_class", "dhcp_fingerprint", "ssdp_server", "ssdp_type",
           "ja4", "hostname", "mdns_name", "dhcp_hostname", "mdns_hostname",
           "netbios_name")
_KIND_NAME_MIN = 0.5            # below this a guessed kind isn't put in a name

_RULES = None
_KINDS: dict = {}


def _load_raw() -> dict:
    if _files is not None:
        return json.loads(_files("whatsrunning").joinpath("data/fingerprints.json").read_text())
    return json.loads((Path(__file__).parent / "data" / "fingerprints.json").read_text())  # pragma: no cover


def load_rules(data: dict | None = None) -> list:
    """Compile the rule table (the bundled one unless `data` is given)."""
    global _RULES, _KINDS
    raw = data if data is not None else _load_raw()
    rules = []
    for r in raw.get("rules", []):
        if r.get("field") not in _FIELDS:
            continue
        rules.append({**r, "re": re.compile(r["match"], re.I),
                      "weight": max(0.0, min(1.0, float(r.get("weight", 0.5))))})
    _RULES = rules
    _KINDS = dict(raw.get("kinds", {}))
    return rules


def _rules() -> list:
    return _RULES if _RULES is not None else load_rules()


def kind_label(kind: str | None) -> str:
    if not kind:
        return ""
    _rules()
    return _KINDS.get(kind, kind.capitalize())


def _vendor(device: dict) -> str:
    return device.get("vendor") or vendors.lookup(device.get("mac") or "")


def _rdns(device: dict) -> str:
    # Stored snapshots keep the reverse-DNS name in "hostname" ("name" is the
    # display name there); live snapshots only have "name".
    return (device.get("hostname") if "hostname" in device else device.get("name")) or ""


def signals(device: dict, facts: dict | None) -> dict:
    """{field: [values]} the rules match against."""
    facts = facts or {}
    out: dict = {f: [] for f in _FIELDS}
    v = _vendor(device)
    if v:
        out["vendor"].append(v)
    for f in _FIELDS:
        if f in facts and facts[f] and f not in ("vendor",):
            out[f].append(str(facts[f]))
    for k in HOSTNAME_KEYS:
        if facts.get(k):
            out["hostname"].append(str(facts[k]))
    if _rdns(device):
        out["hostname"].append(_rdns(device))
    return out


def _combine(scores: dict) -> tuple:
    """(best value, confidence) from {value: [weights]}."""
    combined = {}
    for value, ws in scores.items():
        p = 1.0
        for w in ws:
            p *= 1.0 - w
        combined[value] = 1.0 - p
    # "A or B" answers reinforce A or B if either is suggested on its own
    for value in [x for x in combined if " or " in x]:
        alts = [a.strip() for a in value.split(" or ")]
        present = [a for a in alts if a in combined]
        if present:
            best = max(present, key=lambda a: combined[a])
            combined[best] = 1.0 - (1.0 - combined[best]) * (1.0 - combined.pop(value))
    if not combined:
        return None, 0.0
    ranked = sorted(combined.items(), key=lambda kv: (-kv[1], kv[0]))
    best, conf = ranked[0]
    if len(ranked) > 1:
        conf -= ranked[1][1] / 2
    return best, max(0.0, round(conf, 2))


def identify(device: dict, facts: dict | None = None) -> dict:
    """{"kind", "os", "model", "confidence", "kind_confidence",
    "os_confidence", "basis": [rule ids]} — values None when unknown."""
    sig = signals(device, facts)
    kinds: dict = {}
    oses: dict = {}
    models: list = []
    basis = []
    for r in _rules():
        values = sig.get(r["field"]) or []
        if not any(r["re"].search(v) for v in values):
            continue
        basis.append(r["id"])
        if r.get("kind"):
            kinds.setdefault(r["kind"], []).append(r["weight"])
        if r.get("os"):
            oses.setdefault(r["os"], []).append(r["weight"])
        if r.get("model"):
            models.append((r["weight"], r["model"]))
    kind, kconf = _combine(kinds)
    os_, oconf = _combine(oses)
    model = max(models)[1] if models else None
    if model is None and (facts or {}).get("mdns_model"):
        model = str(facts["mdns_model"])          # a raw hint, e.g. "BRAVIA 4K VH2"
    confs = [c for c, v in ((kconf, kind), (oconf, os_)) if v]
    return {"kind": kind, "os": os_, "model": model,
            "confidence": round(sum(confs) / len(confs), 2) if confs else 0.0,
            "kind_confidence": kconf, "os_confidence": oconf, "basis": basis}


def confidence_label(conf: float) -> str:
    return "high" if conf >= 0.8 else "medium" if conf >= 0.5 else "low"


def display_name(device: dict, facts: dict | None = None, ident: dict | None = None) -> str:
    """The best human name for a device (see the module docstring)."""
    facts = facts or {}
    for v in (device.get("user_label"), facts.get("mdns_name"), facts.get("dhcp_hostname"),
              facts.get("mdns_hostname"), facts.get("netbios_name"), facts.get("hostname"),
              _rdns(device)):
        if v:
            return str(v)
    ident = ident if ident is not None else identify(device, facts)
    what = ident.get("model") or (kind_label(ident.get("kind"))
                                  if ident.get("kind_confidence", 0) >= _KIND_NAME_MIN else "")
    vendor = _vendor(device)
    if vendor.startswith("randomized"):
        vendor_in_name = ""
    else:
        vendor_in_name = vendor
    if what and vendor_in_name and vendor_in_name.lower() not in what.lower():
        return f"{what} ({vendor_in_name})"
    if what:
        return what
    if vendor:
        return vendor
    return device.get("mac") or device.get("ip") or "unknown device"


def annotate(device: dict, facts: dict | None = None) -> dict:
    """Add name / kind / os / model / identity_confidence to a device meta
    dict in place (and return it). `name` becomes the display name."""
    ident = identify(device, facts)
    if "hostname" not in device:
        device["hostname"] = device.get("name") or ""
    device["name"] = display_name(device, facts, ident)
    device["kind"] = ident["kind"] or ""
    device["os"] = ident["os"] or ""
    device["model"] = ident["model"] or ""
    device["identity_confidence"] = ident["confidence"]
    return device
