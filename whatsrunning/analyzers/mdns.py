"""mDNS / Bonjour (UDP 5353): what devices call themselves.

Devices announce their services on the LAN by multicast, whether or not
their traffic is being redirected. From those announcements (responses only)
this learns, per device:

  mdns_hostname   the host name from `<name>.local` A/AAAA records
  mdns_name       a friendly name: a Chromecast's `fn=`, or a service
                  instance name such as "Dayton's MacBook Pro" or
                  "Living Room" (from "Living Room._airplay._tcp.local")
  mdns_model      a model hint from TXT records (model= / am= / md= / ty=)
  mdns_services   the service types it offers ("_airplay._tcp,_raop._tcp")
  hap_category    a HomeKit accessory's category number (TXT ci=)

Records are attributed to the address in the packet's own A record for the
service's SRV target when there is one (a Bonjour sleep proxy answers for
sleeping Macs), else to the sender.
"""

from __future__ import annotations

import ipaddress
import re

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, UDP

from .base import is_lan
from .passive import BoundedDict, clean_hostname, clean_label, looks_like_id, sender_mac

_A, _PTR, _TXT, _AAAA, _SRV = 1, 12, 16, 28, 33
_SVC_RE = re.compile(rb"^(?P<inst>.+?)\.(?P<svc>_[A-Za-z0-9-]{1,40}\._(?:tcp|udp))\.local\.?$", re.S)
_TYPE_RE = re.compile(rb"^(?:_[A-Za-z0-9-]{1,40}\._sub\.)?(?P<svc>_[A-Za-z0-9-]{1,40}\._(?:tcp|udp))\.local\.?$")
_RAOP_PREFIX = re.compile(r"^[0-9A-Fa-f]{12}@")

# How good an instance name of each service type is as a device name.
_NAME_PRIORITY = {
    "_companion-link._tcp": 5, "_device-info._tcp": 5, "_airplay._tcp": 4,
    "_raop._tcp": 4, "_smb._tcp": 3, "_afpovertcp._tcp": 3, "_hap._tcp": 3,
    "_ipp._tcp": 3, "_ipps._tcp": 3, "_printer._tcp": 3, "_pdl-datastream._tcp": 3,
    "_sonos._tcp": 3, "_spotify-connect._tcp": 2, "_workstation._tcp": 2,
}
_FN_PRIORITY = 6                     # googlecast fn= is the name the owner set
_SKIP_SERVICES = {"_sleep-proxy._udp", "_services._dns-sd._udp"}
# TXT keys holding a model, and how much to trust each.
_MODEL_KEYS = {b"model": 3, b"am": 3, b"md": 2, b"ty": 2, b"product": 1, b"usb_mdl": 1}
_MAX_SERVICES = 24


def _records(dns, field: str, count_field: str) -> list:
    """Resource records of one section, across scapy versions."""
    v = getattr(dns, field, None)
    if v is None:
        return []
    if isinstance(v, list):
        return v
    out = []
    for i in range(int(getattr(dns, count_field, 0) or 0)):
        try:
            out.append(v[i])
        except Exception:
            break
    return out


def _b(v) -> bytes:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return v.encode("utf-8", "replace")
    return b""


def _host_key(name: bytes) -> bytes:
    return name.lower().rstrip(b".")


def _txt_items(rdata) -> list:
    if isinstance(rdata, (bytes, bytearray, str)):
        rdata = [rdata]
    out = []
    for item in rdata or []:
        item = _b(item)
        if b"=" in item:
            k, v = item.split(b"=", 1)
            out.append((k.lower(), v))
    return out


def instance_name(raw: bytes, svc: str):
    """Display name from a service instance label, or None if it's an id."""
    name = clean_label(raw, 64)
    if not name:
        return None
    if svc == "_raop._tcp":
        name = _RAOP_PREFIX.sub("", name)
    if not name or looks_like_id(name):
        return None
    return name


class MdnsAnalyzer:
    """mDNS responses from LAN devices -> device facts."""

    name = "mdns"

    def __init__(self):
        self._name_prio = BoundedDict()      # ip -> priority of the stored mdns_name
        self._model_prio = BoundedDict()     # ip -> priority of the stored mdns_model
        self._services = BoundedDict()       # ip -> set of service types

    def __call__(self, pkt, ctx) -> None:
        if IP not in pkt or UDP not in pkt or DNS not in pkt:
            return
        if pkt[UDP].sport != 5353 and pkt[UDP].dport != 5353:
            return
        dns = pkt[DNS]
        src = pkt[IP].src
        if dns.qr != 1 or not is_lan(src):
            return
        mac = sender_mac(pkt, ctx, src)
        rrs = _records(dns, "an", "ancount") + _records(dns, "ar", "arcount")

        hosts: dict = {}                 # host name -> LAN ip (A records)
        for rr in rrs:
            if getattr(rr, "type", None) == _A:
                ip = rr.rdata if isinstance(rr.rdata, str) else None
                if ip and is_lan(ip) and ip != ctx.our_ip:
                    hosts[_host_key(_b(rr.rrname))] = ip
        srv_target = {}
        for rr in rrs:
            if getattr(rr, "type", None) == _SRV:
                srv_target[_host_key(_b(rr.rrname))] = _host_key(_b(getattr(rr, "target", b"")))

        def owner(instance_rrname: bytes) -> str:
            target = srv_target.get(_host_key(instance_rrname))
            return hosts.get(target, src) if target else src

        def fact(ip, key, value):
            ctx.stats.set_fact(ip, key, value, "mdns", mac=mac if ip == src else None)

        # host names, from A and AAAA records
        for rr in rrs:
            rtype = getattr(rr, "type", None)
            if rtype not in (_A, _AAAA):
                continue
            hkey = _host_key(_b(rr.rrname))
            if not hkey.endswith(b".local"):
                continue
            ip = hosts.get(hkey) if rtype == _A else None
            if ip is None:
                # an AAAA-only answer is the sender's own, unless the packet
                # speaks for other addresses (a sleep proxy)
                if (rtype == _AAAA and _is_v6(rr.rdata)
                        and all(v == src for v in hosts.values())):
                    ip = src
                else:
                    continue
            host = clean_hostname(_b(rr.rrname).rstrip(b".")[: -len(b".local")])
            if host:
                fact(ip, "mdns_hostname", host)

        # services: PTR (type -> instance), SRV / TXT (instance)
        for rr in rrs:
            rtype = getattr(rr, "type", None)
            if rtype == _PTR:
                m = _TYPE_RE.match(_b(rr.rrname))
                inst_rr = _b(rr.rdata)
            elif rtype in (_SRV, _TXT):
                m = None
                inst_rr = _b(rr.rrname)
            else:
                continue
            im = _SVC_RE.match(inst_rr)
            if not im:
                continue
            svc = im.group("svc").decode("ascii", "replace").lower()
            if m is not None and m.group("svc").decode("ascii", "replace").lower() != svc:
                continue
            if svc in _SKIP_SERVICES:
                continue
            ip = owner(inst_rr)
            self._add_service(ip, svc, fact)
            name = instance_name(im.group("inst"), svc)
            if name:
                self._offer_name(ip, name, _NAME_PRIORITY.get(svc, 1), fact)
            if rtype == _TXT:
                self._txt(ip, svc, _txt_items(rr.rdata), fact)

    def _add_service(self, ip, svc, fact) -> None:
        cur = self._services.get(ip) or set()
        if svc in cur or len(cur) >= _MAX_SERVICES:
            return
        cur = cur | {svc}
        self._services[ip] = cur
        fact(ip, "mdns_services", ",".join(sorted(cur)))

    def _offer_name(self, ip, name, prio, fact) -> None:
        if prio >= self._name_prio.get(ip, 0):
            self._name_prio[ip] = prio
            fact(ip, "mdns_name", name)

    def _txt(self, ip, svc, items, fact) -> None:
        for k, v in items:
            if k == b"fn" and svc == "_googlecast._tcp":
                name = clean_label(v, 64)
                if name and not looks_like_id(name):
                    self._offer_name(ip, name, _FN_PRIORITY, fact)
            elif k in _MODEL_KEYS:
                model = clean_label(v.strip(b"()"), 64)
                prio = _MODEL_KEYS[k]
                if model and prio >= self._model_prio.get(ip, 0):
                    self._model_prio[ip] = prio
                    fact(ip, "mdns_model", model)
            elif k == b"ci" and svc == "_hap._tcp":
                if v.isdigit() and len(v) <= 3:
                    fact(ip, "hap_category", v.decode("ascii"))


def _is_v6(value) -> bool:
    try:
        ipaddress.IPv6Address(value if isinstance(value, str) else "")
        return True
    except ValueError:
        return False
