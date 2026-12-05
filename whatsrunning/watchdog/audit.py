"""Audit of your own devices: which services each one exposes, and which
holes your router has opened from the internet (UPnP port mappings).

Polite by design: a plain TCP connect to a short list of ports per device
(nothing is sent; the connection is closed at once), a few connections at a
time with short timeouts. UPnP: one SSDP M-SEARCH for the router's Internet
Gateway Device, its description XML, then GetGenericPortMappingEntry SOAP
calls (read-only) until the router says there are no more. Only addresses
on your own LAN are contacted.

All network access goes through injectable callables so tests run offline.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit

# port -> (service, severity, why it matters). Ports at warn/high also raise
# an alert; info ones are just reported.
PORT_INFO = {
    21: ("FTP", "warn", "file transfer without encryption; often allows anonymous logins"),
    22: ("SSH", "info", "remote shell — fine if you set it up; make sure the password is strong"),
    23: ("telnet", "high", "unencrypted remote login, the classic way cameras and routers get "
                           "hijacked (Mirai) — turn it off"),
    80: ("HTTP", "info", "web admin page over plain HTTP; passwords typed into it are "
                         "unencrypted"),
    443: ("HTTPS", "info", "web admin page (encrypted)"),
    445: ("SMB", "warn", "Windows/NAS file sharing, a favourite of worms and ransomware — share "
                         "only what you mean to, with a password"),
    554: ("RTSP", "warn", "camera video stream; many cameras let anyone on your Wi-Fi watch it, "
                          "sometimes without a password"),
    1883: ("MQTT", "warn", "smart-home message broker without encryption, often without a "
                           "password — anyone on the network can read or send commands"),
    3389: ("RDP", "warn", "Windows Remote Desktop, heavily attacked — keep it off unless you "
                          "use it"),
    5000: ("UPnP/NAS web", "info", "device web service (e.g. Synology, AirPlay, UPnP)"),
    5900: ("VNC", "warn", "screen sharing; a weak password lets others see and control the "
                          "screen"),
    7547: ("TR-069", "warn", "ISP remote-management service, exploited in past router attacks; "
                             "ask your ISP or update the router"),
    8080: ("HTTP-alt", "info", "secondary web admin page over plain HTTP"),
    8443: ("HTTPS-alt", "info", "secondary web admin page (encrypted)"),
    9100: ("printer", "info", "raw printing — anyone on your network can send print jobs"),
    32400: ("Plex", "info", "Plex Media Server"),
}

SSDP_ADDR = ("239.255.255.250", 1900)
IGD_TARGETS = ("urn:schemas-upnp-org:device:InternetGatewayDevice:1",
               "urn:schemas-upnp-org:device:InternetGatewayDevice:2")
_WAN_SERVICES = ("WANIPConnection", "WANPPPConnection")
_MAX_XML = 1024 * 1024
_MAX_MAPPINGS = 256


def _lan(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback


# -- ports -------------------------------------------------------------------------

def port_open(ip: str, port: int, timeout: float = 0.8, connect=socket.create_connection) -> bool:
    try:
        s = connect((ip, port), timeout)
    except OSError:
        return False
    try:
        s.close()
    except OSError:
        pass
    return True


def scan_ports(ips, ports, timeout: float = 0.8, workers: int = 8,
               connect=socket.create_connection) -> dict:
    """{ip: sorted open ports}. At most `workers` connections in flight."""
    ips = [ip for ip in ips if _lan(ip)]
    jobs = [(ip, int(p)) for ip in ips for p in ports]
    out: dict = {ip: [] for ip in ips}
    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
        for (ip, port), ok in zip(jobs, pool.map(
                lambda j: port_open(j[0], j[1], timeout, connect), jobs)):
            if ok:
                out[ip].append(port)
    return {ip: sorted(v) for ip, v in out.items()}


# -- UPnP --------------------------------------------------------------------------

def _msearch(st: str) -> bytes:
    return ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            f'MAN: "ssdp:discover"\r\nMX: 2\r\nST: {st}\r\n\r\n').encode()


def parse_ssdp(data: bytes) -> dict:
    headers = {}
    for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers[k.strip().lower()] = v.strip()
    return headers


def ssdp_discover(timeout: float = 3.0, sock_factory=None, clock=time.monotonic) -> list:
    """LOCATION URLs of Internet Gateway Devices that answered, LAN hosts only.

    A LOCATION is kept only if its host is the address that answered, so a
    reply can't point us at some other machine.
    """
    sock = (sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                                                   socket.IPPROTO_UDP)))()
    found: list = []
    try:
        sock.settimeout(0.5)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except (OSError, AttributeError):
            pass
        for st in IGD_TARGETS:
            sock.sendto(_msearch(st), SSDP_ADDR)
        deadline = clock() + timeout
        while clock() < deadline:
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            loc = parse_ssdp(data).get("location", "")
            host = urlsplit(loc).hostname or ""
            if (loc.startswith("http://") and host == addr[0] and _lan(host)
                    and loc not in found):
                found.append(loc)
    finally:
        sock.close()
    return found


def http_get(url: str, timeout: float = 5.0) -> bytes:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read(_MAX_XML)


def http_post(url: str, body: bytes, headers: dict, timeout: float = 5.0) -> bytes:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(_MAX_XML)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _text(el, name: str) -> str:
    for child in el:
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def parse_igd(xml: bytes, location: str) -> list:
    """[(service_type, absolute control URL)] for WAN connection services,
    on the same host and port as `location`."""
    root = ET.fromstring(xml)
    base = location
    for el in root.iter():
        if _local(el.tag) == "URLBase" and (el.text or "").strip():
            base = el.text.strip()
    loc = urlsplit(location)
    out = []
    for el in root.iter():
        if _local(el.tag) != "service":
            continue
        st = _text(el, "serviceType")
        ctl = _text(el, "controlURL")
        if not ctl or not any(w in st for w in _WAN_SERVICES):
            continue
        url = urljoin(base, ctl)
        u = urlsplit(url)
        if u.scheme == "http" and (u.hostname, u.port) == (loc.hostname, loc.port):
            out.append((st, url))
    return out


def _soap(service_type: str, index: int) -> bytes:
    return (
        '<?xml version="1.0"?>\r\n'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:GetGenericPortMappingEntry xmlns:u="{service_type}">'
        f"<NewPortMappingIndex>{int(index)}</NewPortMappingIndex>"
        "</u:GetGenericPortMappingEntry></s:Body></s:Envelope>").encode()


_FIELDS = {"NewRemoteHost": "remote_host", "NewExternalPort": "external_port",
           "NewProtocol": "protocol", "NewInternalPort": "internal_port",
           "NewInternalClient": "internal_client", "NewEnabled": "enabled",
           "NewPortMappingDescription": "description", "NewLeaseDuration": "lease"}


def parse_mapping(xml: bytes) -> dict | None:
    root = ET.fromstring(xml)
    out: dict = {}
    for el in root.iter():
        name = _local(el.tag)
        if name in _FIELDS:
            out[_FIELDS[name]] = (el.text or "").strip()
    if "external_port" not in out:
        return None
    for k in ("external_port", "internal_port", "lease"):
        try:
            out[k] = int(out.get(k) or 0)
        except ValueError:
            out[k] = 0
    out["enabled"] = out.get("enabled", "1") not in ("0", "false")
    out["description"] = (out.get("description") or "")[:100]
    return out


def port_mappings(service_type: str, control_url: str, post=http_post) -> list:
    """Every entry, index 0 upward, until the router returns an error
    (SpecifiedArrayIndexInvalid) — read-only."""
    headers = {"Content-Type": 'text/xml; charset="utf-8"',
               "SOAPAction": f'"{service_type}#GetGenericPortMappingEntry"'}
    out = []
    for i in range(_MAX_MAPPINGS):
        try:
            m = parse_mapping(post(control_url, _soap(service_type, i), headers))
        except Exception:  # noqa: BLE001 — HTTP 500 fault = end of the list
            break
        if m is None:
            break
        out.append(m)
    return out


def upnp_audit(discover=ssdp_discover, get=http_get, post=http_post) -> dict:
    result = {"found": False, "location": None, "mappings": [], "error": None}
    try:
        locations = discover()
    except Exception as e:  # noqa: BLE001
        result["error"] = f"SSDP discovery failed: {e}"
        return result
    for loc in locations:
        try:
            services = parse_igd(get(loc), loc)
        except Exception as e:  # noqa: BLE001
            result["error"] = f"could not read {loc}: {e}"
            continue
        if not services:
            continue
        result["found"] = True
        result["location"] = loc
        for st, url in services:
            result["mappings"].extend(port_mappings(st, url, post))
        result["error"] = None
        break
    return result


# -- report ------------------------------------------------------------------------

def build_report(devices, open_ports: dict, upnp: dict, gateway_ip: str | None = None,
                 network_id: str | None = None, ts: float | None = None) -> dict:
    """devices: objects/dicts with ip, mac, vendor, name. Returns the report,
    including the alerts it implies under "alerts"."""
    def g(d, k):
        return (d.get(k) if isinstance(d, dict) else getattr(d, k, "")) or ""

    ts = ts or time.time()
    by_ip = {}
    rows = []
    alerts = []
    for d in devices:
        ip = g(d, "ip")
        name = g(d, "name") or g(d, "vendor") or ip
        by_ip[ip] = (g(d, "mac").lower(), name)
        services = []
        for port in open_ports.get(ip, []):
            svc, sev, why = PORT_INFO.get(port, (f"port {port}", "info", "open port"))
            services.append({"port": port, "service": svc, "severity": sev, "why": why})
            if sev in ("warn", "high"):
                where = "Your router" if ip == gateway_ip else "This device"
                alerts.append({"kind": "exposed_service", "ip": ip, "mac": g(d, "mac").lower(),
                               "name": name, "severity": sev,
                               "detail": f"{where} accepts {svc} connections on port {port} — "
                                         f"{why}"})
        rows.append({"ip": ip, "mac": g(d, "mac").lower(), "name": name,
                     "vendor": g(d, "vendor"), "router": ip == gateway_ip,
                     "open": services})
    gw = by_ip.get(gateway_ip or "", ("", "router"))
    if upnp.get("found"):
        alerts.append({"kind": "upnp_enabled", "ip": gateway_ip or "", "mac": gw[0],
                       "name": gw[1], "severity": "info",
                       "detail": "UPnP is on — any program at home can open ports from the "
                                 "internet without asking you"})
        for m in upnp.get("mappings", []):
            client = m.get("internal_client", "")
            who = by_ip.get(client, ("", client))[1]
            mac = by_ip.get(client, ("", ""))[0]
            desc = f" ({m['description']!r})" if m.get("description") else ""
            off = "" if m.get("enabled", True) else " [disabled]"
            alerts.append({
                "kind": "upnp_mapping", "ip": client or gateway_ip or "", "mac": mac,
                "name": who or client, "severity": "warn",
                "detail": f"router forwards internet port {m.get('external_port')}/"
                          f"{m.get('protocol', '')} to {client}:{m.get('internal_port')}"
                          f"{desc}{off} — a hole from the internet straight into your home; "
                          "remove it in the router's UPnP settings if you don't need it"})
    rows.sort(key=lambda r: tuple(int(p) for p in r["ip"].split(".")) if r["ip"].count(".") == 3
              else (999,))
    return {"ts": ts, "network_id": network_id, "gateway_ip": gateway_ip, "devices": rows,
            "upnp": upnp, "alerts": alerts}


def persist(store, report: dict, network_id: str, dedupe_days: float = 7) -> list:
    """Store devices, open-port facts and alerts. An alert identical to one
    stored for this network in the last `dedupe_days` is not stored again.
    Returns the alerts that were newly stored."""
    ts = report.get("ts") or time.time()
    for d in report["devices"]:
        key = store.upsert_device(d["ip"], d["mac"], d.get("vendor", ""), network_id=network_id,
                                  ts=ts)
        store.set_fact(network_id, key, "open_ports",
                       json.dumps([s["port"] for s in d["open"]]), "audit", ts)
    recent = {(a["kind"], a["ip"], a["detail"]) for a in store.query_alerts(
        network_id, since=ts - dedupe_days * 86400, limit=100000)}
    new = []
    for a in report["alerts"]:
        if (a["kind"], a["ip"], a["detail"]) in recent:
            continue
        store.add_alert(ts, a["kind"], a["ip"], a["name"], a["detail"], network_id=network_id,
                        mac=a.get("mac") or None, severity=a["severity"])
        new.append(dict(a, ts=ts))
    store.commit()
    return new


def render(report: dict) -> str:
    out = ["", "  whatsrunning audit — services your own devices expose", ""]
    for d in report["devices"]:
        tag = "  (router)" if d.get("router") else ""
        out.append(f"  {d['name']}  {d['ip']}{tag}")
        if not d["open"]:
            out.append("      no common services open")
        for s in d["open"]:
            mark = {"high": "!!", "warn": "! "}.get(s["severity"], "  ")
            out.append(f"    {mark}{s['port']:>5} {s['service']:<12} {s['why']}")
    out.append("")
    up = report.get("upnp") or {}
    if up.get("found"):
        maps = up.get("mappings") or []
        out.append(f"  UPnP on your router: ON ({len(maps)} port mapping(s))")
        out.append("    UPnP lets any program at home open ports from the internet "
                   "without asking you.")
        for m in maps:
            desc = f"  {m['description']}" if m.get("description") else ""
            out.append(f"    ! internet {m.get('external_port')}/{m.get('protocol')} -> "
                       f"{m.get('internal_client')}:{m.get('internal_port')}{desc}")
    elif up.get("error"):
        out.append(f"  UPnP: {up['error']}")
    else:
        out.append("  UPnP: no Internet Gateway Device answered (UPnP is off or blocked — good).")
    n = sum(1 for a in report["alerts"] if a["severity"] in ("warn", "high"))
    out.append("")
    out.append(f"  {n} finding(s) worth a look. Stored; see `whatsrunning alerts`.")
    out.append("")
    return "\n".join(out)
