"""JA4 TLS client fingerprint (FoxIO JA4 spec, the `t13d1516h2_..._...` form).

A JA4 summarizes *how* a TLS client says hello — protocol version, cipher
suites, extensions, ALPN, signature algorithms — not who it talks to. The
same app/OS/library combination produces the same JA4, so the most common
one per device is a useful hint at what software it runs. It contains
nothing from the payload beyond those handshake parameters.

Format: a_b_c
  a  "t" (TCP) + TLS version ("13", "12", ...) + "d"/"i" (SNI present or not)
     + cipher count (2 digits) + extension count (2 digits)
     + first and last character of the first ALPN value ("00" if none)
  b  sha256 of the sorted cipher suites (4-hex, comma-joined), 12 hex chars
  c  sha256 of the sorted extensions minus SNI and ALPN, "_", then the
     signature algorithms in the order sent; 12 hex chars
GREASE values are ignored everywhere.

Reuses the ClientHello TlsSniAnalyzer reassembled for the same packet
(`ctx.client_hello`), so it must run after tls_sni and needs it enabled.
"""

from __future__ import annotations

import hashlib
from collections import Counter

from .passive import BoundedDict

_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3",
             0x0200: "s2", 0xfeff: "d1", 0xfefd: "d2", 0xfefc: "d3"}
_SNI, _ALPN, _SIG_ALGS, _SUPPORTED_VERSIONS = 0x0000, 0x0010, 0x000d, 0x002b
_EMPTY = "000000000000"
_MAX_PER_DEVICE = 32


def is_grease(v: int) -> bool:
    return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)


def parse_client_hello(data: bytes) -> dict | None:
    """The fields JA4 needs from a TLS ClientHello record, or None.

    {"version": int, "ciphers": [int], "extensions": [(type, bytes)]}
    Bounds-checked; malformed input gives None, never an error.
    """
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return None
        end = min(len(data), 9 + int.from_bytes(data[6:9], "big"))
        version = int.from_bytes(data[9:11], "big")
        p = 43
        p += 1 + data[p]                                   # session id
        cs_len = int.from_bytes(data[p:p + 2], "big")
        p += 2
        if p + cs_len > end or cs_len % 2:
            return None
        ciphers = [int.from_bytes(data[i:i + 2], "big") for i in range(p, p + cs_len, 2)]
        p += cs_len
        p += 1 + data[p]                                   # compression methods
        exts = []
        if p + 2 <= end:
            ext_end = min(end, p + 2 + int.from_bytes(data[p:p + 2], "big"))
            p += 2
            while p + 4 <= ext_end:
                etype = int.from_bytes(data[p:p + 2], "big")
                elen = int.from_bytes(data[p + 2:p + 4], "big")
                p += 4
                if p + elen > ext_end:
                    return None
                exts.append((etype, bytes(data[p:p + elen])))
                p += elen
        return {"version": version, "ciphers": ciphers, "extensions": exts}
    except (IndexError, ValueError):
        return None


def _u16_list(raw: bytes, start: int) -> list:
    return [int.from_bytes(raw[i:i + 2], "big") for i in range(start, len(raw) - 1, 2)]


def _alpn_chars(value: bytes) -> str:
    if not value:
        return "00"
    a, z = value[0], value[-1]
    if chr(a).isascii() and chr(a).isalnum() and chr(z).isascii() and chr(z).isalnum():
        return chr(a) + chr(z)
    hx = value.hex()
    return hx[0] + hx[-1]


def _h12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else _EMPTY


def ja4(hello: dict, proto: str = "t") -> str:
    """JA4 string for a parsed ClientHello (see parse_client_hello)."""
    ext = {}
    for etype, data in hello["extensions"]:
        ext.setdefault(etype, data)
    ext_types = [t for t, _ in hello["extensions"] if not is_grease(t)]
    ciphers = [c for c in hello["ciphers"] if not is_grease(c)]

    version = hello["version"]
    sv = ext.get(_SUPPORTED_VERSIONS)
    if sv:
        vs = [v for v in _u16_list(sv[: 1 + sv[0]], 1) if not is_grease(v)]
        if vs:
            version = max(vs)
    ver = _VERSIONS.get(version, "00")
    sni = "d" if _SNI in ext else "i"

    alpn = "00"
    raw = ext.get(_ALPN)
    if raw and len(raw) >= 3:
        n = raw[2]
        alpn = _alpn_chars(raw[3:3 + n])

    a = f"{proto}{ver}{sni}{min(len(ciphers), 99):02d}{min(len(ext_types), 99):02d}{alpn}"
    b = _h12(",".join(f"{c:04x}" for c in sorted(ciphers)))
    others = sorted(t for t in ext_types if t not in (_SNI, _ALPN))
    c_text = ",".join(f"{t:04x}" for t in others)
    sig = ext.get(_SIG_ALGS)
    if sig and len(sig) >= 2 and c_text:
        algs = [s for s in _u16_list(sig[: 2 + int.from_bytes(sig[:2], "big")], 2)
                if not is_grease(s)]
        if algs:
            c_text += "_" + ",".join(f"{s:04x}" for s in algs)
    return f"{a}_{b}_{_h12(c_text)}"


def ja4_from_record(data: bytes) -> str | None:
    hello = parse_client_hello(data)
    return ja4(hello) if hello else None


class Ja4Analyzer:
    """Most common JA4 per device -> the `ja4` fact."""

    name = "ja4"

    def __init__(self):
        self._counts = BoundedDict(2048)       # ip -> Counter of JA4 strings

    def __call__(self, pkt, ctx) -> None:
        seen = getattr(ctx, "client_hello", None)
        if not seen or seen[0] is not pkt:
            return
        _pkt, ip, record = seen
        fp = ja4_from_record(record)
        if not fp:
            return
        counts = self._counts.get(ip)
        if counts is None:
            counts = Counter()
            self._counts[ip] = counts
        if fp not in counts and len(counts) >= _MAX_PER_DEVICE:
            return
        counts[fp] += 1
        top = counts.most_common(1)[0][0]
        ctx.stats.set_fact(ip, "ja4", top, "tls")
