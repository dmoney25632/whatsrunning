"""QUIC / HTTP3 site names: the SNI from a QUIC Initial on UDP/443.

QUIC carries its TLS ClientHello inside an *encrypted* Initial packet, but the
Initial keys are derived from the Destination Connection ID, which travels in
the clear — so the ClientHello (and its server_name) can be recovered without
any secret. This follows RFC 9001 section 5.2: derive the client initial
secret from the DCID, remove header protection, decrypt the AES-128-GCM
payload, reassemble the CRYPTO frames, and hand the ClientHello to the same
SNI parser the TLS analyzer uses. Only the server name is read; nothing else
of the (now decrypted) handshake is stored.

Needs AES, from the `cryptography` package. If it can't be imported the
analyzer disables itself quietly — QUIC names are simply not extracted.
"""

from __future__ import annotations

from scapy.layers.inet import IP, UDP

try:
    from scapy.layers.inet6 import IPv6
except Exception:  # pragma: no cover
    IPv6 = None  # type: ignore

from .base import is_lan
from .tls import extract_sni

try:
    import hashlib
    import hmac as _hmac

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    _HAVE_CRYPTO = True
except Exception:  # pragma: no cover - exercised only where cryptography is absent
    _HAVE_CRYPTO = False

# Per-version initial salts and key-derivation label prefixes.
_V1 = 0x00000001
_V2 = 0x6B3343CF
_SALTS = {
    _V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    _V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
_LABELS = {_V1: b"quic ", _V2: b"quicv2 "}

_MAX_CRYPTO = 65536      # cap on reassembled ClientHello bytes, per connection
_MAX_PENDING = 256       # half-received ClientHellos held across datagrams


def _varint(buf: bytes, p: int):
    """Decode a QUIC variable-length integer at buf[p]; return (value, next_p)."""
    if p >= len(buf):
        raise ValueError("varint past end")
    first = buf[p]
    n = 1 << (first >> 6)
    if p + n > len(buf):
        raise ValueError("varint truncated")
    val = first & 0x3F
    for i in range(1, n):
        val = (val << 8) | buf[p + i]
    return val, p + n


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return _hmac.new(salt, ikm, hashlib.sha256).digest()


def _expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = (length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00")
    return HKDFExpand(algorithm=SHA256(), length=length, info=info).derive(secret)


class QuicSniAnalyzer:
    """A QUIC Initial on UDP/443 from a device -> stats.record_sni."""

    name = "quic_sni"

    def __init__(self):
        self.enabled = _HAVE_CRYPTO
        # Per-connection CRYPTO reassembly: dcid -> {offset: bytes}.
        self._crypto: "dict[bytes, dict]" = {}

    def __call__(self, pkt, ctx) -> None:
        if not self.enabled or UDP not in pkt or pkt[UDP].dport != 443:
            return
        device_key, remote = self._endpoints(pkt, ctx)
        if device_key is None:
            return
        payload = bytes(pkt[UDP].payload)
        name = self._sni_from_datagram(payload)
        if name:
            ctx.stats.record_sni(device_key, name, remote_ip=remote, remote_port=443)

    def _endpoints(self, pkt, ctx):
        """(device_key, remote_ip) for an upload, else (None, None)."""
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
            if is_lan(src) and src != ctx.our_ip:
                return src, dst
            return None, None
        if IPv6 is not None and IPv6 in pkt:
            device_key, remote, up = ctx.attribute_v6(pkt)
            if device_key is not None and up:
                return device_key, remote
        return None, None

    def _sni_from_datagram(self, data: bytes) -> "str | None":
        try:
            parsed = self._decrypt_initial(data)
        except Exception:
            return None
        if parsed is None:
            return None
        dcid, crypto = parsed
        store = self._crypto.setdefault(dcid, {})
        for offset, chunk in crypto:
            store[offset] = chunk
        hs = self._assemble(store)
        if hs is None:
            return None
        name = self._sni_from_handshake(hs)
        if name is not None:
            self._crypto.pop(dcid, None)
        while len(self._crypto) > _MAX_PENDING:
            self._crypto.pop(next(iter(self._crypto)))
        return name

    @staticmethod
    def _assemble(store: "dict") -> "bytes | None":
        """Contiguous CRYPTO bytes from offset 0, or None if there's a gap."""
        out = bytearray()
        while out.__len__() in store:
            chunk = store[len(out)]
            out += chunk
            if len(out) > _MAX_CRYPTO:
                break
        return bytes(out) if out else None

    @staticmethod
    def _sni_from_handshake(hs: bytes) -> "str | None":
        """SNI from a raw TLS handshake (ClientHello, no record layer).

        The existing TLS parser expects a record header, so wrap the handshake
        in one — extract_sni reads lengths from the buffer itself, not the
        record-length field, so a nominal wrapper is enough.
        """
        if len(hs) < 4 or hs[0] != 0x01:   # 0x01 = ClientHello
            return None
        record = b"\x16\x03\x01" + (len(hs) & 0xFFFF).to_bytes(2, "big") + hs
        return extract_sni(record)

    def _decrypt_initial(self, data: bytes):
        """Return (dcid, [(offset, crypto_bytes), ...]) or None if not a QUIC
        Initial we can decrypt."""
        if len(data) < 7 or not (data[0] & 0x80):   # long header form
            return None
        version = int.from_bytes(data[1:5], "big")
        salt = _SALTS.get(version)
        if salt is None:
            return None
        # Initial packet type: 0b00 in v1 (byte0 0xC.), 0b01 in v2 (byte0 0xD.).
        ptype = (data[0] & 0x30) >> 4
        if (version == _V1 and ptype != 0) or (version == _V2 and ptype != 1):
            return None
        p = 5
        dcid_len = data[p]; p += 1
        dcid = data[p:p + dcid_len]; p += dcid_len
        scid_len = data[p]; p += 1
        p += scid_len
        token_len, p = _varint(data, p)
        p += token_len
        length, p = _varint(data, p)
        pn_offset = p
        if pn_offset + length > len(data) or length < 20:
            return None

        key, iv, hp = self._initial_keys(version, dcid)
        # Header protection: sample 16 bytes at pn_offset + 4.
        sample = data[pn_offset + 4:pn_offset + 4 + 16]
        if len(sample) < 16:
            return None
        mask = self._hp_mask(hp, sample)
        first = data[0] ^ (mask[0] & 0x0F)
        pn_len = (first & 0x03) + 1
        pn_bytes = bytes(data[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(pn_bytes, "big")

        header = bytearray(data[:pn_offset + pn_len])
        header[0] = first
        for i in range(pn_len):
            header[pn_offset + i] = pn_bytes[i]
        ciphertext = data[pn_offset + pn_len:pn_offset + length]
        nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
        plain = AESGCM(key).decrypt(nonce, ciphertext, bytes(header))
        return dcid, self._crypto_frames(plain)

    @staticmethod
    def _initial_keys(version: int, dcid: bytes):
        initial = _hkdf_extract(_SALTS[version], dcid)
        client = _expand_label(initial, b"client in", 32)
        label = _LABELS[version]
        key = _expand_label(client, label + b"key", 16)
        iv = _expand_label(client, label + b"iv", 12)
        hp = _expand_label(client, label + b"hp", 16)
        return key, iv, hp

    @staticmethod
    def _hp_mask(hp: bytes, sample: bytes) -> bytes:
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        return enc.update(sample) + enc.finalize()

    @staticmethod
    def _crypto_frames(plain: bytes):
        """Pull (offset, data) pairs out of CRYPTO frames; skip PADDING/PING/ACK."""
        out = []
        p = 0
        n = len(plain)
        while p < n:
            ftype = plain[p]; p += 1
            if ftype == 0x00 or ftype == 0x01:   # PADDING / PING
                continue
            if ftype in (0x02, 0x03):             # ACK
                _, p = _varint(plain, p)          # largest acked
                _, p = _varint(plain, p)          # ack delay
                count, p = _varint(plain, p)      # ack range count
                _, p = _varint(plain, p)          # first ack range
                for _ in range(count):
                    _, p = _varint(plain, p)
                    _, p = _varint(plain, p)
                if ftype == 0x03:
                    for _ in range(3):
                        _, p = _varint(plain, p)
                continue
            if ftype == 0x06:                     # CRYPTO
                offset, p = _varint(plain, p)
                length, p = _varint(plain, p)
                out.append((offset, plain[p:p + length]))
                p += length
                continue
            break   # unknown frame type: can't safely skip past it
        return out
