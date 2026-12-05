"""Unit tests for the pure, non-network parts of whatsrunning.

These run anywhere (no root, no network, no live interface), so CI can run
them. The capture/ARP engine is exercised by hand on a real network.
"""

from pathlib import Path

from whatsrunning.parse import _extract_sni
from whatsrunning.report import _human, summary
from whatsrunning.store import Store
from whatsrunning import vendors


def _client_hello(host: bytes) -> bytes:
    """Build a minimal, valid TLS ClientHello carrying an SNI extension."""
    sni = (b"\x00\x00"
           + (len(host) + 5).to_bytes(2, "big")
           + (len(host) + 3).to_bytes(2, "big")
           + b"\x00"
           + len(host).to_bytes(2, "big")
           + host)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00"
            + b"\x00\x02\x00\x2f" + b"\x01\x00"
            + len(sni).to_bytes(2, "big") + sni)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def test_sni_valid():
    assert _extract_sni(_client_hello(b"example.com")) == "example.com"
    assert _extract_sni(_client_hello(b"nflxvideo.net")) == "nflxvideo.net"


def test_sni_rejects_bad_input():
    assert _extract_sni(b"not tls at all") is None
    assert _extract_sni(_client_hello(b"example.com")[:20]) is None
    assert _extract_sni(b"") is None


def test_human_bytes():
    assert _human(512) == "512B"
    assert _human(2048) == "2.0KB"
    assert _human(5 * 1024 * 1024) == "5.0MB"
    assert _human(3 * 1024 ** 3) == "3.0GB"


def test_vendor_lookup():
    assert vendors.lookup("a4:77:33:11:22:33") == "Google"
    assert "randomized" in vendors.lookup("a2:00:00:11:22:33")
    assert vendors.lookup("00:11:22:33:44:55") == ""
    assert vendors.lookup("") == ""


def test_store_roundtrip(tmp_path: Path):
    store = Store(tmp_path / "t.db")
    store.upsert_device("192.168.1.50", "aa:bb:cc:dd:ee:ff", "Roku", "living-room-tv")
    store.add_dns("192.168.1.50", "ads.roku.com")
    store.add_sni("192.168.1.50", "nflxvideo.net")
    store.add_flow_bytes("192.168.1.50", "9.9.9.9", 443, "tcp", up=100, down=2000)
    store.add_flow_bytes("192.168.1.50", "9.9.9.9", 443, "tcp", up=50, down=1000)
    store.commit()

    up, down = store.db.execute(
        "SELECT bytes_up, bytes_down FROM flows WHERE client_ip='192.168.1.50'"
    ).fetchone()
    assert (up, down) == (150, 3000)  # byte counts accumulate per flow

    out = summary(store)
    assert "192.168.1.50" in out
    assert "living-room-tv" in out   # device name is preferred as the label
    assert "nflxvideo.net" in out
    assert "ads.roku.com" in out
    store.close()


def test_store_counts_accumulate(tmp_path: Path):
    store = Store(tmp_path / "t.db")
    store.add_sni("10.0.0.5", "googlevideo.com")
    store.add_sni("10.0.0.5", "googlevideo.com", count=4)
    store.commit()
    c = store.db.execute(
        "SELECT count FROM sni WHERE client_ip='10.0.0.5'"
    ).fetchone()[0]
    assert c == 5
    store.close()
