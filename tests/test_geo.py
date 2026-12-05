"""Tests for the GeoIP layer (lookup + names), no network needed."""

from whatsrunning import geo


def _db():
    return geo.GeoDB.from_rows([
        ("1.0.0.0", "1.0.0.255", "US"),
        ("8.8.8.0", "8.8.8.255", "US"),
        ("45.0.0.0", "45.255.255.255", "IE"),
        ("198.51.100.0", "198.51.100.255", "CN"),
        ("2001:200::", "2001:2ff:ffff:ffff:ffff:ffff:ffff:ffff", "JP"),  # IPv6: skipped
    ])


def test_lookup():
    db = _db()
    assert db.country_code("8.8.8.8") == "US"
    assert db.country_code("45.1.2.3") == "IE"
    assert db.country_code("198.51.100.9") == "CN"
    assert db.country_code("9.9.9.9") is None     # outside known ranges
    assert db.country_code("not-an-ip") is None


def test_ipv6_rows_skipped():
    db = _db()
    # only the 4 IPv4 ranges were loaded
    assert len(db.starts) == 4


def test_country_name():
    assert geo.country_name("US") == "United States"
    assert geo.country_name("ZZ") == "unknown"
    assert geo.country_name("XX") == "XX"     # unknown code -> code itself
    assert geo.country_name(None) == "unknown"


def test_is_private():
    assert geo.is_private("192.168.1.1")
    assert geo.is_private("10.0.0.5")
    assert not geo.is_private("8.8.8.8")


def test_load_missing(tmp_path):
    assert geo.GeoDB.load(tmp_path / "nope.csv.gz") is None
