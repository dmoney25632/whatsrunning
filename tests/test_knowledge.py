"""Tests for the domain knowledge base and classifier."""

from whatsrunning import knowledge


def test_exact_and_suffix_match():
    assert knowledge.classify("nflxvideo.net").company == "Netflix"
    assert knowledge.classify("nflxvideo.net").category == "video"
    # subdomains resolve to their registered suffix
    assert knowledge.classify("ipv4-c001.lax.nflxvideo.net").company == "Netflix"
    assert knowledge.classify("www.doubleclick.net").category == "ads"


def test_most_specific_wins():
    # logs.roku.com is telemetry; the broader roku.com is services.
    assert knowledge.classify("scribe.logs.roku.com").category == "telemetry"
    assert knowledge.classify("my.roku.com").category == "services"


def test_risk_from_category():
    # samsungacr.com is content-recognition tracking -> high risk.
    acr = knowledge.classify("samsungacr.com")
    assert acr.category == "tracking"
    assert acr.risk == "high"
    assert knowledge.classify("cloudfront.net").risk == "low"


def test_unknown_is_other():
    lab = knowledge.classify("some-random-host.example")
    assert lab.known is False
    assert lab.category == "other"
    assert lab.company == ""


def test_normalization():
    assert knowledge.classify("  NFLXVIDEO.NET.  ").company == "Netflix"
    assert knowledge.classify("").category == "other"


def test_report_labels(tmp_path):
    from whatsrunning.store import Store
    from whatsrunning.report import summary

    store = Store(tmp_path / "t.db")
    store.upsert_device("192.168.1.50", "aa:bb:cc:dd:ee:ff", "Samsung")
    for _ in range(3):
        store.add_sni("192.168.1.50", "samsungacr.com")
    store.add_sni("192.168.1.50", "ipv4.lax.nflxvideo.net")
    store.commit()

    out = summary(store)
    assert "Samsung" in out          # company label appears
    assert "tracking" in out         # category label appears
    assert "Netflix" in out
    store.close()
