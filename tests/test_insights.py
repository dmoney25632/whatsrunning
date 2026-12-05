"""App time, companies, privacy score, digest, knowledge base, export, ask."""

import csv
import io
import json
import time
import urllib.error

import pytest

from whatsrunning import ask, cli, digest, export, insights, knowledge, server, store as store_mod
from whatsrunning.commands import kb
from whatsrunning.store import Store

NID = "cc:cc:cc:cc:cc:cc"
TV = "aa:00:00:00:00:01"
PHONE = "aa:00:00:00:00:02"


def local(y, mo, d, h=0, mi=0):
    return time.mktime((y, mo, d, h, mi, 0, 0, 0, -1))


NOW = local(2026, 12, 5, 12, 0)
MB = 1_000_000


def _ev(db, ts, mac, kind, host=None, rip=None):
    db.execute("INSERT INTO events (ts, network_id, mac, kind, host, remote_ip) "
               "VALUES (?,?,?,?,?,?)", (ts, NID, mac, kind, host, rip))


def _bucket(db, mac, ts, up, down):
    db.execute("INSERT INTO traffic_buckets (network_id, mac, minute, bytes_up, bytes_down) "
               "VALUES (?,?,?,?,?)", (NID, mac, int(ts // 60), up, down))


def seed(path):
    st = Store(path)
    st.touch_network(NID, label="Home", ts=NOW)
    db = st.db
    db.execute("INSERT INTO devices (network_id, mac, ip, vendor, name, first_seen, last_seen) "
               "VALUES (?,?,?,?,?,?,?)", (NID, TV, "192.168.1.21", "Samsung", "living-room-tv",
                                         local(2026, 11, 1), NOW))
    db.execute("INSERT INTO devices (network_id, mac, ip, vendor, name, first_seen, last_seen) "
               "VALUES (?,?,?,?,?,?,?)", (NID, PHONE, "192.168.1.40", "Apple", "",
                                         local(2026, 12, 3), NOW))
    # TV: Netflix 20:00-20:59 on Dec 4 (one lookup, one connect named via dns_answers)
    t = local(2026, 12, 4, 20, 0)
    _ev(db, t + 5, TV, "dns", "ipv4-c001.lax.nflxvideo.net")
    _ev(db, t + 65, TV, "connect", None, "1.1.1.1")
    db.execute("INSERT INTO dns_answers VALUES (?,?,?,?)", (NID, "1.1.1.1",
                                                             "ipv4-c001.lax.nflxvideo.net", t))
    for i in range(60):
        _bucket(db, TV, t + 60 * i, 10_000, MB)
    for i in range(10):                                   # ACR tracking while watching
        _ev(db, t + 1800 + 60 * i, TV, "tls", "acr-us.samsungacr.com")
    # TV: YouTube 22:00-22:09
    y = local(2026, 12, 4, 22, 0)
    _ev(db, y + 1, TV, "tls", "www.youtube.com")
    for i in range(10):
        _bucket(db, TV, y + 60 * i, 5_000, MB // 2)
    # TV previous period: Netflix only, little traffic
    p = local(2026, 11, 25, 19, 0)
    for i in range(10):
        _ev(db, p + 60 * i, TV, "dns", "nflxvideo.net")
        _bucket(db, TV, p + 60 * i, 1_000, 100_000)
    # Phone: TikTok at 01:00-01:19 on Dec 5 (night)
    n = local(2026, 12, 5, 1, 0)
    _ev(db, n + 2, PHONE, "dns", "v16m.tiktokcdn-us.com")
    _ev(db, n + 720, PHONE, "tls", "api16-normal-useast5.tiktokv.us")
    _ev(db, n + 300, PHONE, "tls", "e1234.dscb.akamaiedge.net")     # shared CDN: no app
    for i in range(20):
        _bucket(db, PHONE, n + 60 * i, 20_000, 300_000)
    # lifetime counts, flows, countries, alerts
    for table, col, mac, host, c in [("sni", "server_name", TV, "ipv4.nflxvideo.net", 5),
                                     ("sni", "server_name", TV, "samsungacr.com", 20),
                                     ("dns", "qname", TV, "weird-thing.example.org", 7),
                                     ("dns", "qname", TV, "cdn.weird-thing.example.org", 2),
                                     ("dns", "qname", PHONE, "printer.local", 3),
                                     ("dns", "qname", PHONE, "doubleclick.net", 4)]:
        db.execute(f"INSERT INTO {table} (network_id, mac, {col}, count, first_seen, last_seen) "
                   "VALUES (?,?,?,?,?,?)", (NID, mac, host, c, NOW - 86400, NOW - 3600))
    db.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?)",
               (NID, TV, "1.1.1.1", 443, "tcp", 100, 60 * MB, t, t + 3600))
    db.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?)",
               (NID, TV, "2.2.2.2", 443, "tcp", 10, 1000, t, t + 3600))
    db.execute("INSERT INTO device_countries VALUES (?,?,?,?)", (NID, TV, "CN", t + 100))
    db.execute("INSERT INTO alerts (ts, network_id, mac, ip, kind, severity, name, detail) "
               "VALUES (?,?,?,?,?,?,?,?)", (t + 100, NID, TV, "192.168.1.21", "new_country",
                                            "warn", "living-room-tv", "CN"))
    st.commit()
    return st


@pytest.fixture
def st(tmp_path):
    s = seed(tmp_path / "t.db")
    yield s
    s.close()


# -- app matching ----------------------------------------------------------------

def test_app_matching_and_shared_cdns():
    assert insights.app_for("ipv4-c001.lax.nflxvideo.net") == "Netflix"
    assert insights.app_for("rr3---sn-abc.googlevideo.com") == "YouTube"
    assert insights.app_for("audio-ak-spotify-com.akamaized.net") == "Spotify"
    for shared in ("a1.akamaized.net", "d1.cloudfront.net", "x.fastly.net",
                   "fonts.googleapis.com", "scontent.fbcdn.net", "graph.facebook.com",
                   "mask.icloud.com", "s3.amazonaws.com"):
        assert insights.app_for(shared) is None, shared
    assert insights.app_for("") is None


def test_no_app_is_identified_by_shared_infrastructure():
    m = insights.app_matcher()
    cdn_companies = {"Akamai", "Fastly", "Cloudflare", "Amazon", "Amazon (AWS)", "Google",
                     "Edgio (Limelight)", "Microsoft (Azure)"}
    for dom, app in m.suffixes.items():
        assert not any(dom == s or dom.endswith("." + s) and len(dom.split(".")) <= 2
                       for s in insights.SHARED_INFRA), dom
        lab = knowledge.classify(dom)
        assert lab.known, f"{dom} ({app}) should be in domains.json"
        assert not (lab.category == "cdn" and lab.company in cdn_companies), dom
        assert m.category(app) in knowledge.knowledge_base().categories


def test_attribute_minutes_rules():
    # one touch, then a long stream: keeps counting while traffic continues
    b = {m: 5000 for m in range(100, 160)}
    out = insights.attribute_minutes([(100, "Netflix")], b)
    assert len(out["Netflix"]) == 60
    # a gap > 5 minutes ends the session; later traffic without a touch is unattributed
    b = {**{m: 5000 for m in range(0, 10)}, **{m: 5000 for m in range(20, 30)}}
    out = insights.attribute_minutes([(0, "YouTube")], b)
    assert sorted(out["YouTube"]) == list(range(10))
    # two apps touched together split the bytes
    out = insights.attribute_minutes([(0, "A"), (0, "B")], {0: 1000})
    assert out["A"][0] == out["B"][0] == 500
    # a touch counts as a minute even with little traffic; small traffic isn't activity
    out = insights.attribute_minutes([(5, "A")], {5: 10, 8: 10})
    assert sorted(out["A"]) == [5]


def test_app_usage_end_to_end(st):
    u = insights.app_usage(st, NID, days=7, now=NOW)
    devs = {d["mac"]: d for d in u["devices"]}
    tv = {a["app"]: a for a in devs[TV]["apps"]}
    assert tv["Netflix"]["minutes"] == 60
    assert tv["YouTube"]["minutes"] == 10
    assert tv["Netflix"]["bytes"] == 60 * (MB + 10_000)
    assert tv["Netflix"]["days"][0]["date"] == "2026-12-04"
    assert tv["Netflix"]["first"] == local(2026, 12, 4, 20, 0)
    assert "Netflix" not in {a["app"] for a in devs[TV]["apps"] if a["minutes"] == 0}
    phone = {a["app"]: a for a in devs[PHONE]["apps"]}
    assert set(phone) == {"TikTok"} and phone["TikTok"]["minutes"] == 20
    assert devs[PHONE]["name"] == "Apple"                     # falls back to maker
    # device filter and window
    only = insights.app_usage(st, NID, mac=PHONE.upper(), days=7, now=NOW)
    assert [d["mac"] for d in only["devices"]] == [PHONE]
    assert insights.app_usage(st, NID, days=0.5, now=NOW)["devices"][0]["mac"] == PHONE
    rows = insights.app_usage_rows(u)
    assert {r["app"] for r in rows} == {"Netflix", "YouTube", "TikTok"}


# -- companies and privacy -------------------------------------------------------

def test_companies_contacts_and_bytes(st):
    res = insights.companies(st, NID)
    by = {c["company"]: c for c in res["companies"]}
    assert by["Samsung"]["contacts"] == 20 and by["Samsung"]["risk"] == "high"
    assert by["Netflix"]["contacts"] == 5
    assert by["Netflix"]["bytes"] == 60 * MB + 100            # flow named via dns_answers
    assert by["Google"]["devices"] == ["Apple"]
    assert res["unattributed_bytes"] == 1010
    assert res["unclassified_contacts"] == 12                 # weird-thing x9 + printer.local
    windowed = {c["company"]: c for c in insights.companies(st, NID, days=7, now=NOW)["companies"]}
    assert windowed["Samsung"]["contacts"] == 10


def test_privacy_score_formula(st):
    res = insights.privacy(st, NID, days=7, now=NOW)
    tv = next(d for d in res["devices"] if d["mac"] == TV)
    # 13 contacts: 10 tracking (Samsung ACR), 2 Netflix video, 1 YouTube
    expected = round(100 - (100 * 1.0 * 10 / 13) - 10 - 2)
    assert tv["score"] == expected and tv["grade"] == "poor"
    assert any("tracking" in r and "Samsung" in r for r in tv["reasons"])
    assert any("high-risk" in r for r in tv["reasons"])
    phone = next(d for d in res["devices"] if d["mac"] == PHONE)
    assert phone["score"] is None and phone["grade"] == "not enough data"
    clean = insights.score_device(__import__("collections").Counter({"nflxvideo.net": 10}))
    assert clean["score"] == 100 and clean["grade"] == "good"
    assert "formula" in res and "tracking" in res["formula"]


# -- digest ------------------------------------------------------------------------

def test_digest_build_and_render(st):
    d = digest.build(st, NID, days=7, now=NOW)
    assert d["total_bytes"] > d["previous_total_bytes"] > 0
    assert d["busiest"][0]["name"] == "living-room-tv"
    assert [n["mac"] for n in d["new_devices"]] == [PHONE]
    assert d["new_countries"][0]["code"] == "CN"
    assert d["alerts"]["count"] == 1
    tvp = next(c for c in d["privacy_changes"] if c["mac"] == TV)
    assert tvp["previous"] == 100 and tvp["score"] < 50
    assert [u["mac"] for u in d["unusual_hours"]] == [PHONE]
    text = digest.render(d)
    for needle in ("living-room-tv", "Netflix 1 h 00 min", "TikTok 20 min", "China",
                   "privacy score worsened 100 ->", "midnight", "up "):
        assert needle in text, needle
    json.dumps(d)


def test_digest_empty_store(tmp_path):
    s = Store(tmp_path / "e.db")
    assert "No data" in digest.render(digest.build(s))
    s.close()


# -- knowledge base, overrides, unknown --------------------------------------------

def test_knowledge_base_size_and_shape():
    kbase = knowledge.knowledge_base()
    assert len(kbase.domains) >= 500
    for dom, e in kbase.domains.items():
        assert dom == dom.lower().strip(".") and " " not in dom, dom
        assert e["category"] in kbase.categories, dom
        assert e.get("company"), dom
    assert knowledge.classify("xboxlive.com").category == "gaming"
    assert knowledge.classify("captive.apple.com").category == "connectivity"
    assert knowledge.classify("tvinteractive.tv").risk == "high"          # Vizio ACR
    assert knowledge.classify("www.apple.com").category == "services"     # unchanged


@pytest.fixture
def local_kb(tmp_path, monkeypatch):
    path = tmp_path / "domains.local.json"
    monkeypatch.setattr(knowledge, "local_path", lambda: path)
    knowledge.reload()
    yield path
    knowledge.reload()


def test_local_override_merges_and_wins(local_kb):
    local_kb.write_text(json.dumps({"domains": {
        "weird-thing.example.org": {"company": "Weird Co", "category": "telemetry"},
        "nflxvideo.net": {"company": "Mine", "category": "video"}}}))
    knowledge.reload()
    assert knowledge.classify("a.weird-thing.example.org").company == "Weird Co"
    assert knowledge.classify("nflxvideo.net").company == "Mine"
    assert knowledge.classify("doubleclick.net").company == "Google"
    local_kb.write_text("not json")
    knowledge.reload()
    assert knowledge.classify("nflxvideo.net").company == "Netflix"


def test_label_domain_and_unknown(st, local_kb, monkeypatch, tmp_path, capsys):
    rows = kb.unknown_domains(st, NID)
    assert rows[0]["domain"] == "example.org" and rows[0]["contacts"] == 9
    assert all(not r["domain"].endswith(".local") for r in rows)
    assert kb.base_domain("a.b.example.co.uk") == "example.co.uk"

    with pytest.raises(ValueError):
        kb.label_domain("weird-thing.example.org", "X", "nonsense")
    kb.label_domain("Weird-Thing.Example.org.", "Weird Co", "telemetry")
    assert json.loads(local_kb.read_text())["domains"]["weird-thing.example.org"]["company"] \
        == "Weird Co"
    assert knowledge.classify("cdn.weird-thing.example.org").category == "telemetry"
    assert kb.unknown_domains(st, NID) == []

    monkeypatch.setattr(store_mod, "DEFAULT_DB", st.path)
    cli.main(["label-domain", "other.example.net", "--company", "Other", "--category", "ads"])
    assert "Other" in capsys.readouterr().out
    cli.main(["label-domain", "other.example.net", "--remove"])
    assert not knowledge.classify("other.example.net").known
    cli.main(["classify", "weird-thing.example.org"])
    assert "Weird Co" in capsys.readouterr().out


# -- export -----------------------------------------------------------------------------

def test_parse_since():
    assert export.parse_since("7d", now=1000.0 + 7 * 86400) == 1000.0
    assert export.parse_since("2h", now=7200.0) == 0.0
    assert export.parse_since("2026-12-04") == local(2026, 12, 4)
    assert export.parse_since(None) is None
    with pytest.raises(ValueError):
        export.parse_since("last tuesday")


@pytest.mark.parametrize("what", export.WHAT)
def test_export_every_kind(st, what):
    nid, rows = export.collect(st, what, NID)
    assert nid == NID and rows, what
    text = export.render(rows, "csv")
    parsed = list(csv.DictReader(io.StringIO(text)))
    assert len(parsed) == len(rows)
    data = json.loads(export.render(rows, "json", {"what": what}))
    assert data["count"] == len(rows) and data["what"] == what


def test_export_contents_and_since(st):
    _, events = export.collect(st, "events", NID)
    assert any(e["host"] == "ipv4-c001.lax.nflxvideo.net" and e["remote_ip"] == "1.1.1.1"
               for e in events)                                       # host filled in
    _, recent = export.collect(st, "events", NID, since=local(2026, 12, 5))
    assert {e["mac"] for e in recent} == {PHONE}
    _, devs = export.collect(st, "devices", NID)
    tv = next(d for d in devs if d["mac"] == TV)
    assert tv["bytes_down"] == 60 * MB + 1000 and tv["countries"] == "CN"
    _, doms = export.collect(st, "domains", NID)
    assert any(d["host"] == "samsungacr.com" and d["category"] == "tracking" for d in doms)
    with pytest.raises(ValueError):
        export.collect(st, "everything", NID)


def test_export_command_writes_file(st, tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "DEFAULT_DB", st.path)
    out = tmp_path / "apps.json"
    cli.main(["export", "--what", "apps", "--format", "json", "--network", NID, "-o", str(out)])
    data = json.loads(out.read_text())
    assert data["what"] == "apps" and data["network_id"] == NID


# -- ask (mocked HTTP) --------------------------------------------------------------

class _Resp:
    def __init__(self, payload):
        self.payload = payload

    def read(self):
        return json.dumps(self.payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_ask_context_is_aggregated_only(st):
    ctx = ask.build_context(st, NID, days=2, now=NOW)
    blob = json.dumps(ctx)
    for secret in (TV, PHONE, "192.168.1.21", "192.168.1.40", "1.1.1.1", "printer.local"):
        assert secret not in blob, secret
    tv = next(d for d in ctx["devices"] if d["name"] == "living-room-tv")
    assert tv["apps_estimated"][0]["app"] == "Netflix"
    assert tv["top_domains"][0]["domain"] == "acr-us.samsungacr.com"
    assert any(k.endswith("20:00") for k in tv["bytes_by_hour"])
    # The real network label (often the Wi-Fi name) is opt-in; default is generic.
    assert ctx["network"] == "Home 1"
    named = ask.build_context(st, NID, days=2, now=NOW, include_network_name=True)
    assert named["network"] == "Home"
    assert any("China" in a["text"] for a in ctx["alerts"])


def test_ask_request_and_send(st, monkeypatch):
    seen = {}

    def fake_urlopen(req, timeout=None):
        seen["url"] = req.full_url
        seen["headers"] = {k.lower(): v for k, v in req.header_items()}
        seen["body"] = json.loads(req.data)
        return _Resp({"content": [{"type": "thinking", "thinking": ""},
                                  {"type": "text", "text": "The TV watched Netflix."}],
                      "stop_reason": "end_turn"})

    monkeypatch.setattr(ask, "_urlopen", fake_urlopen)
    body = ask.build_request("what did the TV do?", ask.build_context(st, NID, now=NOW))
    assert ask.send(body, "sk-test") == "The TV watched Netflix."
    assert seen["url"] == "https://api.anthropic.com/v1/messages"
    h = seen["headers"]
    assert h["x-api-key"] == "sk-test" and h["anthropic-version"] == ask.API_VERSION
    assert h["anthropic-beta"] == ask.FALLBACK_BETA
    b = seen["body"]
    assert b["model"] == "claude-sonnet-5-5" and b["fallbacks"] == "default"
    assert "temperature" not in b and b["messages"][0]["role"] == "user"
    assert "what did the TV do?" in b["messages"][0]["content"]
    assert "sk-test" not in ask.preview(body)

    other = ask.build_request("q", {}, model="claude-haiku-5-5")
    assert "fallbacks" not in other


def test_ask_errors(monkeypatch):
    body = ask.build_request("q", {})

    def http_err(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {},
                                     io.BytesIO(b'{"type":"error","error":{"type":'
                                                b'"authentication_error","message":"bad key"}}'))
    monkeypatch.setattr(ask, "_urlopen", http_err)
    with pytest.raises(ask.AskError, match="401.*bad key.*ANTHROPIC_API_KEY"):
        ask.send(body, "sk-x")

    monkeypatch.setattr(ask, "_urlopen", lambda r, timeout=None: _Resp(
        {"content": [], "stop_reason": "refusal"}))
    with pytest.raises(ask.AskError, match="declined"):
        ask.send(body, "sk-x")

    def down(req, timeout=None):
        raise urllib.error.URLError("no route")
    monkeypatch.setattr(ask, "_urlopen", down)
    with pytest.raises(ask.AskError, match="Could not reach"):
        ask.send(body, "sk-x")
    with pytest.raises(ask.AskError, match="not set"):
        ask.send(body, "")


def test_ask_command_flow(st, monkeypatch, capsys):
    monkeypatch.setattr(store_mod, "DEFAULT_DB", st.path)
    calls = []
    monkeypatch.setattr(ask, "_urlopen", lambda req, timeout=None: calls.append(req) or _Resp(
        {"content": [{"type": "text", "text": "ANSWER-42"}], "stop_reason": "end_turn"}))

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(SystemExit) as e:
        cli.main(["ask", "what happened?"])
    assert "ANTHROPIC_API_KEY" in str(e.value)

    cli.main(["ask", "--show-context", "what happened?"])         # works without a key
    assert "exactly what will be sent" in capsys.readouterr().out and not calls

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret-value")
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    cli.main(["ask", "what happened?"])
    assert "Not sent" in capsys.readouterr().out and not calls

    cli.main(["ask", "--yes", "--model", "claude-opus-5-5", "what happened?"])
    out = capsys.readouterr().out
    assert "ANSWER-42" in out and "sk-secret-value" not in out
    assert json.loads(calls[0].data)["model"] == "claude-opus-5-5"


# -- commands and API routes --------------------------------------------------------

def test_commands_print(st, monkeypatch, capsys):
    monkeypatch.setattr(store_mod, "DEFAULT_DB", st.path)
    cli.main(["apps", "--days", "30", "--device", "living-room-tv"])
    out = capsys.readouterr().out
    assert "Netflix" in out and "TikTok" not in out
    cli.main(["apps", "--json", "--device", PHONE])
    assert json.loads(capsys.readouterr().out)["devices"][0]["mac"] == PHONE
    cli.main(["companies", "--privacy"])
    out = capsys.readouterr().out
    assert "Samsung" in out and "Privacy score" in out and "Formula" in out
    cli.main(["privacy", "--json"])
    assert json.loads(capsys.readouterr().out)["devices"]
    cli.main(["digest", "--days", "30"])
    assert "whatsrunning digest" in capsys.readouterr().out
    cli.main(["digest", "--json"])
    assert "total_bytes" in json.loads(capsys.readouterr().out)
    cli.main(["unknown", "--limit", "5"])
    assert "example.org" in capsys.readouterr().out


def test_api_routes(st, tmp_path):
    import http.client
    import threading
    srv = server.make_server(server.ApiContext(db_path=st.path), "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    def get(path):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        return json.loads(r.read())

    try:
        apps = get(f"/api/apps?mac={TV}&days=3650")
        assert apps["devices"][0]["mac"] == TV
        assert {c["company"] for c in get("/api/companies")["companies"]} >= {"Samsung"}
        assert get("/api/privacy")["devices"]
        d = get("/api/digest?days=3650")
        assert "text" in d and "network_id" in d
        assert get("/api/apps?days=bogus")["days"] == 7
    finally:
        srv.shutdown()
        srv.server_close()
