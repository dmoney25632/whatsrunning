"""The dashboard page itself: security headers, no external resources, and
static checks that API data can only ever reach the page as text."""

import http.client
import re
import shutil
import subprocess
import threading

import pytest

from whatsrunning import server


def _page() -> str:
    return server._dashboard_html().decode()


def _script(html: str) -> str:
    m = re.search(r'<script nonce="__CSP_NONCE__">(.*?)</script>', html, re.S)
    assert m, "the page keeps its script inline, marked for the CSP nonce"
    return m.group(1)


def _serve(ctx=None):
    srv = server.make_server(ctx or (lambda: {"devices": {}}), "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _get(port, path="/"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
    r = c.getresponse()
    body = r.read()
    headers = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, headers, body.decode()


# -- served page ---------------------------------------------------------------

def test_page_has_strict_csp_with_fresh_nonce_and_no_framing():
    srv, port = _serve()
    try:
        status, headers, body = _get(port, "/")
        status2, headers2, _ = _get(port, "/")
    finally:
        srv.shutdown()
        srv.server_close()
    assert status == 200 and status2 == 200
    csp = headers["content-security-policy"]
    nonce = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", csp).group(1)
    assert len(nonce) >= 16
    assert f"style-src 'nonce-{nonce}'" in csp
    for part in ("default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'",
                 "base-uri 'none'", "form-action 'none'"):
        assert part in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert headers["x-frame-options"] == "DENY"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    # the nonce is fresh per response and every inline block carries it
    assert nonce not in headers2["content-security-policy"]
    assert "__CSP_NONCE__" not in body
    assert body.count(f'nonce="{nonce}"') == 2
    assert len(re.findall(r"<script\b", body)) == 1 and len(re.findall(r"<style\b", body)) == 1


def test_api_responses_cannot_be_framed_either():
    srv, port = _serve()
    try:
        status, headers, _ = _get(port, "/api/stats")
    finally:
        srv.shutdown()
        srv.server_close()
    assert status == 200
    assert headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]


def test_page_loads_nothing_from_outside():
    html = _page()
    urls = set(re.findall(r"""(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s'"<>)]*""", html))
    assert urls <= {"http://www.w3.org/2000/svg"}, urls      # the SVG namespace string only
    assert not re.search(r"<(?:script|img|iframe|link)\b[^>]*\bsrc\s*=", html, re.I)
    assert not re.search(r"<link\b[^>]*stylesheet", html, re.I)
    assert "@import" not in html and "url(" not in html
    assert "@font-face" not in html


# -- untrusted data only as text -----------------------------------------------

def test_script_never_turns_data_into_markup():
    js = _script(_page())
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                   "eval(", "new Function", "createContextualFragment", "DOMParser",
                   "srcdoc", "javascript:"):
        assert banned not in js, banned
    # timers only ever get functions, never strings of code
    assert not re.search(r"set(?:Timeout|Interval)\(\s*['\"`]", js)
    # text goes in through textContent / text nodes
    assert "textContent" in js and "createTextNode" in js


def test_no_inline_event_handlers_or_style_attributes_in_markup():
    html = _page()
    markup = re.sub(r"<script\b.*?</script>", "", html, flags=re.S)
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", markup, re.I)
    assert not re.search(r"<[^>]+\sstyle\s*=", markup, re.I)      # blocked by the CSP anyway


def test_dom_builder_allow_lists_exclude_dangerous_attributes():
    js = _script(_page())
    for name in ("ATTRS", "SVG_ATTRS"):
        m = re.search(name + r" = /\^\((.*?)\)\$/;", js)
        assert m, name
        allowed = m.group(1).split("|")
        for bad in ("style", "src", "srcdoc", "href", "action", "formaction", "xlink:href"):
            assert bad not in allowed, (name, bad)
        assert not any(a.startswith("on") for a in allowed), name
    # links are only ever in-page routes
    assert "function safeHref(v)" in js and "#\\/" in js


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_script_parses(tmp_path):
    f = tmp_path / "app.js"
    f.write_text(_script(_page()), encoding="utf-8")
    r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
