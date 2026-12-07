import json

import httpx
import pytest

from detector.fetcher import MAX_FILES, FetchError, fetch_site, sourcemap_findings
from detector.findings import SourceFile
from detector.scanner import scan


def public(host):
    return ["93.184.216.34"]


def mock(routes: dict) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        body = routes.get(request.url.path)
        if body is None:
            return httpx.Response(404)
        if isinstance(body, httpx.Response):
            return body
        ctype = "text/html" if request.url.path.endswith("/") else "application/javascript"
        return httpx.Response(200, text=body, headers={"content-type": ctype})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_collects_inline_and_same_site_scripts():
    r = fetch_site("https://game.example.com/", client=mock({
        "/": '<script>let score=0</script><script src="/assets/app.js"></script>'
             '<script src="https://unpkg.com/react"></script><script src="https://cdn.other-site.net/x.js"></script>',
        "/assets/app.js": 'import("./chunk-1.js")',
        "/assets/chunk-1.js": "var k=1",
    }), resolver=public)
    paths = [f.path for f in r.files]
    assert "https://game.example.com/" in paths
    assert "https://game.example.com/assets/app.js" in paths
    assert "https://game.example.com/assets/chunk-1.js" in paths
    assert not any("unpkg" in p or "other-site" in p for p in paths)
    assert all(f.origin == "url" for f in r.files)


def test_subdomain_scripts_are_same_site():
    r = fetch_site("https://www.mygame.co.kr/", client=mock({
        "/": '<script src="https://static.mygame.co.kr/app.js"></script><script src="https://evil.co.kr/x.js"></script>',
        "/app.js": "var a", "/x.js": "var b",
    }), resolver=public)
    paths = [f.path for f in r.files]
    assert "https://static.mygame.co.kr/app.js" in paths and "https://evil.co.kr/x.js" not in paths


def test_modulepreload_links_collected():
    r = fetch_site("https://g.example.com/", client=mock({
        "/": '<link rel="modulepreload" href="/assets/vendor.js"><script type="module" src="/assets/index.js"></script>',
        "/assets/vendor.js": "v", "/assets/index.js": "i",
    }), resolver=public)
    assert {"https://g.example.com/assets/vendor.js", "https://g.example.com/assets/index.js"} <= {f.path for f in r.files}


def test_sourcemap_sources_included():
    key = "sk-ant-api03-" + "b" * 40
    r = fetch_site("https://g.example.com/", client=mock({
        "/": '<script src="/a.js"></script>',
        "/a.js": "x\n//# sourceMappingURL=a.js.map",
        "/a.js.map": json.dumps({"sources": ["../src/App.jsx", "../node_modules/react/index.js"],
                                 "sourcesContent": [f"const k='{key}'", "react"]}),
    }), resolver=public)
    assert any(f.path.endswith("#../src/App.jsx") for f in r.files)
    assert not any("node_modules" in f.path for f in r.files)
    assert r.sourcemaps == ["https://g.example.com/a.js.map"]
    sm = sourcemap_findings(r)
    assert sm[0].rule_id == "url.public_sourcemap" and sm[0].severity == "warning"
    assert any(f.rule_id == "secret.anthropic" for f in scan(r.files, mode="url").findings)


def test_sourcemap_guessed_without_comment():
    r = fetch_site("https://g.example.com/", client=mock({
        "/": '<script src="/a.js"></script>', "/a.js": "x",
        "/a.js.map": json.dumps({"sources": ["src/a.ts"], "sourcesContent": ["let a"]}),
    }), resolver=public)
    assert r.sourcemaps == ["https://g.example.com/a.js.map"]


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "0.0.0.0"])
def test_private_ip_rejected(ip):
    with pytest.raises(FetchError):
        fetch_site("http://internal.example.com/", client=mock({"/": ""}), resolver=lambda h: [ip])


def test_ip_literal_url_rejected():
    with pytest.raises(FetchError):
        fetch_site("http://127.0.0.1:8501/", client=mock({"/": ""}))


def test_redirect_to_private_blocked():
    def handler(request):
        if request.url.host == "a.example.com":
            return httpx.Response(302, headers={"location": "http://evil.example.com/"})
        return httpx.Response(200, text="<html></html>")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(FetchError):
        fetch_site("https://a.example.com/", client=client,
                   resolver=lambda h: ["10.0.0.1"] if h.startswith("evil") else ["93.184.216.34"])


def test_redirect_to_public_followed():
    def handler(request):
        if request.url.path == "/old":
            return httpx.Response(301, headers={"location": "/new/"})
        return httpx.Response(200, text="<script>let a=1</script>", headers={"content-type": "text/html"})
    r = fetch_site("https://a.example.com/old", client=httpx.Client(transport=httpx.MockTransport(handler)), resolver=public)
    assert r.files[0].path == "https://a.example.com/new/"


def test_non_http_scheme_rejected():
    with pytest.raises(FetchError):
        fetch_site("file:///etc/passwd")


def test_main_page_error_raises_korean_message():
    with pytest.raises(FetchError, match="페이지"):
        fetch_site("https://g.example.com/", client=mock({}), resolver=public)


def test_file_limit():
    html = "".join(f'<script src="/s{i}.js"></script>' for i in range(40))
    r = fetch_site("https://g.example.com/", client=mock({"/": html, **{f"/s{i}.js": "x" for i in range(40)}}), resolver=public)
    assert len(r.files) <= MAX_FILES and any("30" in n for n in r.notes)


def test_oversized_script_skipped_with_note():
    big = httpx.Response(200, content=b"a" * (5 * 1024 * 1024 + 10), headers={"content-type": "application/javascript"})
    r = fetch_site("https://g.example.com/", client=mock({"/": '<script src="/big.js"></script>', "/big.js": big}), resolver=public)
    assert not any(f.path.endswith("big.js") for f in r.files) and any("big.js" in n for n in r.notes)
