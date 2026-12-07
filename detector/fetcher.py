"""웹 주소를 받아서 페이지가 브라우저로 내려보내는 HTML·JS를 모은다."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from detector.findings import Finding, SourceFile

MAX_FILES = 30
MAX_BYTES = 5 * 1024 * 1024
TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_MAP_SOURCES = 300
CDN_HOSTS = {
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "ajax.googleapis.com",
    "www.googletagmanager.com", "www.google-analytics.com", "code.jquery.com", "esm.sh",
}
_SECOND_LEVEL = {"co", "or", "go", "ac", "ne", "re", "com", "net", "org", "gov", "edu", "pe"}
_CHUNK = re.compile(r"""(?:import\(\s*|\bfrom\s*|\bimport\s*)["'](\.{1,2}/[^"'\s]+\.m?js)["']""")
_MAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)")
_USER_AGENT = "client-exposure-detector/0.1 (security self-check)"

Resolver = Callable[[str], list[str]]


class FetchError(Exception):
    """사용자에게 그대로 보여 줄 수 있는 한국어 메시지를 담는다."""


@dataclass
class FetchResult:
    files: list[SourceFile] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    sourcemaps: list[str] = field(default_factory=list)


def _default_resolver(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except socket.gaierror as e:
        raise FetchError(f"'{host}' 주소를 찾을 수 없어요. 주소를 다시 확인해 주세요.") from e


def _check_host(url: str, resolver: Resolver) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchError("http:// 또는 https:// 로 시작하는 웹 주소만 검사할 수 있어요.")
    host = parts.hostname
    try:
        ips = [str(ipaddress.ip_address(host))]
    except ValueError:
        ips = resolver(host)
    if not ips:
        raise FetchError(f"'{host}' 주소를 찾을 수 없어요.")
    for ip in ips:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
                or addr.is_multicast or addr.is_unspecified):
            raise FetchError("내부망·로컬 주소는 검사할 수 없어요. 인터넷에 공개된 사이트 주소를 넣어 주세요.")


def _site(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class _ScriptCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "script" and a.get("src"):
            self.srcs.append(a["src"])
        elif tag == "link" and (a.get("rel") or "").lower() == "modulepreload" and a.get("href"):
            self.srcs.append(a["href"])


class _Fetcher:
    def __init__(self, client: httpx.Client, resolver: Resolver) -> None:
        self.client = client
        self.resolver = resolver

    def get(self, url: str) -> tuple[str, bytes | None, str]:
        """(최종 URL, 내용 또는 None, None일 때의 사유). 리다이렉트마다 주소를 다시 확인한다."""
        for _ in range(MAX_REDIRECTS + 1):
            _check_host(url, self.resolver)
            req = self.client.build_request("GET", url, headers={"user-agent": _USER_AGENT}, timeout=TIMEOUT)
            resp = self.client.send(req, stream=True, follow_redirects=False)
            try:
                if resp.is_redirect and "location" in resp.headers:
                    url = urljoin(url, resp.headers["location"])
                    continue
                if resp.status_code != 200:
                    return url, None, f"응답 코드 {resp.status_code}"
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > MAX_BYTES:
                        return url, None, "5MB를 넘어서 건너뛰었어요"
                return url, bytes(buf), ""
            finally:
                resp.close()
        raise FetchError("리다이렉트가 너무 많아요.")


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def fetch_site(url: str, *, client: httpx.Client | None = None, resolver: Resolver | None = None) -> FetchResult:
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    _check_host(url, lambda h: ["93.184.216.34"])  # 형식만 먼저 확인 (주소 해석은 요청할 때)
    own_client = client is None
    client = client or httpx.Client()
    f = _Fetcher(client, resolver or _default_resolver)
    result = FetchResult()
    try:
        try:
            page_url, data, reason = f.get(url)
        except httpx.TimeoutException as e:
            raise FetchError("사이트가 10초 안에 응답하지 않았어요.") from e
        except httpx.HTTPError as e:
            raise FetchError("사이트에 연결할 수 없어요. 주소가 맞는지, 사이트가 열려 있는지 확인해 주세요.") from e
        if data is None:
            raise FetchError(f"페이지를 가져오지 못했어요 ({reason}).")
        html = _text(data)
        result.files.append(SourceFile(page_url, html, "url"))
        _collect_scripts(f, page_url, html, result)
    finally:
        if own_client:
            client.close()
    return result


def _collect_scripts(f: _Fetcher, page_url: str, html: str, result: FetchResult) -> None:
    parser = _ScriptCollector()
    parser.feed(html)
    site = _site(urlsplit(page_url).hostname or "")
    queue: list[tuple[str, int]] = []
    seen: set[str] = set()
    for src in parser.srcs:
        queue.append((urljoin(page_url, src), 0))
    limit_noted = False
    while queue:
        script_url, depth = queue.pop(0)
        if script_url in seen:
            continue
        seen.add(script_url)
        host = urlsplit(script_url).hostname or ""
        if host in CDN_HOSTS or _site(host) != site:
            continue
        if len(result.files) >= MAX_FILES:
            if not limit_noted:
                result.notes.append(f"파일이 많아서 처음 {MAX_FILES}개까지만 검사했어요.")
                limit_noted = True
            continue
        try:
            final_url, data, reason = f.get(script_url)
        except (httpx.HTTPError, FetchError) as e:
            result.notes.append(f"{script_url}: 가져오지 못했어요 ({e.__class__.__name__ if isinstance(e, httpx.HTTPError) else e})")
            continue
        if data is None:
            result.notes.append(f"{script_url}: {reason}")
            continue
        text = _text(data)
        result.files.append(SourceFile(final_url, text, "url"))
        _collect_sourcemap(f, final_url, text, result)
        if depth == 0:
            queue.extend((urljoin(final_url, m.group(1)), 1) for m in _CHUNK.finditer(text))


def _collect_sourcemap(f: _Fetcher, js_url: str, js_text: str, result: FetchResult) -> None:
    m = _MAP_COMMENT.search(js_text[-2000:])
    if m and m.group(1).startswith("data:"):
        return
    map_url = urljoin(js_url, m.group(1)) if m else js_url.split("?")[0] + ".map"
    try:
        _, data, _ = f.get(map_url)
    except (httpx.HTTPError, FetchError):
        return
    if data is None:
        return
    try:
        sm = json.loads(data)
        sources, contents = sm.get("sources") or [], sm.get("sourcesContent") or []
    except (json.JSONDecodeError, AttributeError):
        return
    result.sourcemaps.append(map_url)
    added = 0
    for name, content in zip(sources, contents):
        if not content or "node_modules" in str(name) or added >= MAX_MAP_SOURCES:
            continue
        result.files.append(SourceFile(f"{map_url}#{name}", content, "url"))
        added += 1


def sourcemap_findings(result: FetchResult) -> list[Finding]:
    return [
        Finding(
            rule_id="url.public_sourcemap",
            title="소스맵이 공개되어 원본 코드가 그대로 보여요",
            severity="warning",
            file=map_url,
            line=None,
            snippet="",
            file_kind="client",
            why=("배포된 사이트에 소스맵(.map) 파일이 함께 올라가 있어요. 이 파일이 있으면 압축된 JS가 아니라 "
                 "내가 짠 원본 코드(주석 포함)를 누구나 그대로 볼 수 있어요. 숨겨 둔 로직이나 키를 찾기가 훨씬 쉬워져요."),
            fix=("배포용 빌드에서 소스맵을 끄거나, 소스맵을 서버에 올리지 마세요.\n\n"
                 "- Vite: `vite.config.js`의 `build.sourcemap`을 `false`로 (기본값이 false예요)\n"
                 "- Next.js: `next.config.js`에서 `productionBrowserSourceMaps: false`\n"
                 "- Create React App: 빌드할 때 `GENERATE_SOURCEMAP=false`\n\n"
                 "소스맵을 숨겨도 브라우저 코드는 결국 보인다는 점은 같아요. 비밀값과 중요한 판단은 서버로 옮기는 게 근본 해결이에요."),
        )
        for map_url in result.sourcemaps
    ]
