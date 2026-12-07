"""검사 대상 파일과 검사 결과의 데이터 구조, 비밀값 가리기, 코드 조각."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Origin = Literal["zip", "paste", "upload", "url"]
Severity = Literal["critical", "warning", "info"]
FileKind = Literal["client", "server", "config", "unknown"]

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "warning": 1, "info": 2}
SEVERITY_LABEL: dict[str, str] = {"critical": "🔴 위험", "warning": "🟠 주의", "info": "🔵 참고"}
KIND_LABEL: dict[str, str] = {
    "client": "브라우저 코드",
    "server": "서버 코드",
    "config": "설정 파일",
    "unknown": "분류 불확실",
}

LONG_LINE = 500
WINDOW = 120


@dataclass(frozen=True)
class SourceFile:
    path: str
    text: str
    origin: Origin


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int | None
    snippet: str
    file_kind: FileKind
    why: str
    fix: str
    source: Literal["rule", "ai"] = "rule"
    column: int | None = None
    extra_locations: list[str] = field(default_factory=list)

    @property
    def location(self) -> str:
        if self.line is None:
            return self.file
        if self.column is not None:
            return f"{self.file}:{self.line} (위치 {self.column})"
        return f"{self.file}:{self.line}"


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "•" * len(secret)
    return secret[:4] + "•" * (len(secret) - 6) + secret[-2:]


def mask_all(text: str, secrets: list[str]) -> str:
    for s in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(s, mask(s))
    return text


def snippet_at(text: str, start: int, end: int, secrets: list[str]) -> tuple[int, int | None, str]:
    """(줄 번호, 긴 줄이면 열 위치 아니면 None, 비밀값을 가린 코드 조각)."""
    line_no = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end == -1:
        line_end = len(text)
    if line_end - line_start > LONG_LINE:
        lo = max(line_start, start - WINDOW)
        hi = min(line_end, end + WINDOW)
        # 비밀값이 창 경계에서 잘려 일부만 남지 않도록 비밀값 전체를 포함시킨다.
        piece = text[lo:hi]
        for s in secrets:
            idx = text.find(s, max(0, lo - len(s)), hi + len(s))
            if idx != -1 and (idx < lo or idx + len(s) > hi):
                lo, hi = min(lo, idx), max(hi, idx + len(s))
                piece = text[lo:hi]
        snip = ("…" if lo > line_start else "") + piece + ("…" if hi < line_end else "")
        return line_no, start - line_start + 1, mask_all(snip, secrets)
    lines = text.split("\n")
    idx = line_no - 1
    lo, hi = max(0, idx - 2), min(len(lines), idx + 3)
    snip = "\n".join(l if len(l) <= LONG_LINE else l[:LONG_LINE] + "…" for l in lines[lo:hi])
    return line_no, None, mask_all(snip, secrets)
