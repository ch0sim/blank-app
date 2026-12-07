"""규칙의 공통 구조와 헬퍼."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass
from typing import Callable, Iterable, Literal

from detector.findings import FileKind, Severity, SourceFile

ALL_KINDS: frozenset[FileKind] = frozenset({"client", "server", "config", "unknown"})
CLIENTISH: frozenset[FileKind] = frozenset({"client", "unknown"})


@dataclass
class Match:
    start: int
    end: int
    secret: str | None = None
    severity: Severity | None = None  # 지정하면 파일 종류와 상관없이 이 위험도를 쓴다
    title: str | None = None
    why: str | None = None
    fix: str | None = None


@dataclass
class ScanContext:
    files: list[SourceFile]
    kinds: dict[str, FileKind]
    mode: Literal["source", "url"] = "source"

    def kind(self, f: SourceFile) -> FileKind:
        return self.kinds.get(f.path, "unknown")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity_client: Severity
    severity_server: Severity | None  # None이면 서버·설정 파일에서는 보고하지 않는다
    kinds: frozenset[FileKind]
    check: Callable[[SourceFile, ScanContext], Iterable[Match]]
    why: str
    fix: str
    why_server: str | None = None


def basename(path: str) -> str:
    return posixpath.basename(path.split("#")[-1].split("?")[0])


def is_dotenv(path: str) -> bool:
    return basename(path).startswith(".env")


def arg_range(text: str, open_idx: int, limit: int = 800) -> tuple[int, int]:
    """text[open_idx]가 여는 괄호일 때, 짝이 맞는 닫는 괄호까지의 범위(최대 limit자)."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack: list[str] = []
    quote: str | None = None
    end = min(len(text), open_idx + limit)
    i = open_idx
    while i < end:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return open_idx, i + 1
        i += 1
    return open_idx, end
