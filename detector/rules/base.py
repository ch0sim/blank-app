"""규칙의 공통 구조와 헬퍼."""
from __future__ import annotations

import posixpath
import re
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
    group_key: str | None = None  # 같은 값이면 '외 N곳'으로 묶는다 (없으면 secret으로 묶음)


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


CURRENCY_WORDS = {
    "score", "scores", "highscore", "point", "points", "coin", "coins", "gold", "gem", "gems",
    "money", "balance", "credit", "credits", "exp", "xp", "level", "rank", "reward", "rewards",
    "win", "wins", "diamond", "diamonds", "cash", "ruby", "rubies", "ticket", "tickets",
}
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_STRING = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`")


def split_words(ident: str) -> list[str]:
    """playerScore → ['player', 'score'], total_coins → ['total', 'coins']."""
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", ident).replace("$", "_").split("_")
    return [p.lower() for p in parts if p]


def currency_word(text: str, *, include_strings: bool) -> str | None:
    """text 안의 이름 중 마지막 낱말이 재화 단어인 것을 하나 돌려준다."""
    if not include_strings:
        text = _STRING.sub(" ", text)
    else:
        text = text.replace("/", " ")
    for m in _IDENT.finditer(text):
        words = split_words(m.group(0))
        if words and words[-1] in CURRENCY_WORDS:
            return m.group(0)
    return None
