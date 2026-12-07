"""규칙을 실행해서 Finding 목록을 만든다."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from detector.classify import classify
from detector.findings import SEVERITY_ORDER, FileKind, Finding, SourceFile, snippet_at
from detector.rules import ALL_RULES, Match, Rule, ScanContext
from detector.rules.base import is_dotenv

_SERVERISH = ("server", "config")
_REVOKE_EXCLUDE = {"secret.firebase_open_rules", "secret.supabase_anon", "secret.firebase_config"}


@dataclass
class ScanResult:
    findings: list[Finding]
    files_scanned: int
    kinds: dict[str, FileKind]
    secrets: list[str] = field(default_factory=list)  # 원문. AI 전송 전 가리기용, 화면 출력 금지


def _severity(rule: Rule, match: Match, kind: FileKind):
    if match.severity is not None:
        return match.severity
    return rule.severity_server if kind in _SERVERISH else rule.severity_client


def scan(files: list[SourceFile], mode: Literal["source", "url"] = "source") -> ScanResult:
    kinds: dict[str, FileKind] = {f.path: classify(f.path, f.text, f.origin) for f in files}
    ctx = ScanContext(files=files, kinds=kinds, mode=mode)

    raw: list[tuple[Rule, Match, SourceFile]] = []
    for f in files:
        kind = kinds[f.path]
        for rule in ALL_RULES:
            if kind in rule.kinds:
                raw.extend((rule, m, f) for m in rule.check(f, ctx))

    secrets = sorted({m.secret for _, m, _ in raw if m.secret} | _dotenv_values(files))
    findings: list[tuple[Finding, str | None]] = []
    seen: set[tuple[str, str, int | None]] = set()
    for rule, m, f in raw:
        kind = kinds[f.path]
        sev = _severity(rule, m, kind)
        if sev is None:
            continue
        line, col, snip = snippet_at(f.text, m.start, m.end, secrets)
        key = (rule.id, f.path, line if col is None else col)
        if key in seen:
            continue
        seen.add(key)
        why = m.why or (rule.why_server if kind in _SERVERISH and rule.why_server else rule.why)
        findings.append((Finding(
            rule_id=rule.id, title=m.title or rule.title, severity=sev, file=f.path, line=line,
            snippet=snip, file_kind=kind, why=why, fix=m.fix or rule.fix, column=col,
        ), m.group_key or m.secret))

    return ScanResult(findings=_group_and_sort(findings), files_scanned=len(files), kinds=kinds, secrets=secrets)


_DOTENV_LINE = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*['\"]?([^'\"\n#]*)", re.M)


def _dotenv_values(files: list[SourceFile]) -> set[str]:
    """.env 파일의 값은 무엇이든 화면에 그대로 보이면 안 되므로 모두 가린다."""
    values: set[str] = set()
    for f in files:
        if is_dotenv(f.path):
            for v in _DOTENV_LINE.findall(f.text):
                v = v.strip()
                # 'production', 'true' 같은 평범한 단어까지 가리면 코드 조각이 읽기 어려워진다.
                if len(v) >= 8 and not re.fullmatch(r"[a-z]+", v):
                    values.add(v)
    return values


def _sort_key(f: Finding):
    return (SEVERITY_ORDER[f.severity], f.file, f.line or 0, f.column or 0)


def _group_and_sort(items: list[tuple[Finding, str | None]]) -> list[Finding]:
    """같은 규칙·같은 값(비밀값이나 변수 이름)은 가장 위험한 곳 하나만 남기고 나머지는 '외 N곳'으로 묶는다."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    out: list[Finding] = []
    for finding, key in items:
        if key:
            groups.setdefault((finding.rule_id, key), []).append(finding)
        else:
            out.append(finding)
    for members in groups.values():
        members.sort(key=_sort_key)
        head = members[0]
        head.extra_locations = [m.location for m in members[1:]]
        out.append(head)
    return sorted(out, key=_sort_key)


def has_critical_secret(result: ScanResult) -> bool:
    """폐기·재발급이 필요한 비밀값이 🔴로 발견됐는지 (화면의 경고 배너용)."""
    return any(
        f.severity == "critical"
        and (f.rule_id.startswith("secret.") or f.rule_id == "env.public_secret")
        and f.rule_id not in _REVOKE_EXCLUDE
        for f in result.findings
    )
