"""검사 결과를 마크다운 보고서로 만든다."""
from __future__ import annotations

from datetime import datetime
from typing import Iterable

from detector.findings import KIND_LABEL, SEVERITY_LABEL, SEVERITY_ORDER, Finding
from detector.scanner import ScanResult


def merged_findings(result: ScanResult, extra: Iterable[Finding] = ()) -> list[Finding]:
    return sorted(
        [*result.findings, *extra],
        key=lambda f: (SEVERITY_ORDER[f.severity], f.source != "rule", f.file, f.line or 0),
    )


def _finding_md(f: Finding) -> str:
    badge = " 🤖 AI" if f.source == "ai" else ""
    parts = [f"### {SEVERITY_LABEL[f.severity]}{badge} {f.title}", "",
             f"- 위치: `{f.location}` ({KIND_LABEL[f.file_kind]})"]
    if f.extra_locations:
        parts.append(f"- 같은 문제가 있는 다른 곳 ({len(f.extra_locations)}곳): " +
                     ", ".join(f"`{loc}`" for loc in f.extra_locations))
    if f.snippet:
        parts += ["", "```", f.snippet, "```"]
    parts += ["", "**왜 위험한가요?**", "", f.why, "", "**어떻게 고치나요?**", "", f.fix, ""]
    return "\n".join(parts)


def to_markdown(
    result: ScanResult,
    *,
    extra: Iterable[Finding] = (),
    skipped: Iterable[tuple[str, str]] = (),
    notes: Iterable[str] = (),
    ai_used: bool = False,
    now: datetime | None = None,
) -> str:
    findings = merged_findings(result, extra)
    now = now or datetime.now()
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    lines = [
        "# 클라이언트 노출 보안 점검 보고서",
        "",
        f"- 검사 일시: {now:%Y-%m-%d %H:%M}",
        f"- 검사한 파일: {result.files_scanned}개",
        f"- AI 정밀 검사: {'사용' if ai_used else '사용 안 함'}",
        "",
        "## 요약",
        "",
        " / ".join(f"{SEVERITY_LABEL[s]} {counts[s]}개" for s in SEVERITY_ORDER),
        "",
    ]
    if not findings:
        lines += ["규칙상 발견된 문제가 없어요. 단, 서버 쪽 검증까지 보장하진 않아요.", ""]
    for sev in SEVERITY_ORDER:
        group = [f for f in findings if f.severity == sev]
        if group:
            lines += [f"## {SEVERITY_LABEL[sev]}", ""]
            lines += [_finding_md(f) for f in group]
    skipped = list(skipped)
    if skipped:
        lines += ["## 건너뛴 파일", ""] + [f"- `{p}`: {why}" for p, why in skipped] + [""]
    notes = list(notes)
    if notes:
        lines += ["## 참고", ""] + [f"- {n}" for n in notes] + [""]
    lines += ["---", "이 보고서는 정적 분석 결과예요. 코드를 실행하거나 실제로 공격해 보지 않았어요."]
    return "\n".join(lines)
