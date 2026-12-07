from datetime import datetime

from detector.findings import Finding, SourceFile
from detector.report import to_markdown
from detector.scanner import scan


def test_report_contains_findings_and_no_secrets():
    key = "sk-proj-" + "a" * 40
    r = scan([SourceFile("src/a.js", f"k='{key}'", "zip"), SourceFile("src/b.js", f"k='{key}'", "zip")])
    md = to_markdown(r, skipped=[("big.js", "1MB 초과")], ai_used=True, now=datetime(2026, 12, 7, 10, 0))
    assert key not in md
    assert "🔴 위험" in md and "src/a.js:1" in md and "big.js" in md and "AI 정밀 검사: 사용" in md
    assert "2026-12-07 10:00" in md and "src/b.js:1" in md  # 외 N곳


def test_report_empty():
    md = to_markdown(scan([SourceFile("src/a.js", "let a=1", "zip")]))
    assert "발견된 문제가 없어요" in md and "AI 정밀 검사: 사용 안 함" in md


def test_report_includes_extra_ai_findings_and_notes():
    r = scan([SourceFile("src/a.js", "let a=1", "zip")])
    ai = Finding(rule_id="ai", title="AI가 찾은 문제", severity="warning", file="src/a.js", line=1, snippet="let a=1",
                 file_kind="unknown", why="w", fix="f", source="ai")
    md = to_markdown(r, extra=[ai], notes=["파일이 많아서 처음 30개까지만 검사했어요."])
    assert "AI가 찾은 문제" in md and "🤖 AI" in md and "30개" in md
    assert "발견된 문제가 없어요" not in md
