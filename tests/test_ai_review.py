import json
from types import SimpleNamespace

import anthropic
import httpx
import pytest

from detector.ai_review import DEFAULT_MODEL, ai_review, redact, select_files
from detector.findings import SourceFile
from detector.scanner import scan


class FakeStream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.message


class FakeClient:
    def __init__(self, payload=None, raises=None, stop_reason="end_turn", text=None):
        self.payload, self.raises, self.stop_reason, self.text = payload, raises, stop_reason, text
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self._stream))

    def _stream(self, **kwargs):
        self.calls.append(kwargs)
        if self.raises:
            raise self.raises
        body = self.text if self.text is not None else json.dumps(self.payload)
        return FakeStream(SimpleNamespace(content=[SimpleNamespace(type="text", text=body)], stop_reason=self.stop_reason))

    def last_request_text(self):
        return json.dumps(self.calls[-1], ensure_ascii=False, default=str)


def _err(cls, status):
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    return cls("x", response=httpx.Response(status, request=req), body=None)


def test_default_model():
    assert DEFAULT_MODEL == "claude-opus-5-5"


def test_redact_never_leaks():
    key = "sk-ant-api03-" + "b" * 40
    other = "sk-proj-" + "z" * 40
    out = redact(f"a='{key}' b='{other}'", [key])
    assert key not in out and other not in out


def test_select_files_prioritizes_and_drops():
    files = [SourceFile("dist/x.min.js", "a" * 100, "zip"), SourceFile("src/pay.js", "fetch amount price coins", "zip"),
             SourceFile("src/ui.js", "button", "zip"), SourceFile("api/s.js", "x", "zip")]
    kinds = {"dist/x.min.js": "client", "src/pay.js": "client", "src/ui.js": "client", "api/s.js": "server"}
    sent, dropped = select_files(files, kinds, budget_chars=30)
    assert sent[0].path == "src/pay.js"
    sent_paths = [f.path for f in sent]
    assert "dist/x.min.js" not in sent_paths and "api/s.js" not in sent_paths
    assert "src/ui.js" in dropped or "src/ui.js" in sent_paths


def test_ai_findings_parsed_and_tagged():
    files = [SourceFile("src/a.js", "x\ny\nlet coins = 0", "zip")]
    client = FakeClient({"findings": [{"title": "랭킹 조작 가능", "severity": "critical", "file": "src/a.js", "line": 3, "why": "w", "fix": "f"}]})
    r = ai_review(files, scan(files), "sk-ant-test-key", client=client)
    assert r.error is None and r.sent_files == ["src/a.js"]
    f = r.findings[0]
    assert f.source == "ai" and f.rule_id == "ai" and f.line == 3 and "coins" in f.snippet and f.file_kind == "unknown"
    req = client.calls[-1]
    assert req["model"] == "claude-opus-5-5"
    assert req["output_config"]["format"]["type"] == "json_schema"
    assert req["fallbacks"] == "default"
    assert "sk-ant-test-key" not in client.last_request_text()


def test_secrets_redacted_before_sending():
    key = "sk-proj-" + "a" * 40
    files = [SourceFile("src/a.js", f"const k='{key}'\nfetch('/api/score')", "zip")]
    client = FakeClient({"findings": []})
    ai_review(files, scan(files), "k", client=client)
    assert key not in client.last_request_text()


def test_existing_rule_findings_listed_in_prompt():
    files = [SourceFile("src/a.js", "const k='sk-proj-" + "a" * 40 + "'", "zip")]
    client = FakeClient({"findings": []})
    ai_review(files, scan(files), "k", client=client)
    assert "src/a.js:1" in client.last_request_text()


@pytest.mark.parametrize("exc,word", [
    (_err(anthropic.AuthenticationError, 401), "API 키"),
    (_err(anthropic.RateLimitError, 429), "한도"),
    (anthropic.APIConnectionError(request=httpx.Request("POST", "https://api.anthropic.com")), "연결"),
])
def test_ai_bad_response_keeps_rules(exc, word):
    files = [SourceFile("src/a.js", "x", "zip")]
    r = ai_review(files, scan(files), "k", client=FakeClient(raises=exc))
    assert r.findings == [] and r.error and word in r.error


def test_ai_invalid_json_reported():
    files = [SourceFile("src/a.js", "x", "zip")]
    r = ai_review(files, scan(files), "k", client=FakeClient(text="not json"))
    assert r.findings == [] and r.error


def test_ai_refusal_reported():
    files = [SourceFile("src/a.js", "x", "zip")]
    r = ai_review(files, scan(files), "k", client=FakeClient({"findings": []}, stop_reason="refusal"))
    assert r.findings == [] and r.error


def test_ai_unknown_file_or_bad_severity_dropped():
    files = [SourceFile("src/a.js", "x", "zip")]
    client = FakeClient({"findings": [
        {"title": "t", "severity": "bogus", "file": "src/a.js", "line": 1, "why": "w", "fix": "f"},
        {"title": "t", "severity": "info", "file": "nope.js", "line": 1, "why": "w", "fix": "f"},
    ]})
    assert ai_review(files, scan(files), "k", client=client).findings == []


def test_ai_line_out_of_range_kept_without_line():
    files = [SourceFile("src/a.js", "x", "zip")]
    client = FakeClient({"findings": [{"title": "t", "severity": "info", "file": "src/a.js", "line": 99, "why": "w", "fix": "f"}]})
    f = ai_review(files, scan(files), "k", client=client).findings[0]
    assert f.line is None


def test_no_files_to_send():
    files = [SourceFile("api/s.js", "x", "zip")]
    client = FakeClient({"findings": []})
    r = ai_review(files, scan(files), "k", client=client)
    assert r.error and client.calls == []
