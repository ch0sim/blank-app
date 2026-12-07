import pytest

from conftest import jwt
from detector.findings import SourceFile
from detector.scanner import scan

CASES = [  # (rule_id, 코드, 브라우저 코드일 때 기대 위험도)
    ("secret.openai", "const k='sk-proj-" + "a" * 40 + "'", "critical"),
    ("secret.anthropic", "key: 'sk-ant-api03-" + "b" * 40 + "'", "critical"),
    ("secret.stripe", "Stripe('sk_live_" + "c" * 24 + "')", "critical"),
    ("secret.stripe", "Stripe('sk_test_" + "c" * 24 + "')", "warning"),
    ("secret.toss", "secretKey='live_sk_" + "d" * 20 + "'", "critical"),
    ("secret.portone", "const IMP_SECRET = '" + "P" * 40 + "'", "critical"),
    ("secret.aws", "AKIA" + "E" * 16, "critical"),
    ("secret.github", "ghp_" + "f" * 36, "critical"),
    ("secret.slack", "xoxb-1234-5678-" + "g" * 20, "critical"),
    ("secret.discord", "token='M" + "a" * 23 + "." + "b" * 6 + "." + "c" * 27 + "'", "critical"),
    ("secret.db_url", "postgres://admin:pa55w0rd@db.host:5432/app", "critical"),
    ("secret.private_key", "-----BEGIN RSA PRIVATE KEY-----", "critical"),
    ("secret.supabase_service_role", "createClient(u, '" + jwt({"role": "service_role"}) + "')", "critical"),
    ("secret.supabase_anon", "createClient(u, '" + jwt({"role": "anon"}) + "')", "info"),
    ("secret.google_api", "fetch('https://generativelanguage.googleapis.com?key=AIza" + "h" * 35 + "')", "critical"),
    ("secret.hardcoded_password", "const ADMIN_PASSWORD = 'hunter2!'", "warning"),
    ("secret.firebase_config", "const firebaseConfig={apiKey:'AIza" + "i" * 35 + "',authDomain:'x.firebaseapp.com',projectId:'x'}", "info"),
]


@pytest.mark.parametrize("rule_id,code,sev", CASES)
def test_secret_rules_client(rule_id, code, sev):
    r = scan([SourceFile("src/app.js", code, "zip")])
    hits = [f for f in r.findings if f.rule_id == rule_id]
    assert hits and hits[0].severity == sev
    assert hits[0].file_kind == "unknown" and hits[0].line == 1
    assert hits[0].why and hits[0].fix


def test_secret_values_are_masked_in_snippet():
    key = "sk-ant-api03-" + "b" * 40
    r = scan([SourceFile("src/app.js", f"const k='{key}'", "zip")])
    assert key not in r.findings[0].snippet
    assert key in r.secrets


def test_db_url_masks_password():
    r = scan([SourceFile("src/db.js", "const u='postgres://admin:pa55w0rd@db.host:5432/app'", "zip")])
    f = [x for x in r.findings if x.rule_id == "secret.db_url"][0]
    assert "pa55w0rd" not in f.snippet


def test_server_file_lowers_severity():
    r = scan([SourceFile("api/chat.js", "const k='sk-proj-" + "a" * 40 + "'", "zip")])
    assert r.findings[0].severity == "warning" and r.findings[0].file_kind == "server"


def test_anon_key_in_server_not_reported():
    r = scan([SourceFile("api/db.js", "createClient(u, '" + jwt({"role": "anon"}) + "')", "zip")])
    assert not [f for f in r.findings if f.rule_id == "secret.supabase_anon"]


def test_secret_in_dotenv_not_reported_as_hardcoded():
    r = scan([SourceFile(".env", "OPENAI_API_KEY=sk-proj-" + "a" * 40, "zip")])
    assert not [f for f in r.findings if f.rule_id == "secret.openai"]


def test_no_false_positives():
    code = "\n".join([
        "const k = process.env.OPENAI_API_KEY;",
        "const k2 = import.meta.env.VITE_SUPABASE_URL;",
        "const apiKey = 'your-api-key';",
        "const password = '';",
        "const msg = { password: 'Enter your password' };",
        "<input type='password' name='password'>",
        "const firebaseConfig={apiKey:'AIza" + "i" * 35 + "',authDomain:'x.firebaseapp.com',projectId:'x'}",
        "const desk = 'sk-ant-'; const task = 'risk-assessment-tool-for-everyone';",
    ])
    r = scan([SourceFile("src/app.js", code, "zip")])
    assert not [f for f in r.findings if f.severity in ("critical", "warning")], r.findings


def test_firestore_open_rules_escalates():
    files = [
        SourceFile("src/fb.js", "const firebaseConfig={apiKey:'AIza" + "i" * 35 + "',authDomain:'x.firebaseapp.com',projectId:'x'}", "zip"),
        SourceFile("firestore.rules", "match /{document=**} { allow read, write: if true; }", "zip"),
    ]
    f = [x for x in scan(files).findings if x.rule_id == "secret.firebase_open_rules"]
    assert f and f[0].severity == "critical" and f[0].file == "firestore.rules"


def test_realtime_db_open_rules():
    files = [SourceFile("database.rules.json", '{"rules": {".read": true, ".write": true}}', "zip")]
    assert any(x.rule_id == "secret.firebase_open_rules" for x in scan(files).findings)
