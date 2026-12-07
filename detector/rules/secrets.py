"""비밀값(API 키, 비밀번호, DB 접속 정보) 규칙."""
from __future__ import annotations

import base64
import json
import re
from typing import Iterable

from detector.findings import SourceFile
from detector.rules.base import ALL_KINDS, Match, Rule, ScanContext, basename, is_dotenv

# ── 공통 문구 ────────────────────────────────────────────────────────────────

_WHY_CLIENT = (
    "{svc} 키가 브라우저로 내려가는 코드에 들어 있어요. 누구나 개발자 도구(F12)를 열면 이 키를 "
    "그대로 볼 수 있어요. 남이 이 키로 {harm}"
)
_WHY_SERVER = (
    "서버 코드에 {svc} 키가 직접 적혀 있어요. 브라우저로 가지는 않지만, 코드가 깃허브에 올라가거나 "
    "다른 사람에게 공유되면 키도 같이 새어 나가요."
)
_FIX_KEY = """1. **먼저 키를 폐기하고 새로 발급하세요.** {revoke} 코드에서 지우기만 하면 깃 기록과 이미 배포된 파일에 그대로 남아 있어요.
2. 새 키는 코드에 적지 말고 **서버 쪽 환경변수**에 넣으세요. (예: Vercel·Netlify·Render 설정의 Environment Variables)
3. 브라우저가 키를 직접 쓰지 말고, 내 서버(API 라우트·서버리스 함수)에 요청하면 서버가 키를 써서 대신 호출하게 바꾸세요.

```js
// 서버 쪽 (예: api/ai.js) — 키는 환경변수에서 읽어요
export default async function handler(req, res) {{
  const r = await fetch(SERVICE_URL, {{
    headers: {{ Authorization: `Bearer ${{process.env.SERVICE_API_KEY}}` }},
    method: "POST",
    body: JSON.stringify(req.body),
  }});
  res.status(200).json(await r.json());
}}

// 브라우저 쪽 — 키 없이 내 서버만 불러요
await fetch("/api/ai", {{ method: "POST", body: JSON.stringify({{ message }}) }});
```"""

_PLACEHOLDER = re.compile(r"your|xxxx|example|placeholder|<|changeme|test123|replace|dummy_?key", re.I)


def _is_placeholder(value: str) -> bool:
    return not value.strip() or bool(_PLACEHOLDER.search(value))


def _key_rule(
    rule_id: str,
    svc: str,
    harm: str,
    revoke: str,
    pattern: re.Pattern[str],
    *,
    group: int = 0,
    validate=None,
    title: str | None = None,
) -> Rule:
    def check(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
        if is_dotenv(f.path):
            return
        for m in pattern.finditer(f.text):
            value = m.group(group)
            if _is_placeholder(value):
                continue
            extra = validate(m, f, ctx) if validate else None
            if extra is False:
                continue
            match = Match(m.start(group), m.end(group), secret=value)
            if isinstance(extra, Match):
                match = extra
            yield match

    return Rule(
        id=rule_id,
        title=title or f"{svc} 키가 코드에 그대로 들어 있어요",
        severity_client="critical",
        severity_server="warning",
        kinds=ALL_KINDS,
        check=check,
        why=_WHY_CLIENT.format(svc=svc, harm=harm),
        why_server=_WHY_SERVER.format(svc=svc),
        fix=_FIX_KEY.format(revoke=revoke),
    )


# ── 형식으로 알아보는 키 ─────────────────────────────────────────────────────

_B = r"(?<![A-Za-z0-9_\-])"  # 앞에 다른 글자가 붙어 있지 않아야 한다
_E = r"(?![A-Za-z0-9_\-])"

OPENAI = re.compile(_B + r"sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}" + _E)
ANTHROPIC = re.compile(_B + r"sk-ant-[A-Za-z0-9_\-]{20,}" + _E)
STRIPE = re.compile(_B + r"(?:sk|rk)_(live|test)_[A-Za-z0-9]{16,}" + _E)
TOSS = re.compile(_B + r"(?:live|test)_g?sk_[A-Za-z0-9]{10,}" + _E)
AWS = re.compile(_B + r"AKIA[0-9A-Z]{16}" + _E)
GITHUB = re.compile(_B + r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})" + _E)
SLACK = re.compile(_B + r"xox[baprs]-[A-Za-z0-9\-]{10,}" + _E)
DISCORD = re.compile(_B + r"[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40}" + _E)
GOOGLE = re.compile(_B + r"AIza[0-9A-Za-z_\-]{35}" + _E)
JWT = re.compile(_B + r"eyJ[A-Za-z0-9_\-]{10,}\.(eyJ[A-Za-z0-9_\-]{10,})\.[A-Za-z0-9_\-]{10,}" + _E)
DB_URL = re.compile(
    r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp)://[^:\s'\"`/@]+:([^@\s'\"`]+)@[^\s'\"`]+"
)
PORTONE = re.compile(
    r"(?i)\b(?:imp_?(?:api_?)?secret|portone_?(?:api_?|v2_?)?secret|v2_?api_?secret)\b['\"]?\s*[:=]\s*['\"`]([A-Za-z0-9]{20,})['\"`]"
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")

# AI 전송 전에 가릴 때 쓰는 패턴 목록 (패턴, 비밀값 그룹 번호)
SECRET_PATTERNS: list[tuple[re.Pattern[str], int]] = [
    (OPENAI, 0), (ANTHROPIC, 0), (STRIPE, 0), (TOSS, 0), (AWS, 0), (GITHUB, 0), (SLACK, 0),
    (DISCORD, 0), (GOOGLE, 0), (JWT, 0), (DB_URL, 1), (PORTONE, 1),
]


def _jwt_role(token_payload: str) -> str | None:
    try:
        padded = token_payload + "=" * (-len(token_payload) % 4)
        return json.loads(base64.urlsafe_b64decode(padded)).get("role")
    except (ValueError, json.JSONDecodeError, AttributeError):
        return None


def _near_firebase_config(text: str, start: int, end: int) -> bool:
    around = text[max(0, start - 300) : end + 300]
    return "authDomain" in around and "projectId" in around


def _stripe_validate(m: re.Match[str], f: SourceFile, ctx: ScanContext):
    if m.group(1) == "test":
        kind = ctx.kind(f)
        return Match(m.start(), m.end(), secret=m.group(0),
                     severity="warning" if kind in ("client", "unknown") else "info",
                     title="Stripe 테스트 비밀키가 코드에 들어 있어요")
    return None


def _service_role_validate(m: re.Match[str], f: SourceFile, ctx: ScanContext):
    return _jwt_role(m.group(1)) == "service_role"


def _google_validate(m: re.Match[str], f: SourceFile, ctx: ScanContext):
    return not _near_firebase_config(f.text, m.start(), m.end())


def _db_validate(m: re.Match[str], f: SourceFile, ctx: ScanContext):
    pw = m.group(1)
    return not (pw.startswith(("$", "{", "<", "*")) or pw.lower() in {"password", "pass", "pw"})


RULES: list[Rule] = [
    _key_rule("secret.openai", "OpenAI", "AI를 마음껏 써서 요금 폭탄을 맞을 수 있어요.",
              "platform.openai.com의 API keys 메뉴에서 폐기할 수 있어요.", OPENAI),
    _key_rule("secret.anthropic", "Anthropic(Claude)", "AI를 마음껏 써서 요금 폭탄을 맞을 수 있어요.",
              "console.anthropic.com의 API Keys 메뉴에서 폐기할 수 있어요.", ANTHROPIC),
    _key_rule("secret.stripe", "Stripe 비밀", "환불·결제 조회·고객 정보 열람 같은 일을 할 수 있어요.",
              "Stripe 대시보드의 Developers → API keys에서 키를 재발급(roll)하세요.", STRIPE,
              validate=_stripe_validate),
    _key_rule("secret.toss", "토스페이먼츠 시크릿", "결제 승인·취소 API를 마음대로 부를 수 있어요.",
              "토스페이먼츠 개발자센터의 API 키 메뉴에서 재발급하세요.", TOSS),
    _key_rule("secret.portone", "포트원(아임포트) API 시크릿", "결제 조회·취소 API를 마음대로 부를 수 있어요.",
              "포트원 관리자 콘솔의 결제 연동 → 연동 정보에서 재발급하세요.", PORTONE, group=1),
    _key_rule("secret.aws", "AWS 액세스", "서버를 띄워 채굴을 하거나 저장소의 파일을 가져갈 수 있어요.",
              "AWS 콘솔의 IAM → 보안 자격 증명에서 비활성화하고 삭제하세요.", AWS),
    _key_rule("secret.github", "GitHub 토큰", "내 저장소의 코드를 읽거나 바꿀 수 있어요.",
              "GitHub의 Settings → Developer settings → Tokens에서 삭제하세요.", GITHUB),
    _key_rule("secret.slack", "Slack 토큰", "내 워크스페이스에 메시지를 보내거나 대화를 읽을 수 있어요.",
              "Slack 앱 설정의 OAuth & Permissions에서 토큰을 재발급하세요.", SLACK),
    _key_rule("secret.discord", "Discord 봇 토큰", "내 봇을 빼앗아 서버에서 마음대로 움직일 수 있어요.",
              "Discord Developer Portal의 Bot 메뉴에서 Reset Token을 누르세요.", DISCORD),
    _key_rule("secret.google_api", "Google API", "지도·AI 같은 유료 API를 내 요금으로 쓸 수 있어요.",
              "Google Cloud 콘솔의 사용자 인증 정보에서 키를 삭제하거나 사용 제한을 거세요.", GOOGLE,
              validate=_google_validate),
    _key_rule("secret.supabase_service_role", "Supabase service_role",
              "보안 규칙(RLS)을 모두 무시하고 DB의 모든 데이터를 읽고, 바꾸고, 지울 수 있어요.",
              "Supabase 대시보드의 Project Settings → API에서 JWT secret을 재발급하세요.", JWT,
              validate=_service_role_validate,
              title="Supabase service_role 키(관리자 키)가 코드에 들어 있어요"),
    _key_rule("secret.db_url", "DB 접속 정보(비밀번호 포함)", "DB에 직접 접속해서 데이터를 꺼내 가거나 지울 수 있어요.",
              "DB 관리 화면에서 해당 계정의 비밀번호를 바꾸세요.", DB_URL, group=1, validate=_db_validate,
              title="DB 접속 주소에 비밀번호가 들어 있어요"),
]


# ── 개인 키 블록 ─────────────────────────────────────────────────────────────

def _check_private_key(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if is_dotenv(f.path):
        return
    for m in PRIVATE_KEY.finditer(f.text):
        yield Match(m.start(), m.end())


RULES.append(Rule(
    id="secret.private_key",
    title="개인 키(private key)가 코드에 들어 있어요",
    severity_client="critical",
    severity_server="warning",
    kinds=ALL_KINDS,
    check=_check_private_key,
    why="서명이나 인증에 쓰는 개인 키가 브라우저로 가는 코드에 있어요. 이 키를 가진 사람은 나인 척할 수 있어요.",
    why_server=_WHY_SERVER.format(svc="개인"),
    fix=_FIX_KEY.format(revoke="이 키로 등록한 곳(서비스 계정, 인증서 등)에서 키를 폐기하세요."),
))


# ── Supabase anon 키 (공개용) ────────────────────────────────────────────────

def _check_anon(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if is_dotenv(f.path):
        return
    for m in JWT.finditer(f.text):
        if _jwt_role(m.group(1)) == "anon":
            yield Match(m.start(), m.end(), secret=m.group(0))


RULES.append(Rule(
    id="secret.supabase_anon",
    title="Supabase anon 키가 있어요 — 보안 규칙(RLS)을 확인하세요",
    severity_client="info",
    severity_server=None,
    kinds=ALL_KINDS,
    check=_check_anon,
    why=("anon 키는 원래 브라우저에 넣어도 되는 공개용 키예요. 다만 이 키로 누구나 DB에 요청할 수 있어서, "
         "테이블마다 RLS(행 수준 보안)가 켜져 있지 않으면 남이 데이터를 마음대로 읽고 바꿀 수 있어요."),
    fix=("Supabase 대시보드 → Table Editor에서 테이블마다 **RLS가 켜져 있는지** 확인하세요. "
         "포인트·결제처럼 중요한 컬럼은 정책으로 막고, 바꾸는 일은 서버(Edge Function)에서만 하세요.\n\n"
         "```sql\nalter table profiles enable row level security;\n"
         "create policy \"본인 프로필만 읽기\" on profiles for select using (auth.uid() = id);\n"
         "-- update 정책은 만들지 않고, 포인트 변경은 서버 함수에서 service_role로 처리\n```"),
))


# ── Firebase 웹 설정 (공개용) ────────────────────────────────────────────────

def _check_firebase(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if is_dotenv(f.path):
        return
    for m in GOOGLE.finditer(f.text):
        if _near_firebase_config(f.text, m.start(), m.end()):
            yield Match(m.start(), m.end())


RULES.append(Rule(
    id="secret.firebase_config",
    title="Firebase 설정이 있어요 — 보안 규칙을 확인하세요",
    severity_client="info",
    severity_server=None,
    kinds=ALL_KINDS,
    check=_check_firebase,
    why=("Firebase 웹 설정의 apiKey는 원래 공개돼도 되는 값이에요. 대신 Firestore/Realtime Database "
         "보안 규칙이 `allow read, write: if true`처럼 열려 있으면, 이 설정만 가지고 누구나 DB를 바꿀 수 있어요."),
    fix=("Firebase 콘솔 → Firestore Database → 규칙(Rules)에서 로그인한 본인 데이터만 다룰 수 있게 막으세요. "
         "점수·포인트 같은 값은 클라이언트가 직접 쓰지 못하게 하고, Cloud Functions에서 바꾸세요.\n\n"
         "```\nrules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
         "    match /users/{uid} {\n      allow read: if request.auth != null && request.auth.uid == uid;\n"
         "      allow write: if false; // 포인트 변경은 Cloud Functions에서만\n    }\n  }\n}\n```"),
))


# ── Firebase 보안 규칙이 열려 있음 ───────────────────────────────────────────

_FS_ALLOW = re.compile(r"allow\s+([a-z,\s]+?)\s*:\s*if\s+true\s*;?")
_RTDB_OPEN = re.compile(r"\"\.(read|write)\"\s*:\s*(?:true|\"true\")")


def _check_open_rules(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    name = basename(f.path)
    if name.endswith(".rules") and "storage" not in name:
        for m in _FS_ALLOW.finditer(f.text):
            perms = m.group(1)
            writes = any(w in perms for w in ("write", "create", "update", "delete"))
            yield Match(m.start(), m.end(), severity="critical" if writes else "warning",
                        title=None if writes else "Firestore 규칙이 누구나 읽을 수 있게 열려 있어요")
    elif name == "database.rules.json":
        for m in _RTDB_OPEN.finditer(f.text):
            writes = m.group(1) == "write"
            yield Match(m.start(), m.end(), severity="critical" if writes else "warning",
                        title=None if writes else "Realtime Database 규칙이 누구나 읽을 수 있게 열려 있어요")


RULES.append(Rule(
    id="secret.firebase_open_rules",
    title="Firebase 보안 규칙이 누구나 쓸 수 있게 열려 있어요",
    severity_client="critical",
    severity_server="critical",
    kinds=frozenset({"config"}),
    check=_check_open_rules,
    why=("보안 규칙이 `if true`로 열려 있어서, 웹에 공개된 Firebase 설정만 있으면 누구나 DB를 읽거나 바꿀 수 있어요. "
         "점수·포인트를 마음대로 바꾸거나 데이터를 통째로 지울 수 있어요."),
    fix=("규칙을 로그인한 본인 데이터만 다룰 수 있게 바꾸고, 점수·포인트처럼 중요한 값은 클라이언트 쓰기를 막으세요.\n\n"
         "```\nmatch /users/{uid} {\n  allow read: if request.auth != null && request.auth.uid == uid;\n"
         "  allow write: if false; // 중요한 값은 Cloud Functions에서만 변경\n}\n```"),
))


# ── 변수 이름으로 알아보는 하드코딩 비밀번호/키 ──────────────────────────────

_NAMED = re.compile(
    r"(?i)\b(\w*(?:password|passwd|secret|admin_?pass|api_?key|private_?key|access_?token|auth_?token)\w*)\b"
    r"['\"]?\s*[:=]\s*(['\"`])([^'\"`\n]{4,200})\2"
)
_NAME_SKIP = re.compile(r"(?i)label|placeholder|field|input|error|msg|message|hint|text|title|type|url|path|header|name$")
_VALUE_SKIP = {"password", "secret", "apikey", "api_key", "token", "true", "false", "null", "undefined"}


def _looks_like_known_secret(value: str) -> bool:
    return any(p.search(value) for p, _ in SECRET_PATTERNS)


def _check_named(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if is_dotenv(f.path):
        return
    for m in _NAMED.finditer(f.text):
        name, value = m.group(1), m.group(3)
        if (
            _NAME_SKIP.search(name)
            or _is_placeholder(value)
            or any(ch.isspace() for ch in value)
            or value.lower() in _VALUE_SKIP
            or value.startswith(("/", "http", "${", "process.env", "import.meta"))
            or _looks_like_known_secret(value)
        ):
            continue
        yield Match(m.start(3), m.end(3), secret=value)


RULES.append(Rule(
    id="secret.hardcoded_password",
    title="비밀번호나 키로 보이는 값이 코드에 적혀 있어요",
    severity_client="warning",
    severity_server="info",
    kinds=ALL_KINDS,
    check=_check_named,
    why=("변수 이름을 보면 비밀번호나 비밀키인데, 값이 코드에 그대로 적혀 있어요. 브라우저로 가는 코드라면 "
         "누구나 볼 수 있어요. 관리자 비밀번호라면 누구나 관리자 화면에 들어갈 수 있어요."),
    why_server=("서버 코드에 비밀번호나 키로 보이는 값이 직접 적혀 있어요. 코드가 공유되면 같이 새어 나가요."),
    fix=("1. 진짜 비밀번호·키라면 바꾸세요(재발급).\n"
         "2. 값은 서버 환경변수에 넣고, 확인은 서버에서 하세요. 브라우저에서 `입력값 === 'hunter2'`처럼 비교하면 "
         "누구나 정답을 볼 수 있어요.\n"
         "3. 관리자 기능이라면 로그인(Firebase Auth, Supabase Auth 등)과 서버 쪽 권한 확인으로 바꾸세요."),
))
