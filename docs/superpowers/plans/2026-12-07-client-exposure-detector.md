# 클라이언트 노출 보안 감지기 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 초보자의 웹게임/웹앱 코드(zip, 붙여넣기, index 파일, 웹 주소)에서 노출된 비밀값과 조작 가능한 점수·포인트·결제 로직을 찾아 한국어로 조언하는 Streamlit 앱.

**Architecture:** `detector/` 패키지(Streamlit 비의존)가 입력 → `SourceFile` 목록 → 분류 → 규칙 실행 → `Finding` 목록 → 보고서를 담당한다. 선택형 AI 검사가 같은 `Finding` 형식으로 결과를 더한다. `streamlit_app.py`는 화면만 맡는다.

**Tech Stack:** Python ≥3.14, uv, Streamlit, httpx, anthropic SDK, pytest.

**Spec:** `docs/superpowers/specs/2026-12-06-client-exposure-detector-design.md`

## Global Constraints

- Python `>=3.14`, 패키지 관리 uv (`uv add`, `uv run pytest`).
- 모든 사용자 문구(제목, why, fix, 화면)는 한국어, 초보자 눈높이. 전문 용어를 쓰면 한 줄로 풀어 쓴다.
- 위험도 3단계: `critical`=🔴 위험, `warning`=🟠 주의, `info`=🔵 참고.
- 마스킹: 앞 4자 + `•` + 뒤 2자 (`sk-p••••••••Xz`). 8자 이하 값은 전부 `•`. 화면·보고서·AI 전송 어디에도 원래 비밀값이 나오면 안 된다.
- 한도: zip 50MB, 파일 1MB(초과·바이너리는 건너뛰고 목록화), URL 파일 30개·파일당 5MB·요청 10초·리다이렉트 5회, AI 전송 약 150k 토큰(문자 수 ≈ 600,000자로 근사).
- 업로드 코드·결과·API 키를 디스크에 저장하거나 로그에 남기지 않는다.
- 코드를 수정하지 않는다. 조언만 한다.
- `detector/`는 `streamlit`을 import하지 않는다.

## Review Focus

1. **한 줄짜리 minified 번들(수 MB, 줄 1개)** → 멈추지 않고 결과 위치를 `줄 1, 위치 N`처럼 보여 주며 조각은 매치 주변 ±120자만 보여 준다. (Task 2 `test_minified_snippet_window`)
2. **Firebase 공개 설정이나 `process.env.X`, `"your-api-key"` 같은 자리표시자** → 🔴로 뜨지 않는다. (Task 3 `test_no_false_positives`)
3. **한글 등 비UTF-8(cp949) 파일, 깨진 zip, 경로 탈출(`../`) 항목이 든 zip** → 앱이 죽지 않고 읽거나 건너뛴다. (Task 1 `test_cp949_and_bad_zip`, `test_zip_path_traversal_ignored`)
4. **웹 주소가 사설 IP로 리다이렉트되는 경우** → 리다이렉트할 때마다 다시 확인해서 거부한다. (Task 6 `test_redirect_to_private_blocked`)
5. **AI 응답이 JSON이 아니거나 키가 틀린 경우** → 규칙 결과는 그대로 두고 안내 메시지만 낸다. (Task 7 `test_ai_bad_response_keeps_rules`)

---

## File Structure

```
pyproject.toml                    의존성 추가 (httpx, anthropic, dev: pytest)
streamlit_app.py                  화면 (Task 8)
detector/__init__.py
detector/findings.py              SourceFile, Finding, mask(), snippet_at()       (Task 2)
detector/loader.py                zip/붙여넣기/개별 파일 → list[SourceFile], skipped  (Task 1)
detector/classify.py              classify(path, text) -> FileKind                   (Task 2)
detector/rules/__init__.py        Rule 데이터클래스, ALL_RULES                        (Task 3)
detector/rules/secrets.py         비밀값 규칙 + Firebase 규칙                         (Task 3)
detector/rules/env.py             공개 접두사 env, .env/.gitignore 규칙                (Task 4)
detector/rules/logic.py           점수·재화·관리자·쿠폰·DB 쓰기 규칙                   (Task 4)
detector/rules/payments.py        결제 규칙                                         (Task 5)
detector/scanner.py               scan(files, mode) -> ScanResult                    (Task 3, 확장 4·5)
detector/fetcher.py               fetch_site(url) -> list[SourceFile], notes          (Task 6)
detector/ai_review.py             ai_review(files, findings, api_key) -> AIResult     (Task 7)
detector/report.py                to_markdown(result) -> str                         (Task 8)
tests/fixtures/                   예제 프로젝트 (Task 3~5에서 추가)
tests/test_*.py
```

---

### Task 1: 프로젝트 준비 + 파일 불러오기

**Files:**
- Modify: `pyproject.toml` (name `client-exposure-detector`, description 갱신, deps `streamlit`, `httpx`, `anthropic`; dev group `pytest`)
- Create: `detector/__init__.py`, `detector/loader.py`, `tests/test_loader.py`

**Interfaces:**
- Consumes: `SourceFile` — 이 Task에서 `detector/findings.py`에 최소 정의를 먼저 만든다: `@dataclass(frozen=True) class SourceFile: path: str; text: str; origin: Literal["zip","paste","upload","url"]`.
- Produces:
  - `load_zip(data: bytes) -> LoadResult`
  - `load_paste(text: str, filename: str = "pasted.js") -> LoadResult`
  - `load_uploads(files: list[tuple[str, bytes]]) -> LoadResult`
  - `@dataclass class LoadResult: files: list[SourceFile]; skipped: list[tuple[str, str]]  # (경로, 사유)`
  - 상수 `MAX_ZIP_BYTES = 50*1024*1024`, `MAX_FILE_BYTES = 1024*1024`, `SKIP_DIRS`, `SCAN_EXTS`

- [ ] **Step 1: 의존성 설정** — `uv add httpx anthropic && uv add --dev pytest`. `uv run python -c "import httpx, anthropic, streamlit"` 성공.

- [ ] **Step 2: 실패하는 테스트 작성** (`tests/test_loader.py`, zip은 `io.BytesIO`+`zipfile`로 테스트 안에서 만든다)

```python
def test_zip_skips_node_modules_keeps_dist():
    r = load_zip(make_zip({"node_modules/a/index.js": "x", "dist/app.js": "y", "src/main.js": "z", "logo.png": b"\x89PNG"}))
    assert sorted(f.path for f in r.files) == ["dist/app.js", "src/main.js"]
    assert all(f.origin == "zip" for f in r.files)

def test_env_files_included():
    r = load_zip(make_zip({".env": "A=1", ".env.local": "B=2", ".gitignore": "node_modules"}))
    assert {f.path for f in r.files} == {".env", ".env.local", ".gitignore"}

def test_large_and_binary_files_skipped_with_reason():
    r = load_zip(make_zip({"big.js": "a" * (MAX_FILE_BYTES + 1), "bin.js": b"\x00\x01\x02"}))
    assert r.files == []
    assert {p for p, _ in r.skipped} == {"big.js", "bin.js"}

def test_cp949_and_bad_zip():
    r = load_zip(make_zip({"a.js": "점수".encode("cp949")}))
    assert len(r.files) == 1          # errors="replace"로 읽힘
    with pytest.raises(LoaderError): load_zip(b"not a zip")

def test_zip_path_traversal_ignored():
    r = load_zip(make_zip({"../evil.js": "x", "ok.js": "y"}))
    assert [f.path for f in r.files] == ["ok.js"]

def test_zip_too_large():
    with pytest.raises(LoaderError): load_zip(b"0" * (MAX_ZIP_BYTES + 1))

def test_uploads_and_paste():
    r = load_uploads([("index.html", b"<script>let s=1</script>"), ("game.js", b"x")])
    assert [f.origin for f in r.files] == ["upload", "upload"]
    assert load_paste("const k=1").files[0].path == "pasted.js"
```

- [ ] **Step 3: 실패 확인** — `uv run pytest tests/test_loader.py -v` → ImportError로 FAIL.

- [ ] **Step 4: `detector/loader.py` 구현** — `SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv"}` 및 경로에 `.next/cache` 포함 시 건너뜀. `SCAN_EXTS = {".js",".jsx",".ts",".tsx",".mjs",".cjs",".vue",".svelte",".html",".htm",".json",".py",".yml",".yaml",".toml",".txt",".rules"}` + 파일명이 `.env`로 시작하거나 `.gitignore`. 바이너리 판정은 앞 8KB에 NUL 바이트. 경로 정규화 후 절대경로·`..` 포함 항목 무시. `class LoaderError(Exception)` 메시지는 한국어("zip 파일을 열 수 없어요" 등).

- [ ] **Step 5: 통과 확인** — `uv run pytest tests/test_loader.py -v` → 전부 PASS.

- [ ] **Step 6: Commit** — `git add -A && git commit -m "feat: project deps and file loader"`

---

### Task 2: Finding, 마스킹, 코드 조각, 파일 분류

**Files:**
- Modify: `detector/findings.py`
- Create: `detector/classify.py`, `tests/test_findings.py`, `tests/test_classify.py`

**Interfaces:**
- Produces:
  - `Severity = Literal["critical","warning","info"]`, `FileKind = Literal["client","server","config","unknown"]`
  - `@dataclass class Finding: rule_id: str; title: str; severity: Severity; file: str; line: int | None; snippet: str; file_kind: FileKind; why: str; fix: str; source: Literal["rule","ai"] = "rule"; column: int | None = None; extra_locations: list[str] = field(default_factory=list)`
  - `mask(secret: str) -> str`
  - `snippet_at(text: str, start: int, end: int, secrets: list[str]) -> tuple[int, int | None, str]` — (줄번호 1부터, 긴 줄이면 열 위치 아니면 None, 조각). 일반 파일은 앞뒤 2줄, 줄 길이 > 500이면 매치 ±120자. 조각 안의 `secrets` 문자열은 모두 `mask()`로 치환.
  - `SEVERITY_ORDER = {"critical":0,"warning":1,"info":2}`, `SEVERITY_LABEL = {"critical":"🔴 위험","warning":"🟠 주의","info":"🔵 참고"}`
  - `classify(path: str, text: str, origin: str) -> FileKind`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_mask():
    assert mask("sk-proj-ABCDEFGHIJKLXz") == "sk-p" + "•" * 16 + "Xz"
    assert mask("short") == "•••••"

def test_snippet_masks_and_lines():
    text = "a\nb\nconst k='sk-ant-SECRET123456'\nd\ne\nf"
    s = text.index("sk-ant"); e = s + len("sk-ant-SECRET123456")
    line, col, snip = snippet_at(text, s, e, ["sk-ant-SECRET123456"])
    assert line == 3 and col is None
    assert "SECRET123456" not in snip and "sk-a" in snip
    assert snip.count("\n") == 4          # 2줄 위 ~ 2줄 아래

def test_minified_snippet_window():
    text = "x" * 2_000_000 + "sk-ant-SECRET123456" + "y" * 1000
    s = 2_000_000
    line, col, snip = snippet_at(text, s, s + 19, ["sk-ant-SECRET123456"])
    assert line == 1 and col == 2_000_001 and len(snip) <= 120 * 2 + 40

@pytest.mark.parametrize("path,text,origin,kind", [
    ("api/pay.js", "export default function handler(req,res){}", "zip", "server"),
    ("app/api/checkout/route.ts", "export async function POST(){}", "zip", "server"),
    ("supabase/functions/x/index.ts", "Deno.serve(()=>{})", "zip", "server"),
    ("server.js", "const app = express()", "zip", "server"),
    ("main.py", "from fastapi import FastAPI", "zip", "server"),
    ("src/App.jsx", "const [s,setS]=useState(0)", "zip", "client"),
    ("dist/assets/index-abc.js", "var a=1", "zip", "client"),
    ("index.html", "<script></script>", "zip", "client"),
    (".env", "A=1", "zip", "config"),
    ("vite.config.ts", "export default {}", "zip", "config"),
    ("lib/util.js", "export const add=(a,b)=>a+b", "zip", "unknown"),
    ("lib/util.js", "anything", "upload", "client"),
    ("https://x.com/app.js", "anything", "url", "client"),
])
def test_classify(path, text, origin, kind):
    assert classify(path, text, origin) == kind
```

- [ ] **Step 2: 실패 확인** — `uv run pytest tests/test_findings.py tests/test_classify.py -v` → FAIL.

- [ ] **Step 3: 구현** — `classify` 우선순위: origin이 upload/url → client; 설정(`.env*`, `*.config.*`, `package.json`, `*.rules`, `firebase.json`) → config; 서버 경로/내용 신호(spec 6.3 목록) → server; 클라이언트 신호(`.html/.vue/.svelte`, `public/`·`dist/`·`build/`·`out/`·`.next/static/` 경로, `document.`/`window.`/`useState`/`"use client"`) → client; 그 외 unknown. `"use client"`가 있으면 서버 경로보다 우선해 client.

- [ ] **Step 4: 통과 확인** — 같은 명령 → PASS.

- [ ] **Step 5: Commit** — `git commit -am "feat: findings, masking, snippets, file classification"`

---

### Task 3: 규칙 엔진 + 비밀값 규칙

**Files:**
- Create: `detector/rules/__init__.py`, `detector/rules/secrets.py`, `detector/scanner.py`, `tests/test_secrets.py`, `tests/test_scanner.py`, `tests/fixtures/vanilla_game/` (`index.html`, `game.js` — OpenAI 키 하드코딩, 점수 fetch 전송), `tests/fixtures/safe_app/` (`api/chat.js`에서 `process.env.OPENAI_API_KEY`, `src/main.js`는 `/api/chat` 호출만, Firebase 공개 설정 포함)

**Interfaces:**
- Consumes: `SourceFile`, `Finding`, `snippet_at`, `mask`, `classify` (Task 1·2)
- Produces:
  - `@dataclass(frozen=True) class Rule: id: str; title: str; severity_client: Severity; severity_server: Severity | None  # None이면 서버 파일에선 보고 안 함; kinds: frozenset[FileKind]  # 적용 대상; check: Callable[[SourceFile, ScanContext], Iterable[Match]]; why: str; fix: str`
  - `@dataclass class Match: start: int; end: int; secret: str | None = None; severity: Severity | None = None  # 규칙 기본값 덮어쓰기; title: str | None = None; why: str | None = None  # 상황별 문구 덮어쓰기`
  - `@dataclass class ScanContext: files: list[SourceFile]; kinds: dict[str, FileKind]; mode: Literal["source","url"]` — 레포 전체를 봐야 하는 규칙(예: firestore.rules, 서버 금액 재계산 여부)이 사용.
  - `ALL_RULES: list[Rule]` — 각 rules 모듈의 `RULES` 리스트를 합친 것.
  - `@dataclass class ScanResult: findings: list[Finding]; files_scanned: int; kinds: dict[str, FileKind]; secrets: list[str]  # 원문, AI 마스킹용, 화면 출력 금지`
  - `scan(files: list[SourceFile], mode: Literal["source","url"] = "source") -> ScanResult`
  - `has_critical_secret(result: ScanResult) -> bool` — 비밀값 계열(`rule_id`가 `secret.`/`env.public_secret`로 시작) 🔴 존재 여부. 화면의 "키 폐기" 배너용.

- [ ] **Step 1: 실패하는 테스트 작성** — 규칙 ID는 아래 이름으로 고정.

```python
CASES = [  # (rule_id, 코드, 기대 위험도 @client)
  ("secret.openai", "const k='sk-proj-" + "a"*40 + "'", "critical"),
  ("secret.anthropic", "key: 'sk-ant-api03-" + "b"*40 + "'", "critical"),
  ("secret.stripe", "Stripe('sk_live_" + "c"*24 + "')", "critical"),
  ("secret.toss", "secretKey='live_sk_" + "d"*20 + "'", "critical"),
  ("secret.aws", "AKIA" + "E"*16, "critical"),
  ("secret.github", "ghp_" + "f"*36, "critical"),
  ("secret.slack", "xoxb-1234-5678-" + "g"*20, "critical"),
  ("secret.db_url", "postgres://admin:pa55w0rd@db.host:5432/app", "critical"),
  ("secret.private_key", "-----BEGIN RSA PRIVATE KEY-----", "critical"),
  ("secret.supabase_service_role", "createClient(u, '" + jwt({"role":"service_role"}) + "')", "critical"),
  ("secret.supabase_anon", "createClient(u, '" + jwt({"role":"anon"}) + "')", "info"),
  ("secret.google_api", "fetch('https://generativelanguage.googleapis.com?key=AIza" + "h"*35 + "')", "critical"),
  ("secret.hardcoded_password", "const ADMIN_PASSWORD = 'hunter2!'", "warning"),
  ("secret.firebase_config", "const firebaseConfig={apiKey:'AIza" + "i"*35 + "',authDomain:'x.firebaseapp.com',projectId:'x'}", "info"),
]

@pytest.mark.parametrize("rule_id,code,sev", CASES)
def test_secret_rules_client(rule_id, code, sev):
    r = scan([SourceFile("src/app.js", code, "zip")])
    hits = [f for f in r.findings if f.rule_id == rule_id]
    assert hits and hits[0].severity == sev
    assert all(code not in f.snippet or sev == "info" for f in hits)   # 비밀값 마스킹

def test_server_file_lowers_severity():
    r = scan([SourceFile("api/chat.js", "const k='sk-proj-" + "a"*40 + "'", "zip")])
    assert r.findings[0].severity == "warning" and r.findings[0].file_kind == "server"

def test_no_false_positives():
    code = "\n".join([
        "const k = process.env.OPENAI_API_KEY;",
        "const k2 = import.meta.env.VITE_SUPABASE_URL;",
        "const apiKey = 'your-api-key';", "const password = '';",
        "const firebaseConfig={apiKey:'AIza" + "i"*35 + "',authDomain:'x.firebaseapp.com',projectId:'x'}",
    ])
    r = scan([SourceFile("src/app.js", code, "zip")])
    assert not [f for f in r.findings if f.severity == "critical"]

def test_firestore_open_rules_escalates():
    files = [SourceFile("src/fb.js", "const firebaseConfig={apiKey:'AIza" + "i"*35 + "',authDomain:'x.firebaseapp.com',projectId:'x'}", "zip"),
             SourceFile("firestore.rules", "match /{document=**} { allow read, write: if true; }", "zip")]
    f = [x for x in scan(files).findings if x.rule_id == "secret.firebase_open_rules"]
    assert f and f[0].severity == "critical"

def test_same_key_many_files_grouped():   # tests/test_scanner.py
    key = "sk-proj-" + "a"*40
    r = scan([SourceFile(f"src/f{i}.js", f"k='{key}'", "zip") for i in range(3)])
    hits = [f for f in r.findings if f.rule_id == "secret.openai"]
    assert len(hits) == 1 and len(hits[0].extra_locations) == 2

def test_sorted_by_severity_then_file():
    files = [SourceFile("a.js", "createClient(u, '" + jwt({"role":"anon"}) + "')", "zip"),
             SourceFile("b.js", "k='sk-proj-" + "a"*40 + "'", "zip")]
    assert [f.severity for f in scan(files).findings][:2] == ["critical", "info"]

def test_fixtures():
    assert any(f.rule_id == "secret.openai" for f in scan(load_dir("vanilla_game")).findings)
    assert not [f for f in scan(load_dir("safe_app")).findings if f.severity == "critical"]
```

(`jwt(payload)`, `load_dir(name)`, Task 7의 `scan_of(files)`(= `scan(files)`), `fake_client`, Task 6의 `mock`/`mock_redirect`/`public`은 `tests/conftest.py` 또는 해당 테스트 파일의 헬퍼다. `jwt(payload)`은: base64url header.payload.signature. `load_dir(name)`은 `tests/conftest.py`에서 fixture 폴더를 `SourceFile(origin="zip")` 목록으로 읽는 헬퍼.)

- [ ] **Step 2: 실패 확인** — `uv run pytest tests/test_secrets.py tests/test_scanner.py -v` → FAIL.

- [ ] **Step 3: `secrets.py` 구현** — 형식 기반 정규식만 사용(엔트로피 미사용). 자리표시자 제외 목록: `your`, `xxx`, `example`, `placeholder`, `<`, `changeme`, `test123`, 빈 문자열. Supabase는 `eyJ…` JWT의 payload를 base64url 디코드해 `role`로 분기. `AIza`는 같은 객체 리터럴(앞뒤 300자) 안에 `authDomain`·`projectId`가 있으면 `secret.google_api` 대신 `secret.firebase_config`. `secret.firebase_open_rules`는 `ScanContext`에서 `firestore.rules`/`database.rules.json`에 `if true` 또는 `".write": true`가 있을 때 해당 rules 파일에 보고. why/fix 문구는 spec 6.4 내용을 쉬운 말로 쓰고, fix에는 "키 폐기·재발급 → 서버(API 라우트/서버리스 함수)로 옮기기 → 환경변수로 읽기" 순서와 짧은 예시 코드를 넣는다.

- [ ] **Step 4: `scanner.py` 구현** — 파일별 `classify` → 각 Rule의 `kinds`에 맞으면 `check` 실행 → 서버 파일이면 `severity_server`(None이면 생략) → `Finding` 생성(조각은 `snippet_at`). 같은 `(rule_id, file, line)`은 하나로, 같은 `secret` 값은 대표 하나 + `extra_locations=["파일:줄", ...]`. 정렬 `(SEVERITY_ORDER, file, line or 0)`.

- [ ] **Step 5: 통과 확인** — 같은 명령 → PASS.

- [ ] **Step 6: Commit** — `git add -A && git commit -m "feat: rule engine and secret detection rules"`

---

### Task 4: 환경변수 규칙 + 조작 가능 로직 규칙

**Files:**
- Create: `detector/rules/env.py`, `detector/rules/logic.py`, `tests/test_env_rules.py`, `tests/test_logic_rules.py`, `tests/fixtures/vite_supabase_points/` (`.env`에 `VITE_SUPABASE_SERVICE_ROLE_KEY=...`, `.gitignore` 없음, `src/points.js`에서 `supabase.from('profiles').update({ points: points + 100 })`)
- Modify: `detector/rules/__init__.py` (`ALL_RULES`에 추가)

**Interfaces:**
- Consumes: `Rule`, `Match`, `ScanContext`, `scan` (Task 3)
- Produces: 규칙 ID `env.public_secret`, `env.not_gitignored`, `logic.client_sends_value`, `logic.storage_currency`, `logic.client_admin_check`, `logic.client_coupon_list`, `logic.client_db_write`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
@pytest.mark.parametrize("path,code,rule_id,sev", [
  (".env", "VITE_OPENAI_API_KEY=sk-x", "env.public_secret", "critical"),
  (".env.local", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=ey", "env.public_secret", "critical"),
  ("src/a.js", "fetch(u,{headers:{k: import.meta.env.VITE_STRIPE_SECRET_KEY}})", "env.public_secret", "critical"),
  ("src/a.js", "process.env.REACT_APP_TOSS_SECRET_KEY", "env.public_secret", "critical"),
  ("src/a.js", "fetch('/api/score',{method:'POST',body:JSON.stringify({score})})", "logic.client_sends_value", "critical"),
  ("src/a.js", "axios.post('/api/reward', { coins: myCoins })", "logic.client_sends_value", "critical"),
  ("src/a.js", "await updateDoc(doc(db,'users',uid), { gold: gold + 10 })", "logic.client_db_write", "critical"),
  ("src/a.js", "supabase.from('profiles').update({ points: p })", "logic.client_db_write", "critical"),
  ("src/a.js", "localStorage.setItem('coins', coins)", "logic.storage_currency", "warning"),
  ("src/a.js", "if (localStorage.getItem('isAdmin') === 'true') showAdmin()", "logic.client_admin_check", "warning"),
  ("src/a.js", "if (user.email === 'me@site.com') showAdmin()", "logic.client_admin_check", "warning"),
  ("src/a.js", "const COUPONS=['FREE100','VIP50']; if (COUPONS.includes(code)) addPoints(100)", "logic.client_coupon_list", "warning"),
])
def test_rules_hit(path, code, rule_id, sev):
    hits = [f for f in scan([SourceFile(path, code, "zip")]).findings if f.rule_id == rule_id]
    assert hits and hits[0].severity == sev

def test_public_non_secret_env_ok():
    r = scan([SourceFile(".env", "VITE_SUPABASE_URL=https://x.supabase.co\nVITE_SUPABASE_ANON_KEY=ey", "zip")])
    assert not [f for f in r.findings if f.rule_id == "env.public_secret"]

def test_env_not_gitignored():
    files = [SourceFile(".env", "OPENAI_API_KEY=sk", "zip")]
    assert any(f.rule_id == "env.not_gitignored" for f in scan(files).findings)
    files.append(SourceFile(".gitignore", ".env*\nnode_modules", "zip"))
    assert not any(f.rule_id == "env.not_gitignored" for f in scan(files).findings)

def test_logic_rules_skip_server_files():
    r = scan([SourceFile("api/score.js", "fetch(u,{body:JSON.stringify({score})})", "zip")])
    assert not [f for f in r.findings if f.rule_id.startswith("logic.")]

def test_action_only_request_ok():
    r = scan([SourceFile("src/a.js", "fetch('/api/kill',{method:'POST',body:JSON.stringify({enemyId})})", "zip")])
    assert not [f for f in r.findings if f.rule_id == "logic.client_sends_value"]

def test_fixture_vite_supabase():
    ids = {f.rule_id for f in scan(load_dir("vite_supabase_points")).findings}
    assert {"env.public_secret", "env.not_gitignored", "logic.client_db_write"} <= ids
```

- [ ] **Step 2: 실패 확인** — `uv run pytest tests/test_env_rules.py tests/test_logic_rules.py -v` → FAIL.

- [ ] **Step 3: 구현** — 공개 접두사 `NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_`, 비밀 단어 `SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC|STRIPE_SECRET|TOSS_SECRET|PASSWORD|_SK\b`. 재화 단어 `score|points?|coins?|gold|gems?|money|balance|credits?|exp|level|rank|reward|win` (단어 경계, 대소문자 무시). `logic.client_sends_value`/`client_db_write`는 네트워크·DB 호출 시작 위치부터 괄호 균형으로 인자 범위(최대 800자)를 잘라 그 안에서 재화 단어를 찾는다. `logic.*`의 `kinds = {"client","unknown"}`; `env.public_secret`은 config·client·unknown, `env.not_gitignored`는 `.env*` 파일(이름이 `.env.example`이면 제외). fix 문구: 점수는 "결과 대신 행동을 보내고 서버가 계산", DB 쓰기는 "Supabase RLS / Firestore 보안 규칙 + 서버 함수", localStorage는 "싱글 게임이면 괜찮지만 랭킹·보상·결제와 연결되면 서버 저장".

- [ ] **Step 4: 통과 확인** — 같은 명령 + `uv run pytest` 전체 → PASS.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat: env and client-trust logic rules"`

---

### Task 5: 결제 규칙

**Files:**
- Create: `detector/rules/payments.py`, `tests/test_payment_rules.py`, `tests/fixtures/next_toss_shop/` (`app/checkout/page.tsx`가 `tossPayments.requestPayment({ amount: cart.total, ... })`, `app/success/page.tsx`가 `searchParams`만 보고 `supabase.from('profiles').update({points})`, `app/api/webhook/route.ts`가 Stripe 이벤트를 `JSON.parse(body)`로 처리)
- Modify: `detector/rules/__init__.py`

**Interfaces:**
- Consumes: `Rule`, `Match`, `ScanContext` (Task 3)
- Produces: 규칙 ID `pay.client_amount`, `pay.success_page_grant`, `pay.webhook_no_verify`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_client_amount_without_server_recalc_critical():
    f = [x for x in scan([SourceFile("src/pay.js", "tossPayments.requestPayment('카드',{amount: cart.total, orderId})", "zip")]).findings if x.rule_id == "pay.client_amount"]
    assert f and f[0].severity == "critical"

def test_client_amount_with_server_recalc_is_info():
    files = [SourceFile("src/pay.js", "IMP.request_pay({amount: price})", "zip"),
             SourceFile("api/confirm.js", "const product = await db.products.find(id); if (paid.amount !== product.price) throw 1", "zip")]
    f = [x for x in scan(files).findings if x.rule_id == "pay.client_amount"]
    assert f and f[0].severity == "info"

def test_url_mode_client_amount_is_warning_with_check_wording():
    f = [x for x in scan([SourceFile("https://s.com/a.js", "requestPayment({amount: total})", "url")], mode="url").findings if x.rule_id == "pay.client_amount"]
    assert f and f[0].severity == "warning" and "서버에서 확인" in f[0].fix

def test_success_page_grant():
    code = "const p = new URLSearchParams(location.search); if (p.get('paymentKey')) supabase.from('profiles').update({ points: points + 1000 })"
    assert any(x.rule_id == "pay.success_page_grant" and x.severity == "critical" for x in scan([SourceFile("src/success.js", code, "zip")]).findings)

def test_success_page_with_confirm_call_ok():
    code = "await fetch('/api/payments/confirm',{method:'POST',body:JSON.stringify({paymentKey, orderId, amount})})"
    assert not any(x.rule_id == "pay.success_page_grant" for x in scan([SourceFile("src/success.js", code, "zip")]).findings)

def test_webhook_no_verify():
    bad = SourceFile("app/api/webhook/route.ts", "const event = JSON.parse(await req.text()); if (event.type==='checkout.session.completed') grant()", "zip")
    good = SourceFile("app/api/webhook/route.ts", "const event = stripe.webhooks.constructEvent(body, sig, secret)", "zip")
    assert any(x.rule_id == "pay.webhook_no_verify" for x in scan([bad]).findings)
    assert not any(x.rule_id == "pay.webhook_no_verify" for x in scan([good]).findings)

def test_fixture_next_toss_shop():
    ids = {f.rule_id for f in scan(load_dir("next_toss_shop")).findings}
    assert {"pay.client_amount", "pay.success_page_grant", "pay.webhook_no_verify"} <= ids
```

- [ ] **Step 2: 실패 확인** — `uv run pytest tests/test_payment_rules.py -v` → FAIL.

- [ ] **Step 3: 구현** — 결제 호출 신호 `requestPayment|loadTossPayments|IMP\.request_pay|PortOne\.requestPayment|checkout\.sessions\.create|/api/(checkout|pay|payment)`. 인자 범위(Task 4와 같은 괄호 균형 헬퍼를 `rules/__init__.py`로 옮겨 공유) 안에 `amount|price|total`이 숫자 리터럴이 아닌 값으로 있으면 매치. 서버 재계산 신호(서버 파일에 `product`/`price` 조회 + `amount` 비교, 또는 `payments/confirm`·`/v1/payments/` 호출)가 레포에 있으면 `info`로 내리고 why를 "서버에서 금액을 다시 확인하는 코드가 보여요. 상품 가격으로 비교하는지 확인하세요"로. `mode=="url"`이면 `warning` + "서버에서 확인하고 있는지 점검하세요" 문구. `pay.success_page_grant`: 클라이언트 파일에 `paymentKey|imp_uid|session_id|success` 신호 + 재화 쓰기(DB 쓰기 또는 재화 단어 대입)가 있고 confirm/검증 API 호출이 없으면. `pay.webhook_no_verify`: 서버 파일에 `webhook` 경로/단어 + `checkout.session|payment_intent|event.type`이 있고 `constructEvent|verifyWebhook|signature`가 없으면 `warning`.

- [ ] **Step 4: 통과 확인** — `uv run pytest` 전체 → PASS.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat: payment rules"`

---

### Task 6: 웹 주소 수집기

**Files:**
- Create: `detector/fetcher.py`, `tests/test_fetcher.py`

**Interfaces:**
- Consumes: `SourceFile` (Task 1)
- Produces:
  - `@dataclass class FetchResult: files: list[SourceFile]; notes: list[str]  # 건너뛴 이유 등 한국어; sourcemaps: list[str]  # 공개된 .map URL`
  - `fetch_site(url: str, *, client: httpx.Client | None = None, resolver: Callable[[str], list[str]] | None = None) -> FetchResult` — `client`/`resolver`는 테스트 주입용. 기본 resolver는 `socket.getaddrinfo`.
  - `class FetchError(Exception)` (한국어 메시지)
  - `sourcemap_findings(result: FetchResult) -> list[Finding]` — `.map`마다 `rule_id="url.public_sourcemap"`, `warning`.
  - 상수 `MAX_FILES=30`, `MAX_BYTES=5*1024*1024`, `TIMEOUT=10`, `MAX_REDIRECTS=5`, `CDN_HOSTS={"cdn.jsdelivr.net","unpkg.com","cdnjs.cloudflare.com","ajax.googleapis.com","www.googletagmanager.com","www.google-analytics.com"}`

- [ ] **Step 1: 실패하는 테스트 작성** — `httpx.MockTransport`로 가짜 사이트, `resolver=lambda h: ["93.184.216.34"]`.

```python
def test_collects_inline_and_same_site_scripts():
    r = fetch_site("https://game.example.com/", client=mock({
        "/": '<script>let score=0</script><script src="/assets/app.js"></script><script src="https://unpkg.com/react"></script>',
        "/assets/app.js": 'import("./chunk-1.js")',
        "/assets/chunk-1.js": "var k=1",
    }), resolver=public)
    paths = [f.path for f in r.files]
    assert "https://game.example.com/" in paths                     # 인라인 스크립트 포함 HTML
    assert "https://game.example.com/assets/app.js" in paths
    assert "https://game.example.com/assets/chunk-1.js" in paths
    assert not any("unpkg" in p for p in paths)
    assert all(f.origin == "url" for f in r.files)

def test_sourcemap_sources_included():
    r = fetch_site("https://g.example.com/", client=mock({
        "/": '<script src="/a.js"></script>',
        "/a.js": "x\n//# sourceMappingURL=a.js.map",
        "/a.js.map": json.dumps({"sources": ["src/App.jsx"], "sourcesContent": ["const k='sk-ant-api03-" + "b"*40 + "'"]}),
    }), resolver=public)
    assert any(f.path.endswith("src/App.jsx") for f in r.files)
    assert sourcemap_findings(r)[0].rule_id == "url.public_sourcemap"

@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"])
def test_private_ip_rejected(ip):
    with pytest.raises(FetchError): fetch_site("http://internal.example.com/", client=mock({"/": ""}), resolver=lambda h: [ip])

def test_redirect_to_private_blocked():
    # https://a.example.com/ → 302 → http://evil.example.com/ (resolver가 evil을 10.0.0.1로)
    with pytest.raises(FetchError): fetch_site("https://a.example.com/", client=mock_redirect(), resolver=lambda h: ["10.0.0.1"] if h.startswith("evil") else ["93.184.216.34"])

def test_non_http_scheme_rejected():
    with pytest.raises(FetchError): fetch_site("file:///etc/passwd")

def test_file_limit():
    html = "".join(f'<script src="/s{i}.js"></script>' for i in range(40))
    r = fetch_site("https://g.example.com/", client=mock({"/": html, **{f"/s{i}.js": "x" for i in range(40)}}), resolver=public)
    assert len(r.files) <= MAX_FILES and any("30" in n for n in r.notes)
```

- [ ] **Step 2: 실패 확인** — `uv run pytest tests/test_fetcher.py -v` → FAIL.

- [ ] **Step 3: 구현** — `follow_redirects=False`로 직접 리다이렉트를 따라가며 매 hop마다 scheme·resolver·`ipaddress`(`is_private|is_loopback|is_link_local|is_reserved|is_multicast|is_unspecified`) 확인. 응답은 `stream`으로 읽어 5MB 넘으면 중단·note. HTML 파싱은 `html.parser.HTMLParser`(`script[src]`, `link[rel=modulepreload][href]`). "같은 사이트"는 호스트의 마지막 두 라벨 비교(`co.kr` 같은 2단 TLD면 세 라벨). 청크는 정규식 `import\(\s*["'](\.{1,2}/[^"']+\.js)["']\)` 한 단계. 소스맵은 `sourceMappingURL=` 주석 또는 `<js>.map` 시도(404면 조용히 넘어감). 소스맵 원본 파일 경로는 `"<map URL>#<source>"`.

- [ ] **Step 4: 통과 확인** — 같은 명령 → PASS.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat: URL fetcher with SSRF guard and sourcemap detection"`

---

### Task 7: AI 정밀 검사

**Files:**
- Create: `detector/ai_review.py`, `tests/test_ai_review.py`

**Interfaces:**
- Consumes: `SourceFile`, `ScanResult`, `Finding`, `mask` (Task 1~3)
- Produces:
  - `@dataclass class AIResult: findings: list[Finding]; sent_files: list[str]; dropped_files: list[str]; error: str | None`
  - `select_files(files: list[SourceFile], kinds: dict[str, FileKind], budget_chars: int = 600_000) -> tuple[list[SourceFile], list[str]]`
  - `redact(text: str, secrets: list[str]) -> str` — 알려진 비밀값 + Task 3 비밀값 정규식 매치를 모두 `mask()`로 치환.
  - `ai_review(files: list[SourceFile], scan: ScanResult, api_key: str, *, client: anthropic.Anthropic | None = None, model: str = DEFAULT_MODEL) -> AIResult`
  - `DEFAULT_MODEL` — 구현할 때 `claude-api` 스킬로 최신 모델 ID 확인 후 상수 지정.

- [ ] **Step 1: 실패하는 테스트 작성** — 가짜 client는 `messages.create`가 tool_use 블록을 돌려주는 객체.

```python
def test_redact_never_leaks():
    key = "sk-ant-api03-" + "b"*40
    other = "sk-proj-" + "z"*40      # 규칙 결과에 없어도 정규식으로 가려야 함
    out = redact(f"a='{key}' b='{other}'", [key])
    assert key not in out and other not in out

def test_select_files_prioritizes_and_drops():
    files = [SourceFile("dist/x.min.js", "a"*100, "zip"), SourceFile("src/pay.js", "fetch amount price coins", "zip"),
             SourceFile("src/ui.js", "button", "zip"), SourceFile("api/s.js", "x", "zip")]
    kinds = {"dist/x.min.js": "client", "src/pay.js": "client", "src/ui.js": "client", "api/s.js": "server"}
    sent, dropped = select_files(files, kinds, budget_chars=60)
    assert sent[0].path == "src/pay.js"
    assert "dist/x.min.js" not in [f.path for f in sent] and "api/s.js" not in [f.path for f in sent]

def test_ai_findings_parsed_and_tagged():
    client = fake_client(tool_input={"findings": [{"title": "랭킹 조작 가능", "severity": "critical", "file": "src/a.js", "line": 3, "why": "…", "fix": "…"}]})
    r = ai_review([SourceFile("src/a.js", "x\ny\nz", "zip")], scan_of(...), "sk-ant-test", client=client)
    assert r.error is None and r.findings[0].source == "ai" and r.findings[0].rule_id == "ai"
    sent_text = client.last_request_text()
    assert "sk-ant-test" not in sent_text                        # API 키가 프롬프트에 안 들어감

def test_ai_bad_response_keeps_rules():
    r = ai_review([SourceFile("src/a.js", "x", "zip")], scan_of(...), "k", client=fake_client(raises=anthropic.AuthenticationError))
    assert r.findings == [] and r.error and "API 키" in r.error

def test_ai_unknown_file_or_bad_severity_dropped():
    client = fake_client(tool_input={"findings": [{"title": "t", "severity": "bogus", "file": "nope.js", "line": 1, "why": "w", "fix": "f"}]})
    assert ai_review([SourceFile("src/a.js", "x", "zip")], scan_of(...), "k", client=client).findings == []
```

- [ ] **Step 2: 실패 확인** — `uv run pytest tests/test_ai_review.py -v` → FAIL.

- [ ] **Step 3: 구현** — 우선 `claude-api` 스킬을 읽고 SDK 호출·모델 ID 확인. `select_files`: client/unknown만, 경로에 `dist/`·`build/`·`.min.` 또는 평균 줄 길이 > 500 제외, 점수 = 결제·재화·네트워크 키워드 출현 수, 예산 넘으면 dropped. 프롬프트(한국어): 대상은 초보 개발자, 찾을 것은 클라이언트 노출 비밀값과 서버가 믿는 클라이언트 값(점수·포인트·결제·권한), 이미 찾은 규칙 결과 목록(제목·파일·줄)은 중복 금지, 확실하지 않으면 `info`. 파일은 `<file path="...">` 블록으로 `redact` 후 첨부. 출력은 `report_findings` 도구 하나(`tool_choice` 강제), 스키마: `findings: [{title, severity(enum), file, line(int|null), why, fix}]`. 받은 결과는 전송한 파일 경로와 severity enum으로 검증, `snippet`은 원본에서 `snippet_at`으로 만든다. 예외는 `anthropic.AuthenticationError`→"API 키가 올바르지 않아요", `RateLimitError`→"요청 한도에 걸렸어요. 잠시 후 다시 시도하세요", 그 외 `anthropic.APIError`/파싱 실패→"AI 검사 중 문제가 생겼어요. 규칙 검사 결과는 그대로 볼 수 있어요".

- [ ] **Step 4: 통과 확인** — 같은 명령 → PASS.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat: optional Claude AI review with redaction"`

---

### Task 8: 보고서 + Streamlit 화면

**Files:**
- Create: `detector/report.py`, `tests/test_report.py`
- Modify: `streamlit_app.py` (전체 교체), `README.md` (한국어 소개·실행법으로 교체)

**Interfaces:**
- Consumes: `load_zip`, `load_paste`, `load_uploads`, `LoaderError` (T1); `SEVERITY_LABEL` (T2); `scan`, `has_critical_secret`, `ScanResult` (T3); `fetch_site`, `sourcemap_findings`, `FetchError` (T6); `ai_review`, `AIResult` (T7)
- Produces: `to_markdown(result: ScanResult, *, extra: list[Finding] = (), skipped: list[tuple[str,str]] = (), notes: list[str] = (), ai_used: bool = False, now: datetime | None = None) -> str`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_report_contains_findings_and_no_secrets():
    key = "sk-proj-" + "a"*40
    r = scan([SourceFile("src/a.js", f"k='{key}'", "zip")])
    md = to_markdown(r, skipped=[("big.js", "1MB 초과")], ai_used=True, now=datetime(2026,12,7,10,0))
    assert key not in md
    assert "🔴 위험" in md and "src/a.js:1" in md and "big.js" in md and "AI 정밀 검사: 사용" in md
    assert "2026-12-07 10:00" in md

def test_report_empty():
    assert "발견된 문제가 없어요" in to_markdown(scan([SourceFile("src/a.js", "let a=1", "zip")]))
```

- [ ] **Step 2: 실패 확인 → `report.py` 구현 → 통과 확인** — `uv run pytest tests/test_report.py -v` (FAIL → PASS). 구성: 제목, 검사 일시, 검사 파일 수, AI 사용 여부, 요약(위험도별 개수), 위험도별 섹션(제목, `파일:줄`, 분류, 코드 블록 조각, "왜 위험한가요?", "어떻게 고치나요?", `extra_locations`), 건너뛴 파일, 안내(notes).

- [ ] **Step 3: `streamlit_app.py` 작성** — spec 6.7 레이아웃. 구성 요소:
  - `st.set_page_config(page_title="내 코드에 비밀이 새고 있을까?", page_icon="🔐", layout="wide")`
  - 사이드바: AI 토글, `st.text_input(type="password")` 키(값은 `st.session_state`에만), 토글 켜면 "코드가 Anthropic으로 전송됩니다. 찾은 비밀값은 가려서 보냅니다." 안내, "이 도구가 보는 것" 설명.
  - 본문 탭 4개: `zip 업로드`(`file_uploader type=["zip"]`), `index 파일`(`accept_multiple_files=True`, html/js/css/json 등), `웹 주소`(`text_input` + "서버 코드는 볼 수 없어요" 안내), `코드 붙여넣기`(`text_area` + 파일명 입력). 각 탭에 "검사 시작" 버튼.
  - 실행: 입력 → `LoadResult`/`FetchResult` → `scan(mode="url" if 웹 주소 else "source")` → URL이면 `sourcemap_findings` 추가 → AI 켜져 있고 키 있으면 `st.spinner`로 `ai_review` → 결과를 `st.session_state["result"]`에 저장(탭 전환·필터 변경 시 재검사 방지).
  - 결과: `has_critical_secret`면 `st.error` 배너("이 키는 이미 노출됐을 수 있어요. 코드에서 지우기 전에 먼저 키를 폐기(재발급)하세요. 깃 기록과 이미 배포된 파일에 남아 있어요."). `st.columns(4)` 요약 메트릭(🔴/🟠/🔵/검사 파일 수). 위험도·분류 `st.multiselect` 필터. 결과마다 `st.expander(f"{SEVERITY_LABEL} {title}", expanded=severity=="critical")`: `파일:줄`·분류(unknown이면 "이 파일이 브라우저로 전달된다면"), AI면 "🤖 AI" 배지, `st.code(snippet)`, why, fix(markdown), 외 N곳. 결과가 없으면 `st.success("규칙상 발견된 문제가 없어요. 단, 서버 쪽 검증까지 보장하진 않아요.")`. 건너뛴 파일·notes·AI 오류는 `st.expander`/`st.warning`. `st.download_button("📄 보고서 내려받기 (.md)", to_markdown(...), "security-report.md")`.
  - `LoaderError`/`FetchError`는 `st.error(str(e))`.

- [ ] **Step 4: 화면 동작 확인** — `uv run streamlit run streamlit_app.py --server.headless true &` 후 Playwright 스크립트(스크래치패드)로 `tests/fixtures/vanilla_game`을 zip으로 만들어 업로드 → "검사 시작" → 🔴 결과와 키 폐기 배너가 보이고 원래 키 문자열이 페이지 텍스트에 없는지 확인, 스크린샷 확인. index 파일 탭에 `index.html`+`game.js` 업로드해서도 같은 확인.

- [ ] **Step 5: 전체 테스트** — `uv run pytest -q` → 전부 PASS.

- [ ] **Step 6: Commit & push** — `git add -A && git commit -m "feat: markdown report and Streamlit UI" && git push -u origin claude/web-game-api-security-detector-f9ewlj`
