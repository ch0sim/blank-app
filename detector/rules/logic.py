"""조작 가능한 로직 규칙: 점수·재화·관리자 판정·쿠폰을 클라이언트가 정하는 코드."""
from __future__ import annotations

import re
from typing import Iterable

from detector.findings import SourceFile
from detector.rules.base import CLIENTISH, Match, Rule, ScanContext, arg_range, currency_word

# ── 점수·재화를 서버에 그대로 보냄 ──────────────────────────────────────────

_SEND_CALLS = re.compile(
    r"\bfetch\s*(\()"
    r"|\b[\w$]+\.(?:post|put|patch)\s*(\()"
    r"|\bnavigator\.sendBeacon\s*(\()"
    r"|\b[\w$]+\.(?:send|emit)\s*(\()"
    r"|\$\.ajax\s*(\()"
)


def _check_sends_value(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    for m in _SEND_CALLS.finditer(f.text):
        open_idx = next(m.start(g) for g in range(1, 6) if m.group(g))
        lo, hi = arg_range(f.text, open_idx)
        args = f.text[lo:hi]
        if m.group(0).startswith("fetch") and not re.search(r"\bbody\s*:", args):
            continue  # 본문 없는 fetch는 읽기 요청이다
        word = currency_word(args, include_strings=False)
        if word:
            yield Match(m.start(), m.start() + len(m.group(0)))


SENDS_VALUE = Rule(
    id="logic.client_sends_value",
    title="점수·재화 값을 브라우저가 정해서 서버로 보내고 있어요",
    severity_client="critical",
    severity_server=None,
    kinds=CLIENTISH,
    check=_check_sends_value,
    why=("브라우저가 계산한 점수·코인·보상 값을 서버에 그대로 보내고 있어요. 브라우저 코드는 사용자가 마음대로 "
         "바꿀 수 있어서, 개발자 도구 콘솔에서 `score = 999999` 한 줄이면 랭킹 1위가 되거나 무한 보상을 받을 수 있어요."),
    fix=("**결과 대신 행동을 보내고, 서버가 직접 계산·검증하게 바꾸세요.**\n\n"
         "- 나쁜 예: `{ score: 999999 }` → 서버가 그대로 저장\n"
         "- 좋은 예: `{ action: 'enemy_killed', enemyId }` → 서버가 \"이 적은 10점\"이라고 계산해서 더함\n\n"
         "서버에서는 말이 안 되는 값을 막으세요. (예: 1초에 100마리 처치, 게임 시간보다 큰 점수, 하루 보상 횟수 초과)\n\n"
         "```js\n// 서버 쪽\napp.post('/api/kill', async (req, res) => {\n  const user = await getLoggedInUser(req);\n"
         "  const enemy = ENEMIES[req.body.enemyId];         // 점수표는 서버가 가지고 있어요\n"
         "  if (!enemy || tooFast(user)) return res.status(400).end();\n"
         "  await db.addScore(user.id, enemy.points);\n  res.json({ ok: true });\n});\n```"),
)


# ── 브라우저에서 DB에 재화를 직접 씀 ────────────────────────────────────────

_DB_WRITES = re.compile(
    r"\.from\s*\(\s*['\"`][^'\"`]+['\"`]\s*\)\s*\.(?:insert|update|upsert)\s*(\()"            # Supabase
    r"|\b(?:setDoc|updateDoc|addDoc|set|update|push)\s*(\()\s*(?:ref|doc|collection|child)\s*\("  # Firebase 모듈식
    r"|\.(?:ref|doc|child|collection)\s*\([^()]*\)\s*\.(?:set|update|push|add)\s*(\()"       # Firebase 예전 방식
)


def _check_db_write(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    for m in _DB_WRITES.finditer(f.text):
        open_idx = next(m.start(g) for g in range(1, 4) if m.group(g))
        _, hi = arg_range(f.text, open_idx)
        call = f.text[m.start():hi]  # 테이블 이름·경로까지 포함해서 본다
        if currency_word(call, include_strings=True):
            yield Match(m.start(), open_idx)


DB_WRITE = Rule(
    id="logic.client_db_write",
    title="브라우저에서 DB의 점수·포인트를 직접 바꾸고 있어요",
    severity_client="critical",
    severity_server=None,
    kinds=CLIENTISH,
    check=_check_db_write,
    why=("브라우저 코드가 Supabase나 Firebase에 점수·포인트를 직접 써요. 이 코드가 동작한다는 건, 같은 키를 가진 "
         "누구나 콘솔에서 같은 요청을 숫자만 바꿔 보낼 수 있다는 뜻이에요. 포인트 무한 충전이 가능해요."),
    fix=("1. **DB 쓰기 권한을 막으세요.** Supabase는 RLS 정책에서 이 컬럼의 update를 막고, Firebase는 보안 규칙에서 "
         "`allow write: if false`로 막으세요.\n"
         "2. 포인트를 바꾸는 일은 **서버 함수**(Supabase Edge Function / Firebase Cloud Functions)로 옮기고, "
         "서버가 조건(출석 여부, 하루 한 번 등)을 확인한 다음 더하게 하세요.\n\n"
         "```js\n// 브라우저 — 직접 쓰지 않고 서버 함수를 불러요\nawait supabase.functions.invoke('claim-daily-bonus');\n\n"
         "// 서버 함수 — 조건 확인 후 포인트 지급\nif (await alreadyClaimedToday(user.id)) return new Response('이미 받았어요', { status: 400 });\n"
         "await admin.rpc('add_points', { uid: user.id, amount: 100 });\n```"),
)


# ── 재화를 브라우저 저장소에만 둠 ───────────────────────────────────────────

_STORAGE = re.compile(
    r"\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*(\()"
    r"|\b(?:localStorage|sessionStorage)\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"`]([^'\"`]+)['\"`]\s*\])\s*=(?!=)"
    r"|\bdocument\.cookie\s*=(?!=)"
)


def _check_storage(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    for m in _STORAGE.finditer(f.text):
        if m.group(1):
            _, hi = arg_range(f.text, m.start(1))
            target = f.text[m.start(1):hi]
        elif m.group(2) or m.group(3):
            target = m.group(2) or m.group(3)
        else:
            end = f.text.find("\n", m.end())
            target = f.text[m.end(): end if end != -1 else len(f.text)]
        if currency_word(target, include_strings=True):
            yield Match(m.start(), m.end())


STORAGE = Rule(
    id="logic.storage_currency",
    title="코인·점수를 브라우저 저장소에만 보관하고 있어요",
    severity_client="warning",
    severity_server=None,
    kinds=CLIENTISH,
    check=_check_storage,
    why=("localStorage·sessionStorage·쿠키는 사용자가 개발자 도구에서 마음대로 고칠 수 있어요. 혼자 하는 게임이라면 "
         "괜찮을 수 있지만, 이 값이 **랭킹·보상·결제·다른 사람과의 거래**와 연결되면 누구나 원하는 만큼 늘릴 수 있어요."),
    fix=("- 혼자 하는 게임의 진행 상황이라면 그대로 둬도 괜찮아요.\n"
         "- 랭킹·보상·유료 아이템과 연결된다면 **진짜 값은 서버 DB에 두고**, 브라우저 저장소는 화면에 보여 주는 "
         "임시 복사본으로만 쓰세요. 값을 바꾸는 일은 서버가 검증한 뒤에 하세요."),
)


# ── 관리자·권한 판정을 브라우저에서 함 ──────────────────────────────────────

_ADMIN = re.compile(
    r"(?i)\b(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|setItem)\s*\(\s*['\"`]\w*(?:admin|role|vip|premium)\w*['\"`]"
    r"|\.role\s*[!=]==?\s*['\"`](?:admin|owner|superuser|manager)['\"`]"
    r"|['\"`](?:admin|owner|superuser)['\"`]\s*[!=]==?\s*[\w$.]+\.role\b"
    r"|\.email\s*[!=]==?\s*['\"`][^'\"`\s@]+@[^'\"`\s]+['\"`]"
    r"|\bis_?admin\s*[:=]\s*(?:true\b|['\"`]true['\"`])"
)


def _check_admin(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    for m in _ADMIN.finditer(f.text):
        yield Match(m.start(), m.end())


ADMIN = Rule(
    id="logic.client_admin_check",
    title="관리자 여부를 브라우저에서 판단하고 있어요",
    severity_client="warning",
    severity_server=None,
    kinds=CLIENTISH,
    check=_check_admin,
    why=("관리자인지 아닌지를 브라우저 코드가 정하고 있어요. 사용자는 localStorage 값을 바꾸거나 코드를 고쳐서 "
         "관리자 화면을 열 수 있어요. 관리자 이메일이 코드에 적혀 있으면 그것도 누구나 볼 수 있어요."),
    fix=("화면을 숨기는 건 괜찮지만, **실제 관리자 기능(삭제, 포인트 지급 등)은 서버에서 다시 확인**해야 해요.\n\n"
         "- 서버(또는 Supabase RLS / Firebase 규칙)에서 로그인한 사용자의 권한을 DB나 커스텀 클레임으로 확인하세요.\n"
         "- 관리자 이메일 목록은 서버 환경변수나 DB에 두세요.\n\n"
         "```js\n// 서버 쪽\nconst user = await getLoggedInUser(req);\nif (!(await isAdminInDb(user.id))) return res.status(403).end();\n```"),
)


# ── 쿠폰·코드 목록이 브라우저에 있음 ────────────────────────────────────────

_COUPON_LIST = re.compile(
    r"(?i)\b([\w$]*(?:coupon|promo|redeem|gift_?code|code)s?[\w$]*)\s*=\s*\[\s*['\"`][^\]]{0,500}\]"
)
_COUPON_CMP = re.compile(
    r"(?i)\b[\w$]*(?:coupon|promo|redeem|code)[\w$]*\s*===?\s*['\"`][A-Z0-9_\-]{4,}['\"`]"
)


def _check_coupon(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    for m in _COUPON_LIST.finditer(f.text):
        name = re.escape(m.group(1))
        if re.search(name + r"\s*(?:\.\s*(?:includes|indexOf|find|some)\s*\(|\[)", f.text[m.end():]):
            yield Match(m.start(), m.end())
    for m in _COUPON_CMP.finditer(f.text):
        yield Match(m.start(), m.end())


COUPON = Rule(
    id="logic.client_coupon_list",
    title="쿠폰·코드 정답이 브라우저 코드에 들어 있어요",
    severity_client="warning",
    severity_server=None,
    kinds=CLIENTISH,
    check=_check_coupon,
    why=("쿠폰 코드나 비밀 코드를 브라우저에서 비교하고 있어요. 코드를 열어 보면 정답이 다 보이고, "
         "비교하는 부분을 건너뛰고 보상만 받을 수도 있어요."),
    fix=("쿠폰 목록과 사용 여부는 **서버 DB에 두고**, 브라우저는 사용자가 입력한 코드만 서버로 보내세요. "
         "서버가 유효한지, 이미 썼는지 확인한 다음 보상을 주게 하세요.\n\n"
         "```js\n// 브라우저\nawait fetch('/api/redeem', { method: 'POST', body: JSON.stringify({ code: input.value }) });\n```"),
)

RULES = [SENDS_VALUE, DB_WRITE, STORAGE, ADMIN, COUPON]
