"""환경변수 규칙: 공개 접두사가 붙은 비밀값, .gitignore 누락."""
from __future__ import annotations

import fnmatch
import re
from typing import Iterable

from detector.findings import SourceFile
from detector.rules.base import Match, Rule, ScanContext, basename, is_dotenv

_PUBLIC_VAR = re.compile(r"(?<![A-Za-z0-9_])((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]+)")
_SECRET_WORD = re.compile(
    r"SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC|CLAUDE|GEMINI|PASSWORD|ADMIN_KEY|(?:^|_)SK(?:_|$)"
    r"|DATABASE_URL|DB_URL|MONGODB|POSTGRES|WEBHOOK_SECRET"
)
_NOT_SECRET_SUFFIX = re.compile(r"_(?:BASE_URL|API_URL|ENDPOINT|MODEL|VERSION|REGION)$")
_DOTENV_ASSIGN = re.compile(r"^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*['\"]?([^'\"\n#]*)", re.M)
_ENV_TEMPLATE = (".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults")


def _is_public_secret(name: str) -> bool:
    rest = _PUBLIC_VAR.match(name)
    if not rest:
        return False
    tail = name.split("_", 2)[-1] if name.startswith(("NEXT_PUBLIC_", "EXPO_PUBLIC_", "REACT_APP_")) else name.split("_", 1)[-1]
    return bool(_SECRET_WORD.search(tail)) and not _NOT_SECRET_SUFFIX.search(tail)


def _check_public_secret(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if is_dotenv(f.path):
        for m in _DOTENV_ASSIGN.finditer(f.text):
            name, value = m.group(1), m.group(2).strip()
            if _is_public_secret(name):
                yield Match(m.start(1), m.end(1), group_key=name)
        return
    for m in _PUBLIC_VAR.finditer(f.text):
        if _is_public_secret(m.group(1)):
            yield Match(m.start(1), m.end(1), group_key=m.group(1))


PUBLIC_SECRET = Rule(
    id="env.public_secret",
    title="비밀키 환경변수에 '공개용' 접두사가 붙어 있어요",
    severity_client="critical",
    severity_server="critical",
    kinds=frozenset({"config", "client", "unknown"}),
    check=_check_public_secret,
    why=("`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` 같은 접두사가 붙은 환경변수는 빌드할 때 "
         "**브라우저 코드 안에 그대로 복사**돼요. .env 파일에 넣었으니 안전하다고 생각하기 쉽지만, "
         "배포된 사이트의 JS 파일을 열면 누구나 이 값을 볼 수 있어요. 바이브 코딩에서 가장 흔한 실수예요."),
    fix=("1. **먼저 이 키를 폐기하고 새로 발급하세요.** 이미 배포했다면 노출된 상태예요.\n"
         "2. 새 키는 접두사 **없이** 저장하세요. 예: `VITE_OPENAI_API_KEY` → `OPENAI_API_KEY`\n"
         "3. 접두사 없는 변수는 브라우저에서 읽을 수 없으니, 이 키를 쓰는 코드를 서버(API 라우트, "
         "서버리스 함수, Supabase Edge Function 등)로 옮기고 브라우저는 내 서버만 부르게 하세요.\n\n"
         "```js\n// 서버 쪽 (예: api/ai.js)\nconst key = process.env.OPENAI_API_KEY; // 접두사 없음\n```\n\n"
         "참고: Supabase `anon` 키, Stripe `publishable` 키, Firebase 설정처럼 **원래 공개용인 값**은 접두사를 붙여도 괜찮아요."),
)


def _gitignore_patterns(ctx: ScanContext) -> list[str]:
    pats: list[str] = []
    for f in ctx.files:
        if basename(f.path) == ".gitignore":
            for line in f.text.splitlines():
                line = line.strip()
                if line and not line.startswith(("#", "!")):
                    pats.append(line.lstrip("/").removeprefix("**/").rstrip("/"))
    return pats


def _check_not_ignored(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    name = basename(f.path)
    if not is_dotenv(f.path) or name.startswith(_ENV_TEMPLATE):
        return
    if any(fnmatch.fnmatch(name, p) for p in _gitignore_patterns(ctx)):
        return
    yield Match(0, 0)


NOT_GITIGNORED = Rule(
    id="env.not_gitignored",
    title=".env 파일이 깃허브에 올라갈 수 있어요",
    severity_client="warning",
    severity_server="warning",
    kinds=frozenset({"config"}),
    check=_check_not_ignored,
    why=(".env 파일에는 보통 비밀키가 들어 있는데, `.gitignore`에 `.env`가 없어서 깃허브에 같이 올라갈 수 있어요. "
         "공개 저장소라면 몇 분 안에 키를 훔쳐 가는 봇들이 있어요."),
    fix=("1. 프로젝트 맨 위 폴더의 `.gitignore`에 아래 줄을 추가하세요.\n\n```\n.env\n.env.*\n!.env.example\n```\n\n"
         "2. 이미 깃허브에 올렸다면 `git rm --cached .env`로 추적을 멈추고, **안에 있던 키는 모두 재발급**하세요. "
         "깃 기록에 남아 있어서 지우는 것만으로는 부족해요.\n"
         "3. 다른 사람에게는 값을 비운 `.env.example` 파일을 공유하세요."),
)

RULES = [PUBLIC_SECRET, NOT_GITIGNORED]
