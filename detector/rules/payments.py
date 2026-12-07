"""결제 규칙: 금액을 클라이언트가 정함, 성공 페이지만 보고 지급, 웹훅 서명 검증 누락."""
from __future__ import annotations

import re
from typing import Iterable

from detector.findings import SourceFile
from detector.rules.base import CLIENTISH, Match, Rule, ScanContext, arg_range, basename
from detector.rules.logic import _check_db_write, _check_sends_value

# ── 금액을 클라이언트가 정함 ────────────────────────────────────────────────

_PAY_CALL = re.compile(
    r"\brequestPayment\s*(\()"
    r"|\bIMP\s*\.\s*request_pay\s*(\()"
    r"|\bfetch\s*(\()\s*['\"`][^'\"`]*/api/[^'\"`]*(?:checkout|pay|payment|order|purchase)[^'\"`]*['\"`]"
    r"|\b[\w$]+\.post\s*(\()\s*['\"`][^'\"`]*/api/[^'\"`]*(?:checkout|pay|payment|order|purchase)[^'\"`]*['\"`]"
)
_SERVER_CREATE = re.compile(r"\b(?:checkout\.sessions|paymentIntents)\.create\s*(\()")
_AMOUNT_KV = re.compile(r"\b(amount|price|total\w*|unit_amount)\s*:\s*([^,}\n]+)")
_AMOUNT_SHORT = re.compile(r"[{,]\s*(amount|price|total|totalAmount|totalPrice)\s*(?=[,}])")
_FROM_REQUEST = re.compile(r"\b(?:req\.body|req\.query|body\.|request\.json|searchParams|params\.)")
_SERVER_RECALC = re.compile(r"\bamount\s*[!=]==?|[!=]==?\s*[\w$.]*\bamount\b|\bprice\s*[!=]==?")
_PRODUCT = re.compile(r"(?i)product|item|price|catalog|goods")

_WHY_CLIENT_AMOUNT = (
    "결제 금액을 브라우저 코드가 정해서 결제창이나 서버로 보내고 있어요. 사용자가 콘솔에서 금액을 `100`으로 바꿔도 "
    "서버가 다시 확인하지 않으면, 100원만 내고 비싼 상품이나 포인트를 받을 수 있어요."
)
_FIX_AMOUNT = (
    "**금액은 서버가 정하고, 결제 승인 전에 서버에서 다시 비교하세요.**\n\n"
    "1. 브라우저는 `상품 ID`만 서버에 보내요.\n"
    "2. 서버가 DB에서 상품 가격을 찾아 주문(orderId, 금액)을 저장해요.\n"
    "3. 결제가 끝나면 서버가 결제사 API(토스 `confirm`, 포트원 결제 조회, Stripe webhook)로 **실제 결제 금액이 "
    "저장해 둔 주문 금액과 같은지** 확인한 다음에 상품·포인트를 지급해요.\n\n"
    "```js\n// 서버 쪽 결제 승인 (토스페이먼츠 예시)\nconst order = await db.orders.find(orderId);\n"
    "if (order.amount !== Number(amount)) return res.status(400).json({ message: '금액이 달라요' });\n"
    "await fetch('https://api.tosspayments.com/v1/payments/confirm', { /* 시크릿 키는 서버 환경변수 */ });\n```"
)
_FIX_AMOUNT_URL = (
    "배포된 사이트만으로는 서버 코드를 볼 수 없어요. **서버에서 확인하고 있는지 점검하세요.**\n\n" + _FIX_AMOUNT
)


def _non_literal_amount(args: str) -> bool:
    for m in _AMOUNT_KV.finditer(args):
        value = m.group(2).strip()
        if not re.fullmatch(r"[\d_.\s]+|['\"`][\d,.\s]+['\"`]", value):
            return True
    return bool(_AMOUNT_SHORT.search(args))


def _server_recalculates(ctx: ScanContext) -> bool:
    return any(
        ctx.kind(f) == "server" and _SERVER_RECALC.search(f.text) and _PRODUCT.search(f.text)
        for f in ctx.files
    )


def _check_client_amount(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    kind = ctx.kind(f)
    if kind == "server":
        for m in _SERVER_CREATE.finditer(f.text):
            lo, hi = arg_range(f.text, m.start(1))
            args = f.text[lo:hi]
            if any(_FROM_REQUEST.search(v.group(2)) for v in _AMOUNT_KV.finditer(args)):
                yield Match(m.start(), m.start(1), severity="critical",
                            why="서버가 결제를 만들면서 금액을 브라우저가 보낸 값(`req.body` 등)에서 그대로 가져와요. "
                                "사용자가 금액을 마음대로 바꿔 보낼 수 있어요.")
        return
    for m in _PAY_CALL.finditer(f.text):
        open_idx = next(m.start(g) for g in range(1, 5) if m.group(g))
        lo, hi = arg_range(f.text, open_idx)
        if not _non_literal_amount(f.text[lo:hi]):
            continue
        if ctx.mode == "url":
            yield Match(m.start(), open_idx, severity="warning", fix=_FIX_AMOUNT_URL)
        elif _server_recalculates(ctx):
            yield Match(m.start(), open_idx, severity="info",
                        title="결제 금액을 브라우저가 보내요 — 서버 확인 코드가 있는지 점검하세요",
                        why="서버에서 금액을 다시 확인하는 코드가 보여요. 브라우저가 보낸 값이 아니라 상품 가격(DB)과 "
                            "비교하는지 확인하세요.")
        else:
            yield Match(m.start(), open_idx)


CLIENT_AMOUNT = Rule(
    id="pay.client_amount",
    title="결제 금액을 브라우저가 정하고 있어요",
    severity_client="critical",
    severity_server="critical",
    kinds=frozenset({"client", "unknown", "server"}),
    check=_check_client_amount,
    why=_WHY_CLIENT_AMOUNT,
    fix=_FIX_AMOUNT,
)


# ── 성공 페이지만 보고 지급 ─────────────────────────────────────────────────

_PAY_SIGNAL = re.compile(r"\b(?:paymentKey|imp_uid|merchant_uid|session_id|sessionId|paymentId|payment_id|txId|tx_id)\b")
_SUCCESS_PATH = re.compile(r"(?i)success|complete|paid|thank")
_VERIFY = re.compile(r"(?i)confirm|verif|validat|/v1/payments|getPayment|payments/")


def _check_success_grant(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if not (_PAY_SIGNAL.search(f.text) or _SUCCESS_PATH.search(f.path)):
        return
    if _VERIFY.search(f.text):
        return
    for m in [*_check_db_write(f, ctx), *_check_sends_value(f, ctx)]:
        yield m


SUCCESS_GRANT = Rule(
    id="pay.success_page_grant",
    title="결제 확인 없이 '성공' 화면에서 포인트·상품을 지급하고 있어요",
    severity_client="critical",
    severity_server=None,
    kinds=CLIENTISH,
    check=_check_success_grant,
    why=("결제 성공 페이지(또는 콜백)에서 결제사에 진짜 결제됐는지 묻지 않고 바로 포인트·상품을 지급해요. "
         "누구나 결제하지 않고 성공 페이지 주소(`/success?paymentKey=아무거나`)로 들어가기만 하면 보상을 받을 수 있어요."),
    fix=("**결제 승인과 지급은 반드시 서버에서 하세요.**\n\n"
         "1. 성공 페이지는 `paymentKey`, `orderId`, `amount`를 내 서버로 보내기만 해요.\n"
         "2. 서버가 결제사 API(토스 `/v1/payments/confirm`, 포트원 결제 단건 조회, Stripe는 webhook)로 결제를 확인하고, "
         "금액이 주문과 같은지 비교해요.\n"
         "3. 확인이 끝난 다음에 서버가 포인트·상품을 지급하고, 같은 주문으로 두 번 지급하지 않게 주문 상태를 저장해요.\n\n"
         "```js\n// 성공 페이지(브라우저)\nawait fetch('/api/payments/confirm', {\n  method: 'POST',\n"
         "  body: JSON.stringify({ paymentKey, orderId, amount }),\n});\n```"),
)


# ── 웹훅 서명 검증 누락 ─────────────────────────────────────────────────────

_WEBHOOK_EVENT = re.compile(r"checkout\.session\.\w+|payment_intent\.\w+|\bevent\.type\b|\beventType\b|\bevent_type\b")
_WEBHOOK_VERIFY = re.compile(r"constructEvent|verifyWebhook|Webhook\.verify|webhooks\.unwrap|svix|[Ss]ignature")


def _check_webhook(f: SourceFile, ctx: ScanContext) -> Iterable[Match]:
    if "webhook" not in f.path.lower() and "webhook" not in f.text.lower():
        return
    if _WEBHOOK_VERIFY.search(f.text):
        return
    m = _WEBHOOK_EVENT.search(f.text)
    if m:
        yield Match(m.start(), m.end())


WEBHOOK = Rule(
    id="pay.webhook_no_verify",
    title="결제 웹훅이 진짜 결제사에서 왔는지 확인하지 않아요",
    severity_client="warning",
    severity_server="warning",
    kinds=frozenset({"server"}),
    check=_check_webhook,
    why=("웹훅 주소는 누구나 요청을 보낼 수 있어요. 서명(signature)을 확인하지 않으면 누군가 '결제 완료' 이벤트를 "
         "가짜로 만들어 보내서 결제 없이 포인트·상품을 받을 수 있어요."),
    fix=("결제사가 주는 서명 검증 함수를 쓰세요. 웹훅 시크릿은 서버 환경변수에 두세요.\n\n"
         "```js\n// Stripe 예시 (Next.js route)\nconst sig = req.headers.get('stripe-signature');\nconst body = await req.text();\n"
         "const event = stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET);\n```\n\n"
         "토스페이먼츠·포트원 웹훅은 받은 내용을 그대로 믿지 말고, 결제 ID로 결제사 API를 다시 조회해서 확인하세요."),
)

RULES = [CLIENT_AMOUNT, SUCCESS_GRANT, WEBHOOK]
