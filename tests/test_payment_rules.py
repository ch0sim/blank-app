from conftest import load_dir
from detector.findings import SourceFile
from detector.scanner import scan


def _hits(files, rule_id, mode="source"):
    return [x for x in scan(files, mode=mode).findings if x.rule_id == rule_id]


def test_client_amount_without_server_recalc_critical():
    f = _hits([SourceFile("src/pay.js", "tossPayments.requestPayment('카드',{amount: cart.total, orderId})", "zip")], "pay.client_amount")
    assert f and f[0].severity == "critical"


def test_client_amount_to_own_checkout_api():
    code = "fetch('/api/checkout',{method:'POST',body:JSON.stringify({ productId, price: item.price })})"
    assert _hits([SourceFile("src/buy.js", code, "zip")], "pay.client_amount")


def test_literal_amount_not_flagged():
    assert not _hits([SourceFile("src/pay.js", "IMP.request_pay({ amount: 5000, name: '포인트' })", "zip")], "pay.client_amount")


def test_client_amount_with_server_recalc_is_info():
    files = [SourceFile("src/pay.js", "IMP.request_pay({amount: price})", "zip"),
             SourceFile("api/confirm.js", "const product = await db.products.find(id); if (paid.amount !== product.price) throw 1", "zip")]
    f = _hits(files, "pay.client_amount")
    assert f and f[0].severity == "info"


def test_url_mode_client_amount_is_warning_with_check_wording():
    f = _hits([SourceFile("https://s.com/a.js", "requestPayment({amount: total})", "url")], "pay.client_amount", mode="url")
    assert f and f[0].severity == "warning" and "서버에서 확인" in f[0].fix


def test_success_page_grant():
    code = "const p = new URLSearchParams(location.search); if (p.get('paymentKey')) supabase.from('profiles').update({ points: points + 1000 })"
    f = _hits([SourceFile("src/success.js", code, "zip")], "pay.success_page_grant")
    assert f and f[0].severity == "critical"


def test_success_page_with_confirm_call_ok():
    code = ("const p = new URLSearchParams(location.search);\n"
            "await fetch('/api/payments/confirm',{method:'POST',body:JSON.stringify({paymentKey: p.get('paymentKey'), orderId, amount})})")
    assert not _hits([SourceFile("src/success.js", code, "zip")], "pay.success_page_grant")


def test_webhook_no_verify():
    bad = SourceFile("app/api/webhook/route.ts", "const event = JSON.parse(await req.text()); if (event.type==='checkout.session.completed') grant()", "zip")
    good = SourceFile("app/api/webhook/route.ts", "const event = stripe.webhooks.constructEvent(body, sig, secret); if (event.type==='checkout.session.completed') grant()", "zip")
    f = _hits([bad], "pay.webhook_no_verify")
    assert f and f[0].severity == "warning"
    assert not _hits([good], "pay.webhook_no_verify")


def test_fixture_next_toss_shop():
    ids = {f.rule_id for f in scan(load_dir("next_toss_shop")).findings}
    assert {"pay.client_amount", "pay.success_page_grant", "pay.webhook_no_verify"} <= ids


def test_server_checkout_uses_request_amount():
    code = ("const session = await stripe.checkout.sessions.create({ line_items: [{ price_data: "
            "{ currency: 'krw', unit_amount: req.body.price }, quantity: 1 }] })")
    f = _hits([SourceFile("api/checkout.js", code, "zip")], "pay.client_amount")
    assert f and f[0].severity == "critical" and f[0].file_kind == "server"


def test_server_checkout_with_db_price_ok():
    code = "const p = await db.products.find(id); await stripe.checkout.sessions.create({ line_items: [{ price: p.stripePriceId, quantity: 1 }] })"
    assert not _hits([SourceFile("api/checkout.js", code, "zip")], "pay.client_amount")
