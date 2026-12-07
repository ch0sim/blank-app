import pytest

from detector.findings import SourceFile
from detector.scanner import scan


@pytest.mark.parametrize("code,rule_id,sev", [
    ("fetch('/api/score',{method:'POST',body:JSON.stringify({score})})", "logic.client_sends_value", "critical"),
    ("axios.post('/api/reward', { coins: myCoins })", "logic.client_sends_value", "critical"),
    ("await updateDoc(doc(db,'users',uid), { gold: gold + 10 })", "logic.client_db_write", "critical"),
    ("set(ref(db, 'users/' + uid + '/points'), points)", "logic.client_db_write", "critical"),
    ("supabase.from('profiles').update({ points: p })", "logic.client_db_write", "critical"),
    ("await supabase.from('scores').insert({ user_id: id, score: s })", "logic.client_db_write", "critical"),
    ("localStorage.setItem('coins', coins)", "logic.storage_currency", "warning"),
    ("document.cookie = 'gold=' + gold", "logic.storage_currency", "warning"),
    ("if (localStorage.getItem('isAdmin') === 'true') showAdmin()", "logic.client_admin_check", "warning"),
    ("if (user.email === 'me@site.com') showAdmin()", "logic.client_admin_check", "warning"),
    ("if (user.role === 'admin') renderPanel()", "logic.client_admin_check", "warning"),
    ("const COUPONS=['FREE100','VIP50']; if (COUPONS.includes(code)) addPoints(100)", "logic.client_coupon_list", "warning"),
])
def test_rules_hit(code, rule_id, sev):
    hits = [f for f in scan([SourceFile("src/a.js", code, "zip")]).findings if f.rule_id == rule_id]
    assert hits and hits[0].severity == sev


def test_logic_rules_skip_server_files():
    r = scan([SourceFile("api/score.js", "fetch(u,{body:JSON.stringify({score})})", "zip")])
    assert not [f for f in r.findings if f.rule_id.startswith("logic.")]


def test_action_only_request_ok():
    r = scan([SourceFile("src/a.js", "fetch('/api/kill',{method:'POST',body:JSON.stringify({enemyId})})", "zip")])
    assert not [f for f in r.findings if f.rule_id == "logic.client_sends_value"]


def test_get_request_reading_score_ok():
    r = scan([SourceFile("src/a.js", "const res = await fetch('/api/leaderboard'); showScores(await res.json())", "zip")])
    assert not [f for f in r.findings if f.rule_id == "logic.client_sends_value"]


def test_storing_settings_in_localstorage_ok():
    r = scan([SourceFile("src/a.js", "localStorage.setItem('volume', v); localStorage.setItem('theme','dark')", "zip")])
    assert not [f for f in r.findings if f.rule_id == "logic.storage_currency"]


def test_words_inside_other_words_ignored():
    r = scan([SourceFile("src/a.js", "fetch('/api/x',{method:'POST',body:JSON.stringify({expression, winner_name: n, levelName})})", "zip")])
    assert not [f for f in r.findings if f.rule_id == "logic.client_sends_value"]


def test_db_read_ok():
    r = scan([SourceFile("src/a.js", "const { data } = await supabase.from('profiles').select('points')", "zip")])
    assert not [f for f in r.findings if f.rule_id == "logic.client_db_write"]
