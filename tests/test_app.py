from streamlit.testing.v1 import AppTest


def _app():
    at = AppTest.from_file("streamlit_app.py", default_timeout=30)
    at.run()
    return at


def test_paste_scan_shows_results():
    at = _app()
    at.text_area(key="paste_code").input("const k='sk-proj-" + "a" * 40 + "'").run()
    at.button(key="run_paste").click().run()
    assert at.session_state["result"]["scan"].findings
    assert any("폐기" in e.value for e in at.error)


def test_failed_new_scan_clears_old_results():
    at = _app()
    at.text_area(key="paste_code").input("const k='sk-proj-" + "a" * 40 + "'").run()
    at.button(key="run_paste").click().run()
    assert at.session_state["result"]
    at.text_area(key="paste_code").input("").run()
    at.button(key="run_paste").click().run()
    assert not at.session_state["result"]
    assert not any("폐기" in e.value for e in at.error)
