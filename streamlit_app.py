"""클라이언트 노출 보안 감지기 — Streamlit 화면."""
from __future__ import annotations

import streamlit as st

from detector.ai_review import ai_review
from detector.fetcher import FetchError, fetch_site, sourcemap_findings
from detector.findings import KIND_LABEL, SEVERITY_LABEL, SEVERITY_ORDER, Finding
from detector.loader import LoaderError, load_paste, load_uploads, load_zip
from detector.report import merged_findings, to_markdown
from detector.scanner import has_critical_secret, scan

st.set_page_config(page_title="내 코드에 비밀이 새고 있을까?", page_icon="🔐", layout="wide")

# ── 사이드바 ────────────────────────────────────────────────────────────────
with st.sidebar:
    st.header("🤖 AI 정밀 검사")
    use_ai = st.toggle("AI 정밀 검사 켜기", key="use_ai",
                       help="규칙이 놓친 로직 문제를 AI(Claude)가 한 번 더 살펴봐요.")
    if use_ai:
        st.text_input("Anthropic API 키", type="password", key="api_key",
                      help="키는 이 브라우저 세션 동안만 쓰고 저장하지 않아요.")
        st.info("코드가 Anthropic으로 전송됩니다. 찾은 비밀값은 가려서 보냅니다. 검사할 때마다 API 요금이 들어요.")
    st.divider()
    st.subheader("이 도구가 보는 것")
    st.markdown(
        "- 브라우저 코드에 들어 있는 **API 키·비밀번호**\n"
        "- `VITE_`·`NEXT_PUBLIC_` 같은 접두사가 붙은 **비밀 환경변수**\n"
        "- 브라우저가 정하는 **점수·코인·포인트**\n"
        "- 브라우저가 정하는 **결제 금액**, 확인 없는 **지급**\n"
        "- 브라우저에서 하는 **관리자 판정**, 쿠폰 정답"
    )
    st.caption("코드를 고치지 않고 조언만 해요. 올린 코드와 결과는 저장하지 않아요.")

# ── 입력 ────────────────────────────────────────────────────────────────────
st.title("🔐 내 코드에 비밀이 새고 있을까?")
st.write("바이브 코딩으로 만든 웹게임·웹앱에서 **브라우저로 새는 키**와 **조작할 수 있는 점수·포인트·결제 로직**을 찾아 드려요.")

tab_zip, tab_index, tab_url, tab_paste = st.tabs(["📦 zip 업로드", "📄 index 파일", "🌐 웹 주소", "✍️ 코드 붙여넣기"])


def _run(kind: str) -> None:
    st.session_state["result"] = None  # 새 검사가 실패해도 이전 결과가 남아 보이지 않게
    files, skipped, notes, mode, sm_findings = [], [], [], "source", []
    try:
        if kind == "zip":
            up = st.session_state.get("zip_file")
            if up is None:
                st.warning("zip 파일을 먼저 올려 주세요.")
                return
            loaded = load_zip(up.getvalue())
            files, skipped = loaded.files, loaded.skipped
        elif kind == "index":
            ups = st.session_state.get("index_files") or []
            if not ups:
                st.warning("index.html 등 파일을 먼저 올려 주세요.")
                return
            loaded = load_uploads([(u.name, u.getvalue()) for u in ups])
            files, skipped = loaded.files, loaded.skipped
        elif kind == "url":
            url = (st.session_state.get("site_url") or "").strip()
            if not url:
                st.warning("웹 주소를 먼저 입력해 주세요.")
                return
            with st.spinner("사이트에서 HTML·JS 파일을 받아 오는 중이에요…"):
                fetched = fetch_site(url)
            files, notes, mode = fetched.files, fetched.notes, "url"
            sm_findings = sourcemap_findings(fetched)
        else:
            code = st.session_state.get("paste_code") or ""
            if not code.strip():
                st.warning("코드를 먼저 붙여넣어 주세요.")
                return
            files = load_paste(code, st.session_state.get("paste_name") or "pasted.js").files
    except (LoaderError, FetchError) as e:
        st.error(str(e))
        return

    if not files:
        st.warning("검사할 파일을 찾지 못했어요. 지원하는 파일(js, ts, html, vue, env 등)이 있는지 확인해 주세요.")
        return

    result = scan(files, mode=mode)
    ai = None
    if st.session_state.get("use_ai"):
        key = (st.session_state.get("api_key") or "").strip()
        if not key:
            notes.append("AI 정밀 검사를 켰지만 API 키가 없어서 규칙 검사만 했어요.")
        else:
            with st.spinner("AI가 코드를 살펴보는 중이에요… (1~2분 걸릴 수 있어요)"):
                ai = ai_review(files, result, key)

    st.session_state["result"] = {
        "scan": result, "extra": sm_findings + (ai.findings if ai else []), "skipped": skipped,
        "notes": notes, "ai": ai, "mode": mode,
    }


with tab_zip:
    st.file_uploader("프로젝트 폴더를 zip으로 압축해서 올려 주세요 (최대 50MB, node_modules는 빼도 돼요)",
                     type=["zip"], key="zip_file")
    st.button("검사 시작", key="run_zip", type="primary", on_click=_run, args=("zip",))

with tab_index:
    st.file_uploader("index.html과 함께 쓰는 .js·.css 파일을 같이 올려 주세요 (여러 개 선택 가능)",
                     type=["html", "htm", "js", "mjs", "jsx", "ts", "tsx", "css", "json", "vue", "svelte"],
                     accept_multiple_files=True, key="index_files")
    st.button("검사 시작", key="run_index", type="primary", on_click=_run, args=("index",))

with tab_url:
    st.text_input("배포된 사이트 주소", placeholder="https://my-game.vercel.app", key="site_url")
    st.caption("공격자가 보는 것과 같은 HTML·JS 파일을 받아서 검사해요. 서버 코드는 볼 수 없어서, "
               "서버에서 확인해야 하는 문제는 '점검하세요'로 안내해요. 내 사이트만 검사해 주세요.")
    st.button("검사 시작", key="run_url", type="primary", on_click=_run, args=("url",))

with tab_paste:
    st.text_input("파일 이름 (선택)", value="pasted.js", key="paste_name",
                  help="예: src/game.js, api/score.js — 이름을 보고 브라우저 코드인지 서버 코드인지 판단해요.")
    st.text_area("코드를 붙여넣어 주세요", height=260, key="paste_code")
    st.button("검사 시작", key="run_paste", type="primary", on_click=_run, args=("paste",))

# ── 결과 ────────────────────────────────────────────────────────────────────
res = st.session_state.get("result")
if res:
    result, ai = res["scan"], res["ai"]
    findings: list[Finding] = merged_findings(result, res["extra"])
    st.divider()
    st.header("검사 결과")

    if has_critical_secret(result):
        st.error("🚨 **이 키는 이미 노출됐을 수 있어요. 코드에서 지우기 전에 먼저 키를 폐기(재발급)하세요.** "
                 "깃 기록과 이미 배포된 파일에 그대로 남아 있어요.")
    if res["mode"] == "url":
        st.info("웹 주소 검사는 브라우저로 내려오는 파일만 볼 수 있어요. 서버 쪽 검증 여부는 직접 확인해 주세요.")
    if ai and ai.error:
        st.warning(f"AI 정밀 검사: {ai.error}")

    cols = st.columns(4)
    for col, sev in zip(cols, SEVERITY_ORDER):
        col.metric(SEVERITY_LABEL[sev], sum(1 for f in findings if f.severity == sev))
    cols[3].metric("검사한 파일", result.files_scanned)

    if not findings:
        st.success("규칙상 발견된 문제가 없어요. 단, 서버 쪽 검증까지 보장하진 않아요.")
    else:
        fc1, fc2 = st.columns(2)
        sev_filter = fc1.multiselect("위험도", list(SEVERITY_ORDER), default=list(SEVERITY_ORDER),
                                     format_func=lambda s: SEVERITY_LABEL[s])
        kind_filter = fc2.multiselect("파일 분류", list(KIND_LABEL), default=list(KIND_LABEL),
                                      format_func=lambda k: KIND_LABEL[k])
        shown = [f for f in findings if f.severity in sev_filter and f.file_kind in kind_filter]
        for f in shown:
            badge = " 🤖 AI" if f.source == "ai" else ""
            with st.expander(f"{SEVERITY_LABEL[f.severity]}{badge}  {f.title}", expanded=f.severity == "critical"):
                where = f"`{f.location}` · {KIND_LABEL[f.file_kind]}"
                if f.file_kind == "unknown":
                    where += " (이 파일이 브라우저로 전달된다면)"
                st.markdown(where)
                if f.extra_locations:
                    st.caption(f"같은 문제가 {len(f.extra_locations)}곳 더 있어요: " + ", ".join(f.extra_locations))
                if f.snippet:
                    st.code(f.snippet)
                st.markdown("**왜 위험한가요?**")
                st.markdown(f.why)
                st.markdown("**어떻게 고치나요?**")
                st.markdown(f.fix)
        if not shown:
            st.caption("선택한 조건에 맞는 결과가 없어요.")

    if res["skipped"]:
        with st.expander(f"건너뛴 파일 {len(res['skipped'])}개"):
            for path, why in res["skipped"]:
                st.markdown(f"- `{path}`: {why}")
    if res["notes"]:
        with st.expander("참고"):
            for n in res["notes"]:
                st.markdown(f"- {n}")
    if ai and ai.dropped_files:
        st.caption(f"AI에게 보낼 양이 너무 많아서 {len(ai.dropped_files)}개 파일은 AI 검사에서 뺐어요.")

    st.download_button(
        "📄 보고서 내려받기 (.md)",
        to_markdown(result, extra=res["extra"], skipped=res["skipped"], notes=res["notes"], ai_used=ai is not None),
        file_name="security-report.md",
        mime="text/markdown",
    )
