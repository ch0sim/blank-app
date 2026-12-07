# 🔐 내 코드에 비밀이 새고 있을까?

바이브 코딩으로 만든 웹게임·웹앱에서 **브라우저로 새는 비밀값**과 **조작할 수 있는 점수·포인트·결제 로직**을 찾아
초보자도 이해할 수 있는 한국어로 조언해 주는 도구예요. 코드를 직접 고치지는 않아요.

## 무엇을 찾나요?

- **노출된 키**: OpenAI·Anthropic·Stripe·토스페이먼츠·포트원·AWS·GitHub·Supabase `service_role` 키, DB 접속 주소 등
- **환경변수 실수**: `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_` 같은 접두사가 붙은 비밀키(빌드할 때 브라우저 코드에 들어가요), `.gitignore`에 빠진 `.env`
- **조작 가능한 로직**: 브라우저가 정해서 보내는 점수·코인, 브라우저에서 DB에 직접 쓰는 포인트, localStorage에만 있는 재화, 브라우저에서 하는 관리자 판정, 쿠폰 정답
- **결제**: 브라우저가 정하는 결제 금액, 결제 확인 없이 성공 페이지에서 지급, 서명 검증 없는 웹훅
- **웹 주소 검사**: 공개된 소스맵(.map)

Firebase 웹 설정이나 Supabase `anon` 키처럼 원래 공개용인 값은 "보안 규칙을 확인하세요" 수준의 참고로만 알려 줘요.

## 검사 방법

| 탭 | 설명 |
|---|---|
| 📦 zip 업로드 | 프로젝트 폴더를 압축해서 올려요 (최대 50MB) |
| 📄 index 파일 | `index.html`과 `.js` 파일을 바로 올려요 |
| 🌐 웹 주소 | 배포된 사이트가 브라우저로 내려보내는 HTML·JS를 받아서 검사해요 |
| ✍️ 코드 붙여넣기 | 코드 조각을 바로 붙여넣어요 |

사이드바에서 **AI 정밀 검사**를 켜고 자기 Anthropic API 키를 넣으면, 규칙이 놓친 로직 문제를 Claude가 한 번 더 살펴봐요.
코드는 비밀값을 가린 뒤에 전송하고, 키와 코드는 저장하지 않아요.

## 실행하기

[uv](https://docs.astral.sh/uv/)가 필요해요.

```
uv sync
uv run streamlit run streamlit_app.py
```

테스트:

```
uv run pytest
```

## 구조

```
streamlit_app.py      화면
detector/loader.py    zip·붙여넣기·업로드 파일 읽기
detector/fetcher.py   웹 주소에서 HTML·JS·소스맵 받기 (내부망 주소 차단)
detector/classify.py  브라우저 코드 / 서버 코드 / 설정 파일 판정
detector/rules/       검사 규칙 (secrets, env, logic, payments)
detector/scanner.py   규칙 실행, 결과 묶기·정렬
detector/ai_review.py 선택형 AI 정밀 검사
detector/report.py    마크다운 보고서
```
