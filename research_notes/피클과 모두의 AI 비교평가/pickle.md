# 피클 (Pickle) 조사 노트

> 방법 주의: WebFetch는 샌드박스 네트워크 제한으로 모든 기사 원문 접근이 실패(ENOTFOUND)했고, 아래 내용은 WebSearch 결과 요약(스니펫)에 근거함. 원문 직접 확인 안 됨. 직접 사용/벤치마크 테스트는 하지 못함. 보도 시점은 대부분 2026-11 ~ 12월 초.

## 1. 피클은 무엇이고, 누가 운영하며, 언제 출시, 이용자 수는?

### Takeaway
"피클: 나만의 AI 에이전트"는 한국인 창업자가 미국 법인(Pickle, Inc.)으로 만든 개인용 AI 에이전트 앱이다. 초기에는 화상회의용 AI 아바타("바디 더블")로 출발했다가 피봇했다. 모호성: 같은 이름의 '피클플러스'(OTT 구독 공유, 별개 회사)와 구분 필요. 2026년 11월 국내에서 폭발적으로 확산(11월 MAU 약 57만 명).

### Cited Findings
- 피클은 한국 창업자들이 만든 개인용 AI 에이전트 앱으로, 챗봇 답변에 그치지 않고 직접 일을 처리한다 — [검색 요약: 디지털데일리 등](https://www.ddaily.co.kr/page/view/2026110303331226363)
- 초기 제품은 Zoom 등 화상회의에서 쓰는 AI 아바타(바디 더블); 월 24달러부터로 안내됨 — [SourceForge](https://www.sourceforge.net/software/product/Pickle-AI), [YC Launches](https://www.ycombinator.com/launches/MnF-pickle-ai-body-double-for-video-calls)
- 2025년 6월 시드 투자: 국내 매체 60억 원, 시드테이블은 440만 달러로 표기(YC 및 실리콘밸리 VC 참여) — [fnnews](https://www.fnnews.com/news/202506051528075371), [Seedtable](https://seedtable.com/companies/pickle-2/funding-rounds/seed-2025-06)
- 주식회사 피클 2024년 9월 설립, 국내 정보사이트상 대표 박채근; YC 페이지는 CEO Daniel Park, 팀 15명 — [The VC](https://thevc.kr/pickle), [YC](https://www.ycombinator.com/companies/pickle-2) (두 이름 표기가 다름: 법인 대표명 vs 영문명, 동일 인물 여부는 미확인)
- 일본에서 10월 28일 선착순 500명 비공개 베타로 출시; 국내는 초대 링크/대기열 방식 — [코리아데일리/검색요약](https://www.koreadaily.com/article/20261110070256365)
- 11월 MAU 57만6559명(10월 3만4226명의 16.8배), 신규 설치 54만8327건으로 국내 AI 앱 신규 설치 3위 — [뉴닉](https://newneek.co/@newneek/article/49369), [바이라인네트워크: 한 달 새 40만명](https://byline.network/2026/11/27_2918273/)
- 11월 10일 앱스토어 생산성 1위 — 한국 매체(코리아데일리 검색요약). 12/8 앱스토어 평점 4.9(약 3.5만 평가)는 개인 블로그 기록이라 실시간 확인 필요
- 딜사이트: 국내 AI 앱 4위, 기업가치 2,200억 원 거론 속 1,000억 원 규모 시리즈A 추진 중; 높은 토큰 비용과 타 플랫폼 의존이 변수 — [딜사이트](https://dealsite.co.kr/articles/174111)

### Inferences
- "상민" 요청의 '피클'은 아바타 앱이 아니라 현재의 AI 에이전트 앱일 가능성이 매우 높음(국내 화제성 기준).
- 이용자 수는 최근 한 달 급증 단계라 수치가 빠르게 변함.

### Gaps
- 누적 다운로드 수 공식치, 공식 사이트 원문, 구글플레이 평점 미확인(접속 제한).

## 2. 핵심 기능, 요금, 지원 기기

### Takeaway
식당·병원·숙소 예약, KTX 예매, 고객센터/업체에 AI가 대신 전화, 이메일·일정 연동 정리가 핵심. 한국 계정은 현재 무료(일일 사용량 한도)이며 iOS/안드로이드 앱 전용.

### Cited Findings
- 주요 기능: 예약, KTX 예매, 대리 전화, 이메일/일정표 연동 일정 정리; 비밀번호·카드번호 입력 등 본인 승인 단계에서는 사용자를 호출 — [검색요약(ddaily 외)](https://www.ddaily.co.kr/page/view/2026110303331226363), [koreancenter](https://www.koreancenter.or.kr/news/articleView.html?idxno=1439335)
- 네이버·카카오톡·정부24 등 국내 서비스 연동을 강점으로 내세움 — [tilnote](https://tilnote.io/pages/6aef8c9b5f81b6d13c613dbe)
- 한국은 무료, 미국은 유료; 일일 한도는 매일 새벽 4시 초기화; 서비스 21개를 하루에 연결하니 한도 100% 소진된 사례(로그인·연결 자체가 한도 소모) — [foxcg 가이드](https://foxcg.com/pickle-ai-usage-guide/), [tilnote](https://tilnote.io/pages/6aef8c9b5f81b6d13c613dbe)
- 앱 이름 "피클: 나만의 AI 에이전트", iOS(17 이상 또는 18 이상으로 자료마다 상이)와 안드로이드; 개발사 Pickle, Inc. — [검색요약](https://apps.apple.com/kr/app/id6474522879)
- 세무·금융 업무는 사용자 최종 검토 필요로 안내 — [foxcg](https://foxcg.com/pickle-ai-usage-guide/)

### Inferences
- 무료는 프로모션/성장 단계로 보이며 향후 유료화 가능성(미국 유료, 높은 토큰 비용 보도) 있음 — 추정.

### Gaps
- 정확한 일일 한도량, 국내 유료 전환 계획, 웹/PC 지원 여부 미확인.

## 3. 실제 사용자 후기와 성능 평가 (한국어 품질, 속도, 정확도, 사용 편의)

### Takeaway
예약/전화 대행의 편의성은 호평, 그러나 문맥 이해 실패·오해석·전화 상대의 보이스피싱 오인·플랫폼 차단·한도 문제가 반복 지적됨. 공개 벤치마크는 찾지 못함 — 아래 "성능"은 후기 기반 정성 평가.

### Cited Findings
- 긍정: 채팅창에 요청만 하면 피부과 예약 변경 등을 대행(블로그 후기) — [브런치](https://brunch.co.kr/@010nh/26); 홈택스/세금 문의 위임 사례도 있음 — [검색요약]
- 디지털데일리 체험기(제목: "모두의AI, 긴장해야겠네… 생활형 AI 라이징스타"): 상대가 이미 이해했는데도 맥락을 못 읽고 추가 질문을 계속하는 한계, 주민등본 발급에서 주소 재질문 — [ddaily](https://www.ddaily.co.kr/page/view/2026110303331226363)
- SNS 화제: "아침 브리핑" 요청을 아침 식사로 오해해 식당 여러 곳에 전화; 회사는 전화 전 확인과 AI임을 먼저 밝히는 절차 적용 발표 — [letter.wepick](https://letter.wepick.kr/post/26702) (검색요약 기반)
- AI 전화를 보이스피싱으로 오인해 끊거나 안 받는 사례 — [검색요약]
- 식당·병원·콜센터가 AI의 반복 질문/맥락 미파악으로 부담 호소 — [supple.kr](https://supple.kr/news/cmx2cet1rik0fkwp8d5cio53c)
- 이용 찬반: 장애인·소상공인 등 취약계층 접근성 향상 vs 위임 확인 어려움·책임 모호 — [koreancenter](https://www.koreancenter.or.kr/news/articleView.html?idxno=1446431)
- 일부 사용자는 개인정보 우려로 앱 삭제 — [한경](https://www.hankyung.com/article/2026120406121)
- 앱스토어 평점 4.9(블로그 기록, 미검증)

### Inferences
- 한국어 대화 자체는 문제로 지적되는 사례가 적고(전화 맥락 파악이 약점), 속도는 전화/연동 작업 특성상 일반 챗봇보다 느릴 수 있음 — 직접 근거 없는 추정.
- 앱스토어 고평점은 초기 초대/얼리어답터 편향 가능.

### Gaps
- 정량 벤치마크, 응답 속도 수치, 성공률 통계 없음. 시니어 사용자 후기 검색에서 직접 후기 없음. 커뮤니티(클리앙 등) 원문 미열람.

## 4. 안전/개인정보, 플랫폼 제한, 정책 이슈

### Takeaway
개인정보 보관·접근 권한 문제로 개인정보위가 "법 위반 소지" 언급, 네이버·쿠팡이 접근 차단. 일반 사용자는 금융·로그인 정보 연동에 신중해야 함.

### Cited Findings
- 비밀번호·카드번호는 암호화해 AI 모델에 직접 전달하지 않는 방식이나, 숭실대 최대선 교수는 로그인 대행 시 정보를 꺼내는 순간이 있어 개별 유출 위험이 남는다고 지적; 아이디와 카드 마지막 4자리는 AI가 읽을 수 있음 — [한경](https://www.hankyung.com/article/2026120406121)
- 탈퇴 후에도 개인정보 1년 보관, 개인정보위 "법 위반 소지" — [아이뉴스24](https://inews24.com/view/2030986)
- 네이버는 12/2부터 피클 등 AI 에이전트 로그인 차단, 쿠팡은 12/4부터 사전 승인 없는 접속 제한; 통신사는 AI 비서 전화에 응대하지 않고 고객과 직접 소통 방침 — [koreancenter](https://www.koreancenter.or.kr/news/articleView.html?idxno=1450035), [뉴닉](https://newneek.co/@newneek/article/49369)
- SSG닷컴은 AI 에이전트 상담 제한, 11번가는 단순 상담만, G마켓은 개방적 — [supple.kr](https://supple.kr/news/cmx2cet1rik0fkwp8d5cio53c)
- 개인정보위는 연내 "에이전틱 AI 개인정보 처리 안내서" 공개 예정; 과기정통부는 12/15 출시 '모두의 AI'에 피클 접근 허용 여부를 참여 기업과 협의 중 — [한경/뉴닉 검색요약]
- 자영업자가 외부 AI 접근 제한 조사를 공정위에 신고 — [supple.kr]
- Korea Times 12/4, 12/9 기사 존재(기업들의 피클 제한, 편의 vs 기업·정부 우려) — [Korea Times](https://www.koreatimes.co.kr/business/20261209/rise-of-ai-agents-pits-consumer-convenience-against-business-govt-concerns) (본문 미열람)

### Inferences
- 정책·접근 제한이 매주 바뀌는 상황이라 브리핑 시점에 최신 확인 필수.

### Gaps
- 피클 측 공식 반박/개선 조치(개인정보 보관기간 변경 등) 최종 결과 미확인.

## 5. 누구에게 유용한가 / 피해야 할 사람

### Takeaway
전화·예약이 번거로운 일반 성인, 청각/언어 장애 등 전화가 어려운 사람, 소상공인에게 유용. 시니어 단독 사용은 비추천(초대 가입, 연동·보안 판단 필요, 전화 오해 이슈), 가족이 설정해주고 소액·저위험 용도로 쓰는 것이 현실적.

### Cited Findings
- 장애인·소상공인에게 유용하다는 평가 — [koreancenter](https://www.koreancenter.or.kr/news/articleView.html?idxno=1446431)
- 초대장/대기열 가입, 정책 변경으로 이용 제한 가능 — [foxcg](https://foxcg.com/pickle-ai-usage-guide/)
- 보이스피싱 오인 사례는 고령 부모에게 혼란을 줄 수 있다는 점은 검색 요약의 해석이며 직접 후기는 아님

### Inferences
- (추정) 시니어에게는 앱 설치/연동/승인 절차가 장벽, 금융·세무 위임은 위험. 대리 전화 수신 측(고령 자영업자 등)도 혼란 가능.
- (추정) 모두의 AI(에이닷 등)와 비교 시 피클은 "실행(대행) 중심", 모두의 AI는 "대화·정보 중심 + 공공 연계 예정(코레일 예매 협의)".

### Gaps
- 시니어 대상 직접 후기·사용성 연구 없음. 이음큐브/톡톡박사는 이 검색에서 정보 못 찾음(다른 담당 범위).
