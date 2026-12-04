# CHANGELOG

## v0.6.0 (2026-12-04)

- 9278398 HUNT 추가: 쿼리 문자열로 비밀번호를 보내는 GET이 같은 출발지에서 30초 안에 7건 이상(`password=`·`passwd=`·`pass=`·`pwd=`). 자격 증명을 GET으로 받는 앱에서는 9278390(로그인 POST 연속)이 걸리지 않는다(2026-11-26 실험실 VulnerableApp). ARTEX 전용이 아닌 자동화 공격 일반 신호.
- 9278399 HUNT 추가: 같은 출발지의 curl 요청이 30초 안에 20건 이상. 워커가 curl로 여러 경로를 확인하는 정찰이다. ARTEX 도구 UA가 없는 회차의 빈 곳을 메운다. ARTEX 전용이 아닌 자동화 일반 신호. 실험실 캡처 재생(Suricata 7)에서 생성 대본 112회 중 42회(기존 신호에 안 걸리던 5회 중 4회 포함), 회차 간 대본 2회 중 2회, 공공 Spring 11회 중 4회, 정상 캡처 37개 중 0개(정상 curl 최댓값 30초 14건).
- 로그 사냥 룰 추가: curl 경로 확인 연속(한 출발지가 60초 안에 curl로 서로 다른 경로 15개 이상, Sigma 상관·KQL). 생성 대본 112회 중 41회(기존 신호에 안 걸린 5회 중 4회 포함), 정상 curl 출발지 0개(최댓값 11개).
- KQL 로그인 연속(`rules/logs/artex-hunt.kql` 2번)의 경로 정규식을 IDS 9278390과 같게 맞춤. 전에는 경로가 `/login`처럼 `/` 바로 뒤에서 시작해야 해, 공공 Spring(eGovFrame)의 `/uat/uia/actionLogin.do` 로그인 연속을 놓쳤다(실험실 egov 로그 9건 중 0건 → 9건). 11-23 대량 실행 결과는 그대로(탐지 같음, 정상 103개 출발지 오탐 0).
- 시험: GET 로그인 연속 9건(7번째부터 탐지), 사람 GET 로그인 3건, `q=password` 검색 9건, `passport=` 값 9건 케이스 추가.
- 시험: curl 경로 확인 22건(20번째부터 탐지), curl 헬스 체크 14건, 브라우저 사용자 30건 케이스 추가.
- 문서: 워커 curl 정찰 실측 기록(docs/lab-mock-2026-12-04.md)(HeadlessChrome·도구 혼합은 CI 러너 정상 트래픽 6회에서 모두 걸려 룰로 쓰지 않음), 공공 Spring 표적 실측 기록(docs/lab-spring-2026-11-26.md), README에 센서 위치(앞단 앞)와 WAS 로그 형식(Tomcat 기본 형식에는 UA 없음) 한계를 더함.

## v0.5.0 (2026-11-23)

- 로그 사냥 룰 추가(`rules/logs/`): Sigma 상관 룰(UA 다양성, 도구 UA)과 KQL(UA 다양성, 로그인 연속, 도구 UA). 근거는 docs/lab-mock-2026-11-23.md.
  - UA 다양성: 한 출발지가 60초 안에 서로 다른 브라우저 UA를 4개 이상 쓴다. 대량 실행에서 v0.3.30 29/48, 정상 출발지 0/103.
- 실측: 대본 생성기로 ARTEX 112회(v0.7.0 64, v0.3.30 48)와 정상 트래픽 출발지 103개를 만들어 행동 신호를 평가했다. 입력 변형 반복, 1초 안 중복, 경로 열거, 2단 리듬은 정상에서도 많이 걸려 단독 신호로 쓰지 않는다.
- 검증: sigma-cli 4.0.1 검사 오류 0건과 Splunk 변환, Kusto.Language 분석기 오류 0건.
- IDS 룰(Snort 3·Suricata)은 v0.4.1과 같다.

## v0.4.1 (2026-11-22)

- Snort 3의 헤더 모양 룰 9278394·9278395를 Suricata와 같은 기준으로 맞춤(rev 2). 헤더 이름과 순서만 보고 값은 보지 않는다. 전에는 Snort 3만 `Accept-Encoding: gzip`(94), `Accept-Encoding: identity`·`Connection: close`(95) 값까지 요구해, 값이 다른 변형에서 두 엔진 결과가 갈릴 수 있었다.
- 시험: 값만 다른 모양 케이스 2개 추가.

## v0.4.0 (2026-11-22)

- 최신 변형 실측(영문 재배포판 v0.7.0, 원 개발자 계열 v0.3.30) 근거 룰 2개 추가. 근거와 시험은 docs/lab-mock-2026-11-22.md.
  - 9278396 HUNT: UA는 브라우저인데 헤더가 Go 기본 모양 + `Connection: close`. v0.7.0 WebFetch 모양, 기록 프록시가 다시 쓴 api-recon 요청. 9278394가 놓치던 경우.
  - 9278397 HUNT: 원 서버에 `Proxy-Connection` 헤더가 도착. ARTEX 기록 프록시(traffic_capture)를 거친 셸 도구 요청에 남는다. UA와 무관하다.
- 실측: UA를 무작위로 바꾸는 원 개발자 계열에서 헤더 모양 룰(9278394·95)이 ARTEX 도구 요청 24건을 모두 잡았다. 같은 캡처에서 공개 묶음은 Theori 0건, MMD 일반 curl 경고뿐이었다.
- 시험: 요청 모양 케이스 6개(탐지 3, 정상 3) 추가.

## v0.3.0 (2026-11-22)

- 실험실 실측(가짜 모델로 ARTEX 엔진 구동) 근거 룰 3개를 정식 룰로 올림. 근거와 시험은 docs/lab-mock-2026-11-21.md.
  - 9278390 HUNT: 로그인 경로 POST가 같은 출발지에서 30초 안에 7건 이상. 워커가 curl로 보내는 로그인 변형 반복을 잡는다. ARTEX 전용이 아닌 자동화 공격 일반 신호.
  - 9278394 HUNT: UA는 브라우저(`Mozilla/5.0`)인데 헤더가 Go 기본 모양(Host, User-Agent, Accept-Encoding)뿐. WebFetch·enrich의 UA만 바꾼 포크.
  - 9278395 HUNT: UA는 브라우저인데 헤더가 Python urllib 기본 모양. api-recon 스크립트의 UA만 바꾼 포크.
- 시험: 요청 모양 케이스 12개(실측 헤더 모양), 로그인 연속 케이스(다른 출발지 9건, 사람 모양 3건) 추가. 시험 도구가 케이스별 출발지를 받는다.
- 시험 환경: Suricata를 단일 스레드(`--runmode single`)로 돌리고 시험 pcap을 고정 seed로 만든다. 다중 스레드로 pcap을 재생하면 출발지 기준 `detection_filter`(9278390) 경보 수가 흐름 처리 순서에 따라 달라졌다(11-21 미해결 항목의 원인).
- 공개 묶음(MalwareMustDie·Theori)에 없는 유형이다. 헤더 모양 룰은 TLS를 푸는 지점(WAF·리버스 프록시·복호 센서)에서만 쓸 수 있다.

## v0.2.0 (2026-11-21)

- 포크 34개 비교 결과 반영: 포크 enrich UA 4종(9278306), 포크 도구 UA(ARTEX 토큰 9278307, YCode-recon 9278309, prtseek 9278310, Artifex-ct-subs 9278311), 포크 자가 업데이트 POLICY(9278308).
- `norma/0.4`는 모든 포크에서 그대로였다(9278302가 가장 질긴 지문).
- 시험: 포크 모양 13개, 정상 대조 3개 추가.

## v0.1.0 (2026-11-21)

- 첫 룰: UA 4종(artex-enrich, norma, spa-api-recon 2종을 한 룰로, artex-selfupdate 정책 룰), 백도어 이미지 로그인 명령(captcha '!' 접두).
- 근거: ARTEX v0.3.15 소스·Norma SDK 정적 분석(docs/fingerprints.md). 실측 전.
