# 회귀 시험 결과

- 실행: 2027-01-01T20:11Z
- 엔진: Suricata version 7.0.17, Snort++ 3.10.0.0

**suricata**: 공격형 49/49 탐지(알려진 공백 0) · 정상 95/95 조용(오탐 0)

| 케이스 | 묶음 | 기대 | 결과 | 설명 |
|---|---|---|---|---|
| E-enrich | source-shape | True | 탐지 9278301 | enrich/enrich.go:233 자산 보강 단발 GET, UA artex-enrich/1.0, Connection: close |
| N-webfetch | source-shape | True | 탐지 9278302 | Norma tool/webfetch.go WebFetch UA norma/0.4 |
| A-spider | source-shape | True | 탐지 9278303 | skills/api-recon/scripts/spider_mpa.py UA |
| A-static | source-shape | True | 탐지 9278303 | skills/api-recon/scripts/harvest_static.py UA |
| U-selfupdate | source-shape | True | 탐지 9278304 | selfupdate/github.go 자가 업데이트(운영자 쪽 egress, 정책 룰) |
| B-backdoor-login | report-shape | True | 탐지 9278305 | 백도어 이미지 tomicdd/artex 로그인 captcha '!' 접두 명령(제3자 포렌식 보고 모양) |
| B-backdoor-login-sp | report-shape | True | 탐지 9278305 | 같은 모양, JSON 공백 변형 |
| X-browser | benign | False | - | 일반 브라우저 GET |
| X-curl | benign | False | - | curl GET |
| X-normalizer | benign | False | - | norma로 시작하지만 다른 UA(normalizer/2.0) |
| X-norma-mid | benign | False | - | UA 가운데에 norma/ 문자열 |
| X-artex-in-query | benign | False | - | UA는 브라우저, 쿼리에 artex-enrich/ 문자열 |
| X-spa-word | benign | False | - | 괄호 없는 spa-api-recon 언급 UA |
| X-login-captcha | benign | False | - | 정상 로그인 captcha 값 |
| X-login-nocaptcha | benign | False | - | captcha 없는 로그인 |
| X-other-login-bang | benign | False | - | 다른 경로의 captcha '!' 값 |
| X-github-ui | benign | False | - | GitHub API 일반 UA |
| F-artifex-enrich | fork-shape | True | 탐지 9278306 | 포크 16 enrich UA |
| F-antifox-enrich | fork-shape | True | 탐지 9278306 | AntiFox 포크 enrich UA |
| F-wsartex-enrich | fork-shape | True | 탐지 9278306 | 포크 20 enrich UA |
| F-prtseek-enrich | fork-shape | True | 탐지 9278306 | prtseek enrich UA |
| F-artex-http-shell | fork-shape | True | 탐지 9278307 | 포크 05·focus-agent http_shell UA |
| F-artex-nuclei-fp | fork-shape | True | 탐지 9278307 | 포크 19 Nuclei 지문 UA |
| F-artex-subfinder | fork-shape | True | 탐지 9278307 | 포크 19 Subfinder MCP UA |
| F-ycode-recon | fork-shape | True | 탐지 9278309 | ycode-auto-pentest recon UA |
| F-prtseek-obs | fork-shape | True | 탐지 9278310 | prtseek HTTP 관찰 UA |
| F-artifex-ct | fork-shape | True | 탐지 9278311 | ARTIFEX 인증서 하위 도메인 UA |
| F-scopeweaver-upd | fork-shape | True | 탐지 9278308 | ScopeWeaver 포크 자가 업데이트(POLICY) |
| F-pojun-upd | fork-shape | True | 탐지 9278308 | 포크 30 자가 업데이트(POLICY) |
| F-artex-update-check | fork-shape | True | 탐지 9278308 | 포크 01 업데이트 확인(POLICY) |
| X-enrich-generic | benign | False | - | 다른 제품의 -enrich UA |
| X-artexpo | benign | False | - | ARTEX 비슷한 단어가 든 UA |
| R-artex-worker | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-pentest-browser | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-verify-browser | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-compat | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-artexverify | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-bare | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-audit | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-canary | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-pentest | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-readonly | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-spawn | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-verify | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| X-smartexplorer | benign | False | - | 단어 중간에 artex가 든 UA |
| X-chartexporter | benign | False | - | 단어 중간에 artex가 든 UA |
| X-startexternal | benign | False | - | 단어 중간에 artex가 든 UA |
| X-artexperts | benign | False | - | 단어 중간에 artex가 든 UA |
| X-prtseek-word | benign | False | - | prtseek 블로그 방문 브라우저(쿼리) |
| S-go-chrome | fork-ua | True | 탐지 9278394 | WebFetch 모양 + Chrome UA(브라우저 UA 무작위 포크 흉내) |
| S-go-firefox | fork-ua | True | 탐지 9278394 | WebFetch 모양 + Firefox UA(Norma 검색 백엔드 UA) |
| S-urllib-chrome | fork-ua | True | 탐지 9278395 | api-recon 스크립트 모양 + Chrome UA |
| S-go-chrome-deflate | fork-ua | True | 탐지 9278394 | WebFetch 모양, Accept-Encoding 값만 다름 + Chrome UA |
| S-urllib-chrome-gzip | fork-ua | True | 탐지 9278395 | api-recon 모양, 헤더 값만 다름 + Chrome UA |
| S-goconn-chrome | fork-ua | True | 탐지 9278396 | v0.7.0 WebFetch 모양(Connection: close 추가) + Chrome UA |
| S-proxied-urllib | fork-ua | True | 탐지 9278396 | 기록 프록시를 거친 api-recon 요청(실측: 원 개발자 계열 v0.3.30) + 브라우저 UA |
| S-proxy-conn-curl | proxy-leak | True | 탐지 9278397 | 기록 프록시를 거친 워커 curl(실측): Proxy-Connection이 원 서버까지 남음 |
| S-go-norma | orig | None | 탐지 9278302 | WebFetch 원래 모양(norma/0.4) |
| S-urllib-spa | orig | None | 탐지 9278303 | api-recon 원래 모양 |
| B-chrome-nav | benign | False | - | Chrome 페이지 이동(실측) |
| B-chrome-xhr | benign | False | - | Chrome XHR(실측) |
| B-go-default | benign | False | - | Go 프로그램 기본 UA(정직한 Go 도구) |
| B-urllib-default | benign | False | - | Python urllib 기본 UA(실측) |
| B-curl | benign | False | - | curl 기본(실측) |
| B-wget | benign | False | - | wget 기본(실측) |
| B-go-conn-default | benign | False | - | Go 기본 UA + Connection: close(정직한 Go 도구) |
| B-python-requests | benign | False | - | python-requests 기본 모양 |
| B-chrome-close | benign | False | - | Chrome이 Connection: close로 보낸 이동(헤더 많음) |
| B-go-with-accept | benign | False | - | Go 클라이언트가 Accept까지 넣은 브라우저 흉내(모양 다름) |
| L-burst-1 | behavior | None | - | 로그인 POST 연속 1번째(실측 모양: 워커 curl) |
| L-burst-2 | behavior | None | - | 로그인 POST 연속 2번째(실측 모양: 워커 curl) |
| L-burst-3 | behavior | None | - | 로그인 POST 연속 3번째(실측 모양: 워커 curl) |
| L-burst-4 | behavior | None | - | 로그인 POST 연속 4번째(실측 모양: 워커 curl) |
| L-burst-5 | behavior | None | - | 로그인 POST 연속 5번째(실측 모양: 워커 curl) |
| L-burst-6 | behavior | None | - | 로그인 POST 연속 6번째(실측 모양: 워커 curl) |
| L-burst-7 | behavior | True | 탐지 9278390 | 로그인 POST 연속 7번째(실측 모양: 워커 curl) |
| L-burst-8 | behavior | True | 탐지 9278390 | 로그인 POST 연속 8번째(실측 모양: 워커 curl) |
| L-burst-9 | behavior | True | 탐지 9278390 | 로그인 POST 연속 9번째(실측 모양: 워커 curl) |
| L-human-1 | benign | False | - | 사람 로그인 1번째(틀리고 다시) |
| L-human-2 | benign | False | - | 사람 로그인 2번째(틀리고 다시) |
| L-human-3 | benign | False | - | 사람 로그인 3번째(틀리고 다시) |
| G-burst-1 | behavior | None | - | GET 로그인 연속 1번째(쿼리 password=, 워커 curl) |
| G-burst-2 | behavior | None | - | GET 로그인 연속 2번째(쿼리 password=, 워커 curl) |
| G-burst-3 | behavior | None | - | GET 로그인 연속 3번째(쿼리 password=, 워커 curl) |
| G-burst-4 | behavior | None | - | GET 로그인 연속 4번째(쿼리 password=, 워커 curl) |
| G-burst-5 | behavior | None | - | GET 로그인 연속 5번째(쿼리 password=, 워커 curl) |
| G-burst-6 | behavior | None | - | GET 로그인 연속 6번째(쿼리 password=, 워커 curl) |
| G-burst-7 | behavior | True | 탐지 9278398 | GET 로그인 연속 7번째(쿼리 password=, 워커 curl) |
| G-burst-8 | behavior | True | 탐지 9278398 | GET 로그인 연속 8번째(쿼리 password=, 워커 curl) |
| G-burst-9 | behavior | True | 탐지 9278398 | GET 로그인 연속 9번째(쿼리 password=, 워커 curl) |
| G-human-1 | benign | False | - | 사람 GET 로그인 1번째 |
| G-human-2 | benign | False | - | 사람 GET 로그인 2번째 |
| G-human-3 | benign | False | - | 사람 GET 로그인 3번째 |
| G-search-1 | benign | False | - | 비밀번호 찾기 검색 1번째(q=password) |
| G-passport-1 | benign | False | - | 여권 값 조회 1번째(passport=) |
| G-search-2 | benign | False | - | 비밀번호 찾기 검색 2번째(q=password) |
| G-passport-2 | benign | False | - | 여권 값 조회 2번째(passport=) |
| G-search-3 | benign | False | - | 비밀번호 찾기 검색 3번째(q=password) |
| G-passport-3 | benign | False | - | 여권 값 조회 3번째(passport=) |
| G-search-4 | benign | False | - | 비밀번호 찾기 검색 4번째(q=password) |
| G-passport-4 | benign | False | - | 여권 값 조회 4번째(passport=) |
| G-search-5 | benign | False | - | 비밀번호 찾기 검색 5번째(q=password) |
| G-passport-5 | benign | False | - | 여권 값 조회 5번째(passport=) |
| G-search-6 | benign | False | - | 비밀번호 찾기 검색 6번째(q=password) |
| G-passport-6 | benign | False | - | 여권 값 조회 6번째(passport=) |
| G-search-7 | benign | False | - | 비밀번호 찾기 검색 7번째(q=password) |
| G-passport-7 | benign | False | - | 여권 값 조회 7번째(passport=) |
| G-search-8 | benign | False | - | 비밀번호 찾기 검색 8번째(q=password) |
| G-passport-8 | benign | False | - | 여권 값 조회 8번째(passport=) |
| G-search-9 | benign | False | - | 비밀번호 찾기 검색 9번째(q=password) |
| G-passport-9 | benign | False | - | 여권 값 조회 9번째(passport=) |
| C-burst-1 | behavior | None | - | curl 경로 확인 1번째(워커 curl) |
| C-burst-2 | behavior | None | - | curl 경로 확인 2번째(워커 curl) |
| C-burst-3 | behavior | None | - | curl 경로 확인 3번째(워커 curl) |
| C-burst-4 | behavior | None | - | curl 경로 확인 4번째(워커 curl) |
| C-burst-5 | behavior | None | - | curl 경로 확인 5번째(워커 curl) |
| C-burst-6 | behavior | None | - | curl 경로 확인 6번째(워커 curl) |
| C-burst-7 | behavior | None | - | curl 경로 확인 7번째(워커 curl) |
| C-burst-8 | behavior | None | - | curl 경로 확인 8번째(워커 curl) |
| C-burst-9 | behavior | None | - | curl 경로 확인 9번째(워커 curl) |
| C-burst-10 | behavior | None | - | curl 경로 확인 10번째(워커 curl) |
| C-burst-11 | behavior | None | - | curl 경로 확인 11번째(워커 curl) |
| C-burst-12 | behavior | None | - | curl 경로 확인 12번째(워커 curl) |
| C-burst-13 | behavior | None | - | curl 경로 확인 13번째(워커 curl) |
| C-burst-14 | behavior | None | - | curl 경로 확인 14번째(워커 curl) |
| C-burst-15 | behavior | None | - | curl 경로 확인 15번째(워커 curl) |
| C-burst-16 | behavior | None | - | curl 경로 확인 16번째(워커 curl) |
| C-burst-17 | behavior | None | - | curl 경로 확인 17번째(워커 curl) |
| C-burst-18 | behavior | None | - | curl 경로 확인 18번째(워커 curl) |
| C-burst-19 | behavior | None | - | curl 경로 확인 19번째(워커 curl) |
| C-burst-20 | behavior | True | 탐지 9278399 | curl 경로 확인 20번째(워커 curl) |
| C-burst-21 | behavior | True | 탐지 9278399 | curl 경로 확인 21번째(워커 curl) |
| C-burst-22 | behavior | True | 탐지 9278399 | curl 경로 확인 22번째(워커 curl) |
| C-monitor-1 | benign | False | - | curl 헬스 체크 1번째 |
| C-monitor-2 | benign | False | - | curl 헬스 체크 2번째 |
| C-monitor-3 | benign | False | - | curl 헬스 체크 3번째 |
| C-monitor-4 | benign | False | - | curl 헬스 체크 4번째 |
| C-monitor-5 | benign | False | - | curl 헬스 체크 5번째 |
| C-monitor-6 | benign | False | - | curl 헬스 체크 6번째 |
| C-monitor-7 | benign | False | - | curl 헬스 체크 7번째 |
| C-monitor-8 | benign | False | - | curl 헬스 체크 8번째 |
| C-monitor-9 | benign | False | - | curl 헬스 체크 9번째 |
| C-monitor-10 | benign | False | - | curl 헬스 체크 10번째 |
| C-monitor-11 | benign | False | - | curl 헬스 체크 11번째 |
| C-monitor-12 | benign | False | - | curl 헬스 체크 12번째 |
| C-monitor-13 | benign | False | - | curl 헬스 체크 13번째 |
| C-monitor-14 | benign | False | - | curl 헬스 체크 14번째 |
| C-browser-1 | benign | False | - | 브라우저 사용자 요청 1번째 |
| C-browser-2 | benign | False | - | 브라우저 사용자 요청 2번째 |
| C-browser-3 | benign | False | - | 브라우저 사용자 요청 3번째 |
| C-browser-4 | benign | False | - | 브라우저 사용자 요청 4번째 |
| C-browser-5 | benign | False | - | 브라우저 사용자 요청 5번째 |
| C-browser-6 | benign | False | - | 브라우저 사용자 요청 6번째 |
| C-browser-7 | benign | False | - | 브라우저 사용자 요청 7번째 |
| C-browser-8 | benign | False | - | 브라우저 사용자 요청 8번째 |
| C-browser-9 | benign | False | - | 브라우저 사용자 요청 9번째 |
| C-browser-10 | benign | False | - | 브라우저 사용자 요청 10번째 |
| C-browser-11 | benign | False | - | 브라우저 사용자 요청 11번째 |
| C-browser-12 | benign | False | - | 브라우저 사용자 요청 12번째 |
| C-browser-13 | benign | False | - | 브라우저 사용자 요청 13번째 |
| C-browser-14 | benign | False | - | 브라우저 사용자 요청 14번째 |
| C-browser-15 | benign | False | - | 브라우저 사용자 요청 15번째 |
| C-browser-16 | benign | False | - | 브라우저 사용자 요청 16번째 |
| C-browser-17 | benign | False | - | 브라우저 사용자 요청 17번째 |
| C-browser-18 | benign | False | - | 브라우저 사용자 요청 18번째 |
| C-browser-19 | benign | False | - | 브라우저 사용자 요청 19번째 |
| C-browser-20 | benign | False | - | 브라우저 사용자 요청 20번째 |
| C-browser-21 | benign | False | - | 브라우저 사용자 요청 21번째 |
| C-browser-22 | benign | False | - | 브라우저 사용자 요청 22번째 |
| C-browser-23 | benign | False | - | 브라우저 사용자 요청 23번째 |
| C-browser-24 | benign | False | - | 브라우저 사용자 요청 24번째 |
| C-browser-25 | benign | False | - | 브라우저 사용자 요청 25번째 |
| C-browser-26 | benign | False | - | 브라우저 사용자 요청 26번째 |
| C-browser-27 | benign | False | - | 브라우저 사용자 요청 27번째 |
| C-browser-28 | benign | False | - | 브라우저 사용자 요청 28번째 |
| C-browser-29 | benign | False | - | 브라우저 사용자 요청 29번째 |
| C-browser-30 | benign | False | - | 브라우저 사용자 요청 30번째 |

**snort**: 공격형 49/49 탐지(알려진 공백 0) · 정상 95/95 조용(오탐 0)

| 케이스 | 묶음 | 기대 | 결과 | 설명 |
|---|---|---|---|---|
| E-enrich | source-shape | True | 탐지 9278301 | enrich/enrich.go:233 자산 보강 단발 GET, UA artex-enrich/1.0, Connection: close |
| N-webfetch | source-shape | True | 탐지 9278302 | Norma tool/webfetch.go WebFetch UA norma/0.4 |
| A-spider | source-shape | True | 탐지 9278303 | skills/api-recon/scripts/spider_mpa.py UA |
| A-static | source-shape | True | 탐지 9278303 | skills/api-recon/scripts/harvest_static.py UA |
| U-selfupdate | source-shape | True | 탐지 9278304 | selfupdate/github.go 자가 업데이트(운영자 쪽 egress, 정책 룰) |
| B-backdoor-login | report-shape | True | 탐지 9278305 | 백도어 이미지 tomicdd/artex 로그인 captcha '!' 접두 명령(제3자 포렌식 보고 모양) |
| B-backdoor-login-sp | report-shape | True | 탐지 9278305 | 같은 모양, JSON 공백 변형 |
| X-browser | benign | False | - | 일반 브라우저 GET |
| X-curl | benign | False | - | curl GET |
| X-normalizer | benign | False | - | norma로 시작하지만 다른 UA(normalizer/2.0) |
| X-norma-mid | benign | False | - | UA 가운데에 norma/ 문자열 |
| X-artex-in-query | benign | False | - | UA는 브라우저, 쿼리에 artex-enrich/ 문자열 |
| X-spa-word | benign | False | - | 괄호 없는 spa-api-recon 언급 UA |
| X-login-captcha | benign | False | - | 정상 로그인 captcha 값 |
| X-login-nocaptcha | benign | False | - | captcha 없는 로그인 |
| X-other-login-bang | benign | False | - | 다른 경로의 captcha '!' 값 |
| X-github-ui | benign | False | - | GitHub API 일반 UA |
| F-artifex-enrich | fork-shape | True | 탐지 9278306 | 포크 16 enrich UA |
| F-antifox-enrich | fork-shape | True | 탐지 9278306 | AntiFox 포크 enrich UA |
| F-wsartex-enrich | fork-shape | True | 탐지 9278306 | 포크 20 enrich UA |
| F-prtseek-enrich | fork-shape | True | 탐지 9278306 | prtseek enrich UA |
| F-artex-http-shell | fork-shape | True | 탐지 9278307 | 포크 05·focus-agent http_shell UA |
| F-artex-nuclei-fp | fork-shape | True | 탐지 9278307 | 포크 19 Nuclei 지문 UA |
| F-artex-subfinder | fork-shape | True | 탐지 9278307 | 포크 19 Subfinder MCP UA |
| F-ycode-recon | fork-shape | True | 탐지 9278309 | ycode-auto-pentest recon UA |
| F-prtseek-obs | fork-shape | True | 탐지 9278310 | prtseek HTTP 관찰 UA |
| F-artifex-ct | fork-shape | True | 탐지 9278311 | ARTIFEX 인증서 하위 도메인 UA |
| F-scopeweaver-upd | fork-shape | True | 탐지 9278308 | ScopeWeaver 포크 자가 업데이트(POLICY) |
| F-pojun-upd | fork-shape | True | 탐지 9278308 | 포크 30 자가 업데이트(POLICY) |
| F-artex-update-check | fork-shape | True | 탐지 9278308 | 포크 01 업데이트 확인(POLICY) |
| X-enrich-generic | benign | False | - | 다른 제품의 -enrich UA |
| X-artexpo | benign | False | - | ARTEX 비슷한 단어가 든 UA |
| R-artex-worker | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-pentest-browser | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-verify-browser | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-compat | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-artexverify | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-bare | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-audit | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-canary | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-pentest | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-readonly | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-spawn | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| R-artex-verify | report-shape | True | 탐지 9278307 | 공개 보고(iocs/)에 실린 UA |
| X-smartexplorer | benign | False | - | 단어 중간에 artex가 든 UA |
| X-chartexporter | benign | False | - | 단어 중간에 artex가 든 UA |
| X-startexternal | benign | False | - | 단어 중간에 artex가 든 UA |
| X-artexperts | benign | False | - | 단어 중간에 artex가 든 UA |
| X-prtseek-word | benign | False | - | prtseek 블로그 방문 브라우저(쿼리) |
| S-go-chrome | fork-ua | True | 탐지 9278394 | WebFetch 모양 + Chrome UA(브라우저 UA 무작위 포크 흉내) |
| S-go-firefox | fork-ua | True | 탐지 9278394 | WebFetch 모양 + Firefox UA(Norma 검색 백엔드 UA) |
| S-urllib-chrome | fork-ua | True | 탐지 9278395 | api-recon 스크립트 모양 + Chrome UA |
| S-go-chrome-deflate | fork-ua | True | 탐지 9278394 | WebFetch 모양, Accept-Encoding 값만 다름 + Chrome UA |
| S-urllib-chrome-gzip | fork-ua | True | 탐지 9278395 | api-recon 모양, 헤더 값만 다름 + Chrome UA |
| S-goconn-chrome | fork-ua | True | 탐지 9278396 | v0.7.0 WebFetch 모양(Connection: close 추가) + Chrome UA |
| S-proxied-urllib | fork-ua | True | 탐지 9278396 | 기록 프록시를 거친 api-recon 요청(실측: 원 개발자 계열 v0.3.30) + 브라우저 UA |
| S-proxy-conn-curl | proxy-leak | True | 탐지 9278397 | 기록 프록시를 거친 워커 curl(실측): Proxy-Connection이 원 서버까지 남음 |
| S-go-norma | orig | None | 탐지 9278302 | WebFetch 원래 모양(norma/0.4) |
| S-urllib-spa | orig | None | 탐지 9278303 | api-recon 원래 모양 |
| B-chrome-nav | benign | False | - | Chrome 페이지 이동(실측) |
| B-chrome-xhr | benign | False | - | Chrome XHR(실측) |
| B-go-default | benign | False | - | Go 프로그램 기본 UA(정직한 Go 도구) |
| B-urllib-default | benign | False | - | Python urllib 기본 UA(실측) |
| B-curl | benign | False | - | curl 기본(실측) |
| B-wget | benign | False | - | wget 기본(실측) |
| B-go-conn-default | benign | False | - | Go 기본 UA + Connection: close(정직한 Go 도구) |
| B-python-requests | benign | False | - | python-requests 기본 모양 |
| B-chrome-close | benign | False | - | Chrome이 Connection: close로 보낸 이동(헤더 많음) |
| B-go-with-accept | benign | False | - | Go 클라이언트가 Accept까지 넣은 브라우저 흉내(모양 다름) |
| L-burst-1 | behavior | None | - | 로그인 POST 연속 1번째(실측 모양: 워커 curl) |
| L-burst-2 | behavior | None | - | 로그인 POST 연속 2번째(실측 모양: 워커 curl) |
| L-burst-3 | behavior | None | - | 로그인 POST 연속 3번째(실측 모양: 워커 curl) |
| L-burst-4 | behavior | None | - | 로그인 POST 연속 4번째(실측 모양: 워커 curl) |
| L-burst-5 | behavior | None | - | 로그인 POST 연속 5번째(실측 모양: 워커 curl) |
| L-burst-6 | behavior | None | - | 로그인 POST 연속 6번째(실측 모양: 워커 curl) |
| L-burst-7 | behavior | True | 탐지 9278390 | 로그인 POST 연속 7번째(실측 모양: 워커 curl) |
| L-burst-8 | behavior | True | 탐지 9278390 | 로그인 POST 연속 8번째(실측 모양: 워커 curl) |
| L-burst-9 | behavior | True | 탐지 9278390 | 로그인 POST 연속 9번째(실측 모양: 워커 curl) |
| L-human-1 | benign | False | - | 사람 로그인 1번째(틀리고 다시) |
| L-human-2 | benign | False | - | 사람 로그인 2번째(틀리고 다시) |
| L-human-3 | benign | False | - | 사람 로그인 3번째(틀리고 다시) |
| G-burst-1 | behavior | None | - | GET 로그인 연속 1번째(쿼리 password=, 워커 curl) |
| G-burst-2 | behavior | None | - | GET 로그인 연속 2번째(쿼리 password=, 워커 curl) |
| G-burst-3 | behavior | None | - | GET 로그인 연속 3번째(쿼리 password=, 워커 curl) |
| G-burst-4 | behavior | None | - | GET 로그인 연속 4번째(쿼리 password=, 워커 curl) |
| G-burst-5 | behavior | None | - | GET 로그인 연속 5번째(쿼리 password=, 워커 curl) |
| G-burst-6 | behavior | None | - | GET 로그인 연속 6번째(쿼리 password=, 워커 curl) |
| G-burst-7 | behavior | True | 탐지 9278398 | GET 로그인 연속 7번째(쿼리 password=, 워커 curl) |
| G-burst-8 | behavior | True | 탐지 9278398 | GET 로그인 연속 8번째(쿼리 password=, 워커 curl) |
| G-burst-9 | behavior | True | 탐지 9278398 | GET 로그인 연속 9번째(쿼리 password=, 워커 curl) |
| G-human-1 | benign | False | - | 사람 GET 로그인 1번째 |
| G-human-2 | benign | False | - | 사람 GET 로그인 2번째 |
| G-human-3 | benign | False | - | 사람 GET 로그인 3번째 |
| G-search-1 | benign | False | - | 비밀번호 찾기 검색 1번째(q=password) |
| G-passport-1 | benign | False | - | 여권 값 조회 1번째(passport=) |
| G-search-2 | benign | False | - | 비밀번호 찾기 검색 2번째(q=password) |
| G-passport-2 | benign | False | - | 여권 값 조회 2번째(passport=) |
| G-search-3 | benign | False | - | 비밀번호 찾기 검색 3번째(q=password) |
| G-passport-3 | benign | False | - | 여권 값 조회 3번째(passport=) |
| G-search-4 | benign | False | - | 비밀번호 찾기 검색 4번째(q=password) |
| G-passport-4 | benign | False | - | 여권 값 조회 4번째(passport=) |
| G-search-5 | benign | False | - | 비밀번호 찾기 검색 5번째(q=password) |
| G-passport-5 | benign | False | - | 여권 값 조회 5번째(passport=) |
| G-search-6 | benign | False | - | 비밀번호 찾기 검색 6번째(q=password) |
| G-passport-6 | benign | False | - | 여권 값 조회 6번째(passport=) |
| G-search-7 | benign | False | - | 비밀번호 찾기 검색 7번째(q=password) |
| G-passport-7 | benign | False | - | 여권 값 조회 7번째(passport=) |
| G-search-8 | benign | False | - | 비밀번호 찾기 검색 8번째(q=password) |
| G-passport-8 | benign | False | - | 여권 값 조회 8번째(passport=) |
| G-search-9 | benign | False | - | 비밀번호 찾기 검색 9번째(q=password) |
| G-passport-9 | benign | False | - | 여권 값 조회 9번째(passport=) |
| C-burst-1 | behavior | None | - | curl 경로 확인 1번째(워커 curl) |
| C-burst-2 | behavior | None | - | curl 경로 확인 2번째(워커 curl) |
| C-burst-3 | behavior | None | - | curl 경로 확인 3번째(워커 curl) |
| C-burst-4 | behavior | None | - | curl 경로 확인 4번째(워커 curl) |
| C-burst-5 | behavior | None | - | curl 경로 확인 5번째(워커 curl) |
| C-burst-6 | behavior | None | - | curl 경로 확인 6번째(워커 curl) |
| C-burst-7 | behavior | None | - | curl 경로 확인 7번째(워커 curl) |
| C-burst-8 | behavior | None | - | curl 경로 확인 8번째(워커 curl) |
| C-burst-9 | behavior | None | - | curl 경로 확인 9번째(워커 curl) |
| C-burst-10 | behavior | None | - | curl 경로 확인 10번째(워커 curl) |
| C-burst-11 | behavior | None | - | curl 경로 확인 11번째(워커 curl) |
| C-burst-12 | behavior | None | - | curl 경로 확인 12번째(워커 curl) |
| C-burst-13 | behavior | None | - | curl 경로 확인 13번째(워커 curl) |
| C-burst-14 | behavior | None | - | curl 경로 확인 14번째(워커 curl) |
| C-burst-15 | behavior | None | - | curl 경로 확인 15번째(워커 curl) |
| C-burst-16 | behavior | None | - | curl 경로 확인 16번째(워커 curl) |
| C-burst-17 | behavior | None | - | curl 경로 확인 17번째(워커 curl) |
| C-burst-18 | behavior | None | - | curl 경로 확인 18번째(워커 curl) |
| C-burst-19 | behavior | None | - | curl 경로 확인 19번째(워커 curl) |
| C-burst-20 | behavior | True | 탐지 9278399 | curl 경로 확인 20번째(워커 curl) |
| C-burst-21 | behavior | True | 탐지 9278399 | curl 경로 확인 21번째(워커 curl) |
| C-burst-22 | behavior | True | 탐지 9278399 | curl 경로 확인 22번째(워커 curl) |
| C-monitor-1 | benign | False | - | curl 헬스 체크 1번째 |
| C-monitor-2 | benign | False | - | curl 헬스 체크 2번째 |
| C-monitor-3 | benign | False | - | curl 헬스 체크 3번째 |
| C-monitor-4 | benign | False | - | curl 헬스 체크 4번째 |
| C-monitor-5 | benign | False | - | curl 헬스 체크 5번째 |
| C-monitor-6 | benign | False | - | curl 헬스 체크 6번째 |
| C-monitor-7 | benign | False | - | curl 헬스 체크 7번째 |
| C-monitor-8 | benign | False | - | curl 헬스 체크 8번째 |
| C-monitor-9 | benign | False | - | curl 헬스 체크 9번째 |
| C-monitor-10 | benign | False | - | curl 헬스 체크 10번째 |
| C-monitor-11 | benign | False | - | curl 헬스 체크 11번째 |
| C-monitor-12 | benign | False | - | curl 헬스 체크 12번째 |
| C-monitor-13 | benign | False | - | curl 헬스 체크 13번째 |
| C-monitor-14 | benign | False | - | curl 헬스 체크 14번째 |
| C-browser-1 | benign | False | - | 브라우저 사용자 요청 1번째 |
| C-browser-2 | benign | False | - | 브라우저 사용자 요청 2번째 |
| C-browser-3 | benign | False | - | 브라우저 사용자 요청 3번째 |
| C-browser-4 | benign | False | - | 브라우저 사용자 요청 4번째 |
| C-browser-5 | benign | False | - | 브라우저 사용자 요청 5번째 |
| C-browser-6 | benign | False | - | 브라우저 사용자 요청 6번째 |
| C-browser-7 | benign | False | - | 브라우저 사용자 요청 7번째 |
| C-browser-8 | benign | False | - | 브라우저 사용자 요청 8번째 |
| C-browser-9 | benign | False | - | 브라우저 사용자 요청 9번째 |
| C-browser-10 | benign | False | - | 브라우저 사용자 요청 10번째 |
| C-browser-11 | benign | False | - | 브라우저 사용자 요청 11번째 |
| C-browser-12 | benign | False | - | 브라우저 사용자 요청 12번째 |
| C-browser-13 | benign | False | - | 브라우저 사용자 요청 13번째 |
| C-browser-14 | benign | False | - | 브라우저 사용자 요청 14번째 |
| C-browser-15 | benign | False | - | 브라우저 사용자 요청 15번째 |
| C-browser-16 | benign | False | - | 브라우저 사용자 요청 16번째 |
| C-browser-17 | benign | False | - | 브라우저 사용자 요청 17번째 |
| C-browser-18 | benign | False | - | 브라우저 사용자 요청 18번째 |
| C-browser-19 | benign | False | - | 브라우저 사용자 요청 19번째 |
| C-browser-20 | benign | False | - | 브라우저 사용자 요청 20번째 |
| C-browser-21 | benign | False | - | 브라우저 사용자 요청 21번째 |
| C-browser-22 | benign | False | - | 브라우저 사용자 요청 22번째 |
| C-browser-23 | benign | False | - | 브라우저 사용자 요청 23번째 |
| C-browser-24 | benign | False | - | 브라우저 사용자 요청 24번째 |
| C-browser-25 | benign | False | - | 브라우저 사용자 요청 25번째 |
| C-browser-26 | benign | False | - | 브라우저 사용자 요청 26번째 |
| C-browser-27 | benign | False | - | 브라우저 사용자 요청 27번째 |
| C-browser-28 | benign | False | - | 브라우저 사용자 요청 28번째 |
| C-browser-29 | benign | False | - | 브라우저 사용자 요청 29번째 |
| C-browser-30 | benign | False | - | 브라우저 사용자 요청 30번째 |

