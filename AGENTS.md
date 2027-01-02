# AGENTS.md — AI 에이전트 작업 안내

이 저장소에서 작업하는 모든 AI 에이전트(Claude Code, Codex, Cursor 등)는 이 파일을 먼저 읽습니다.
상세 스펙은 [docs/PROJECT.md](docs/PROJECT.md), 설계 결정 이력은 [docs/DECISIONS.md](docs/DECISIONS.md),
**앞으로 만들 것(우선순위·완료 기준)은 [docs/BACKLOG.md](docs/BACKLOG.md)** 에 있습니다. 새 작업을 고를 때는 BACKLOG 의 P1 부터 봅니다.

## 한 줄 요약

Fluent Bit 에이전트가 보낸 Windows 이벤트 로그, IIS·SQL Server 로그, syslog, journald, 파일 로그를 FastAPI가 받아서 정규화(분류·사용자·IP 포함)한 뒤 PostgreSQL에 저장합니다. 빌드 없는 순수 JS UI가 이를 실시간으로 시각화합니다.

- **알림:** 엔진이 규칙(`config/alerts.yaml`)에 맞으면 수신 그룹(메일), 웹훅, Oracle 로 보냅니다. 대상은 환경설정 화면(DB)에서 관리합니다.
  - 알림마다 처리 상태(처리 안 됨 → 확인함 → 해결됨)와 고칠 수 없는 처리 기록이 남고, 점검 중에는 무음으로 전송만 건너뜁니다(ADR-029).
- **인증:** 로그인·역할(관리자/조회자)·감사로그가 있습니다.
- **전송 구간:** `WLM_TLS=on` 이면 api 가 직접 TLS(화면 https, 수집 6977). 에이전트는 CA·인증서 이름으로 서버를 확인합니다(ADR-036).
- **로그 로테이션:** DB → 압축 보관 파일 → 삭제 순서로 정리합니다.

## 절대 규칙

1. **오픈소스만 사용합니다.** 새 의존성은 OSI 승인 라이선스(MIT, BSD, Apache 2.0, PostgreSQL, LGPL, MPL)만 씁니다.
   - 추가하면 `docs/PROJECT.md` 의 라이선스 표와 `docs/DECISIONS.md` 를 갱신합니다.
   - SSPL, Elastic License, BSL 등 소스 공개형 비오픈소스는 금지입니다.
2. **원본 보존.** 에이전트가 보낸 레코드는 `events.raw` (JSONB)에 가공 없이 저장합니다.
   - 정규화는 컬럼을 *추가로 뽑아내는 것*일 뿐, 원본을 바꾸지 않습니다.
   - 서버가 텍스트 줄을 해석한 값은 원본 키를 덮지 말고 `raw.<소스>.*` (예: `raw.iis.status`, `raw.mssql.error`) 아래에 덧붙입니다.
3. **마이그레이션은 추가만 합니다.** `server/migrations/` 에 이미 있는 파일은 수정하지 않습니다.
   - 변경이 필요하면 `002_설명.sql` 처럼 새 파일을 만듭니다.
   - 서버 시작 시 자동 적용됩니다(`app/db.py: migrate`).
4. **이벤트 관련 SQL은 `server/app/repository.py` 에만 둡니다.** 라우터에 SQL을 쓰지 않습니다.
   - 저장소를 ClickHouse/OpenSearch로 바꿀 때 이 파일만 교체하기 위해서입니다.
5. **UI는 빌드 단계를 두지 않습니다.** 프레임워크와 npm 없이 ES 모듈을 그대로 씁니다.
   - 외부 차트 라이브러리도 넣지 않습니다(`web/js/charts.js` 사용).
   - 수정 후 새로고침만 하면 반영되어야 합니다.
6. **비밀값(비밀번호, 토큰, 웹훅 주소)은 평문으로 저장하지 않고 응답에도 내보내지 않습니다.**
   - 화면에서 입력하는 값은 `app/secrets.py` 로 암호화해서 DB 에 저장합니다.
   - 서버 기동 설정은 `.env` 에 둡니다.
   - API 응답에는 `has_secret` 같은 설정 여부만 넣습니다.
7. **보안·감사 관련 변경은 `docs/ISMS.md` 를 함께 갱신합니다.**
   - 로그 보관, 접근통제, 감사로그가 여기에 해당합니다.
8. **UI 문구는 한국어, 코드 식별자는 영어**로 씁니다. 주석은 한국어로 쓰되 "왜"를 적습니다.
   - 예외: PowerShell 스크립트는 영어만 씁니다(PS 5.1 인코딩 문제).

## 구조

```
server/app/
  rejects.py         수집 거절 장부 (메모리에 모아 30초마다 ingest_rejections 에, B-40)
  fieldstats.py      필드 카탈로그 (메모리에 모아 10초마다 field_stats 에 — 수집 트랜잭션 밖, ADR-068)
  main.py            앱 진입점, 시작 시 마이그레이션·파티션 준비, 정적 UI 제공, 수집 포트 제한(IngestPortGuard), 본문 크기 상한(BodyLimit), 보안 헤더(CSP·HSTS 선택)
  serve.py           운영 실행: 한 프로세스에 리스너 넷 — 8000 화면·API(TLS 면 https), 8001 평문 수집(6976), 8002 TLS 수집(6977), 8003 수집기 전용 내부
  tlsutil.py         ★ TLS: uvicorn TLS 설정(1.2+, ECDHE+AEAD), 기동 전 점검, 인증서 상태(만료·이름·CA), 자체 CA·서버 인증서 발급 (ADR-036)
  healthcheck.py     상태 확인(HEALTHCHECK·install.sh): config 만 읽고 TLS 면 https
  config.py          환경변수(WLM_*) 설정
  db.py              연결 풀, 마이그레이션 실행기, audit()
  partitions.py      events 월별 파티션 생성 / 보관기간 만료 삭제 / 다 찬 달의 색인 다시 만들기(밤에 한 번, ADR-067)
  repository.py      ★ 이벤트 저장·조회 SQL 전부 (식 색인을 쓰는 쿼리는 그 식을 글자 그대로 — 예: LOGON_ID_SQL, 마이그레이션 028)
  filters.py         검색 조건 파싱 + 실시간 매칭 (백엔드 무관)
  querylang.py       ★ 검색 문장 파서·정규형 (표준 라이브러리만, web/js/querylang.js 와 한 줄씩 같은 알고리즘, ADR-033) · account_key(계정 표기 통일, B-54 — SQL wlm_user_key·JS accountKey 와 같게)
  live.py            실시간 스트림(SSE) 브로드캐스터, 수집 속도
  normalizers/       ★ 소스별 정규화: windows / iis / mssql / syslog(+journald) / generic
                       categories.py = 분류(category) 규칙, base.py = Event·clean_ip/clean_user
  alerts/            ★ 알림: rules(YAML 검증) · ruleedit(규칙 블록 편집) · ruletest(로그 하나 판단: 규칙 시험기·표본 게이트 공용) · message(문구) · notifiers(메일/웹훅/Oracle) · targets(DB의 수신자·그룹·연동) · engine(평가·무음·설정 판본·규칙 상태) · dispatcher(전송 대기열·재시도) · health(알림 기능 상태 판단) · watchdog(멈춘 작업 다시 시작·내장 시스템 알림) · adminwatch(받는 곳 약화·관리 권한 부여 알림) · coverage(규칙별 데이터 유무) · newterms(처음 보는 값: 받은 시각 구간 훑기·배우기·조합마다 한 번, B-47) · correlation(상관 알림: 개체마다 여러 전술, B-67) · tactics(MITRE 기법 → 전술 표·짝짓기) · builtin(내장 알림 이름) · configdiff(판본 차이·탐지 약화 판단) · visibility(조회 범위) · messenger(웹훅 형식: Slack·Teams·두레이·잔디)
  auth/              ★ 인증: passwords(scrypt·정책) · service(로그인·세션·사용자) · groups(사용자 그룹·권한·조회 범위) · deps(require_user/require_admin/require_permission/CSRF) · review(권한 검토 스냅샷·결재, B-72)
  reports/           ★ 점검 보고서: config(일정·받는 곳) · builder(내용 모으기) · render(메일·화면·인쇄 공용 HTML, 메신저 공지) · scheduler(정기 실행·보내기)
  clock.py           PC·서버 시계 차이 판단(B-57) — 하트비트 시각의 창 두 개 최솟값(repository.CLOCK_OFFSET_SQL)으로 1분·5분·서버 시계 의심
  compliance.py      심사 대응(B-73): 규칙 태그 ISMS 항목별 현황·기간 증적 zip(MANIFEST SHA-256, csvexport 로 수식 주입 방지)
  inspection.py      접속기록 점검 결과서(B-72 3단계): 항목 8개·근거 스냅샷·결재 상태 — 권한 검토(auth/review.py)와 같은 모양
  readiness.py       운영 준비도 점검표(B-75) — 각 화면·보고서의 원천을 모아 판정(collect → judge). 새 운영 신호를 만들면 여기에도 한 줄
  logsources.py      IIS·SQL Server 로그가 PC 마다 들어오는지(하트비트의 iis·mssql 값 + 마지막 수신, ADR-084) — 수집 PC 화면의 log_sources
  assets.py          수집 대상 대조(B-55): 목록 읽기(이름·CSV·AD 내보내기)·짧은 이름으로 agents 와 맞춤 — 화면·보고서·준비도 공용
  backups.py         DB 백업·복구 시험 상태 (backup 서비스가 남긴 audit_log 로) — 백업·로그 보관 화면·점검 보고서 공용
  oracle.py          Oracle 접속(TNS/SID/서비스/접속문자열)·조회 전용 쿼리·SQL 실행
  secrets.py         환경설정 비밀값 암호화 (WLM_SECRET_KEY)
  csvexport.py       CSV 내려받기 공용 (BOM, 엑셀 수식 주입 방지, 사유·짧은 사유 판단) — 감사로그·알림 이력
  wincatalog.py      Windows 이벤트 한 줄 요약·코드 풀이 (사전 app/catalog/windows.json — 요약 틀은 EventData 이름, B-68)
  accesslog.py       개인정보가 보이는 조회의 접속기록 (같은 사람·행위·조건 10분 묶음, 기록 실패면 503 — ADR-042, B-38)
  archive.py         로그 보관 파일 만들기·검증·복원 (보관 등급마다 파일 — events_YYYY_MM.<등급>.jsonl.gz)
  retention.py       이벤트 보관 등급(B-70): config/retention.yaml 해석·등급 고르기(겹치면 긴 쪽)·파일마다 만료(만들 때 기간보다 줄지 않음)
  integrity.py       감사로그 해시 체인 검증(DB 함수와 따로 파이썬으로)·매일 DB 밖 앵커(archive/integrity-*.json) (ADR-050)
  eventdigest.py     수집 로그 시간별 다이제스트(감사로그 체인에 기록)·다시 계산 — 매일 검증·보관 파일 만들 때 (B-71 2단계)
  cli.py             관리 명령 (사용자 복구, 로그 보관 상태·무결성·복원, 감사로그 verify-chain, 인증서 tls-init·tls-renew·tls-status — DB 없이)
  routers/           ingest · query · dashboards · alerts · auth · users(+사용자 그룹) · audit · settings · agentpkg(에이전트 설치 묶음) · searches(저장한 검색) · compliance(심사 대응) · entities(개체 페이지)
server/migrations/   번호순 SQL
server/tests/        pytest (단위 + 통합 test_api_* 등 — 통합은 <DB>_test 를 만들어 씀)
web/css/             ★ tokens.css(색·글자·간격 값은 여기만) → app.css(뼈대·공용 부품) → logs · detect · monitor · ops(화면 묶음). index.html 이 이 순서로 싣는다 (ADR-082)
web/js/
  main.js            해시 라우터 (#/화면/하위?파라미터), 첫 화면 = events, 메뉴 자리 옮기기(placeMenu)
  pagebar.js         상단 헤더의 화면 이름·건수(setPage), 실시간 연결 상태·일시정지(setLive), 수집 상태(setIngest)
  sidebar.js         로그 화면 왼쪽 칸의 PC 고르기·Windows 로그 채널(확인 안 한 오류 수)·저장한 필터(묶음 접기) — 고르면 검색 문장을 고친다
  hostpicker.js      PC 여러 대 고르기 창과 PC 목록·상태 공용 (사이드바·PC 탭) — 고른 것은 문장의 host:A,B (ADR-080)
  serverbar.js       검색·실시간 화면 위의 PC 탭 (여덟 대까지, 더 고르면 고른 만큼. 탭마다 심각·오류 수)
  loghist.js        검색 칸 아래 시간대별 오류·경고 막대 (누르기·끌기·키보드로 구간 고르기, PC별 줄 일곱까지, 눈금은 scaleTop — 몇 칸만 유난히 크면 그 막대를 끊고 건수를 적는다). 실시간 화면도 쓴다
  searchctx.js       지금 화면의 검색 문장을 사이드바와 잇는 다리 (검색·실시간 화면이 등록, 다른 화면이면 이벤트 검색을 연다)
  popover.js         단추 아래에 뜨는 작은 창 (한 번에 하나)
  eventtable.js · drawer.js  로그 표(첫 열이 시각, 열은 ev-time·ev-lv·ev-host·ev-ch·ev-id·ev-src 클래스로 숨긴다 — nth-child 금지) · 상세 패널(메시지 | 원본 JSON·XML | 앞뒤 로그)
  logviews.js        '서버 로그' 보기(IIS·SQL Server): 빠른 조건·기본 열·상세의 해석한 값 — 문장에서 읽는다 (DOM 없음 — node 로 시험)
  logsources.js      설치 묶음의 IIS·SQL Server 로그 칸과 수집 PC 화면의 상태 카드 (DOM 없음 — node 로 시험)
  livemerge.js       검색 화면의 실시간: 새로 받은 쪽을 보이는 목록에 합치기 (import·DOM 없음 — node 로 시험)
  eventxml.js        Windows 레코드 → 이벤트 뷰어 XML 모양 (import·DOM 없음 — node 로 시험)
  icons.js           ★ 화면의 선 아이콘 전부 (인라인 SVG, `icon('이름', 16|18)`)
  views/             화면: dashboard, live, events, alerts, agents, fields, entity(개체 페이지), reports(점검 보고서), compliance(심사 대응), readiness(운영 준비도, 관리자), users·audit·settings(관리자)
  auth.js            로그인·비밀번호 변경 화면, 현재 사용자 (main.js 가 init)
  widgets/           ★ 대시보드 위젯: stat, timeseries, top, events, hosts, text, alerts (live() = 실시간 갱신, 목록 위젯은 redraw.js 로 다시 그려 누르던 줄을 지킨다)
  querylang.js       ★ 검색 문장 파서·매처·옛 링크 접기·문장 편집 (import·DOM 없음 — node 로 시험)
  querybox.js        검색 문장 입력 칸 (해석·오류 위치·빠른 고침·도움말·자동완성)
  filterbar.js       검색·실시간 필터 막대 (문장이 정본, 막대 왼쪽의 수준별 건수 단추(범례 겸 필터)·드롭다운은 문장을 고치는 창)
  savedsearch.js     저장한 검색 패널 (저장·적용·더하기·최근 검색)
  livefilter.js      대시보드 실시간 갱신용 조건 판단 (querylang.compileQuery 에 맡김)
  dashadd.js         검색 화면 [대시보드에 추가] — 위젯 JSON(buildWidget)·POST /api/dashboards/<이름>/widgets
  dashform.js        대시보드 폼 ↔ JSON·저장 전 검사 (B-07 3단계, import·DOM 없음 — 서버 routers/dashboards._validate 와 케이스 표 tests/dashboard_cases.json 공유)
  dasheditor.js      대시보드 편집 패널 (폼·JSON 탭, 끌어 옮기기, 새로·복제·삭제)
  dashvars.js        대시보드 변수 → 위젯 문장에 addTerm (B-07, import·DOM 없음 — node 로 시험, 서버 키 목록 routers/dashboards.VAR_KEYS 와 같게)
  theme-init.js      저장된 테마를 그리기 전에 적용 (CSP 때문에 인라인이 아닌 파일)
  responsive.js      좁은 화면 보정: 표 칸에 data-label(모바일 카드), 카드 격자 줄 단위 재배치 (MutationObserver)
  ruleform.js        알림 규칙 편집 패널 (Snort 식 규칙 문장·우리말 요약·미리보기)
  ledger.js          감사·점검 화면 공용: 고칠 수 없는 기록(타임라인)·서명과 승인 단계·해시 복사·구역(section)·상태 글(state)
  alertdetail.js     알림 상세 패널(확인·해결·메모·무음), 전송·처리 상태 칩, 규칙 요약 문구
  charts.js          SVG 차트 (누적 막대, 가로 막대, 스파크라인)
  catalog.js         필드·이벤트 ID 한글 설명 사전
config/dashboards/   대시보드 정의 JSON (UI 편집기로 저장하면 이 파일이 바뀜 — 편집기는 If-Match(ETag)로, 그 사이 바뀌었으면 409)
config/alerts.yaml   알림 규칙·알림 대상 (UI '규칙 편집'으로 저장하면 이 파일이 바뀜, 자동 반영)
config/retention.yaml 이벤트 보관 등급 (B-70, ADR-061 — 틀리면 보관·삭제를 멈춤, test_retention_tiers 가 기본 파일·예시 검사)
config/playbooks/    조사 플레이북 <규칙 번호>.yaml (B-66, app/alerts/playbook.py — 자리표시자는 format_value 로 감싼다, test_playbook 이 기본 파일 검사)
agent/windows|linux/ 에이전트 설정 + 설치 스크립트
collector/           syslog 수신기 설정
tools/simulate.py    가짜 PC 로그 생성기 (표준 라이브러리만)
tools/bench/         검색 성능 벤치마크 (별도 DB, docs/PERFORMANCE.md)
tools/lock_requirements.py  server/requirements*.txt(범위) → requirements*.lock(정확한 버전 + 해시, 이미지는 이것으로만 설치, ADR-083)
deploy/airgap/       폐쇄망 배포: make-bundle.sh(인터넷 PC) · preflight.sh(설치 전 점검, 읽기만) · install.sh(서버 설치·업그레이드) · pgdata.sh(--pgdata: DB 데이터를 다른 디스크에, ADR-070) · move-pgdata.sh(이미 설치한 서버의 DB 옮기기) · docker-offline.sh(--install-docker: 묶음의 Docker 정적 바이너리 설치, ADR-071) — docs/AIRGAP.md
deploy/backup/       backup.sh — compose 의 backup 서비스(postgres 이미지): 매일 백업·주간 복구 시험·복원 (ADR-031)
deploy/db/           harden.sh(역할·권한·접속 규칙·비밀번호 기간: 인자 없음 = 잠그기, open = 마이그레이션·복원 동안 열기, undo = 0.9.5 이하로 되돌리기) · check.sh(주요정보통신기반시설 DBMS 26개 항목 점검, 읽기만) · rotate-password.sh(DB 비밀번호 바꾸기) · lib.sh(install.sh 와 공용) — 설정마다 `D-번호` 주석, docs/DB-SECURITY.md (ADR-075·ADR-086)
```

## 실행과 검증

```bash
docker compose up -d --build               # 개발 모드 (server/app, web 이 마운트되어 즉시 반영)
python3 tools/simulate.py --once           # 테스트 데이터 (과거 24시간)
docker compose exec api python -m pytest   # 단위 + 통합 테스트 (통합은 <DB>_test 를 만들어 쓰고, Oracle 은 시험 컨테이너가 있을 때만)
docker compose exec api ruff check --no-cache app tests
docker compose run --rm backup selftest     # 백업·복구 시험·복원 스크립트 자체 시험 (시험용 DB 만 씀)
node --test 'server/tests/js/*.test.mjs'    # 검색 문장 화면 쪽 시험 + node·python3 교차 퍼징 (npm 없음, 개발 PC 에서)
python3 tools/ci/render_agent_configs.py out  # 에이전트 설정 틀을 채워 보기 (CI 가 fluent-bit --dry-run 에 씀)
bash tools/ci/test_airgap_pgdata.sh          # 서버 설치 install.sh --pgdata 판단 (docker 흉내 — 실제 설치는 Docker-in-Docker 리허설)
sudo bash tools/ci/test_airgap_move.sh       # DB 옮기기 move-pgdata.sh: 실패·끊김·전원 차단마다 예전 위치로 돌아오거나 이어서 하는지 (docker 흉내, root)
bash tools/ci/test_airgap_docker.sh          # 서버 설치 --install-docker·preflight.sh 판단과 install.sh 를 끝까지(기동 순서·권한 나누기 실패·수신기·비밀값·config 링크), make-bundle.sh 가 넣는 파일 (임시 루트·docker 흉내 — 실제 설치·재부팅은 systemd 컨테이너 리허설, AIRGAP.md §13)
PYTHON_IMAGE=log-monitor-api:dev bash tools/ci/test_collector.sh   # syslog 수신기를 실제로 띄워: 빈 줄·연결 여럿·서버 장애 중 재시작에도 보낸 줄이 한 번씩
bash tools/ci/test_networks.sh               # compose 망 나누기: 수신기의 망에서 DB 에 닿지 않는지 (운영 정의로 DB 만 띄움)
MSYS_NO_PATHCONV=1 docker run --rm -v "$PWD:/repo" python:3.13-slim python /repo/tools/lock_requirements.py   # requirements*.txt 를 고쳤거나 라이브러리를 올릴 때: 잠금 파일 다시 만들기 → 이미지 빌드 → 시험
sh tools/ci/test_db_harden.sh                # DB 권한·점검(deploy/db/harden.sh·check.sh) — postgres 컨테이너 둘로, 약 40초
docker run --rm --network none --cap-add SYS_ADMIN --security-opt apparmor=unconfined -e REQUIRE_NS=1 -v "$PWD:/repo:ro" -v "$PWD/out:/render:ro" rockylinux/rockylinux:9 bash /repo/tools/ci/test_install_sh.sh   # install.sh·uninstall.sh 실행 시험 (네임스페이스 경우까지)
docker run --rm --network none -v "$PWD:/repo:ro" -v "$PWD/out:/render:ro" mcr.microsoft.com/powershell:lts-alpine-3.20 pwsh -File /repo/tools/ci/test_install_ps1.ps1 -RenderDir /render -CaSha256 $(python3 tools/ci/render_agent_configs.py --ca-sha256 tools/ci/fixtures/ci-ca.crt) -Work /tmp/w   # install.ps1 (CI 는 5.1)
tools/ci/test_fluentbit_mssql.sh out/windows.yaml   # ERRORLOG 묶음(multiline)을 Fluent Bit 컨테이너로 실제 실행 (기대값 다시 만들기: --update)
python tools/ci/agent_memory.py --fluent-bit <fluent-bit.exe> --baseline tools/ci/fixtures/windows-agent-0.4.0.yaml   # 윈도 전용: 서버 장애 중 에이전트 메모리 (관리자)
powershell -File tools/ci/test_agent_lifecycle.ps1 -Zip <fluent-bit-4.0.14-win64.zip> [-OldPackage <0.9.1 의 install.cmd·install.ps1 폴더>]   # 윈도 전용(관리자): 설치 묶음 그대로 설치 → '설정 > 앱' 제거 — PC 를 바꿨다가 모두 지움
powershell -File tools/ci/test_agent_cmd.ps1   # 윈도: install.cmd·uninstall.cmd 흐름 (대역 스크립트, 설치 없음, 관리자 아님)
curl -s localhost:8080/healthz
# TLS 로 띄워 보기 (개발, .env 는 그대로): 인증서 → WLM_TLS=on 으로 up → https 확인 → 그냥 up 으로 평문 복귀 (AIRGAP.md §13)
docker compose run --rm --no-deps --user 0 --cap-add CHOWN --cap-add DAC_OVERRIDE -v "$PWD/tls:/out" -v "$PWD/tls-ca:/ca" api python -m app.cli tls-init --out /out --ca-dir /ca --name logmon.dev.internal --name localhost --ip 127.0.0.1
WLM_TLS=on WLM_PUBLIC_URL=https://localhost:8080 docker compose up -d api && curl -s --cacert tls/ca.crt https://localhost:8080/healthz
```

**완료 기준:**
- 테스트와 린트가 통과합니다. 검색·필터 규칙(querylang·filters·livefilter)을 바꿨으면 node 시험도 통과합니다.
- 관련 화면을 브라우저(http://localhost:8080)에서 직접 열어 확인했습니다.
- 브라우저 콘솔에 오류가 없습니다.
- 문서(이 파일, PROJECT.md, DECISIONS.md, ISMS.md 중 해당하는 것)를 갱신했습니다.

## 자주 하는 작업

| 작업 | 방법 |
|---|---|
| 새 로그 소스 | `normalizers/새소스.py` 작성 → `normalizers/__init__.py` 의 `BY_SOURCE` 등록 → 에이전트에서 `log_source: 새소스` 부착 → 테스트 추가 |
| 새 위젯 | `web/js/widgets/이름.js` (`render(body, cfg, ctx)`, 실시간이면 `live(body, cfg, ctx, events)` 도) → `widgets/index.js` 등록 → `server/app/routers/dashboards.py` 의 `WIDGET_TYPES` 추가 → `web/js/dashform.js` 의 `WIDGET_TYPES`·`TYPE_LABELS`·`DEFAULT_W`·`TYPE_OPTIONS`(없으면 폼 검사가 새 종류를 막고, `limit` 같은 공용 옵션은 폼으로 저장할 때 지워진다)·`newWidget` → `dasheditor.js` 의 폼 칸·REFERENCE 설명 → 케이스 표 `tests/dashboard_cases.json` 에 줄 |
| 알림 규칙 추가 | `config/alerts.yaml` 의 `rules` (형식: docs/PROJECT.md §6.1). `tests/test_alerts.py::test_shipped_config_is_valid` 가 검증. 기본 규칙이면 `server/tests/fixtures/rules/<sid>.yaml` 에 맞음·아님 표본(B-45, 형식은 그 폴더 README) — 없으면 `test_rule_samples` 실패. 기존 규칙의 조건을 바꿔도 표본부터 |
| 새 메신저(웹훅 형식) | `alerts/messenger.py` 에 `build_<이름>` + `FORMATS` 한 줄(호스트·필수 헤더·https·전송 간격) → `tests/test_messenger.py` 스냅샷 생성(`WLM_UPDATE_SNAPSHOTS=1`) → PROJECT.md §6.2 표. 형식은 공식 문서로 확인한 것만 |
| 새 알림 대상 종류 | `app/alerts/notifiers.py` (Notifier 상속, `send()` 실패 시 예외) → `channels.type` CHECK 마이그레이션 → `targets.py` 의 `build_channel`/`_clean_channel_config` → `views/settings.js` → 테스트 |
| 새 API | 라우터를 `main.py` 에 등록할 때 `dependencies=[Depends(require_user)]` 로 로그인 필수, 변경 작업은 엔드포인트에 `Depends(require_admin)` + `db.audit(...)` |
| 관리자 화면 | `main.js` 의 `ADMIN_VIEWS` + 메뉴 링크에 `data-admin` (서버도 `require_admin` 으로 막을 것) |
| 새 화면 | `web/js/views/이름.js` (`mount(root, params, sub)` → cleanup 함수 반환) → `main.js` 의 `VIEWS` → `index.html` 메뉴(묶음 안에 `data-nav` 링크) |
| 새 API | `routers/` 에 엔드포인트, SQL 은 `repository.py` 에 함수로 |
| DB 변경 | `server/migrations/00N_설명.sql` 추가 |
| 이벤트 ID 설명 | `web/js/catalog.js` 의 `EVENT_DOCS` (IIS 는 `HTTP_STATUS`) |
| 검색 키 추가 | 케이스 표에 줄 먼저 → `querylang.py`·`querylang.js` 의 SYNC(키·힌트) → `EventFilter`(필드·merged·matches) → `repository.where_clause`(포함·`_EXCLUDE_COLUMNS`) → `querylang.js`(INCLUDE_FIELD·compileFilter) → `querybox.js` KEY_LABELS → PROJECT.md §4.1 |
| 분류 추가·변경 | `normalizers/categories.py` 의 `classify()` + `web/js/levels.js` 의 `CATEGORY_LABELS` + 기존 데이터 UPDATE 마이그레이션 |
| 사용자·IP 추출 추가 | 정규화기에서 `Event.username`/`src_ip` 채우기 (`clean_user`/`clean_ip` 통과). Windows 는 `windows.py` 의 `USER_FIELDS`·`IP_FIELDS`·`STRING_INSERT_POSITIONS` |
| 알림 규칙 태그 | 규칙의 `tags: [MITRE Txxxx, ISMS 2.x.x]` — ISMS.md 의 '알림 규칙과 ISMS 항목' 표도 맞춤 |

## 알려진 함정

- `events` 의 파티션 키는 **`received_at`(서버 수신 시각)** 입니다. 시간 검색은 `ts`(발생 시각)로 합니다(ADR-003).
- PK는 `(id, received_at)` 입니다. 단건 조회는 `id` 로만 해도 됩니다.
- 실시간 스트림은 프로세스 메모리 기반이라 **uvicorn 워커가 1개**여야 합니다(ADR-006).
- jsonb는 `\u0000` 을, TEXT는 NUL 문자를 저장하지 못합니다. 정규화와 저장 단계에서 제거합니다.
- 보안 로그 `Level` 은 대부분 0이라 정보(4)로 들어옵니다. Keywords의 감사 실패 비트가 있으면 경고(3)로 올립니다(ADR-008).
- 개발 포트는 UI 8080, **수집 6976**(평문)·6977(TLS, `WLM_TLS=on` 일 때만 받음), DB 15432(127.0.0.1), Mailpit 8025(127.0.0.1)입니다. 수집기는 api 내부 8003 으로 보냅니다(게시 안 함). 5432와 8000은 다른 로컬 프로젝트가 쓰고 있습니다.
- 개발 중 알림 메일은 밖으로 나가지 않습니다. Mailpit(http://localhost:8025)에서 확인합니다.
- **검색 규칙은 세 곳에 있습니다:** `server/app/querylang.py`·`filters.py`(서버·알림), `web/js/querylang.js`(화면·대시보드 실시간), 케이스 표 `server/tests/querylang_cases.json`. **표에 줄을 먼저 추가**하고 두 언어를 같이 고칩니다(ADR-033).
  - 상수·오류 문구는 두 파일의 SYNC(`@sync` 블록)에 두고 pytest(`test_querylang_sync.py`)가 비교합니다. JS 는 `Array.from` 코드 포인트, Python 은 str 인덱스 — 위치는 코드 포인트.
  - 제외는 값이 없는 이벤트를 남깁니다: SQL `(포함식) IS NOT TRUE`, 매처는 None 이면 통과. `NOT IN`·`<> ALL` 을 쓰지 않습니다.
  - 기존 파라미터의 SQL 은 바뀌면 안 됩니다(`test_where_snapshot.py`). 일부러 바꿨다면 `WLM_UPDATE_SNAPSHOTS=1` 로 다시 만들고 이유를 커밋에 적습니다.
  - 검색 파라미터 `user`·`ip` 는 컬럼 `username`·`src_ip` 로 매핑됩니다(`repository.COLUMN_EXPR`, `livefilter.FIELD_OF`).
  - 상위 값 목록에서 `user`·`ip` 의 빈 값 제외도 두 곳입니다(`repository.TOP_SKIP_EMPTY`, `widgets/top.js` 의 `SKIP_EMPTY`).
- **계정 표기 통일 (B-54, ADR-062):** 열쇠는 세 곳 — SQL `wlm_user_key`(마이그레이션 038, **고치지 않는다** — 뜻을 바꾸면 새 이름·새 색인), `querylang.account_key`, JS `accountKey`. 케이스 표 `account_key`·`account_fixtures`·`account_match` 에 줄을 먼저.
  - `user:` 는 정확히(그대로). SQL 은 `(username IS NOT NULL AND wlm_user_key(username) = ANY(열쇠) AND username = ANY(표기))` — 계정 색인 하나로 둘 다 찾는다(예전 `events_user_ts_idx` 는 다 붙으면 `partitions.build_account_indexes` 가 지움). `username IS NOT NULL` 을 빼면 부분 색인을 못 쓴다.
  - 알림 규칙·규칙이 쓰는 저장한 검색·예외에서 `-account:` 는 거부(`rules.ACCOUNT_EXCLUDE_ERROR`) — 공격자가 정하는 이름으로 비켜 갈 수 있다. 사용자 이름에서 나온 새 필드는 `routers/query.PERSONAL_FIELDS` 에(접속기록).
  - 월 파티션 색인은 서버가 뒤에서(`account_index_loop`, 시험에서는 `WLM_PARTITION_INDEX_BUILD=off` — `build_account_indexes` 를 직접 부른다). 파티션마다 식 통계(`account_statistics`)도 — 부분 색인 통계는 플래너가 쓰지 않는다.
  - 같은 고리가 밤(표시 시간대 01~05시)에 다 찬 달의 색인을 한 번 다시 만든다(`compact_closed_partitions`, ADR-067 — 시험은 `now` 를 밤으로 주고 직접 부른다). `events` 에 새 색인을 더할 때 `(값, ts DESC)` 가 받는 순서로는 반만 찬다는 것을 전제로 크기를 어림한다. 파티션에 `REINDEX` 를 `CONCURRENTLY` 없이 걸지 않는다(수집이 멈춘다).
- **처음 보는 값 (B-47, ADR-063):** 엔진이 `received_at` 구간을 `new_terms_state.cursor_at` 부터 이어서 훑는다(`repository.scan_new_terms` 한 문장 — 모으기·맞추기·쓰기·상태). 수집 경로(`_write`)에 넣지 않는다.
  - 조합의 열쇠 `wlm_terms_hash`(마이그레이션 039)는 **고치지 않는다**(바꾸면 모든 조합이 새 값). 값은 `_field_expr` — 검색·묶음과 같은 식.
  - 알림은 `engine.fire_rule(rule, message, claim=…)` — `insert_alert` 가 같은 트랜잭션에서 pending → alerted·aggregated 로 바꾸지 못하면 알림을 넣지 않는다. 다른 경로로 '처음 보는 값' 알림을 넣지 않는다.
  - `learn_until` 은 앞으로만 늘리고 조건이 바뀌어도 `cursor_at` 까지만(아직 훑지 않은 구간은 알릴 수 있게). 거슬러 배우는 동안은 알리지 않고, 진행은 구간마다 남긴다. 상한을 넘으면 지우지 말고 `CappedError` — **이번 평가의** 넘은 수로(누적하면 영영 오류).
  - 처음 본 PC·시각은 같은 첫 행(가장 작은 id)에서. 알림을 돌려주는 새 쿼리가 `alert_visible` 에 행을 넘기면 `payload->'terms'->>'host' AS terms_host` 도 뽑는다(대상 이름이 값 조합이라 PC 가 거기에만 있다). PC 표본으로 받는 곳을 셀 때는 `AlertConfig.sample_targets`.
  - 알림의 '같은 대상'은 (rule, group_key, `repository.ALERT_HOST` = `alerts.terms_host`, 마이그레이션 040) 셋 — 조회 범위 목록(`_visible_targets`)·묶어 보기·'함께 해결'·같은 대상 수·`dedup_key` 에 새 쿼리를 더할 때도 셋으로. 둘만 보면 범위 밖 PC 알림이 섞인다. `terms_host` 는 `insert_alert` 가 채운다(payload 에서 읽지 않는다 — 느림).
  - 상한 오류(`overflow_n`)는 자리가 다시 생길 때까지 남긴다(한 평가만이면 감시가 못 알림, 끝없이면 상한을 올려도 안 풀림). 배우는 동안 넘쳤으면(`learn_dropped`, 마이그레이션 042) 자리가 생길 때 배우는 기간을 다시 거슬러 배운다.
  - PC 무음은 그 PC 를 **본 때**로 판단한다(`engine.fire(hosts=[(PC, 본 때)])` → `repository.pc_silence` — PC 무음만, 규칙·대상·전체 무음은 지금 `active_silence`). PC 와 본 때는 **로그에서**(`term_sightings`·`hosts_last_seen`) — seen_terms 의 first_host·last_seen(한 시간 단위)으로 대신하지 않는다. 끝난 무음으로 기록된 알림이 생기므로 무음 뒤 다시 열기는 `last_seen > max(무음 끝, 알림 시각)` — 이 조건을 빼면 매 주기 다시 연다. 여럿을 차례로 보는 작업은 커서로 돌린다(늘 최근 N개만 보면 오래된 것은 차례가 안 온다).
  - 그 규칙을 모든 PC 에서 보는 범위가 없는 사용자가 건 무음은 `host_only`(마이그레이션 041, `routers/alerts._silence_host_only(user, rule)` — 사용자·규칙마다, PC 가 아닌 대상은 `_check_host_only_target` 이 422) — `active_silence(..., pc=, key_is_pc=)` 의 PC 와, 대상 이름이 PC 에서 나온 알림(PC 별 묶음·끊김·채널 끊김)이면 대상 이름과도 맞는다. 새로 무음을 확인하는 코드는 알림의 PC 와 `key_is_pc` 를 넘긴다. 무음 행을 읽어 `silence_visible` 에 넘기는 쿼리는 `host_only` 도 뽑는다.
  - 시험은 `engine.evaluate` 를 직접 부르고 받은 시각을 앞당긴 로그를 넣는다(`test_api_new_terms.logon`) — 며칠 전 로그는 지난달 파티션이 필요하다(픽스처가 만든다).
    앱의 엔진 루프도 시험 중에 같은 규칙을 평가한다 — 끼어들어 알림을 먼저 가져가면 시험의 평가가 0건이라, 규칙을 직접 평가하는 모듈은 엔진 잠금(`engine._LOCK_ID`)을
    쥐어 루프를 대기로 둔다(CI 에서만 가끔 실패했다). `newterms` 메모리는 상태 번호 열쇠라 conftest 가 모듈마다 `newterms.forget()`.
  - 배우는 기간 맞추기(`repository.fit_first_learning`, `fit_pending` 마이그레이션 043)는 소스·채널·PC 의 처음 받은 때를 agent_streams 로 본다 — 그 표는 35일만 두니 표가 아는 가장 이른 날과 같으면 '예전부터'. 시험에서 새 소스를 흉내 내면 더 오래된 다른 소스 줄도 넣는다(`test_api_new_terms.stream_since`).
  - 한 평가의 시간은 `newterms._budget()` 하나를 이어서 훑기·거슬러 배우기·번짐 확인이 나눠 쓴다(새 단계를 더하면 같은 예산 안에서). 규칙 저장으로 열쇠가 바뀌면 `routers/alerts.save_rule` 이 상태를 옮기거나(번호 없던 규칙) 지운다(새 규칙이 받은 번호).
- 알림 규칙이 감시하는 분류는 `Rule.categories`(match.category + match.query 의 `category:`)입니다. 조회 범위 판단(`alerts/visibility.py`)은 이것만 봅니다.
- **새 API 의 권한:** 관리자만이면 `require_admin`, 그룹으로 위임할 수 있는 기능이면 `require_permission("권한")`(auth/groups.py PERMISSIONS 에 추가). 화면은 `auth.can("권한")` 으로 버튼을 숨긴다.
- **이벤트를 돌려주는 새 API 는 반드시 `routers/query._filter(request)` 로 필터를 만든다.** 그래야 사용자 그룹의 조회 범위(`scopes`)가 붙는다. 단건 조회는 `filters.scopes_allow` 로 확인.
  - 시간 상한도 걸어야 한다: `routers/query.py` 라우터의 GET 은 자동, 다른 라우터나 POST 로 읽는 API 는 엔드포인트에 `dependencies=[Depends(read_time_limit)]`(ADR-035). 의존성은 async 여야 컨텍스트 변수가 엔드포인트로 넘어간다. 시험 `test_search_routes_have_time_limit` 에 경로를 더한다.
  - 상한이 걸린 조회는 `db.SEARCH_SLOTS`(6)개 연결까지만 동시에 쓴다. 풀 크기(`db.POOL_MAX`)를 바꾸면 수집 몫(4개 이상)이 남는지 본다.
  - 알림·무음을 돌려주거나 바꾸는 API 는 `alerts/visibility.py`(`alert_visible`·`silence_visible`·`count_by_status`)로 범위를 확인한다. 알림 수를 새로 셀 때도 마찬가지.
- 알림 처리 기록(`alert_notes`)은 `audit_log` 처럼 트리거로 수정·삭제·TRUNCATE 를 막는다(알림이 보관기간 만료로 지워질 때만 함께 삭제). 테스트에서도 지울 수 없다.
- 웹훅 오류·연결 실패 문구는 `WebhookNotifier.redact()` 를 거친다(받는 쪽이 토큰이 든 경로를 돌려준다). 새 전송기도 오류 문구에 주소를 그대로 넣지 않는다.
- 웹훅은 `notifiers._OPENER`(넘김 거부)로 보낸다. `urllib.request.urlopen` 을 직접 쓰면 30x 를 따라가 인증 헤더가 새고 실패가 '전송됨'이 된다.
- **개인정보(사용자·IP·계정)가 보이는 새 조회 API 는 `accesslog.record(...)` 로 접속기록을 남긴다** — 기록 실패면 503(fail-closed). 결과 건수처럼 부를 때마다 바뀌는 값은 `key` 에서 뺀다(10분 묶음). 시험은 `accesslog.forget()`.
- **CSV 를 내보내는 새 API 는 `app/csvexport.csv_response` 를 쓴다.** 로그에서 온 값(syslog 호스트 이름 등)이 엑셀 수식으로 실행되지 않게 한다.
- 셸 스크립트(`*.sh`)는 `.gitattributes` 로 LF 고정이다. 윈도 PC 에서 이 줄 이전에 받은 저장소는 `.sh` 를 지우고 `git checkout -- <파일>` 로 다시 받는다 — CRLF 면 `backup` 이 `set: illegal option -` 로 재시작을 반복한다.
- 윈도 PC 의 개발 컨테이너에서 ruff 는 `EXE002` 를 많이 낸다(마운트한 파일이 모두 실행 권한으로 보임). CI(리눅스)에서는 나지 않으므로 개발 PC 에서는 `--ignore EXE002` 로 본다.
- 백업은 api 가 아니라 `backup` 서비스(postgres 이미지, busybox sh)가 한다. 결과는 `audit_log` 의 `backup.*` 로만 api 에 전달된다. `backup.sh` 를 고치면 `selftest` 로 확인한다.
  - busybox `date` 는 `-d '+1 month'`·`'-N days'` 를 모른다(GNU 만). 날짜 계산은 `YYYY-MM-DD` 와 초(`date +%s`) 산술로 — 자체 시험에서 그 값으로 만든 파일 이름이 비지 않는지도 본다.
  - 외부 저장소 복제(B-17)는 새 파일만 복사하고 덮어쓰지 않는다. 지우는 규칙(만료)을 바꾸면 '원본이 사라져도 복제본은 남는다' 시험을 지킨다.
  - 보관 등급 파일(`events_YYYY_MM.<등급>.*`, B-70)의 복제본은 날짜로 계산하지 않고 api 의 `retention.delete_archive` 기록(대상 = 본문 파일 이름) 또는 지운 표시 `<이름>.destroyed.json` 이 있을 때만 지운다 — 파기 기록의 대상 이름을 바꾸면 `archive_expired` 도.
  - 보관 파일: 기본 메타가 그 달의 **완료 표시**다(`archive.is_archived`) — 등급 파일만 있는 달·기본 파일이 먼저 만료된 달도 `file: null` 메타로 남긴다. 표시를 지우거나 '기본 파일이 있어야 보관됨'으로 되돌리면 복원한 달을 지금 설정으로 다시 보관해 등급 파일을 덮어쓴다(검토에서 재현).
- 점검 보고서(`reports`)는 트리거로 내용 수정·삭제·TRUNCATE 를 막는다(확인은 한 번, 전송 결과만 나중에 채움, 보관기간 정리만 `SET LOCAL wlm.report_purge`). 보고서 HTML 에는 로그에서 온 값이 들어가므로 `render.py` 에서 반드시 `escape` 한다(화면은 같은 출처 iframe).
- 테스트에서는 `WLM_REPORT_SCHEDULER=off`(conftest)라 정기 실행이 돌지 않는다. 정기 실행 시험은 `scheduler.tick(now)` 을 직접 부른다.
- 시험에서 '실제 지금'과 정한 판단 시각(`NIGHT`·`HOUR` 등 이번 달 1일에서 잰 시각)을 섞지 않는다 — 유예·창을 실제 지금으로 넣고 판단은 정한 시각으로 하면 달이 바뀐 직후 몇 시간에만 실패한다(2026-12-01 CI: 파티션 정리 유예, 하루 검증 창). 판단 시각을 미래로 미는 것은 괜찮지만 과거로 당기면 감사 체인 검사가 그 뒤의 기록을 '미래 기록'으로 본다.
- 표시 시간대는 `config.display_zone()` 으로 얻는다(`ZoneInfo(settings.display_tz)` 를 직접 부르지 않는다 — 이름이 틀리면 UTC 로).
- 점검 보고서 `payload` 는 고칠 수 없으므로 렌더러(`reports/render.py`)는 예전 형식도 그려야 한다. 전송 기록(`deliveries`)은 덮어쓰지 말고 `repository.add_report_deliveries` 로 덧붙인다.
- **자동 해결 (B-35 2단계):** `alert_deliveries` 의 키는 `(alert_id, notifier, action)` 이다(action = trigger·resolve, 마이그레이션 019). 행을 고치는 새 SQL 은 action 까지 조건에 넣는다.
  자동 해결은 `resolve: auto` 규칙·끊김 규칙만, `repository.auto_resolve` 한 트랜잭션(상태·처리 기록·못 보낸 알림 건너뜀 → 해소 통지 순서). 사람이 다시 연(reopen 기록) 알림은 건드리지 않는다.
  - 해소 통지는 넣을 때가 아니라 **보낼 때** 다시 본다(`dispatcher._stale`: 다시 열림·사람이 해결·같은 대상의 새 알림·그 곳에 알림이 전해지지 않음). 같은 dedup_key 라 늦은 해소가 새 사고를 닫았다(검토에서 재현).
- 무음은 행을 지우지 않는다. 해제 = `ends_at` 을 앞당김(시작 전이면 길이 0). 상태(적용 중·예정·끝남)는 `routers/alerts._silence_state` 가 정한다.
- 수집 포트(8001·8002·8003)로는 `/api/ingest`·`/healthz` 만 열린다(`main.INGEST_PORT_PATHS`·`INGEST_LISTEN_PORTS`). 에이전트용 새 경로가 필요하면 거기에 추가.
- **TLS (ADR-036):**
  - Fluent Bit 의 `tls.verify_hostname` 기본값은 **off** 다 — 에이전트 틀에 on 을 고정하고 CI 정적 검사가 막는다. `--dry-run` 은 없는 `tls.ca_file`·키 오타를 통과시킨다(실행 때 종료).
  - 에이전트는 IP SAN 으로 서버를 확인하지 못한다 → 서버 인증서에 DNS 이름 필수, 에이전트는 `tls.vhost`. 설치 묶음 API 는 확인할 수 없는 CA·이름·만료면 409/422.
  - 이미지의 `wlm` 은 uid 10001·**gid 999** — 키는 그룹이 아니라 소유자(10001, 0600)로 준다.
  - 인증서 판단은 `tlsutil.agent_handshake`(메모리 안 OpenSSL 핸드셰이크, STRICT·PARTIAL_CHAIN 끔 = Fluent Bit 기본). cryptography 의 검증기로 바꾸지 않는다 — 판정이 OpenSSL 과 달라 에이전트가 거부할 묶음을 통과시켰다(검토에서 재현).
  - 시험 인증서가 핸드셰이크를 거치면 **실제 시각** 기준으로 유효해야 한다(고정 날짜 NOW 로 만들면 그 날짜가 지나 깨진다).
  - `last_transport` 는 `tls`·`plain`·`web`(화면 포트로 온 평문 = 0.4 이전 묶음). 제약은 마이그레이션 013.
  - `WLM_HSTS_MAX_AGE` 는 비우면 안 보냄, `0` 은 `max-age=0`(지우기) — 0 과 빈 값을 섞지 않는다.
  - 화면 포트가 TLS 면 http 상태 확인은 실패한다 — 상태 확인은 `python -m app.healthcheck`(Dockerfile HEALTHCHECK·install.sh).
  - `.env` 를 바꾸면 `up -d`(restart 는 환경을 다시 읽지 않음), 인증서 파일만 바꾸면 `restart api`.
  - 프록시 헤더 신뢰는 `WLM_TRUSTED_PROXIES` 로만(serve.py 가 값을 직접 넘김). `FORWARDED_ALLOW_IPS` 환경변수는 효과가 없다.
  - CA 개인키(`tls-ca/`)는 api 에 마운트하지 않는다. `tls/`·`tls-ca/` 는 .gitignore·.dockerignore 에 있다.
  - 설치 스크립트를 고치면 `tools/ci/test_install_sh.sh`·`test_install_ps1.ps1` 로 실제로 돌린다(렌더 스크립트는 재구현이라 스크립트 회귀를 못 잡는다). CI 의 기대 지문은 `--ca-sha256` 으로 따로 계산한 값.
  - 윈도 CI 의 PowerShell 실행 본문은 영어만(5.1 이 임시 스크립트를 ANSI 로 읽을 수 있다). 파이썬은 `PYTHONUTF8=1`.
  - 내장 브라우저는 자체 서명 인증서를 열지 않는다 → TLS 화면은 같은 설정의 평문 리스너(개발 전용 `docker compose run -p 127.0.0.1:8090:8090 … uvicorn`)로 확인했다(AIRGAP.md §13).
- 알림 규칙을 화면에서 저장하면 그 규칙 블록만 다시 쓴다(`ruleedit.py`). 블록 안의 주석은 그 규칙을 화면에서 저장하면 사라진다(켜기/끄기만은 보존).
- **화면 HTML 은 `html` 템플릿으로만 만든다 (ADR-077).** 대시보드 JSON 의 값(색·높이 등)은 형식을 믿지 않는다 — 검사 전에 저장된 파일이 남아 있다. `raw()` 를 새로 쓰면 `server/tests/js/html_sinks.test.mjs` 의 목록에 이유와 함께 더한다. CSP 때문에 인라인 `<script>`·`on*=` 속성은 실행되지 않는다(테마는 `web/js/theme-init.js`). 데이터에서 온 색은 style 글이 아니라 `el.style.backgroundColor` 로.
  - **외부 자원 0 (ADR-079):** 글꼴은 `/assets/fonts/`(`web/assets/fonts/`)만, 아이콘은 `icons.js` 의 `icon('이름')`(선 1.5px, 메뉴·표 16 = 기본, 툴바 18 — 다른 크기·CSS 로 크기 바꾸기는 `icons.test.mjs` 가 막는다. `index.html` 에 적은 아이콘은 `icon()` 출력과 글자까지 같게). ✕·✓·⚠ 같은 글자를 아이콘으로 쓰지 않는다 — `server/tests/js/offline.test.mjs` 가 막는다. `icon()` 은 `html` 안에서만(문자열·`textContent` 에 넣으면 태그가 글자로 보인다), 모듈 맨 위의 상수로 만들지 않는다(`util → dialog → icons → util` 이 돌아가며 불러 아직 비어 있다).
  - 검색 화면의 실시간은 SSE 를 신호로만 쓰고 행은 `GET /api/events?follow=<초>` 로 받는다(SSE 이벤트에는 DB 번호가 없다). 합치기는 `livemerge.js`(DOM 없음, node 로 시험), 언제부터 놓쳤는지는 `events.js` 의 `behind` 하나로 — 새로 연결을 끊는 길을 만들면 `behind` 를 채운다. 사이드바에서 고르는 새 항목도 상태를 따로 두지 말고 `searchctx.editSearch` 로 문장을 고친다.
  - 여러 PC 는 `querylang.setKey(문장, 'host', [이름…])`·`includedValues`(null = 서로 모순인 조건)로 읽고 쓴다. `/api/stats/timeseries?group=` 은 이름을 일곱까지만 준다(`routers/query._MAX_SERIES`) — PC별 줄(`loghist.MAX_LANES`)을 늘리려면 둘을 함께. PC 조건을 통째로(제외까지) 뺄 때는 `dropKey` — `setKey(…, '')` 는 제외를 남긴다.
  - 밖에서 문장을 바꾸는 새 길은 화면의 `applySentence`·`searchctx.editSearch` 로만 — 입력 칸에 고치던 틀린 문장이 있으면(`broken`) 덮지 않고 알린다. 누르는 순간 입력 칸이 문장을 확정하므로, 문장이 바뀔 때 다시 그리는 곳은 바뀐 것만 갈아 끼운다(`sidebar.paint`) — 아니면 첫 클릭이 사라진다.
  - **화면 문구 (ADR-080):** 안내는 한두 문장(`~합니다.`/`~하세요.`), 제목·단추는 명사형, 긴 줄표(—)·이유 설명·비유·내부 문서 번호(B-·ADR-)를 넣지 않는다. 한도·되돌릴 수 없음·권한·조치는 남긴다. 규칙 이름·내장 알림 이름·감사 행위 코드는 키라서 바꾸지 않는다. 서버가 돌려주는 문구도 같다.
  - 위젯 색 규칙은 두 곳이다: `routers/dashboards.py` 의 `COLOR_RE`(fullmatch)와 `web/js/dashform.js` 의 `COLOR_RE`. 바꾸면 케이스 표 `server/tests/dashboard_cases.json` 에 줄을 먼저 넣는다.
- **요청 본문 상한 (`main.BodyLimit`, ADR-077):** FastAPI 는 본문을 인자로 받으면 로그인 확인 전에 읽고 해석한다. 기본 1MB·`/api/auth/*` 64KB. 더 큰 본문이 필요한 새 API 는 `LARGE_PATHS` 에 넣고, 본문을 인자가 아니라 `require_*` 뒤 처리기 안에서 `await request.body()` 로 읽는다(`test_large_paths_check_the_account_before_reading`). 수집 레코드 상한(`routers/ingest.MAX_RECORDS`·`MAX_CONTAINERS`)을 줄이려면 실제 Fluent Bit 묶음을 다시 잰다 — 에이전트는 4xx 를 받으면 그 청크를 버린다. 로그 글 안의 괄호·쉼표를 세면 안 된다(`ingest._too_dense` 가 문자열 밖만 센다 — 세면 PC 사용자가 글 몇 줄로 그 청크를 버리게 만든다).
  - DB 가 받지 못하는 값(`psycopg.DataError` — NUL·범위 밖 수)은 `main._bad_value` 가 400 으로 바꾼다(수집만 500 그대로). 입력 오류(422)는 `type·loc·msg` 만 돌려준다 — `input`·`ctx` 를 되살리지 않는다(비밀번호가 되돌아온다).
- **로그인 자원 상한 (ADR-077):** 비밀번호 해시·확인은 `auth/service._hash`(전용 스레드 둘)로만 — `asyncio.to_thread` 로 돌리면 동시 로그인 몇 건이 128MiB 씩 써서 api 메모리를 채운다. 비밀번호·인증 코드를 확인하는 새 길은 `async with _attempt(ip, 감사 행위, 아이디)` 로 감싸고(IP 시도를 먼저 세고, AuthError 없이 끝나면 되돌림), 해시까지 하면 그 바깥에 `with _hash_turn()`.
  - 막힌 IP 의 거절은 `_limited` 에 모아 1분에 한 줄(`count`) — 감사로그에서 로그인 실패를 세는 새 쿼리는 줄 수가 아니라 `detail.count` 를 더한다(없으면 1, `repository.inspection_access_stats` 처럼). `limited_forever`·`close_limited` 는 `main.py` 의 lifespan 이 돌린다(시험은 `service.flush_limited()` 를 직접 부르고 `_limited` 의 시각을 앞당긴다).
- **저장된 비밀값은 넣을 때의 보내는 곳으로만 (`alerts/targets.py`, ADR-076):** 주소·계정이 바뀌는 저장·시험은 비밀값을 다시 받는다(422). 비밀값을 쓰는 새 연동 종류·시험 API 를 만들면 `_check_secret_stays`·`probe_conn` 처럼 보내는 곳을 먼저 견주고, `settings.js` 는 `askSecretAgain` 으로 미리 알린다. Oracle 접속 칸을 더하면 `OracleConn.destination` 과 화면의 `destination` 을 함께.
  - 받는 곳의 주소·계정과 전송 오류 문구는 `visibility.sees_targets(user)` 일 때만 보인다. 알림을 돌려주는 새 API 는 `scrub_entities` 를 거치면 되고, `health.assess` 의 문제 문장에 오류 문구를 넣을 때는 `add(…, error=오류)` 로 넘겨야 `scrub_problems` 와 점검 보고서가 가린다.
- `agents` 를 고치는 수집 SQL 에서 syslog 만 온 PC 는 하트비트가 있으면 `last_seen`·`up_since`·`last_ip` 를 바꾸지 않는다(`repository._SYSLOG_ONLY`) — 인증 없는 syslog 가 끊김 알림을 막지 못하게.
- **DB 역할 (ADR-075·ADR-086, docs/DB-SECURITY.md):** 운영에서 앱의 DB 역할은 읽고 쓰기만 한다. 표를 만들고 고치는 코드(파티션 등)는 `db.connect_owner()`(로그인할 수 없는 `<앱>_owner` 로 바꿔 탄 연결)로 한다. 새 표의 앱 권한은 `db.migrate()` 가 끝날 때 준다(`_GRANT_RUNTIME`).
  - 마이그레이션에 슈퍼유저가 필요한 문장(신뢰되지 않은 확장, `ALTER EXTENSION`, `ALTER SYSTEM`, 서버 파일 COPY, `session_replication_role`)을 넣지 않는다. 감사 표 여섯과 그 함수의 주인은 관리자라, 그것을 고치는 마이그레이션은 DB 가 열린 동안(`harden.sh open`, install.sh 가 함)만 된다.
  - pytest 의 앱도 운영과 같은 권한으로 돈다(`tests/dbroles.py` 가 열기 → 마이그레이션 → 잠그기를 흉내 냄). 시험이 직접 여는 연결은 관리자다. **`harden.sh` 의 권한·감사 표 목록·닫는 카탈로그를 바꾸면 `dbroles.py` 도 같이** 바꾸고 `sh tools/ci/test_db_harden.sh` 를 돌린다.
  - **감사 표를 지키는 함수**는 `SET search_path = pg_catalog, pg_temp` 로 못 박고 우리 표와 함수는 `public.` 을 붙여 부른다. 트리거는 부르는 계정의 설정으로 돌아서, 못 박지 않으면 앱 쪽이 만든 같은 이름의 `now()` 에 속는다(재현). 함수를 더하거나 이름·인자를 바꾸면 `harden.sh`·`check.sh` 의 `guards` 와 `dbroles.GUARDS`, 트리거를 더하면 `check.sh` 의 트리거 표도 고친다.
    목록에 없는 함수, 규칙, 상속, 다른 표를 가리키는 외래 키가 감사 표에 걸려 있으면 `harden.sh` 가 잠그지 않는다. 함수에 `SECURITY DEFINER` 를 쓰지 않는다.
  - 관리자(`wlm_dba`)의 `search_path` 는 `pg_catalog` 뿐이라 관리자로 도는 SQL 은 `public.` 을 붙인다. 관리자로 앱 표를 고치지 않는다(앱이 건 트리거가 관리자 권한으로 돈다).
  - DB 설정을 바꾸면 `D-번호` 주석, `check.sh` 의 판정, docs/DB-SECURITY.md §2 를 함께 고친다. `check.sh` 는 설정 파일이 아니라 적용된 값을 보고, 시험은 항목마다 망가뜨려 '취약'이 나오는지 본다.
  - PostgreSQL 이미지 태그는 패치 판까지 고정한다. 릴리스할 때 최신 17.x 를 확인해 `docker-compose.yml`·CI·`check.sh` 의 `MIN_VERSION` 을 함께 올린다(`test_db_harden.sh` 가 대조).
  - DB 비밀번호는 SQL 로 바꾸지 않는다 — `.env` 와 함께 바꾸는 `rotate-password.sh` 만. 개발 PC 의 compose 프로젝트 이름도 `log-monitor` 라 개발 서버가 있는 PC 에서 install.sh·rotate-password.sh 를 그냥 돌리면 개발 DB 를 건드린다(따로 도는 Docker 안에서 시험).
- **컨테이너 권한 (ADR-075):**
  - 운영 컨테이너는 루트가 읽기 전용이고 특권이 없다 — 새로 쓰는 경로는 `volumes`·`tmpfs` 에. 개발 override 는 api 의 읽기 전용을 풀어 두므로 개발에서만 되는 코드가 생길 수 있다(운영 compose 로도 띄워 본다). `compose run --user 0` 으로 남의 파일을 쓰려면 `--cap-add CHOWN --cap-add DAC_OVERRIDE`.
  - `collector/collector.yaml` 은 `--dry-run` 만 믿지 않는다(모르는 `net.*` 키를 통과시키고 실제로는 뜨지 않는다) — CI 가 실제로 띄운다.
- UI 디자인 값은 `web/css/tokens.css` 의 토큰(`:root` = 다크, `[data-theme="light"]` = 처음 여는 화면)만 쓴다. 다른 CSS 파일에 색·글자 크기·모서리 값을 적으면 `design.test.mjs` 가 막는다. 규격은 ADR-087(위쪽 두 줄 메뉴·파란 강조·둥근 칸), 나머지 원칙은 ADR-085, 막대는 ADR-081:
  글자 크기는 `--fs-cap/sm/base/md/lg/xl` 여섯 단계(JS 의 인라인 style 도 `font-size:var(--fs-sm)`), 높이는 `--ctl`·`--ctl-sm`, 모서리는 `--radius`(칸 10)·`--radius-sm`(누르는 것 6)·`--radius-xs`(체크 4)·`--radius-pill`.
  파랑은 누르는 것·고른 것·링크에만: 채운 단추 `--accent`, 글자 `--link`, 고른 것은 바탕 `--pick` + 글자 `--pick-ink`, 밑줄·테두리 `--select`(글자에 쓰면 대비가 모자란다). 빨강·주황은 심각·오류·경고·실패에만(MITRE·ISMS·TLS·평문 태그와 구문 강조는 예외), 정상은 흐리거나 적지 않는다.
  구역(`.card`)에는 상자를 두르지 않고 여백과 제목으로 나눈다. 나란히 놓인 `.grid > .card` 만 테두리와 둥근 모서리, 그림자는 떠 있는 것에만. 글은 화면 왼쪽 `--edge` 선(구역 안은 `--gutter`)에서 시작한다.
  메뉴는 `index.html` 의 `data-nav-section` 한 벌뿐이다 — `main.js` 의 `placeMenu()` 가 1000px 를 기준으로 헤더의 둘째 줄과 왼쪽 서랍 사이를 옮긴다. 큰 메뉴(`#gnb`)는 묶음의 `aria-label` 로 만든다. 새 화면은 묶음 안에 링크 한 줄이면 된다. 왼쪽 칸은 `body.ws-open`(검색·실시간)에서만 보인다.
  수준은 글자(`levels.js`)로, 아이콘은 누르는 것에만. 건수는 본문 글꼴의 `tabular-nums`, 고정폭은 시각·ID·IP·계정·해시처럼 기계가 남긴 글에만. 저장된 대시보드가 쓰는 색 이름(`--serious`·`--critical`·`--warning`·`--accent`)은 지우지 않는다.
  새 화면 묶음의 규칙은 app.css 가 아니라 그 묶음의 파일에(좁은 화면 규칙은 파일 끝). 규칙 태그는 `util.js` 의 `ruleTag()`, 처리 단계는 `stepper()`, 고칠 수 없는 기록은 `.timeline`.
  추가만 되는 기록을 남기는 단추(점검·서명·승인)는 `ledger.js` 의 `runOnce` 로 실행하고 서명 전에는 `confirmDrafts`. 로그에서 온 글을 크게 보이는 새 자리는 `util.js` 의 `visible()` 을 거친다(방향 전환 문자 위장). 저장한 뒤 목록을 다시 그릴 때는 `keepPlace()` — 초점이 사라지지 않게. 단추 없는 목록 줄은 `tabindex="0"` 만 주면 `main.js` 가 Enter 를 누름으로 바꾼다.
  화면 이름·건수·실시간 상태는 본문에 다시 그리지 말고 `pagebar.js` 로 헤더에 준다(cleanup 뒤에 늦게 온 응답이 `setLive`·`setPage` 를 부르지 않게). 표의 시각은 `util.js` 의 `ts()`, 뒤 화면 잠금은 `lockScroll()`(`body.style.overflow` 를 직접 바꾸지 않는다).
  스크롤 막대에 `scrollbar-width: thin` 을 쓰면 Chrome 이 화살표 달린 윈도 막대로 되돌아간다.
  수준 색(`--lvl-1`~`3`)은 `design.test.mjs` 가 서로의 차이를 재서 지킨다. 수준 하나는 `--lvl-N`, 심각·오류를 합친 수는 `--critical`.
  막대 그래프의 자리·높이는 `charts.js` 의 `columnAt`·`stackColumn` 으로만(정수 픽셀, 0 이 아니면 1px 이상 — 소수로 그리면 번지고 적은 건수가 사라진다). 정상 상태는 흐리게, 이상만 또렷하게.
  폭 기준: 1240px(상세 패널이 옆에 붙음), 1000px(위쪽 메뉴 → 왼쪽 서랍), 700px(표→카드), 600px(휴대폰).
- 정규화기는 `None` 을 돌려 레코드를 저장하지 않을 수 있습니다(IIS `#Fields:` 머리줄). 그 외에는 버리지 않습니다.
- **수집 견고성 (ADR-044):** 수집은 `normalize_safely`(정규화 예외 → 일반 로그 + `raw._ingest.error`, `_ingest` 는 서버 예약 키)와 `insert_batch`(값 오류 → 한 트랜잭션·저장점으로 반씩 나눠 문제 레코드만 `ingest_quarantine`, 격리한 이벤트를 돌려줌, 시도 상한 `ISOLATE_BUDGET`)를 거친다. 새 '값 오류' 종류는 `repository._DATA_ERRORS` 에.
  - 알려진 값 오류는 격리까지 가지 않게 미리 막는다(`normalizers._scrub` 의 범위, 수집의 NaN·서로게이트). 새로 알게 된 것도 그쪽에 — 격리는 모르는 것을 위한 그물이다. 시험은 `_write` 에 DB 값 오류를 넣어 격리를 본다(`test_api_ingest_problems.poison`).
  - `_json` 은 홀수 개 역슬래시 뒤의 `\u0000` 만 지운다(글자 그대로의 `\u0000` 을 지우면 JSON 이 깨진다 — 재현). 짝 없는 서로게이트는 수집 본문에서 U+FFFD 로.
  - 수집 거절은 `rejects.note()` 로 메모리에 모았다가 30초마다 `ingest_rejections` 에(인증 전 요청을 요청마다 DB 에 쓰지 않는다). 시험은 `rejects.flush()` 를 직접 부른다.
- **수집 품질 (B-56, ADR-059):** 정규화기가 해석을 못 했거나 어긋났으면 `Event.flags`(parse_error·unparsed·template_mismatch)를 단다 — 저장하지 않고 `_stream_counts` 가 `agent_streams` 칸으로 센다. 새 '해석 실패' 종류는 flags 이름 + 마이그레이션 칸 + `quality.PROBLEMS` 를 함께.
- **수집 트랜잭션의 집계 (B-37, ADR-046):** `_write` 는 events COPY 뒤 agents → agent_streams → agent_events → iis_layouts 순서로 쓴다(같은 표 안에서는 정렬). 모든 요청이 같은 줄을 고치는 집계(소스·경로마다 등)는 넣지 않는다 — `field_stats` 가 그래서 커밋까지 줄을 서 수집이 초당 약 300건에서 멈췄다. 그런 것은 커밋한 뒤 메모리에 모아 주기적으로(`fieldstats.note`·`flush`, ADR-068, PERFORMANCE.md §2.12). 시험은 `client.portal.call(fieldstats.flush)` 뒤에 본다. 새 집계를 더할 때 이 순서를 지키고, 줄마다 upsert 하지 말고 문장 하나(`unnest`)로 — 줄마다면 PC 가 많은 묶음에서 수집이 13% 느려졌다(PERFORMANCE.md §2.5).
- IIS 열 순서는 DB `iis_layouts` 가 정본입니다(ADR-037). `repository._IIS_FILE`·`_IIS_SITE` 캐시는 커밋한 뒤에만 채우고(`remember_iis_layouts`), 시험에서 '서버 재시작'은 `forget_iis_layouts()` 로 흉내 냅니다.
  - 그 파일의 순서(머리줄)는 서버 필드 모양만 봅니다(`iis.plausible` — 요청자 값으로 해석이 깨지지 않게). 추정한 순서(같은 폴더·기본)는 `iis.plausible_guess` 로 더 엄격히 봅니다 — 칸이 밀리면 요청자 값('-'·IP 모양 UA)이 서버 칸을 통과해 공격자가 `src_ip` 를 정할 수 있었습니다(검토에서 재현).
  - 모양 규칙(`_SHAPES`·`_ALWAYS`·`_REQUEST_SHAPES`·`_REQUESTER_TEXT`)을 바꾸면 `tests/test_iis_context.py` 의 고정 목록(ALWAYS·SHAPES·REQUESTER_TEXT)도 고칩니다. 목록마다 항목 하나를 빼면 그것만으로 실패하는 동작 시험이 있습니다 — 시험 매개변수를 모듈의 목록에서 만들지 않습니다(항목을 빼면 시험도 같이 사라짐).
  - `_is_ip` 캐시에는 64자 이하만 넣습니다(요청자가 정하는 긴 UA 가 캐시에 남아 메모리를 채움 — 검토에서 재현).
  - 수집 요청 하나에 들어온 값 때문에 SQL 이 실패하면 그 요청의 다른 이벤트까지 거절되고 에이전트가 끝없이 다시 보냅니다. 표에 넣는 값은 NUL·길이를 먼저 거릅니다(`iis._storable`).
- MSSQL `Error:` 머리줄 짝(`_pending`)만 프로세스 메모리입니다(워커 1개 전제, 키는 PC·파일·프로세스). 테스트에서 순서에 의존하는 경우 같은 `host`·파일을 씁니다. 여러 줄 레코드는 첫 줄로 해석합니다.
- **에이전트 multiline (ADR-037):** `multiline.parser` 이름 오타는 `--dry-run` 을 통과하고 기동 때 엔진 전체(윈도 이벤트 포함)가 멈춘다 → `render_agent_configs.check_multiline` 이 막는다. multiline tail 은 `storage.type: filesystem` 필수(서버가 꺼진 채 멈추면 묶던 것·못 보낸 것을 잃는다 — `tools/ci/test_fluentbit_mssql.sh` 가 재현).
  - 틀의 `mssql_errorlog` 시작 정규식과 서버 `mssql._LINE` 은 같은 줄을 시각 줄로 봐야 한다(`tests/test_agent_sync.py`). 고정 자료 `tests/fixtures/mssql/fb-*.jsonl` 은 Fluent Bit 실제 출력 — Fluent Bit 을 올리면 `test_fluentbit_mssql.sh … --update` 후 서버 시험.
  - Windows 에이전트 설정 0.4.0 이상은 서버보다 먼저 배포하지 않는다(옛 서버는 묶인 레코드를 잘못 읽음).
- **에이전트 출력은 둘 (ADR-039):** 로그(`match_regex: '^(?!heartbeat$).*'`, 무한 재시도·디스크 버퍼)와 하트비트(`retry_limit: 2`, 메모리). 하트비트를 로그 출력에 다시 합치면 서버 장애 동안 256KB 조각이 쌓여 PC 메모리가 하루 약 720MB 씩 는다. 서버 주소·TLS 등 출력 키는 **두 출력 모두** 고친다 — `render_agent_configs.check_heartbeat_route`·`check_tls` 가 막고, 윈도 CI `tools/ci/agent_memory.py` 가 실제 Fluent Bit 로 메모리·라우팅을 잰다.
- **에이전트 지우기 (B-28, ADR-074):** 윈도 설치가 `C:\Program Files\knuh-agent` 에 `uninstall.cmd`·`.ps1` 을 복사하고 `HKLM\…\Uninstall\knuh-agent`(64비트 보기)에 등록한다 — `install.ps1`·`uninstall.ps1` 의 `$AppDir`·`$AppKey`·표시 파일 이름이 같아야 한다.
  - 자기 폴더를 지우는 `.cmd` 는 PowerShell 을 부르는 마지막 줄을 `(goto) 2>nul & cd /d "%SystemRoot%" & powershell …` 꼴로 둔다(cmd 는 배치를 줄마다 다시 읽는다 — 블록 뒤 `exit /b` 면 '경로를 찾을 수 없음'·종료 코드 1). `(goto)` 는 `setlocal` 을 풀므로 같은 줄의 `%변수%` 로만 넘긴다. `.cmd` 는 ASCII·CRLF(`.gitattributes`).
    - 그 줄의 `%ERRORLEVEL%` 은 줄을 읽을 때(PowerShell 전) 펼쳐진다 — PowerShell 뒤에 명령을 더 두면 `call set "X=%%ERRORLEVEL%%"` 로 받아 마지막에 `call "%ComSpec%" /d /c exit %%X%%` 로 넘긴다(`del` 하나로 종료 코드가 0 이 됐다 — `test_agent_cmd.ps1` 이 잡음). `(goto)` 뒤의 `exit /b` 는 콘솔 창을 닫는다.
    - 두 번 눌러 실행하는 길은 `.cmd` 가 넘긴 시작 표시 파일(`WLM_AGENT_STARTED`)로 'PowerShell 이 스크립트를 실행하지 못함'을 가린다(종료 코드로는 못 가림). 두 `.ps1` 의 첫 문장이어야 하고, 시험의 대역과 글자까지 같다.
  - Fluent Bit 폴더는 표시 파일(`installed-by-log-monitor-agent.txt`)이 있을 때만 지운다(옛 설치는 기본 경로이고 자체 제거 프로그램이 없을 때만). 다른 서비스·예약 작업·프로세스가 쓰면 남긴다. 표시는 설치가 잠가 만든 폴더에만, 복사 **전에** 둔다(남의 폴더에 두면 통째로 지워짐, 복사 뒤면 풀다 끊긴 설치를 다시 못 함). 이미 있는 폴더는 표시가 있을 때만 다시 풀고 권한을 통째로 다시 건다 — 관리자만 고칠 수 있는 남의 폴더도 쓰지 않는다(상속 전용 항목이 새 `fluent-bit.exe` 를 Users 에게 열었다). 다시 걸기 직전에 그 폴더를 한 번 더 본다(사이에 남이 표시 파일까지 넣어 만들 수 있다). zip 은 `%TEMP%` 가 아니라 확인을 마친 그 폴더 안(`wlm-unpack`)에서 푼다(같은 사용자의 권한 없는 프로그램이 풀린 파일을 바꿀 수 있었다). Linux 는 `/etc/wlm-agent/fluent-bit-package`(`install.sh` 가 `FLUENT_BIT_PACKAGES` — 묶음의 `packages/` — 에서 패키지를 설치했을 때만 씀, 패키지 고르기도 `install.sh` — 이름이 `fluent-bit` 인 것만), 그 Fluent Bit 을 돌리는 프로세스는 이름이 아니라 `/proc/*/exe -ef` 로 — 링크 글(readlink)이 `…/fluent-bit` 인 것만 stat 한다(모두 stat 하면 응답 없는 NFS·FUSE 에서 멈춘다, 재현). 그 자리에서 올린 패키지면 `… (deleted)` 의 폴더를 견준다: 마운트 네임스페이스가 같으면 링크 글 그대로, 다르면 `/proc/<pid>/root` 아래에서(링크 글은 그 네임스페이스의 `/` 기준 — 하나로만 찾으면 컨테이너의 같은 경로가 걸리거나 chroot·바인드 마운트를 놓친다). 유닛은 시스템 유닛 폴더 모두(`/usr/local/lib` 포함)와 사용자 유닛 공용 폴더에서(사용자 홈은 보지 않는다). 실행 파일 하나만 같은 경로에 바인드한 것은 그 경로가 `/proc/<pid>/exe` 와 같은지로 본다. 다른 패키지가 의존하면(`rpm -e --test`·`dpkg --dry-run -r` — 대안 의존이면 fluent-bit 이 뒤에 오므로 dpkg 줄의 패키지 이름만 본다) 남기고, 보류(hold)여도 지우며, 서비스 덮어쓰기 조각(`wlm-agent.service.d` — `system.control` 아래의 `set-property` 것도)을 지운다.
    - 표시 파일에는 상태를 적는다 — '끝남'(`$MarkerDone`)이 아니면 `fluent-bit.exe` 가 있어도 끊긴 설치로 다시 푼다. 묶음에 zip 없이 설치 프로그램(.exe)만 있으면 같은 잠긴 폴더에 실행하고 안을 맞춘 뒤 그 설정 > 앱 항목도 잠근다(`Protect-SetupEntries`), 끝나면 표시를 지운다(지우기가 자체 제거 프로그램 쪽으로 남기게). 도는 동안은 이 프로세스가 만드는 것의 기본 소유자를 Administrators 로(`Set-DefaultOwner` — 메모리 안 P/Invoke, `Add-Type` 아님 — 항목이 생긴 순간부터 설치한 계정이 열어 둘 수 없게). 설치 프로그램이 깐 것인지(`Test-OwnSetup` — `Uninstall.exe`·그 폴더를 가리키는 설정 > 앱 항목, 64·32비트 보기)는 지우기가 표시보다 먼저 본다. 그 제거 프로그램을 권하기 전에 설치·지우기 모두 `Get-SetupProblems`(폴더·`Uninstall.exe`·그 폴더의 항목·Fluent Bit 으로 보이는 항목 `Get-NamedSetupEntries` 를 남이 고칠 수 있나)를 보고, 권할 때는 설정 > 앱이 아니라 그 `Uninstall.exe` 파일로(설정 > 앱의 'Fluent Bit' 은 남이 만든 닮은 항목일 수 있다). 항목 판단(`Get-KeyChangeProblem`)은 Uninstall 키가 물려주는 TERMINAL SERVER USER(S-1-5-13)를 `TSUserEnabled` = 1 일 때만 센다(`Test-TsUserSid` — 아니면 어느 토큰에도 없다, 세면 모든 항목이 문제). 그런 항목을 남이 고칠 수 있으면 설치 프로그램을 실행하지 않는다(`Get-SetupEntryProblems` — 그 항목에 쓰고 깔기 전에 그 제거 명령을 관리자로 돌릴 수 있다, 시험 K9·K12). 실행 직전에 남이 고칠 수 있던 항목과 실행 중에 남의 것으로 생긴 항목은 실행 뒤 잠그지 않고 멈춘다(`Get-EntryProblems` — 잠가도 열린 핸들은 남는다, K9b·K11). `TSUserEnabled` 면 설치 프로그램 길은 PC 를 바꾸기 전에 멈춘다. 풀 곳이 드라이브 맨 위·Windows 폴더면 멈춘다 — `Test-SystemFolder` 도 `install.ps1`·`uninstall.ps1` 에 같은 것이 둘이다.
    - 표시 파일 없는 폴더에 설정 > 앱 항목이 있으면 지우지 않는다(0.9.1 이 푼 것과 MSI·다른 설치 프로그램으로 깐 것을 가릴 수 없다, 시험 K13). 함수가 돌려준 목록은 받는 쪽에서 `@(…)` 로 감싸거나 함수가 `return , $list` 로 — 원소가 하나면 풀려 `.Count` 가 비고, 서비스 하나뿐인 PC 의 지우기가 '지울 것 없음'으로 끝났다(시험 A·O).
    - PowerShell 변수 이름은 대소문자를 가리지 않는다 — 함수 밖에서 `$here` 를 쓰면 `install.ps1` 의 `$Here`(묶음 폴더)를 덮어 다시 설치가 깨졌다(시험 A 가 잡음). 스크립트 맨 위의 변수 이름을 다른 뜻으로 쓰지 않는다.
  - `sc.exe` 는 `Invoke-Sc`(60초 제한)로만 부른다 — 보안 프로그램이 붙잡은 `sc.exe` 가 끝나지 않아 몇 시간 멈췄다. 시험에서 `Start-Process -Wait` 은 자식의 자식까지 기다리므로 `WaitForExit(시간)` 으로.
    - 서비스를 지웠는지는 종료 코드가 아니라 남은 서비스 키의 `DeleteFlag`(=1 삭제 표시, `Test-DeleteMarked`)로 — 표시 없이 남은 서비스를 '지움'으로 세면 다음 부팅에 다시 돈다. 그런 서비스가 있으면 지우기는 데이터 폴더(잠긴 설정)·등록을 남기고 1(지우면 사용자가 그 자리에 설정을 만들 수 있다).
  - `C:\ProgramData\wlm-agent` 는 사용자도 만들 수 있다 — 넘겨받지 않는다(SYSTEM 서비스가 설정을 읽는다 = 권한 상승 통로). 폴더마다 **권한(`Get-Acl`, 링크를 따라가지 않음)을 먼저, 링크인지는 그다음** 본다 — 순서를 바꾸면 그 사이 바꿔치기가 된다. 그 폴더에 `icacls /T`·`Remove-Item -Recurse` 를 쓰지 않는다(`/T` 는 junction 을 따라간다, 실측). 속성은 `File.GetAttributes` 로(`FileInfo.Attributes` 는 지워진 파일에서 -1 = 링크로 보임). 판단 함수는 `install.ps1`·`uninstall.ps1` 에 같은 것이 둘 — 함께 고친다(`server/tests/test_agent_scripts.py` 가 목록의 함수·값이 글자까지 같은지 본다 — 둘에 새로 같이 두는 것은 목록에 더한다).
  - '개체 작성자' 소유자 정책(관리자 창이 만든 것의 소유자 = 설치한 계정 — Git Bash 가 띄운 프로세스도 그렇다)에서도 그 계정이 고칠 수 없게: 잠가 만드는 폴더에 상속 OWNER RIGHTS(S-1-3-4) '권한 읽기' 항목(`New-LockedSecurity`), 만든 것은 소유자 Administrators.
    소유자**만** 바꾸지 않는다(Windows 가 OWNER RIGHTS 를 지운다, 실측) — 파일은 `Set-AdminOwner`(소유자와 '상속만' 권한을 한 번에), 폴더 안 전체는 `icacls <폴더>\* /setowner /T` 다음에 `/reset /T`. 설정 > 앱 키는 있던 것을 지우고 보안 설명자를 준 `CreateSubKey` 로(부모 키의 CREATOR OWNER 때문). 시험 J.
  - 관리자 창을 X 로 닫으면 처음 창은 설치가 끝났는지를 서비스 키의 `WlmInstallRun`(관리자 창이 다 마친 뒤 쓰는 이번 실행의 번호 `-RunId`)으로 본다 — 서비스가 새로 떴는지로 보지 않는다(Windows 가 죽은 서비스를 다시 띄운다).
  - 고치면 `tools/ci/test_agent_lifecycle.ps1`(관리자 — 이 PC 의 서비스·Program Files·HKLM 을 바꿨다가 지운다, 이미 설치돼 있으면 거부, 개발 PC 는 수집 6976 을 쓰므로 `-Port` 기본 6999, CI 는 작업 `agents-windows-lifecycle`)·`tools/ci/test_agent_cmd.ps1`(`.cmd` 흐름, 관리자 아님)·`tools/ci/test_install_sh.sh`(Debian 은 진짜 dpkg) 로 실제로 돌린다.
- **IIS·SQL Server 로그 (ADR-084):**
  - 하트비트의 `iis`·`mssql` 은 `on`·`off`·`available`·`missing` 넷 — 뜻은 `install.ps1` 의 `Test-Installed`(서비스·인스턴스 등록)와 `Get-PlaceState` 가 정하고 서버는 `logsources.STATES`. 값을 더하거나 뜻을 바꾸면 셋(+ `web/js/logsources.js`)을 함께. 못 찾았다고 `throw` 하지 않는다(설치 전체가 멈췄던 원인).
  - `install.ps1` 의 `$ThisPc = Get-ThisPc` 줄은 하나만 — 시험(`test_install_ps1.ps1`)이 그 줄을 바꿔 IIS·SQL Server 가 있는 PC 를 흉내 낸다. 실제 Fluent Bit 로 읽히는지까지 보려면 `-FluentBitExe <fluent-bit.exe>`.
  - tail 의 `path` 는 `ConvertTo-AgentPath` 를 거쳐 한글·쉼표·`${` 자리에 `*` — Fluent Bit 4.0 은 한글 경로를 열지 못하고 오류도 없다. 틀을 고치면 `render_agent_configs.check_log_inputs` 가 상태와 입력이 맞는지 본다.
  - HTTPERR 는 '접속 로그가 들어온다'의 근거도, '늘 오던 채널'도 아니다 — `repository.log_source_last`·`silent_streams` 가 뺀다. agent_streams 로 수신 여부를 보는 새 쿼리도.
  - 수준은 상태 코드보다 사유가 먼저다(`iis.httperr_level`): 요청 보낸 쪽이 만들 수 있는 줄이 오류(2)가 되면 누구나 1000017 을 울린다.
  - HTTPERR 는 접속 로그와 열 순서가 다르다: `iis.is_httperr`·`HTTPERR_LAYOUTS`, 폴더 열쇠는 `site_dir` 로만(섞으면 서로의 줄을 남의 순서로 읽는다). 모양 규칙은 `test_iis_context.py` 의 고정 목록과 함께. 사유의 우리말은 `iis.HTTPERR_REASONS` 와 `logviews.js` 둘 — 시험이 견준다.
  - 로그인 줄은 `mssql.parse_login` 하나(ERRORLOG·Windows 응용 프로그램 로그). 로그인 실패 번호 목록은 `config/dashboards/mssql.json`·규칙 1000018·`logviews.js`·보고서가 같다. IIS '요청 수'처럼 접속 로그만 세는 위젯은 `-channel:IIS/HTTPERR`.
- **Windows EventData 이름 (ADR-038):** 에이전트(Fluent Bit 4.0)는 EventData 를 보내지 않고 StringInserts 만 보낸다(LogonType 은 숫자). 서버가 `win_templates` 로 `raw.winevtlog.EventData` 를 붙이고, `f.EventData.X` 는 별칭(보낸 값 → 붙인 값)이다.
  - 별칭은 세 곳이 같아야 한다: `repository._raw_clause`(SQL COALESCE), `querylang.raw_field`, `web/js/querylang.js` 의 `rawField`(SYNC `raw_alias`). 케이스 표에 줄을 먼저.
  - Windows 시험 자료는 실제 에이전트 모양으로(`tests/fixtures/winevtlog/agent-fb4.0.14.jsonl`). EventData 맵을 넣은 레코드로만 시험하면 실제 PC 에서 안 맞는 규칙이 통과한다(실제로 그랬다). 시뮬레이터 기본값도 StringInserts 만.
  - 템플릿을 더하면 윈도 CI 의 실측 레코드로 길이를 확인한다(`test_win_templates.py`). 버전마다 필드가 중간에 끼기도 한다(4624 v3) — `VERSIONED`.
  - 이름·순서는 손으로 옮기지 말고 공급자 매니페스트로(비슷한 이벤트의 틀을 재사용해 틀렸다 — 4702 는 `TaskContentNew`): 템플릿을 더하거나 바꾸면 윈도 PC 에서
    `tools/ci/dump_templates.ps1 -Fixture server/tests/fixtures/winevtlog/manifest-templates.json -Update [-Add 공급자:ID,…]`(읽기만 함) — `test_win_templates` 가 버전마다 대조한다.
    실측한 버전(`VERIFIED`)보다 새 버전이 뒤에 더 붙이면 `TEMPLATES` 를 늘리지 말고 `VERSIONED` 에(늘리면 실측한 옛 버전이 '템플릿 불일치'). 버전이 늘지 않는
    클래식 원본은 `UNVERSIONED`(더 길 때만 불일치). 윈도 CI 는 러너와 달라지면 경고만 한다. 시뮬레이터(`tools/simulate.py`)의 Windows 이벤트도 실측과 같은 개수로.
  - 기본 규칙·대시보드의 `f.EventData.<이름>` 은 그 이벤트의 **실측으로 확인한** 템플릿에 있어야 한다(`test_rule_fields.py`). 이름 오타는 검사 없이 통과하고 실제 PC 에서 영영 맞지 않는다.
- MSSQL ERRORLOG 의 `Error:` 머리줄은 번호 없이 '상세'(5)로 저장됩니다. 오류 번호로 세는 규칙·위젯은 본문 줄 기준입니다(이중 집계 방지).
  - 로그인 실패(18456·잠김 18486 등)는 ERRORLOG 를 켠 서버에서 Application 로그와 ERRORLOG 둘로 온다 — 세는 규칙·위젯·보고서는 `source: winevtlog` 로만 센다(1000018·`mssql.json` 위젯 셋·`reports/builder.SECURITY_ITEMS`, B-45 — 둘 다 세면 기준이 절반). ERRORLOG 의 로그인 번호는 Application 로그와 같게 둔다(성공 18453·18454·18455, 실패는 짝지은 `Error:` 머리줄 번호 — `normalizers/mssql.py`).
- **규칙 예외 (B-46, ADR-051):** 규칙의 결과를 세는 새 코드는 `rule.event_filter(await repository.active_rule_exceptions(rule.name, now))` 로 — 그냥 `event_filter()` 면
  예외가 빠져 화면과 엔진 결과가 달라진다(엔진·규칙 미리보기·알림 뒤 이벤트 수가 이렇게 한다). `rule_exceptions` 는 끝내기만(트리거).
  - 지금은 `await engine.rule_filter(rule, now)` 하나로 — 저장한 검색(`match.saved`, B-64·ADR-052)의 문장과 걸린 예외를 함께 합친다. 저장한 검색이 없으면 ValueError(그 규칙만 오류).
  - **규칙 시험기 (B-52, ADR-053):** `EventFilter.explain` 은 `matches` 와 같은 뜻이어야 한다 — matches 를 고치면 explain 도(케이스 표 전체로 `test_explain_agrees_with_matches`).
  - 관찰 모드(`mode: observe`)는 `engine.fire` 가 무음처럼 기록만 한다. 알림을 보내는 새 경로(해소 통지 등)는 `rule.mode == "observe"` 면 보내지 않는다.
  - 규칙이 쓰는 저장한 검색은 탐지 조건이다: 고치는 권한은 `alerts.manage`, 문장을 바꾸면 관리 작업 알림(`routers/searches.py`). 조회 범위 판단은 규칙 자체의 분류만 본다.
- **알림의 개체 (B-67, ADR-064):** `alerts.entity_*` 는 SQL 함수 `wlm_alert_entities`(마이그레이션 046, **고치지 않는다** — 뜻을 바꾸면 `_v2`)가 payload 와 평가 때 센 값(`observed`)으로 채운다.
  알림을 넣는 새 길은 `engine.fire(…, observed=)` 를 거친다(직접 INSERT 하면 개체가 빈다). 함수의 상한 10 은 `repository.ENTITY_MAX` 와 같게(`test_entity_limit_matches_repository`).
  payload 에 개체가 될 새 칸(새 규칙 종류의 PC 등)을 더하면 함수가 모르므로 새 함수·마이그레이션으로. 관련 알림·개체 페이지의 조회 범위는 목록과 같은 `_visible_targets` 로 LIMIT 전에.
  - 개체 PC 는 저장된 그대로 내보내지 않는다 — 알림을 돌려주는 새 API 는 `visibility.scrub_entities(user, row)` 를 거친다(처음 보는 값 알림은 본 PC 를 모두 가져 범위 밖 PC 이름이 샌다).
  - 관련 알림을 잇는 계정에서 `repository.machine_account`(SYSTEM·LocalSystem 등)는 뺀다. PC 정보는 `repository.agent_row(host, since, scopes)`(수집 PC 목록과 같은 범위 판단).
  - 설치 스크립트는 마이그레이션 중이면 30분까지 기다린다(`deploy/airgap/install.sh` 의 `migrating` — `db._MIGRATION_LOCK_ID` 잠금을 쥐고 있고 api 가 다시 뜨지 않았을 때. 잠금 번호를 바꾸면 그것도).
- **상관 알림 (B-67 2단계, ADR-065):** 재료는 로그가 아니라 알림(`repository.correlation_sources` — 관찰·무음·끊김·내장·상관 알림 제외)과 알릴 때의 태그.
  전술 수는 `tactics.assign`(규칙·전술 최대 짝짓기) — 전술 합집합으로 세지 않는다(T1078 하나가 3개가 됨). 새 MITRE 기법 태그를 기본 규칙에 쓰면 `tactics.TECHNIQUES` 에도(`test_shipped_rules_have_only_known_mitre_tags`).
  상관 알림은 범위가 없는 사용자만 본다(`visibility.alert_visible` — `alerts.kind`, 마이그레이션 047). `alert_visible` 에 행을 넘기는 새 쿼리는 `kind` 도 뽑는다(지운 상관 규칙의 알림이 PC 패턴에 맞아 보였다).
  다시 알리지 않을지는 `payload.correlation.ids`(전부) — 보이는 `alerts`(30개)로 판단하지 않는다. 다른 규칙의 태그·켜기·관찰 변경은 `configdiff._feeder_changes` 가 상관 규칙의 약화로 본다.
- **기본 규칙 표본 (B-45, ADR-066):** 판단은 규칙 시험기와 같은 `app/alerts/ruletest.checks` 한 곳 — 시험기 판단을 바꾸면 표본 게이트도 같이 바뀐다. Windows 표본은 실측 레코드에서 값만 바꾸고(`where`·`inserts`), 실측이 없으면 `envelope` + 판단 값 전부 + `ref`. 윈도 CI 캡처에 실측이 생기면 빌더가 '실측으로 바꾸라'며 실패한다 — 바꾸고 `test_rule_samples.DOCS_BASED` 에서 지운다. 낮은 이벤트 ID(104·1000 등)는 공급자마다 뜻이 달라 규칙·표본 모두 공급자를 본다.
  - 안 맞음 표본은 떨어진 조건이 `fails_on` 과 **정확히 같은 집합**이어야 한다(되도록 하나) — '안 맞음'만 보면 IP 없음 같은 다른 조건으로 떨어져 정작 그 경계가 빠진 회귀를 놓쳤다(검토에서 재현). 규칙의 조건마다 그 조건으로 떨어지는 표본이 있어야 하고, 만들 수 없으면 `test_rule_samples.UNGUARDED` 에 이유를.
  - 규칙별 데이터 유무(`coverage`)의 재료(`agent_events`)에는 공급자가 없다 — 공급자로 좁힌 규칙은 채널도 적는다(안 적으면 판단 보류).
  - `tools/ci/capture_winlog.ps1 -ThrowawayRunner` 는 PC 를 바꾼다(감사·잠금 정책, 임시 관리자와 그 암호 변경·끄기·잠금 풀기, 스풀러 복구 동작 지움, Security/System 로그 지움) — GitHub 호스트 러너 전용: `GITHUB_ACTIONS=true`·`RUNNER_ENVIRONMENT=github-hosted`·`ACT` 없음이 아니면, 그리고 도메인 가입 PC·DC 면 거부한다(self-hosted 러너도 `GITHUB_ACTIONS=true` 라 그것만 보면 못 막는다). 현장은 스위치 없는 듣기 모드(실행마다 새 폴더, 지우지 않음).
  - 표본·시험처럼 역슬래시(경로·`\r\n`)가 들어가는 파일은 셸 heredoc 으로 쓰지 않는다 — 윈도 Git Bash 를 거치면 `\\` 가 `\` 로 바뀌어 YAML·파이썬 문자열이 깨졌다(편집 도구로 쓴다).
- 알림 규칙의 `name` 이 쿨다운 키입니다. 이름을 바꾸면 이전 발생 기록과 연결이 끊깁니다.
- **알림 설정 판본 (ADR-043):** 설정을 적용하면 `engine.reload()` 가 `_pending` 을 두고 `await engine.record()` 가 판본(`alert_config_versions`, 추가만)·감사로그·약화 알림을 남긴다. 설정을 바꾸는 새 API 는 `routers/alerts._store` 를 거친다(쓰기 전 파일 직접 수정부터 기록 → `reload(force=True, source="ui", actor=…)`).
  - 내장 규칙 이름 `engine.CONFIG_RULE`('알림 설정 변경', kind `config`)은 무음을 건너뛴다. 받는 곳은 바뀌기 전 설정의 규칙들 — 새 약화 판단은 `configdiff._rule_changes` 와 `test_configdiff.py` 의 표에 함께.
  - 엔진은 프로세스에 하나라 시험 모듈마다 `conftest` 가 `engine.forget()`(처음 설치한 서버처럼)을 부른다. 시험에서 '서버 재시작'도 `engine.forget()`.
  - `record()` 는 잠금 안에서 비교·기록한다. 판본을 남긴 뒤의 감사로그·알림은 `_owed` 로 다시 시도 — 판본을 두 번 넣지 않는다. 파일이 깨졌거나 없으면(`engine.config_error`) 규칙 단위 저장은 409.
  - 받는 곳(수신자·수신 그룹·외부 연동·메일 서버)을 바꾸는 새 API 는 `async with adminwatch.watch_targets(actor, "무엇")` 로 감싼다 — 앞뒤 비교로 약해지면 알린다(B-36).
  - 서버에서 고친 것을 기록하지 못한 채 화면 저장이 덮지 않게 `_store` 는 `_record_versions(strict=True)`(실패하면 503). 파일 변경은 (mtime, ctime, 크기, inode) 서명으로 본다.
- 알림 엔진은 앱 안의 백그라운드 작업입니다. `uvicorn --reload` 로 재시작되면 다음 주기에 이어서 평가합니다.
- **평가와 전송은 따로 (ADR-045):** 엔진의 `fire()` 는 `alert_deliveries`(대기열)에 넣고 깨울 뿐 보내지 않는다. 보내기·재시도는 `alerts/dispatcher.py`(lock 727_004).
  - 시험에서는 전송기가 돌지 않는다(`WLM_ALERT_DISPATCHER=off`, conftest). 보낸 결과를 보려면 `client.portal.call(dispatcher.drain)`.
  - 결과는 `repository.finish_delivery` 로만 쓴다 — `claimed_at` 이 그대로일 때만 바뀐다(풀린 뒤 늦게 온 결과는 버림). 새 전송기 오류는 `NotifierError(target_down=…)` 로 받는 곳 문제인지 알린다.
  - 감시(`alerts/watchdog.py`)도 시험에서 돌지 않는다 — `watchdog.check(now)` 를 직접 부른다. 내장 알림 이름은 `alerts/builtin.py` 에만(규칙 이름으로 못 씀).
  - 정기 시험 전송은 시험에서 꺼져 있다(`WLM_ALERT_TEST_WEEKDAY=0`, conftest) — `watchdog.scheduled_tests(now)` 를 직접 부른다. 시험 기록은 감사로그
    (`repository.TARGET_TEST_ACTIONS`)가 정본이다: 받는 곳을 시험하는 새 API 를 만들면 그 동작 이름을 거기에 더한다(같은 주에 두 번 보내지 않게, `test_failed` 가 풀리게).
  - Oracle 을 부르는 새 코드는 `notifiers._in_oracle_pool`(전용 스레드 넷)로 — `asyncio.to_thread` 는 기본 풀을 써서 응답 없는 Oracle 이 로그인·메일까지 막는다.
  - 규칙 쿼리는 `db.background_time_limit`(조회 자리 SEARCH_SLOTS 를 쓰지 않음). 규칙 상태(`engine.runs`)·전송 상태(`dispatcher.targets`)는 메모리(워커 1개). 상태 판단은 `alerts/health.py` 한 곳 — 화면·`/healthz/alerts`·보고서가 같이 쓴다.
- 상태를 바꾸는 API 를 테스트할 때는 `X-WLM-CSRF: 1` 헤더가 있어야 합니다. 로그인 세션은 쿠키(`wlm_session`)로 유지합니다.
- **묶음 전송 (B-41, ADR-057):** 전송기는 묶는 받는 곳(`Notifier.groups()` — 메일·메신저)이면 `repository.claim_group` 으로 같은 규칙·action 행을 함께 잡고 `_group_hold` 가 모으는 시간·간격이면 시도 없이 미룬다(`hold_deliveries`). 행마다 `_stale` 을 본 뒤 남은 것만 `AlertMessage.group`. 묶음 결과는 `finish_deliveries` 한 문장으로. 내장 알림(`builtin.BUILTIN_RULES`)은 묶지 않고, 알림 하나 때문에 거절된 묶음은 `split_deliveries` 가 반으로 나눠 다시 보낼 차례(`split_key` 끼리만 다시 묶임, 시도로 세지 않음) — 전송 자리를 쥔 채 그 자리에서 여러 번 보내지 않는다(오래된 잡힘 정리가 보내는 중인 행을 푼다). 403 은 `_content_403`(내용 없는 확인 메시지가 통하면 본문 문제 — 나누거나 그 알림만 실패, 거절되면 받는 곳 문제, 본문 문제로 보는 동안에도 403 이 12번 이어지면 다시 확인). 몇 번째 403 인지·실패가 이어지는지로 가리면 좋은 알림이 버려졌고, 403 마다 나누면 토큰이 막힌 곳에 요청이 쏟아졌다. `solo`(035)는 쓰지 않는다. 시험에서 시간은 `queued_at`·`sent_at`·`next_attempt_at` 을 앞당겨 흉내 낸다(`test_api_alert_grouping.passed`).
- **받는 곳 경로 (B-26, ADR-056):** 알림을 받는 곳을 셀 때 `rule.notify` 만 보지 않는다 — 경로로만 받는 곳이 빠진다. `AlertConfig.targets_for`(그 알림)·`reachable(rule)`(그 규칙의 모든 경우)·`delivery_targets()`(켜진 규칙 전체)를 쓴다.
- **에스컬레이션 (B-43, ADR-055):** 알림을 다시 보내는 새 경로는 전송 대기열(`alert_deliveries`)에 action 한 줄로 넣고 보낼 때 `dispatcher._stale` 에서 다시 판단한다(확인·해결됐으면 건너뜀). action 값은 마이그레이션 029·034 의 CHECK 에 맞춘다(`escalate:<초>:<acked|resolved>`·`acktimeout:<초>:<회차>`). 알림 상태를 시스템이 되돌릴 때는 `reopen`(사람)이 아닌 자기 처리 기록 종류로 — `reopen` 은 자동 해결을 막는다.
- 알림 해결(`/api/alerts/handle` 의 `resolve`)은 종료 분류 `resolution` 이 필수입니다(B-44, 없으면 422). 알림을 직접 바꾸는 새 SQL 도 `resolution` 을 맞춥니다(다시 열면 NULL, 엔진의 자동 해결은 `auto`).
- **2단계 인증 (B-74, ADR-049):** 시험에서는 꺼져 있다(`WLM_MFA_REQUIRED=off`, conftest). 개발 서버는 기본 privileged 라 관리자 임시 계정도 등록해야 화면을 쓴다(코드는 `app.auth.totp.code_at`).
  - 의존성: `session_user`(코드 대기 세션도 통과 — 내 정보·로그아웃·코드 확인만) → `current_user`(코드 대기 세션 막음) → `require_user`(비밀번호 변경·필수 등록까지). 새 인증 API 는 맞는 단계를 고른다.
  - 실패 수(`failed_count`)는 정식 로그인이 끝날 때만 지운다(`service._complete_login`) — 비밀번호 단계에서 지우면 코드를 끝없이 맞혀 볼 수 있다.
- `audit_log` 는 DB 트리거로 UPDATE·DELETE·TRUNCATE 를 막습니다. 테스트나 마이그레이션에서 지우려 하면 실패합니다.
- 권한 검토(`access_reviews`·`access_review_entries`, B-72 2단계)·접속기록 점검(`inspections`·`inspection_entries`, 3단계)도 트리거로 고치거나 지울 수 없다 — 상태는 줄을 차례로 읽어 정한다(`auth/review.state`·`inspection.state`). 흐름을 바꾸면 `state` 와 `add` 의 검사를 같이, 시험은 `test_access_review.py`·`test_inspection.py` 표로.
- **감사로그 해시 체인 (ADR-050):** INSERT 트리거가 `audit_chain` 한 줄을 잠그고 잠근 뒤 `id`·`at` 을 정한다 — 감사 INSERT 는 줄을 서므로 긴 트랜잭션 안에서 `db.audit` 를 부르고 오래 붙잡지 않는다(다른 감사 기록이 모두 기다린다).
  - **`at` 을 넣어도 무시된다**(트리거가 `clock_timestamp()`). 지난 기록을 흉내 내는 시험은 `SET session_replication_role = replica`(그 연결만 트리거를 건너뜀)로 넣고, 체인을 보는 시험이면 conftest 의 `rechain` 픽스처로 다시 잇는다.
  - 행의 글 모양은 SQL `audit_log_canonical` 과 `integrity.canonical` 이 한 글자도 같아야 한다(`test_api_audit_chain.py` 가 비교). 칸을 더하면 둘 다·새 마이그레이션으로. SQL 쪽은 칸마다 CASE 로 — 인자를 여러 번 쓰는 도우미 함수는 인라인되지 않아 7배 느렸다.
  - 감사로그 만료 삭제는 번호 앞부분만, 지울 행이 체인과 맞을 때만(`repository.purge_audit(cutoff, days, integrity.purge_check())`). 기록은 같은 트랜잭션에 넣는다.
  - 마지막 검증·앵커는 `repository.latest_audit_by_id`(번호 순서)로 고른다 — 시각 순서면 미래 시각의 가짜 기록이 최신이 된다. 상태 판단은 `integrity.status` 한 곳(화면·보고서·준비도).
  - 전체 검증은 기동 중·수집 요청 안에서 하지 않는다(`run_maintenance(with_integrity=False)`).
  - **`events` 의 행을 고치는 코드를 넣지 않는다**(파티션 DROP 만) — 수집 로그 다이제스트가 '고쳐짐'으로 잡는다. 칸을 더하면 `eventdigest.row_hash`·`archive.COLUMNS` 를 함께,
    옛 다이제스트와 달라지지 않게(새 칸이 NULL 이면 예전과 같은 글이 되도록) 한다. 시험에서 수신 시각을 옮기면 같은 달 파티션 안에서.
  - 백업 복원 뒤 앵커는 `backup.restore` 기록(번호·시각)으로 '버려진 갈래'를 가린다 — backup.sh 의 복원 기록 이름·대상을 바꾸면 `integrity.verify` 도.
  - `verify` 는 보관 폴더의 앵커도 대조한다. 다른 DB 로 검증할 때는 `WLM_ARCHIVE_DIR` 를 빈 폴더로(개발 DB 의 앵커와 비교해 실패한다).
- 개발 DB 의 관리자 비밀번호는 저장소에 없습니다. `python -m app.cli reset-password admin` 으로 임시 비밀번호를 받습니다.
- `.env`·`.env.example` 에 `KEY=    # 설명` 처럼 빈 값 뒤 주석을 쓰지 않습니다. compose 가 설명문을 값으로 읽습니다(첫 관리자 비밀번호 사고 사례, docs/AIRGAP.md §13).
- 컨테이너 이미지·의존성·포트·볼륨을 바꾸면 `deploy/airgap/` 스크립트와 docs/AIRGAP.md 도 확인합니다. 폐쇄망은 인터넷 없이 `--pull never` 로 기동합니다.
  - 묶음의 `docker-compose.yml` 은 `make-bundle.sh` 가 이미지 줄을 `${WLM_API_IMAGE:?…}` 로 바꾼 것이다 — `.env.example` 의 값도 비운다. 묶음을 푼 폴더에서 `up` 하면 프로젝트 이름이 같아 돌고 있는 DB 컨테이너를 기본값으로 다시 만들었다. 저장소 파일의 기본값은 그대로 둔다(개발·CI 가 `.env` 없이 뜬다). 묶음 폴더에서 compose 를 부르는 새 코드는 `WLM_API_IMAGE` 를 직접 준다(`test_airgap_docker.sh` 가 install.sh·preflight.sh 를 본다).
  - `docker-compose.yml` 의 `pgdata` 볼륨 정의(이름·driver·driver_opts)는 바꾸지 않는다 — compose 는 자기가 만든 볼륨의 설정 해시를 기억해, 정의가 달라지면 기존 설치를 올릴 때 'Recreate (data will be lost)?' 를 묻는다. DB 위치는 `install.sh --pgdata`(기동 전에 만든 bind 볼륨, `deploy/airgap/pgdata.sh`, ADR-070)로. compose 프로젝트 이름(`name: log-monitor`)도 바꾸면 볼륨 이름이 바뀌어 새 빈 DB 가 생긴다.
  - `move-pgdata.sh` 는 나간 묶음의 설치 폴더에 있는 `pgdata.sh` 를 불러 쓴다(0.9.0 부터) — 그 함수들의 이름·뜻을 바꾸지 않는다. 순서(작업 폴더에서 견줌 → 이름 바꿈 → `.env` → 볼륨)를 바꾸면 전원이 나간 뒤 빈 DB 가 생길 수 있다 — `tools/ci/test_airgap_move.sh` 의 '서버가 꺼짐' 경우들과 systemd 컨테이너 리허설로 본다.
  - `deploy/airgap/install.sh` 의 자동 시험은 docker 흉내다(순서·문구·권한까지) — `--pgdata`(`tools/ci/test_airgap_pgdata.sh`)·`--install-docker`·`preflight.sh`(`tools/ci/test_airgap_docker.sh`)(`tools/ci/test_install_sh.sh` 는 에이전트 설치 스크립트). 고치면 Docker-in-Docker(`docker:27-dind` + bash, `--network none`, privileged)에 묶음을 풀어 실제로 설치해 본다. Docker 설치(`docker-offline.sh`)를 고치면 Docker 없는 systemd 컨테이너(Rocky 9 + systemd, `--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run`)에서 설치하고 재시작(재부팅 흉내) 뒤 다시 뜨는지까지(AIRGAP.md §13).
  - install.sh 의 순서를 지킨다: api·backup 멈춤 → config 링크 다시 확인 → 새 기본 설정 복사 → DB 만 기동 → `harden.sh open`(DB 비밀번호도 새로) → api → 정상 뒤 `harden.sh`(잠그기) → backup → 수신기 → `check.sh summary`. backup 을 잠그기보다 먼저 올리면 덤프가 표를 잡아 잠그지 못한다. 설정 복사를 앞으로 옮기면 도는 api 가 심은 링크를 root 가 따라가고, 수신기를 api 와 함께 올리면 모아 둔 syslog 를 버린다.
  - 파일 하나를 마운트한 컨테이너(수신기의 collector.yaml, backup.sh)는 호스트 파일을 바꿔 끼워도 다시 시작할 때까지 옛 파일을 본다.
  - `chown -R` 에 `-H` 를 붙이지 않는다 — api 가 `archive/` 에 심은 링크가 가리키는 호스트 파일의 소유자까지 바꾼다. 폴더 자체가 링크인 경우는 끝에 `/` 를 붙인다. api·backup 을 멈춘 뒤(`RESUME=1`) 끊기면 EXIT 트랩이 다시 띄운다 — 스스로 멈출 때는 `die` 로.
  - `.env` 에 쓰는 것은 `env_set` 으로만(비밀값을 명령줄 인자로 넘기지 않는다). `config/` 에 쓰는 새 코드는 `config_links` 확인 뒤에 둔다 — 멈추는 경우는 `files.sh` 함수로 두어 `preflight.sh` 도 함께 알게 한다.
  - install.sh 는 묶음의 최상위 이름을 root 소유·모두 읽기로 맞춘다(`deploy/airgap/files.sh` 의 `normalize_program_files`, ADR-073 — 일반 계정이 umask 027 로 풀면 api 가 `server/app` 을 읽지 못했다). 묶음에 비밀이 든 최상위 폴더를 넣거나 컨테이너가 쓰는 새 bind 마운트(uid 10001 소유여야 하는 곳)를 더하면 그 함수의 제외 목록에 넣는다. 시험은 `tools/ci/test_airgap_files.sh`(CI 는 sudo — 소유자까지).
  - 기본 대시보드(`config/dashboards/*.json`)를 바꾸면 그 해시를 `deploy/airgap/dashboard-defaults.sha256` 에 **더한다**(지난 줄은 지우지 않는다 — 그 버전에서 올리는 서버를 알아보지 못한다). 업그레이드는 목록에 있는 파일만 '고친 적 없음'으로 보고 새것으로 바꾼다. 빠뜨리면 `tools/ci/test_airgap_files.sh` 가 명령과 함께 알린다.
  - 설치 판단은 `preflight.sh` 와 `install.sh` 가 같은 함수를 쓴다(`pgdata_decide`, `docker_offline_precheck`) — 새 '멈추는 경우'는 그 함수에 넣어 둘 다 알게 한다. 사전 점검만 따로 판단하면 '통과'인데 설치가 멈춘다.
  - 묶음의 Docker 설치 파일 해시는 `deploy/airgap/docker-installers/*.sha256` 에 고정(받은 파일은 `.gitignore`). `*.sha256` 은 `.gitattributes` 로 LF — RHEL 9 의 `sha256sum -c` 는 CRLF 줄을 '파일 없음'으로 실패한다(윈도 PC 에서 만든 묶음). 해시 파일을 읽는 새 코드도 `tr -d '\r'` 을 거친다. Docker 정적 묶음은 공식 해시가 없다 — `DOCKER_VERSION` 을 올리면 make-bundle 이 받은 파일로 만든 `.sha256` 을 검토해 커밋한다. Compose 최소 버전(`docker-offline.sh` 의 `COMPOSE_MIN`)은 compose 파일이 쓰는 기능을 따라 올린다(`env_file.required` = 2.24).
  - 실행 중에 인터넷에서 무언가를 내려받는 코드(CDN, 외부 글꼴, pip install 등)를 넣지 않습니다.
- **syslog 수신기(Fluent Bit 5.2)와 에이전트(4.0.14)는 판이 다르다 (ADR-078).** 수신기의 이미지·`collector/collector.yaml` 을 바꾸면 `bash tools/ci/test_collector.sh`(compose 정의 그대로 띄워 보낸 줄이 한 번씩 오는지), 판이나 `net.*` 를 바꾸면 `CONNS=400 IDLE=75` 로도. 에이전트 틀의 시험(`test_fluentbit_mssql.sh`·dry-run)은 4.0 으로 둔다.
- 이미지 점검(Trivy)은 compose 파일의 이미지 전부(matrix)와 매주 월요일. 고칠 수 있는 CRITICAL·HIGH 는 실패한다. 실패하면 먼저 올린다(파이썬은 `tools/lock_requirements.py`). 고친 이미지가 아직 없고 쓰지 않는 기능이면 `.github/trivyignore` 에 `CVE-… exp:YYYY-MM-DD` 와 이유를 적는다(CRITICAL 은 이 목록으로 뺄 수 없음, 실행하지 않는 `gosu` 만 늘 뺌, ADR-083).
- **파이썬 의존성은 `.txt` 와 `.lock` 을 함께 커밋한다** — 이미지는 `.lock` 만 본다(`test_requirements_lock.py` 가 어긋남을 잡음). 운영 이미지에는 pip 이 없다: 컨테이너 안에서 `pip` 을 부르는 스크립트를 만들지 않는다.
- **DB 를 쓰는 새 서비스는 compose 에 `networks: [db]`.** `db` 망은 `internal` 이라 밖으로 나가지 못하고 포트를 게시해도 열리지 않는다 — 밖으로도 나가야 하면 `[default, db]`(지금은 api 만). 바꾸면 `tools/ci/test_networks.sh` 의 기대 배치도.
- CI(`.github/workflows/ci.yml`)는 개발 이미지 안에서 시험한다(시험이 `/app/...` 배치를 전제). 외부 action 은 커밋 해시로 고정하고, ruff 는 `requirements-dev.txt` 에 버전을 고정한다 — 올릴 때 새 규칙 위반을 함께 고친다(ADR-034).
- 성능을 바꾸는 변경(인덱스, 쿼리 형태)은 `tools/bench/bench.py --skip-seed` 로 전후를 재고 docs/PERFORMANCE.md 에 기록합니다.
  - 예: 수신 시각 조건을 추가한 파티션 가지치기는 오히려 10배 느려져 기각했습니다(ADR-017).
