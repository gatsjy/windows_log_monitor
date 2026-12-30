<p align="center">
  <img src="docs/images/logo.svg" width="72" alt="Log Monitor">
</p>

<h1 align="center">Log Monitor</h1>

<p align="center">
  Windows 서버·PC 의 로그를 수집·검색하고 알림을 보내는 <b>오픈소스 로그 모니터링 시스템</b><br>
  Docker 로 실행하며 폐쇄망에도 설치할 수 있습니다.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/version-0.9.4-2a78d6" alt="version 0.9.4">
  <img src="https://img.shields.io/badge/PostgreSQL-17-336791" alt="PostgreSQL 17">
  <img src="https://img.shields.io/badge/Fluent%20Bit-4.0-49bda5" alt="Fluent Bit 4.0">
  <img src="https://img.shields.io/badge/UI-no%20build-lightgrey" alt="no build UI">
</p>

![이벤트 검색 화면: PC·채널 선택, 로그 목록, 상세](docs/images/events.jpg)

## 주요 기능

- **수집:** Windows 이벤트 로그(보안·시스템·응용·PowerShell·Defender·원격 데스크톱·Sysmon), IIS 접속 로그, SQL Server ERRORLOG, Linux journald, syslog(네트워크 장비), 텍스트 파일
  - 에이전트는 [Fluent Bit](https://fluentbit.io) 입니다. 서버에 연결할 수 없으면 디스크에 저장했다가 다시 전송합니다.
- **분류·공통 필드:** 13개 분류(보안, 웹 서버, DB 등)와 공통 필드(사용자·접속 IP)로 정리합니다. 한 IP 의 접속 기록을 Windows·IIS·SQL Server·SSH 로그에서 함께 검색할 수 있습니다.
- **대시보드:** 전체 현황, 오류 모니터링, 보안 감사, 웹 서버, DB, 서버 상세를 기본 제공하며 새 로그를 실시간으로 반영합니다. 구성은 JSON 파일이고 화면에서 편집합니다.
- **검색:** 검색 문장으로 PC·분류·수준·이벤트 ID·사용자·IP·원본 필드·메시지를 검색합니다. 앞에 `-` 를 붙이면 제외합니다.
  - 예: `event_id:4625 -user:svc_backup level:오류,심각 "잘못된 암호"`, 원본 필드는 `f.EventData.LogonType:10`
  - 여러 PC 를 탭으로 선택해 함께 조회하고, 시간대별 오류·경고 막대를 누르면 해당 시간대만 표시합니다.
  - 결과를 목록·통계·로그온 세션으로 보고, 상세에서 앞뒤 로그와 원본 JSON·XML 을 확인합니다. 자주 쓰는 검색은 저장하고 공유할 수 있습니다.
  - 원본 JSON 을 그대로 보존합니다. 결과는 CSV·JSON 으로 내보내며 사유를 기록합니다.
- **알림:** 기본 규칙 26개. MITRE ATT&CK·ISMS 항목 태그가 붙어 있습니다.
  - 탐지 대상: 무차별 대입(출발지 IP 별), RDP 공격, 계정 잠금, 관리자 그룹 추가, 감사 로그 삭제, 의심 PowerShell, 악성 코드 탐지, IIS 5xx, SQL Server 로그인 실패·심각 오류, 서버 응답 없음, 늘 오던 로그 끊김 등
  - 처음 보는 출발지의 원격 데스크톱 접속과, 한 PC·계정·IP 에서 여러 공격 단계가 이어지는 흐름도 찾습니다. 이 두 규칙은 처음에 기록만 하고 보내지 않는 관찰 모드입니다.
  - 메일·웹훅(Slack·Teams·두레이·잔디 형식)·사내 Oracle DB 로 전송합니다. 수신자·그룹·받을 최소 수준은 화면에서 관리합니다.
  - 같은 규칙의 알림은 묶어서 보냅니다. 확인하지 않은 알림을 다른 담당자에게 다시 보내도록 설정할 수 있습니다.
- **알림 규칙 관리 (Snort 방식):** 규칙 묶음·SID·켜기/끄기로 관리합니다. 저장 전에 최근 24시간 기준 예상 알림 횟수를 확인할 수 있습니다.
  - 로그 하나로 규칙을 시험해 조건별 일치 여부를 봅니다. 정상 작업은 사유와 만료일을 정해 예외로 둡니다.
- **알림 조사:** 알림 상세에서 같은 PC·계정·IP 가 걸린 앞뒤 1시간의 알림을 함께 봅니다. 주요 규칙 7개에는 조사 순서(확인할 질문과 검색 결과)가 있습니다.
- **알림 처리 기록과 무음:** 처리 상태(처리 안 됨 → 확인 → 해결)와 수정할 수 없는 처리 기록(누가·언제·조치 내용)을 남기고 CSV 로 내보냅니다(ISMS 2.11.5). 무음 기간에는 전송만 건너뜁니다.
- **사용자 그룹:** 그룹별로 기능 권한과 조회할 수 있는 로그 범위(분류·PC)를 지정합니다. 권한은 서버에서 적용됩니다.
- **정기 점검 보고서:** 로그·보안 이벤트·알림 처리·수집 PC·보관·백업 상태를 매일·매주 메일·메신저로 보냅니다. 담당자의 점검 확인은 수정할 수 없게 기록합니다(ISMS 2.9.5).
- **DB 백업:** 매일 백업하고, 매주 임시 DB 에 복원해 확인합니다. 결과는 화면과 감사로그에 남습니다(ISMS 2.9.3). NAS 등 다른 저장소에 한 벌 더 복제할 수 있습니다.
- **보안·감사 (ISMS-P 대비):** 개인 계정·역할(관리자/조회자), 2단계 인증(관리자는 기본 필수), 비밀번호 정책·잠금·세션 만료, 비밀값 암호화 저장
  - 감사 로그는 수정·삭제를 막고, 해시 체인으로 위·변조를 매일 검증합니다.
  - 계정 권한 검토와 접속기록 점검을 결재 단계까지 기록하고, ISMS 항목별 증적을 zip 으로 내려받습니다.
  - 운영 준비도 화면에서 설치 후 남은 조치를 한 번에 확인합니다.
- **로그 로테이션:** DB(90일) → 압축 보관 파일(SHA-256 무결성) → 365일 후 삭제. 보관 파일은 복원할 수 있고, 로그 종류별로 보관 기간을 다르게 정할 수 있습니다.
- **폐쇄망 배포:** 인터넷 PC 에서 반입 묶음을 만들고 서버에서 스크립트로 사전 점검·설치·업그레이드합니다. Docker 가 없는 서버에도 설치할 수 있습니다.
  - 에이전트는 서버 화면에서 받은 설치 묶음(zip)의 `install.cmd` 를 두 번 눌러 설치합니다. 인터넷이 필요 없습니다.
- **포트 분리:** 에이전트는 수집 전용 포트 **6976**(TLS 는 6977), 화면은 8080 을 사용합니다. 방화벽 정책을 따로 적용할 수 있습니다.
- **전송 구간 암호화:** api 가 직접 TLS(1.2+)를 처리합니다. 에이전트는 서버 인증서를 CA·이름으로 확인합니다. PC 별 전송 방식(TLS·평문)은 수집 PC 화면에 표시됩니다.
- **구성:** 컨테이너 3개(PostgreSQL, API, DB 백업)와 선택 1개(syslog 수신기). 구성요소는 모두 오픈소스이며 UI 는 빌드 도구 없는 순수 JS 입니다.

## 화면

| 보안 감사 대시보드 | 실시간 로그 |
|---|---|
| ![보안 감사](docs/images/dashboard-security.jpg) | ![실시간 로그](docs/images/live.jpg) |
| **전체 현황 대시보드** | **오류 모니터링 대시보드** |
| ![전체 현황 대시보드](docs/images/dashboard-overview.jpg) | ![오류 모니터링 대시보드](docs/images/dashboard-errors.jpg) |
| **알림 규칙 관리 (Snort 방식)** | **알림 상세 (처리·관련 알림)** |
| ![알림 규칙 관리](docs/images/alert-rules.jpg) | ![알림 상세](docs/images/alert-detail.jpg) |

규칙 편집 패널: 입력한 조건을 Snort 형식의 규칙 문장과 한국어 요약으로 표시하고, 최근 24시간 기준 예상 알림 횟수를 계산합니다.

![규칙 편집](docs/images/rule-editor.jpg)

## 구성

```
[Windows PC·서버]  Fluent Bit ─┐  이벤트 로그 + (선택) IIS 접속 로그, SQL Server ERRORLOG
[Linux 서버]       Fluent Bit ─┼─ :6976·TLS 6977 (수집) ──▶ [api: FastAPI] ─▶ [PostgreSQL 17]
[네트워크 장비] syslog ─▶ [collector: Fluent Bit] ─┘                │   월별 파티션, 원본 JSONB
                                           웹 UI · 실시간(SSE) · 알림 엔진 → 메일 / 웹훅 / Oracle
```

## 빠른 시작 (개발·체험)

필요한 것: Docker Desktop(또는 Docker Engine + Compose), Python 3(시뮬레이터용).

```bash
git clone https://github.com/gatsjy/windows_log_monitor.git
cd windows_log_monitor
docker compose up -d --build      # db + api + backup + 개발용 메일함 (코드 수정 시 자동 반영)
python3 tools/simulate.py         # 시험용 PC·웹 서버·DB 서버 로그 전송 (과거 24시간 + 실시간)
```

- 브라우저에서 **http://localhost:8080** 을 엽니다. 에이전트와 시뮬레이터는 수집 전용 포트 6976 을 사용합니다.
- 개발 환경은 `.env` 없이 기본값으로 동작합니다. 운영에서는 반드시 `.env` 를 만듭니다(아래 운영 배포).
- **첫 로그인:** `admin` 계정의 임시 비밀번호가 서버 로그에 한 번 출력됩니다. 첫 로그인 때 비밀번호를 바꾸고 인증 앱(2단계 인증)을 등록합니다.
  - 체험할 때만 2단계 인증을 끄려면 `WLM_MFA_REQUIRED=off docker compose up -d` 로 실행합니다.

```bash
docker compose logs api | grep "초기 관리자"
docker compose exec api python -m app.cli reset-password admin   # 비밀번호를 분실한 경우
```

- API 문서: http://localhost:8080/docs (`WLM_API_DOCS` 를 켠 서버만)
- 개발용 메일함(알림 메일 확인, Mailpit): http://localhost:8025

## 에이전트 설치

**권장:** 화면 **수집 PC > 에이전트 설치** 에서 설치 묶음을 받습니다. 묶음에 서버 주소·포트·키·Fluent Bit 이 들어 있습니다.

| 대상 | 방법 |
|---|---|
| Windows | 압축을 풀고 `install.cmd` 를 두 번 누릅니다. 여러 대는 `install.cmd /quiet` 로 배포합니다. 제거는 **설정 > 앱** ([agent/windows](agent/windows/README.md)) |
| Linux | 압축을 풀고 `sudo bash ./install-configured.sh` 를 실행합니다. 에이전트 없이 rsyslog 로 전달할 수도 있습니다 ([agent/linux](agent/linux/README.md)) |
| 네트워크 장비 | syslog 대상을 `서버IP:514` 로 지정 (`--profile syslog` 필요) |

수동 설치는 Fluent Bit 을 먼저 설치한 뒤 `install.ps1` 을 실행합니다(웹 서버는 `-Iis`, DB 서버는 `-MssqlErrorlog`).

```powershell
# 수동 설치 (관리자 PowerShell). TLS 서버: 수집 포트 6977, 서버 인증서를 CA·이름으로 확인
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerHost 10.0.0.10 -ApiKey <수집 API 키> -CaFile ca.crt -TlsServerName logmon.corp.local
# 평문 서버(전환 전): 포트 6976, -CaFile 없이
```

## 운영 배포

```bash
cp .env.example .env    # 비밀번호·수집 API 키·WLM_SECRET_KEY 를 반드시 변경 (openssl rand -hex 32)
docker compose -f docker-compose.yml up -d --build                     # 개발용 override 제외
docker compose -f docker-compose.yml --profile syslog up -d --build    # syslog 수신기 포함
```

- `WLM_PUBLIC_URL`(알림 메일 링크 주소)을 사용자가 접속하는 주소로 바꿉니다.
- 메일 서버·수신자·Oracle 은 **환경설정** 화면에서 설정하고 테스트 버튼으로 확인합니다. Oracle 테이블은 [docs/oracle_alerts.sql](docs/oracle_alerts.sql) 로 만듭니다.
- **HTTPS·에이전트 TLS:** api 가 직접 TLS 를 처리하므로 별도 프록시가 필요 없습니다. 인증서를 `tls/` 에 두고 `WLM_TLS=on`, `WLM_PUBLIC_URL=https://…` 로 켭니다.
  - 자체 CA: `docker compose run --rm --no-deps --user 0 --cap-add CHOWN --cap-add DAC_OVERRIDE -v "$PWD/tls:/out" -v "$PWD/tls-ca:/ca" api python -m app.cli tls-init --out /out --ca-dir /ca --name logmon.corp.local` (CA 개인키 `tls-ca/` 는 오프라인 보관).
  - 에이전트는 6977 로 보내고 서버를 CA·이름으로 확인합니다. 평문(6976)으로 운영 중이면 [docs/AIRGAP.md](docs/AIRGAP.md) §7.5 순서로 옮긴 뒤 `WLM_INGEST_PLAIN=off`.
  - 앞에 리버스 프록시가 있으면 `WLM_TRUSTED_PROXIES` 에 그 IP 만 적습니다. https 요청의 세션 쿠키는 자동으로 Secure 입니다.
- `.env`(암호화 키 포함), `archive/`(보관 파일), DB 백업은 따로 보관합니다. 백업·점검 항목은 [docs/PROJECT.md](docs/PROJECT.md) §13 과 [docs/ISMS.md](docs/ISMS.md) 를 봅니다.

### 폐쇄망 (인터넷 없는 사내망)

```bash
./deploy/airgap/make-bundle.sh            # 인터넷 PC: x86 서버용 반입 묶음 (Apple Silicon 에서도 amd64 로 빌드)
# → 백신 검사·반입 승인 → 서버에서 (.tar.gz 하나만):
sudo ./deploy/airgap/preflight.sh --syslog    # 설치 전 점검만 (서버를 바꾸지 않음)
sudo ./deploy/airgap/install.sh --syslog      # http://<서버 IP>:8080 으로 접속. HTTPS 로 설치하려면 --public-url https://<서버 이름>:8080
```

- 서버에서는 비밀값을 무작위로 만들고 인터넷 없이 기동합니다. Docker 가 없으면 `--install-docker` 로 묶음의 Docker 를 함께 설치합니다(Rocky Linux 9 는 [docs/AIRGAP.md](docs/AIRGAP.md) §7.7).
- 업그레이드는 `--upgrade` 를 사용합니다. DB 를 자동 백업하고 화면에서 변경한 설정을 보존합니다.
- DB 를 다른 디스크에 두려면 설치할 때 `--pgdata /data/pgdata` 를 줍니다. 이미 설치한 서버는 `move-pgdata.sh` 로 옮깁니다(§7.6).
- 전체 절차(Docker 오프라인 설치, 반입 기록 양식, 되돌리기)는 [docs/AIRGAP.md](docs/AIRGAP.md) 에 있습니다.

## 자주 쓰는 명령

```bash
docker compose logs -f api                                   # 서버 로그
docker compose exec api python -m pytest                     # 테스트 (단위 + 통합)
docker compose exec api ruff check --no-cache app tests      # 린트
docker compose exec api python -m app.cli retention-status   # 로그 보관 현황
docker compose exec api python tools/bench/bench.py --rows 5000000   # 성능 측정 (별도 DB)
docker compose down                                          # 중지 (데이터 유지)
```

## 문서

| 문서 | 내용 |
|---|---|
| [docs/PROJECT.md](docs/PROJECT.md) | 전체 명세: 데이터 흐름, 정규화·분류, API, 대시보드, 알림, 인증, 로테이션, 운영 |
| [docs/AIRGAP.md](docs/AIRGAP.md) | 폐쇄망 배포·업그레이드·되돌리기 |
| [docs/ISMS.md](docs/ISMS.md) | ISMS-P 통제 항목 대응, 심사 증적, 알림 규칙과 항목 매핑 |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | 500만 건 검색 성능 측정, 용량 가이드 |
| [docs/COMPARISON.md](docs/COMPARISON.md) | 다른 모니터링 시스템과 비교·벤치마킹 (2026-10-29) |
| [docs/DECISIONS.md](docs/DECISIONS.md) | 설계 결정 기록 (ADR) |
| [docs/BACKLOG.md](docs/BACKLOG.md) | 앞으로 만들 것 (우선순위·완료 기준) |
| [CHANGELOG.md](CHANGELOG.md) | 버전별 변경 내역 |
| [AGENTS.md](AGENTS.md) | 개발 규칙 (사람·AI 에이전트 공통) |

## 구성요소와 라이선스

이 프로젝트는 [MIT 라이선스](LICENSE) 입니다. 함께 쓰는 구성요소도 모두 OSI 승인 오픈소스입니다.

| 구성요소 | 역할 | 라이선스 |
|---|---|---|
| Fluent Bit | 수집 에이전트(4.0) / syslog 수신기(5.2) | Apache 2.0 |
| PostgreSQL 17 | 저장소 | PostgreSQL License |
| FastAPI, Uvicorn | API 서버 | MIT, BSD-3 |
| psycopg 3 | PostgreSQL 드라이버 | LGPL-3 |
| PyYAML | 알림 규칙 파일 | MIT |
| cryptography | 환경설정 비밀값 암호화 | Apache 2.0 / BSD |
| python-oracledb | Oracle 알림 연동 (thin 모드, Oracle Client 불필요) | Apache 2.0 / UPL 1.0 |
| Mailpit | 개발용 메일 수신함 (운영 미사용) | MIT |
| Pretendard | 화면 글꼴 (저장소에 포함, 폐쇄망에서도 동일) | SIL OFL 1.1 |
| JetBrains Mono | 고정폭 글꼴 (선택). `web/assets/fonts/` 에 파일이 없으면 Consolas 사용 | SIL OFL 1.1 |
| Docker Engine(Moby)·containerd·runc·Docker Compose | 서버 컨테이너 실행 (Docker 가 없는 폐쇄망 서버용으로 반입 묶음에 정적 바이너리 포함, `install.sh --install-docker`) | Apache 2.0 (`docker-init` = tini: MIT) |
| 웹 UI | 순수 HTML/CSS/JS (외부 라이브러리 없음) | MIT (이 프로젝트) |

- 연동 대상인 Oracle Database 는 이 저장소에 포함되지 않습니다.

## 기여·보안

- 기여 방법: [CONTRIBUTING.md](CONTRIBUTING.md)
- 보안 취약점 신고와 운영 보안 점검: [SECURITY.md](SECURITY.md)
