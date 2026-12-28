<p align="center">
  <img src="docs/images/logo.svg" width="72" alt="Log Monitor">
</p>

<h1 align="center">Log Monitor</h1>

<p align="center">
  Windows 서버·PC 로그를 한곳에 모아 실시간으로 보는 <b>오픈소스 로그 모니터링</b><br>
  Docker 로 바로 띄우고, 폐쇄망에도 설치할 수 있습니다.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/version-0.9.3-2a78d6" alt="version 0.9.3">
  <img src="https://img.shields.io/badge/PostgreSQL-17-336791" alt="PostgreSQL 17">
  <img src="https://img.shields.io/badge/Fluent%20Bit-4.0-49bda5" alt="Fluent Bit 4.0">
  <img src="https://img.shields.io/badge/UI-no%20build-lightgrey" alt="no build UI">
</p>

![전체 현황 대시보드](docs/images/dashboard-overview.jpg)

## 주요 기능

- **수집:** Windows 이벤트 로그(보안·시스템·응용·PowerShell·Defender·원격 데스크톱·Sysmon), IIS 접속 로그, SQL Server ERRORLOG, Linux journald, syslog(네트워크 장비), 텍스트 파일
  - 에이전트는 [Fluent Bit](https://fluentbit.io) 입니다. 서버가 끊겨도 디스크에 쌓아 두었다가 보냅니다.
- **분류·공통 필드:** 13개 분류(보안, 웹 서버, DB …)와 공통 필드(사용자·접속 IP)로 정리합니다.
  - "이 IP 가 어디를 두드렸나" 를 Windows·IIS·SQL Server·SSH 로그에서 한 번에 찾습니다.
- **대시보드:** 전체 현황·보안 감사·웹 서버·DB·서버 상세(PC 하나를 골라 보기) 기본 제공. 새 로그가 오면 숫자·막대·표가 **실시간**으로 바뀝니다.
  - 위젯 구성은 JSON 파일이고, 화면의 편집 버튼으로 바로 고칩니다.
- **검색:** 한 줄 검색 문장 — `event_id:4625 -user:svc_backup level:오류,심각 "잘못된 암호"` (PC·분류·수준·이벤트 ID·사용자·IP·원본 필드 `f.EventData.LogonType:10`·메시지, 앞의 `-` 는 제외). 틀린 곳은 글자 위치로 알려 줍니다. 원본 JSON 은 그대로 보존합니다.
- **알림 규칙 관리 (Snort 방식):** 규칙 묶음·SID·스위치로 관리하고, 입력 양식으로 고치면 Snort 식 규칙 문장이 바로 보입니다. 저장 전에 최근 24시간 기준 **예상 알림 횟수**를 미리 봅니다.
- **사용자 그룹:** DB팀·보안팀·의료정보과처럼 묶어 기능 권한과 **볼 수 있는 로그 범위**(분류·PC)를 줍니다. 서버에서 적용됩니다.
- **정기 점검 보고서:** 매일·매주 로그·보안 이벤트·알림 처리·수집 PC·보관·백업 상태를 모아 '점검 필요'와 함께 메일·메신저로 보내고, 담당자의 점검 확인까지 고칠 수 없게 남깁니다(ISMS 2.9.5).
- **DB 백업 자동화:** 매일 백업, 매주 임시 DB 에 실제로 복원해 확인하고 결과를 화면·감사로그에 남깁니다(ISMS 2.9.3).
- **알림 처리 기록과 무음:** 알림마다 처리 안 됨 → 확인 → 해결 상태와 고칠 수 없는 처리 기록(누가·언제·조치 내용)을 남기고 CSV 로 내보냅니다(ISMS 2.11.5). 점검 시간대에는 무음으로 전송만 건너뜁니다.
- **알림:** 기본 규칙 26개를 제공합니다.
  - 대상: 무차별 대입(출발지 IP 별), RDP 공격, 계정 잠금, 관리자 그룹 추가, 감사 로그 삭제, 의심 PowerShell, 악성 코드 탐지, IIS 5xx, SQL Server 로그인 실패·심각 오류, 서버 응답 없음 …
  - 규칙마다 MITRE ATT&CK·ISMS 항목 태그가 붙습니다.
  - **메일·웹훅·사내 Oracle DB** 로 보냅니다. 수신자·그룹·받을 최소 수준은 화면에서 관리합니다.
- **보안·감사 (ISMS-P 대비):** 개인 계정·역할(관리자/조회자), 비밀번호 정책·잠금·세션 만료, 수정·삭제할 수 없는 감사 로그, 비밀값 암호화 저장.
- **로그 로테이션:** DB(90일, 빠른 검색) → 압축 보관 파일(SHA-256 무결성) → 365일 후 삭제. 필요하면 복원합니다.
- **폐쇄망 배포:** 인터넷 PC에서 반입 묶음을 만들고, 서버에서 스크립트 하나로 설치·업그레이드합니다.
  - 에이전트를 설치할 PC 도 폐쇄망이면, 서버 화면에서 **설정이 채워진 에이전트 설치 묶음(zip)** 을 받아 `install.cmd` 하나로 설치합니다.
- **포트 분리:** 에이전트는 수집 전용 포트 **6976**(TLS 로 운영하면 6977), 사람은 화면 포트 8080 — 방화벽 정책을 나눌 수 있습니다.
- **전송 구간 암호화:** api 가 직접 TLS(1.2+). 에이전트는 서버 인증서를 CA·이름으로 확인하고, 수집 PC 화면에서 PC 별로 TLS·평문을 봅니다.
- **100% 오픈소스, 단순한 구성:** 컨테이너 4개(PostgreSQL, API, DB 백업, syslog 수신기). UI 는 빌드 도구 없는 순수 JS 입니다.

## 화면

| 보안 감사 대시보드 | 실시간 로그 |
|---|---|
| ![보안 감사](docs/images/dashboard-security.jpg) | ![실시간 로그](docs/images/live.jpg) |
| **이벤트 검색** | **알림 규칙 관리 (Snort 방식)** |
| ![이벤트 검색](docs/images/events.jpg) | ![알림 규칙 관리](docs/images/alert-rules.jpg) |

규칙 편집 패널 — 입력에 따라 Snort 식 규칙 문장과 우리말 요약이 바로 바뀌고, 최근 24시간 기준 예상 알림 횟수를 미리 봅니다.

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
python3 tools/simulate.py         # 가짜 PC·웹 서버·DB 서버가 로그를 보냄 (과거 24시간치 + 실시간)
```

- 브라우저에서 **http://localhost:8080** 을 엽니다. (에이전트·시뮬레이터는 수집 전용 포트 6976 으로 보냅니다)
- 개발 환경은 `.env` 없이 기본값으로 동작합니다. 운영에서는 반드시 `.env` 를 만듭니다(아래 운영 배포).
- **첫 로그인:** `admin` 계정의 임시 비밀번호가 서버 로그에 한 번 출력됩니다. 첫 로그인 때 바꿉니다.

```bash
docker compose logs api | grep "초기 관리자"
docker compose exec api python -m app.cli reset-password admin   # 놓쳤거나 잊었을 때
```

- API 문서: http://localhost:8080/docs (`WLM_API_DOCS` 를 켠 서버만)
- 개발용 메일함(알림 메일 확인, Mailpit): http://localhost:8025

## 에이전트 설치

| 대상 | 방법 |
|---|---|
| Windows | [agent/windows](agent/windows/README.md) — Fluent Bit 설치 후 `install.ps1` (웹 서버는 `-Iis`, DB 서버는 `-MssqlErrorlog`) |
| Linux | [agent/linux](agent/linux/README.md) — Fluent Bit 설치 후 `install.sh`, 또는 rsyslog 전달 |
| 네트워크 장비 | syslog 대상을 `서버IP:514` 로 지정 (`--profile syslog` 필요) |

- **권장:** 화면 **수집 PC > 에이전트 설치** 에서 설치 묶음(zip)을 받아 PC 에서 `install.cmd` 를 관리자 권한으로 실행 (서버 주소·포트·키·Fluent Bit 포함, 인터넷 불필요).

```powershell
# 수동 (관리자 PowerShell) — TLS 서버: 수집 전용 포트 6977, 서버 인증서를 CA·이름으로 확인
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
- **HTTPS·에이전트 TLS:** api 가 직접 TLS 를 처리합니다(별도 프록시 불필요, ADR-036). 인증서를 `tls/` 에 두고 `WLM_TLS=on`, `WLM_PUBLIC_URL=https://…` 로 켭니다.
  - 자체 CA: `docker compose run --rm --no-deps --user 0 --cap-add CHOWN --cap-add DAC_OVERRIDE -v "$PWD/tls:/out" -v "$PWD/tls-ca:/ca" api python -m app.cli tls-init --out /out --ca-dir /ca --name logmon.corp.local` (CA 개인키 `tls-ca/` 는 오프라인 보관).
  - 에이전트는 6977 로 보내고 서버를 CA·이름으로 확인합니다. 평문(6976)으로 운영 중이면 [docs/AIRGAP.md](docs/AIRGAP.md) §7.5 순서로 옮긴 뒤 `WLM_INGEST_PLAIN=off`.
  - 앞에 리버스 프록시가 있으면 `WLM_TRUSTED_PROXIES` 에 그 IP 만 적습니다. https 요청의 세션 쿠키는 자동으로 Secure 입니다.
- `.env`(암호화 키 포함), `archive/`(보관 파일), DB 백업은 따로 보관합니다. 백업·점검 항목은 [docs/PROJECT.md](docs/PROJECT.md) §13 과 [docs/ISMS.md](docs/ISMS.md) 를 봅니다.

### 폐쇄망 (인터넷 없는 사내망)

```bash
./deploy/airgap/make-bundle.sh            # 인터넷 PC: x86 서버용 반입 묶음 (Apple Silicon 에서도 amd64 로 빌드)
# → 백신 검사·반입 승인 → 서버에서 (.tar.gz 하나만):
sudo ./deploy/airgap/install.sh --syslog      # http://<서버 IP>:8080 으로 뜸. HTTPS 로 설치하려면 --public-url https://<서버 이름>:8080
```

- 서버에서는 비밀값을 무작위로 만들고 인터넷 없이 기동합니다. Docker 가 없으면 `--install-docker` 로 묶음의 Docker 를 함께 설치합니다(Rocky Linux 9 는 [docs/AIRGAP.md](docs/AIRGAP.md) §7.7).
- 업그레이드는 `--upgrade` 입니다. DB 를 자동 백업하고, 화면에서 고친 설정은 보존합니다.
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
| Fluent Bit | 수집 에이전트 / syslog 수신기 | Apache 2.0 |
| PostgreSQL 17 | 저장소 | PostgreSQL License |
| FastAPI, Uvicorn | API 서버 | MIT, BSD-3 |
| psycopg 3 | PostgreSQL 드라이버 | LGPL-3 |
| PyYAML | 알림 규칙 파일 | MIT |
| cryptography | 환경설정 비밀값 암호화 | Apache 2.0 / BSD |
| python-oracledb | Oracle 알림 연동 (thin 모드, Oracle Client 불필요) | Apache 2.0 / UPL 1.0 |
| Mailpit | 개발용 메일 수신함 (운영 미사용) | MIT |
| Pretendard | 화면 글꼴 (저장소에 포함, 폐쇄망에서도 동일) | SIL OFL 1.1 |
| Docker Engine(Moby)·containerd·runc·Docker Compose | 서버 컨테이너 실행 (Docker 가 없는 폐쇄망 서버용으로 반입 묶음에 정적 바이너리 포함, `install.sh --install-docker`) | Apache 2.0 (`docker-init` = tini: MIT) |
| 웹 UI | 순수 HTML/CSS/JS (외부 라이브러리 없음) | MIT (이 프로젝트) |

- 연동 대상인 Oracle Database 자체는 사내 기존 자산이며 이 저장소에 포함되지 않습니다.

## 기여·보안

- 기여 방법: [CONTRIBUTING.md](CONTRIBUTING.md)
- 보안 취약점 신고와 운영 보안 점검: [SECURITY.md](SECURITY.md)
