<p align="center">
  <img src="docs/images/logo.svg" width="64" height="64" alt="">
</p>

<h1 align="center">Log Monitor</h1>

<p align="center">
  Windows 서버와 PC, IIS, SQL Server의 로그를 한곳에서 검색하고 알림을 받는 오픈소스입니다.<br>
  인터넷이 없는 사내망에도 설치할 수 있습니다.
</p>

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.9.5-0a74dc" alt="버전 0.9.5"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0a74dc" alt="MIT 라이선스"></a>
  <img src="https://img.shields.io/badge/PostgreSQL-17-4f6d9e" alt="PostgreSQL 17">
  <img src="https://img.shields.io/badge/Fluent%20Bit-4.0-4f6d9e" alt="Fluent Bit 4.0">
</p>

<p align="center">
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#서버-설치">서버 설치</a> ·
  <a href="#에이전트-설치">에이전트 설치</a> ·
  <a href="#문서">문서</a> ·
  <a href="CHANGELOG.md">변경 내역</a>
</p>

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/events-dark.webp">
  <img src="docs/images/events-light.webp" width="100%" alt="이벤트 검색 화면. 왼쪽은 PC와 로그 종류, 가운데는 로그 목록과 시간대별 오류 막대, 오른쪽은 고른 로그의 상세">
</picture></p>

<p align="center"><sub>이벤트 검색 화면입니다. 이 문서의 PC 이름, 계정, IP는 모두 예시입니다.</sub></p>

## 수집하는 로그

| 대상 | 로그 | 방법 |
|---|---|---|
| Windows | 보안, 시스템, 응용 프로그램, PowerShell, Defender, 원격 데스크톱 (Sysmon 등은 채널 추가) | 에이전트 |
| IIS | 접속 로그, 오류 로그(HTTPERR) | 에이전트 |
| SQL Server | ERRORLOG (한국어·영어) | 에이전트 |
| Linux | journald, 텍스트 파일 | 에이전트 또는 rsyslog |
| 네트워크&nbsp;장비 | syslog | syslog 수신기 |

에이전트는 [Fluent Bit](https://fluentbit.io)입니다. 서버와 연결이 끊기면 로그를 디스크에 모아 두었다가 다시 보냅니다. 서버는 받은 원본을 그대로 저장합니다.

## 주요 기능

### 검색

여러 PC의 로그를 한 목록에서 봅니다. PC, 분류, 수준, 이벤트 ID, 사용자, IP, 메시지로 찾고, 앞에 `-`를 붙이면 제외합니다.

```
event_id:4625 -user:svc_backup level:오류,심각 "잘못된 암호"
```

IP 하나로 검색하면 Windows 로그온, IIS 요청, SQL Server 로그인, SSH 접속이 한 목록에 나옵니다. 결과는 통계와 로그온 세션으로도 볼 수 있고, CSV나 JSON으로 내보냅니다.

### IIS와 SQL Server

이벤트 검색 왼쪽에서 IIS나 SQL Server를 누르면 그 로그만 열립니다. 서버 오류, 인증·차단, 로그인 실패, 백업 실패는 단추로 고릅니다.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/iis-dark.webp">
  <img src="docs/images/iis-light.webp" width="100%" alt="IIS 서버 오류 목록. 접속 IP, 처리 시간, 상태 코드가 열로 보임">
</picture></p>

로그를 열면 상태 코드와 오류 번호의 뜻, 요청이 막힌 사유, 응용 프로그램 풀이 먼저 나옵니다.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/iis-detail-dark.webp">
    <img src="docs/images/iis-detail-light.webp" width="49%" alt="IIS 로그 상세. HTTP 503, 사유는 응용 프로그램 풀이 중지됨, 풀 이름은 ERPPool">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/mssql-detail-dark.webp">
    <img src="docs/images/mssql-detail-light.webp" width="49%" alt="SQL Server 로그 상세. 오류 번호 18456 로그인 실패, 심각도 14, 사용자와 접속 IP">
  </picture>
</p>

### 알림

기본 규칙 26개가 무차별 대입, 계정 잠금, 관리자 그룹 추가, 감사 로그 삭제, 악성 코드 탐지, 웹 서버 오류 급증, SQL Server 로그인 실패, 서버 응답 없음 등을 찾습니다. 메일, 웹훅(Slack, Teams, 두레이, 잔디), 사내 Oracle DB로 보냅니다.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/alert-dark.webp">
  <img src="docs/images/alert-light.webp" width="700" alt="알림 상세. 처리 단계, 관련 PC·계정·IP, 근거 로그, 관련 알림">
</picture></p>

알림을 열면 근거가 된 로그와, 같은 PC·계정·IP에서 난 다른 알림을 함께 봅니다. 누가 언제 확인하고 어떻게 해결했는지는 고칠 수 없는 기록으로 남습니다.

### 탐지 규칙

화면에서 조건을 고르면 규칙 문장과 우리말 요약이 나옵니다. 최근 24시간 로그로 알림이 몇 번 울릴지도 미리 계산합니다. 모든 규칙에 ISMS-P 항목이, 공격을 찾는 규칙에는 MITRE ATT&CK 기법도 붙어 있습니다.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/rule-dark.webp">
  <img src="docs/images/rule-light.webp" width="100%" alt="규칙 편집 화면. 규칙 문장, 우리말 요약, 최근 24시간 예상 알림 12회">
</picture></p>

### 대시보드

전체 현황, 오류, 보안, IIS, SQL Server, 서버별 대시보드가 들어 있습니다. 새 로그가 실시간으로 반영되고, 숫자나 막대를 누르면 그 로그로 이동합니다. 배치와 위젯은 화면에서 바꿉니다.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.webp">
  <img src="docs/images/overview-light.webp" width="100%" alt="전체 현황 대시보드. 온라인 PC, 전체 이벤트, 오류, 경고 수와 시간대별 막대, PC별 현황">
</picture></p>

### 수집 상태

로그가 끊긴 PC와 IIS·SQL Server 로그 위치를 못 찾은 PC를 표시하고 할 일을 알려 줍니다. 수집해야 할 시스템 목록을 등록하면 로그를 보내지 않는 시스템도 찾습니다.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/log-sources-dark.webp">
  <img src="docs/images/log-sources-light.webp" width="100%" alt="PC마다 IIS·SQL Server 로그의 수신 상태와 조치 방법">
</picture></p>

### 점검과 심사

ISMS-P 항목마다 탐지 규칙과 처리 현황을 보고, 심사 증적을 zip으로 받습니다.

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/compliance-dark.webp">
  <img src="docs/images/compliance-light.webp" width="100%" alt="심사 대응 화면. ISMS-P 항목별 탐지 규칙, 알림 수, 해결 수">
</picture></p>

| 기능 | 내용 |
|---|---|
| 점검 보고서 | 매일·매주 만들어 메일이나 메신저로 보내고, 담당자의 확인을 기록합니다. |
| 감사 로그 | 수정과 삭제를 막고, 바뀐 기록이 없는지 매일 검증합니다. |
| 계정과 권한 | 개인 계정, 2단계 인증, 비밀번호 정책, 그룹별 권한과 조회 범위를 관리합니다. |
| 보관 | 기본값은 DB 90일, 압축 파일을 더해 1년, 감사 로그 3년입니다. 기간은 바꿀 수 있습니다. |
| 백업 | 매일 백업하고 매주 복원해 확인합니다. NAS에 한 벌 더 복제할 수 있습니다. |

## 빠른 시작

Docker와 Python 3가 필요합니다. 예시 로그를 보내 모든 화면을 바로 써 볼 수 있습니다.

```bash
git clone https://github.com/gatsjy/windows_log_monitor.git
cd windows_log_monitor
docker compose up -d --build                   # 서버 시작
python3 tools/simulate.py                      # 예시 로그 보내기 (Windows에서는 python)
docker compose logs api | grep "초기 관리자"    # admin의 임시 비밀번호
```

1. http://localhost:8080 을 열고 `admin`으로 로그인합니다.
2. 비밀번호를 바꾸고 인증 앱을 등록합니다. 체험할 때만 인증 앱을 쓰지 않으려면 `WLM_MFA_REQUIRED=off docker compose up -d`로 시작합니다.

비밀번호를 다시 받으려면 `docker compose exec api python -m app.cli reset-password admin`을 실행합니다. 개발 환경의 알림 메일은 밖으로 나가지 않고 http://localhost:8025 에 모입니다.

## 서버 설치

### 인터넷이 없는 서버

인터넷이 되는 PC에서 설치 파일을 만들고, 서버로 옮겨 설치합니다.

```bash
# 인터넷이 되는 PC (Docker 필요)
./deploy/airgap/make-bundle.sh                 # dist/log-monitor-<버전>-amd64.tar.gz

# 서버
tar -xzf log-monitor-<버전>-amd64.tar.gz
cd log-monitor-<버전>-amd64
sudo ./deploy/airgap/preflight.sh              # 설치 전 점검 (서버를 바꾸지 않음)
sudo ./deploy/airgap/install.sh                # 끝나면 http://<서버 IP>:8080
```

| 필요할 때 | `install.sh`에 붙일 옵션 |
|---|---|
| 서버에 Docker가 없을 때 | `--install-docker` |
| DB를 다른 디스크에 둘 때 | `--pgdata /data/pgdata` |
| 설치 폴더를 바꿀 때 (기본 `/opt/log-monitor`) | `--target /appl/log-monitor` |
| 네트워크 장비의 syslog를 받을 때 | `--syslog` |
| 새 버전으로 올릴 때 | `--upgrade` (DB를 먼저 백업하고, 화면에서 바꾼 설정은 그대로 둡니다) |

운영체제별 준비, HTTPS, 되돌리기는 [폐쇄망 배포 가이드](docs/AIRGAP.md)에 있습니다.

### 인터넷이 되는 서버

```bash
cp .env.example .env
# .env의 비밀번호와 키를 모두 바꾼 뒤 시작합니다 (값 만들기: openssl rand -hex 32)
docker compose -f docker-compose.yml up -d --build
# syslog도 받을 때
docker compose -f docker-compose.yml --profile syslog up -d --build
```

메일 서버와 받는 사람은 화면의 **환경설정**에서 정합니다. Oracle에 알림을 쌓으려면 [docs/oracle_alerts.sql](docs/oracle_alerts.sql)로 테이블을 만듭니다.

## 에이전트 설치

화면 위쪽 메뉴 **수집 > 에이전트 설치**에서 zip을 받습니다. 서버 주소와 수집 키가 들어 있으니 설치한 뒤에는 지웁니다.

| 대상 | 설치 |
|---|---|
| Windows | 압축을 풀고 `install.cmd`를 두 번 누릅니다. 여러 대에는 `install.cmd /quiet`로 배포합니다. |
| IIS, SQL Server | zip을 받을 때 IIS 로그나 SQL Server 로그를 고릅니다. 로그 위치를 비우면 PC에서 찾습니다. |
| Linux | 압축을 풀고 `sudo bash ./install-configured.sh`를 실행합니다. |
| 네트워크 장비 | syslog를 `<서버 IP>:514`로 보냅니다. 서버를 `--syslog`로 설치해야 합니다. |

인터넷이 없는 서버로 설치했다면 zip에 Windows용 Fluent Bit이 들어 있어, 인터넷이 없는 PC에도 설치됩니다. zip 없이 설치하는 방법은 [Windows 안내](agent/windows/README.md)와 [Linux 안내](agent/linux/README.md)에 있습니다.

## 구조

```mermaid
flowchart LR
    win["Windows PC<br/>IIS, SQL Server"] -- "6976" --> api
    lin["Linux 서버"] -- "6976" --> api
    net["네트워크 장비"] -- "syslog 514" --> col["syslog 수신기<br/>(선택)"] --> api
    web["사용자 브라우저"] -- "8080" --> api
    api["API 서버<br/>수집, 검색, 알림"] --> db[("PostgreSQL 17")]
    db --> bak["백업"]
    api --> out["메일, 웹훅<br/>Oracle"]
```

- 수집 포트와 화면 포트가 나뉘어 있어 방화벽 정책을 따로 정할 수 있습니다. TLS를 켜면 수집은 6977을 씁니다.
- 화면은 빌드 도구와 외부 라이브러리가 없는 JavaScript입니다. 글꼴과 아이콘도 서버가 직접 제공합니다.

## 개발

```bash
docker compose exec api python -m pytest                   # 서버 시험
docker compose exec api ruff check --no-cache app tests    # 린트
node --test 'server/tests/js/*.test.mjs'                   # 화면 시험
docker compose logs -f api                                 # 서버 로그
docker compose down                                        # 중지 (데이터는 남습니다)
```

코드를 고치면 바로 반영됩니다. API 문서는 http://localhost:8080/docs 에 있습니다. 시작하기 전에 [기여 안내](CONTRIBUTING.md)와 [개발 규칙](AGENTS.md)을 읽어 주세요. 보안 취약점은 [SECURITY.md](SECURITY.md)의 방법으로 알려 주세요.

## 문서

| 문서 | 내용 |
|---|---|
| [PROJECT.md](docs/PROJECT.md) | 전체 명세: 데이터 흐름, 분류, API, 알림, 인증, 운영 |
| [AIRGAP.md](docs/AIRGAP.md) | 인터넷이 없는 서버의 설치, 업그레이드, 되돌리기 |
| [ISMS.md](docs/ISMS.md) | ISMS-P 통제 항목 대응과 심사 증적 |
| [DB-SECURITY.md](docs/DB-SECURITY.md) | PostgreSQL 보안 설정: 주요정보통신기반시설 DBMS 항목별 점검 결과와 운영 방법 |
| [PERFORMANCE.md](docs/PERFORMANCE.md) | 500만 건 검색 성능과 서버 사양 |
| [COMPARISON.md](docs/COMPARISON.md) | 다른 모니터링 시스템과 비교 |
| [DECISIONS.md](docs/DECISIONS.md) | 설계 결정과 이유 |
| [BACKLOG.md](docs/BACKLOG.md) | 앞으로 만들 것 |

## 라이선스

이 프로젝트는 [MIT 라이선스](LICENSE)입니다. 함께 쓰는 구성요소도 모두 OSI 승인 오픈소스입니다.

| 구성요소 | 역할 | 라이선스 |
|---|---|---|
| Fluent Bit | 수집 에이전트(4.0), syslog 수신기(5.2) | Apache 2.0 |
| PostgreSQL 17 | 저장소 | PostgreSQL License |
| FastAPI, Uvicorn | API 서버 | MIT, BSD-3 |
| psycopg 3 | PostgreSQL 드라이버 | LGPL-3 |
| PyYAML | 알림 규칙 파일 | MIT |
| cryptography | 비밀값 암호화 | Apache 2.0 / BSD |
| python-oracledb | Oracle 연동 (Oracle Client 불필요) | Apache 2.0 / UPL 1.0 |
| Pretendard | 화면 글꼴 (저장소에 포함) | SIL OFL 1.1 |
| JetBrains Mono | 고정폭 글꼴 (선택, `web/assets/fonts/`에 넣으면 사용) | SIL OFL 1.1 |
| Docker Engine(Moby), containerd, runc, Docker Compose | 컨테이너 실행 (Docker가 없는 서버용으로 설치 파일에 포함) | Apache 2.0 (`docker-init` = tini: MIT) |
| Mailpit | 개발용 메일함 (운영에는 쓰지 않음) | MIT |

연동 대상인 Oracle Database는 이 저장소에 포함되지 않습니다.
