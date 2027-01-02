# 보안 정책

## 취약점 신고

보안 취약점은 **공개 이슈로 올리지 말고** GitHub 의 [비공개 취약점 신고](https://github.com/gatsjy/windows_log_monitor/security/advisories/new)로 알려 주세요.

- 재현 방법, 영향 범위, 버전(로그인한 뒤 화면 왼쪽 아래, 또는 폐쇄망 묶음 이름)을 적어 주시면 빨리 확인할 수 있습니다.
- 확인 후 수정 버전과 함께 [CHANGELOG.md](CHANGELOG.md) 에 공개합니다.

## 지원 버전

| 버전 | 보안 수정 |
|---|---|
| 0.9.x | 지원 (최신 판에만 수정을 넣음) |
| 0.8.x 이하 | 최신 판으로 업그레이드 권장 |

## 운영 전 보안 점검 (요약)

자세한 통제 항목은 [docs/ISMS.md](docs/ISMS.md) 에 있습니다.

- [ ] `.env` 를 만들고 `POSTGRES_PASSWORD`, `WLM_INGEST_API_KEYS`, `WLM_SECRET_KEY` 를 무작위 값으로 바꿨다 (폐쇄망 `install.sh` 는 자동 생성)
- [ ] `.env` 에 `KEY=    # 설명` 처럼 빈 값 뒤 주석이 없다 (compose 가 설명문을 값으로 읽음)
- [ ] 개발용 `docker-compose.override.yml` 없이 기동했다 (`docker compose -f docker-compose.yml ...`)
- [ ] 첫 로그인 후 `admin` 비밀번호를 바꾸고, 담당자별 개인 계정을 만들었다
- [ ] `WLM_TLS=on` 으로 화면·수집을 TLS 로 켰고(`tls-status` 에 [오류] 없음), 모든 에이전트가 TLS 묶음으로 옮긴 뒤 평문 수집을 닫았다(`WLM_INGEST_PLAIN=off`, 수집 PC '연결' 칸 평문 0대) — [docs/AIRGAP.md](docs/AIRGAP.md) §7.5
- [ ] 자체 CA 개인키(`tls-ca/`)를 서버에서 오프라인 매체로 옮겨 따로 보관하고, 서버 인증서 만료일(2년)을 운영 달력에 넣었다
- [ ] 앞에 리버스 프록시가 있으면 `WLM_TRUSTED_PROXIES` 에 그 IP 만 적었다 (`*` 금지)
- [ ] 수집 포트(6977, 전환 중엔 6976)는 에이전트가 있는 사내 대역에, 화면 포트(8080)는 관리·사용자 대역에만 열었다(firewalld·ufw 는 Docker 가 게시한 포트를 막지 못함 — 네트워크 방화벽이나 [docs/AIRGAP.md](docs/AIRGAP.md) §7.4 의 DOCKER-USER 규칙). DB 포트는 열지 않았다
- [ ] 부서별 사용자는 사용자 그룹으로 필요한 권한·조회 범위만 받았다 (관리자 계정 최소화)
- [ ] 에이전트 설치 묶음(zip, API 키 포함)은 배포 후 지웠다
- [ ] 운영에서 API 문서(`/docs`)를 숨겼다 (`WLM_API_DOCS=false`)
- [ ] DB 설정 점검의 결과가 '취약 0' 이다 (주요정보통신기반시설 DBMS 26개 항목, `install.sh` 가 끝날 때 보여 줌 — [docs/DB-SECURITY.md](docs/DB-SECURITY.md) §1)
- [ ] `.env`(암호화 키), DB 백업, `archive/` 를 서로 다른 곳에 보관한다

## 설계상 보안 특성

- 비밀번호는 scrypt 해시, 세션 토큰은 SHA-256 만 저장합니다. 쿠키는 HttpOnly·SameSite=Strict 이고, 상태를 바꾸는 요청에는 CSRF 헤더가 필요합니다.
- 화면에서 입력한 SMTP·Oracle 비밀번호, 웹훅 주소·토큰은 `WLM_SECRET_KEY` 로 암호화해 저장하고, API 응답으로 내보내지 않습니다.
- 저장한 비밀값은 저장할 때의 보내는 곳(메일 서버·웹훅 서버·Oracle 접속처)으로만 갑니다 — 주소가 바뀌면 다시 입력해야 합니다.
- 감사 로그(`audit_log`)는 DB 트리거로 수정·삭제를 막습니다. 표와 트리거의 주인은 DB 관리자라 앱의 DB 계정으로는 트리거를 끄거나 표를 지울 수 없습니다.
- 화면은 CSP(`script-src 'self'`)로 끼워 넣은 스크립트의 실행을 막고, HTML 은 값을 이스케이프하는 템플릿으로만 만듭니다.
- 요청 본문은 1MB(로그인 API 64KB, 수집 대상 목록·알림 규칙 파일 8MB)까지만 받습니다. 수집은 API 키를 확인한 뒤에 읽고, 압축을 푼 크기(`WLM_MAX_BODY_MB`, 기본 20MB)와 레코드 수(10만 건)를 제한합니다.
- PostgreSQL 계정은 앱(읽기·쓰기), 백업(읽기), 관리(`wlm_dba`, DB 컨테이너 안에서만)로 나눕니다. 앱과 백업은 같은 내부망에서 정해진 DB 에만 접속하고, 비밀번호 없는(trust) 접속을 두지 않습니다. 항목별 설정은 [docs/DB-SECURITY.md](docs/DB-SECURITY.md) 에 있습니다.
- 컨테이너는 읽기 전용 루트·권한 상승 금지·root 특권 제거로 뜹니다. api(uid 10001)와 db(uid 70)는 root 가 아닙니다. 백업은 root 지만 파일 읽기·소유자 옮기기에 필요한 특권 셋만 가집니다.
- 공개된 예시 비밀값(`dev-ingest-key`, `wlm-dev-password`, `change-me…`)으로 기동하면 서버 로그에 오류로, 운영 준비도에 '고쳐야 함'으로 항목 이름을 알립니다(값은 적지 않음, 기동은 막지 않음). 바꾸는 방법은 [docs/AIRGAP.md](docs/AIRGAP.md) §12 — 이미 만든 DB 의 비밀번호는 `.env` 만 바꾸면 접속이 끊기므로 `deploy/db/rotate-password.sh` 로 바꿉니다.
- 저장소의 비밀번호·키 값(`dev-ingest-key`, `wlm-dev-password`, `dev-only-secret-key-…`, 테스트 값)은 **개발·테스트 전용 기본값**입니다. 운영에 쓰지 마세요.
