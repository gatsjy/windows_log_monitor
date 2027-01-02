#!/usr/bin/env bash
# 폐쇄망 서버 설치·업그레이드 — 반입 묶음을 푼 폴더에서 실행한다. 자세한 절차: docs/AIRGAP.md
#
#   처음 설치:  sudo ./deploy/airgap/install.sh [--target DIR] [--pgdata DIR] [--syslog]     → http://<서버 IP>:8080
#   업그레이드: sudo ./deploy/airgap/install.sh --upgrade [--syslog]
#
#   --target DIR      설치 위치 (기본 /opt/log-monitor). 묶음 폴더와 달라도 된다.
#   --public-url URL  사용자가 접속하는 주소 (알림 메일의 링크). 없으면 이 서버의 IP 로 적는다. https:// 면 TLS 로 설치(평문 수집 닫힘)
#   --port N          웹 화면 포트 (기본 8080, 사용자가 접속)
#   --ingest-port N   에이전트 로그 수집 전용 평문 포트 (기본 6976, 수집 API 만 열림)
#   --syslog          syslog 수신기(514/udp·tcp, 1514/tcp)도 기동
#   --install-docker  서버에 Docker 가 없으면 묶음의 Docker Engine·Compose 를 먼저 설치 (정적 바이너리 + systemd, §4). 있으면 건너뜀
#   --docker-data-root DIR  위와 함께: Docker 이미지·컨테이너를 둘 곳 (예: /appl/docker, 기본 /var/lib/docker)
#   먼저 점검만:      sudo ./deploy/airgap/preflight.sh (같은 옵션) — 아무것도 바꾸지 않고 모자란 것을 보여 준다
#   --pgdata DIR      DB 데이터를 다른 디스크의 빈 폴더에 (예: /appl/pgdata, §7.6). 업그레이드는 기록한 폴더를 지키고,
#                     docker compose down -v 로 볼륨이 지워졌으면 그 폴더의 DB 에 다시 잇는다
#   --upgrade         기존 설치를 새 버전으로: DB 백업 → 이미지 → 프로그램 파일 교체 → 재기동
#                     .env, config/(화면에서 고친 대시보드·규칙), archive/, tls/ 는 그대로 둔다.
#   TLS 인증서 (docs/AIRGAP.md §7.5) — 업그레이드에 주면 인증서만 준비하고 켜지는 않는다:
#   --tls-name N      자체 CA 로 만들 서버 DNS 이름 (여러 번). DNS 에 없는 이름이어도 됨. 기본: https 주소의 호스트
#   --tls-ip IP       인증서에 넣을 서버 IP (여러 번, 브라우저가 IP 로 접속할 때)
#   --tls-cert F --tls-key F --tls-ca F   사내 PKI 인증서(리프+중간)·개인키·루트 CA 를 그대로 쓴다
#
# 인터넷에 접속하지 않는다 (이미지는 묶음에서 불러오고, 기동 시 내려받기를 막는다).
set -euo pipefail

BUNDLE=$(cd "$(dirname "$0")/../.." && pwd)
TARGET=/opt/log-monitor
PUBLIC_URL=""
AUTO_URL=0
PORT=""
INGEST_PORT=""
SYSLOG=0
UPGRADE=0
PGDATA_DIR=""
INSTALL_DOCKER=0
DOCKER_DATA_ROOT=""
TLS_NAMES=()
TLS_IPS=()
TLS_CERT=""
TLS_KEY=""
TLS_CA=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET=$2; shift 2 ;;
    --public-url) PUBLIC_URL=$2; shift 2 ;;
    --port) PORT=$2; shift 2 ;;
    --ingest-port) INGEST_PORT=$2; shift 2 ;;
    --syslog) SYSLOG=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --pgdata) PGDATA_DIR=$2; shift 2 ;;
    --install-docker) INSTALL_DOCKER=1; shift ;;
    --docker-data-root) DOCKER_DATA_ROOT=$2; shift 2 ;;
    --tls-name) TLS_NAMES+=("$2"); shift 2 ;;
    --tls-ip) TLS_IPS+=("$2"); shift 2 ;;
    --tls-cert) TLS_CERT=$2; shift 2 ;;
    --tls-key) TLS_KEY=$2; shift 2 ;;
    --tls-ca) TLS_CA=$2; shift 2 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "알 수 없는 옵션: $1 (--help 참고)" >&2; exit 2 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }
die() { RESUME=0; printf '\n[중단] %s\n' "$*" >&2; exit 1; }   # 스스로 멈출 때는 api 를 멈춘 채 둔다 (DB·config 링크 — 문구가 알린다)
RESUME=0
# RESUME=1 = 7단계에서 api·backup 을 멈춘 뒤(Ctrl+C·ssh 끊김). 손으로 멈춘 컨테이너는 서버를 다시 켜도 뜨지 않는다(unless-stopped)
# RESUME=2 = 8단계에서 api 는 다시 띄운 뒤. 마이그레이션 중일 수 있어 api 는 건드리지 않고 backup 만 마저 띄운다
on_exit() {
  # 해시가 없으면 쓰다 만 덤프(디스크 부족·끊김) — 남기면 자리만 차지하고 되돌릴 때 고를 파일로 보인다
  [ -z "${BACKUP:-}" ] || [ -e "$BACKUP.sha256" ] || rm -f "$BACKUP"
  [ "$RESUME${PW_PENDING:-0}" != 00 ] || return 0
  trap '' HUP INT TERM
  exec >&8 2>&8   # 출력을 버리는 명령(상태 확인 … >/dev/null) 도중에 끊겼으면 여기서 쓰는 말도 버려진다
  db_passwords_settle   # 새 DB 비밀번호를 .env 에만 적고 DB 에는 넣지 못했으면 .env 를 예전 것으로 (deploy/db/lib.sh)
  [ "$RESUME" != 0 ] || return 0
  local now="api·backup 을 다시 띄웠습니다"
  # 멈추는 도중에 끊겼으면 Docker 가 뒤에서 마저 멈춘다 — 다 멈춘 뒤에 시작해야 '이미 떠 있음'으로 넘어갔다가 꺼지지 않는다.
  # start 가 아니라 up: DB 를 새 망으로 이미 다시 만들었으면 옛 컨테이너는 옛 망에 남아 DB 를 찾지 못한다. 프로그램 파일·이미지·.env 는 이미 새 버전이다
  (cd "$TARGET" && { [ "$RESUME" = 2 ] || docker compose -f docker-compose.yml stop api backup; } \
     && docker compose -f docker-compose.yml up -d --no-build --pull never api backup) >/dev/null 2>&1 \
    || now="api·backup 이 멈춰 있습니다(재부팅해도 뜨지 않음)"
  printf '\n[중단] 업그레이드가 끝나기 전에 멈췄습니다 — %s. 같은 명령으로 다시 실행하세요\n' "$now" >&2 || true
}
exec 8>&2
trap on_exit EXIT
trap 'exit 130' INT   # 없으면 Ctrl+C 를 받은 docker 가 '실패'로 끝나 스크립트가 다음 줄로 가거나 진짜 실패로 보고 api 를 멈춘 채 둔다
info() { sed -n "s/^$1=//p" "$BUNDLE/VERSION"; }
# SELinux 레이블 — container_file_t 는 container-selinux 정책(docker-ce·podman RPM 이 함께 깖)이 있어야 있다. 묶음의 정적 Docker(--install-docker)는
# 그 정책 없이 돌고 컨테이너에 SELinux 를 걸지 않아 레이블이 필요 없다 → 붙이지 못해도 멈추지 않고 알린다(예전에는 set -e 로 설치가 멈췄다)
selinux_label() {
  chcon -R -t container_file_t "$@" 2>/dev/null \
    || echo "  [참고] SELinux 레이블(container_file_t)을 붙이지 못했습니다 — container-selinux 정책이 없으면 정상입니다(묶음의 Docker). 있다면: sudo chcon -R -t container_file_t $*"
}

[ -f "$BUNDLE/VERSION" ] || die "묶음 폴더가 아닙니다 (VERSION 없음): $BUNDLE"
VERSION=$(info version)
PLATFORM=$(info platform)
API_IMAGE=$(info api_image)
# shellcheck source=docker-offline.sh
. "$BUNDLE/deploy/airgap/docker-offline.sh"
# shellcheck source=files.sh
. "$BUNDLE/deploy/airgap/files.sh"
# shellcheck source=../db/lib.sh
. "$BUNDLE/deploy/db/lib.sh"   # .env 읽고 쓰기, DB 띄우기·권한·비밀번호
case "$(uname -m)" in x86_64|amd64) HOST_ARCH=amd64 ;; aarch64|arm64) HOST_ARCH=arm64 ;; *) HOST_ARCH=$(uname -m) ;; esac
CPU_MISMATCH="CPU 가 다릅니다: 서버 linux/${HOST_ARCH}, 묶음 ${PLATFORM} — make-bundle.sh --platform linux/${HOST_ARCH} 로 다시 만드세요"
stop_on_config_links() {   # 더할 안내
  local links
  links=$(config_links "$TARGET")
  [ -z "$links" ] || die "config/ 에 심볼릭 링크 등 일반 파일이 아닌 것이 있습니다 — 설치가 root 로 링크를 따라가 서버의 다른 파일을 덮어쓸 수 있어 멈춥니다:
$(printf '%s\n' "$links" | sed 's/^/    /')
  이 프로그램은 링크를 만들지 않습니다. 직접 둔 것이면 실제 파일로 바꾸고, 모르는 것이면 지운 뒤(rm) api 컨테이너가 침해됐는지 확인하세요. 그다음 같은 명령으로 다시.${1:-}"
}

# ------------------------------------------------------------------ 0. Docker (--install-docker)
# Docker 가 없는 서버면 묶음의 정적 바이너리로 먼저 설치한다(ADR-071). 이미 있으면 건드리지 않는다 — 데이터 위치·OS 패키지와 엉킬 수 있다
if [ "$INSTALL_DOCKER" = 1 ]; then
  if command -v docker >/dev/null 2>&1; then
    ! docker_is_podman || die "$PODMAN_MSG"
    # 같은 데이터 위치면 지난번에 이 옵션으로 설치한 Docker 다 — Docker 시작에서 멈춰(fapolicyd 등) 고친 뒤 같은 명령으로 다시 돌릴 때
    if [ -n "$DOCKER_DATA_ROOT" ] && ! docker info >/dev/null 2>&1; then
      die "Docker 데몬에 접속할 수 없습니다 — systemctl status docker·journalctl -u docker 로 원인을 고친 뒤 같은 명령으로 다시 (docs/AIRGAP.md §12)"
    fi
    if ! docker_root_matches "$DOCKER_DATA_ROOT"; then
      CUR_ROOT=$(docker_root_dir)
      die "Docker 가 이미 설치되어 있습니다(데이터 위치 ${CUR_ROOT:-알 수 없음}) — --docker-data-root 는 묶음에서 새로 설치할 때만 씁니다(지금 Docker 의 데이터 위치는 바꾸지 않습니다). 옵션을 빼고 다시 실행하세요"
    fi
    echo "  (--install-docker: Docker 가 이미 있어 설치를 건너뜁니다)"
  else
    step "0. Docker 설치 — 반입 묶음의 정적 바이너리 (docs/AIRGAP.md §4)"
    [ "linux/${HOST_ARCH}" = "$PLATFORM" ] || die "$CPU_MISMATCH"
    [ "$(id -u)" = 0 ] || die "Docker 설치는 root 로 실행하세요 (sudo)"
    DOCKER_MSG=$(docker_offline_install "$BUNDLE/docker-installers" "$DOCKER_DATA_ROOT") || die "$DOCKER_MSG"
    echo "  Docker $(docker_engine_version), Compose $(compose_version) — systemd 서비스 docker (재부팅해도 자동 시작)"
    [ -z "$DOCKER_DATA_ROOT" ] || echo "  Docker 데이터(이미지·컨테이너): $DOCKER_DATA_ROOT"
  fi
elif [ -n "$DOCKER_DATA_ROOT" ]; then
  die "--docker-data-root 는 --install-docker 와 함께 씁니다(묶음에서 Docker 를 새로 설치할 때)"
fi

# ------------------------------------------------------------------ 1. 사전 점검
step "1. 사전 점검 (버전 ${VERSION}, ${PLATFORM})"
command -v docker >/dev/null || die "docker 가 없습니다 — 묶음의 Docker 를 쓰려면 --install-docker 를 붙이세요 (docs/AIRGAP.md §4). 먼저 점검만: ./deploy/airgap/preflight.sh"
! docker_is_podman || die "$PODMAN_MSG"
docker compose version >/dev/null 2>&1 || die "docker compose 플러그인이 없습니다 — docs/AIRGAP.md §4"
docker info >/dev/null 2>&1 || die "Docker 데몬에 접속할 수 없습니다 (sudo 로 실행했는지, systemctl status docker 확인)"
# compose 파일의 env_file.required 는 Compose 2.24 부터 — 그 전 버전은 기동 직전에 알기 어려운 파싱 오류로 멈췄다
COMPOSE_V=$(compose_version)
version_ge "$COMPOSE_V" "$COMPOSE_MIN" \
  || die "Docker Compose ${COMPOSE_V:-?} — ${COMPOSE_MIN} 이상이 필요합니다. 묶음의 Compose 로 바꾸려면: install -m 755 docker-installers/docker-compose-*-linux-$(docker_arch) /usr/local/lib/docker/cli-plugins/docker-compose"
[ "linux/${HOST_ARCH}" = "$PLATFORM" ] || die "$CPU_MISMATCH"
if [ "$UPGRADE" = 1 ]; then
  [ -f "$TARGET/.env" ] || die "업그레이드할 설치가 없습니다: $TARGET/.env — 설치할 때 --target 을 줬으면 같은 --target 을 주세요"
else
  [ ! -f "$TARGET/.env" ] || die "이미 설치되어 있습니다: $TARGET — 새 버전이면 --upgrade 를 붙이세요"
  [ -n "$PUBLIC_URL" ] || AUTO_URL=1
  PUBLIC_URL=$(public_url "$PUBLIC_URL" "${PORT:-8080}")
fi
stop_on_config_links
if [ -n "$TLS_CERT$TLS_KEY$TLS_CA" ]; then
  for f in "$TLS_CERT" "$TLS_KEY" "$TLS_CA"; do
    [ -n "$f" ] && [ -f "$f" ] || die "--tls-cert·--tls-key·--tls-ca 는 셋 다 있는 파일이어야 합니다 (사내 PKI)"
  done
  [ ${#TLS_NAMES[@]} -eq 0 ] || die "--tls-name 은 자체 CA 용입니다. 사내 PKI 인증서와 함께 쓸 수 없습니다"
fi
if [ "$UPGRADE" = 0 ]; then
  case "$PUBLIC_URL" in
    https://*)
      if [ ${#TLS_NAMES[@]} -eq 0 ] && [ -z "$TLS_CERT" ]; then
        # https 주소의 호스트로 자체 CA 인증서를 만든다. IP 면 에이전트가 확인할 DNS 이름이 따로 있어야 한다(ADR-036)
        URL_HOST=$(printf '%s' "$PUBLIC_URL" | sed -E 's#^https://(\[[^]]+\]|[^:/]+).*#\1#' | tr -d '[]')
        if printf '%s' "$URL_HOST" | grep -Eq '^[0-9.]+$|:'; then TLS_NAMES=(logmon.internal); TLS_IPS+=("$URL_HOST")
        else TLS_NAMES=("$URL_HOST"); fi
      fi ;;
    *) { [ ${#TLS_NAMES[@]} -eq 0 ] && [ ${#TLS_IPS[@]} -eq 0 ] && [ -z "$TLS_CERT" ]; } \
         || die "TLS 로 설치하려면 --public-url 을 https://… 로 주세요" ;;
  esac
fi
echo "  Docker $(docker version --format '{{.Server.Version}}'), $(docker compose version --short 2>/dev/null || docker compose version)"
# DB 데이터 폴더(--pgdata, §7.6) — 판단만 먼저 한다: 안 되는 경우면 파일을 쓰기 전에 멈춘다(중간에 멈추면 .env 만 남아 다시 설치가 막힌다).
# 볼륨 이름은 compose 가 정한 그대로 (compose 파일의 name: log-monitor → log-monitor_pgdata). 묶음 폴더에는 .env 가 없어 이미지 이름을 직접 준다
# (묶음의 compose 파일은 그 값이 없으면 멈춘다 — make-bundle.sh)
. "$BUNDLE/deploy/airgap/pgdata.sh"
PGDATA_VOLUME=$( (cd "$BUNDLE" && WLM_API_IMAGE="$API_IMAGE" docker compose -f docker-compose.yml config 2>/dev/null) | pgdata_name_from_config || true)
PGDATA_VOLUME=${PGDATA_VOLUME:-log-monitor_pgdata}
PGDATA_REC=""
[ "$UPGRADE" = 0 ] || PGDATA_REC=$(env_get WLM_PGDATA_DIR)
PGDATA_PLAN=$(pgdata_decide "$([ "$UPGRADE" = 1 ] && echo upgrade || echo new)" "$PGDATA_VOLUME" "$PGDATA_DIR" "$PGDATA_REC")
case "$PGDATA_PLAN" in error\ *) die "${PGDATA_PLAN#error }" ;; esac
[ "$PGDATA_PLAN" = none ] || echo "  DB 데이터: ${PGDATA_PLAN#* } (볼륨 ${PGDATA_VOLUME})"


# ------------------------------------------------------------------ 3. 이미지
step "3. 컨테이너 이미지 불러오기"
gunzip -c "$BUNDLE/images/images.tar.gz" | docker load
cat "$BUNDLE/images/IMAGES.txt"

# ------------------------------------------------------------------ 4. 프로그램 파일
compose() {
  local profile=()
  [ "$SYSLOG" = 1 ] && profile=(--profile syslog)
  (cd "$TARGET" && docker compose -f docker-compose.yml "${profile[@]}" "$@")
}

if [ "$UPGRADE" = 1 ]; then
  step "4. 업그레이드 전 DB 백업"
  # 덤프를 쓰는 동안에도 다른 계정이 열 수 없게 처음부터 소유자 전용으로 만든다 (나중에 chmod 하면 그 사이에 열린다)
  mkdir -p "$TARGET/backups"
  chmod 700 "$TARGET/backups"
  BACKUP="$TARGET/backups/before-${VERSION}-$(date +%Y%m%d-%H%M%S).dump"
  if compose ps --status running --services 2>/dev/null | grep -qx db; then
    # 권한을 나눈 DB 는 관리자(<앱>_dba)만 전부 읽는다. 관리자가 한 일은 조회까지 로그에 남기므로(harden.sh) 덤프의 표 읽기만 뺀다.
    # 권한(GRANT)은 담지 않는다 — 앱이 뜰 때 스스로 다시 주고, 어느 버전으로 되돌리든 그 버전의 계정에 맞게 된다
    # shellcheck disable=SC2016
    (umask 077 && compose exec -T db sh -c 'u=${POSTGRES_USER}_dba
        if psql -X -U "$u" -d "$POSTGRES_DB" -c "" >/dev/null 2>&1; then export PGOPTIONS="-c log_statement=ddl"; else u=$POSTGRES_USER; fi
        exec pg_dump -U "$u" -Fc --no-privileges "$POSTGRES_DB"' > "$BACKUP") \
      || die "DB 백업 실패 — 업그레이드를 멈춥니다 (디스크 공간 확인: $TARGET/backups)"
    # 해시를 옆에 둔다 — 되돌릴 때 backup.sh restore 가 해시가 맞는 파일만 쓴다
    (umask 077 && cd "$TARGET/backups" && sha256sum "$(basename "$BACKUP")" > "$(basename "$BACKUP").sha256")
    echo "  $(du -h "$BACKUP" | cut -f1)  $BACKUP"
  else
    echo "  db 가 꺼져 있어 백업을 건너뜁니다 (볼륨은 그대로 남습니다)"
  fi
  echo "  이전 이미지: $(env_get WLM_API_IMAGE) (되돌리기는 이전 버전 묶음으로: docs/AIRGAP.md §10)"
fi

step "5. 프로그램 파일 → ${TARGET}"
mkdir -p "$TARGET"
if [ "$BUNDLE" != "$(cd "$TARGET" && pwd)" ]; then
  # 설정(config/)·.env·보관 파일·백업은 덮어쓰지 않는다. 이미지 파일은 이미 불러왔으므로 복사하지 않는다.
  (cd "$BUNDLE" && tar -cf - --exclude=./images --exclude=./config --exclude=./.env --exclude=./archive \
     --exclude=./backups --exclude=./tls --exclude=./tls-ca --exclude=./SHA256SUMS .) | (cd "$TARGET" && tar -xf -)
fi
# 컨테이너(api uid 10001 등)가 마운트해 읽는 코드·화면·스크립트를 root 소유·모두 읽기로 (files.sh — 일반 계정이 엄격한 umask 로 풀었을 때)
normalize_program_files "$BUNDLE" "$TARGET" \
  || echo "  [확인 필요] 프로그램 파일의 소유자·권한을 맞추지 못했습니다 — root(sudo)로 다시 실행하세요. 그대로면 api 가 코드를 읽지 못할 수 있습니다"
mkdir -p "$TARGET/config" "$TARGET/archive" "$TARGET/backups" "$TARGET/replica"
# 수집 로그 원본(archive/)·DB 백업은 소유자만 (replica/ = 외부 저장소 복제의 기본 위치, B-17)
restrict_data_dirs "$TARGET" \
  || echo "  [확인 필요] 보관 파일·백업 폴더를 소유자만 열게 바꾸지 못했습니다: sudo chmod 700 $TARGET/archive $TARGET/backups $TARGET/replica"

# ------------------------------------------------------------------ 6. .env
step "6. 설정 파일 (.env)"
if [ "$UPGRADE" = 0 ]; then
  (umask 077 && cp "$TARGET/.env.example" "$TARGET/.env")   # 비밀값을 적기 전부터 소유자만 읽게
  INGEST_KEY=$(rand_hex 24)
  db_passwords_new || die "무작위 비밀번호를 만들지 못했습니다 (openssl 또는 /dev/urandom 확인)"   # 앱 계정과 백업 계정 (D-01, D-06)
  PW_OLD_APP=$PW_NEW_APP PW_PENDING=0   # 새 DB 는 이 값으로 만들어진다 — 되돌릴 예전 값이 없다
  env_set WLM_INGEST_API_KEYS "$INGEST_KEY"
  env_set WLM_COLLECTOR_API_KEY "$INGEST_KEY"
  env_set WLM_SECRET_KEY "$(rand_hex 32)"
  env_set WLM_PUBLIC_URL "$PUBLIC_URL"
  env_set WLM_API_DOCS false
  echo "  비밀번호·수집 API 키·암호화 키를 무작위로 만들었습니다 → $TARGET/.env (권한 600)"
  echo "  ※ .env 는 DB 백업과 따로 안전하게 보관하세요 (WLM_SECRET_KEY 를 잃으면 화면에서 넣은 비밀값을 다시 입력해야 함)"
fi
env_set WLM_API_IMAGE "$API_IMAGE"
[ -z "$PORT" ] || env_set WLM_PORT "$PORT"
[ -z "$INGEST_PORT" ] || env_set WLM_INGEST_PORT "$INGEST_PORT"
chmod 600 "$TARGET/.env"
# 비었거나(compose 가 공개된 기본값을 씀) 저장소에 공개된 예시 값이면 이름만 알린다. 업그레이드가 대신 바꾸지는 않는다 — 수집 키는
# 에이전트·수신기도 함께 바꿔야 하고, 암호화 키를 바꾸면 화면에서 넣은 비밀값을 다시 넣어야 한다. DB 비밀번호는 8단계가 바꾼다
LEFT=$({
  for k in WLM_INGEST_API_KEYS WLM_COLLECTOR_API_KEY WLM_SECRET_KEY; do
    case ",$(env_get "$k" | tr -d "\"'\r")," in ,,|*,dev-ingest-key,*|*,change-me*) echo "$k" ;; esac
  done
  grep -E '^[A-Z_]+=change-me' "$TARGET/.env" | cut -d= -f1 | grep -vx POSTGRES_PASSWORD
} | sort -u | tr '\n' ' ' || true)
if [ -n "$LEFT" ]; then
  echo "  [확인 필요] 비었거나 저장소에 공개된 예시 값입니다: ${LEFT}"
  echo "    누구나 아는 값이라 로그 위조·저장한 비밀값 풀기에 쓰일 수 있습니다. .env 만 고치면 접속이 끊기는 값이 있습니다 — 바꾸는 순서: docs/AIRGAP.md §12 '예시 비밀값 바꾸기'"
fi
# 컨테이너 메모리 상한(ADR-027)은 업그레이드 때 .env 에 없다 → 기본 상한(db 1536m)과 옛 DB 설정(shared_buffers 1GB)이
# 겹치면 부하 때 DB 가 메모리 부족으로 종료될 수 있어, 서버 메모리에 맞는 값을 알려 준다
if [ "$UPGRADE" = 1 ] && ! grep -q '^WLM_DB_MEM_LIMIT=' "$TARGET/.env"; then
  MEM_MB=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
  echo "  [확인 필요] 메모리 상한이 새로 생겼습니다 (docs/PERFORMANCE.md §4). 서버 메모리 ${MEM_MB}MB 기준으로 .env 를 맞추세요:"
  if [ "${MEM_MB:-0}" -ge 6000 ]; then
    echo "    8GB: WLM_PG_SHARED_BUFFERS=1GB WLM_PG_SHM_SIZE=1g WLM_DB_MEM_LIMIT=3g WLM_API_MEM_LIMIT=1g"
  else
    echo "    4GB: WLM_PG_SHARED_BUFFERS=512MB WLM_PG_EFFECTIVE_CACHE_SIZE=1536MB WLM_PG_WORK_MEM=16MB"
    echo "         WLM_PG_MAINTENANCE_WORK_MEM=128MB WLM_PG_PARALLEL_WORKERS=2 WLM_DB_MEM_LIMIT=1536m WLM_API_MEM_LIMIT=768m"
  fi
fi

# ------------------------------------------------------------------ 6.5 TLS 인증서
if [ ${#TLS_NAMES[@]} -gt 0 ] || [ ${#TLS_IPS[@]} -gt 0 ] || [ -n "$TLS_CERT" ]; then
  step "6.5 TLS 인증서 (docs/AIRGAP.md §7.5)"
  # tls/ 는 api(uid 10001)만 읽는다(api 에는 읽기 전용 마운트). 이미지의 wlm 그룹 번호는 정해져 있지 않아 소유자로 준다.
  # tls-ca/(CA 개인키)는 root 만 — api 에는 마운트하지 않는다
  mkdir -p "$TARGET/tls" "$TARGET/tls-ca"
  chmod 750 "$TARGET/tls"
  chmod 700 "$TARGET/tls-ca"
  [ "$(id -u)" != 0 ] || chown 10001:0 "$TARGET/tls"
  if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
    selinux_label "$TARGET/tls" "$TARGET/tls-ca"
  fi
  if [ -n "$TLS_CERT" ]; then
    install -m 644 "$TLS_CERT" "$TARGET/tls/server.crt"
    install -m 600 "$TLS_KEY" "$TARGET/tls/server.key"
    install -m 644 "$TLS_CA" "$TARGET/tls/ca.crt"
    [ "$(id -u)" != 0 ] || chown 10001:0 "$TARGET/tls/server.key"
    echo "  사내 PKI 인증서를 복사했습니다 → $TARGET/tls/"
  else
    ARGS=()
    for n in ${TLS_NAMES[@]+"${TLS_NAMES[@]}"}; do ARGS+=(--name "$n"); done
    for ip in ${TLS_IPS[@]+"${TLS_IPS[@]}"}; do ARGS+=(--ip "$ip"); done
    # CA 가 이미 있으면 새로 만들지 않는다 — 새 CA 는 모든 에이전트 재배포를 뜻한다 (갱신은 지금 이름을 유지하고 더한다)
    if [ -f "$TARGET/tls-ca/ca.key" ]; then
      CMD=(tls-renew --dir /out)
    elif [ -f "$TARGET/tls/ca.crt" ]; then
      # 안내대로 CA 개인키를 오프라인으로 옮긴 설치 — 여기서 새 CA 를 만들면 배포된 모든 에이전트가 끊긴다
      die "배포된 CA($TARGET/tls/ca.crt)가 있는데 CA 개인키($TARGET/tls-ca/ca.key)가 없습니다. 오프라인으로 옮겨 둔 tls-ca/ 를 되돌려 놓고 다시 실행하세요. 새 CA 로 바꾸려면(전체 에이전트 재배포) tls/ 를 비운 뒤 실행합니다 (docs/AIRGAP.md §7.5)"
    elif [ ${#TLS_NAMES[@]} -eq 0 ]; then
      die "--tls-ip 만으로는 인증서를 만들 수 없습니다 — 에이전트가 확인할 DNS 이름을 --tls-name 으로 함께 주세요 (DNS 에 없는 이름이어도 됨)"
    else
      CMD=(tls-init --out /out)
    fi
    docker run --rm --network none --user 0 -v "$TARGET/tls:/out" -v "$TARGET/tls-ca:/ca" \
      --entrypoint python "$API_IMAGE" -m app.cli "${CMD[@]}" --ca-dir /ca ${ARGS[@]+"${ARGS[@]}"} \
      || die "인증서를 만들지 못했습니다 (위 오류 참고)"
  fi
  # api 와 같은 계정(uid 10001)으로 실제 핸드셰이크까지 해 본다 — 키를 못 읽거나 짝이 아니거나 에이전트가 믿지 않을
  # 인증서면 여기서 멈춘다(켠 뒤에 api 가 재시작을 되풀이하지 않게). 공개 주소 점검은 .env 의 값으로
  docker run --rm --network none -v "$TARGET/tls:/app/tls:ro" -e WLM_PUBLIC_URL="$(env_get WLM_PUBLIC_URL)" \
    --entrypoint python "$API_IMAGE" -m app.cli tls-status \
    || die "인증서에 문제가 있습니다 (위 [오류] 참고, docs/AIRGAP.md §7.5)"
  if [ "$UPGRADE" = 0 ]; then
    # 새 설치에는 평문 에이전트가 없다 → 처음부터 TLS 만
    env_set WLM_TLS on
    env_set WLM_INGEST_PLAIN off
  elif [ "$(env_get WLM_TLS)" != on ]; then
    echo "  인증서만 준비했습니다. 켜기·에이전트 전환 순서: docs/AIRGAP.md §7.5 (WLM_TLS=on, WLM_PUBLIC_URL=https://…, up -d api)"
  fi
fi

# ------------------------------------------------------------------ 6.7 DB 데이터 폴더 (--pgdata)
if [ "$PGDATA_PLAN" != none ]; then
  PGDATA_ACTION=${PGDATA_PLAN%% *}
  PGDATA_DIR=${PGDATA_PLAN#* }
  step "6.7 DB 데이터 폴더 → ${PGDATA_DIR} (docs/AIRGAP.md §7.6)"
  case "$PGDATA_ACTION" in
    create)
      pgdata_create "$PGDATA_VOLUME" "$PGDATA_DIR" || die "DB 볼륨을 만들지 못했습니다: $PGDATA_VOLUME → $PGDATA_DIR"
      echo "  볼륨 $PGDATA_VOLUME → $PGDATA_DIR  새로 만듦 (PostgreSQL 이 처음 뜰 때 이 폴더를 채웁니다)" ;;
    relink)
      pgdata_create "$PGDATA_VOLUME" "$PGDATA_DIR" || die "DB 볼륨을 다시 잇지 못했습니다: $PGDATA_VOLUME → $PGDATA_DIR"
      echo "  볼륨 $PGDATA_VOLUME → $PGDATA_DIR  다시 이음 (docker compose down -v 로 볼륨이 지워져 있었음 — 데이터는 폴더에 그대로)" ;;
    reuse)
      echo "  볼륨 $PGDATA_VOLUME → $PGDATA_DIR  이미 연결됨 — 그대로 씁니다" ;;
  esac
  if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
    selinux_label "$PGDATA_DIR"
  fi
  env_set WLM_PGDATA_DIR "$PGDATA_DIR"   # 업그레이드 때 이 폴더를 지키는 기록 (compose 는 쓰지 않는다)
  echo "  기동 때 compose 의 경고 'volume \"$PGDATA_VOLUME\" already exists but was not created by Docker Compose' 한 줄은 정상입니다"
  echo "  ※ docker compose down -v 로 볼륨을 지웠다면, 올리기 전에 이 스크립트를 --upgrade 로 다시 돌려 잇습니다(그냥 up 하면 빈 DB 가 생깁니다)"
fi

# ------------------------------------------------------------------ 7. 새 기본 설정·권한
step "7. 새 기본 설정·폴더 권한"
# --upgrade 에 --syslog 를 빠뜨려도 떠 있던 수신기는(다시 뜨기를 되풀이하는 것도) 8단계에서 새 버전으로 — 말없이 옛 이미지·설정으로 계속 돌았다.
# 운영자가 멈춰 둔 것은 켜지 않는다
COLLECTOR_ID=$(cd "$TARGET" && docker compose -f docker-compose.yml --profile syslog ps -q --status running --status restarting collector 2>/dev/null || true)
if [ "$SYSLOG" = 0 ] && [ -n "$COLLECTOR_ID" ]; then
  SYSLOG=1
  echo "  syslog 수신기가 떠 있어 함께 올립니다 (--syslog)"
fi
# 여기부터 api·backup 을 멈춘다(처음 설치면 멈출 것이 없다): config/ 는 api 가 쓰는 폴더라 도는 동안 복사하면 그사이 심은 링크를 따라갈 수 있고,
# 8단계의 DB 권한 나누기는 다른 연결이 없어야 한다. 수신기는 DB 에 붙지 않는다 — 두어 그동안의 syslog 를 모으게 한다
RESUME=$UPGRADE
compose stop api backup || echo "  [확인 필요] api·backup 을 멈추지 못했습니다 — 계속합니다"
stop_on_config_links " (api 는 멈춰 있습니다)"
# 새 기본 설정: 없는 파일은 복사, 이미 있는데 내용이 다르면 *.new 로 옆에 둔다 (운영에서 고친 내용 보호).
# 고친 적 없는 대시보드(지난 버전의 기본 그대로)는 새것으로 바꾼다
NEWS=(); RENEWED=()
while IFS= read -r -d '' src; do
  rel=${src#"$BUNDLE/config/"}
  dst="$TARGET/config/$rel"
  mkdir -p "$(dirname "$dst")"
  if [ ! -e "$dst" ]; then
    cp "$src" "$dst"
  elif ! same_content "$src" "$dst"; then
    rm -rf -- "$dst.new"
    if is_old_default "$dst" "$rel" "$BUNDLE/deploy/airgap/dashboard-defaults.sha256"; then
      cp "$src" "$dst"
      RENEWED+=("config/$rel")
    else
      cp "$src" "$dst.new"
      NEWS+=("config/$rel.new")
    fi
  fi
done < <(find "$BUNDLE/config" -type f ! -path '*/oracle/*' -print0)
[ ${#RENEWED[@]} -eq 0 ] || printf '  새 버전으로 바꾼 대시보드 (고친 적이 없는 것):\n%s\n' "$(printf '    %s\n' "${RENEWED[@]}")"
[ ${#NEWS[@]} -eq 0 ] || printf '  새 기본값과 다른 설정 (직접 비교·반영 후 *.new 삭제):\n%s\n' "$(printf '    %s\n' "${NEWS[@]}")"
if [ "$(id -u)" = 0 ]; then
  # 컨테이너 사용자(uid 10001)가 화면 저장·보관 파일 기록. 끝의 / : 폴더 자체가 다른 디스크로 가는 링크여도 그 안을 맞춘다.
  # -H 는 쓰지 않는다 — api 가 그 안에 심은 링크가 가리키는 호스트 파일의 소유자까지 바꾼다
  chown -R 10001:10001 "$TARGET/config/" "$TARGET/archive/"
  if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
    # backups/ 는 backup 서비스가 쓰고, deploy/backup/backup.sh 는 그 서비스가 읽는다
    selinux_label "$TARGET/config/" "$TARGET/archive/" "$TARGET/collector" "$TARGET/backups" "$TARGET/replica" "$TARGET/deploy/backup"
    [ ! -d "$TARGET/tls" ] || selinux_label "$TARGET/tls"
    echo "  SELinux: 컨테이너가 읽고 쓸 수 있게 레이블 지정"
  fi
  echo "  config/, archive/ → uid 10001"
else
  echo "  [확인 필요] root 가 아니라 권한을 바꾸지 못했습니다: sudo chown -R 10001:10001 $TARGET/config/ $TARGET/archive/"
fi

# ------------------------------------------------------------------ 8. 기동
step "8. 기동"
AGAIN="install.sh --upgrade"
[ "$SYSLOG" = 0 ] || AGAIN="$AGAIN --syslog"
# 프로필 없이 = 수신기는 빼고 — 먼저 다시 만들면 api 가 멈춘 동안 모은 syslog 를 보낼 곳 없이 버린다. api 가 받을 수 있게 된 뒤에 올린다
up() { (cd "$TARGET" && docker compose -f docker-compose.yml up -d --no-build --pull never "$@"); }
# 순서(ADR-086): DB → 열기 → api(마이그레이션) → 잠그기 → backup → 수신기.
# DB 비밀번호는 업그레이드할 때마다 새로 만든다. 사용기간(WLM_DB_PASSWORD_DAYS)이 여기서 다시 시작하고(D-03), 예시 값이 남아 있던 서버도 바뀐다(D-01).
# 사람이 쓰는 비밀번호가 아니라(api·backup 만) 바뀌어도 할 일이 없다
[ "$UPGRADE" = 0 ] || db_passwords_new || die "무작위 비밀번호를 만들지 못했습니다 (openssl 또는 /dev/urandom 확인)"
PW_PENDING=1   # .env 와 DB 의 비밀번호가 다를 수 있는 동안 — 여기서 끊기거나 멈추면 on_exit 이 맞춘다
db_up || die "DB 가 준비되지 않았습니다 (위 로그) — 복구 중(recovery)이면 끝나기를 기다리고, 오류면 고친 뒤 $AGAIN 로 다시 실행하세요 (api 는 멈춰 있습니다)"
# 앱 계정에서 관리자 권한을 떼고, 접속 규칙과 비밀번호를 맞춘다. 감사 표를 고치는 마이그레이션이 있을 수 있어 감사 표는 아직 열어 둔다.
# 여러 번 돌려도 되고, 실패하면 바꾸던 것을 되돌린다 → 알리고 계속
OPENED=0
if db_harden open; then
  OPENED=1 PW_PENDING=0
  [ "$UPGRADE" = 0 ] || echo "  DB 비밀번호를 새로 만들어 $TARGET/.env 에 넣었습니다. 따로 보관하는 .env 사본이 있으면 바꿔 두세요"
else
  db_passwords_settle
  echo "  [확인 필요] DB 계정 권한을 나누지 못했습니다(위 이유). 설치는 예전 권한으로 계속합니다."
  echo "    원인을 고친 뒤 $AGAIN 로 다시 실행하면 이어서 합니다 (docs/AIRGAP.md §12 'DB 계정 권한')"
fi
up api || die "api 를 띄우지 못했습니다 (위 오류 참고) — 고친 뒤 $AGAIN 로 다시 실행하세요"
[ "$RESUME" = 0 ] || RESUME=2
# 마이그레이션을 적용하는 중인가 — migrate() 가 적용하는 동안 쥐는 DB 잠금(server/app/db.py _MIGRATION_LOCK_ID = 727001, 프로세스가 죽으면 풀림)으로 본다.
# 로그 글('마이그레이션 적용' 뒤에 기동 줄이 없음)로 보면 실패해 다시 뜨기를 되풀이하는 것도 '적용 중'으로 보여 30분 동안 '다시 띄우지 말고
# 기다리라'고 했다(검토에서 재현). 그사이 api 가 다시 떴으면(재시작 횟수가 늘면) 실패한 것이라 기다리지 않는다
API_ID=$(compose ps -q api 2>/dev/null || true)
RESTARTS0=$(restarts "$API_ID")
migrating() {
  [ "$(restarts "$API_ID")" = "$RESTARTS0" ] || return 1
  compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA' 2>/dev/null <<'SQL' | grep -q 1
SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = 727001 AND objsubid = 1 AND granted;
SQL
}
printf '  상태 확인 '
LIMIT=60; MIGRATING=0   # 2초마다 — 기본 2분
for i in $(seq 1 900); do
  # TLS 면 화면 포트가 https 만 받는다 — 설정을 읽는 상태 확인 모듈로 (Dockerfile HEALTHCHECK 와 같다)
  if compose exec -T api python -m app.healthcheck >/dev/null 2>&1; then
    OK=1; break
  fi
  # 마이그레이션이 기존 행을 채우는 동안은(감사로그 체인 022, 알림 개체 046 — 행 수에 비례) 끝난 뒤 1분까지, 최대 30분 기다린다.
  # 2분에 멈추면 운영자가 컨테이너를 다시 띄우고, 그러면 그 트랜잭션이 되돌려져 처음부터 다시 한다
  if [ "$i" -ge 30 ] && migrating; then
    LIMIT=$((i + 30))
    if [ "$MIGRATING" = 0 ] && [ "$i" -ge 60 ]; then
      MIGRATING=1; echo; printf '  마이그레이션 적용 중 — 기존 행을 채우고 있습니다(최대 30분 기다림, 컨테이너를 다시 띄우지 마세요) '
    fi
  fi
  [ "$i" -lt "$LIMIT" ] || break
  printf '.'; sleep 2
done
echo
if [ "${OK:-0}" != 1 ]; then
  up backup >/dev/null 2>&1 || true   # 백업은 api 없이도 돈다
  migrating && die "30분 안에 마이그레이션이 끝나지 않았습니다 — 컨테이너를 다시 띄우지 말고 기다리세요: (cd $TARGET && docker compose -f docker-compose.yml logs -f api). 화면이 열리면 $AGAIN 로 다시 실행하세요 (DB 잠그기가 남았습니다)"
  die "기동하지 않았습니다 — (cd $TARGET && docker compose -f docker-compose.yml logs api). 고친 뒤 $AGAIN 로 다시 실행하세요 (DB 잠그기가 남았습니다)"
fi
# 마이그레이션이 끝났다 → 감사 표와 DB 의 주인을 관리자로(D-17). backup 보다 먼저: 덤프가 도는 동안에는 표의 주인을 바꿀 수 없다
if [ "$OPENED" = 1 ] && ! db_harden; then
  echo "  [확인 필요] DB 를 잠그지 못했습니다(위 이유). 로그 수집과 화면은 그대로 됩니다. 다시 잠그기:"
  echo "    cd $TARGET && sudo docker compose -f docker-compose.yml exec -T db sh -s < deploy/db/harden.sh"
fi
up --remove-orphans || die "backup 을 띄우지 못했습니다 (위 오류 참고) — 고친 뒤 $AGAIN 로 다시 실행하세요"
RESUME=0
if [ "$SYSLOG" = 1 ]; then
  compose up -d --no-build --pull never --no-deps collector \
    || echo "  [확인 필요] syslog 수신기를 띄우지 못했습니다(위 오류 — 514 포트를 다른 프로그램이 쓰는지) — 고친 뒤: (cd $TARGET && docker compose -f docker-compose.yml --profile syslog up -d)"
  # 정의가 그대로라 다시 만들지 않았으면 도는 수신기는 옛 collector.yaml 을 본다(파일 하나를 마운트 — 5단계가 새 파일로 바꿔 끼움) → 다시 시작.
  # backup.sh 도 같지만 backup 은 7단계에서 멈췄다 다시 떴다
  if [ -n "$COLLECTOR_ID" ] && [ "$(compose ps -q collector 2>/dev/null)" = "$COLLECTOR_ID" ]; then compose restart collector; fi
fi
compose ps

step "9. DB 설정 점검 (주요정보통신기반시설 DBMS 항목, docs/DB-SECURITY.md)"
db_check summary || echo "  [확인 필요] 취약으로 나온 항목은 docs/DB-SECURITY.md 를 보고 고치세요"

step "완료 — 버전 ${VERSION}"
PORT=$(env_get WLM_PORT); PORT=${PORT:-8080}
IPORT=$(env_get WLM_INGEST_PORT); IPORT=${IPORT:-6976}
echo "  웹 화면: $(env_get WLM_PUBLIC_URL)  (포트 ${PORT}, 사용자·관리자 PC 에서만 접근하도록 제한 권장 — firewalld·ufw 로는 막히지 않습니다, AIRGAP §7.4)"
LOGINS=$(compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM users WHERE last_login_at IS NOT NULL"' 2>/dev/null < /dev/null || true)
URL_NOTE=""
case "$(env_get WLM_PUBLIC_URL)" in
  # 쓰고 있는 서버(누가 로그인한 적이 있는)의 업그레이드에는 말하지 않는다. 처음 설치가 끊겨 --upgrade 로 이어서 한 경우에는 말한다
  http://localhost:*) if [ "$UPGRADE" = 0 ] || [ "$LOGINS" = 0 ]; then
    URL_NOTE="[확인 필요] 접속 주소가 localhost 로 적혀 있습니다 — 다른 PC 에서는 http://<서버 IP>:${PORT}. 알림 메일의 링크가 열리도록 접속하는 주소로 고치세요:"; fi ;;
  *) [ "$AUTO_URL" != 1 ] || URL_NOTE="이 서버의 IP 로 적었습니다(알림 메일의 링크·에이전트 설치 묶음에 쓰임). 다른 주소로 접속하면:" ;;
esac
if [ -n "$URL_NOTE" ]; then
  echo "    $URL_NOTE"
  echo "    $TARGET/.env 의 WLM_PUBLIC_URL 을 고친 뒤: cd $TARGET && sudo docker compose -f docker-compose.yml up -d --no-build --pull never"
fi
[ -z "$(env_get WLM_PGDATA_DIR)" ] || echo "  DB 데이터: $(env_get WLM_PGDATA_DIR)  (볼륨 ${PGDATA_VOLUME} — 디스크 용량을 이 폴더 기준으로 보세요)"
# Docker 가 망마다 스스로 고른 사설 대역. 같은 대역을 쓰는 PC 로 가는 응답은 서버 밖으로 나가지 못하는데, 그 PC 만 안 되므로 원인을 찾기 어렵다 → 적어 둔다
NETS=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' log-monitor_default log-monitor_db 2>/dev/null | tr '\n' ' ' || true)
[ -z "$NETS" ] || echo "  Docker 내부 대역: ${NETS}— PC·장비가 이 대역을 쓰면 서버와 통신하지 못합니다 (AIRGAP §12 'Docker 내부 대역')"
if [ "$(env_get WLM_TLS)" = on ]; then
  TPORT=$(env_get WLM_INGEST_TLS_PORT); TPORT=${TPORT:-6977}
  echo "  에이전트 수집 포트: ${TPORT}/tcp TLS  (모든 PC·서버 → 이 서버)"
  if [ "$(env_get WLM_INGEST_PLAIN)" = off ]; then echo "  평문 수집 ${IPORT}: 닫힘"
  else echo "  평문 수집 ${IPORT}: 열림 (전환용 — 수집 PC 화면에서 평문 PC 0대를 확인한 뒤 WLM_INGEST_PLAIN=off, AIRGAP §7.5)"; fi
  STATUS=$(compose exec -T api python -m app.cli tls-status 2>&1 || true)
  printf '%s\n' "$STATUS" | sed 's/^/  /'
  DAYS=$(printf '%s' "$STATUS" | sed -n 's/.*(D-\([0-9-]*\)).*/\1/p' | head -1)
  if [ -n "$DAYS" ] && [ "$DAYS" -le 60 ]; then
    echo "  [확인 필요] 서버 인증서가 ${DAYS}일 뒤 만료됩니다 — tls-renew (docs/AIRGAP.md §7.5)"
  fi
  if [ -f "$TARGET/tls-ca/ca.key" ]; then
    echo "  브라우저 신뢰: $TARGET/tls/ca.crt 를 GPO(신뢰할 수 있는 루트 인증 기관)로 배포하세요"
    echo "  CA 개인키 $TARGET/tls-ca/ 는 오프라인 매체로 옮겨 따로 보관하세요 (2년마다 인증서 갱신에 필요)"
  fi
else
  echo "  에이전트 수집 포트: ${IPORT}/tcp  (모든 PC·서버 → 이 서버)"
  if [ "$UPGRADE" = 1 ]; then echo "  [확인 필요] 평문(HTTP) 운영 중입니다 — HTTPS·에이전트 TLS 켜기: docs/AIRGAP.md §7.5"
  else echo "  화면·수집 통신은 암호화하지 않습니다(HTTP) — 나중에 켜려면: docs/AIRGAP.md §7.5"; fi
fi
# 처음 설치가 .env 를 만든 뒤 끊겨 --upgrade 로 이어서 한 경우도 — 아직 아무도 로그인하지 않았다
if [ "$UPGRADE" = 0 ] || [ "$LOGINS" = 0 ]; then
  echo "  첫 로그인: 아이디 admin, 임시 비밀번호는 아래 한 줄 (첫 로그인 때 변경)"
  compose logs api 2>/dev/null | grep -m1 -o '임시 비밀번호 [^ ]*' | sed 's/^/    /' \
    || echo "    (로그에서 찾지 못함) docker compose -f docker-compose.yml exec api python -m app.cli reset-password admin"
  echo "  에이전트 배포: 화면 '수집 PC > 에이전트 설치' 에서 설정이 채워진 설치 묶음(zip)을 내려받아 PC 에 배포"
  echo "                 (Fluent Bit 설치 파일 포함: $(ls "$TARGET/agent-installers" 2>/dev/null | grep -v -e README -e sha256 | tr '\n' ' '))"
fi
echo "  다음: docs/AIRGAP.md 5단계(에이전트 배포)·6단계(설치 확인)"
