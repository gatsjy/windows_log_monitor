#!/usr/bin/env bash
# 폐쇄망 서버 사전 점검 — 설치 전에 돌려 무엇이 모자라는지 한 번에 본다. 아무것도 바꾸지 않는다. docs/AIRGAP.md §7.1
#
#   sudo ./deploy/airgap/preflight.sh [install.sh 와 같은 옵션: --target DIR --pgdata DIR --port N --ingest-port N --syslog
#                                      --docker-data-root DIR --public-url URL --upgrade]
#
# 결과: 항목마다 [통과]·[확인](되지만 보면 좋음)·[실패](이대로는 설치·운영이 안 됨), 끝에 요약. [실패]가 있으면 종료 코드 1.
# install.sh 의 판단(pgdata.sh·files.sh)·Docker 오프라인 설치(docker-offline.sh)와 같은 함수를 쓴다.
set -u

BUNDLE=$(cd "$(dirname "$0")/../.." && pwd)
TARGET=/opt/log-monitor
PGDATA_DIR=""
DATA_ROOT=""
PORT=""
INGEST_PORT=""
SYSLOG=0
UPGRADE=0
PUBLIC_URL=""
TLS_OPT=0
while [ $# -gt 0 ]; do
  case "$1" in   # 값을 받는 옵션이 끝에 값 없이 오면 shift 2 가 실패해 같은 자리를 끝없이 돈다
    --target|--pgdata|--docker-data-root|--port|--ingest-port|--public-url|--tls-name|--tls-ip|--tls-cert|--tls-key|--tls-ca)
      [ $# -ge 2 ] || { echo "$1 에 값이 필요합니다" >&2; exit 2; } ;;
  esac
  case "$1" in
    --target) TARGET=$2; shift 2 ;;
    --pgdata) PGDATA_DIR=$2; shift 2 ;;
    --docker-data-root) DATA_ROOT=$2; shift 2 ;;
    --port) PORT=$2; shift 2 ;;
    --ingest-port) INGEST_PORT=$2; shift 2 ;;
    --syslog) SYSLOG=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --public-url) PUBLIC_URL=$2; shift 2 ;;
    --install-docker|--tls-name|--tls-ip|--tls-cert|--tls-key|--tls-ca)   # install.sh 옵션 — 점검과 무관
      case "$1" in --install-docker) shift ;; *) TLS_OPT=1; shift 2 ;; esac ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "알 수 없는 옵션: $1 (--help 참고)" >&2; exit 2 ;;
  esac
done

# shellcheck source=pgdata.sh
. "$BUNDLE/deploy/airgap/pgdata.sh"
# shellcheck source=docker-offline.sh
. "$BUNDLE/deploy/airgap/docker-offline.sh"
# shellcheck source=files.sh
. "$BUNDLE/deploy/airgap/files.sh"

FAIL=0; WARN=0
ok() { printf '  [통과] %s\n' "$*"; }
warn() { printf '  [확인] %s\n' "$*"; WARN=$((WARN + 1)); }
bad() { printf '  [실패] %s\n' "$*"; FAIL=$((FAIL + 1)); }
section() { printf '\n== %s\n' "$*"; }
gib() { awk -v k="$1" 'BEGIN {printf "%.1fGB", k / 1048576}'; }
# 아직 없는 경로는 있는 조상에서 잰다(설치하면 그 파일 시스템에 생긴다)
existing() { local p=$1; while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done; printf '%s' "$p"; }
free_kb() { df -Pk "$(existing "$1")" 2>/dev/null | awk 'NR == 2 {print $4}'; }
mount_of() { df -Pk "$(existing "$1")" 2>/dev/null | awk 'NR == 2 {print $6}'; }

printf 'Log Monitor 설치 사전 점검 — %s\n' "$(date '+%Y-%m-%d %H:%M')"
[ "$(id -u)" = 0 ] || warn "root 가 아닙니다 — 일부 항목(포트를 쓰는 프로그램, Docker)을 정확히 보지 못합니다. sudo 로 다시 돌리세요"

section "서버"
OS=$( (. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-$NAME}") || uname -s)
case "$(. /etc/os-release 2>/dev/null; printf '%s %s' "${ID:-}" "${VERSION_ID:-}")" in
  rhel\ 8*|rhel\ 9*|rocky\ 8*|rocky\ 9*|almalinux\ 8*|almalinux\ 9*|ol\ 8*|ol\ 9*|ubuntu\ 22.04|ubuntu\ 24.04) ok "OS: $OS" ;;
  *) warn "OS: $OS — 시험한 배포판(RHEL·Rocky·Alma·Oracle 8/9, Ubuntu 22.04/24.04)이 아닙니다. 동작은 할 수 있으나 §4 의 Docker 설치 방법을 확인하세요" ;;
esac
ARCH=$(docker_arch)
if [ -f "$BUNDLE/VERSION" ]; then
  WANT=$(sed -n 's/^platform=linux\///p' "$BUNDLE/VERSION")
  case "$ARCH:$WANT" in x86_64:amd64|aarch64:arm64) ok "CPU: $ARCH (묶음 $WANT 와 같음)" ;;
    *) bad "CPU: $ARCH 인데 묶음은 $WANT — make-bundle.sh --platform 을 서버에 맞게 다시" ;; esac
else
  warn "CPU: $ARCH (묶음 폴더가 아니라 묶음과 비교하지 못함)"
fi
if [ -d /run/systemd/system ]; then ok "systemd"; else bad "systemd 가 아닙니다 — Docker 서비스 등록·재부팅 후 자동 기동이 안 됩니다"; fi
CORES=$(nproc 2>/dev/null || echo 0)
MEM_KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
if [ "$CORES" -lt 2 ]; then bad "CPU ${CORES}코어 — 2코어 이상 필요(권장 4)"
elif [ "$CORES" -lt 4 ]; then warn "CPU ${CORES}코어 — PC 50대 기준 4코어 권장"
else ok "CPU ${CORES}코어"; fi
if [ "$MEM_KB" -lt 3500000 ]; then bad "메모리 $(gib "$MEM_KB") — 기본 설정(4GB 서버 기준)의 컨테이너 상한보다 작습니다"
elif [ "$MEM_KB" -lt 7500000 ]; then warn "메모리 $(gib "$MEM_KB") — PC 200대 이상이면 8GB 이상(.env 의 WLM_PG_* 를 올림, PERFORMANCE.md §4)"
else ok "메모리 $(gib "$MEM_KB") (8GB 이상이면 .env 의 WLM_PG_*·*_MEM_LIMIT 를 올리세요 — PERFORMANCE.md §4)"; fi
KREL=$(uname -r)
if version_ge "${KREL%%-*}" 3.10; then ok "커널 $KREL"; else bad "커널 $KREL — Docker 는 3.10 이상"; fi
if grep -qw overlay /proc/filesystems 2>/dev/null || modinfo overlay >/dev/null 2>&1; then ok "overlay 파일 시스템 (Docker 저장 드라이버)"
else warn "overlay 모듈이 보이지 않습니다 — Docker 가 느린 vfs 로 동작할 수 있습니다 (modprobe overlay)"; fi
if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then ok "시간 동기화 (NTP)"
else warn "시간 동기화가 확인되지 않습니다 — 사내 NTP(chronyd)에 맞추세요. 로그 시각·인증서·감사 증적이 어긋납니다 (ISMS 2.9.6)"; fi

section "Docker"
if command -v docker >/dev/null 2>&1; then
  if docker_is_podman; then
    bad "$PODMAN_MSG"
    DROOT=${DATA_ROOT:-/var/lib/docker}
  elif docker info >/dev/null 2>&1; then
    DV=$(docker_engine_version)
    if version_ge "$DV" "$DOCKER_MIN"; then ok "Docker Engine $DV"; else bad "Docker Engine $DV — $DOCKER_MIN 이상 필요"; fi
    CV=$(compose_version)
    if [ -z "$CV" ]; then bad "docker compose 플러그인이 없습니다 — AIRGAP.md §4"
    elif version_ge "$CV" "$COMPOSE_MIN"; then ok "Docker Compose $CV"
    else bad "Docker Compose $CV — $COMPOSE_MIN 이상 필요(그 전 버전은 compose 파일의 env_file.required 를 읽지 못함). 묶음의 Compose 로 바꾸거나 OS 패키지를 올리세요"; fi
    DROOT=$(docker_root_dir)
    if [ -n "$DATA_ROOT" ]; then   # install.sh 0단계와 같은 판단 — 같은 위치면 이 옵션으로 묶음에서 설치한 Docker
      if docker_root_matches "$DATA_ROOT"; then ok "Docker 데이터 위치 $DROOT (--docker-data-root 와 같음 — 설치를 건너뜀)"
      else bad "--docker-data-root 는 Docker 를 묶음에서 새로 설치할 때만 씁니다 — Docker 가 이미 있어 install.sh 가 멈춥니다. 옵션을 빼세요 (지금 Docker 데이터 위치: $DROOT)"; fi
    fi
    # 저장 드라이버 — overlay2 를 쓸 수 없는 파일 시스템(xfs ftype=0·NFS)이면 Docker 가 vfs 로 떠 이미지마다 통째로 복사한다
    DRIVER=$(docker info -f '{{.Driver}}' 2>/dev/null)
    [ "$DRIVER" != vfs ] || warn "Docker 저장 드라이버가 vfs 입니다 — 느리고 디스크를 많이 씁니다. Docker 데이터($DROOT)를 xfs(ftype=1)·ext4 로컬 디스크에"
  else
    bad "docker 명령은 있는데 데몬에 접속할 수 없습니다 — systemctl status docker (sudo 로 돌렸는지도)"
    DROOT=/var/lib/docker
  fi
else
  DROOT=${DATA_ROOT:-/var/lib/docker}
  # install.sh --install-docker 가 설치 직전에 보는 것과 같은 점검(파일·해시·data-root·이전 설치 흔적·파일 시스템·systemd·iptables)
  if MSG=$(docker_offline_precheck "$BUNDLE/docker-installers" "$DATA_ROOT"); then
    warn "Docker 가 없습니다 — 묶음의 Docker($(basename "$(docker_bundle_tgz "$BUNDLE/docker-installers" "$ARCH")" .tgz))로 설치할 수 있습니다: install.sh 에 --install-docker (§4 방법 0)"
  else
    bad "Docker 가 없고 묶음의 Docker 로도 설치할 수 없습니다 — $MSG"
  fi
fi
for c in tar gzip sha256sum openssl awk sed; do
  command -v "$c" >/dev/null 2>&1 && continue
  if [ "$c" = openssl ]; then warn "openssl 이 없습니다 — 무작위 비밀값은 /dev/urandom 으로 만들지만, TLS 자체 CA 는 컨테이너 안에서 만듭니다"
  else bad "$c 명령이 없습니다"; fi
done

section "디스크"
IMG_NEED=$((5 * 1048576))   # 이미지 불러오기·풀기 약 2GB + 여유
show_disk() {  # 이름 경로 최소KB 권장KB 설명
  local what=$1 path=$2 min=$3 rec=$4 note=$5 free mnt
  free=$(free_kb "$path"); mnt=$(mount_of "$path")
  if [ -z "$free" ]; then warn "$what ($path): 남은 공간을 재지 못했습니다"; return; fi
  if [ "$free" -lt "$min" ]; then bad "$what $path → $mnt 남은 공간 $(gib "$free") — $(gib "$min") 이상 필요. $note"
  elif [ "$free" -lt "$rec" ]; then warn "$what $path → $mnt 남은 공간 $(gib "$free") — $(gib "$rec") 이상 권장. $note"
  else ok "$what $path → $mnt 남은 공간 $(gib "$free")"; fi
}
DB_DIR=$PGDATA_DIR   # 업그레이드면 설치·옮기기 때 기록한 폴더도 — 아니면 다른 디스크에 있는 DB 몫까지 Docker 디스크에서 요구해 [실패]가 난다
[ -n "$DB_DIR" ] || [ "$UPGRADE" != 1 ] || [ ! -r "$TARGET/.env" ] || DB_DIR=$(sed -n 's/^WLM_PGDATA_DIR=\([^ #]*\).*/\1/p' "$TARGET/.env" | tail -1)
if [ -n "$DB_DIR" ]; then
  show_disk "Docker 데이터(이미지)" "$DROOT" "$IMG_NEED" $((20 * 1048576)) "이미지·컨테이너 로그"
  show_disk "DB 데이터 (--pgdata)" "$DB_DIR" $((10 * 1048576)) $((100 * 1048576)) "PC 50대 기준 100GB (PERFORMANCE.md §5)"
else
  show_disk "Docker 데이터(이미지 + DB)" "$DROOT" $((10 * 1048576)) $((100 * 1048576)) "DB 를 다른 디스크에 두려면 --pgdata (§7.6)"
fi
show_disk "설치 폴더(보관 파일·백업)" "$TARGET" $((5 * 1048576)) $((50 * 1048576)) "archive/(압축 보관)·backups/(매일 백업 14개)"
if [ -n "$PGDATA_DIR" ]; then
  if [ "$(mount_of "$PGDATA_DIR")" = "$(mount_of "$DROOT")" ]; then
    warn "DB 데이터($PGDATA_DIR)가 Docker 데이터와 같은 파일 시스템($(mount_of "$DROOT"))입니다 — 다른 디스크에 두려던 것이면 경로를 확인하세요"
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    VOL=$( (cd "$BUNDLE" && WLM_API_IMAGE=x docker compose -f docker-compose.yml config 2>/dev/null) | pgdata_name_from_config)
    REC=""; [ ! -f "$TARGET/.env" ] || REC=$(sed -n 's/^WLM_PGDATA_DIR=\([^ #]*\).*/\1/p' "$TARGET/.env" | tail -1)
    PLAN=$(pgdata_decide "$([ "$UPGRADE" = 1 ] && echo upgrade || echo new)" "${VOL:-log-monitor_pgdata}" "$PGDATA_DIR" "$REC")
    case "$PLAN" in error\ *) bad "--pgdata: ${PLAN#error }" ;; *) ok "--pgdata: ${PLAN%% *} ${PLAN#* }" ;; esac
  elif pgdata_has_entries "$PGDATA_DIR"; then
    bad "--pgdata $PGDATA_DIR 가 비어 있지 않습니다 — 새 설치는 빈 하위 폴더가 필요합니다"
  fi
fi
# 파일 시스템 — 네트워크 파일 시스템의 Docker 데이터는 위의 설치 점검(docker_offline_precheck)이 [실패]로 본다.
# xfs 는 ftype=1 이어야 overlay2 를 쓴다(아니면 Docker 가 vfs 로 떠 이미지마다 통째로 복사). DB 를 네트워크 파일 시스템에 두면 장애·성능 위험이 크다
if ! command -v docker >/dev/null 2>&1 && [ "$(path_fstype "$DROOT")" = xfs ] && command -v xfs_info >/dev/null 2>&1 \
   && xfs_info "$(mount_of "$DROOT")" 2>/dev/null | grep -q 'ftype=0'; then
  warn "Docker 데이터 $DROOT 의 xfs 가 ftype=0 입니다 — overlay2 를 쓸 수 없어 Docker 가 느린 vfs 로 동작합니다. ftype=1 로 만든 파일 시스템에"
fi
if [ -n "$PGDATA_DIR" ]; then
  FST=$(path_fstype "$PGDATA_DIR")
  ! is_netfs "$FST" || warn "DB 데이터 $PGDATA_DIR 가 네트워크 파일 시스템($FST)입니다 — PostgreSQL 데이터는 로컬 디스크를 권장합니다(장애·성능)"
fi

# 에이전트가 붙는 수집 포트 — 업그레이드는 install.sh 가 주소·포트 옵션을 쓰지 않으므로 설치된 .env 대로 본다
# (평문으로 쓰는 서버에 TLS 포트 6977 을 열라고 안내했다 — 리허설에서 발견)
AUTO_URL=""; [ -n "$PUBLIC_URL" ] || AUTO_URL=" (이 서버의 IP — 다른 주소로 접속하면 --public-url)"
PUBLIC_URL=$(public_url "$PUBLIC_URL" "${PORT:-8080}")
tls=0; case "$PUBLIC_URL" in https://*) tls=1 ;; esac
TLS_PORT=6977
if [ "$UPGRADE" = 1 ] && [ -r "$TARGET/.env" ]; then
  env_val() { tr -d '\r' < "$TARGET/.env" | sed -n "s/^$1=\([^ #]*\).*/\1/p" | tail -1; }
  tls=0; [ "$(env_val WLM_TLS)" != on ] || tls=1
  PORT=$(env_val WLM_PORT); INGEST_PORT=$(env_val WLM_INGEST_PORT)
  TLS_PORT=$(env_val WLM_INGEST_TLS_PORT); TLS_PORT=${TLS_PORT:-6977}
fi
if [ "$tls" = 1 ]; then COLLECT_PORT=$TLS_PORT; COLLECT_KIND=TLS; else COLLECT_PORT=${INGEST_PORT:-6976}; COLLECT_KIND=평문; fi

section "포트 (이 서버에서 이미 쓰는지)"
if command -v ss >/dev/null 2>&1; then
  WPORT=${PORT:-8080}
  # 이름에 공백이 있어 배열로 (글자열로 두면 '웹 화면'이 두 항목으로 쪼개졌다 — 리허설에서 발견)
  CHECK=("tcp:$WPORT:웹 화면")
  CHECK+=("tcp:$COLLECT_PORT:에이전트 수집($COLLECT_KIND)")
  [ "$SYSLOG" = 0 ] || CHECK+=("udp:514:syslog" "tcp:514:syslog" "tcp:1514:syslog(RFC5424)")
  for item in "${CHECK[@]}"; do
    proto=${item%%:*}; rest=${item#*:}; port=${rest%%:*}; what=${rest#*:}
    if [ "$proto" = tcp ]; then line=$(ss -ltnpH "sport = :$port" 2>/dev/null); else line=$(ss -lunpH "sport = :$port" 2>/dev/null); fi
    if [ -z "$line" ]; then ok "$port/$proto ($what) 비어 있음"
    elif printf '%s' "$line" | grep -q 'docker-proxy\|dockerd'; then
      if [ -f "$TARGET/.env" ]; then ok "$port/$proto ($what) 이 설치가 쓰는 중"; else warn "$port/$proto ($what) 를 다른 컨테이너가 쓰고 있습니다 — install.sh 의 --port·--ingest-port 로 바꾸세요"; fi
    else bad "$port/$proto ($what) 를 이미 다른 프로그램이 씁니다: $(printf '%s' "$line" | grep -o 'users:(("[^"]*"' | head -1 | sed 's/users:(("//') — 그 프로그램을 멈추거나 --port 등으로 바꾸세요"; fi
  done
else
  warn "ss 명령이 없어 포트를 보지 못했습니다 (iproute 패키지)"
fi

section "보안 설정"
if command -v getenforce >/dev/null 2>&1; then
  SE=$(getenforce 2>/dev/null)
  case "$SE" in
    Enforcing) ok "SELinux Enforcing — install.sh 가 폴더 레이블을 붙입니다(container-selinux 가 없으면 붙이지 못한다고 알리고 계속)" ;;
    *) ok "SELinux $SE" ;;
  esac
fi
# fapolicyd(보안 강화 서버)는 RPM 으로 설치하지 않은 실행 파일을 막는다 — 정적 바이너리인 묶음의 Docker 가 걸린다
if systemctl is-active --quiet fapolicyd 2>/dev/null; then
  if command -v docker >/dev/null 2>&1; then ok "fapolicyd 켜짐 (Docker 는 이미 설치됨)"
  else warn "fapolicyd 켜짐 — 묶음의 Docker(--install-docker)는 RPM 이 아니라 막힙니다. install.sh 가 'docker 서비스를 시작하지 못했습니다'로 멈추면 AIRGAP.md §12 'fapolicyd' 의 명령으로 신뢰 목록에 넣고 같은 명령으로 다시"; fi
fi
# Docker 는 게시한 포트를 방화벽의 입력(INPUT) 규칙보다 먼저 컨테이너로 돌린다 — '관리 대역만'을 firewalld·ufw 에 적으면 막은 줄로만 안다
docker_ports_note() { warn "$1 규칙은 Docker 가 게시한 포트(웹 ${PORT:-8080}·수집·syslog)를 막지 못합니다 — 출발지 대역 제한은 DOCKER-USER 규칙이나 네트워크 방화벽으로 (AIRGAP.md §7.4)"; }
if systemctl is-active --quiet firewalld 2>/dev/null; then
  docker_ports_note firewalld
  need="${PORT:-8080}/tcp $COLLECT_PORT/tcp"
  [ "$SYSLOG" = 0 ] || need="$need 514/udp 514/tcp 1514/tcp"
  have=$(firewall-cmd --list-ports 2>/dev/null)
  miss=""; for p in $need; do case " $have " in *" $p "*) ;; *) miss="$miss $p" ;; esac; done
  if [ -z "$miss" ]; then ok "firewalld: 필요한 포트가 열려 있음 ($need)"
  else warn "firewalld 에 열리지 않은 포트:$miss (AIRGAP.md §7.4): $(for p in $miss; do printf 'firewall-cmd --permanent --add-port=%s; ' "$p"; done)firewall-cmd --reload"; fi
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  docker_ports_note ufw
  warn "ufw 사용 중 — 필요한 포트(웹 ${PORT:-8080}/tcp, 수집 $COLLECT_PORT/tcp 등)를 허용했는지 확인하세요 (AIRGAP.md §7.4)"
else
  ok "OS 방화벽(firewalld·ufw) 꺼짐 — 네트워크 방화벽 정책은 따로 확인 (AIRGAP.md §2)"
fi

section "설치 상태"
if [ -f "$TARGET/.env" ]; then
  if [ "$UPGRADE" = 1 ]; then ok "기존 설치 $TARGET → --upgrade"; else warn "이미 설치되어 있습니다: $TARGET — 새 버전이면 --upgrade"; fi
else
  if [ "$UPGRADE" = 1 ]; then bad "업그레이드할 설치가 없습니다: $TARGET/.env — 설치할 때 --target 을 줬으면 같은 --target 을 주세요"; else
    ok "새 설치 위치 $TARGET"
    case "${AUTO_URL:+auto}$PUBLIC_URL" in
      autohttp://localhost:*) warn "서버의 IP 를 찾지 못해 접속 주소를 $PUBLIC_URL 로 적습니다 — 알림 메일의 링크가 열리도록 --public-url <서버 IP>:${PORT:-8080}" ;;
      *) ok "접속 주소 $PUBLIC_URL$AUTO_URL" ;;
    esac
    [ "$TLS_OPT" = 0 ] || [ "$tls" = 1 ] || bad "TLS 로 설치하려면 --public-url 을 https://… 로 주세요"   # install.sh 도 멈춘다
  fi
fi
LINKS=$(config_links "$TARGET")   # install.sh 가 멈추는 경우
[ -z "$LINKS" ] || bad "config/ 에 심볼릭 링크 등 일반 파일이 아닌 것이 있어 install.sh 가 멈춥니다 — 실제 파일로 바꾸거나 지우세요: $(printf '%s' "$LINKS" | tr '\n' ' ')"

printf '\n요약: 실패 %d · 확인 %d\n' "$FAIL" "$WARN"
if [ "$FAIL" -gt 0 ]; then echo "  [실패] 를 먼저 고친 뒤 설치하세요."; exit 1; fi
echo "  설치해도 됩니다. [확인] 은 운영 전에 보세요."
