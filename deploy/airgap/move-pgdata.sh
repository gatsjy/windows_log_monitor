#!/usr/bin/env bash
# 이미 설치한 서버의 DB 데이터를 다른 디스크의 폴더로 옮긴다 (docs/AIRGAP.md §7.6). 버전은 그대로 — 올리는 것은 install.sh --upgrade 로 따로.
#   sudo bash move-pgdata.sh --check --to /data/pgdata                        점검만 (아무것도 바꾸지 않음)
#   sudo bash move-pgdata.sh --to /data/pgdata [--target /appl/log-monitor]   옮기기 (--target 을 비우면 떠 있는 컨테이너에서 찾음)
#   --same-disk   지금 DB 와 같은 디스크(파일 시스템)로 옮길 때만 — 없으면 새 디스크가 마운트되지 않은 것으로 보고 멈춘다
#
# 하는 일: 점검 → DB 백업(backups/) → api·backup·db 멈춤 → <폴더>.copying 에 복사하고 해시로 견줌 → 새 위치로 연결 → 기동.
# - 견준 것이 같을 때만 바꾼다. 그 전에 실패하거나 끊기면(Ctrl+C·ssh) 예전 위치 그대로 다시 띄우고, 새 위치에서 DB 가 뜨지 않으면 예전 위치로 되돌린다.
# - 옛 데이터는 지우지 않고 이름만 바꿔 둔다(<옛 폴더>.old-<시각> — 끝에 지우는 명령을 알려 준다). 같은 자리로 되돌릴 때도 --to 만 바꿔 다시 실행하면 된다.
# - 다시 실행해도 된다 — 서버가 꺼져 중간에 멈춘 것은 이어서 한다. <새 폴더>.moved-from 은 옮기는 동안만 두는 기록(옛 데이터가 어디 있나).
# - syslog 수신기는 멈추지 않는다: 그동안 받은 것을 모았다가 api 가 다시 뜨면 보낸다.
# 이 파일 하나만 서버에 가져가도 된다 — 나머지(pgdata.sh)는 설치 폴더의 것을 쓴다(0.9.0 이후 설치에 있음). 시험: tools/ci/test_airgap_move.sh
set -euo pipefail

TARGET=""; DEST=""; SAME_DISK=0; CHECK=0
while [ $# -gt 0 ]; do
  case "$1" in
    --to) DEST=${2:-}; shift 2 || shift ;;
    --target) TARGET=${2:-}; shift 2 || shift ;;
    --same-disk) SAME_DISK=1; shift ;;
    --check) CHECK=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "알 수 없는 옵션: $1 (--help 참고)" >&2; exit 2 ;;
  esac
done

STAGE=check   # check(바꾼 것 없음) → stopped(컨테이너를 멈춤, 데이터는 예전 위치) → switched(새 위치)
step() { printf '\n==> %s\n' "$*"; }
DIED=0; MOVED=0
die() { DIED=1; printf '\n[중단] %s\n' "$*" >&2; exit 1; }
gib() { awk -v k="$1" 'BEGIN {printf "%.1fGB", k / 1048576}'; }
existing() { local p=$1; while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done; printf '%s' "$p"; }
free_kb() { df -Pk "$(existing "$1")" | awk 'NR == 2 {print $4}'; }
mount_of() { df -Pk "$(existing "$1")" | awk 'NR == 2 {print $6}'; }
fstype_of() { stat -f -c %T "$(existing "$1")" 2>/dev/null || true; }
APART=""   # 되돌리는 중에는 'setsid -w' — docker 는 부모가 무시한 Ctrl+C 도 스스로 받아 멈춘다. 다시 띄우다 말면 서비스가 꺼진 채 남는다
apart() { ! command -v setsid >/dev/null 2>&1 || APART="setsid -w"; }
compose() { $APART docker compose --project-directory "$TARGET" -f "$TARGET/docker-compose.yml" "$@" < /dev/null; }
env_get() { sed -n "s/^$1=\([^ #]*\).*/\1/p" "$TARGET/.env" | tail -1; }
env_set() {   # 값이 비면 그 줄을 지운다
  if [ -z "$2" ]; then sed -i "/^$1=/d" "$TARGET/.env"
  elif grep -q "^$1=" "$TARGET/.env"; then sed -i "s|^$1=.*|$1=$2|" "$TARGET/.env"
  else
    [ -z "$(tail -c 1 "$TARGET/.env")" ] || echo >> "$TARGET/.env"   # 마지막 줄에 줄바꿈이 없으면 그 값에 이어 붙는다
    printf '%s=%s\n' "$1" "$2" >> "$TARGET/.env"
  fi
}

# ------------------------------------------------------------------ 1. 점검
step "1. 점검"
[ -n "$DEST" ] || die "옮길 폴더가 필요합니다 (예: --to /data/pgdata)"
[ "$(id -u)" = 0 ] || die "root 로 실행하세요 (sudo)"
docker info >/dev/null 2>&1 || die "Docker 데몬에 접속할 수 없습니다 (systemctl status docker 확인)"
if [ -z "$TARGET" ]; then
  for c in api db backup collector; do
    TARGET=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "log-monitor-$c-1" 2>/dev/null) && [ -n "$TARGET" ] && break
    TARGET=""
  done
  # 옮기다 서버가 꺼졌으면 컨테이너가 지워져 있다 — 늘 쓰는 자리 중 하나에만 있으면 그곳으로
  if [ -z "$TARGET" ]; then
    n=0
    for c in ${WLM_TARGET_GUESS:-/appl/log-monitor /opt/log-monitor}; do [ ! -f "$c/.env" ] || [ ! -f "$c/docker-compose.yml" ] || { TARGET=$c; n=$((n + 1)); }; done
    [ "$n" = 1 ] || TARGET=""
  fi
  [ -n "$TARGET" ] || die "설치 폴더를 찾지 못했습니다 — --target 으로 알려 주세요 (예: --target /appl/log-monitor)"
fi
[ -f "$TARGET/.env" ] && [ -f "$TARGET/docker-compose.yml" ] || die "설치 폴더가 아닙니다: $TARGET (.env·docker-compose.yml 없음) — --target 을 확인하세요"
[ -f "$TARGET/deploy/airgap/pgdata.sh" ] || die "$TARGET/deploy/airgap/pgdata.sh 가 없습니다 — 0.9.0 보다 옛 설치입니다. 먼저 새 버전으로 올린 뒤 옮기세요"
# shellcheck source=pgdata.sh
. "$TARGET/deploy/airgap/pgdata.sh"
# 두 창에서 함께 돌면 한쪽이 복사하는 동안 다른 쪽이 DB 를 띄운다
if command -v flock >/dev/null 2>&1; then exec 9< "$TARGET/docker-compose.yml"; flock -n 9 || die "다른 창에서 이미 옮기는 중입니다"; fi

case "$DEST" in /*) ;; *) die "--to 는 절대 경로여야 합니다: $DEST" ;; esac
case "$DEST" in *[!A-Za-z0-9._/-]*) die "--to 경로에는 영문·숫자·. _ - / 만 쓸 수 있습니다: $DEST" ;; esac
DEST=$(pgdata_canon "$DEST")
[ "$DEST" != / ] || die "--to 로 / 를 쓸 수 없습니다 — 예: /data/pgdata"
[ ! -e "$DEST" ] || [ -d "$DEST" ] || die "--to 가 폴더가 아닙니다: $DEST"
WORK="$DEST.copying"   # 복사가 끝나 견주기 전에는 $DEST 를 만들지 않는다 — $DEST 가 있으면 다 옮긴 것이다
FROM="$DEST.moved-from"   # 'bind <폴더>' 또는 'volume <이름>' — 이번에 옮긴 옛 데이터. 예전에 옮기고 남은 볼륨과 헷갈리지 않게
STAMP=$(date +%Y%m%d%H%M%S)

VOL=$(compose config 2>/dev/null | pgdata_name_from_config || true)
VOL=${VOL:-log-monitor_pgdata}
REC=$(env_get WLM_PGDATA_DIR)
[ -z "$REC" ] || REC=$(pgdata_canon "$REC")
DEV=""; SRC=""
if pgdata_volume_exists "$VOL"; then
  DEV=$(pgdata_bind_device "$VOL")
  if [ -n "$DEV" ]; then SRC=$DEV
  else
    # 컨테이너가 멈춘 bind·NFS 볼륨의 Mountpoint 는 빈 폴더다 — 옵션 없는 볼륨(Docker 기본 위치)에만 쓴다
    [ -z "$(docker volume inspect -f '{{if .Options}}{{index .Options "device"}}{{end}}' "$VOL")" ] || die "DB 볼륨 $VOL 가 폴더 연결(bind)이 아닙니다 — 이 스크립트로 옮길 수 없습니다 (docker volume inspect $VOL)"
    SRC=$(docker volume inspect -f '{{.Mountpoint}}' "$VOL")
  fi
fi
in_use() { [ -n "$(docker ps -q --filter "volume=$VOL")" ]; }
same_control() {   # DB 는 뜨고 멈출 때마다 이 파일을 고친다 — 같으면 복사한 뒤로 한 번도 뜨지 않은 것이다
  [ -f "$1/global/pg_control" ] && [ -f "$2/global/pg_control" ] \
    && [ "$(sha256sum < "$1/global/pg_control")" = "$(sha256sum < "$2/global/pg_control")" ]
}

same_cluster() {   # 같은 DB 의 복사본인가 — 이 파일의 앞 8바이트는 DB 를 처음 만들 때 정해지는 고유 번호다(새로 생긴 빈 DB 는 다르다)
  [ -f "$1/global/pg_control" ] && [ -f "$2/global/pg_control" ] \
    && [ "$(head -c 8 "$1/global/pg_control" | sha256sum)" = "$(head -c 8 "$2/global/pg_control" | sha256sum)" ]
}
read_from() {   # <기록 파일> → OLD_KIND·OLD_REF (없거나 모르는 모양이면 빈 값)
  OLD_KIND=""; OLD_REF=""
  [ -f "$1" ] || return 0
  read -r OLD_KIND OLD_REF < "$1" || true
  case "$OLD_KIND $OLD_REF" in "bind /"*|"volume ${VOL}_old_"*) ;; *) OLD_KIND=""; OLD_REF="" ;; esac
}
read_from "$FROM"
old_dir() { case "$OLD_KIND" in bind) printf '%s' "$OLD_REF" ;; volume) docker volume inspect -f '{{.Mountpoint}}' "$OLD_REF" 2>/dev/null || true ;; esac; }

src_is_original() {   # 볼륨($SRC)이 .env 기록($REC)과 다를 때: $REC 로 옮기다 만 서버이고 $SRC 가 옮기기 전의 그 자리인가
  [ ! -f "$REC/PG_VERSION" ] || same_cluster "$SRC" "$REC" || return 1
  read_from "$REC.moved-from"
  case "$OLD_KIND" in
    bind) [ "$OLD_REF" = "$SRC" ] ;;
    volume) [ -z "$DEV" ] && [ ! -f "$(old_dir)/PG_VERSION" ] ;;
    *) return 1 ;;
  esac
}

DONE_ALREADY=0; RESUMING=0
if [ -n "$DEV" ] && [ "$DEV" = "$DEST" ]; then
  [ -f "$DEST/PG_VERSION" ] || die "DB 볼륨은 $DEST 를 가리키는데 그 폴더에 데이터(PG_VERSION)가 없습니다 — 디스크가 마운트됐는지 확인하세요"
  DONE_ALREADY=1
elif [ -f "$DEST/PG_VERSION" ] && ! in_use \
     && { { [ "$REC" = "$DEST" ] && { [ -z "$SRC" ] || [ ! -f "$SRC/PG_VERSION" ]; }; } \
          || { { [ "$REC" = "$DEST" ] || [ -n "$OLD_KIND" ]; } && same_control "$SRC" "$DEST"; }; }; then
  RESUMING=1   # 견준 뒤 연결을 바꾸는 사이에 서버가 꺼졌다
elif [ -z "$SRC" ]; then
  die "DB 볼륨 $VOL 가 없습니다 — 이대로 올리면 빈 DB 가 생깁니다. 데이터가 ${REC:-다른 폴더} 에 있으면 묶음의 install.sh --upgrade --target $TARGET${REC:+ --pgdata $REC} 로 다시 이은 뒤 옮기세요"
fi
echo "  설치 폴더   $TARGET"
RUNNING=$(compose ps --status running --services 2>/dev/null || true)
for s in db api; do grep -qx "$s" <<<"$RUNNING" || echo "  [주의] $s 가 지금 꺼져 있습니다 — 점검을 통과한 뒤 --check 없이 실행하면 띄웁니다"; done
echo "  지금 DB     ${SRC:-(연결 끊김)}"
echo "  옮길 곳     $DEST"

if [ "$DONE_ALREADY$RESUMING" = 00 ]; then
  [ -f "$SRC/PG_VERSION" ] || die "$SRC 에 DB 데이터(PG_VERSION)가 없습니다 — 디스크가 마운트됐는지 확인하세요"
  case "$DEST/" in "$SRC"/*) die "지금 DB 폴더 안으로는 옮길 수 없습니다: $DEST" ;; esac
  case "$SRC/" in "$DEST"/*) die "지금 DB 폴더를 품은 폴더로는 옮길 수 없습니다: $DEST" ;; esac
  # install.sh 와 같은 판단: 기록과 볼륨이 다르면 볼륨 쪽이 새로 생긴 빈 DB 일 수 있다 — 그것을 옮기고 기록까지 바꾸면 진짜 데이터를 가리키는 것이 없어진다
  [ -z "$REC" ] || [ "$REC" = "$SRC" ] || src_is_original \
    || die "어느 쪽이 진짜 데이터인지 먼저 확인해야 합니다 — .env 기록은 $REC 인데 DB 볼륨은 $SRC 를 가리킵니다. 볼륨을 지운 채 올려 빈 DB 가 새로 생겼을 수 있습니다: docs/AIRGAP.md §12 (어느 쪽도 지우거나 이름을 바꾸지 마세요)"
  read_from "$FROM"
  ! pgdata_has_entries "$DEST" || die "$DEST 가 비어 있지 않습니다 — 덮지 않습니다. 마운트 지점 자체가 아니라 하위 폴더를 주고, 예전에 옮겼던 데이터면 이름을 바꾼 뒤 다시: mv $DEST $DEST.old"
  [ ! -d "$DEST" ] || [ "$(mount_of "$DEST")" != "$DEST" ] || die "$DEST 는 마운트 지점입니다 — 그 아래 폴더를 주세요 (예: $DEST/pgdata)"
  [ ! -L "$WORK" ] || die "$WORK 가 심볼릭 링크입니다 — 지운 뒤 다시"
  if [ "$SAME_DISK" = 0 ]; then
    [ "$(mount_of "$DEST")" != "$(mount_of "$SRC")" ] || die "$DEST 가 지금 DB 와 같은 디스크($(mount_of "$SRC"))입니다 — 새 디스크가 마운트됐는지 df -h 로 확인하세요. 같은 디스크가 맞으면 --same-disk"
    [ "$(mount_of "$DEST")" != / ] || die "$DEST 가 OS 디스크(/)에 있습니다 — 새 디스크가 마운트됐는지 df -h 로 확인하세요. OS 디스크가 맞으면 --same-disk"
  fi
  case "$(fstype_of "$DEST")" in nfs*|cifs|smb*|fuse*|ceph|v9fs) die "$DEST 는 네트워크 파일 시스템입니다 — DB 는 로컬 디스크(xfs·ext4)에 두세요" ;; esac
  SIZE=$(du -sk "$SRC" 2>/dev/null | cut -f1) || true   # 도는 DB 라 재는 사이 사라지는 파일이 있다(du 가 1 로 끝남)
  NEED=$((SIZE + 1048576))   # + 1GB
  FREE=$(free_kb "$DEST")
  [ ! -d "$WORK" ] || FREE=$((FREE + $(du -sk "$WORK" | cut -f1)))   # 지난번에 복사하다 꺼진 것 — 다시 복사하기 전에 지운다
  [ "$FREE" -ge "$NEED" ] || die "$DEST 의 디스크($(mount_of "$DEST")) 남은 공간 $(gib "$FREE") — $(gib "$NEED") 이상 필요합니다"
  echo "  DB 크기     $(gib "$SIZE"), 옮길 디스크 $(mount_of "$DEST") 남은 공간 $(gib "$FREE")"
  # 볼륨을 붙잡는 다른 컨테이너(손으로 띄운 것·멈춘 것)가 있으면 연결을 바꾸지 못한다 — 멈추기 전에 알린다
  # (compose run 으로 띄웠다 남은 것도 — compose ps 에는 나오지만 compose rm 이 지우지 않는다)
  OURS=$(compose ps -a -q 2>/dev/null || true)
  for id in $(docker ps -a -q --no-trunc --filter "volume=$VOL"); do
    { grep -q "^$id" <<<"$OURS" && [ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.oneoff"}}' "$id")" != True ]; } || die "DB 볼륨을 쓰는 다른 컨테이너가 있습니다: $(docker inspect -f '{{.Name}}' "$id" | sed 's#^/##') — 확인하고 지운 뒤 다시 (docker rm -f)"
  done
fi
if [ "$CHECK" = 1 ]; then
  if [ "$DONE_ALREADY" = 1 ]; then echo "  [통과] DB 는 이미 $DEST 에 있습니다"
  elif [ "$RESUMING" = 1 ]; then echo "  [통과] 지난번에 멈춘 곳부터 이어서 합니다 — --check 를 빼고 실행하세요"
  else echo "  [통과] 옮길 수 있습니다 — --check 를 빼고 실행하세요"; fi
  exit 0
fi

# ------------------------------------------------------------------ 띄우기·되돌리기
restarts() { docker inspect -f '{{.RestartCount}}' "$1" 2>/dev/null || echo 99999; }
start_db() {   # 준비될 때까지(복구가 길 수 있어 10분), 다시 뜨기를 되풀이하면 그만
  local id r0 i
  compose up -d --no-build --pull never db >/dev/null 2>&1 || { compose up -d --no-build --pull never db || true; return 1; }
  id=$(compose ps -a -q db); [ -n "$id" ] || return 1
  r0=$(restarts "$id")
  for i in $(seq 1 300); do
    [ "$i" != 15 ] || echo "  DB 가 준비되기를 기다립니다 (최대 10분)"
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null)" != healthy ] || return 0
    [ $(($(restarts "$id") - r0)) -lt 3 ] || return 1
    sleep 2
  done
  return 1
}
# DB 로그의 끝: 뜨기 시작할 때까지는 docker 로그, 그 뒤는 데이터 폴더의 log/ 에만 있다 (ADR-086). 0.9.5 까지의 서버에는 log/ 가 없다
db_logs() {
  local f
  compose logs --tail 15 db 2>&1 | sed 's/^/    /' || true
  f=$(ls -t -- "$1"/log/*.log 2>/dev/null | head -n 1) || true
  [ -z "$f" ] || tail -n 15 -- "$f" | sed 's/^/    /' || true
}
stop_all() {   # 볼륨을 놓게 컨테이너를 지운다 — 데이터는 볼륨에 있다. DB 가 다 쓰고 끝나게 2분까지 기다린다
  compose stop -t 120 api backup db >/dev/null 2>&1 && compose rm -f api backup db >/dev/null 2>&1
}
link_to() {   # DB 볼륨을 그 폴더로: 지우는 것은 연결 정보뿐이다(Docker 기본 위치의 데이터는 부르기 전에 옮겨 둔다)
  if pgdata_volume_exists "$VOL"; then docker volume rm "$VOL" >/dev/null || return 1; fi
  pgdata_create "$VOL" "$1"
}
on_exit() {
  local rc=$?
  trap '' HUP INT TERM
  exec >&8 2>&8   # 출력을 버리는 명령(compose … >/dev/null) 도중에 끊겼으면 여기서 쓰는 말도 버려진다
  apart
  # 새 위치로 이은 뒤 끊겼으면(ssh 등) 마저 띄운다 — 지운 컨테이너는 서버를 다시 켜도 뜨지 않는다. 볼륨이 확실히 새 위치일 때만(빈 DB 가 생기지 않게)
  if [ "$STAGE" = switched ] && [ "$DIED" = 0 ] && [ "$(pgdata_bind_device "$VOL")" = "$DEST" ]; then
    compose up -d --no-build --pull never >/dev/null 2>&1 || true
    printf '\n[중단] 새 위치(%s)로 옮긴 뒤 끊겼습니다 — 같은 명령으로 다시 실행해 끝까지 확인하세요\n' "$DEST" >&2 || true
    exit "$rc"
  fi
  [ "$STAGE" = stopped ] || return 0
  printf '\n[중단] 옮기지 못했습니다 — 예전 위치(%s) 그대로 다시 띄웁니다\n' "$SRC" >&2 || true
  [ "$MOVED" = 0 ] || mv -T -- "$DEST" "$WORK" || true
  rm -rf -- "$WORK" "$FROM" || true
  # 멈추는 도중에 끊겼으면 Docker 가 뒤에서 마저 멈춘다 — 다 멈춘 뒤에 띄워야 '이미 떠 있음'으로 넘어갔다가 꺼지지 않는다
  compose stop -t 120 api backup db >/dev/null 2>&1 || true
  if compose up -d --no-build --pull never >/dev/null 2>&1; then echo "  다시 띄웠습니다. 바뀐 것은 없습니다" >&2 || true
  else echo "  다시 띄우지 못했습니다 — (cd $TARGET && docker compose -f docker-compose.yml up -d --no-build --pull never)" >&2 || true; fi
  exit "$rc"
}
exec 8>&2
trap on_exit EXIT
trap '' PIPE   # '… | tee 기록' 에서 Ctrl+C 를 누르면 tee 가 먼저 끝난다 — 안내 한 줄 쓰다 죽어 다시 띄우지 못하면 안 된다
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ------------------------------------------------------------------ 2~4. 백업, 멈춤, 복사
if [ "$DONE_ALREADY$RESUMING" = 00 ]; then
  step "2. DB 백업"
  for s in db backup; do
    compose ps --status running --services 2>/dev/null | grep -qx "$s" && continue
    echo "  $s 가 꺼져 있어 띄웁니다"
    start_db || { db_logs "$SRC"; die "DB 가 뜨지 않습니다 (위 로그) — 먼저 고치세요"; }
    compose up -d --no-build --pull never backup >/dev/null 2>&1 || die "backup 컨테이너를 띄우지 못했습니다"
  done
  compose exec -T backup backup.sh backup || die "DB 백업에 실패했습니다 — 옮기지 않았습니다 (디스크 공간 확인: $TARGET/backups)"

  step "3. 멈춤 (화면이 열리지 않습니다. 에이전트 로그는 PC 에, syslog 는 수신기에 모입니다)"
  STAGE=stopped
  stop_all || die "컨테이너를 멈추지 못했습니다"
  [ -z "$(docker ps -a -q --filter "volume=$VOL")" ] || die "DB 볼륨을 아직 쓰는 컨테이너가 있습니다: $(docker ps -a --filter "volume=$VOL" --format '{{.Names}}' | tr '\n' ' ')"

  step "4. 복사하고 견주기 — DB 가 크면 오래 걸립니다"
  rm -rf -- "$WORK"
  mkdir -p -- "$WORK" && chmod 700 -- "$WORK" || die "$WORK 를 만들지 못했습니다"
  cp -a -- "$SRC/." "$WORK/" || die "복사에 실패했습니다"
  sync -f "$WORK" || die "새 디스크에 쓰지 못했습니다 — 디스크를 확인하세요 (dmesg)"
  # 견줄 때 메모리에 남은 것이 아니라 디스크에 쓰인 것을 읽게
  find "$WORK" -type f -exec sh -c 'for f; do dd if="$f" iflag=nocache count=0 status=none; done' _ {} + 2>/dev/null || true
  # 이름·종류·권한·소유자·링크(빈 폴더까지)와 파일마다의 내용 — diff 는 최소 설치 OS 에 없다
  digest() { (cd "$1" && { find . -printf '%p %y %m %U:%G %l\n' && find . -type f -exec sha256sum {} +; } | LC_ALL=C sort | sha256sum); }
  A=$(digest "$SRC") || die "예전 데이터를 읽지 못했습니다: $SRC"
  B=$(digest "$WORK") || die "복사한 데이터를 읽지 못했습니다: $WORK"
  [ "$A" = "$B" ] || die "복사한 내용이 다릅니다"
  echo "  같음: $(find "$WORK" -type f | wc -l)개 파일, $(du -sh "$WORK" | cut -f1)"
fi

# ------------------------------------------------------------------ 5. 연결 바꾸기
ROLLBACK=0   # 새 위치에서 뜨지 않으면 옛 데이터로 되돌려도 되나 — 복사한 뒤 새 위치에서 한 번도 뜨지 않았을 때만(그 뒤의 로그를 잃지 않게)
if [ "$DONE_ALREADY" = 0 ]; then
  step "5. 새 위치로 연결"
  trap '' HUP INT TERM   # 몇 초 — 도중에 끊기지 않게
  if [ -n "$DEV" ]; then OLD_KIND=bind; OLD_REF=$DEV
  elif [ -n "$SRC" ]; then
    [ "$RESUMING$OLD_KIND" = 1volume ] || OLD_REF="${VOL}_old_$STAMP"   # 이어서 하는 중이면 지난번에 만든 볼륨 그대로
    OLD_KIND=volume
  fi
  # 순서: 어디서 왔나 → 폴더 이름 → .env → 볼륨. 어느 순간에 꺼져도 이 스크립트가 알아보고, install.sh 는 빈 DB 를 새로 만들지 않는다
  if [ -n "$OLD_KIND" ]; then { echo "$OLD_KIND $OLD_REF" > "$FROM" && sync; } || die "$FROM 을 쓰지 못했습니다"; fi
  NEW_AT=$WORK; [ "$RESUMING" = 0 ] || NEW_AT=$DEST
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ]; then
    chcon -R -t container_file_t "$NEW_AT" 2>/dev/null || echo "  [참고] SELinux 레이블을 붙이지 못했습니다 — container-selinux 정책이 없으면 정상입니다(묶음의 Docker)"
  fi
  if [ "$RESUMING" = 0 ]; then mv -T -- "$WORK" "$DEST" || die "$DEST 로 이름을 바꾸지 못했습니다"; MOVED=1; fi
  env_set WLM_PGDATA_DIR "$DEST" || die ".env 에 기록하지 못했습니다"
  sync   # 이름과 기록이 디스크에 남은 뒤에 볼륨을 지운다
  STAGE=switched
  if [ -z "$DEV" ] && [ -n "$SRC" ] && [ -f "$SRC/PG_VERSION" ]; then
    # Docker 기본 위치의 볼륨은 지우면 데이터도 사라진다 → 다른 이름의 볼륨으로 옮겨 둔다(같은 디스크라 바로 끝난다)
    docker volume create "$OLD_REF" >/dev/null && KEEP_DIR=$(old_dir) && [ -n "$KEEP_DIR" ] && { [ ! -d "$KEEP_DIR" ] || rmdir -- "$KEEP_DIR"; } && mv -T -- "$SRC" "$KEEP_DIR" && sync \
      || die "옛 데이터를 옮겨 두지 못했습니다 — 같은 명령으로 다시 실행하세요 (DB 는 멈춰 있습니다)"
  fi
  link_to "$DEST" || die "DB 볼륨을 새 위치로 잇지 못했습니다 — 같은 명령으로 다시 실행하세요 (DB 는 멈춰 있고 데이터는 $DEST 에 있습니다)"
  echo "  볼륨 $VOL → $DEST"
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
else
  echo "  DB 는 이미 $DEST 에 있습니다 — 기록과 기동만 확인합니다"
  env_set WLM_PGDATA_DIR "$DEST"
fi

# ------------------------------------------------------------------ 6. 기동
step "6. 기동"
O=$(old_dir)
if [ "$DONE_ALREADY$RESUMING" = 00 ]; then ROLLBACK=1; elif [ -n "$O" ] && same_control "$O" "$DEST"; then ROLLBACK=1; fi
if ! start_db; then
  db_logs "$DEST"
  [ "$ROLLBACK" = 1 ] || die "DB 가 뜨지 않습니다 (위 로그) — 고친 뒤 같은 명령으로 다시 실행하세요. 데이터는 $DEST 에 있습니다${O:+ (옮기기 직전의 옛 데이터: $O)}"
  echo "  새 위치에서 DB 가 뜨지 않아(위 로그) 예전 위치로 되돌립니다"
  trap '' HUP INT TERM
  STAGE=back; apart
  O=$(old_dir)
  stop_all || die "컨테이너를 멈추지 못했습니다 — 옛 데이터는 $O 에 그대로 있습니다"
  DEV=""
  if [ "$OLD_KIND" = bind ]; then DEV=$OLD_REF; link_to "$DEV" || die "예전 위치로 잇지 못했습니다 — 옛 데이터는 $DEV 에 그대로 있습니다"
  else
    { docker volume rm "$VOL" && docker volume create "$VOL"; } >/dev/null && SRC=$(docker volume inspect -f '{{.Mountpoint}}' "$VOL") && rmdir -- "$SRC" && mv -T -- "$O" "$SRC" \
      || die "예전 위치로 되돌리지 못했습니다 — 옛 데이터는 $O 에 그대로 있습니다"
    docker volume rm "$OLD_REF" >/dev/null || true
  fi
  env_set WLM_PGDATA_DIR "$DEV"
  mv -T -- "$DEST" "$DEST.failed-$STAMP" || true
  rm -f -- "$FROM"
  start_db && compose up -d --no-build --pull never >/dev/null 2>&1 || { db_logs "${DEV:-$SRC}"; die "예전 위치에서도 뜨지 않습니다 (위 로그)"; }
  die "옮기지 못했습니다 — 예전 위치로 되돌려 다시 띄웠습니다. 새 위치에 복사했던 것은 $DEST.failed-$STAMP 에 있습니다"
fi
[ -f "$DEST/postmaster.pid" ] || die "DB 가 $DEST 가 아닌 곳에서 떴습니다 — docker volume inspect $VOL 로 확인하세요"
compose up -d --no-build --pull never >/dev/null 2>&1 || die "api·backup 을 띄우지 못했습니다 — (cd $TARGET && docker compose -f docker-compose.yml up -d --no-build --pull never)"
OK=0
for _ in $(seq 1 90); do
  if compose exec -T api python -m app.healthcheck >/dev/null 2>&1; then OK=1; break; fi
  sleep 2
done
[ "$OK" = 1 ] || die "DB 는 $DEST 에서 떴지만 api 가 준비되지 않았습니다 — (cd $TARGET && docker compose -f docker-compose.yml logs api)"

STAGE=finished
step "완료 — DB 데이터는 이제 $DEST 에 있습니다"
echo "  다음 업그레이드도 이 위치를 씁니다: install.sh --upgrade --target $TARGET"
O=$(old_dir)
if [ -n "$O" ] && [ -f "$O/PG_VERSION" ] && [ "$O" != "$DEST" ]; then
  # 옛 폴더 이름을 바꿔 둔다: 나중에 그 자리로 되돌린 뒤, 적어 둔 지우는 명령이 살아 있는 DB 를 지우지 않게
  if [ "$OLD_KIND" = bind ]; then if mv -T -- "$O" "$O.old-$STAMP"; then O="$O.old-$STAMP"; fi; fi
  echo "  옛 데이터는 지우지 않았습니다 — 며칠 써 보고 화면에서 예전 로그까지 보이면 지우세요:"
  if [ "$OLD_KIND" = bind ]; then echo "    sudo rm -r $O"; else echo "    sudo docker volume rm $OLD_REF"; fi
fi
rm -f -- "$FROM"
