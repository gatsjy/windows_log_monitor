#!/usr/bin/env bash
# DB 를 다른 디스크로 옮기는 스크립트(deploy/airgap/move-pgdata.sh) 시험 — docker 를 흉내 낸다(실제 Docker 불필요). root 로 (소유자까지 복사).
#   sudo bash tools/ci/test_airgap_move.sh
# 보는 것: 견준 것이 같을 때만 바꾸는지, 실패·끊김마다 예전 위치로 돌아오는지, 중간에 꺼진 것을 이어 하는지, 옛 데이터를 지우지 않는지, 빈 DB 가 생길 길이 없는지.
# 실제 PostgreSQL 이 새 위치에서 뜨는지는 Rocky 9 systemd 컨테이너 리허설로(docs/AIRGAP.md §13).
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}
[ "$(id -u)" = 0 ] || { echo "root 로 실행하세요 (sudo)" >&2; exit 2; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fail() { echo "FAIL: $*" >&2; [ ! -s "$W/out" ] || sed 's/^/    | /' "$W/out" >&2; exit 1; }

# 흉내: 볼륨은 $S/vol-<이름>(bind 면 device 한 줄, 기본 위치면 빈 파일), 떠 있는 것은 $S/up-<서비스>. 데이터 폴더는 진짜 파일이다.
# DB 를 띄우면 진짜처럼 pg_control 을 고치고 postmaster.pid 를 만든다. 볼륨이 없는데 띄우면 compose 처럼 빈 볼륨을 만든다 → $S/EMPTY-DB (있으면 안 됨).
mkdir -p "$W/bin"
cat > "$W/bin/docker" <<'FAKE'
#!/usr/bin/env bash
S=$FAKE_ST; V=log-monitor_pgdata
echo "$*" >> "$S/calls"
[ ! -f "$S/hook" ] || . "$S/hook"        # 시험이 끼워 넣는 장애
where() { local d; d=$(cat "$S/vol-$1"); echo "${d:-$S/volumes/$1/_data}"; }
db_dir() { where "$V"; }
case "$1 ${2:-}" in
  "info ") exit 0 ;;
  "inspect -f") case "$3" in
      *working_dir*) if [ -n "${FAKE_TARGET:-}" ] && [ -f "$S/ct" ]; then echo "$FAKE_TARGET"; else exit 1; fi ;;   # 컨테이너가 없으면 모른다
      *oneoff*) if [ "$4" = oneoff ]; then echo True; else echo False; fi ;;
      *RestartCount*) if [ -f "$S/bad-db" ]; then n=$(($(cat "$S/rc" 2>/dev/null || echo 0) + 1)); echo "$n" > "$S/rc"; echo "$n"; else echo 0; fi ;;
      *Health*) if [ -f "$S/bad-db" ]; then echo starting; else echo healthy; fi ;;
      *Name*) echo "/stray" ;;
    esac; exit 0 ;;
  "volume inspect")
    shift 2; fmt=""; [ "$1" != -f ] || { fmt=$2; shift 2; }
    [ -f "$S/vol-$1" ] || exit 1
    d=$(cat "$S/vol-$1")
    case "$fmt" in
      *Mountpoint*) echo "$S/volumes/$1/_data" ;;
      *'"type"'*) if [ -f "$S/nfs" ]; then echo "nfs|addr=1.2.3.4|:/x"; elif [ -n "$d" ]; then echo "none|bind|$d"; else echo "||"; fi ;;
      *device*) if [ -f "$S/nfs" ]; then echo ":/x"; else echo "$d"; fi ;;
    esac; exit 0 ;;
  "volume create")
    name=${*: -1}; dev=$(printf '%s\n' "$@" | sed -n 's/^device=//p')
    echo "$dev" > "$S/vol-$name"; mkdir -p "$S/volumes/$name/_data"; echo "$name"; exit 0 ;;
  "volume rm") [ -f "$S/vol-$3" ] || exit 1
    if [ "$3" = "$V" ] && { [ -f "$S/ct" ] || [ -f "$S/stray" ] || [ -f "$S/oneoff" ]; }; then echo "volume is in use" >&2; exit 1; fi   # 멈춘 컨테이너가 붙잡고 있어도 거부
    rm -rf "$S/vol-$3" "$S/volumes/$3"; echo "$3"; exit 0 ;;   # 진짜처럼 기본 위치의 데이터는 함께 사라진다
  "volume ls") (cd "$S" && ls vol-*_old_* 2>/dev/null | sed 's/^vol-//'); exit 0 ;;
  "ps -q"|"ps --filter") for s in db backup; do [ ! -f "$S/up-$s" ] || echo "id-$s"; done; [ ! -f "$S/stray-up" ] || echo stray; exit 0 ;;
  "ps -a") for s in db backup; do [ ! -f "$S/up-$s" ] || echo "id-$s"; done; [ ! -f "$S/stray" ] || echo stray; [ ! -f "$S/oneoff" ] || echo oneoff; exit 0 ;;
  "compose --project-directory") shift 5 ;;   # compose --project-directory X -f Y
  *) echo "fake docker: $*" >&2; exit 1 ;;
esac
touch_control() { local id; id=$(head -c 8 "$1/global/pg_control" 2>/dev/null || true); mkdir -p "$1/global"; echo "${id:-EMPTY-ID}$(date +%s%N)" > "$1/global/pg_control"; }   # 앞 8바이트(고유 번호)는 그대로
up_db() {
  touch "$S/ct"
  [ -f "$S/vol-$V" ] || { : > "$S/vol-$V"; mkdir -p "$S/volumes/$V/_data"; touch "$S/EMPTY-DB"; }
  [ ! -f "$S/up-db" ] || return 0
  d=$(db_dir); [ -f "$d/PG_VERSION" ] || { touch "$S/EMPTY-DB"; }
  touch_control "$d"; echo 1 > "$d/postmaster.pid"; touch "$S/up-db"
}
case "$*" in
  config) printf 'name: log-monitor\nvolumes:\n  pgdata:\n    name: log-monitor_pgdata\n' ;;
  "ps -a -q") for s in db backup api; do echo "id-$s"; done; [ ! -f "$S/oneoff" ] || echo oneoff ;;
  "ps -a -q db") echo id-db ;;
  "ps --status running --services") for s in db backup api; do [ ! -f "$S/up-$s" ] || echo "$s"; done ;;
  "exec -T backup backup.sh backup") [ ! -f "$S/bad-backup" ] || exit 1; echo "백업 완료" ;;
  "stop "*) if [ -f "$S/up-db" ]; then d=$(db_dir); touch_control "$d"; rm -f "$d/postmaster.pid"; fi; rm -f "$S"/up-* ;;
  "rm -f "*) rm -f "$S/ct" ;;
  "up -d --no-build --pull never db") up_db ;;
  "up -d --no-build --pull never backup") up_db; touch "$S/up-backup" ;;
  "up -d --no-build --pull never") up_db; touch "$S/up-backup" "$S/up-api" ;;
  "exec -T api python -m app.healthcheck") [ -f "$S/up-api" ] ;;
  "logs "*) echo "FATAL: 시험" ;;
  *) echo "fake compose: $*" >&2; exit 1 ;;
esac
FAKE
printf '#!/bin/sh\nexit 0\n' > "$W/bin/sleep"; cp "$W/bin/sleep" "$W/bin/sync"
# 두 디스크: $W/appl 과 $W/data 를 다른 마운트로 보이게 (NODISK 면 새 디스크가 마운트되지 않은 것)
cat > "$W/bin/df" <<'FAKE'
#!/usr/bin/env bash
p=${*: -1}; m=/; f=${FAKE_FREE:-99999999}
case "$p" in "$FAKE_W/data"*) [ -n "${NODISK:-}" ] || m=$FAKE_W/data ;; "$FAKE_W/appl"*|"$FAKE_W/st"*) m=$FAKE_W/appl ;; esac
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\nx 1 1 %s 1%% %s\n' "$f" "$m"
FAKE
chmod +x "$W"/bin/*
export PATH="$W/bin:$PATH" FAKE_W="$W" FAKE_ST="$W/st"
S=$W/st; T=$W/appl/log-monitor; OLD=$W/appl/pgdata; NEW=$W/data/pgdata; V=log-monitor_pgdata

seed() {   # 데이터 폴더 하나: 빈 폴더·권한·링크까지
  mkdir -p "$1/base/1" "$1/global" "$1/pg_notify"; echo 17 > "$1/PG_VERSION"; echo "${2:-REAL-ID1}c0" > "$1/global/pg_control"
  head -c 20000 /dev/urandom > "$1/base/1/100"; ln -s ../base/1/100 "$1/global/link"; chmod 700 "$1"; chown -R 70:70 "$1"
}
server() {   # bind | default — 떠 있는 서버
  rm -rf "$W/st" "$W/appl" "$W/data"; mkdir -p "$S/volumes" "$T/deploy/airgap" "$W/data"
  cp "$REPO/deploy/airgap/pgdata.sh" "$T/deploy/airgap/"; touch "$T/docker-compose.yml"
  if [ "$1" = bind ]; then seed "$OLD"; echo "$OLD" > "$S/vol-$V"; SRC=$OLD; printf 'A=1\nWLM_PGDATA_DIR=%s\nB=2' "$OLD" > "$T/.env"
  else SRC=$S/volumes/$V/_data; seed "$SRC"; : > "$S/vol-$V"; printf 'A=1\nB=2' > "$T/.env"; fi
  chmod 600 "$T/.env"; echo 1 > "$SRC/postmaster.pid"; touch "$S/ct" "$S/up-db" "$S/up-backup" "$S/up-api"
  SUM=$(sha256sum < "$SRC/base/1/100")
}
run() { { bash "$REPO/deploy/airgap/move-pgdata.sh" "$@" > "$W/out" 2>&1; } 2> /dev/null; }   # 바깥 2> 는 일부러 죽인 것의 'Killed' 알림
must() { local what=$1; shift; echo "  $what"; run "$@" || fail "$what: rc=$?"; }
stops() { local what=$1 msg=$2; shift 2; echo "  $what"; ! run "$@" || fail "$what: 멈춰야 합니다"; grep -q -- "$msg" "$W/out" || fail "$what: '$msg' 가 없습니다"; }
says() { grep -q -- "$1" "$W/out" || fail "'$1' 가 없습니다"; }
all_up() { for s in db backup api; do [ -f "$S/up-$s" ] || fail "$1: $s 가 꺼져 있습니다"; done; [ ! -f "$S/EMPTY-DB" ] || fail "$1: 빈 DB 가 만들어졌습니다"; }
at() {   # 문구 폴더 — DB 가 그 폴더에서 돌고 데이터가 그대로
  all_up "$1"
  local d; d=$(cat "$S/vol-$V"); d=${d:-$S/volumes/$V/_data}
  [ "$d" = "$2" ] || fail "$1: 볼륨이 $d 를 가리킵니다 (기대 $2)"
  [ -f "$2/postmaster.pid" ] || fail "$1: DB 가 $2 에서 돌지 않습니다"
  [ "$(sha256sum < "$2/base/1/100")" = "$SUM" ] || fail "$1: 데이터가 다릅니다"
  [ ! -e "$NEW.copying" ] && [ ! -e "$NEW.moved-from" ] || fail "$1: 작업 폴더·기록이 남았습니다"
}
kept() { local d; for d in "$OLD".old-*; do [ "$(sha256sum < "$d/base/1/100")" = "$SUM" ] || fail "$1: 옛 데이터가 남지 않았습니다"; says "sudo rm -r $d"; done; [ ! -e "$OLD" ] || fail "$1: 옛 폴더 이름이 그대로입니다"; }
env_is() { [ "$(sed -n 's/^WLM_PGDATA_DIR=//p' "$T/.env")" = "$1" ] || fail "WLM_PGDATA_DIR: $(cat "$T/.env")"; [ "$(grep -c '^[AB]=[12]$' "$T/.env")" = 2 ] || fail ".env 의 다른 줄이 바뀜: $(cat "$T/.env")"; [ "$(stat -c %a "$T/.env")" = 600 ] || fail ".env 권한"; }
untouched() { at "$1" "$SRC"; [ ! -e "$NEW" ] || fail "$1: $NEW 가 남았습니다"; }
never_stopped() { ! grep -qs ' stop -t' "$S/calls" || fail "$1: 점검에서 멈춰야 하는데 컨테이너를 멈췄습니다"; }

echo "== 옮기기"
server bind; must "점검만" --check --target "$T" --to "$NEW"; never_stopped "점검만"; untouched "점검만"; env_is "$OLD"
FAKE_TARGET=$T must "폴더(bind) → 새 디스크, 설치 폴더는 컨테이너에서 찾음" --to "$NEW/"
at bind "$NEW"; env_is "$NEW"; kept bind
[ "$(stat -c '%a %u:%g' "$NEW")" = "700 70:70" ] && [ -d "$NEW/pg_notify" ] && [ -L "$NEW/global/link" ] || fail "권한·빈 폴더·링크가 옮겨지지 않았습니다"
[ "$(grep -n 'exec -T backup backup.sh backup' "$S/calls" | cut -d: -f1 | head -1)" -lt "$(grep -n ' stop -t' "$S/calls" | cut -d: -f1 | head -1)" ] || fail "백업이 먼저여야 합니다"
! grep -Eq ' (stop|rm|up) .*collector|--profile| down' "$S/calls" || fail "syslog 수신기를 건드렸습니다"
must "다시 실행: 이미 옮김" --target "$T" --to "$NEW"; at again "$NEW"; says "이미"
must "되돌리기 = 지금 데이터를 옛 자리로" --target "$T" --to "$OLD"; at back "$OLD"; env_is "$OLD"
rm -r "$OLD".old-*; at "처음에 적어 둔 지우는 명령을 나중에 실행해도 살아 있는 DB 는 그대로" "$OLD"
server default; must "Docker 기본 위치 → 새 디스크" --target "$T" --to "$NEW"; at default "$NEW"; env_is "$NEW"
K=$(cd "$S" && ls vol-*_old_* | sed 's/^vol-//'); [ "$(sha256sum < "$S/volumes/$K/_data/base/1/100")" = "$SUM" ] || fail "기본 위치의 옛 데이터가 남지 않았습니다"; says "docker volume rm $K"
server bind; mkdir -p "$NEW"; must "빈 폴더가 이미 있음" --target "$T" --to "$NEW"; at empty-dir "$NEW"
server bind; rm -f "$S"/up-*; must "꺼져 있던 서버는 백업하려고 띄움" --target "$T" --to "$NEW"; at was-down "$NEW"

echo "== 멈춰야 할 때 (아무것도 바꾸지 않음)"
no() { local what=$1; stops "$@"; never_stopped "$what"; untouched "$what"; }
server bind; NODISK=1 no "새 디스크가 마운트되지 않음" "OS 디스크" --target "$T" --to "$NEW"
server bind; no "같은 디스크" "같은 디스크" --target "$T" --to "$W/appl/other"
must "같은 디스크(--same-disk)" --same-disk --target "$T" --to "$W/appl/other"; at same-disk "$W/appl/other"
server bind; FAKE_FREE=1000 no "공간 부족" "이상 필요합니다" --target "$T" --to "$NEW"
server bind; mkdir -p "$NEW.copying"; head -c 5000000 /dev/zero > "$NEW.copying/half"; FAKE_FREE=1046000 must "복사하다 꺼진 찌꺼기는 남은 공간으로 셈" --target "$T" --to "$NEW"; at leftover "$NEW"
server bind; no "상대 경로" "절대 경로" --target "$T" --to data/pgdata
server bind; no "이상한 글자" "만 쓸 수 있습니다" --target "$T" --to "$W/data/pg|x"
server bind; no "마운트 지점 자체" "마운트 지점" --target "$T" --to "$W/data"
server bind; no "지금 폴더 안" "폴더 안으로는" --same-disk --target "$T" --to "$OLD/new"
server bind; no "--to 없음" "옮길 폴더" --target "$T"
server bind; no "다른 설치 폴더" "설치 폴더가 아닙니다" --target "$W/nothing" --to "$NEW"
server bind; touch "$S/stray"; no "볼륨을 쓰는 다른 컨테이너" "다른 컨테이너" --target "$T" --to "$NEW"
server bind; touch "$S/oneoff"; no "compose run 으로 띄웠다 남은 컨테이너" "다른 컨테이너" --target "$T" --to "$NEW"
server default; touch "$S/nfs"; stops "bind 가 아닌 볼륨" "bind" --target "$T" --to "$NEW"; never_stopped nfs
server bind; mkdir -p "$NEW"; echo keep > "$NEW/x"; stops "비어 있지 않은 폴더" "비어 있지 않습니다" --target "$T" --to "$NEW"; [ "$(cat "$NEW/x")" = keep ] || fail "남의 파일을 건드렸습니다"; never_stopped full; at full "$OLD"
server bind; touch "$S/bad-backup"; stops "백업 실패" "백업에 실패" --target "$T" --to "$NEW"; never_stopped bad-backup; untouched bad-backup
server bind; rm -f "$S"/up-* "$S/vol-$V"; stops "볼륨이 없음(down -v 뒤)" "빈 DB" --target "$T" --to "$NEW"; [ ! -f "$S/EMPTY-DB" ] || fail "빈 DB"

echo "== 멈춘 뒤의 실패·끊김: 예전 위치 그대로 다시 뜬다"
broken_cp() { printf '#!/usr/bin/env bash\n%s\n' "$1" > "$W/bin/cp"; chmod +x "$W/bin/cp"; }
RCP=$(PATH=${PATH#*:} command -v cp)
for kind in bind default; do
  server $kind; broken_cp "exit 1"; stops "$kind: 복사 실패" "복사에 실패" --target "$T" --to "$NEW"; untouched cp-fail
  server $kind; broken_cp "$RCP \"\$@\"; for w; do :; done; echo x >> \"\$w/base/1/100\""; stops "$kind: 내용이 다름" "내용이 다릅니다" --target "$T" --to "$NEW"; untouched differs
  server $kind; broken_cp "$RCP \"\$@\"; for w; do :; done; rmdir \"\$w/pg_notify\""; stops "$kind: 빈 폴더가 빠짐" "내용이 다릅니다" --target "$T" --to "$NEW"; untouched no-dir
  server $kind; printf 'case "$*" in *" stop -t"*) rm -f "$S/hook"; kill -INT $PPID ;; esac\n' > "$S/hook"
  stops "$kind: 멈추는 중 Ctrl+C" "다시 띄웠습니다" --target "$T" --to "$NEW"; untouched int-stop
  for sig in HUP INT TERM; do server $kind; broken_cp "kill -$sig \$PPID; exit 0"; stops "$kind: 복사 중 $sig" "다시 띄웠습니다" --target "$T" --to "$NEW"; untouched "$sig"; done
  server $kind; broken_cp "kill \$(cat $W/tee.pid); /usr/bin/sleep 0.3; kill -INT \$PPID; exit 0"; echo "  $kind: '| tee 기록' 에서 Ctrl+C (tee 가 먼저 끝남)"
  rm -f "$W/fifo"; mkfifo "$W/fifo"; cat "$W/fifo" > "$W/out" 2>/dev/null & echo $! > "$W/tee.pid"
  ! bash "$REPO/deploy/airgap/move-pgdata.sh" --target "$T" --to "$NEW" > "$W/fifo" 2>&1 || fail "tee: 멈춰야 합니다"
  untouched tee
  rm "$W/bin/cp"
  # 새 위치에서 DB 가 뜨지 않음 → 되돌림 (되돌린 뒤에는 뜬다)
  server $kind; cat > "$S/hook" <<'H'
case "$*" in "volume create --driver local "*"device=$FAKE_W/data/"*) touch "$S/bad-db"; echo broken > "$FAKE_W/data/pgdata/global/pg_control"; mkdir -p "$FAKE_W/data/pgdata/log"; echo "PANIC: 폴더 로그" > "$FAKE_W/data/pgdata/log/postgresql-001.log" ;; "volume rm log-monitor_pgdata") rm -f "$S/bad-db" ;; esac
H
  stops "$kind: 새 위치에서 DB 가 뜨지 않음" "예전 위치로 되돌려 다시 띄웠습니다" --target "$T" --to "$NEW"; at rollback "$SRC"
  says "FATAL: 시험"; says "PANIC: 폴더 로그"   # 까닭은 docker 로그가 아니라 데이터 폴더의 log/ 에 있다 (ADR-086)
  [ ! -e "$NEW" ] && ls -d "$NEW".failed-* >/dev/null || fail "rollback: 복사본 이름"; ls "$S"/vol-*_old_* >/dev/null 2>&1 && fail "rollback: 임시 볼륨이 남았습니다"
  if [ $kind = bind ]; then env_is "$OLD"; else env_is ""; fi
done

echo "== 연결을 바꾸는 사이에 서버가 꺼짐: 다시 실행하면 이어서 한다"
resume() {   # 종류 문구 그 순간의 명령(glob)
  server "$1"; printf 'case "$*" in %s) rm -f "$S/hook"; kill -9 $PPID; exit 1 ;; esac\n' "$3" > "$S/hook"
  echo "  $1: $2"; ! run --target "$T" --to "$NEW" || fail "$2: 죽지 않았습니다"
  [ ! -f "$S/hook" ] || fail "$2: 그 순간에 오지 않았습니다"
  again "$1" "$2"
}
again() {   # 설치 폴더는 스스로 찾아야 한다 — 컨테이너가 지워져 있어도
  WLM_TARGET_GUESS="$W/none $T" must "  다시 실행 (점검)" --check --to "$NEW"; says "이어서"
  WLM_TARGET_GUESS="$W/none $T" must "  다시 실행" --to "$NEW"; at "$2" "$NEW"; env_is "$NEW"
  if [ "$1" = bind ]; then kept "$2"; else says "docker volume rm ${V}_old_"; [ "$(ls "$S"/vol-*_old_* | wc -l)" = 1 ] || fail "$2: 만들다 만 볼륨이 남았습니다"; fi
}
RMV=$(PATH=${PATH#*:} command -v mv)
for kind in bind default; do
  server $kind; echo "  $kind: 폴더 이름만 바꾸고 .env 에 적기 전"
  printf '#!/usr/bin/env bash\n%s "$@"; for w; do :; done; [ "$w" != %s ] || { rm %s; kill -9 $PPID; }\n' "$RMV" "$NEW" "$W/bin/mv" > "$W/bin/mv"; chmod +x "$W/bin/mv"
  ! run --target "$T" --to "$NEW" || fail "죽지 않았습니다"; [ ! -e "$W/bin/mv" ] || fail "그 순간에 오지 않았습니다"; again $kind "이름만 바꿈"
done
resume bind "볼륨을 지우기 전" '"volume rm log-monitor_pgdata"'
resume bind "볼륨을 지운 뒤" '"volume create --driver local"*'
resume default "옛 데이터를 옮기기 전" '"volume create log-monitor_pgdata_old_"*'
resume default "옛 데이터를 옮긴 뒤" '"volume rm log-monitor_pgdata"'
resume default "볼륨을 지운 뒤" '"volume create --driver local"*'
# 예전에 옮기고 지우지 않은 볼륨(묵은 데이터)이 있을 때 꺼졌다가 이어 하는데 DB 가 뜨지 않으면, 그 볼륨으로 되돌리지 않는다
server bind; : > "$S/vol-${V}_old_20200101000000"; seed "$S/volumes/${V}_old_20200101000000/_data"; echo stale > "$S/volumes/${V}_old_20200101000000/_data/global/pg_control"
printf 'case "$*" in "volume create --driver local"*) rm -f "$S/hook"; kill -9 $PPID; exit 1 ;; esac\n' > "$S/hook"
run --target "$T" --to "$NEW" || true
cat > "$S/hook" <<'H'
case "$*" in "volume create --driver local "*"device=$FAKE_W/data/"*) touch "$S/bad-db" ;; "volume rm log-monitor_pgdata") rm -f "$S/bad-db" ;; esac
H
stops "이어 하는데 DB 가 뜨지 않음: 묵은 볼륨이 아니라 이번에 옮긴 데이터로 되돌림" "예전 위치로 되돌려 다시 띄웠습니다" --target "$T" --to "$NEW"; at stale-volume "$OLD"; env_is "$OLD"
[ -f "$S/volumes/${V}_old_20200101000000/_data/PG_VERSION" ] || fail "묵은 볼륨을 건드렸습니다"
# 꺼진 뒤 예전 위치에서 한동안 쓰다가 다시 옮기면, 묵은 복사본으로 잇지 않는다
server bind; printf 'case "$*" in "volume rm log-monitor_pgdata") rm -f "$S/hook"; kill -9 $PPID; exit 1 ;; esac\n' > "$S/hook"
run --target "$T" --to "$NEW" || true
docker compose --project-directory x -f y up -d --no-build --pull never; docker compose --project-directory x -f y stop -t 120 api backup db
stops "그사이 예전 위치에서 쓴 서버: 묵은 복사본을 쓰지 않음" "비어 있지 않습니다" --target "$T" --to "$NEW"
[ "$(cat "$S/vol-$V")" = "$OLD" ] || fail "묵은 복사본으로 이었습니다"
server bind; cat > "$S/hook" <<'H'
case "$*" in *"up -d --no-build --pull never db") rm -f "$S/hook"; kill -HUP $PPID; exit 0 ;; esac
H
stops "새 위치로 이은 뒤 ssh 가 끊김: 마저 띄움" "\[중단\] 새 위치" --target "$T" --to "$NEW"; all_up hup-late; [ "$(cat "$S/vol-$V")" = "$NEW" ] || fail "hup-late"
docker compose --project-directory x -f y stop -t 120 api backup db; touch "$S/bad-db"
stops "그 뒤 새 위치에서 쓰다가 DB 가 뜨지 않음: 옛 데이터로 되돌리지 않음" "고친 뒤 같은 명령으로" --target "$T" --to "$NEW"; [ "$(cat "$S/vol-$V")" = "$NEW" ] || fail "새 로그를 버렸습니다"
must "꺼져 있으면 점검에서 알림" --check --target "$T" --to "$NEW"; says "api 가 지금 꺼져"
rm "$S/bad-db"; must "고친 뒤 다시 실행: 마무리" --target "$T" --to "$NEW"; at finished "$NEW"; kept finished
# 옮긴 뒤 down -v 하고 그냥 올려 기본 위치에 빈 DB 가 생긴 서버: 진짜 데이터의 이름을 바꾸라고 하지 않는다
empty_volume() { docker compose --project-directory x -f y stop -t 120 api backup db; docker compose --project-directory x -f y rm -f db; : > "$S/vol-$V"; rm -rf "$S/volumes/$V"; seed "$S/volumes/$V/_data" EMPTY-ID; : > "$S/calls"; }
lost() {   # 문구 진짜 데이터가 있는 폴더
  local to; for to in "$NEW" "$W/data/third"; do stops "$1 → $(basename "$to")" "§12" --target "$T" --to "$to"; never_stopped "$1"; ! grep -q "mv $2" "$W/out" || fail "$1: 진짜 데이터의 이름을 바꾸라고 합니다"; done
  [ -f "$2/PG_VERSION" ] && env_is "$2"
}
empty_volume; lost "빈 볼륨이 새로 생긴 서버" "$NEW"
server bind; empty_volume; lost "빈 볼륨이 새로 생긴 서버(옮긴 적 없음)" "$OLD"
for kind in bind default; do
  server $kind; printf 'case "$*" in "volume create --driver local"*) rm -f "$S/hook"; kill -9 $PPID; exit 1 ;; esac\n' > "$S/hook"
  run --target "$T" --to "$NEW" || true; [ -f "$NEW.moved-from" ] || fail "기록이 없습니다"; empty_volume; lost "$kind: 옮기다 꺼진 뒤 compose up 으로 빈 볼륨이 생긴 서버" "$NEW"
  rm -f "$S"/vol-*_old_*; lost "$kind: 옛 볼륨까지 지운 경우" "$NEW"
done
server bind; printf 'case "$*" in "volume rm log-monitor_pgdata") rm -f "$S/hook"; kill -9 $PPID; exit 1 ;; esac\n' > "$S/hook"
run --target "$T" --to "$NEW" || true; docker compose --project-directory x -f y up -d --no-build --pull never
must "옮기다 만 서버가 예전 위치에서 계속 돌았음: 다른 폴더로는 옮김" --target "$T" --to "$W/data/third"; [ "$(cat "$S/vol-$V")" = "$W/data/third" ] && [ "$(sha256sum < "$W/data/third/base/1/100")" = "$SUM" ] || fail third

echo "DB 옮기기 시험 통과"
