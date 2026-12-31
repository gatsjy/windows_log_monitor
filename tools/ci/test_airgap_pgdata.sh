#!/usr/bin/env bash
# 서버 설치 스크립트의 --pgdata(DB 데이터를 다른 디스크에, deploy/airgap/pgdata.sh) 판단 시험 — docker 를 흉내 낸다(실제 Docker 불필요).
#   bash tools/ci/test_airgap_pgdata.sh
# 실제 설치(볼륨에 PostgreSQL 이 쓰는지, down -v 뒤 다시 잇기)는 Docker-in-Docker 리허설로 확인한다(docs/AIRGAP.md §13).
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STATE="$WORK/docker-state"
mkdir -p "$STATE" "$WORK/bin"
fail() { echo "FAIL: $*" >&2; exit 1; }

# 흉내: docker volume inspect / create, compose config·version, info, version (상태는 $STATE 의 파일)
cat > "$WORK/bin/docker" <<'FAKE'
#!/usr/bin/env bash
STATE=${FAKE_DOCKER_STATE:?}
get() { sed -n "s/^$1=//p" "$STATE/vol-$2" 2>/dev/null; }
case "$1 $2" in
  "volume inspect")
    shift 2; fmt=""
    if [ "$1" = -f ]; then fmt=$2; shift 2; fi
    [ -f "$STATE/vol-$1" ] || exit 1
    case "$fmt" in
      *Mountpoint*) get mountpoint "$1" ;;
      *Options*) get opts "$1" ;;
    esac
    exit 0 ;;
  "volume create")
    echo "$*" >> "$STATE/create.log"
    name=${*: -1}; dev=$(printf '%s\n' "$@" | sed -n 's/^device=//p')
    printf 'opts=none|bind|%s\nmountpoint=/var/lib/docker/volumes/%s/_data\n' "$dev" "$name" > "$STATE/vol-$name"
    echo "$name" ;;
  "compose version") if [ "${3:-}" = --short ]; then echo "2.33.0"; else echo "Docker Compose version v2.33.0"; fi ;;
  "compose -f")
    # docker compose -f docker-compose.yml config
    printf 'name: log-monitor\nservices:\n  db:\n    image: postgres:17.12-alpine3.25\nnetworks:\n  default:\n    name: log-monitor_default\nvolumes:\n  collector-buffer:\n    name: log-monitor_collector-buffer\n  pgdata:\n    name: log-monitor_pgdata\nx-logging:\n  driver: json-file\n' ;;
  "info "*|"info") exit 0 ;;
  "version --format") echo "27.5.1" ;;
  *) echo "fake docker: $*" >&2; exit 1 ;;
esac
FAKE
chmod +x "$WORK/bin/docker"
export FAKE_DOCKER_STATE="$STATE"
PATH="$WORK/bin:$PATH"

# shellcheck source=../../deploy/airgap/pgdata.sh
. "$REPO/deploy/airgap/pgdata.sh"

V=log-monitor_pgdata
vol() { printf 'opts=%s\nmountpoint=%s\n' "$2" "$3" > "$STATE/vol-$1"; }   # 이름 'type|o|device' mountpoint
novol() { rm -f "$STATE/vol-$1"; }
expect() {  # 기대(glob) MODE NAME WANT REC
  local want=$1 got; shift
  got=$(pgdata_decide "$@")
  # shellcheck disable=SC2254
  case "$got" in $want) ;; *) fail "pgdata_decide $*: want '$want', got '$got'" ;; esac
}
fresh() { rm -rf "$WORK/appl" "$WORK/other" "$WORK/mp"; mkdir -p "$WORK/appl" "$WORK/other" "$WORK/mp"; novol "$V"; rm -f "$STATE/create.log"; }

D=$(pgdata_canon "$WORK/appl/pgdata")
O=$(pgdata_canon "$WORK/other/pgdata")
MP=$(pgdata_canon "$WORK/mp")

echo "== compose config 에서 볼륨 이름"
name=$(docker compose -f docker-compose.yml config | pgdata_name_from_config)
[ "$name" = "$V" ] || fail "volume name from config: '$name'"
[ -z "$(printf 'name: x\nservices: {}\n' | pgdata_name_from_config)" ] || fail "no volumes section must give empty"

echo "== 새 설치"
fresh; expect none new "$V" "" ""                                        # 옵션 없음·볼륨 없음 = 지금과 같다
fresh; expect "create $D" new "$V" "$WORK/appl/pgdata" ""                 # 없는 폴더 → 만든다
fresh; mkdir -p "$D"; expect "create $D" new "$V" "$WORK/appl/pgdata/" "" # 빈 폴더·끝 / 는 같은 폴더
fresh; mkdir -p "$D"; touch "$D/PG_VERSION"; expect "error *비어 있지 않습니다*" new "$V" "$D" ""
fresh; mkdir -p "$D/lost+found"; expect "error *하위 폴더*" new "$V" "$D" ""   # 마운트 지점을 그대로 준 경우
fresh; touch "$WORK/appl/file"; expect "error *폴더가 아닙니다*" new "$V" "$WORK/appl/file" ""
fresh; expect "error *절대 경로*" new "$V" "appl/pgdata" ""
fresh; expect "error *만 쓸 수 있습니다*" new "$V" "$WORK/appl/pg data" ""             # 공백
fresh; expect "error *만 쓸 수 있습니다*" new "$V" "$WORK/appl/pg|x" ""                # .env 의 sed 구분자
fresh; expect "error *만 쓸 수 있습니다*" new "$V" "$WORK/appl/\$HOME" ""              # compose 가 해석하는 $
fresh; expect "error *를 쓸 수 없습니다*" new "$V" "/" ""
fresh; mkdir -p "$D"; vol "$V" "none|bind|$D" /x; expect "reuse $D" new "$V" "$D" ""      # 손으로 미리 만든 같은 bind 볼륨
fresh; mkdir -p "$D"; vol "$V" "none|bind|$D/" /x; expect "reuse $D" new "$V" "$D" ""     # 볼륨 쪽 끝 / 도 같은 폴더
fresh; mkdir -p "$O"; vol "$V" "none|bind|$O" /x; expect "error *이미 있고*$O*" new "$V" "$D" ""
fresh; vol "$V" "" "$MP"; expect "error *이미 있고*Docker 기본 위치*" new "$V" "$D" ""
fresh; mkdir -p "$D"; vol "$V" "none|bind|$D" /x; expect "reuse $D" new "$V" "" ""          # 옵션 없이 미리 만든 bind 볼륨 → 그 폴더를 기록
fresh; mkdir -p "$D"; touch "$D/PG_VERSION"; vol "$V" "none|bind|$D" /x; expect "error *이미 데이터가*" new "$V" "" ""
fresh; vol "$V" "" "$MP"; expect none new "$V" "" ""                                       # 빈 기본 볼륨(기동 전 실패 등)은 그대로
fresh; touch "$MP/PG_VERSION"; vol "$V" "" "$MP"; expect "error *예전 설치의 DB 볼륨*" new "$V" "" ""
fresh; mkdir -p "$D"; vol "$V" "nfs|addr=1.2.3.4|:$D" /x; expect "error *이미 있고*" new "$V" "$D" ""   # bind 가 아닌 볼륨은 같은 폴더로 보지 않는다
fresh; mkdir -p "$D"; vol "$V" "ext4|bind|$D" /x; expect "error *이미 있고*" new "$V" "$D" ""          # type 이 none 이 아니면 (장치를 마운트하는 볼륨)
fresh; mkdir -p "$D"; vol "$V" "none|rw|$D" /x; expect "error *이미 있고*" new "$V" "$D" ""            # o 에 bind 가 없으면

echo "== 업그레이드"
fresh; expect none upgrade "$V" "" ""                                    # 기록·옵션 없음 = 지금과 같다
fresh; vol "$V" "" "$MP"; expect none upgrade "$V" "" ""
fresh; mkdir -p "$D"; vol "$V" "none|bind|$D" /x; expect "reuse $D" upgrade "$V" "" "$D"
fresh; mkdir -p "$D"; touch "$D/PG_VERSION"; expect "relink $D" upgrade "$V" "" "$D"       # down -v 뒤: 데이터가 있으면 다시 잇는다
fresh; mkdir -p "$D"; expect "error *PG_VERSION*빈 DB*" upgrade "$V" "" "$D"               # 데이터도 없으면 멈춘다
fresh; vol "$V" "" "$MP"; expect "error *가 아니라*Docker 기본 위치*" upgrade "$V" "" "$D" # 볼륨 없이 up 해서 빈 볼륨이 생긴 경우
fresh; mkdir -p "$O"; vol "$V" "none|bind|$O" /x; expect "error *가 아니라*$O*" upgrade "$V" "" "$D"
fresh; mkdir -p "$D"; vol "$V" "none|bind|$D" /x; expect "reuse $D" upgrade "$V" "$D" ""   # 손으로 만든 bind 를 처음으로 기록
fresh; vol "$V" "" "$MP"; expect "error *자동으로 하지 않습니다*" upgrade "$V" "$D" ""      # 기본 위치 → 옮기기는 문서대로
fresh; expect "error *이미*자동으로 하지 않습니다*" upgrade "$V" "$O" "$D"                 # 기록과 다른 폴더
fresh; mkdir -p "$D"; touch "$D/PG_VERSION"; expect "relink $D" upgrade "$V" "$D" ""       # 기록 없이 down -v 뒤 --pgdata 로 다시 잇기

echo "== 볼륨 만들기"
fresh
pgdata_create "$V" "$D" || fail "pgdata_create"
[ -d "$D" ] || fail "directory not created"
[ "$(stat -c %a "$D")" = 700 ] || fail "directory must be 700, got $(stat -c %a "$D")"
grep -q -- "--driver local --opt type=none --opt o=bind --opt device=$D $V" "$STATE/create.log" || fail "volume create args: $(cat "$STATE/create.log")"
[ "$(pgdata_bind_device "$V")" = "$D" ] || fail "created volume must point to $D"
pgdata_create "$V" "$D" || fail "pgdata_create twice"
[ "$(wc -l < "$STATE/create.log")" = 1 ] || fail "existing volume must not be created again"

echo "== install.sh: 안 되는 경우는 파일을 쓰기 전에 멈춘다"
B="$WORK/bundle"
mkdir -p "$B/deploy/airgap" "$B/deploy/db" "$B/images"
cp "$REPO/deploy/db/lib.sh" "$B/deploy/db/"
cp "$REPO/deploy/airgap/install.sh" "$REPO/deploy/airgap/pgdata.sh" "$REPO/deploy/airgap/docker-offline.sh" "$REPO/deploy/airgap/files.sh" "$B/deploy/airgap/"
cp "$REPO/docker-compose.yml" "$B/"
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) arch=$(uname -m) ;; esac
printf 'version=0.0.0-ci\nplatform=linux/%s\napi_image=log-monitor-api:ci\n' "$arch" > "$B/VERSION"
fresh; mkdir -p "$D"; touch "$D/PG_VERSION"
T="$WORK/target"
if out=$(bash "$B/deploy/airgap/install.sh" --target "$T" --public-url http://logmon.ci.local:8080 --pgdata "$D" 2>&1); then
  fail "install.sh must stop on a non-empty --pgdata"
fi
grep -q "비어 있지 않습니다" <<<"$out" || { echo "$out" >&2; fail "install.sh: wrong message"; }
[ ! -e "$T/.env" ] || fail "install.sh wrote .env before stopping"
! grep -q "이미지 불러오기" <<<"$out" || fail "install.sh loaded images before stopping"
[ ! -e "$STATE/create.log" ] || fail "install.sh created a volume before stopping"

echo "install.sh --pgdata 시험 통과"
