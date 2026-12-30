# DB 데이터를 다른 디스크(/appl 등)에 두기 — install.sh --pgdata 가 source 한다. docs/AIRGAP.md §7.6
#
# 방법: compose 가 쓰는 DB 볼륨(log-monitor_pgdata)을 기동 전에 그 폴더에 bind 로 만들어 둔다. compose 는 같은 이름의 볼륨이
# 있으면 그대로 쓴다('already exists but was not created by Docker Compose' 경고 한 줄 — 정상).
# docker-compose.yml 의 pgdata 정의는 바꾸지 않는다: compose 는 자기가 만든 볼륨의 설정 해시를 기억해, 정의가 달라지면
# 업그레이드 때 'Recreate (data will be lost)?' 를 묻는다 — 기존 설치를 위험하게 한다(ADR-070).
#
# 판단(pgdata_decide)은 docker 만 보고 아무것도 바꾸지 않는다 — install.sh 가 사전 점검에서 먼저 부르고(실패하면 파일을 쓰기 전에
# 멈춘다), 바꾸는 일(pgdata_create)은 기동 직전에 한다. tools/ci/test_airgap_pgdata.sh 가 docker 를 흉내 내어 경우마다 시험한다.

# 'docker compose config' 출력에서 pgdata 볼륨의 실제 이름 (compose 파일의 name: 과 프로젝트 이름으로 정해진다)
pgdata_name_from_config() {
  awk '/^volumes:/ {v = 1; next}
       v && /^[^ ]/ {v = 0}
       v && /^  pgdata:/ {p = 1; next}
       p && /^  [^ ]/ {p = 0}
       p && /^    name:/ {print $2; exit}'
}

# 끝 / 를 떼고 심볼릭 링크를 풀어 비교할 수 있는 꼴로 (없는 경로도 — 아직 만들기 전)
pgdata_canon() {
  local out
  out=$(realpath -m -- "$1" 2>/dev/null) || out=$(readlink -f -- "$1" 2>/dev/null) || out=$1
  [ -n "$out" ] || out=$1
  printf '%s' "$out"
}

pgdata_volume_exists() { docker volume inspect "$1" >/dev/null 2>&1; }

# bind 볼륨이면 가리키는 폴더(정규화), 아니면(Docker 기본 위치·NFS 등) 빈 글
pgdata_bind_device() {
  local opts type o dev
  opts=$(docker volume inspect -f '{{if .Options}}{{index .Options "type"}}|{{index .Options "o"}}|{{index .Options "device"}}{{end}}' "$1" 2>/dev/null) || return 0
  type=${opts%%|*}; o=${opts#*|}; o=${o%%|*}; dev=${opts##*|}
  if [ "$type" = none ] && [ -n "$dev" ] && case ",$o," in *,bind,*|*,rbind,*) true ;; *) false ;; esac; then
    pgdata_canon "$dev"
  fi
}

# 사람에게 보일 '그 볼륨이 지금 있는 곳'
pgdata_where() {
  local dev
  dev=$(pgdata_bind_device "$1")
  if [ -n "$dev" ]; then printf '%s' "$dev"; else printf 'Docker 기본 위치(%s)' "$(docker volume inspect -f '{{.Mountpoint}}' "$1" 2>/dev/null)"; fi
}

pgdata_has_entries() { [ -d "$1" ] && [ -n "$(ls -A -- "$1" 2>/dev/null)" ]; }

# 판단: MODE(new|upgrade) NAME(볼륨 이름) WANT(--pgdata, 비면 없음) REC(.env 의 WLM_PGDATA_DIR — 업그레이드만)
# 한 줄을 낸다: none | create DIR | reuse DIR | relink DIR | error 문구
pgdata_decide() {
  local mode=$1 name=$2 want=$3 rec=$4 dev="" exists=0 target
  if [ -n "$want" ]; then
    case "$want" in /*) ;; *) echo "error --pgdata 는 절대 경로여야 합니다: $want"; return ;; esac
    # .env 에 적고(sed, compose 가 $ 를 해석) docker 볼륨 옵션으로 넘기므로 글자를 좁힌다
    case "$want" in *[!A-Za-z0-9._/-]*) echo "error --pgdata 경로에는 영문·숫자·. _ - / 만 쓸 수 있습니다: $want"; return ;; esac
    want=$(pgdata_canon "$want")
    case "$want" in /) echo "error --pgdata 로 / 를 쓸 수 없습니다 — 예: /appl/pgdata"; return ;; esac
    if [ -e "$want" ] && [ ! -d "$want" ]; then echo "error --pgdata 가 폴더가 아닙니다: $want"; return; fi
  fi
  [ -z "$rec" ] || rec=$(pgdata_canon "$rec")
  if pgdata_volume_exists "$name"; then exists=1; dev=$(pgdata_bind_device "$name"); fi

  if [ "$mode" = new ]; then
    if [ -n "$want" ]; then
      if [ "$exists" = 1 ] && [ "$dev" != "$want" ]; then
        echo "error DB 볼륨 $name 가 이미 있고 $(pgdata_where "$name") 를 가리킵니다 — 예전 설치의 DB 일 수 있어 덮지 않습니다. 필요 없으면 docker volume rm $name 뒤 다시 실행하세요"
        return
      fi
      if pgdata_has_entries "$want"; then
        echo "error $want 가 비어 있지 않습니다 — 새 설치는 빈 폴더가 필요합니다(새 .env 의 DB 비밀번호가 예전 데이터와 맞지 않음). 마운트 지점 바로 아래(lost+found 가 있는 곳)가 아니라 하위 폴더를 주세요 (예: /appl/pgdata)"
        return
      fi
      if [ "$exists" = 1 ]; then echo "reuse $want"; else echo "create $want"; fi
      return
    fi
    [ "$exists" = 1 ] || { echo none; return; }
    if [ -n "$dev" ]; then   # --pgdata 없이 손으로 미리 만든 bind 볼륨 (docs/AIRGAP.md 의 예전 안내)
      if pgdata_has_entries "$dev"; then
        echo "error DB 볼륨 $name 가 가리키는 $dev 에 이미 데이터가 있습니다 — 새 설치는 빈 폴더가 필요합니다(새 .env 의 DB 비밀번호가 맞지 않음)"
      else
        echo "reuse $dev"
      fi
      return
    fi
    if pgdata_has_entries "$(docker volume inspect -f '{{.Mountpoint}}' "$name" 2>/dev/null)"; then
      echo "error 예전 설치의 DB 볼륨 $name 가 데이터와 함께 남아 있습니다 — 새 .env 의 DB 비밀번호와 맞지 않아 기동하지 못합니다. 필요 없으면 docker volume rm $name, 예전 설치를 되살리려면 그 .env 를 되돌리고 --upgrade"
      return
    fi
    echo none
    return
  fi

  # 업그레이드: 기록한 폴더(.env)나 --pgdata 를 지킨다. 둘 다 없으면 지금처럼 아무것도 하지 않는다
  if [ -n "$want" ] && [ -n "$rec" ] && [ "$want" != "$rec" ]; then
    echo "error DB 데이터는 이미 $rec 에 있습니다 — 다른 폴더로 옮기는 것은 자동으로 하지 않습니다. deploy/airgap/move-pgdata.sh 로 옮기세요 (docs/AIRGAP.md §7.6)"
    return
  fi
  target=${want:-$rec}
  [ -n "$target" ] || { echo none; return; }
  if [ "$exists" = 1 ]; then
    if [ "$dev" = "$target" ]; then echo "reuse $target"; return; fi
    if [ -z "$rec" ]; then
      echo "error 지금 DB 는 $(pgdata_where "$name") 에 있습니다 — --pgdata 로 옮기는 것은 자동으로 하지 않습니다. deploy/airgap/move-pgdata.sh 로 옮기세요 (docs/AIRGAP.md §7.6)"
    else
      echo "error DB 볼륨 $name 가 $rec 가 아니라 $(pgdata_where "$name") 를 가리킵니다 — 덮지 않습니다. 볼륨을 지운 채 compose 로 올려 빈 볼륨이 새로 생겼을 수 있습니다 (docs/AIRGAP.md §12)"
    fi
    return
  fi
  # 볼륨이 없다 — docker compose down -v 뒤. 데이터는 그 폴더에 남아 있으니 다시 잇는다(없으면 빈 DB 로 뜨지 않게 멈춘다)
  if [ -f "$target/PG_VERSION" ]; then
    echo "relink $target"
  else
    echo "error $target 에 DB 데이터(PG_VERSION)가 없습니다 — 폴더를 확인하세요. 이대로 올리면 빈 DB 가 새로 만들어집니다"
  fi
}

# 폴더를 만들고(소유자만) 그 폴더에 bind 볼륨을 만든다. 소유자는 Docker 가 빈 볼륨을 처음 붙일 때 이미지의 것(postgres, 70)으로 맞춘다
pgdata_create() {
  local name=$1 dir=$2
  mkdir -p -- "$dir" && chmod 700 -- "$dir" || return 1
  pgdata_volume_exists "$name" && return 0
  docker volume create --driver local --opt type=none --opt o=bind --opt device="$dir" "$name" >/dev/null
}
