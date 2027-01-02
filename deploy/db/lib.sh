# shellcheck shell=bash
# DB 를 띄우고, 권한을 맞추고, 비밀번호를 바꾸는 함수 — deploy/airgap/install.sh 와 deploy/db/rotate-password.sh 가 source 한다 (ADR-086).
# 부르는 쪽이 정해 둘 것: TARGET(설치 폴더), compose(). 시험: tools/ci/test_airgap_docker.sh

env_get() { sed -n "s/^$1=\([^ #]*\).*/\1/p" "$TARGET/.env" | tail -1; }
env_raw() { sed -n "s/^$1=//p" "$TARGET/.env" | tail -1; }   # 적힌 글자 그대로(따옴표까지) — 되돌려 놓을 때
env_set() {  # 비밀값이 명령줄 인자(다른 계정이 ps 로 봄)에 남지 않게 printf(bash 내장)로 넘긴다. 값은 줄바꿈만 아니면 어떤 글자든
  if grep -q "^$1=" "$TARGET/.env"; then
    printf 's|^%s=.*|%s=%s|\n' "$1" "$1" "$(printf '%s' "$2" | sed 's/[\\&|]/\\&/g')" | sed -i -f - "$TARGET/.env"
  else
    printf '%s=%s\n' "$1" "$2" >> "$TARGET/.env"
  fi
}
rand_hex() { openssl rand -hex "$1" 2>/dev/null || head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

restarts() { if [ -n "$1" ]; then docker inspect -f '{{.RestartCount}}' "$1" 2>/dev/null || echo 99999; else echo 0; fi; }   # 컨테이너가 없어졌으면 '많이 다시 뜸'

# DB 만 띄우고 준비될 때까지 기다린다. 처음 초기화나 강제로 꺼진 뒤의 복구는 오래 걸릴 수 있어 10분까지 — compose 의 --wait·depends_on 은
# 상태 확인이 한 번 '비정상'이 되면(몇 분) 바로 포기한다. 다시 뜨기를 되풀이하면 기다려도 소용없다
db_up() {
  local id before _
  compose up -d --no-build --pull never db || return 1
  id=$(compose ps -a -q db)
  before=$(restarts "$id")
  printf '  DB 준비 '
  for _ in $(seq 1 300); do
    if [ "$(docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null)" = healthy ]; then echo; return 0; fi
    [ $(($(restarts "$id") - before)) -lt 3 ] || break
    printf '.'; sleep 2
  done
  echo
  db_logs
  return 1
}

# DB 로그의 끝: 뜨기 시작할 때까지는 docker 로그, 그 뒤는 데이터 폴더의 log/ 에만 있다 (docker-compose.yml, D-26).
# 다시 뜨기를 되풀이하는 컨테이너에는 exec 로 들어갈 수 없어 같은 볼륨을 붙인 일회용 컨테이너로 읽는다
db_logs() {
  compose logs --no-log-prefix --tail 10 db 2>&1 | sed 's/^/    /' || true
  # shellcheck disable=SC2016
  compose run --rm --no-deps -T --entrypoint sh db -c 'cd "$PGDATA/log" 2>/dev/null && tail -n 15 "$(ls -t | head -n 1)"' 2>/dev/null < /dev/null \
    | sed 's/^/    /' || true
}

db_harden() { compose exec -T db sh -s -- "$@" < "$TARGET/deploy/db/harden.sh"; }   # open | undo | 없으면 잠그기
db_check() { compose exec -T db sh -s -- "$@" < "$TARGET/deploy/db/check.sh"; }     # summary | 없으면 모든 항목

# ---------------------------------------------------------------------- 비밀번호 바꾸기 (D-01, D-03, D-05)
# 새 값은 먼저 .env 에 적고(compose 가 컨테이너에 넘긴다) DB 에는 harden.sh 가 넣는다. 그 사이에 끊기거나 실패하면 둘이 어긋나
# 앱이 DB 에 들어가지 못한다 → db_passwords_settle 이 DB 가 받아 주는 쪽으로 .env 를 맞춘다
PW_PENDING=0 PW_OLD_APP="" PW_OLD_BAK="" PW_NEW_APP="" PW_NEW_BAK=""

db_user() { local u; u=$(env_get POSTGRES_USER | tr -d "\"'\r"); printf '%s' "${u:-wlm}"; }

new_password() {   # 16진 48자. passwordcheck 는 계정 이름이 든 비밀번호를 거부한다 — 이름이 'db' 처럼 16진 글자면 우연히 들어간다
  local p user
  user=$(db_user)
  while p=$(rand_hex 24); do
    [ ${#p} -eq 48 ] || return 1
    case "$p" in *"$user"*) ;; *) printf '%s' "$p"; return 0 ;; esac
  done
  return 1
}

db_passwords_new() {
  PW_OLD_APP=$(env_raw POSTGRES_PASSWORD)
  PW_OLD_BAK=$(env_raw WLM_DB_BACKUP_PASSWORD)
  PW_NEW_APP=$(new_password) && PW_NEW_BAK=$(new_password) || return 1
  PW_PENDING=1
  env_set POSTGRES_PASSWORD "$PW_NEW_APP"
  env_set WLM_DB_BACKUP_PASSWORD "$PW_NEW_BAK"
}

# <계정> <비밀번호> 로 api·backup 과 같은 길(내부망 주소)로 들어가지는가. 127.0.0.1 은 0.9.1 이하의 DB 가 비밀번호 없이 받아 가릴 수 없다.
# 비밀번호는 표준 입력으로(ps 에 보이지 않게). 끊긴 harden.sh 가 컨테이너 안에서 아직 돌고 있으면 끝난 뒤에 본다(같은 잠금)
db_accepts() {
  # shellcheck disable=SC2016
  printf '%s\n' "$2" | compose exec -T db sh -c '
    IFS= read -r PGPASSWORD; export PGPASSWORD PGCONNECT_TIMEOUT=10
    exec 9< "$PGDATA"; i=0
    until flock -n 9 || [ "$i" -ge 60 ]; do i=$((i + 1)); sleep 1; done
    exec psql -X -w -q -h db -U "$1" -d "$POSTGRES_DB" -c ""' sh "$1" >/dev/null 2>&1
}

db_passwords_settle() {
  [ "$PW_PENDING" = 1 ] || return 0
  PW_PENDING=0
  local user
  user=$(db_user)
  db_accepts "$user" "$PW_NEW_APP" || env_set POSTGRES_PASSWORD "$PW_OLD_APP"
  db_accepts "${user}_backup" "$PW_NEW_BAK" || env_set WLM_DB_BACKUP_PASSWORD "$PW_OLD_BAK"
}
