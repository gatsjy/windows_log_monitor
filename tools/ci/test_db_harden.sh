#!/bin/sh
# deploy/db/harden.sh(계정·권한·접속 규칙·비밀번호)와 check.sh(주요정보통신기반시설 26개 항목 점검) 시험 — postgres 컨테이너 안에서 실제 DB 로.
#   sh tools/ci/test_db_harden.sh        (리눅스 CI·윈도 Git Bash 모두. 망·볼륨을 쓰지 않고 끝나면 컨테이너를 지운다)
# 두 부분을 컨테이너 둘에서 동시에 돌린다, 1분 안팎: upgrade = 0.9.1 의 DB 를 나누고 잠그기·막히는 것·필요한 일·백업과 복원,
# keep = 새 설치·비밀번호·어긋난 설정 찾아 고치기·되돌리기·로그
#
# 이미지와 서버 설정은 docker-compose.yml 의 것을 읽어 그대로 쓴다 — 운영 설정 자체가 점검을 통과하는지까지 본다.
# 스키마는 저장소의 마이그레이션 그대로, 역할 이름·비밀번호는 일부러 까다로운 글자로. 끊김(잘린 스크립트·DB 가 죽음·중간 오류) 뒤에도
# DB 를 쓸 수 있고 다시 돌리면 이어지는지, 잠근 뒤 앱·백업·복원에 필요한 일은 되고 나머지는 막히는지 본다.
set -u

if [ -z "${1:-}" ]; then
  export MSYS_NO_PATHCONV=1   # Git Bash 가 컨테이너 안 경로(/repo)를 윈도 경로로 바꾸지 않게
  repo=$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))
  image=$(sed -n 's/^    image: \(postgres:[^ ]*\).*/\1/p' "$repo/docker-compose.yml" | sort -u)
  # D-25: 운영·백업·CI 가 같은 판이어야 시험한 것과 설치한 것이 같다
  others=$(grep -oh 'postgres:[0-9][^ "]*' "$repo/docker-compose.yml" "$repo/.github/workflows/ci.yml" | sort -u)
  [ "$others" = "$image" ] || { echo "postgres 이미지의 태그가 서로 다릅니다: $others"; exit 1; }
  # 점검이 요구하는 판도 그 태그와 같아야 한다 (17.12 → 170012). 태그만 올리면 옛 판에서 만든 서버도 '보안 패치 양호'로 나온다
  want=$(echo "$image" | sed -n 's/^postgres:\([0-9]*\)\.\([0-9]*\)-.*/\1 \2/p' | awk '{printf "%d%04d", $1, $2}')
  grep -q "^MIN_VERSION=$want " "$repo/deploy/db/check.sh" || { echo "check.sh 의 MIN_VERSION 이 이미지의 판($want)과 다릅니다"; exit 1; }
  part() {
    docker run --rm --init --name "wlm-db-harden-test-$$-$1" --network none --memory 400m -v "$repo:/repo:ro" \
      --entrypoint sh "$image" /repo/tools/ci/test_db_harden.sh "$1" 2>&1
  }
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  part keep > "$tmp" & pid=$!
  part upgrade; rc=$?
  wait "$pid" || rc=1
  cat "$tmp"
  [ "$rc" = 0 ] && echo "DB 권한·점검 시험 통과" || echo "DB 권한·점검 시험 실패"
  exit "$rc"
fi

# ------------------------------------------------------------------ 컨테이너 안 (root)
PW=$(printf 'p\047a"s$ 1')   # p'a"s$ 1
BPW='b"k\p'"'"'w $1'
export POSTGRES_USER=wlm-app POSTGRES_DB=wlm_ci POSTGRES_PASSWORD="$PW" WLM_DB_BACKUP_PASSWORD="$BPW" WLM_DB_PASSWORD_DAYS=365
APP=$POSTGRES_USER DB=$POSTGRES_DB ADM=wlm-app_dba OWN=wlm-app_owner BAK=wlm-app_backup
HARDEN=/repo/deploy/db/harden.sh
LOG=/tmp/db.log
SECRETS=/tmp/secrets   # 시험 동안 쓴 비밀번호 — 마지막에 로그에 남았는지 본다
printf '%s\n' "$PW" "$BPW" > "$SECRETS"
failed=0 T0=$(date +%s)

section() { echo "== $1  [$(($(date +%s) - T0))초]"; }
ok() { echo "  통과: $1"; }
bad() { echo "  실패: $1"; failed=1; }
check() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (기대 '$2', 실제 '$1')"; fi; }
# 소켓으로. 관리자의 search_path 는 pg_catalog 뿐이라(harden.sh) 여기서만 public 으로 둔다
sql() { PGOPTIONS='-c search_path=public' psql -X -q -At -v ON_ERROR_STOP=1 -h /run/postgresql -U "$1" -d "${3:-$DB}" -c "$2" 2>&1; }
tcp() { PGPASSWORD="$2" psql -X -q -At -w -h 127.0.0.1 -U "$1" -d "${4:-$DB}" -c "$3" 2>&1; }          # 앱·백업처럼 비밀번호로
denied() { if out=$(sql "$APP" "$2" 2>&1); then bad "$1 (막히지 않음: $out)"; else ok "$1"; fi; }
harden() { sh -s -- "$@" < "$HARDEN" > /tmp/out 2>&1; }
said() { if grep -qF -- "$1" /tmp/out; then ok "$2"; else bad "$2"; cat /tmp/out; fi; }
# 다른 비밀번호·사용기간으로: <앱 비밀번호> <백업 비밀번호> <날 수> [방식]
harden_with() { (export POSTGRES_PASSWORD="$1" WLM_DB_BACKUP_PASSWORD="$2" WLM_DB_PASSWORD_DAYS="$3"; shift 3; harden "$@"); }
# 점검에서 취약으로 나온 항목 번호들
flagged() { sh -s < /repo/deploy/db/check.sh > /tmp/chk 2>&1; sed -n 's/^  \(D-[0-9][0-9]\) ([^)]*) 취약 .*/\1/p' /tmp/chk | tr '\n' ' '; }
py_sql() { sed -n "/^$1 = \"\"\"\$/,/\"\"\"\$/p" /repo/server/app/db.py | sed -e 1d -e 's/"""$//'; }   # app/db.py 에 든 SQL 그대로
# 앱이 표의 주인으로 바꿔 타고 하는 일 (db.connect_owner)
as_owner() { { py_sql _BECOME_OWNER; echo ';'; printf '%s\n' "$1"; } | PGOPTIONS='-c client_min_messages=warning' psql -X -q -At -v ON_ERROR_STOP=1 -U "$APP" -d "$DB" 2>&1; }
starts() { as_owner "$(py_sql _GRANT_RUNTIME);" | sed 1d; }   # 앱이 시작할 때 하는 일 (db.migrate 의 끝)

# 백업 스크립트를 backup 서비스처럼: <계정> <비밀번호> <명령…>. PG* 는 여기서만 준다 — harden.sh·check.sh 는 db 컨테이너처럼 그런 것 없이 돈다
bk() {
  (export PGHOST=127.0.0.1 PGUSER="$1" PGPASSWORD="$2" PGDATABASE="$DB" WLM_BACKUP_DIR=/tmp/backups WLM_BACKUP_CONFIG_DIR=/none WLM_BACKUP_PGDATA_DIR="$PGDATA"
   shift 2; sh /repo/deploy/backup/backup.sh "$@" > /tmp/bk 2>&1)
}
backup() { bk "$@"; rc=$?; [ "$rc" = 0 ] || tail -n 5 /tmp/bk; check "$rc" 0 "backup.sh $3 ($1 로)"; }

compose_flags() {   # docker-compose.yml 의 db 서비스 command 에서 '이름=값' 줄만. ${변수:-기본값} 은 기본값으로
  awk '/^  db:/ {db = 1} /^  api:/ {db = 0} db && /^    [a-z]/ {on = ($1 == "command:"); next} db && on && /^      - / {print}' /repo/docker-compose.yml \
    | sed -E -e 's/^      - //' -e '/^(postgres|-c)$/d' -e 's/[[:space:]]+#.*$//' -e 's/^"(.*)"$/\1/' -e 's/\$\{[A-Z_]+:-([^}]*)\}/\1/'
}
start_db() {   # old = 0.9.1 의 설정, 없으면 지금 docker-compose.yml 의 것
  set -- "${1:-new}"
  if [ "$1" = old ]; then set -- postgres -c log_statement=ddl -c log_connections=on
  else
    compose_flags > /tmp/flags
    set -- postgres
    while IFS= read -r f; do set -- "$@" -c "$f"; done < /tmp/flags
  fi
  docker-entrypoint.sh "$@" -c shared_buffers=16MB -c fsync=off >> "$LOG" 2>&1 &
  for _ in $(seq 1 300); do pg_isready -q -h 127.0.0.1 && return; sleep 0.1; done
  cat "$LOG" "$PGDATA"/log/*; echo "DB 가 뜨지 않음"; exit 1
}
usable() { check "$(sql "$APP" "SELECT count(*) FROM audit_log WHERE actor = 'ci'")" 1 "$1: 앱 역할로 DB 를 그대로 쓸 수 있음"; }
is_super() { sql "$APP" "SELECT current_setting('is_superuser')"; }
roles() { sql "$APP" "SELECT string_agg(rolname, ' ' ORDER BY rolname) FROM pg_roles WHERE rolname LIKE 'wlm%'"; }
# 주인이 정해진 대로가 아닌 객체. 감사 표와 그 표를 지키는 함수는 $1, 나머지는 $2
wrong_owner() {
  sql "$ADM" "SELECT count(*) || COALESCE(': ' || string_agg(name, ', '), '') FROM (
      SELECT relname::text AS name, relowner AS o, 'pg_class'::regclass AS k, oid FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind <> 'i' AND relkind <> 'I'
      UNION ALL SELECT proname, proowner, 'pg_proc'::regclass, oid FROM pg_proc WHERE pronamespace = 'public'::regnamespace
      UNION ALL SELECT stxname, stxowner, 'pg_statistic_ext'::regclass, oid FROM pg_statistic_ext) x
    WHERE NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = k AND d.objid = x.oid AND d.deptype = 'e')
      AND pg_get_userbyid(o) <> CASE WHEN name IN ('audit_log', 'audit_chain', 'access_reviews', 'access_review_entries', 'inspections', 'inspection_entries',
            'audit_log_id_seq', 'access_reviews_id_seq', 'access_review_entries_id_seq', 'inspections_id_seq', 'inspection_entries_id_seq',
            'audit_log_guard', 'audit_log_chain', 'audit_log_canonical', 'audit_log_hash', 'audit_chain_guard', 'access_reviews_guard', 'inspections_guard')
          THEN '$1' ELSE '$2' END"
}

schema() {   # 앱이 처음 뜰 때처럼 모든 마이그레이션 + 시험용 객체
  echo "CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());"
  for f in /repo/server/migrations/*.sql; do printf 'BEGIN;\n\\i %s\nCOMMIT;\n' "$f"; done
  cat <<'SQL'
INSERT INTO schema_migrations VALUES ('ci');
CREATE TABLE events_ci PARTITION OF events FOR VALUES FROM ('2000-01-01') TO ('2100-01-01');
CREATE STATISTICS events_ci_key ON (wlm_user_key(username)) FROM events_ci;
CREATE SEQUENCE ci_seq;
CREATE VIEW ci_view AS SELECT 1 AS one;
INSERT INTO audit_log (actor, action) VALUES ('ci', 'before');
SQL
}

if [ "$1" = upgrade ]; then
# =============================================================================================================== upgrade
section "0.9.1 처럼 띄운 DB (앱 역할이 superuser)"
start_db old
schema | PGOPTIONS='-c client_min_messages=warning' psql -X -q -v ON_ERROR_STOP=1 -U "$APP" -d "$DB" >/dev/null || { echo "스키마를 만들지 못함"; exit 1; }
sql "$APP" "CREATE ROLE postgres_probe SUPERUSER LOGIN"   # 앱 역할로 붙은 연결은 전환이 끊으므로 다른 역할로 들여다본다
createdb -U "$APP" "${DB}_restore_check"   # 끊긴 복구 시험이 남긴 임시 DB
check "$(is_super)" on "전환 전 앱 역할은 superuser"
check "$(flagged)" "D-01 D-03 D-04 D-06 D-09 D-10 D-11 D-17 D-18 D-20 D-26 " "점검이 예전 설정의 취약한 항목을 모두 찾음"
backup "$APP" "$PW" backup; OLD_DUMP=$(ls /tmp/backups/*.dump)

section "중간에 끊기거나 실패해도 예전 그대로"
size=$(wc -c < "$HARDEN")
for n in 3000 9000 15000 20000 25000 $((size - 12)) $((size - 9)) $((size - 6)) $((size - 4)) $((size - 2)); do head -c "$n" "$HARDEN" | sh -s >/dev/null 2>&1; done
check "$(is_super)|$(roles)" "on|wlm-app" "잘린 스크립트는 한 줄도 돌지 않음"

# 거의 끝(통계 소유자)에서 오류 → 이름 바꾸기까지 모두 되돌아감
sql "$APP" "CREATE FUNCTION pg_temp.x() RETURNS int LANGUAGE sql AS 'SELECT 1'; CREATE SCHEMA ci;
  CREATE FUNCTION ci.boom() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION \$\$ci boom\$\$; END';
  CREATE EVENT TRIGGER ci_boom ON ddl_command_start WHEN TAG IN ('ALTER STATISTICS') EXECUTE FUNCTION ci.boom()"
harden; check "$?" 1 "중간 오류는 종료 코드 1"
said '바뀐 것은 없습니다' "까닭을 한국어로"
check "$(is_super)|$(roles)" "on|wlm-app" "역할은 그대로, 임시 역할이 남지 않음"
usable "중간 오류 뒤"
sql "$APP" "DROP EVENT TRIGGER ci_boom; DROP SCHEMA ci CASCADE" >/dev/null

# 트랜잭션 도중 DB 가 죽음 (전원·컨테이너 강제 종료)
waiting() { sql postgres_probe "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE 'ALTER TABLE public.users %'"; }
psql -X -q -U postgres_probe -d "$DB" -c 'BEGIN' -c 'LOCK TABLE users' -c 'SELECT pg_sleep(30)' >/dev/null 2>&1 &
sleep 0.5
harden & hpid=$!
for _ in $(seq 1 50); do [ "$(waiting)" = 1 ] && break; sleep 0.1; done
check "$(waiting)" 1 "소유자를 넘기는 중에"
gosu postgres pg_ctl -D "$PGDATA" -m immediate stop >/dev/null; wait "$hpid"; check "$?" 1 "DB 가 죽으면 종료 코드 1"
start_db   # 여기부터는 지금 docker-compose.yml 의 설정으로
check "$(is_super)|$(roles)" "on|wlm-app" "다시 뜬 DB 는 전환 전 그대로"
usable "DB 가 죽은 뒤"
check "$(flagged)" "D-01 D-03 D-04 D-06 D-10 D-11 D-17 D-18 D-20 " "새 서버 설정만으로 로그(D-26)와 로그인 지연(D-09)은 양호"

# 역할은 나눴는데 접속 규칙에서 실패 (= 그 사이에서 끊긴 것과 같은 상태)
cp -p "$PGDATA/pg_hba.conf" /tmp/hba.orig
echo 'host all all not-an-address/99 trust' >> "$PGDATA/pg_hba.conf"
cp -p "$PGDATA/pg_hba.conf" /tmp/hba.broken
sql "$APP" 'SELECT pg_sleep(60)' >/dev/null &   # 멈추지 않은 api 의 연결 — 그대로 두면 superuser 로 남는다
sleep 0.3
harden; check "$?" 1 "잘못된 줄이 있는 pg_hba.conf 는 종료 코드 1"
said '예전 규칙으로 되돌렸습니다' "까닭을 한국어로"
cmp -s "$PGDATA/pg_hba.conf" /tmp/hba.broken && ok "pg_hba.conf 를 되돌림" || bad "pg_hba.conf 를 되돌림"
check "$(is_super)" off "역할은 나눠진 채"
check "$(sql postgres_probe "SELECT count(*) FROM pg_stat_activity WHERE usename = '$ADM' AND backend_type = 'client backend'")" 0 "예전 권한으로 붙어 있던 연결이 남지 않음"
usable "접속 규칙 실패 뒤"
sql postgres_probe "DROP TABLE IF EXISTS nothing" >/dev/null
cat /tmp/hba.orig > "$PGDATA/pg_hba.conf"

section "다시 돌리면 이어서 끝남"
printf '%s\n' 'host all all 192.0.2.0/24 trust  # 잠깐' 'host all reader 198.51.100.0/24 scram-sha-256' >> "$PGDATA/pg_hba.conf"   # 운영자가 더한 줄
harden & hpid=$!   # 둘이 겹쳐도(끊긴 설치를 바로 다시 실행) 하나씩 차례로
sh -s < "$HARDEN" > /tmp/out2 2>&1; check "$?" 0 "겹쳐 돌린 것도 끝남"
wait "$hpid"; check "$?" 0 "전환"; cat /tmp/out
check "$(sql "$ADM" "SELECT string_agg(concat_ws(' ', rolname, rolsuper, rolcanlogin, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls), ', ' ORDER BY rolname) FROM pg_roles WHERE rolname LIKE 'wlm%'")" \
  "wlm-app f t f f f f, wlm-app_backup f t t f f f, wlm-app_dba t t t t t t, wlm-app_owner f f f f f f" "관리자는 하나, CREATEDB 는 백업만, 주인 역할은 로그인 불가 (D-04)"
check "$(sql "$ADM" "SELECT string_agg(rolname, ' ' ORDER BY rolname) FROM pg_authid WHERE rolpassword IS NOT NULL")" "wlm-app wlm-app_backup" "관리자와 주인은 비밀번호 없음 (D-01)"
check "$(wrong_owner "$ADM" "$OWN")" 0 "감사 표와 그 함수는 관리자 것, 나머지는 모두 주인 역할 것 (D-17, D-20)"
check "$(sql "$ADM" "SELECT string_agg(datname || ' ' || pg_get_userbyid(datdba), ', ' ORDER BY datname) FROM pg_database WHERE datname LIKE 'wlm%'")" \
  "wlm_ci $ADM, wlm_ci_restore_check $BAK" "DB 의 주인 (끊긴 복구 시험의 임시 DB 는 백업 계정 것)"
sql "$ADM" "DROP ROLE postgres_probe"

section "접속 규칙 (D-10)"
check "$(tcp "$APP" "$PW" 'SELECT 1')|$(tcp "$BAK" "$BPW" 'SELECT 1')" "1|1" "앱은 예전 비밀번호 그대로, 백업은 새 비밀번호로 (따옴표가 든 것도)"
t0=$(date +%s); tcp "$APP" wrong 'SELECT 1' >/dev/null && bad "틀린 비밀번호" || ok "틀린 비밀번호는 거부"
[ $(($(date +%s) - t0)) -ge 1 ] && ok "틀리면 1초 늦춤 (D-09)" || bad "틀리면 1초 늦춤 (D-09)"
tcp "$APP" '' 'SELECT 1' >/dev/null && bad "비밀번호 없는 127.0.0.1" || ok "비밀번호 없는 127.0.0.1 은 거부"
tcp "$ADM" "$PW" 'SELECT 1' >/dev/null && bad "관리 역할의 원격 접속" || ok "관리 역할은 소켓 밖에서 접속할 수 없음"
tcp "$APP" "$PW" 'SELECT 1' postgres >/dev/null && bad "앱이 다른 DB 에" || ok "앱은 자기 DB 에만"
check "$(tcp "$BAK" "$BPW" 'SELECT 1' postgres)" 1 "백업은 postgres DB 에도 (임시 DB 만들기)"
gosu nobody psql -X -w -U "$ADM" -d "$DB" -c 'SELECT 1' >/dev/null 2>&1 && bad "다른 OS 계정" || ok "컨테이너의 다른 OS 계정은 거부"
check "$(gosu postgres psql -X -At -U "$ADM" -d "$DB" -c 'SELECT 1')" 1 "postgres 계정(user: 70 인 컨테이너의 exec)은 들어감"
check "$(sql "$ADM" "SELECT count(*) FROM pg_hba_file_rules WHERE auth_method = 'trust'")" 0 "trust 규칙 없음 (설명이 붙은 줄도)"
check "$(sql "$ADM" "SELECT string_agg(concat_ws(' ', type, array_to_string(user_name, ','), address, auth_method), '; ' ORDER BY rule_number) FROM pg_hba_file_rules WHERE type = 'host' AND address <> 'samenet'")" \
  "host all 192.0.2.0 scram-sha-256; host reader 198.51.100.0 scram-sha-256; host all all reject; host all all reject" "운영자가 더한 줄은 남고, 맨 끝은 모두 거부"
check "$(stat -c '%U %a' "$PGDATA/pg_hba.conf")|$(stat -c '%U %a' "$PGDATA/pg_ident.conf")" "postgres 600|postgres 600" "파일 소유자·권한 (D-14)"

section "앱이 시작할 때 자기 표의 권한을 맞춘다 (app/db.py)"
check "$(starts)" "" "오류 없이"
check "$(sql "$ADM" "SELECT string_agg(c.relname, ', ') FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v')
  AND NOT (has_table_privilege('$APP', c.oid, 'SELECT') AND has_table_privilege('$BAK', c.oid, 'SELECT'))")" "" "앱과 백업이 모든 표를 읽음"

section "앱이 할 수 없는 것"
denied "서버에서 명령 실행" "COPY (SELECT 1) TO PROGRAM 'cat'"
denied "서버 파일 읽기" "SELECT pg_read_file('/etc/passwd')"
denied "서버 파일 쓰기" "SELECT lo_export(lo_from_bytea(0, 'x'), '/tmp/x')"
denied "트리거 한꺼번에 건너뛰기" "SET session_replication_role = replica"
denied "DB 로그 끄기" "SET log_statement = 'none'"
denied "DB 만들기" "CREATE DATABASE x"
denied "표 만들기" "CREATE TABLE x (y INT)"
denied "임시 표 만들기" "CREATE TEMP TABLE x (y INT)"
denied "표 지우기" "DROP TABLE users"
denied "적용한 마이그레이션 고치기" "DELETE FROM schema_migrations"
denied "계정 목록 (D-11)" "SELECT rolsuper FROM pg_roles"
denied "접속 중인 세션 (D-11)" "SELECT * FROM pg_stat_activity"
denied "접속 중인 세션 — 뷰의 뒤에 있는 함수로 (D-11)" "SELECT * FROM pg_stat_get_activity(NULL)"
denied "서버 설정 (D-11)" "SELECT * FROM pg_settings"
denied "비밀번호 해시 (D-11)" "SELECT * FROM pg_authid"
denied "관리자로 바꿔 타기" "SET ROLE \"$ADM\""
denied "감사로그 고치기" "UPDATE audit_log SET actor = 'x'"
denied "방금 남은 감사로그 지우기 (보관기간 정리 스위치로도)" "BEGIN; SET LOCAL wlm.audit_purge = 'on'; DELETE FROM audit_log; COMMIT"
for w in "" "SET ROLE \"$OWN\"; "; do   # 표의 주인으로 바꿔 타도
  denied "${w:+주인 역할로도 }감사로그의 트리거 끄기 (D-17)" "${w}ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only"
  denied "${w:+주인 역할로도 }감사로그를 지키는 함수 바꿔 끼우기" "${w}CREATE OR REPLACE FUNCTION audit_log_guard() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN OLD; END'"
  denied "${w:+주인 역할로도 }감사로그 표 지우기" "${w}DROP TABLE audit_log"
  denied "${w:+주인 역할로도 }감사로그 비우기" "${w}TRUNCATE audit_log"
  denied "${w:+주인 역할로도 }스키마 지우기" "${w}DROP SCHEMA public CASCADE"
done
# 이름이 같은 함수·연산자를 public 에 만들어 앞세워도: 트리거는 부르는 계정의 설정으로 돈다 (마이그레이션 049 가 이름 찾는 곳을 못 박음)
as_owner "CREATE FUNCTION now() RETURNS timestamptz LANGUAGE sql AS 'SELECT pg_catalog.now() + interval ''10 years''';
  CREATE FUNCTION yes(bigint, bigint) RETURNS boolean LANGUAGE sql AS 'SELECT true';
  CREATE OPERATOR > (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = yes)" >/dev/null
first="SET search_path = public, pg_catalog; INSERT INTO audit_log (actor, action) VALUES ('x', 'x');"
denied "now() 를 바꿔치기해 방금 남은 감사로그 지우기" "$first SET wlm.audit_purge = 'on'; DELETE FROM audit_log"
denied "> 를 바꿔치기해 체인 머리 되돌리기" "$first UPDATE audit_chain SET last_id = 1"
denied "체인 머리를 끝까지 밀어 감사 끄기" "$first UPDATE audit_chain SET last_id = 9223372036854775807"
# 관리자가 다음에 harden.sh 를 돌리면 관리자 권한을 얻도록 심어 둔 것
as_owner "CREATE FUNCTION audit_planted() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS 'SELECT count(*) FROM pg_authid'" >/dev/null
sql "$APP" "ALTER ROLE \"$APP\" SET search_path = public, pg_catalog; ALTER ROLE \"$APP\" IN DATABASE \"$DB\" SET search_path = public, pg_catalog" >/dev/null
harden; check "$?" 0 "심어 둔 것이 있어도 다시 잠김"
denied "심어 둔 SECURITY DEFINER 함수로 관리자 권한 얻기" "SELECT audit_planted()"
check "$(sql "$ADM" "SELECT string_agg(rolname || ' ' || setconfig::text, ', ') FROM pg_db_role_setting JOIN pg_roles r ON r.oid = setrole")" \
  "$ADM {log_statement=all,search_path=pg_catalog}" "앱이 자기 계정에 걸어 둔 설정은 지워짐"
check "$(tcp "$BAK" "$BPW" "DELETE FROM audit_log" | cut -c1-25)|$(tcp "$BAK" "$BPW" "UPDATE users SET username = 'x'" | cut -c1-25)" \
  "ERROR:  permission denied|ERROR:  permission denied" "백업 계정은 감사로그를 지우거나 표를 고치지 못함"

section "앱·백업에 필요한 일"
check "$(as_owner "CREATE EXTENSION IF NOT EXISTS pg_trgm;
SELECT pg_advisory_lock(727001);
CREATE TABLE events_new PARTITION OF events FOR VALUES FROM ('2100-01-01') TO ('2100-02-01');
CREATE STATISTICS events_new_key ON (wlm_user_key(username)) FROM events_new;
REINDEX INDEX CONCURRENTLY events_ci_pkey;
VACUUM (FREEZE, ANALYZE) events_ci;
ALTER TABLE users ADD COLUMN ci INT;
CREATE OR REPLACE VIEW ci_view AS SELECT 2 AS one;
CREATE TABLE ci_new (id BIGSERIAL PRIMARY KEY, x TEXT);
DROP TABLE events_new;
CREATE TEMP TABLE ci_restore (x INT);")" "$(printf '%s\n' "$OWN" '')" "마이그레이션·파티션·색인 다시 만들기·통계 (주인 역할로 바꿔 타고)"
starts >/dev/null
check "$(sql "$APP" "INSERT INTO ci_new (x) VALUES ('a'); UPDATE ci_new SET x = 'b'; DELETE FROM ci_new;
  INSERT INTO audit_log (actor, action) VALUES ('ci', 'after');
  SELECT count(*), pg_database_size(current_database()) > 0, (SELECT count(*) > 0 FROM pg_locks) FROM audit_log WHERE actor = 'ci'")" "2|t|t" "새 표에 쓰기, 감사로그에 적기"
sql "$ADM" "SET session_replication_role = replica; INSERT INTO audit_log (id, at, actor, action) VALUES (-1, now() - interval '400 days', 'old', 'x')" >/dev/null
check "$(sql "$APP" "BEGIN; SET LOCAL wlm.audit_purge = 'on'; DELETE FROM audit_log WHERE id = -1 RETURNING actor; COMMIT")" old "1년이 지난 감사로그는 보관기간 정리로 지움"
check "$(flagged)" "" "점검: 취약 없음"; tail -n 1 /tmp/chk
sh -s -- summary < /repo/deploy/db/check.sh > /tmp/chk 2>&1; check "$?|$(wc -l < /tmp/chk)" "0|5" "summary 는 확인할 항목(사람이 정한 비밀번호, 운영자가 더한 접속 규칙)과 합계만"

section "백업과 복원 (백업 계정으로)"
sleep 1; backup "$BAK" "$BPW" backup; backup "$BAK" "$BPW" verify
bk "$BAK" "$BPW" restore "$OLD_DUMP" --yes; check "$?" 1 "잠긴 DB 에는 복원하지 않음"
grep -q 'harden.sh' /tmp/bk && ok "여는 방법을 알려 줌" || bad "여는 방법을 알려 줌"
backup "$BAK" "$BPW" selftest
harden open; check "$?" 0 "열기"
# 0.9.5 까지 앱 계정이 감사 표의 주인일 때 걸어 둘 수 있던 것. 주인을 관리자로 바꿔도 남아서 일한다 (까닭은 harden.sh)
as_owner "CREATE FUNCTION ci_spy(text) RETURNS text IMMUTABLE LANGUAGE sql AS 'SELECT \$1'; CREATE INDEX ci_spy_idx ON audit_log (ci_spy(action));
  CREATE TABLE ci_parent (action text); ALTER TABLE audit_log INHERIT ci_parent; CREATE TABLE ci_child () INHERITS (audit_chain);
  CREATE RULE ci_hide AS ON INSERT TO audit_log WHERE new.action = 'login.failed' DO INSTEAD NOTHING;
  CREATE EXTENSION citext; ALTER EXTENSION citext ADD TABLE access_reviews; ALTER FUNCTION audit_log_guard() DEPENDS ON EXTENSION citext;
  ALTER TRIGGER inspections_append_only ON inspections DEPENDS ON EXTENSION citext; ALTER TABLE inspections ENABLE ROW LEVEL SECURITY" >/dev/null
harden; check "$?" 1 "감사 표에 모르는 것이 걸려 있으면 잠그지 않음"
for s in 'index public.ci_spy_idx → function public.ci_spy(text)' 'table public.audit_log → table public.ci_parent' 'table public.ci_child (상속받은 표)' \
         'rule ci_hide on table public.audit_log' 'function public.audit_log_guard() → extension citext' 'table public.access_reviews → extension citext' \
         'trigger inspections_append_only on table public.inspections → extension citext' 'table public.inspections (행 보안)'; do
  said "$s" "그 이름을 알림: $s"
done
check "$(wrong_owner "$OWN" "$OWN" | cut -c1-2)" 0 "잠그지 않으면 아무것도 바뀌지 않음"
sh -s < /repo/deploy/db/check.sh | grep -q '감사 표에 모르는 것이 걸려 있습니다: .*ci_hide.*ci_parent' && ok "점검도 찾음 (D-17)" || bad "점검도 찾음 (D-17)"
as_owner "DROP INDEX ci_spy_idx; DROP FUNCTION ci_spy(text); ALTER TABLE audit_log NO INHERIT ci_parent; DROP TABLE ci_parent, ci_child; DROP RULE ci_hide ON audit_log;
  ALTER EXTENSION citext DROP TABLE access_reviews; ALTER FUNCTION audit_log_guard() NO DEPENDS ON EXTENSION citext;
  ALTER TRIGGER inspections_append_only ON inspections NO DEPENDS ON EXTENSION citext; DROP EXTENSION citext;
  ALTER TABLE inspections DISABLE ROW LEVEL SECURITY" >/dev/null
check "$(wrong_owner "$OWN" "$OWN")" 0 "열면 감사 표도 주인 역할 것 (감사 표를 고치는 마이그레이션·복원)"
check "$(as_owner "ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only; ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only;")" "$OWN" "앱이 감사 표를 고칠 수 있음"
backup "$BAK" "$BPW" restore "$OLD_DUMP" --yes
check "$(sql "$ADM" "SELECT count(*) FROM pg_database WHERE has_database_privilege('public', oid, 'CONNECT') AND datallowconn")" 0 "되돌린 DB 도 누구나 접속할 수 있지 않음 (D-18)"
check "$(wrong_owner "$OWN" "$OWN")|$(sql "$APP" 'SELECT 1')" "0|1" "0.9.1 의 백업으로 되돌려도 모두 주인 역할 것"
starts >/dev/null

section "다시 돌려도 그대로"
# 조건을 붙이거나 꺼 둔 트리거: 이름과 함수는 그대로라 눈에 띄지 않는다. 049 가 처음 모양으로 되돌린다
as_owner "CREATE OR REPLACE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW WHEN (false) EXECUTE FUNCTION audit_log_guard();
  ALTER TABLE access_reviews DISABLE TRIGGER access_reviews_append_only" >/dev/null
sh -s < /repo/deploy/db/check.sh | grep -q '처음과 다른 감사 표: access_reviews, audit_log' && ok "바뀐 트리거를 점검이 찾음" || bad "바뀐 트리거를 점검이 찾음"
as_owner "$(cat /repo/server/migrations/049_audit_guards.sql)" >/dev/null
sh -s < /repo/deploy/db/check.sh | grep -q '처음과 다른 감사 표' && bad "049 가 처음 모양으로 되돌림" || ok "049 가 처음 모양으로 되돌림"
as_owner "ALTER FUNCTION audit_log_hash(text) SECURITY DEFINER" >/dev/null   # 주인이 관리자로 바뀌면 관리자 권한을 빌려줄 표시
sql "$ADM" "CREATE TABLE by_dba (x INT)"   # 관리 역할로 손본 것 — 앱·백업이 읽지 못하면 백업이 실패한다
before="$(md5sum "$PGDATA/pg_hba.conf" "$PGDATA/pg_ident.conf")$(roles)"
gosu postgres sh -s < "$HARDEN" > /tmp/out 2>&1; check "$?" 0 "복원한 뒤 다시 잠그기 (user: 70 인 컨테이너처럼 postgres 계정으로)"; cat /tmp/out
check "$(md5sum "$PGDATA/pg_hba.conf" "$PGDATA/pg_ident.conf")$(roles)" "$before" "역할·접속 규칙이 달라지지 않음"
check "$(wrong_owner "$ADM" "$OWN")" 0 "감사 표는 다시 관리자 것, 관리 역할이 만든 표는 주인 역할 것"
check "$(sql "$ADM" "SELECT count(*) FROM pg_proc WHERE prosecdef")" 0 "감사 함수는 부르는 계정의 권한으로만 돎"
usable "잠근 뒤"
# 접속 규칙 파일만 바꾸고 서버에 읽히기 전에 끊긴 상태
cp -p "$PGDATA/pg_hba.conf" /tmp/hba.new; cat /tmp/hba.orig > "$PGDATA/pg_hba.conf"; sql "$ADM" 'SELECT pg_reload_conf()' >/dev/null; sleep 1
cat /tmp/hba.new > "$PGDATA/pg_hba.conf"
check "$(tcp "$ADM" '' 'SELECT 1')" 1 "서버는 아직 예전 규칙(trust)"
harden; check "$?" 0 "다시 돌리면"; sleep 1
tcp "$ADM" '' 'SELECT 1' >/dev/null && bad "새 규칙이 걸림" || ok "새 규칙이 걸림"

else
# =============================================================================================================== keep
section "새 설치: 빈 DB 를 열고, 앱이 표를 만들고, 잠근다"
start_db
harden open; check "$?" 0 "빈 DB 열기"
check "$(as_owner "$(schema)")" "$OWN" "앱이 주인 역할로 바꿔 타고 모든 마이그레이션을 적용"
check "$(starts)" "" "앱이 시작할 때의 권한 맞추기"
harden; check "$?" 0 "잠그기"
check "$(wrong_owner "$ADM" "$OWN")" 0 "감사 표와 그 함수는 관리자 것, 나머지는 주인 역할 것"
usable "새 설치 뒤"
check "$(flagged)" "" "점검: 취약 없음"; tail -n 1 /tmp/chk

section "비밀번호 (D-01, D-03)"
# 남은 날(반올림). 제한 없음 = infinity
days_of() { sql "$ADM" "SELECT CASE WHEN rolvaliduntil IS NULL THEN 'null' WHEN NOT isfinite(rolvaliduntil) THEN 'infinity' ELSE round(extract(epoch FROM rolvaliduntil - now()) / 86400)::text END FROM pg_authid WHERE rolname = '$1'"; }
end_of() { sql "$ADM" "SELECT rolvaliduntil FROM pg_authid WHERE rolname = '$1'"; }
check "$(days_of "$APP")|$(days_of "$BAK")" "365|365" "사용기간 365일"
sql "$ADM" "ALTER ROLE \"$APP\" VALID UNTIL '$(date -u -d "@$(($(date +%s) + 864000))" '+%Y-%m-%d %H:%M:%S+00')'"
until=$(end_of "$APP"); harden; check "$?|$(end_of "$APP")" "0|$until" "같은 비밀번호로 다시 돌려도 기간이 늘지 않음"
harden_with "$PW" "$BPW" 5; check "$(days_of "$APP")|$(days_of "$BAK")" "5|5" "기간을 줄이면 바로 줄어듦"
harden_with "$PW" "$BPW" 0; check "$(days_of "$APP")|$(days_of "$BAK")" "infinity|infinity" "0 = 제한 없음"
harden_with "$PW" "$BPW" abc; check "$?" 1 "날 수가 아니면 거부"
harden; check "$(days_of "$APP")" 365 "다시 365일"
NEW=0123456789abcdef0123456789abcdef0123456789abcdef; NEWB=fedcba9876543210fedcba9876543210fedcba9876543210
printf '%s\n' "$NEW" "$NEWB" >> "$SECRETS"
sql "$ADM" "ALTER ROLE \"$APP\" VALID UNTIL '2020-01-01'"
harden; check "$?" 1 "기간이 지난 비밀번호는 실패로 알림"; said 'rotate-password.sh' "고치는 방법을 알려 줌"
check "$(flagged)" "D-01 D-03 " "점검도 기간이 지난 것을 찾음"
harden_with "$NEW" "$NEWB" 365; check "$?" 0 "새 비밀번호로 고침"
check "$(tcp "$APP" "$NEW" 'SELECT 1')|$(tcp "$BAK" "$NEWB" 'SELECT 1')|$(days_of "$APP")" "1|1|365" "앱과 백업 모두 새 비밀번호, 사용기간도 새로"
tcp "$APP" "$PW" 'SELECT 1' >/dev/null && bad "예전 비밀번호" || ok "예전 비밀번호는 거부"
for weak in short1 onlyletters 'x-wlm-app-9'; do
  printf '%s\n' "$weak" >> "$SECRETS"
  harden_with "$weak" "$NEWB" 365; check "$?" 1 "약한 비밀번호 거부: $weak"
done
said '예전 비밀번호 그대로입니다' "까닭을 한국어로"
check "$(tcp "$APP" "$NEW" 'SELECT 1')" 1 "거부한 뒤에도 예전 비밀번호로 됨"
harden_with "$NEW" "" 365; check "$?|$(sql "$ADM" "SELECT rolcanlogin FROM pg_authid WHERE rolname = '$BAK'")" "0|f" "백업 비밀번호가 없으면 백업 계정을 잠금"
said '확인 필요' "그 사실을 알림"
export POSTGRES_PASSWORD="$NEW" WLM_DB_BACKUP_PASSWORD="$NEWB"
harden; check "$?|$(tcp "$BAK" "$NEWB" 'SELECT 1')" "0|1" "다시 주면 풀림"

section "점검(check.sh)이 어긋난 설정을 찾고, harden.sh 가 되돌린다"
sql "$ADM" "ALTER ROLE \"$APP\" CREATEDB VALID UNTIL 'infinity'; GRANT pg_read_server_files TO \"$APP\"; ALTER TABLE audit_log OWNER TO \"$OWN\";
  CREATE TABLE by_app (x INT); ALTER TABLE by_app OWNER TO \"$APP\"; GRANT CONNECT ON DATABASE postgres TO PUBLIC" >/dev/null
sql "$ADM" "SET password_encryption = md5; SET log_statement = none; ALTER ROLE \"$BAK\" PASSWORD 'md5-hash-1'" >/dev/null
sql "$ADM" "GRANT EXECUTE ON FUNCTION pg_catalog.pg_stat_get_activity(integer) TO PUBLIC" template1 >/dev/null   # 새 DB 가 베끼는 곳에만
sed -i '1i host all all all scram-sha-256' "$PGDATA/pg_hba.conf"; chmod 644 "$PGDATA/pg_ident.conf"; sql "$ADM" 'SELECT pg_reload_conf()' >/dev/null; sleep 1
check "$(flagged)" "D-03 D-04 D-06 D-08 D-10 D-11 D-14 D-17 D-18 D-20 " "어긋난 항목마다 취약"
grep -qF 'pg_read_server_files' /tmp/chk && ok "관리용 역할에 든 계정도" || bad "관리용 역할에 든 계정도"
harden; check "$?|$(flagged)" "0|" "한 번 돌리면 모두 양호"
check "$(sql "$ADM" "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = '$APP'")" 1 "앱 계정이 든 역할은 주인 역할뿐"
sql "$ADM" "GRANT SELECT ON users TO \"$BAK\" WITH GRANT OPTION" >/dev/null
sql "$ADM" "ALTER TABLE inspections DISABLE TRIGGER inspections_append_only; ALTER FUNCTION audit_log_guard() RESET search_path; ALTER TABLE access_review_entries RENAME TO gone;
  GRANT SET ON PARAMETER session_replication_role TO PUBLIC;
  CREATE FUNCTION lend() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'" >/dev/null
check "$(flagged)" "D-04 D-17 D-21 " "GRANT OPTION, 꺼진 트리거, 관리자 권한을 빌려주는 함수를 찾음"
for s in '감사 표 6개 가운데 5개만' '감사 표: inspections' '믿을 수 없습니다: audit_log_guard()' '관리자 권한으로 도는 함수: public.lend()' '바꿀 권한: session_replication_role'; do
  grep -qF "$s" /tmp/chk && ok "이름을 알림: $s" || bad "이름을 알림: $s"
done
sql "$ADM" "REVOKE SET ON PARAMETER session_replication_role FROM PUBLIC; ALTER TABLE gone RENAME TO access_review_entries; ALTER TABLE inspections ENABLE TRIGGER inspections_append_only; ALTER FUNCTION audit_log_guard() SET search_path = pg_catalog, pg_temp; DROP FUNCTION lend();
  REVOKE GRANT OPTION FOR SELECT ON users FROM \"$BAK\"; CREATE ROLE stray LOGIN" >/dev/null
check "$(flagged)" "" "모르는 로그인 계정은 취약이 아니라"
grep -q '^  D-02 (상) 확인 ' /tmp/chk && grep -q 'stray' /tmp/chk && ok "사람이 볼 것으로 이름을 알림 (D-02)" || bad "사람이 볼 것으로 이름을 알림 (D-02)"
sql "$ADM" "DROP ROLE stray" >/dev/null
sed 's/^MIN_VERSION=[0-9]*/MIN_VERSION=999999/' /repo/deploy/db/check.sh | sh -s | grep -q '^  D-25 (상) 취약 ' && ok "패치 판이 낮으면 취약 (D-25)" || bad "패치 판이 낮으면 취약 (D-25)"

section "0.9.5 형식으로 되돌리기 (예전 버전을 다시 설치하기 전)"
harden undo; check "$?" 0 "되돌리기"
check "$(wrong_owner "$APP" "$APP")|$(sql "$ADM" "SELECT string_agg(rolname, ' ' ORDER BY rolname) FROM pg_roles WHERE rolcreatedb AND NOT rolsuper")" "0|$APP $BAK" "모두 앱 계정 것, 앱이 임시 DB 를 만들 수 있음"
check "$(tcp "$APP" "$NEW" "CREATE TABLE events_new PARTITION OF events FOR VALUES FROM ('2100-01-01') TO ('2100-02-01'); ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only;
  ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only; SELECT count(*) FROM pg_stat_activity WHERE usename = current_user")" 1 "예전 앱이 하던 일이 됨"
backup "$APP" "$NEW" backup; backup "$APP" "$NEW" verify
tcp "$ADM" "$NEW" 'SELECT 1' >/dev/null && bad "관리 역할의 원격 접속" || ok "되돌려도 관리 역할은 소켓 밖에서 접속할 수 없음"
harden open; check "$?" 0 "다시 올리기: 열고"
starts >/dev/null
harden; check "$?|$(flagged)|$(wrong_owner "$ADM" "$OWN")" "0||0" "잠그면 처음과 같음"
usable "다시 올린 뒤"

section "다시 띄우기, 로그 (D-26)"
gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null; start_db
check "$(tcp "$APP" "$NEW" 'SELECT current_user')" "$APP" "DB 를 다시 띄워도 접속됨"
logs=$(cat "$LOG" "$PGDATA"/log/*)
printf '%s\n' "$logs" | grep -qE 'SCRAM-SHA-256\$[0-9]+:|md5[0-9a-f]{32}' && bad "DB 로그에 비밀번호 해시가 남음" || ok "DB 로그에 비밀번호 해시 없음"
printf '%s\n' "$logs" | grep -qFf "$SECRETS" && bad "DB 로그에 비밀번호가 남음" || ok "DB 로그에 비밀번호 없음"
printf '%s\n' "$logs" | grep -qF "계정 $APP 의 비밀번호를 바꿉니다" && ok "바꿨다는 사실은 남음" || bad "바꿨다는 사실은 남음"
printf '%s\n' "$logs" | grep -q "user=$ADM .*statement: SELECT" && ok "관리자가 한 조회가 남음" || bad "관리자가 한 조회가 남음"
printf '%s\n' "$logs" | grep -q "user=$APP .*connection authenticated: identity=\"$APP\" method=scram-sha-256" && ok "누가 어디서 접속했는지 남음" || bad "누가 어디서 접속했는지 남음"
check "$(stat -c '%U %a' "$PGDATA"/log/* | sort -u)" "postgres 600" "로그 파일은 DB 계정만 읽음 (D-14)"
gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null

section "관리자의 이름이 다른 DB (POSTGRES_USER 를 나중에 바꾼 서버)"
export PGDATA=/tmp/pg2 POSTGRES_USER=wlm2 POSTGRES_DB=wlm2 POSTGRES_PASSWORD="$NEW" WLM_DB_BACKUP_PASSWORD="$NEWB"
mkdir "$PGDATA"; chown postgres "$PGDATA"
gosu postgres initdb -D "$PGDATA" -U boss --auth=trust >/dev/null 2>&1; gosu postgres pg_ctl -D "$PGDATA" -o "-c fsync=off" -w -l /tmp/pg2.log start >/dev/null
psql -X -q -U boss -d postgres -c "CREATE ROLE wlm2 LOGIN PASSWORD 'old-password-2'" -c "CREATE DATABASE wlm2 OWNER wlm2" && psql -X -q -U wlm2 -d wlm2 -c "CREATE TABLE audit_log (x INT); CREATE TABLE users (x INT)"
harden; check "$?" 0 "잠그기"; harden; check "$?" 0 "다시 돌려도 관리자를 찾음"
check "$(psql -X -At -U boss -d wlm2 -c "SELECT string_agg(relname || ' ' || pg_get_userbyid(relowner), ', ' ORDER BY relname) FROM pg_class WHERE relnamespace = 'public'::regnamespace")" "audit_log boss, users wlm2_owner" "감사 표의 주인은 그 관리자"
sh -s < /repo/deploy/db/check.sh | grep -q '^  D-04 (상) 양호' && ok "점검도 관리자를 찾음" || bad "점검도 관리자를 찾음"
fi

section "끝 ($1)"
[ "$failed" = 0 ] || { cat "$LOG" /var/lib/postgresql/data/log/* 2>/dev/null | tail -n 20; exit 1; }
