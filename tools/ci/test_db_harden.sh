#!/bin/sh
# deploy/db/harden.sh(앱 역할의 관리자 권한 떼기·trust 없애기) 시험 — postgres:17-alpine 컨테이너 하나 안에서 실제 DB 로. 1분 안팎.
#   sh tools/ci/test_db_harden.sh        (리눅스 CI·윈도 Git Bash 모두. 망·볼륨을 쓰지 않고 끝나면 컨테이너를 지운다)
#
# 스키마는 저장소의 마이그레이션 그대로, 역할 이름·비밀번호는 일부러 까다로운 글자로. 끊김(잘린 스크립트·DB 가 죽음·중간 오류)
# 뒤에도 DB 를 쓸 수 있고 다시 돌리면 이어지는지, 전환한 뒤 앱·백업·복원에 필요한 일이 되는지 본다.
set -u

if [ "${1:-}" != inside ]; then
  export MSYS_NO_PATHCONV=1   # Git Bash 가 컨테이너 안 경로(/repo)를 윈도 경로로 바꾸지 않게
  repo=$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))
  exec docker run --rm --init --name "wlm-db-harden-test-$$" --network none --memory 400m -v "$repo:/repo:ro" \
    --entrypoint sh postgres:17-alpine /repo/tools/ci/test_db_harden.sh inside
fi

# ------------------------------------------------------------------ 컨테이너 안 (root)
POSTGRES_PASSWORD=$(printf 'p\047a"s$ s')   # p'a"s$ s
export POSTGRES_USER=wlm-app POSTGRES_DB=wlm_ci POSTGRES_PASSWORD
APP=$POSTGRES_USER DB=$POSTGRES_DB ADM=wlm-app_dba
HARDEN=/repo/deploy/db/harden.sh
LOG=/tmp/db.log
failed=0

ok() { echo "  통과: $1"; }
bad() { echo "  실패: $1"; failed=1; }
check() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (기대 '$2', 실제 '$1')"; fi; }
sql() { psql -X -q -At -v ON_ERROR_STOP=1 -h /run/postgresql -U "$1" -d "$DB" -c "$2" 2>&1; }   # 소켓으로
tcp() { PGPASSWORD="$2" psql -X -q -At -w -h 127.0.0.1 -U "$1" -d "$DB" -c "$3" 2>&1; }  # 앱·백업처럼 비밀번호로
denied() { if out=$(sql "$APP" "$2"); then bad "$1 (막히지 않음: $out)"; else ok "$1"; fi; }
harden() { sh -s < "$HARDEN" > /tmp/out 2>&1; }

start_db() {
  docker-entrypoint.sh postgres -c shared_buffers=16MB -c fsync=off -c log_statement=ddl -c log_connections=on >> "$LOG" 2>&1 &
  for _ in $(seq 1 300); do pg_isready -q -h 127.0.0.1 && return; sleep 0.1; done
  cat "$LOG"; echo "DB 가 뜨지 않음"; exit 1
}
usable() { check "$(sql "$APP" "SELECT count(*) FROM audit_log WHERE actor = 'ci'")" 1 "$1: 앱 역할로 DB 를 그대로 쓸 수 있음"; }
is_super() { sql "$APP" 'SELECT rolsuper FROM pg_roles WHERE rolname = current_user'; }
roles() { sql "$APP" "SELECT string_agg(rolname, ' ' ORDER BY rolname) FROM pg_roles WHERE rolname LIKE 'wlm%'"; }

echo "== 0.9.1 처럼 띄운 DB (앱 역할이 superuser)"
start_db
{
  echo "CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());"
  for f in /repo/server/migrations/*.sql; do printf 'BEGIN;\n\\i %s\nCOMMIT;\n' "$f"; done
  cat <<'SQL'
INSERT INTO schema_migrations VALUES ('ci');
CREATE TABLE events_ci PARTITION OF events FOR VALUES FROM ('2000-01-01') TO ('2100-01-01');
CREATE STATISTICS events_ci_key ON (wlm_user_key(username)) FROM events_ci;
CREATE SEQUENCE ci_seq;
CREATE VIEW ci_view AS SELECT 1 AS one;
INSERT INTO audit_log (actor, action) VALUES ('ci', 'before');
CREATE ROLE postgres_probe SUPERUSER LOGIN;   -- 앱 역할로 붙은 연결은 전환이 끊으므로 다른 역할로 들여다본다
SQL
} | PGOPTIONS='-c client_min_messages=warning' psql -X -q -v ON_ERROR_STOP=1 -U "$APP" -d "$DB" >/dev/null || { echo "스키마를 만들지 못함"; exit 1; }
createdb -U "$APP" "${DB}_restore_check"   # 끊긴 복구 시험이 남긴 임시 DB
check "$(is_super)" t "전환 전 앱 역할은 superuser"
export PGHOST=127.0.0.1 PGUSER="$APP" PGPASSWORD="$POSTGRES_PASSWORD" PGDATABASE="$DB" WLM_BACKUP_DIR=/tmp/backups WLM_BACKUP_CONFIG_DIR=/none WLM_BACKUP_PGDATA_DIR="$PGDATA"
BACKUP=/repo/deploy/backup/backup.sh
sh "$BACKUP" backup > /tmp/bk 2>&1 || { cat /tmp/bk; bad "전환 전 백업"; }
OLD_DUMP=$(ls /tmp/backups/*.dump)
unset PGHOST PGUSER PGPASSWORD PGDATABASE

echo "== 중간에 끊기거나 실패해도 예전 그대로"
size=$(wc -c < "$HARDEN")
for n in 3000 4000 5000 6000 7000 8000 $((size - 6)) $((size - 2)); do head -c "$n" "$HARDEN" | sh -s >/dev/null 2>&1; done
check "$(is_super)|$(roles)" "t|wlm-app" "잘린 스크립트는 한 줄도 돌지 않음"

# 거의 끝(통계 소유자)에서 오류 → 이름 바꾸기까지 모두 되돌아감
sql "$APP" "CREATE FUNCTION pg_temp.x() RETURNS int LANGUAGE sql AS 'SELECT 1'; CREATE SCHEMA ci;
  CREATE FUNCTION ci.boom() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION \$\$ci boom\$\$; END';
  CREATE EVENT TRIGGER ci_boom ON ddl_command_start WHEN TAG IN ('ALTER STATISTICS') EXECUTE FUNCTION ci.boom()"
harden; check "$?" 1 "중간 오류는 종료 코드 1"
grep -q '바뀐 것은 없고' /tmp/out && ok "까닭을 한국어로" || { bad "까닭을 한국어로"; cat /tmp/out; }
check "$(is_super)|$(roles)" "t|wlm-app" "역할은 그대로, 임시 역할이 남지 않음"
usable "중간 오류 뒤"
sql "$APP" "DROP EVENT TRIGGER ci_boom; DROP SCHEMA ci CASCADE" >/dev/null

# 트랜잭션 도중 DB 가 죽음 (전원·컨테이너 강제 종료)
psql -X -q -U postgres_probe -d "$DB" -c 'BEGIN' -c 'LOCK TABLE users' -c 'SELECT pg_sleep(30)' >/dev/null 2>&1 &
sleep 0.5
harden & hpid=$!
for _ in $(seq 1 50); do
  [ "$(sql postgres_probe "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE 'ALTER TABLE users %'")" = 1 ] && break; sleep 0.1
done
check "$(sql postgres_probe "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE 'ALTER TABLE users %'")" 1 "소유자를 넘기는 중에"
gosu postgres pg_ctl -D "$PGDATA" -m immediate stop >/dev/null; wait "$hpid"; check "$?" 1 "DB 가 죽으면 종료 코드 1"
start_db
check "$(is_super)|$(roles)" "t|wlm-app" "다시 뜬 DB 는 전환 전 그대로"
usable "DB 가 죽은 뒤"

# 역할은 나눴는데 접속 규칙에서 실패 (= 그 사이에서 끊긴 것과 같은 상태)
cp -p "$PGDATA/pg_hba.conf" /tmp/hba.orig
echo 'host all all not-an-address/99 trust' >> "$PGDATA/pg_hba.conf"
cp -p "$PGDATA/pg_hba.conf" /tmp/hba.broken
sql "$APP" 'SELECT pg_sleep(60)' >/dev/null &   # 멈추지 않은 api 의 연결 — 그대로 두면 superuser 로 남는다
sleep 0.3
harden; check "$?" 1 "잘못된 줄이 있는 pg_hba.conf 는 종료 코드 1"
grep -q '예전 규칙으로 되돌렸습니다' /tmp/out && ok "까닭을 한국어로" || { bad "까닭을 한국어로"; cat /tmp/out; }
cmp -s "$PGDATA/pg_hba.conf" /tmp/hba.broken && ok "pg_hba.conf 를 되돌림" || bad "pg_hba.conf 를 되돌림"
check "$(is_super)" f "역할은 나눠진 채"
check "$(sql postgres_probe "SELECT count(*) FROM pg_stat_activity WHERE usename = '$ADM' AND backend_type = 'client backend'")" 0 "예전 권한으로 붙어 있던 연결이 남지 않음"
usable "접속 규칙 실패 뒤"
cat /tmp/hba.orig > "$PGDATA/pg_hba.conf"

echo "== 다시 돌리면 이어서 끝남"
printf '%s\n' 'host all all 192.0.2.0/24 trust  # 잠깐' 'host all reader 198.51.100.0/24 scram-sha-256' >> "$PGDATA/pg_hba.conf"   # 운영자가 더한 줄
harden; check "$?" 0 "전환"; cat /tmp/out
check "$(sql "$APP" "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = current_user")" "f|t|f|f|f" "앱 역할은 일반 역할(임시 DB 만들기만)"
check "$(roles)" "wlm-app wlm-app_dba" "관리 역할 하나만 더 있음"
check "$(sql "$ADM" "SELECT rolsuper, (SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = current_user) FROM pg_roles WHERE rolname = current_user")" "t|t" "관리 역할은 비밀번호 없음 (소켓으로만)"
check "$(sql "$ADM" "SELECT count(*) FROM (SELECT relowner AS o, 'pg_class'::regclass AS k, oid FROM pg_class WHERE relnamespace = 'public'::regnamespace
    UNION ALL SELECT proowner, 'pg_proc'::regclass, oid FROM pg_proc WHERE pronamespace = 'public'::regnamespace
    UNION ALL SELECT stxowner, 'pg_statistic_ext'::regclass, oid FROM pg_statistic_ext) x
  WHERE pg_get_userbyid(o) <> '$APP' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = k AND d.objid = x.oid AND d.deptype = 'e')")" 0 "테이블·파티션·시퀀스·뷰·함수·통계가 모두 앱 역할 것"
check "$(sql "$APP" "SELECT string_agg(datname, ' ' ORDER BY datname) FROM pg_database WHERE pg_get_userbyid(datdba) = current_user")" "wlm_ci wlm_ci_restore_check" "DB 도 (끊긴 복구 시험의 임시 DB 까지)"

echo "== 접속 규칙"
check "$(tcp "$APP" "$POSTGRES_PASSWORD" 'SELECT 1')" 1 "비밀번호는 그대로 (따옴표가 든 것도)"
tcp "$APP" wrong 'SELECT 1' >/dev/null && bad "틀린 비밀번호" || ok "틀린 비밀번호는 거부"
tcp "$APP" '' 'SELECT 1' >/dev/null && bad "비밀번호 없는 127.0.0.1" || ok "비밀번호 없는 127.0.0.1 은 거부"
tcp "$ADM" "$POSTGRES_PASSWORD" 'SELECT 1' >/dev/null && bad "관리 역할의 원격 접속" || ok "관리 역할은 소켓 밖에서 접속할 수 없음"
gosu nobody psql -X -w -U "$ADM" -d "$DB" -c 'SELECT 1' >/dev/null 2>&1 && bad "다른 OS 계정" || ok "컨테이너의 다른 OS 계정은 거부"
check "$(gosu postgres psql -X -At -U "$ADM" -d "$DB" -c 'SELECT 1')" 1 "postgres 계정(user: 70 인 컨테이너의 exec)은 들어감"
check "$(sql "$ADM" "SELECT count(*) FROM pg_hba_file_rules WHERE auth_method = 'trust'")" 0 "trust 규칙 없음 (설명이 붙은 줄도)"
check "$(sql "$ADM" "SELECT count(*) FROM pg_hba_file_rules WHERE user_name = '{reader}'")" 1 "운영자가 더한 줄은 남음"
check "$(stat -c '%U %a' "$PGDATA/pg_hba.conf")|$(stat -c '%U %a' "$PGDATA/pg_ident.conf")" "postgres 600|postgres 600" "파일 소유자·권한"
grep -qE 'SCRAM-SHA|p.a.s\$ s' "$LOG" && bad "DB 로그에 비밀번호·해시가 남음" || ok "DB 로그에 비밀번호·해시 없음"

echo "== 앱이 할 수 없어진 것"
denied "서버에서 명령 실행" "COPY (SELECT 1) TO PROGRAM 'cat'"
denied "서버 파일 읽기" "SELECT pg_read_file('/etc/passwd')"
denied "서버 파일 쓰기" "SELECT lo_export(lo_from_bytea(0, 'x'), '/tmp/x')"
denied "트리거 한꺼번에 건너뛰기" "SET session_replication_role = replica"
denied "DB 로그 끄기" "SET log_statement = 'none'"
denied "감사로그 고치기 (예전부터)" "UPDATE audit_log SET actor = 'x'"

echo "== 앱·백업에 필요한 일"
check "$(PGOPTIONS='-c client_min_messages=warning' psql -X -q -At -v ON_ERROR_STOP=1 -U "$APP" -d "$DB" 2>&1 <<'SQL'
CREATE EXTENSION IF NOT EXISTS pg_trgm;
SELECT pg_advisory_lock(727001);
CREATE TABLE events_new PARTITION OF events FOR VALUES FROM ('2100-01-01') TO ('2100-02-01');
CREATE STATISTICS events_new_key ON (wlm_user_key(username)) FROM events_new;
REINDEX INDEX CONCURRENTLY events_ci_pkey;
VACUUM (FREEZE, ANALYZE) events_ci;
ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only;
ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only;
ALTER TABLE users ADD COLUMN ci INT;
CREATE OR REPLACE VIEW ci_view AS SELECT 2 AS one;
DROP TABLE events_new;
INSERT INTO audit_log (actor, action) VALUES ('ci', 'after');
SELECT count(*), pg_database_size(current_database()) > 0, (SELECT count(*) > 0 FROM pg_locks) FROM audit_log WHERE actor = 'ci';
SQL
)" "$(printf '\n2|t|t')" "마이그레이션·파티션·색인 다시 만들기·통계·기록"
tables=$(sql "$ADM" "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
export PGHOST=127.0.0.1 PGUSER="$APP" PGPASSWORD="$POSTGRES_PASSWORD" PGDATABASE="$DB"
run_backup() { sh "$BACKUP" "$@" > /tmp/bk 2>&1; rc=$?; [ "$rc" = 0 ] || tail -n 5 /tmp/bk; check "$rc" 0 "backup.sh $1 (일반 역할로)"; }
sleep 1; run_backup backup; run_backup verify
run_backup restore "$OLD_DUMP" --yes
check "$(sql "$APP" "SELECT count(*) FROM audit_log WHERE actor = 'ci'")|$(sql "$ADM" "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner = '$APP'")" "1|$tables" \
  "전환 전 백업으로 되돌림 — 모두 앱 역할 것"
run_backup selftest
unset PGHOST PGUSER PGPASSWORD PGDATABASE

echo "== 다시 돌려도 그대로"
sql "$ADM" "CREATE TABLE by_dba (x INT)"   # 관리 역할로 손본 것 — 앱·백업이 읽지 못하면 백업이 실패한다
before="$(md5sum "$PGDATA/pg_hba.conf" "$PGDATA/pg_ident.conf")$(roles)"
gosu postgres sh -s < "$HARDEN" > /tmp/out 2>&1; check "$?" 0 "복원한 뒤 다시 (user: 70 인 컨테이너처럼 postgres 계정으로)"; cat /tmp/out
check "$(md5sum "$PGDATA/pg_hba.conf" "$PGDATA/pg_ident.conf")$(roles)" "$before" "역할·접속 규칙이 달라지지 않음"
check "$(sql "$APP" "SELECT tableowner FROM pg_tables WHERE tablename = 'by_dba'")" "$APP" "관리 역할이 만든 테이블은 앱 역할로"
# 접속 규칙 파일만 바꾸고 서버에 읽히기 전에 끊긴 상태
cp -p "$PGDATA/pg_hba.conf" /tmp/hba.new; cat /tmp/hba.orig > "$PGDATA/pg_hba.conf"; sql "$ADM" 'SELECT pg_reload_conf()' >/dev/null; sleep 1
cat /tmp/hba.new > "$PGDATA/pg_hba.conf"
check "$(tcp "$ADM" '' 'SELECT 1')" 1 "서버는 아직 예전 규칙(trust)"
harden; check "$?" 0 "다시 돌리면"; sleep 1
tcp "$ADM" '' 'SELECT 1' >/dev/null && bad "새 규칙이 걸림" || ok "새 규칙이 걸림"
gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null; start_db
check "$(tcp "$APP" "$POSTGRES_PASSWORD" 'SELECT current_user')" "$APP" "DB 를 다시 띄워도 접속됨"

if [ "$failed" = 0 ]; then echo "DB 권한 나누기 시험 통과"; exit 0; fi
echo "DB 권한 나누기 시험 실패"; tail -n 20 "$LOG"; exit 1
