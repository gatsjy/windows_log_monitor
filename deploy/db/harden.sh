#!/bin/sh
# DB 계정·권한·접속 규칙 — 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드(KISA, 2026)의 DBMS 항목에 맞춘다.
# 주석의 D-번호가 그 항목이다. 점검은 deploy/db/check.sh, 항목별 판단과 근거는 docs/DB-SECURITY.md.
# db 컨테이너 안에서 돈다. install.sh 가 새 설치·업그레이드 때마다 부른다. 손으로 할 때(설치 폴더에서):
#
#   docker compose -f docker-compose.yml exec -T db sh -s         < deploy/db/harden.sh   # 평소 상태로 잠근다 (운영 중에도 된다)
#   docker compose -f docker-compose.yml exec -T db sh -s -- open < deploy/db/harden.sh   # 새 버전을 띄우거나 백업을 복원하기 전
#   docker compose -f docker-compose.yml exec -T db sh -s -- undo < deploy/db/harden.sh   # 0.9.5 이하로 되돌리기 전
#
# open·undo 는 api·backup 을 멈추고 한다(남은 연결을 끊는다). open 뒤에는 꼭 다시 잠근다 — 열린 동안은 앱 쪽이 감사 표의 주인이다.
#
# 계정은 하는 일마다 하나다 (D-02 불필요한 계정, D-04 관리자 권한, D-06 공용 계정). 이름은 POSTGRES_USER(기본 wlm)로 만든다.
#   wlm         앱(api). 표를 읽고 쓰기만 한다. 표를 만들거나 지우지 못하고, 감사 표는 넣고 읽기만 한다
#   wlm_backup  백업. 읽기, 백업 결과를 감사로그에 적기, 복구 시험용 임시 DB 만들기(CREATEDB)
#   wlm_owner   앱이 쓰는 표의 주인. 로그인할 수 없다. 앱이 표·월 파티션을 만들 때만 SET ROLE 로 바꿔 탄다 (app/db.py connect_owner)
#   wlm_dba     관리자(superuser). 비밀번호가 없어 이 컨테이너 안의 root·postgres 만 쓴다: exec db psql -U wlm_dba -d wlm
#               DB 와 감사 표의 주인 — 앱 계정이 침해돼도 감사 기록을 지키는 트리거를 끄거나 표를 지우지 못한다 (D-17)
#
# postgres 이미지는 POSTGRES_USER 를 superuser 로 만들고, 처음 만든 역할은 superuser 를 뗄 수 없다(PostgreSQL 제약). 그래서 그 역할의
# 이름을 <이름>_dba 로 바꾸고 같은 이름·같은 비밀번호의 일반 역할을 새로 만든다. .env·접속 주소는 그대로다 (ADR-075, ADR-086).
#
# 다시 돌려도 된다(다른 것만 고친다). 실패하면 까닭을 적고 1. 순서는 역할·주인(한 트랜잭션) → 접속 규칙(실패하면 예전 파일로) →
# 비밀번호(한 트랜잭션)다. 비밀번호가 마지막이라 앞에서 실패하면 예전 비밀번호로 그대로 접속된다.
# 시험: tools/ci/test_db_harden.sh

set -eu
umask 077
# search_path: 관리자로 도는 동안 앱 쪽이 public 에 만들어 둔 같은 이름의 함수·연산자를 부르지 않게. public 의 것은 이름을 다 적는다
export PGCLIENTENCODING=UTF8 PGOPTIONS='-c search_path=pg_catalog'

q() { psql -X -q -At -v ON_ERROR_STOP=1 "$@"; }
die() { echo "DB 권한 설정 실패: $*" >&2; exit 1; }

# 그 역할로 남아 있는 연결 끊기: <접속할 역할> <끊을 역할>…
# 멈춘 api 가 서버에 남긴 긴 쿼리는 표를 잠그고 있고, 역할을 나누기 전에 붙은 연결은 나눈 뒤에도 superuser 로 남는다
drop_sessions() {
  login=$1
  shift
  for r in "$@"; do
    printf '%s\n' "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
                    WHERE usename = :'r' AND backend_type = 'client backend' AND pid <> pg_backend_pid();" \
      | q -U "$login" -d "$db" -v r="$r" >/dev/null || return 1
  done
}

# 역할·주인·권한: <접속할 역할> <역할을 나눌지 t|f>. 한 트랜잭션이라 중간에 끊기면 아무것도 바뀌지 않는다.
# home = 앱 표의 주인, seal = DB 와 감사 표의 주인, spare = 복구 시험·복원용 임시 DB 의 주인, from = 가진 것을 넘길 역할
roles_and_owners() {
  q -U "$1" -d "$db" -1 -v split="$2" -v app="$app" -v adm="$adm" -v own="$own" -v bak="$bak" -v tmp="${app}_split_tmp" -v db="$db" \
    -v lock="$lock" -v open="$open" -v undo="$undo" -v from="$from" -v home="$home" -v seal="$seal" -v spare="$spare" \
    -v sealed='{audit_log,audit_chain,access_reviews,access_review_entries,inspections,inspection_entries}' \
    -v guards='{audit_log_guard(),audit_log_chain(),"audit_log_canonical(text,bigint,timestamptz,text,text,text,text,jsonb)",audit_log_hash(text),audit_chain_guard(),access_reviews_guard(),inspections_guard()}' <<'SQL'
SET LOCAL lock_timeout = '10s';
SET LOCAL client_min_messages = 'error';

\if :split
-- 비밀번호(해시)가 DB 로그에 남지 않게 — 로그는 DDL 을 적는다(docker-compose.yml 의 log_statement=ddl)
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
-- 해시를 그대로 옮긴다: 비밀번호 원문을 몰라도 되고 따옴표가 들어 있어도 같다. 이름을 바꾸면 옛 md5 해시는 지워지므로 먼저 읽는다
SELECT format('ALTER ROLE %I PASSWORD %L', :'app', rolpassword) AS set_password FROM pg_authid WHERE rolname = :'app' \gset
-- 접속한 역할 자신의 이름은 바꿀 수 없다 → 이 트랜잭션 안에서만 있는 역할로 잠깐 바꿔 탄다
CREATE ROLE :"tmp" SUPERUSER;
SET LOCAL SESSION AUTHORIZATION :"tmp";
ALTER ROLE :"app" RENAME TO :"adm";
CREATE ROLE :"app" LOGIN;
:set_password;
ALTER ROLE :"adm" PASSWORD NULL;
RESET SESSION AUTHORIZATION;
DROP ROLE :"tmp";
SET LOCAL log_statement = 'ddl';
SET LOCAL log_min_error_statement = 'error';
\endif

-- ------------------------------------------------------------------ 계정과 권한 (D-02·D-04·D-06)
SELECT format('CREATE ROLE %I NOLOGIN', r) FROM unnest(ARRAY[:'own', :'bak']) r WHERE to_regrole(quote_ident(r)) IS NULL \gexec
-- D-04: 관리자 권한은 wlm_dba 에만. 나머지는 없음으로 못 박는다 — 누가 손으로 준 권한도 다음 실행에서 사라진다
ALTER ROLE :"app" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE :"own" NOLOGIN PASSWORD NULL NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- CREATEDB 는 백업 계정만: 매주 백업을 임시 DB 에 실제로 복원해 본다. 예전에는 이것 때문에 앱 계정이 DB 를 만들고 지울 수 있었다
ALTER ROLE :"bak" CREATEDB NOSUPERUSER NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- D-01: 관리자 계정에 비밀번호를 두지 않는다 = 비밀번호로는 로그인할 수 없다(잠금)
ALTER ROLE :"adm" PASSWORD NULL;
-- D-26: 관리자가 직접 한 작업은 읽기까지 모두 로그에 (다른 계정은 docker-compose.yml 의 log_statement=ddl)
ALTER ROLE :"adm" SET log_statement = 'all';
-- 관리자가 손으로 SQL 을 칠 때도 위와 같은 까닭으로. 그래서 우리 표에는 public. 을 붙여야 한다 (docs/DB-SECURITY.md §4)
\if :undo
ALTER ROLE :"adm" RESET search_path;
\else
ALTER ROLE :"adm" SET search_path = pg_catalog;
\endif
-- 앱 계정은 자기 계정에 설정을 걸 수 있다(ALTER ROLE … SET search_path 등). 비밀번호를 바꿔도 남으므로 지운다
SELECT format('ALTER ROLE %I %s RESET ALL', r.rolname, 'IN DATABASE ' || quote_ident(d.datname))
  FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole LEFT JOIN pg_database d ON d.oid = s.setdatabase
 WHERE r.rolname IN (:'app', :'own', :'bak') \gexec
-- D-04·D-21: 우리가 준 것이 아닌 역할 소속(pg_read_server_files 등)과 ADMIN OPTION 을 거둔다
SELECT format('REVOKE %I FROM %I', g.rolname, m.rolname)
  FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid JOIN pg_roles m ON m.oid = a.member
 WHERE m.rolname IN (:'app', :'own', :'bak') AND (g.rolname <> :'own' OR a.admin_option) \gexec
\if :undo
REVOKE :"own" FROM :"app", :"bak";
\else
-- INHERIT FALSE: 평소에는 주인의 권한이 없고, SET ROLE 을 한 연결에서만 표를 만들고 고칠 수 있다 (D-20)
GRANT :"own" TO :"app" WITH INHERIT FALSE, SET TRUE;
\if :open
GRANT :"own" TO :"bak" WITH INHERIT TRUE, SET TRUE;   -- 복원은 DB 를 바꿔 끼우고 표를 주인 역할로 만든다
\else
REVOKE :"own" FROM :"bak";
\endif
\endif
COMMENT ON ROLE :"adm" IS '관리자. 비밀번호 없음, db 컨테이너 안에서만 접속. DB 와 감사 표의 주인';
COMMENT ON ROLE :"own" IS '앱 표의 주인. 로그인 불가, 앱이 표와 파티션을 만들 때만 SET ROLE';
COMMENT ON ROLE :"app" IS '앱(api) 전용. 표 읽기와 쓰기';
COMMENT ON ROLE :"bak" IS '백업(backup 서비스) 전용. 읽기, 복구 시험용 임시 DB 만들기';

-- ------------------------------------------------------------------ 객체의 주인 (D-17 감사 표, D-20 그 밖의 객체)
-- 0.9.5 까지는 앱 계정이 모든 표의 주인이었다. 확장(pg_trgm)은 주인을 바꾸는 명령이 따로 없어 REASSIGN 으로만 옮겨진다
SELECT format('REASSIGN OWNED BY %I TO %I', :'from', :'home')
 WHERE EXISTS (SELECT 1 FROM pg_shdepend s
                WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = to_regrole(quote_ident(:'from')) AND s.deptype = 'o'
                  AND s.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))) \gexec
-- public 스키마의 주인은 'DB 의 주인'(pg_database_owner)이고, 스키마의 주인은 남의 표도 지울 수 있다.
-- 그래서 감사 표를 지키려면 DB 의 주인도 관리자여야 한다. 임시 DB 는 백업 계정 것 — 끊긴 복구 시험이 남긴 것을 다음 시험이 지운다
SELECT format('ALTER DATABASE %I OWNER TO %I', d.datname, w.who)
  FROM pg_database d
 CROSS JOIN LATERAL (SELECT CASE d.datname WHEN :'db' THEN :'seal' ELSE :'spare' END AS who) w
 WHERE d.datname IN (:'db', :'db' || '_restore_check', :'db' || '_restoring', :'db' || '_replaced')
   AND pg_get_userbyid(d.datdba) <> w.who \gexec
SELECT COALESCE(array_agg(f), '{}') AS guard_oids FROM (SELECT to_regprocedure('public.' || g)::oid AS f FROM unnest(:'guards'::text[]) g) x WHERE f IS NOT NULL \gset
\if :lock
-- 감사 표에 우리가 만들지 않은 것이 걸려 있으면 잠그지 않고 이름을 알린다. 0.9.5 까지는 앱 계정이 주인이라 무엇이든 걸 수 있었고,
-- 주인을 관리자로 바꿔도 그대로 남아 일한다(모두 재현):
--   함수       색인과 통계의 식은 ANALYZE(자동 정리도)가 표 주인의 권한으로 부른다 = 관리자 권한
--   규칙       고른 기록만 조용히 버린다. 번호도 받지 않아 해시 체인으로는 알 수 없다
--   상속, 확장  부모나 확장의 주인이 그것을 DROP … CASCADE 하면 남의 것인 감사 표와 함수도 함께 지워진다
-- part = 감사 표와 그 표를 지키는 함수, 그리고 거기에 딸린 것(색인, 제약, 트리거, 기본값, 통계, 시퀀스). 언어는 관리자만 만들 수 있어 뺀다
WITH RECURSIVE sealed AS (
    SELECT oid, relrowsecurity FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname = ANY (:'sealed'::name[])),
part (cls, obj) AS (
    (SELECT 'pg_class'::regclass::oid, oid FROM sealed UNION SELECT 'pg_proc'::regclass, unnest(:'guard_oids'::oid[]))
    UNION SELECT d.classid, d.objid FROM part JOIN pg_depend d ON d.refclassid = cls AND d.refobjid = obj AND d.deptype IN ('a', 'i')),
odd (what) AS (
    SELECT pg_describe_object(d.classid, d.objid, d.objsubid) || ' → ' || pg_describe_object(d.refclassid, d.refobjid, 0)
      FROM part JOIN pg_depend d ON d.classid = cls AND d.objid = obj
     WHERE (d.refclassid, d.refobjid) NOT IN (SELECT cls, obj FROM part) AND d.refclassid <> 'pg_language'::regclass
       AND NOT (d.refclassid = 'pg_namespace'::regclass AND d.refobjid = 'public'::regnamespace)
    UNION SELECT pg_describe_object('pg_rewrite'::regclass, r.oid, 0) FROM pg_rewrite r JOIN sealed s ON s.oid = r.ev_class
    UNION SELECT pg_describe_object('pg_class'::regclass, i.inhrelid, 0) || ' (상속받은 표)' FROM pg_inherits i JOIN sealed s ON s.oid = i.inhparent
    UNION SELECT pg_describe_object('pg_class'::regclass, oid, 0) || ' (행 보안)' FROM sealed WHERE relrowsecurity)
SELECT format('DO %L', format('BEGIN RAISE EXCEPTION USING MESSAGE = %L; END',
         '감사 표에 모르는 것이 걸려 있어 잠그지 않습니다. 직접 만든 것이 아니면 침해를 의심하고 조사하세요: ' || string_agg(what, ', ' ORDER BY what)))
  FROM odd HAVING count(*) > 0 \gexec
\endif
-- 감사 표를 지키는 함수는 부르는 계정의 권한으로만 돈다. SECURITY DEFINER 인 채로 주인이 바뀌면 앱이 관리자 권한을 빌린다
SELECT format('ALTER ROUTINE %s SECURITY INVOKER', oid::regprocedure) FROM pg_proc WHERE oid = ANY (:'guard_oids'::oid[]) AND prosecdef \gexec
-- 주인이 다른 것만 하나씩. 처음 만든 역할(wlm_dba)에는 REASSIGN OWNED 를 쓸 수 없다. 확장의 객체와 표에 딸린 시퀀스(표를 따라감)는 뺀다
SELECT format('ALTER %s %s OWNER TO %I',
         CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END,
         c.oid::regclass, w.who)
  FROM pg_class c
 CROSS JOIN LATERAL (SELECT CASE WHEN c.relkind = 'r' AND c.relname = ANY (:'sealed'::name[]) THEN :'seal' ELSE :'home' END AS who) w
 WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S') AND pg_get_userbyid(c.relowner) <> w.who
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                      AND (d.deptype = 'e' OR (c.relkind = 'S' AND d.deptype IN ('a', 'i'))))
 ORDER BY c.oid \gexec
-- 감사 표를 지키는 함수도 함께 — 함수의 주인은 CREATE OR REPLACE 로 '막지 않는 함수'로 바꿔 넣을 수 있다.
-- 이름과 인자까지 적은 것만 옮긴다. 이름의 앞부분(audit_)으로 고르면 앱 계정이 심어 둔 SECURITY DEFINER 함수가 다음 업그레이드에서
-- 관리자 권한을 얻는다(재현)
SELECT format('ALTER ROUTINE %s OWNER TO %I', p.oid::regprocedure, w.who)
  FROM pg_proc p
 CROSS JOIN LATERAL (SELECT CASE WHEN p.oid = ANY (:'guard_oids'::oid[]) THEN :'seal' ELSE :'home' END AS who) w
 WHERE p.pronamespace = 'public'::regnamespace AND pg_get_userbyid(p.proowner) <> w.who
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e') \gexec
SELECT format('ALTER STATISTICS %I.%I OWNER TO %I', stxnamespace::regnamespace, stxname, :'home')
  FROM pg_statistic_ext WHERE stxnamespace = 'public'::regnamespace AND pg_get_userbyid(stxowner) <> :'home' \gexec

-- ------------------------------------------------------------------ 누구나(PUBLIC)에게 열린 권한 (D-18)
\if :undo
GRANT CONNECT, TEMPORARY ON DATABASE :"db", postgres TO PUBLIC;
GRANT CONNECT ON DATABASE template1 TO PUBLIC;
GRANT USAGE ON SCHEMA public TO PUBLIC;
ALTER ROLE :"app" CREATEDB;
ALTER ROLE :"bak" NOLOGIN;
\else
-- PostgreSQL 은 새 DB 에 PUBLIC 의 CONNECT·TEMP 를, public 스키마에 USAGE 를 준다 — 새 계정이 생기면 바로 들어올 수 있다
REVOKE ALL ON DATABASE :"db", postgres, template1 FROM PUBLIC;
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', datname) FROM pg_database
 WHERE datname IN (:'db' || '_restore_check', :'db' || '_restoring', :'db' || '_replaced') \gexec
REVOKE ALL ON DATABASE :"db" FROM :"app", :"bak";
GRANT CONNECT ON DATABASE :"db" TO :"app", :"bak";
GRANT CONNECT ON DATABASE postgres TO :"bak";         -- 임시 DB 를 만들고 지울 때(createdb·dropdb) 붙는 DB
REVOKE ALL ON SCHEMA public FROM PUBLIC, :"app", :"own", :"bak";
GRANT USAGE ON SCHEMA public TO :"app", :"bak";
GRANT USAGE, CREATE ON SCHEMA public TO :"own";
\if :lock
REVOKE ALL ON DATABASE :"db" FROM :"own";
GRANT TEMPORARY ON DATABASE :"db" TO :"own";          -- 보관 파일을 DB 로 되돌릴 때 임시 표를 쓴다 (app/archive.py)
\endif
\endif

-- ------------------------------------------------------------------ 감사 표의 접근 권한 (D-17)
-- 앱 표의 권한은 앱이 시작할 때마다 스스로 준다(app/db.py migrate). 여기는 관리자 것이 된 표만.
\if :lock
SELECT format('REVOKE ALL ON %s FROM PUBLIC, %I, %I, %I', c.oid::regclass, :'app', :'own', :'bak')
  FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND c.relname = ANY (:'sealed'::name[]) \gexec
SELECT format('GRANT %s ON public.%I TO %I', g.privs, g.rel, g.who)
  FROM (VALUES
         -- DELETE 는 보관기간이 지난 기록을 지울 때만 쓴다. 1년이 안 된 기록은 트리거가 막는다(마이그레이션 049)
         ('audit_log',             :'app', 'SELECT, INSERT, DELETE'),
         -- 새 기록의 해시를 잇는 트리거가 넣는 계정의 권한으로 돈다. 뒤로 돌리거나 지우는 것은 트리거가 막는다
         ('audit_chain',           :'app', 'SELECT, UPDATE'),
         -- UPDATE 는 결재 순서를 지키는 행 잠금(SELECT … FOR UPDATE)에 필요하다. 고치는 것은 트리거가 막는다
         ('access_reviews',        :'app', 'SELECT, INSERT, UPDATE'),
         ('access_review_entries', :'app', 'SELECT, INSERT'),
         ('inspections',           :'app', 'SELECT, INSERT, UPDATE'),
         ('inspection_entries',    :'app', 'SELECT, INSERT'),
         -- 백업은 모두 읽고, 백업·복구 시험 결과를 감사로그에 남긴다
         ('audit_log',             :'bak', 'SELECT, INSERT'),
         ('audit_chain',           :'bak', 'SELECT, UPDATE'),
         ('access_reviews',        :'bak', 'SELECT'),
         ('access_review_entries', :'bak', 'SELECT'),
         ('inspections',           :'bak', 'SELECT'),
         ('inspection_entries',    :'bak', 'SELECT')) AS g (rel, who, privs)
 WHERE to_regclass('public.' || g.rel) IS NOT NULL \gexec
SELECT format('REVOKE ALL ON SEQUENCE %1$s FROM PUBLIC, %2$I, %3$I, %4$I; GRANT USAGE ON SEQUENCE %1$s TO %2$I; GRANT USAGE, SELECT ON SEQUENCE %1$s TO %4$I',
              s.oid::regclass, :'app', :'own', :'bak')
  FROM pg_class t
  JOIN pg_depend d ON d.refclassid = 'pg_class'::regclass AND d.refobjid = t.oid AND d.classid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
  JOIN pg_class s ON s.oid = d.objid AND s.relkind = 'S'
 WHERE t.relnamespace = 'public'::regnamespace AND t.relname = ANY (:'sealed'::name[]) \gexec
\endif
SQL
}

# D-11: 시스템 카탈로그에서 계정 목록·소속·역할 설정, 서버 설정, 접속 중인 세션(누가 어디서 무엇을)을 관리자만 보게 한다. 기본은 누구나 읽는다.
# 비밀번호 해시(pg_authid·pg_shadow)와 접속 규칙(pg_hba_file_rules)은 원래 닫혀 있다. 표 구조(pg_class 등)는 드라이버와 앱이 쓰므로 둔다.
# 권한은 DB 마다 따로다. 새 DB(복구 시험·복원)는 template1 을 베끼므로 거기에도 한다
catalogs() {
  for d in "$db" postgres template1; do
    q -U "$adm" -d "$d" -1 -v undo="$undo" -v app="$app" -v bak="$bak" <<'SQL' || return 1
SET LOCAL lock_timeout = '10s';
SET LOCAL client_min_messages = 'error';
\set views 'pg_catalog.pg_roles, pg_catalog.pg_user, pg_catalog.pg_group, pg_catalog.pg_auth_members, pg_catalog.pg_db_role_setting, pg_catalog.pg_settings, pg_catalog.pg_stat_activity, pg_catalog.pg_stat_ssl, pg_catalog.pg_stat_gssapi, pg_catalog.pg_stat_replication'
-- 위의 뷰가 부르는 함수. 뷰만 닫으면 함수를 바로 불러 같은 것을 본다
\set funcs 'pg_catalog.pg_show_all_settings(), pg_catalog.pg_stat_get_activity(integer), pg_catalog.pg_stat_get_wal_senders()'
\if :undo
GRANT SELECT ON :views TO PUBLIC;
GRANT UPDATE ON pg_catalog.pg_settings TO PUBLIC;
GRANT EXECUTE ON FUNCTION :funcs TO PUBLIC;
\else
REVOKE ALL ON :views FROM PUBLIC;
REVOKE ALL ON FUNCTION :funcs FROM PUBLIC;
-- 앱: 비밀번호 만료가 다가오면 운영 준비도 화면에 알린다 — 그 두 칸만
GRANT SELECT (rolname, rolvaliduntil) ON pg_catalog.pg_roles TO :"app";
-- 백업: pg_dump 가 읽는 것, 복원하기 전에 남은 연결을 세는 것
GRANT SELECT ON pg_catalog.pg_roles, pg_catalog.pg_db_role_setting, pg_catalog.pg_settings, pg_catalog.pg_stat_activity TO :"bak";
GRANT EXECUTE ON FUNCTION pg_catalog.pg_show_all_settings(), pg_catalog.pg_stat_get_activity(integer) TO :"bak";
\endif
SQL
  done
}

# ---------------------------------------------------------------------- 접속 규칙 (D-10 지정된 곳에서만, D-01 비밀번호 없는 접속)
TRUST='trust([[:space:]]*(#.*)?)$'   # pg_hba.conf 한 줄의 마지막 칸 (뒤에 설명이 붙어 있어도)

rules_head() {
  cat <<EOF
# >>> log-monitor  여기부터 '<<< log-monitor' 까지는 deploy/db/harden.sh 가 돌 때마다 다시 씁니다. 더할 규칙은 그 아래에 넣으세요.
# 위에서부터 처음 맞는 줄 하나만 적용됩니다.
# 소켓: 이 컨테이너 안의 root·postgres 만 (pg_ident.conf 의 wlm_local). 비밀번호 없이 들어오는 길은 이것뿐입니다.
local   all          all  peer map=wlm_local
local   replication  all  reject
EOF
  if [ "$undo" = t ]; then
    echo '# 0.9.5 이하로 되돌림: 모든 계정이 비밀번호로'
    echo 'host    all          all  all  scram-sha-256'
  else
    cat <<EOF
# samenet = 이 컨테이너가 직접 붙은 망 = 127.0.0.1 과 compose 의 내부망 'db'(api·backup 만 있고 밖과 닿지 않음)
# 앱: 자기 DB 하나에만
host    "$db"  "$app"  samenet  scram-sha-256
# 백업: 운영 DB, 임시 DB 를 만들고 지울 때 붙는 postgres, 복구 시험·복원·자체 시험의 임시 DB
host    "$db","postgres","${db}_restore_check","${db}_restoring","${db}_replaced"  "$bak"  samenet  scram-sha-256
host    "wlm_backup_selftest","wlm_backup_selftest_restore_check","wlm_backup_selftest_restoring","wlm_backup_selftest_replaced"  "$bak"  samenet  scram-sha-256
EOF
  fi
  echo '# <<< log-monitor'
}

rules_tail() {
  [ "$undo" = f ] || return 0
  cat <<EOF
# >>> log-monitor  그 밖의 계정·DB·주소는 모두 거부합니다.
host    all          all  all  reject
host    replication  all  all  reject
# <<< log-monitor
EOF
}

# 운영자가 더한 줄만 남긴다. 우리 부분과 postgres 이미지가 만든 일곱 줄(방식은 어느 버전을 거쳤든)은 빼고, 처음 바꿀 때는 이미지의 설명도 뺀다.
# 더한 줄에 trust(비밀번호 없는 접속)가 있으면 비밀번호로 바꾼다
rules_kept() {
  if grep -q '^# >>> log-monitor' pg_hba.conf; then ours=1; else ours=0; fi
  awk -v ours="$ours" '
    /^# >>> log-monitor/ {skip = 1}
    /^# <<< log-monitor/ {skip = 0; next}
    skip {next}
    !ours && /^[[:space:]]*(#|$)/ {next}
    {line = $0; gsub(/[[:space:]]+/, " ", line); sub(/^ /, "", line)}
    line ~ /^(local all all|local replication all|host all all (127\.0\.0\.1\/32|::1\/128|all)|host replication all (127\.0\.0\.1\/32|::1\/128)) (trust|peer|scram-sha-256|md5|password|reject)( |$)/ {next}
    {print}' pg_hba.conf \
    | sed -E -e "/^(local|host[a-z]*)[[:space:]]+replication[[:space:]]/s/$TRUST/reject\\1/" \
        -e "/^local[[:space:]]/s/$TRUST/peer map=wlm_local\\1/" \
        -e "/^host[a-z]*[[:space:]]/s/$TRUST/scram-sha-256\\1/"
}

# 새 파일을 다 쓴 뒤 이름을 바꿔 — 끊겨도 반쯤 쓴 pg_hba.conf 로 DB 가 못 뜨는 일이 없게. 바뀐 것이 없으면 changed=0.
# pg_ident.conf 가 먼저다: 규칙만 바뀌고 짝(map)이 없으면 소켓으로 아무도 들어가지 못한다
write_rules() {
  changed=0
  cp -p pg_hba.conf pg_hba.conf.new && cp -p pg_ident.conf pg_ident.conf.new \
    && { rules_head && rules_kept && rules_tail; } > pg_hba.conf.new \
    && { sed '/^wlm_local[[:space:]]/d' pg_ident.conf \
         && for os in root postgres; do for r in "$app" "$bak" "$adm"; do printf 'wlm_local %s "%s"\n' "$os" "$r"; done; done; } > pg_ident.conf.new \
    || return 1
  if cmp -s pg_hba.conf.new pg_hba.conf && cmp -s pg_ident.conf.new pg_ident.conf; then
    rm -f pg_hba.conf.new pg_ident.conf.new
    return 0
  fi
  cp -p pg_hba.conf pg_hba.conf.bak && cp -p pg_ident.conf pg_ident.conf.bak \
    && mv pg_ident.conf.new pg_ident.conf && mv pg_hba.conf.new pg_hba.conf && changed=1
}

# 새 규칙을 읽히고 소켓으로 들어가지는지 본다. 바뀐 것이 없어도 읽힌다 — 지난번에 파일만 바꾸고 끊겼으면 서버는 아직 예전 규칙을 쓴다
load_rules() {
  bad=$(q -U "$adm" -d postgres -c "SELECT count(*) FROM (SELECT error FROM pg_hba_file_rules UNION ALL SELECT error FROM pg_ident_file_mappings) e
                                     WHERE error IS NOT NULL") && [ "$bad" = 0 ] || return 1
  loaded=$(q -U "$adm" -d postgres -c 'SELECT pg_conf_load_time()') || return 1
  q -U "$adm" -d postgres -c 'SELECT pg_reload_conf()' >/dev/null || return 1
  i=0
  while now=$(q -U "$adm" -d postgres -c 'SELECT pg_conf_load_time()') || return 1; [ "$now" = "$loaded" ]; do
    i=$((i + 1)); [ "$i" -lt 10 ] || return 1
    sleep 1
  done
  q -U "$app" -d "$db" -c 'SELECT 1' >/dev/null
}

undo_rules() {
  [ "$changed" = 1 ] || return 0
  mv pg_hba.conf.bak pg_hba.conf
  mv pg_ident.conf.bak pg_ident.conf
  kill -HUP "$(head -n 1 postmaster.pid)"   # 접속이 막혔을 수 있으므로 SQL(pg_reload_conf)이 아니라 신호로
}

# ---------------------------------------------------------------------- 비밀번호 (D-01 기본값 바꾸기, D-03 사용기간·복잡도, D-08 SHA-256)
# 정본은 .env(이 컨테이너의 환경변수)다. DB 의 것과 다르면 바꾸고 사용기간을 새로 준다. 같으면 기간을 늘리지 않는다 — 늘리려면 비밀번호를
# 바꿔야 한다(deploy/db/rotate-password.sh, install.sh --upgrade). 복잡도는 DB 가 본다(passwordcheck: 8자 이상, 문자와 숫자, 계정 이름 불포함).
passwords() {
  q -U "$adm" -d "$db" -1 -v app="$app" -v bak="$bak" -v days="$days" -v undo="$undo" <<'SQL'
-- 이 트랜잭션의 문장에는 비밀번호가 들어 있다: 성공해도 실패해도 DB 로그에 적지 않는다. 바꿨다는 사실만 RAISE LOG 로 남긴다
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
SET LOCAL client_min_messages = 'error';
\getenv pw POSTGRES_PASSWORD
\getenv bpw WLM_DB_BACKUP_PASSWORD

-- 64바이트로 채운 열쇠와 x 의 XOR (HMAC-SHA-256 의 안쪽 0x36·바깥쪽 0x5c)
CREATE FUNCTION pg_temp.pad(k bytea, x int) RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
  r bytea := decode(repeat(lpad(to_hex(x), 2, '0'), 64), 'hex');
BEGIN
  IF length(k) > 64 THEN k := sha256(k); END IF;
  FOR i IN 0 .. length(k) - 1 LOOP r := set_byte(r, i, get_byte(k, i) # x); END LOOP;
  RETURN r;
END $$;

-- 비밀번호가 저장된 SCRAM 값과 맞는가 (RFC 5802: 소금 친 비밀번호 → ClientKey → StoredKey). 접속해 보는 것으로는 '다름'과 '기간이 지남'을
-- 가릴 수 없고, 저장된 값은 소금이 있어 바로 견줄 수 없다. 영문·숫자가 아니면 정규화(SASLprep) 차이로 '다름'이 될 수 있다 — 같은 것으로 다시 정할 뿐이다
CREATE FUNCTION pg_temp.same_password(pw text, stored text) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
  m  text[] := regexp_match(stored, '^SCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):');
  ik bytea := pg_temp.pad(convert_to(pw, 'UTF8'), 54);
  ok bytea := pg_temp.pad(convert_to(pw, 'UTF8'), 92);
  u  bytea;
  x  bit(256);
  s  bytea := '';
BEGIN
  IF m IS NULL THEN RETURN false; END IF;
  u := sha256(ok || sha256(ik || decode(m[2], 'base64') || int4send(1)));
  x := ('x' || encode(u, 'hex'))::bit(256);
  FOR i IN 2 .. m[1]::int LOOP
    u := sha256(ok || sha256(ik || u));
    x := x # ('x' || encode(u, 'hex'))::bit(256);
  END LOOP;
  FOR i IN 0 .. 3 LOOP s := s || int8send(substring(x FROM i * 64 + 1 FOR 64)::bit(64)::bigint); END LOOP;
  u := sha256(pg_temp.pad(s, 92) || sha256(pg_temp.pad(s, 54) || convert_to('Client Key', 'UTF8')));
  RETURN encode(sha256(u), 'base64') = m[3];
END $$;

CREATE FUNCTION pg_temp.password_ddl(who text, pw text, days int) RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  a record;
  until timestamptz := CASE WHEN days = 0 THEN 'infinity' ELSE now() + make_interval(days => days) END;
BEGIN
  SELECT rolpassword, rolvaliduntil, rolcanlogin INTO STRICT a FROM pg_authid WHERE rolname = who;
  IF pw = '' THEN RETURN format('ALTER ROLE %I NOLOGIN PASSWORD NULL', who); END IF;
  IF NOT pg_temp.same_password(pw, a.rolpassword) THEN
    RAISE LOG 'log-monitor: 계정 % 의 비밀번호를 바꿉니다 (사용기간 끝: %)', who, until;
    RETURN format('ALTER ROLE %I LOGIN PASSWORD %L VALID UNTIL %L', who, pw, until);
  END IF;
  IF NOT a.rolcanlogin OR COALESCE(a.rolvaliduntil, 'infinity') = 'infinity' OR a.rolvaliduntil > until OR days = 0 THEN
    RETURN format('ALTER ROLE %I LOGIN VALID UNTIL %L', who, CASE WHEN days = 0 THEN until ELSE LEAST(COALESCE(a.rolvaliduntil, 'infinity'), until) END);
  END IF;
  RETURN NULL;
END $$;

SELECT pg_temp.password_ddl(:'app', :'pw', :days) \gexec
\if :undo
\else
SELECT pg_temp.password_ddl(:'bak', :'bpw', :days) \gexec
SELECT 'DB 비밀번호 사용기간: ' || string_agg(rolname || ' ' || CASE WHEN NOT rolcanlogin THEN '잠김'
         WHEN COALESCE(rolvaliduntil, 'infinity') = 'infinity' THEN '제한 없음' ELSE to_char(rolvaliduntil, 'YYYY-MM-DD') || ' 까지' END, ', ' ORDER BY rolname)
  FROM pg_roles WHERE rolname IN (:'app', :'bak');
\endif
SQL
}

# 앱·백업과 같은 길(TCP + 비밀번호)로 들어가지는가: <계정> <비밀번호>
login_ok() { PGPASSWORD=$2 PGCONNECT_TIMEOUT=10 psql -X -w -q -h 127.0.0.1 -U "$1" -d "$db" -c '' >/dev/null 2>&1; }

# 전체를 함수로, 부르는 곳은 괄호로 — 표준 입력으로 받은 스크립트가 어디서 잘려도 한 줄도 돌지 않는다
main() {
  mode=${1:-lock}
  app=$POSTGRES_USER
  db=${POSTGRES_DB:-$POSTGRES_USER}
  adm=${app}_dba own=${app}_owner bak=${app}_backup
  days=${WLM_DB_PASSWORD_DAYS:-365}
  export WLM_DB_BACKUP_PASSWORD="${WLM_DB_BACKUP_PASSWORD:-}"
  lock=f open=f undo=f from=$app home=$own seal=$adm spare=$bak
  case "$mode" in
    lock) lock=t ;;
    open) open=t seal=$own ;;
    undo) undo=t from=$own home=$app seal=$app spare=$app days=0 ;;
    *) die "모르는 방식입니다: $mode (쓰지 않으면 잠그기, open, undo)" ;;
  esac
  case "$days" in *[!0-9]* | ??????*) die "WLM_DB_PASSWORD_DAYS 는 날 수입니다(0 = 제한 없음): $days" ;; esac

  # 한 번에 하나만 — 설치 스크립트가 끊겨도 이 컨테이너 안에서는 끝까지 돌므로, 바로 다시 실행하면 둘이 겹친다.
  # 데이터 폴더 자체를 잠가 따로 파일을 남기지 않는다 (busybox 의 flock 에는 기다리는 시간을 정하는 옵션이 없다)
  exec 9< "$PGDATA"
  i=0
  until flock -n 9; do
    i=$((i + 1)); [ "$i" -lt 120 ] || die "먼저 실행한 harden.sh 가 아직 끝나지 않았습니다"
    sleep 1
  done

  # 127.0.0.1 로 기다린다: 처음 설치할 때 초기화용 임시 서버는 소켓으로만 열려, 소켓으로 보면 곧 내려갈 그 서버에 붙을 수 있다
  i=0
  until pg_isready -q -h 127.0.0.1 -U "$app" -d "$db"; do
    i=$((i + 1)); [ "$i" -lt 120 ] || die "DB 가 2분 안에 뜨지 않았습니다"
    sleep 1
  done

  login=$adm split=f
  if [ "$(q -U "$adm" -d postgres -c "SELECT current_setting('is_superuser')" 2>/dev/null)" != on ]; then
    super=$(q -U "$app" -d "$db" -c "SELECT current_setting('is_superuser')") || die "DB '$db' 에 '$app' 로 접속하지 못했습니다"
    if [ "$super" = on ]; then
      login=$app split=t
    else   # 관리자의 이름이 다른 DB (다른 이름으로 만든 뒤 .env 의 계정만 바꾼 경우)
      # 10 = DB 를 만들 때의 관리자(늘 superuser). pg_roles 의 rolsuper 는 앱 계정에 닫아 두었다(D-11)
      adm=$(q -U "$app" -d "$db" -c 'SELECT pg_get_userbyid(10)') || die "DB 관리자의 이름을 읽지 못했습니다"
      login=$adm
      [ "$lock" = f ] || seal=$adm
    fi
  fi

  if [ "$split" = t ] || [ "$lock" = f ]; then
    drop_sessions "$login" "$app" "$bak" || die "남아 있는 연결을 끊지 못했습니다(위 오류)"
  fi
  # 잠그기는 운영 중에도 돈다 — 백업이나 긴 조회가 감사 표를 잡고 있으면 잠깐 뒤 다시
  n=1
  until err=$(roles_and_owners "$login" "$split" 2>&1); do
    case "$err" in *"lock timeout"* | *"deadlock detected"*) ;; *) n=3 ;; esac
    if [ "$n" -ge 3 ]; then
      printf '%s\n' "$err" >&2
      die "계정과 표의 주인을 바꾸지 못했습니다(위 오류). 바뀐 것은 없습니다. 'lock timeout' 이면 백업이나 긴 조회가 끝난 뒤 다시 실행하세요"
    fi
    n=$((n + 1))
    sleep 3
  done
  if [ "$split" = t ]; then
    drop_sessions "$adm" "$adm" || die "예전 권한으로 붙어 있는 연결을 끊지 못했습니다. api·backup 을 다시 띄우세요"
    echo "앱 계정 '$app' 에서 DB 관리자 권한을 뗐습니다 (관리자: '$adm', 이 컨테이너 안에서만)"
  fi
  catalogs || die "시스템 카탈로그의 권한을 바꾸지 못했습니다(위 오류)"

  cd "$PGDATA" || die "데이터 폴더를 열 수 없습니다: $PGDATA"
  # D-14 주요 설정 파일은 DB 계정만 읽고 쓴다(가이드는 640 이하). 이미지가 만든 그대로지만, 서버에서 편집기로 고치면 644 로 바뀔 수 있다
  chmod 600 postgresql.conf postgresql.auto.conf pg_hba.conf pg_ident.conf || echo "확인 필요: 설정 파일의 권한을 600 으로 바꾸지 못했습니다(위 오류)" >&2
  write_rules || { rm -f pg_hba.conf.new pg_ident.conf.new; die "pg_hba.conf 를 새로 쓰지 못했습니다(디스크 공간·권한). 접속 규칙은 예전 그대로입니다"; }
  load_rules || { undo_rules; die "새 접속 규칙(pg_hba.conf)으로 접속되지 않아 예전 규칙으로 되돌렸습니다"; }
  [ "$changed" = 0 ] || echo "접속 규칙을 새로 썼습니다 (예전 파일: pg_hba.conf.bak)"

  passwords || die "비밀번호를 바꾸지 못했습니다(위 오류). 예전 비밀번호 그대로입니다. .env 의 비밀번호는 8자 이상, 문자와 숫자를 섞고 계정 이름을 넣지 마세요"
  login_ok "$app" "$POSTGRES_PASSWORD" \
    || die "'$app' 이 .env 의 비밀번호로 접속되지 않습니다. 사용기간이 지났으면 설치 폴더에서 deploy/db/rotate-password.sh 를 실행하세요"
  if [ "$undo" = f ] && [ -n "$WLM_DB_BACKUP_PASSWORD" ]; then
    login_ok "$bak" "$WLM_DB_BACKUP_PASSWORD" \
      || die "'$bak' 이 .env 의 비밀번호로 접속되지 않습니다. 사용기간이 지났으면 설치 폴더에서 deploy/db/rotate-password.sh 를 실행하세요"
  elif [ "$undo" = f ]; then
    echo "확인 필요: .env 에 WLM_DB_BACKUP_PASSWORD 가 없어 백업 계정을 잠갔습니다. 앱 계정으로는 복구 시험이 되지 않습니다. deploy/db/rotate-password.sh 를 실행하세요" >&2
  fi

  case "$mode" in
    lock) echo "DB 권한 확인: 앱 '$app' 은 읽고 쓰기만, 감사 표와 DB 의 주인은 '$adm', 비밀번호 없는 접속 없음" ;;
    open) echo "DB 를 열었습니다: 감사 표의 주인이 '$own' 입니다. 작업이 끝나면 harden.sh 를 다시 실행해 잠그세요" ;;
    undo) echo "DB 권한을 0.9.5 형식으로 되돌렸습니다: 앱 '$app' 이 모든 표의 주인입니다" ;;
  esac
}
{ main "$@"; exit; }
