#!/bin/sh
# DB 역할 나누기·접속 규칙 — db 컨테이너(postgres:17-alpine) 안에서 돈다. install.sh 가 새 설치·업그레이드 때마다 부른다.
#
#   docker compose -f docker-compose.yml stop api backup
#   docker compose -f docker-compose.yml exec -T db sh -s < deploy/db/harden.sh
#   docker compose -f docker-compose.yml up -d
#
# 1) postgres 이미지는 POSTGRES_USER 를 superuser 로 만든다. 앱·백업이 그 역할로 붙으면 SQL 주입 하나로 DB 컨테이너에서 명령 실행
#    (COPY … PROGRAM)·서버 파일 읽기·감사로그 트리거 우회(session_replication_role)까지 된다. 처음 만든 역할은 superuser 를 뗄 수
#    없으므로(PostgreSQL 제약) 이름을 <이름>_dba 로 바꾸고, 같은 이름·같은 비밀번호의 일반 역할을 새로 만들어 DB 와 객체를 넘긴다.
#    그래서 .env·접속 주소는 그대로다. <이름>_dba 는 비밀번호가 없어 이 컨테이너 안에서만 쓴다: exec db psql -U wlm_dba -d wlm
# 2) pg_hba.conf 의 trust(비밀번호 없는 접속)를 없앤다. 소켓은 컨테이너의 root·postgres 계정만, 127.0.0.1 은 비밀번호로.
#
# 다시 돌려도 된다(할 일이 없으면 그대로 끝남). 실패하면 까닭을 적고 1 — 역할은 한 트랜잭션, 파일은 되돌리므로 DB 는 늘 쓸 수 있다.
# 시험: tools/ci/test_db_harden.sh

set -eu
umask 077

q() { psql -X -q -At -v ON_ERROR_STOP=1 "$@"; }
die() { echo "DB 권한 나누기 실패: $*" >&2; exit 1; }

# 앱 역할로 남아 있는 다른 연결 끊기 (멈춘 api 가 서버에 남긴 긴 쿼리 등). 이미 붙은 연결은 역할을 나눈 뒤에도 superuser 로 남는다
drop_sessions() {
  printf '%s\n' "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
                  WHERE usename = :'r' AND backend_type = 'client backend' AND pid <> pg_backend_pid();" \
    | q -U "$1" -d "$db" -v r="$1" >/dev/null
}

# 역할 나누기(split=t 일 때만) + 관리 역할 것으로 남은 DB·객체를 앱 역할로. 한 트랜잭션이라 중간에 끊기면 아무것도 바뀌지 않는다
split_roles() {  # 접속할 역할, t|f
  q -U "$1" -d "$db" -1 -v app="$app" -v adm="$adm" -v tmp="${app}_split_tmp" -v split="$2" <<'SQL'
-- 비밀번호(해시)가 DB 로그에 남지 않게 — 로그는 DDL 을 적는다(docker-compose.yml 의 log_statement=ddl)
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
SET LOCAL lock_timeout = '10s';
\if :split
-- 해시를 그대로 옮긴다: 비밀번호 원문을 몰라도 되고 따옴표가 들어 있어도 같다. 이름을 바꾸면 옛 md5 해시는 지워지므로 먼저 읽는다
SELECT format('ALTER ROLE %I PASSWORD %L', :'app', rolpassword) AS set_password FROM pg_authid WHERE rolname = :'app' \gset
-- 접속한 역할 자신의 이름은 바꿀 수 없다 → 이 트랜잭션 안에서만 있는 역할로 잠깐 바꿔 탄다
CREATE ROLE :"tmp" SUPERUSER;
SET LOCAL SESSION AUTHORIZATION :"tmp";
ALTER ROLE :"app" RENAME TO :"adm";
CREATE ROLE :"app" LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;   -- CREATEDB: 복구 시험·복원의 임시 DB
:set_password;
ALTER ROLE :"adm" PASSWORD NULL;
RESET SESSION AUTHORIZATION;
DROP ROLE :"tmp";
\endif
-- 운영 DB 만이 아니라 끊긴 복구 시험이 남긴 <DB>_restore_check 도 (일반 역할이 지우지 못해 복구 시험이 매주 실패한다)
SELECT format('ALTER DATABASE %I OWNER TO %I', datname, :'app') FROM pg_database
 WHERE pg_get_userbyid(datdba) = :'adm' AND NOT datistemplate AND datname <> 'postgres' \gexec
-- REASSIGN OWNED 는 처음 만든 역할에는 쓸 수 없어 하나씩. 확장의 객체와 테이블에 딸린 시퀀스(테이블을 따라감)는 뺀다
SELECT format('ALTER %s %s OWNER TO %I',
         CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END,
         c.oid::regclass, :'app')
  FROM pg_class c
 WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S') AND pg_get_userbyid(c.relowner) = :'adm'
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                      AND (d.deptype = 'e' OR (c.relkind = 'S' AND d.deptype IN ('a', 'i'))))
 ORDER BY c.oid \gexec
SELECT format('ALTER ROUTINE %s OWNER TO %I', p.oid::regprocedure, :'app')
  FROM pg_proc p
 WHERE p.pronamespace = 'public'::regnamespace AND pg_get_userbyid(p.proowner) = :'adm'
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e') \gexec
SELECT format('ALTER STATISTICS %I.%I OWNER TO %I', stxnamespace::regnamespace, stxname, :'app')
  FROM pg_statistic_ext WHERE stxnamespace = 'public'::regnamespace AND pg_get_userbyid(stxowner) = :'adm' \gexec
SQL
}

TRUST='trust([[:space:]]*(#.*)?)$'   # pg_hba.conf 한 줄의 마지막 칸 (뒤에 설명이 붙어 있어도)

# trust 가 든 줄만 바꾼다(운영자가 더한 줄은 남김). 새 파일을 다 쓴 뒤 이름을 바꿔 — 끊겨도 반쯤 쓴 pg_hba.conf 로 DB 가 못 뜨는 일이 없게.
# pg_ident.conf 가 먼저다: 규칙만 바뀌고 짝(map)이 없으면 소켓으로 아무도 들어가지 못한다
write_rules() {
  cp -p pg_hba.conf pg_hba.conf.bak && cp -p pg_ident.conf pg_ident.conf.bak \
    && cp -p pg_hba.conf pg_hba.conf.new && cp -p pg_ident.conf pg_ident.conf.new \
    && { sed '/^wlm_local[[:space:]]/d' pg_ident.conf \
         && printf 'wlm_local %s "%s"\n' root "$app" root "$adm" postgres "$app" postgres "$adm"; } > pg_ident.conf.new \
    && sed -E -e "/^(local|host[a-z]*)[[:space:]]+replication[[:space:]]/s/$TRUST/reject\\1/" \
         -e "/^local[[:space:]]/s/$TRUST/peer map=wlm_local\\1/" \
         -e "/^host[a-z]*[[:space:]]/s/$TRUST/scram-sha-256\\1/" pg_hba.conf > pg_hba.conf.new \
    && mv pg_ident.conf.new pg_ident.conf && mv pg_hba.conf.new pg_hba.conf
}

# 새 규칙을 읽히고, 정말 들어가지는지 본다
apply_rules() {
  bad=$(q -U "$adm" -d postgres -c "SELECT count(*) FROM (SELECT error FROM pg_hba_file_rules UNION ALL SELECT error FROM pg_ident_file_mappings) e
                                     WHERE error IS NOT NULL") && [ "$bad" = 0 ] || return 1
  q -U "$adm" -d postgres -c 'SELECT pg_reload_conf()' >/dev/null || return 1
  i=0   # 새 규칙이 걸릴 때까지 — 비밀번호 없는 127.0.0.1 접속이 막히면 걸린 것
  while psql -X -w -h 127.0.0.1 -U "$app" -d "$db" -c '' >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 10 ] || return 1
    sleep 1
  done
  q -U "$adm" -d "$db" -c 'SELECT 1' >/dev/null && q -U "$app" -d "$db" -c 'SELECT 1' >/dev/null
}

undo_rules() {
  mv pg_hba.conf.bak pg_hba.conf
  mv pg_ident.conf.bak pg_ident.conf
  kill -HUP "$(head -n 1 postmaster.pid)"   # 접속이 막혔을 수 있으므로 SQL(pg_reload_conf)이 아니라 신호로
}

# 전체를 함수로 — 표준 입력으로 받은 스크립트가 중간에 잘리면 한 줄도 돌지 않는다
main() {
  app=$POSTGRES_USER
  db=${POSTGRES_DB:-$POSTGRES_USER}
  adm=${app}_dba

  # 127.0.0.1 로 기다린다: 처음 설치할 때 초기화용 임시 서버는 소켓으로만 열려, 소켓으로 보면 곧 내려갈 그 서버에 붙을 수 있다
  i=0
  until pg_isready -q -h 127.0.0.1 -U "$app" -d "$db"; do
    i=$((i + 1)); [ "$i" -lt 120 ] || die "DB 가 2분 안에 뜨지 않았습니다"
    sleep 1
  done

  super=$(q -U "$app" -d "$db" -c 'SELECT rolsuper FROM pg_roles WHERE rolname = current_user') \
    || die "DB '$db' 에 '$app' 로 접속하지 못했습니다"
  if [ "$super" = t ]; then
    if ! { drop_sessions "$app" && split_roles "$app" t; }; then
      die "역할을 나누지 못했습니다(위 오류). 바뀐 것은 없고 '$app' 은 예전 권한 그대로입니다 — api·backup 을 멈추고 다시 실행하세요"
    fi
    drop_sessions "$adm" || die "예전 권한으로 붙어 있는 연결을 끊지 못했습니다 — api·backup 을 다시 띄우세요"
    echo "앱 역할 '$app' 에서 DB 관리자 권한을 뗐습니다 (관리 역할: '$adm' — 이 컨테이너 안에서만)"
  else
    adm=$(q -U "$app" -d "$db" -c "SELECT rolname FROM pg_roles WHERE rolsuper AND rolcanlogin ORDER BY rolname = current_user || '_dba' DESC, oid LIMIT 1")
    [ -n "$adm" ] || die "관리 역할(superuser)을 찾지 못했습니다"
    split_roles "$adm" f || die "관리 역할 '$adm' 의 것으로 남은 테이블을 '$app' 에 넘기지 못했습니다(위 오류)"
  fi

  cd "$PGDATA" || die "데이터 폴더를 열 수 없습니다: $PGDATA"
  if grep -qE "^(local|host[a-z]*)[[:space:]].*[[:space:]]$TRUST" pg_hba.conf; then
    write_rules || { rm -f pg_hba.conf.new pg_ident.conf.new; die "pg_hba.conf 를 새로 쓰지 못했습니다(디스크 공간·권한) — 접속 규칙은 예전 그대로입니다"; }
    if ! apply_rules; then
      undo_rules
      die "새 접속 규칙(pg_hba.conf)으로 접속되지 않아 예전 규칙으로 되돌렸습니다"
    fi
    echo "비밀번호 없는(trust) 접속 규칙을 없앴습니다 (예전 파일: pg_hba.conf.bak)"
  else   # 지난번에 파일만 바꾸고 끊겼으면 서버는 아직 예전 규칙을 쓴다 → 다시 읽힌다
    q -U "$adm" -d postgres -c 'SELECT pg_reload_conf()' >/dev/null || die "접속 규칙을 다시 읽히지 못했습니다(위 오류)"
  fi
  echo "DB 권한 확인: 앱 역할 '$app' = 일반 역할, 관리 역할 '$adm', trust 접속 없음"
}
main
