#!/bin/sh
# DB 설정 점검 — 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드(KISA, 2026)의 DBMS 26개 항목을 지금 DB 에서 재어 본다.
# 설정 파일에 적힌 것이 아니라 실제로 적용된 값을 본다. 읽기만 한다. db 컨테이너 안에서 돈다. 설치 폴더에서:
#
#   docker compose -f docker-compose.yml exec -T db sh -s            < deploy/db/check.sh   # 모든 항목과 근거
#   docker compose -f docker-compose.yml exec -T db sh -s -- summary < deploy/db/check.sh   # 합계와 고칠 항목만 (install.sh 가 끝에 부른다)
#
# 판정: 양호, 취약(고쳐야 함), 확인(사람이 판단), 대체(PostgreSQL 에 없는 기능이라 다른 방법으로 막음), 해당 없음(다른 DBMS 의 항목).
# 취약이 있으면 1 로 끝난다. 비밀번호와 해시는 내지 않는다. 설정은 deploy/db/harden.sh 와 docker-compose.yml, 설명은 docs/DB-SECURITY.md.
# 시험: tools/ci/test_db_harden.sh

set -u
export PGCLIENTENCODING=UTF8 PGOPTIONS='-c search_path=pg_catalog'

MIN_VERSION=170012   # D-25: 이 판을 낼 때 PostgreSQL 17 의 최신 패치. docker-compose.yml 의 이미지 태그와 함께 올린다

# 항목 하나: <번호> <중요도> <판정> <항목> <근거>
good=0 bad=0 ask=0 alt=0 none=0 todo=""
row() {
  case "$3" in
    양호) good=$((good + 1)) ;; 취약) bad=$((bad + 1)) ;; 확인) ask=$((ask + 1)) ;; 대체) alt=$((alt + 1)) ;; *) none=$((none + 1)) ;;
  esac
  line=$(printf '  %s (%s) %s  %s\n             %s' "$1" "$2" "$3" "$4" "$5")
  case "$mode/$3" in
    all/*) printf '%s\n' "$line" ;;
    summary/취약 | summary/확인) todo="$todo$line
" ;;
  esac
}
part() { [ "$mode" = summary ] || echo " $1"; }
# 문제가 있으면 취약, 없으면 양호: <번호> <중요도> <항목> <문제(없으면 빈 글)> <양호일 때의 근거>
judge() { if [ -n "$4" ]; then row "$1" "$2" 취약 "$3" "$4"; else row "$1" "$2" 양호 "$3" "$5"; fi; }

# 관리자로 물어본다. 실패하면 오류 글이 그대로 '문제'가 되어 취약으로 나온다 (점검하지 못한 것을 양호로 보이지 않게)
q() {
  printf '%s\n' "$1" | psql -X -q -At -v ON_ERROR_STOP=1 -v app="$app" -v own="$own" -v bak="$bak" -v adm="$adm" -v db="$db" \
    -v sealed='{audit_log,audit_chain,access_reviews,access_review_entries,inspections,inspection_entries}' \
    -v guards='{audit_log_guard(),audit_log_chain(),"audit_log_canonical(text,bigint,timestamptz,text,text,text,text,jsonb)",audit_log_hash(text),audit_chain_guard(),access_reviews_guard(),inspections_guard()}' \
    -U "$adm" -d "${2:-$db}" 2>&1
}
is_on() { [ "$(q "SELECT current_setting('$1')")" = on ]; }
add() { [ -z "$1" ] || p="${p:+$p. }$1"; }   # 문제 모으기

# 앱과 같은 길(TCP + 비밀번호)로
login() { PGPASSWORD=$2 PGCONNECT_TIMEOUT=10 psql -X -w -q -h 127.0.0.1 -U "$1" -d "$db" -c '' >/dev/null 2>&1; }
# 저장소에 공개된 예시 값, 흔한 기본값, 계정 이름 그대로
is_default() { case "$1" in "" | change-me* | wlm-dev-password | postgres | password | "$app" | "$bak") return 0 ;; *) return 1 ;; esac; }
# 가이드의 복잡도: 영문·숫자·특수문자 가운데 두 가지면 10자 이상, 세 가지면 8자 이상
is_simple() {
  k=0
  case "$1" in *[A-Za-z]*) k=$((k + 1)) ;; esac
  case "$1" in *[0-9]*) k=$((k + 1)) ;; esac
  case "$1" in *[!A-Za-z0-9]*) k=$((k + 1)) ;; esac
  if [ "$k" -ge 3 ]; then [ ${#1} -lt 8 ]; elif [ "$k" = 2 ]; then [ ${#1} -lt 10 ]; else true; fi
}
is_random() { [ ${#1} -eq 48 ] && case "$1" in *[!0-9a-f]*) false ;; esac; }   # 설치 스크립트가 만든 값(16진 48자)인가

accounts() {
  part "계정 관리"
  p=""
  is_default "$pw" && add "앱 계정 '$app' 의 비밀번호가 공개된 예시 값이거나 비어 있습니다"
  [ -z "$bpw" ] || { is_default "$bpw" && add "백업 계정의 비밀번호가 공개된 예시 값입니다"; }
  login "$app" "$pw" || add ".env 의 비밀번호로 '$app' 이 접속되지 않습니다"
  n=$(q "SELECT NULLIF(count(*), 0) || '개' FROM pg_hba_file_rules WHERE auth_method = 'trust'")
  [ -z "$n" ] || add "비밀번호 없이 들어오는 접속 규칙(trust): $n"
  if [ -z "$(q "SELECT 1 FROM pg_authid WHERE rolname = :'adm' AND rolpassword IS NOT NULL")" ]; then e=", 관리자 계정($adm)은 비밀번호 로그인 잠김"; else e=""; fi
  judge D-01 상 "기본 계정의 비밀번호 바꾸기" "$p" "예시 비밀번호 없음, 비밀번호 없이 들어오는 규칙(trust) 없음$e"

  logins=$(q "SELECT string_agg(rolname, ', ' ORDER BY rolname) FROM pg_roles WHERE rolcanlogin")
  n=$(q "SELECT string_agg(rolname, ', ' ORDER BY rolname) FROM pg_roles WHERE rolcanlogin AND rolname NOT IN (:'app', :'bak', :'adm')")
  if [ -z "$n" ]; then row D-02 상 양호 "불필요한 계정" "로그인할 수 있는 계정: $logins"
  else row D-02 상 확인 "불필요한 계정" "이 프로그램이 만들지 않은 계정이 있습니다: $n. 쓰지 않으면 지우세요 (DROP ROLE)"; fi

  p=""
  n=$(q "SELECT string_agg(rolname, ', ' ORDER BY rolname) FROM pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL AND COALESCE(rolvaliduntil, 'infinity') = 'infinity'")
  forever=""
  if [ -n "$n" ] && [ "$days" = 0 ]; then forever="사용기간을 두지 않게 정한 서버입니다(.env 의 WLM_DB_PASSWORD_DAYS=0): $n. 기관 정책과 맞는지 확인하세요"
  elif [ -n "$n" ]; then add "비밀번호 사용기간이 없습니다: $n"; fi
  add "$(q "SELECT '사용기간이 지났습니다: ' || string_agg(rolname, ', ' ORDER BY rolname) FROM pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL AND rolvaliduntil < now()")"
  case ",$libs," in *,passwordcheck,*) ;; *) add "복잡도 검사(passwordcheck)가 꺼져 있습니다" ;; esac
  is_simple "$pw" && add "앱 계정의 비밀번호가 짧거나 단순합니다"
  [ -z "$bpw" ] || { is_simple "$bpw" && add "백업 계정의 비밀번호가 짧거나 단순합니다"; }
  ends=$(q "SELECT string_agg(rolname || ' ' || to_char(rolvaliduntil, 'YYYY-MM-DD'), ', ' ORDER BY rolname) FROM pg_authid WHERE rolcanlogin AND isfinite(rolvaliduntil)")
  if [ -z "$p" ] && [ -n "$forever" ]; then row D-03 상 확인 "비밀번호 사용기간과 복잡도" "$forever"
  else judge D-03 상 "비밀번호 사용기간과 복잡도" "$p" "사용기간 ${days}일($ends 까지), 복잡도 검사(passwordcheck) 켜짐"; fi

  p=""
  [ "$adm" != "$app" ] || add "앱 계정 '$app' 이 DB 관리자(superuser)입니다"
  add "$(q "SELECT '관리자가 더 있습니다: ' || string_agg(rolname, ', ' ORDER BY rolname) FROM pg_roles WHERE rolsuper AND rolname <> :'adm'")"
  add "$(q "SELECT '필요 없는 권한: ' || string_agg(rolname || ' ' || concat_ws('·', CASE WHEN rolcreatedb THEN 'CREATEDB' END, CASE WHEN rolcreaterole THEN 'CREATEROLE' END,
                CASE WHEN rolreplication THEN 'REPLICATION' END, CASE WHEN rolbypassrls THEN 'BYPASSRLS' END), ', ' ORDER BY rolname)
              FROM pg_roles WHERE NOT rolsuper AND (rolcreaterole OR rolreplication OR rolbypassrls OR (rolcreatedb AND rolname <> :'bak'))")"
  add "$(q "SELECT '관리용 역할에 든 계정: ' || string_agg(m.rolname || '(' || g.rolname || ')', ', ')
              FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid
             WHERE NOT m.rolsuper AND m.rolname !~ '^pg_' AND (g.rolsuper OR g.rolname ~ '^pg_')")"
  add "$(q "SELECT '관리자만 바꾸는 서버 설정을 바꿀 권한: ' || string_agg(parname, ', ') FROM pg_parameter_acl")"
  # 관리자가 주인인 SECURITY DEFINER 함수는 부르는 계정에 관리자 권한을 빌려준다
  add "$(q "SELECT '관리자 권한으로 도는 함수: ' || string_agg(oid::regprocedure::text, ', ') FROM pg_proc WHERE prosecdef AND proowner IN (SELECT oid FROM pg_roles WHERE rolsuper)")"
  judge D-04 상 "관리자 권한은 필요한 계정에만" "$p" "관리자(superuser)는 $adm 하나. DB 만들기(CREATEDB)는 복구 시험을 하는 $bak 에만"

  if is_random "$pw" && { [ -z "$bpw" ] || is_random "$bpw"; }; then
    row D-05 중 대체 "비밀번호 재사용 제한" "PostgreSQL 에 이 기능이 없음. 바꿀 때마다 스크립트가 무작위 48자를 새로 만들어 예전 것을 다시 쓰지 않음"
  else
    row D-05 중 확인 "비밀번호 재사용 제한" "사람이 정한 비밀번호입니다. 예전 것을 다시 쓰지 않게 deploy/db/rotate-password.sh 로 바꾸세요"
  fi

  p=""
  if [ -z "$(q "SELECT 1 FROM pg_roles WHERE rolname = :'bak' AND rolcanlogin")" ] || [ -z "$bpw" ]; then add "앱과 백업이 한 계정('$app')을 같이 씁니다"
  else login "$bak" "$bpw" || add ".env 의 비밀번호로 '$bak' 이 접속되지 않습니다"; fi
  judge D-06 중 "계정을 하는 일마다 따로" "$p" "앱 $app, 백업 $bak, 관리자 $adm. 사람은 DB 에 접속하지 않고 화면의 자기 계정을 씀"

  uid=$(awk '/^Uid:/ {print $2}' "/proc/$(head -n 1 "$PGDATA/postmaster.pid")/status" 2>/dev/null)
  case "$uid" in "") p="DB 프로세스의 계정을 읽지 못했습니다" ;; 0) p="DB 가 root 로 돌고 있습니다" ;; *) p="" ;; esac
  judge D-07 중 "root 가 아닌 계정으로 구동" "$p" "DB 프로세스의 계정: uid $uid ($(awk -F: -v u="$uid" '$3 == u {print $1}' /etc/passwd))"

  p=""
  add "$(q "SELECT 'SHA-256 이 아닌 해시: ' || string_agg(rolname, ', ') FROM pg_authid WHERE rolpassword IS NOT NULL AND rolpassword NOT LIKE 'SCRAM-SHA-256\$%'")"
  n=$(q "SELECT current_setting('password_encryption')"); [ "$n" = scram-sha-256 ] || add "password_encryption = $n"
  add "$(q "SELECT '약한 인증 방식의 접속 규칙: ' || string_agg(DISTINCT auth_method, ', ') FROM pg_hba_file_rules WHERE auth_method IN ('md5', 'password')")"
  judge D-08 상 "안전한 암호화 알고리즘" "$p" "저장된 비밀번호와 접속 인증 모두 SCRAM-SHA-256"

  n=$(q "SELECT setting FROM pg_settings WHERE name = 'auth_delay.milliseconds'")
  case ",$libs,/${n:-0}" in
    *,auth_delay,*/0) row D-09 중 취약 "로그인 실패 횟수 제한" "실패할 때 늦추는 시간이 0 입니다 (auth_delay.milliseconds)" ;;
    *,auth_delay,*) row D-09 중 대체 "로그인 실패 횟수 제한" "PostgreSQL 에 계정 잠금이 없음. 틀릴 때마다 ${n}ms 늦추고(auth_delay), 앱과 백업 컨테이너만 접속 창구에 닿음" ;;
    *) row D-09 중 취약 "로그인 실패 횟수 제한" "계정 잠금도 지연(auth_delay)도 없습니다" ;;
  esac
}

access() {
  part "접근 관리"
  rule="concat_ws(' ', type, array_to_string(database, ','), array_to_string(user_name, ','), address, auth_method)"
  p=""
  add "$(q "SELECT '어디서나 들어오는 접속 규칙: ' || string_agg($rule, '; ' ORDER BY rule_number) FROM pg_hba_file_rules
             WHERE type <> 'local' AND auth_method <> 'reject' AND address IN ('all', '0.0.0.0', '::')")"
  add "$(q "SELECT '읽지 못한 접속 규칙: ' || count(*) || '줄' FROM pg_hba_file_rules WHERE error IS NOT NULL HAVING count(*) > 0")"
  n=$(q "SELECT string_agg($rule, '; ' ORDER BY rule_number) FROM pg_hba_file_rules
          WHERE type <> 'local' AND auth_method <> 'reject' AND address NOT IN ('all', '::', '0.0.0.0', 'samenet', '127.0.0.1', '::1')")
  if [ -z "$p" ] && [ -n "$n" ]; then row D-10 상 확인 "지정한 곳에서만 접속" "운영자가 더한 접속 규칙이 있습니다: $n. 필요한 것인지 확인하세요"
  else judge D-10 상 "지정한 곳에서만 접속" "$p" "앱과 백업 계정만, 같은 내부망에서만(pg_hba.conf), 나머지는 거부. listen_addresses=$(q "SELECT current_setting('listen_addresses')")"; fi

  p="" where=""
  for d in "$db" postgres template1; do   # 권한은 DB 마다 따로다. 새 DB 는 template1 을 베낀다
    n=$(q "SELECT string_agg(v, ', ') FROM (
             SELECT v FROM unnest('{pg_authid,pg_shadow,pg_hba_file_rules,pg_roles,pg_user,pg_group,pg_auth_members,pg_db_role_setting,
               pg_settings,pg_stat_activity,pg_stat_ssl,pg_stat_gssapi,pg_stat_replication}'::text[]) v WHERE has_table_privilege('public', v, 'SELECT')
             UNION ALL   -- 뷰의 뒤에 있는 함수. 뷰만 닫으면 바로 불러 같은 것을 본다
             SELECT v FROM unnest('{pg_show_all_settings(),pg_stat_get_activity(integer),pg_stat_get_wal_senders()}'::text[]) v WHERE has_function_privilege('public', v, 'EXECUTE')) x" "$d")
    [ -z "$n" ] || { where="${where:+$where, }$d"; p=$n; }
  done
  [ -z "$p" ] || p="누구나 읽는 시스템 카탈로그(DB $where): $p"
  judge D-11 상 "시스템 테이블은 관리자만" "$p" "비밀번호 해시, 계정 목록과 소속, 서버 설정, 접속 중인 세션, 접속 규칙이 모두 닫혀 있음"
  row D-12 상 "해당 없음" "리스너 비밀번호" "Oracle 의 항목"
  row D-13 중 "해당 없음" "불필요한 ODBC·OLE-DB 드라이버" "Windows 서버의 항목. DB 는 Linux 컨테이너"

  p=""
  for f in "$PGDATA"/postgresql.conf "$PGDATA"/postgresql.auto.conf "$PGDATA"/pg_hba.conf "$PGDATA"/pg_ident.conf "$PGDATA"/log/*; do
    [ -e "$f" ] || continue
    m=$(stat -c %a "$f"); case "$m" in [0-7][04]0) ;; *) add "${f#"$PGDATA"/} 의 권한이 $m 입니다(640 이하여야 함)" ;; esac
  done
  m=$(stat -c %a "$PGDATA"); case "$m" in 700 | 750) ;; *) add "데이터 폴더의 권한이 $m 입니다" ;; esac
  for f in /var/lib/postgresql/.psql_history /root/.psql_history; do
    [ -e "$f" ] || continue
    h=$(stat -c %a "$f"); case "$h" in [0-7]00) ;; *) add "$f 의 권한이 $h 입니다(600 이하여야 함)" ;; esac
  done
  judge D-14 중 "주요 설정 파일의 권한" "$p" "데이터 폴더 $m, postgresql.conf·pg_hba.conf·pg_ident.conf $(stat -c %a "$PGDATA/pg_hba.conf"), 로그 파일도 소유자만"
  row D-15 하 "해당 없음" "리스너 로그와 trace 파일" "Oracle 의 항목"
  row D-16 하 "해당 없음" "Windows 인증 모드" "SQL Server 의 항목"
}

options() {
  part "옵션 관리"
  p=""
  n=$(q "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' AND relname = ANY (:'sealed'::name[])")
  [ "$adm" != "$app" ] || add "앱 계정이 관리자라 감사 기록을 고칠 수 있습니다"
  [ "$n" = 0 ] || [ "$n" = 6 ] || add "감사 표 6개 가운데 ${n}개만 있습니다"
  add "$(q "SELECT '감사 표의 주인이 관리자가 아닙니다(' || string_agg(DISTINCT pg_get_userbyid(relowner), ', ') || ')' FROM pg_class
             WHERE relnamespace = 'public'::regnamespace AND relname = ANY (:'sealed'::name[]) AND relowner NOT IN (SELECT oid FROM pg_roles WHERE rolsuper)")"
  add "$(q "SELECT 'DB 의 주인이 관리자가 아닙니다(' || pg_get_userbyid(datdba) || ')' FROM pg_database WHERE datname = :'db' AND datdba NOT IN (SELECT oid FROM pg_roles WHERE rolsuper)")"
  add "$(q "SELECT '감사 표에 필요 없는 권한: ' || string_agg(DISTINCT concat_ws(' ', CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, a.privilege_type, c.relname), ', ')
              FROM pg_class c, aclexplode(c.relacl) a
             WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY (:'sealed'::name[]) AND a.grantee <> c.relowner
               AND (a.grantee = 0 OR pg_get_userbyid(a.grantee) NOT IN (:'app', :'bak') OR a.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))")"
  # 트리거는 있기만 해서는 모자라다. 꺼 두거나 조건(WHEN)·칸을 붙이면 구멍이 난다. 27 = 행을 고치거나 지우기 전, 34 = 비우기 전, 7 = 넣기 전
  add "$(q "SELECT '기록을 지키는 트리거가 처음과 다른 감사 표: ' || string_agg(DISTINCT rel, ', ' ORDER BY rel)
              FROM (SELECT * FROM (VALUES ('audit_log', 'audit_log_guard()'), ('audit_chain', 'audit_chain_guard()'), ('access_reviews', 'access_reviews_guard()'),
                      ('access_review_entries', 'access_reviews_guard()'), ('inspections', 'inspections_guard()'), ('inspection_entries', 'inspections_guard()')) t (rel, fn),
                      (VALUES (27), (34)) k (kind) UNION ALL VALUES ('audit_log', 'audit_log_chain()', 7)) w
             WHERE to_regclass('public.' || rel) IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = to_regclass('public.' || rel) AND t.tgfoid = to_regprocedure('public.' || fn)
                                  AND t.tgtype = kind AND t.tgenabled IN ('O', 'A') AND t.tgqual IS NULL AND t.tgattr::text = '')")"
  # 그 함수는 관리자 것이고, 이름을 pg_catalog 에서만 찾아야 한다. 찾는 곳을 못 박지 않으면 앱 쪽이 now() 와 이름이 같은 함수를 만들어
  # '1년' 검사를 속일 수 있다. (canonical, hash 는 못 박은 함수 안에서만 불려 따로 못 박지 않는다)
  add "$(q "SELECT '감사 표를 지키는 함수를 믿을 수 없습니다: ' || string_agg(g, ', ')
              FROM unnest(:'guards'::text[]) g LEFT JOIN pg_proc p ON p.oid = to_regprocedure('public.' || g)
             WHERE to_regclass('public.audit_chain') IS NOT NULL
               AND (p.oid IS NULL OR p.proowner NOT IN (SELECT oid FROM pg_roles WHERE rolsuper)
                    OR (p.prorettype = 'trigger'::regtype AND p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']))")"
  # 우리가 만들지 않은 것: 다른 함수, 규칙, 상속, 확장, 행 보안. 까닭은 deploy/db/harden.sh 의 같은 질의에
  add "$(q "WITH RECURSIVE sealed AS (
                SELECT oid, relrowsecurity FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname = ANY (:'sealed'::name[])),
              part (cls, obj) AS (
                (SELECT 'pg_class'::regclass::oid, oid FROM sealed
                 UNION SELECT 'pg_proc'::regclass, to_regprocedure('public.' || g) FROM unnest(:'guards'::text[]) g WHERE to_regprocedure('public.' || g) IS NOT NULL)
                UNION SELECT d.classid, d.objid FROM part JOIN pg_depend d ON d.refclassid = cls AND d.refobjid = obj AND d.deptype IN ('a', 'i')),
              odd (what) AS (
                SELECT pg_describe_object(d.classid, d.objid, d.objsubid) || ' → ' || pg_describe_object(d.refclassid, d.refobjid, 0)
                  FROM part JOIN pg_depend d ON d.classid = cls AND d.objid = obj
                 WHERE (d.refclassid, d.refobjid) NOT IN (SELECT cls, obj FROM part) AND d.refclassid <> 'pg_language'::regclass
                   AND NOT (d.refclassid = 'pg_namespace'::regclass AND d.refobjid = 'public'::regnamespace)
                UNION SELECT pg_describe_object('pg_rewrite'::regclass, r.oid, 0) FROM pg_rewrite r JOIN sealed s ON s.oid = r.ev_class
                UNION SELECT pg_describe_object('pg_class'::regclass, i.inhrelid, 0) || ' (상속받은 표)' FROM pg_inherits i JOIN sealed s ON s.oid = i.inhparent
                UNION SELECT pg_describe_object('pg_class'::regclass, oid, 0) || ' (행 보안)' FROM sealed WHERE relrowsecurity)
            SELECT '감사 표에 모르는 것이 걸려 있습니다: ' || string_agg(what, ', ' ORDER BY what) FROM odd")"
  if [ "$n" = 0 ]; then row D-17 하 확인 "감사 표는 관리자 계정으로" "감사 표가 아직 없습니다. api 가 처음 뜬 뒤 다시 점검하세요"
  else judge D-17 하 "감사 표는 관리자 계정으로" "${p:+$p. 잠그려면 deploy/db/harden.sh}" "감사 표 ${n}개와 DB 의 주인이 $adm. 앱은 넣고 읽기만 하고, 1년이 안 된 기록은 지우지 못함"; fi

  p=""
  add "$(q "SELECT '누구나 접속할 수 있는 DB: ' || string_agg(datname, ', ' ORDER BY datname) FROM pg_database WHERE datallowconn AND has_database_privilege('public', oid, 'CONNECT')")"
  add "$(q "SELECT 'public 스키마가 누구에게나 열려 있습니다' WHERE has_schema_privilege('public', 'public', 'USAGE') OR has_schema_privilege('public', 'public', 'CREATE')")"
  add "$(q "SELECT '누구나 쓰는 표: ' || string_agg(DISTINCT c.relname, ', ') FROM pg_class c, aclexplode(c.relacl) a WHERE a.grantee = 0 AND c.relnamespace = 'public'::regnamespace")"
  judge D-18 상 "PUBLIC 에 준 권한" "$p" "PUBLIC 에는 DB 접속, 스키마, 표의 권한이 없음. PostgreSQL 은 역할을 PUBLIC 에 줄 수 없음"
  row D-19 상 "해당 없음" "OS_ROLES 등" "Oracle 의 항목"

  p=""
  [ "$adm" != "$app" ] || add "로그인하는 앱 계정 '$app' 이 표의 주인입니다"
  add "$(q "SELECT '관리자도 앱의 관리자 계정도 아닌 주인: ' || string_agg(DISTINCT pg_get_userbyid(o), ', ')
              FROM (SELECT relowner AS o FROM pg_class UNION SELECT proowner FROM pg_proc UNION SELECT nspowner FROM pg_namespace WHERE nspname !~ '^pg_temp') x
             WHERE o NOT IN (SELECT oid FROM pg_roles WHERE rolsuper OR rolname = 'pg_database_owner' OR (rolname = :'own' AND NOT rolcanlogin))")"
  judge D-20 하 "객체의 주인" "$p" "주인은 관리자($adm)와 로그인할 수 없는 앱 관리자 계정($own)뿐"

  p=""
  add "$(q "SELECT 'GRANT OPTION 이 붙은 권한: ' || string_agg(DISTINCT x.name || '(' || pg_get_userbyid(a.grantee) || ')', ', ')
              FROM (SELECT relname AS name, relacl AS acl, relowner AS o FROM pg_class UNION ALL SELECT proname, proacl, proowner FROM pg_proc
                     UNION ALL SELECT nspname, nspacl, nspowner FROM pg_namespace UNION ALL SELECT datname, datacl, datdba FROM pg_database) x, aclexplode(x.acl) a
             WHERE a.is_grantable AND a.grantee <> x.o")"
  add "$(q "SELECT 'ADMIN OPTION 으로 받은 역할: ' || string_agg(pg_get_userbyid(a.roleid) || '(' || m.rolname || ')', ', ')
              FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member WHERE a.admin_option AND NOT m.rolsuper")"
  judge D-21 중 "GRANT OPTION" "$p" "권한을 남에게 다시 줄 수 있는 계정이 없음"
  row D-22 하 "해당 없음" "자원 제한(RESOURCE_LIMIT)" "Oracle 의 항목. 여기서는 최대 접속 $(q "SELECT current_setting('max_connections')")개와 컨테이너의 메모리 상한으로 제한"
  row D-23 상 "해당 없음" "xp_cmdshell" "SQL Server 의 항목"
  row D-24 상 "해당 없음" "Registry Procedure" "SQL Server 의 항목"
}

patches() {
  part "패치 관리"
  v=$(q "SELECT current_setting('server_version')")
  if [ "$(q "SELECT current_setting('server_version_num')::int >= $MIN_VERSION")" = t ]; then
    row D-25 상 양호 "보안 패치" "PostgreSQL $v. 새 패치는 프로그램의 새 버전에 담겨 옴"
  else row D-25 상 취약 "보안 패치" "PostgreSQL $v 는 이 버전이 요구하는 판보다 낮습니다"; fi

  p=""
  is_on logging_collector || add "로그를 파일로 남기지 않습니다(logging_collector=off)"
  is_on log_connections || add "접속 기록이 꺼져 있습니다(log_connections)"
  is_on log_disconnections || add "접속 끊김 기록이 꺼져 있습니다(log_disconnections)"
  n=$(q "SELECT current_setting('log_statement')"); case "$n" in ddl | mod | all) ;; *) add "구조 변경(DDL) 기록이 꺼져 있습니다(log_statement=$n)" ;; esac
  if [ -z "$p" ]; then
    f=$(q "SELECT pg_current_logfile()")
    [ -s "$PGDATA/$f" ] || add "지금 쓰는 로그 파일이 없습니다"
  fi
  keep=$(q "SELECT current_setting('log_filename') || '/' || current_setting('log_truncate_on_rotation')")
  if [ -z "$p" ] && [ "$keep" != postgresql-%j.log/on ]; then
    row D-26 상 확인 "감사 기록과 보관 정책" "로그 파일 이름을 바꾼 서버입니다($keep). 1년 이상 남고 오래된 것이 지워지는지 확인하세요"
  else judge D-26 상 "감사 기록과 보관 정책" "$p" "접속, 끊김, 구조 변경, 관리자가 한 모든 일을 하루 한 파일로 1년. 지금 $(ls "$PGDATA/log" 2>/dev/null | wc -l)개, $(du -sh "$PGDATA/log" 2>/dev/null | cut -f1)"; fi
}

main() {
  mode=${1:-all}
  case "$mode" in all | summary) ;; *) echo "모르는 방식입니다: $mode (쓰지 않으면 모두, summary)" >&2; exit 2 ;; esac
  app=$POSTGRES_USER db=${POSTGRES_DB:-$POSTGRES_USER}
  own=${app}_owner bak=${app}_backup adm=""
  pw=${POSTGRES_PASSWORD:-} bpw=${WLM_DB_BACKUP_PASSWORD:-} days=${WLM_DB_PASSWORD_DAYS:-365}
  # 권한을 나눈 DB 는 <앱>_dba, 나누기 전에는 앱 계정, 이름을 바꿔 만든 DB 는 다른 이름일 수 있다
  for r in "${app}_dba" "$app" $(psql -X -At -U "$app" -d "$db" -c 'SELECT pg_get_userbyid(10)' 2>/dev/null); do
    if [ "$(psql -X -At -U "$r" -d "$db" -c "SELECT current_setting('is_superuser')" 2>/dev/null)" = on ]; then adm=$r; break; fi
  done
  [ -n "$adm" ] || { echo "DB '$db' 에 관리자로 접속하지 못해 점검하지 못했습니다" >&2; exit 2; }
  libs=$(q "SELECT replace(current_setting('shared_preload_libraries'), ' ', '')")

  if [ "$mode" = all ]; then
    echo "DB 설정 점검: 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드(KISA, 2026) DBMS 항목"
    echo "대상: DB '$db', $(q 'SELECT version()' | cut -d, -f1), $(q "SELECT to_char(now() AT TIME ZONE current_setting('log_timezone'), 'YYYY-MM-DD HH24:MI ') || current_setting('log_timezone')")"
    echo
  fi
  accounts
  access
  options
  patches
  printf '%s' "$todo"
  echo "  양호 $good, 대체 $alt, 해당 없음 $none, 확인 $ask, 취약 $bad (모두 $((good + alt + none + ask + bad))개 항목)"
  [ "$bad" = 0 ]
}
main "$@"
