"""시험할 때도 앱은 운영 서버와 같은 권한의 DB 계정으로 접속한다 (ADR-086, docs/DB-SECURITY.md).

개발·시험 DB 의 계정은 관리자(superuser)다. 그대로 돌리면 운영에서만 막히는 SQL(표 만들기, 감사 표 고치기, 닫힌 시스템 카탈로그 읽기)을
시험이 잡지 못한다. 그래서 db.migrate() 앞뒤에서 deploy/db/harden.sh 의 '열기'와 '잠그기'를 흉내 내고, 앱은 그 앱 계정으로 붙인다.
시험 코드가 직접 여는 연결(WLM_DATABASE_URL)은 관리자 그대로다 — 자료를 넣고 들여다보는 데 쓴다.

여기의 권한은 harden.sh 와 같아야 한다. 그쪽을 바꾸면 여기도 바꾼다 (실제 스크립트의 시험은 tools/ci/test_db_harden.sh).
"""

from __future__ import annotations

import asyncio
import os
import secrets

import psycopg
from psycopg import conninfo, sql

# 주인이 관리자(<앱>_dba)인 표와 앱 계정의 권한
SEALED = {"audit_log": "SELECT, INSERT, DELETE", "audit_chain": "SELECT, UPDATE",
          "access_reviews": "SELECT, INSERT, UPDATE", "access_review_entries": "SELECT, INSERT",
          "inspections": "SELECT, INSERT, UPDATE", "inspection_entries": "SELECT, INSERT"}
# 그 표를 지키는 함수. 이름과 인자까지 적은 것만 관리자 것이 된다
GUARDS = ("audit_log_guard()", "audit_log_chain()", "audit_log_canonical(text,bigint,timestamptz,text,text,text,text,jsonb)",
          "audit_log_hash(text)", "audit_chain_guard()", "access_reviews_guard()", "inspections_guard()")
# 관리자만 보는 시스템 카탈로그와 그 뒤의 함수 (D-11)
CLOSED = ("pg_roles", "pg_user", "pg_group", "pg_auth_members", "pg_db_role_setting", "pg_settings", "pg_stat_activity",
          "pg_stat_ssl", "pg_stat_gssapi", "pg_stat_replication")
CLOSED_FUNCTIONS = "pg_catalog.pg_show_all_settings(), pg_catalog.pg_stat_get_activity(integer), pg_catalog.pg_stat_get_wal_senders()"

# 표·시퀀스·함수의 주인을 정한다. 확장(pg_trgm)의 객체와 표에 딸린 시퀀스(표를 따라감)는 뺀다
_OWNERS = """
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' ELSE 'TABLE' END AS kind, c.oid::regclass::text AS name,
           CASE WHEN c.relkind = 'r' AND c.relname = ANY ({sealed}::name[]) THEN {seal} ELSE {home} END AS who
      FROM pg_class c
     WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'S')
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                          AND (d.deptype = 'e' OR (c.relkind = 'S' AND d.deptype IN ('a', 'i'))))
    UNION ALL
    SELECT 'ROUTINE', p.oid::regprocedure::text,
           CASE WHEN p.oid IN (SELECT to_regprocedure('public.' || g)::oid FROM unnest({guards}::text[]) g) THEN {seal} ELSE {home} END
      FROM pg_proc p
     WHERE p.pronamespace = 'public'::regnamespace
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('ALTER %s %s OWNER TO %I', r.kind, r.name, r.who);
  END LOOP;
END $$"""


# 시험이 관리자 연결로 직접 만든 표(지난달 파티션 등)도 앱이 만든 것처럼 — 주인은 <앱>_owner, 앱은 읽고 쓰기
_ADOPT = """
CREATE SCHEMA IF NOT EXISTS wlm_test;
CREATE OR REPLACE FUNCTION wlm_test.adopt() RETURNS event_trigger LANGUAGE plpgsql AS $$
DECLARE
  r record;
BEGIN
  IF current_setting('is_superuser') = 'on' THEN
    FOR r IN SELECT object_identity FROM pg_event_trigger_ddl_commands() WHERE object_type = 'table' AND schema_name = 'public' LOOP
      EXECUTE format('ALTER TABLE %s OWNER TO %I', r.object_identity, {owner});
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO %I', r.object_identity, {app});
    END LOOP;
  END IF;
END $$;
DROP EVENT TRIGGER IF EXISTS wlm_test_adopt;
CREATE EVENT TRIGGER wlm_test_adopt ON ddl_command_end WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION wlm_test.adopt()"""


class Roles:
    def __init__(self, admin_url: str, name: str):
        self.admin_url, self.name = admin_url, name       # name = 앱 계정. 역할은 DB 서버에 하나라 시험 DB 마다 다르게
        self.owner, self.dba, self.backup = f"{name}_owner", f"{name}_dba", f"{name}_backup"
        self.password = secrets.token_hex(16)
        self.app_url = conninfo.make_conninfo(admin_url, user=name, password=self.password)
        self.ready = False

    def _create(self, conn: psycopg.Connection) -> None:
        for role in (self.name, self.owner, self.dba, self.backup):
            if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
                conn.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(role)))
        conn.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(self.name), sql.Literal(self.password)))
        conn.execute(sql.SQL("GRANT {} TO {} WITH INHERIT FALSE, SET TRUE").format(sql.Identifier(self.owner), sql.Identifier(self.name)))

    def _own(self, conn: psycopg.Connection, seal: str) -> None:
        conn.execute(sql.SQL("ALTER DATABASE {} OWNER TO {}").format(sql.Identifier(conn.info.dbname), sql.Identifier(seal)))
        conn.execute(sql.SQL(_OWNERS).format(sealed=sql.Literal(list(SEALED)), guards=sql.Literal(list(GUARDS)),
                                             seal=sql.Literal(seal), home=sql.Literal(self.owner)))

    def open(self) -> bool:
        """harden.sh open: 모든 것의 주인이 <앱>_owner. 관리자로 붙지 못하는 시험 환경이면 False (앱은 하던 대로 붙는다)."""
        with psycopg.connect(self.admin_url, autocommit=True) as conn:
            if conn.info.parameter_status("is_superuser") != "on":
                return False
            with conn.transaction():
                if not self.ready:
                    self._create(conn)
                    self.ready = True
                app, owner, backup = map(sql.Identifier, (self.name, self.owner, self.backup))
                self._own(conn, self.owner)
                conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(conn.info.dbname)))
                conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}, {}").format(sql.Identifier(conn.info.dbname), app, backup))
                conn.execute(sql.SQL("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
                conn.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}, {}").format(app, backup))
                conn.execute(sql.SQL("GRANT USAGE, CREATE ON SCHEMA public TO {}").format(owner))
                conn.execute(sql.SQL("REVOKE ALL ON {} FROM PUBLIC").format(
                    sql.SQL(", ").join(sql.Identifier("pg_catalog", v) for v in CLOSED)))
                conn.execute(f"REVOKE ALL ON FUNCTION {CLOSED_FUNCTIONS} FROM PUBLIC")
                conn.execute(sql.SQL("GRANT SELECT (rolname, rolvaliduntil) ON pg_catalog.pg_roles TO {}").format(app))
                conn.execute(sql.SQL(_ADOPT).format(owner=sql.Literal(self.owner), app=sql.Literal(self.name)))
        return True

    def lock(self) -> None:
        """harden.sh (잠그기): DB 와 감사 표의 주인이 관리자."""
        with psycopg.connect(self.admin_url, autocommit=True) as conn, conn.transaction():
            self._own(conn, self.dba)
            conn.execute(sql.SQL("GRANT TEMPORARY ON DATABASE {} TO {}").format(
                sql.Identifier(conn.info.dbname), sql.Identifier(self.owner)))
            for table, privileges in SEALED.items():
                if not conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0]:
                    continue   # 옛 스키마까지만 올리는 시험
                name = sql.Identifier(table)
                conn.execute(sql.SQL("REVOKE ALL ON {} FROM PUBLIC, {}, {}").format(name, sql.Identifier(self.name), sql.Identifier(self.owner)))
                conn.execute(sql.SQL("GRANT {} ON {} TO {}").format(sql.SQL(privileges), name, sql.Identifier(self.name)))
                for (seq,) in conn.execute("SELECT d.objid::regclass::text FROM pg_depend d JOIN pg_class s ON s.oid = d.objid AND s.relkind = 'S'"
                                           " WHERE d.refobjid = %s::regclass AND d.deptype IN ('a', 'i')", (table,)).fetchall():
                    conn.execute(sql.SQL("GRANT USAGE ON SEQUENCE {} TO {}").format(sql.SQL(seq), sql.Identifier(self.name)))


def install() -> Roles:
    """앱의 db.migrate() 를 '열기 → 마이그레이션 → 잠그기'로 감싼다. 시험 모듈마다 DB 를 새로 만들므로 기동할 때마다 한다."""
    from app import db
    from app.config import settings

    url = os.environ["WLM_DATABASE_URL"]
    roles = Roles(url, f"{url.rpartition('/')[2]}_app")
    original = db.migrate

    async def migrate() -> None:
        if not await asyncio.to_thread(roles.open):
            return await original()
        object.__setattr__(settings, "database_url", roles.app_url)
        await original()
        return await asyncio.to_thread(roles.lock)

    db.migrate = migrate
    return roles
