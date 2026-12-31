"""PC 마다 IIS·SQL Server 로그가 들어오는지 (GET /api/agents 의 log_sources) — 판단 표와 통합 시험.

'IIS·SQL 로그가 왜 안 들어오나'에 화면이 답하지 못했다: 위치를 못 찾았는지, 고르지 않았는지, PC 가 꺼졌는지가 모두 '없음'으로 같았다.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from app import logsources

CSRF = {"X-WLM-CSRF": "1"}
KEY = {"X-API-Key": "test-key"}
TEST_DB_NAME = os.environ["WLM_DATABASE_URL"].rpartition("/")[2]
NOW = datetime.now(UTC)
NEVER, HOUR, TWO_DAYS = None, NOW - timedelta(hours=1), NOW - timedelta(days=2)


# ------------------------------------------------------------------ 판단 (DB 없음)

@pytest.mark.parametrize(("state", "last_at", "status"), [
    ("on", HOUR, "receiving"),
    ("on", NOW - timedelta(hours=24), "receiving"),
    ("on", NOW - timedelta(hours=24, seconds=1), "quiet"),
    ("on", NEVER, "quiet"),
    ("missing", NEVER, "missing"),
    ("missing", TWO_DAYS, "missing"),
    ("missing", HOUR, "receiving"),      # 적은 위치가 설치할 때는 없었는데 그 뒤에 생겨 들어오고 있다 (상태는 다시 설치할 때까지 그대로)
    ("off", HOUR, "receiving"),          # 에이전트를 먼저 깔고 IIS 를 나중에 깐 서버
    ("available", NEVER, "available"),
    ("available", HOUR, "available"),
    ("off", NEVER, None),                # IIS 가 없는 보통 PC
    ("off", TWO_DAYS, "absent"),         # IIS 를 지웠거나, 받던 PC 를 위치 없이 다시 설치해 말없이 끊긴 것 — '수집 안 함'이 아니다
    (None, NEVER, None),                 # 옛 에이전트·Linux
    (None, HOUR, "receiving"),
    (None, TWO_DAYS, "quiet"),
])
def test_status_of_a_running_pc(state, last_at, status):
    assert logsources.status(state, last_at, False, NOW) == status


@pytest.mark.parametrize("state", [*logsources.STATES, None])
def test_an_offline_pc_is_offline_not_a_log_problem(state):
    assert logsources.status(state, HOUR, True, NOW) == "offline"
    assert logsources.status(state, TWO_DAYS, True, NOW) == "offline"
    assert logsources.status(state, NEVER, True, NOW) is None


@pytest.mark.parametrize("meta", [None, [], {}, {"iis": "ON"}, {"iis": True}, {"iis": ["on"]}, {"iis": {"on": 1}}, {"iis": "on<b>"}])
def test_unknown_heartbeat_values_mean_unknown(meta):
    assert logsources.heartbeat_state(meta, "iis") is None


def test_problems_first():
    pcs = [("OK", "on"), ("OFFLINE", "on"), ("HAVE", "available"), ("NOFIND-1", "missing"), ("SILENT", "on"), ("BROKE", "missing"), ("PLAIN", "off"), ("REMOVED", "off")]
    agents = [{"host": h, "meta": {"iis": s, "mssql": "off"}, "status": "offline" if h == "OFFLINE" else "online"} for h, s in pcs]
    got = [{"host": h, "source": "iis", "last_at": at} for h, at in (("OK", HOUR), ("OFFLINE", HOUR), ("BROKE", TWO_DAYS), ("REMOVED", TWO_DAYS))]
    rows = logsources.assess(agents, got, NOW)
    assert [(r["host"], r["status"]) for r in rows] == [
        ("BROKE", "missing"), ("NOFIND-1", "missing"), ("SILENT", "quiet"), ("HAVE", "available"), ("REMOVED", "absent"), ("OFFLINE", "offline"), ("OK", "receiving")]
    assert rows[0] == {"host": "BROKE", "kind": "iis", "state": "missing", "last_at": TWO_DAYS, "status": "missing"}


# ------------------------------------------------------------------ 수집 → 화면 API

def sql(query, params=()):
    with psycopg.connect(os.environ["WLM_DATABASE_URL"], autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else None


def _received(host, source, channel, last_at):
    sql("INSERT INTO agent_streams (host, source, channel, day, n, first_at, last_at) VALUES (%s, %s, %s, %s, 1, %s, %s)",
        (host, source, channel, last_at.date(), last_at, last_at))


def _beat(client, host, **state):
    record = {"type": "heartbeat", "agent_host": host, "config_version": "0.5.0", **state}
    assert client.post("/api/ingest", json=[record], headers=KEY).status_code == 200


@pytest.fixture(scope="module")
def client():
    try:
        with psycopg.connect(os.environ["WLM_ADMIN_DATABASE_URL"], autocommit=True, connect_timeout=3) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB_NAME}" WITH (FORCE)')
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    except psycopg.Error as exc:
        pytest.skip(f"테스트 DB 를 만들 수 없음: {exc}")
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        initial = os.environ["WLM_ADMIN_INITIAL_PASSWORD"]
        c.post("/api/auth/login", json={"username": "admin", "password": initial}, headers=CSRF)
        c.post("/api/auth/password", json={"current_password": initial, "new_password": "Root#Changed2026"}, headers=CSRF)
        yield c


def _sources(client):
    body = client.get("/api/agents", params={"since": "24h"}, headers=CSRF).json()
    return {(s["host"], s["kind"]): (s["state"], s["status"], s["last_at"]) for s in body["log_sources"]}


def test_no_pcs_no_rows(client):
    assert client.get("/api/agents", headers=CSRF).json()["log_sources"] == []


def test_heartbeat_and_received_lines_decide_the_status(client):
    _beat(client, "WEB-01", iis="on", mssql="off")
    _beat(client, "DB-01", iis="off", mssql="missing")
    _beat(client, "PC-01", iis="off", mssql="off")
    _beat(client, "OLD-01")                      # 상태를 모르는 옛 에이전트
    _beat(client, "WEB-GONE", iis="on", mssql="off")
    # 실제 수집 경로로 온 IIS 줄 — 채널(사이트)이 달라도 소스 iis 하나로 본다
    line = f"{datetime.now(UTC):%Y-%m-%d %H:%M:%S} 10.0.0.5 GET / - 80 - 10.0.0.9 Mozilla/5.0 - 200 0 0 15"
    assert client.post("/api/ingest", json=[{"log_source": "iis", "agent_host": "WEB-01", "log": line,
                                             "file": "C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex261230.log"}],
                       headers=KEY).status_code == 200
    _received("WEB-01", "iis", "IIS/OLD", NOW - timedelta(days=3))
    _received("OLD-01", "mssql", "", NOW - timedelta(days=3))
    _received("WEB-GONE", "iis", "", NOW - timedelta(hours=5))
    sql("UPDATE agents SET last_seen = %s WHERE host = 'WEB-GONE'", (NOW - timedelta(hours=5),))
    # 남기는 기간(35일)이 지난 기록이 아직 지워지지 않았어도 보지 않는다
    _received("PC-01", "iis", "", NOW - timedelta(days=40))

    got = _sources(client)
    assert {k: v[:2] for k, v in got.items()} == {
        ("DB-01", "mssql"): ("missing", "missing"), ("OLD-01", "mssql"): (None, "quiet"),
        ("WEB-GONE", "iis"): ("on", "offline"), ("WEB-01", "iis"): ("on", "receiving")}
    # 여러 채널·날짜 중 가장 늦은 것
    assert datetime.fromisoformat(got[("WEB-01", "iis")][2]) > NOW - timedelta(minutes=5)
    assert got[("DB-01", "mssql")][2] is None


def _httperr(client, host, minutes=3):
    """유휴 연결 끊김 한 줄 — 접속 로그가 하나도 안 와도 쓰는 웹 서버라면 늘 온다."""
    at = datetime.now(UTC) - timedelta(minutes=minutes)
    line = f"{at:%Y-%m-%d %H:%M:%S} 10.0.0.9 51000 10.0.0.5 80 - - - - - - - Timer_ConnectionIdle - - - -"
    record = {"log_source": "iis", "agent_host": host, "log": line, "file": "C:\\Windows\\System32\\LogFiles\\HTTPERR\\httperr1.log"}
    assert client.post("/api/ingest", json=[record], headers=KEY).status_code == 200


def test_httperr_lines_do_not_prove_that_access_logs_arrive(client):
    """HTTPERR 는 위치가 정해져 있어 IIS 로그 위치가 틀린 PC 도 보낸다 — '수신 중'이면 고칠 것이 가려진다 (검토에서 재현)."""
    _beat(client, "WEB-WRONG", iis="missing", mssql="off")
    _beat(client, "WEB-NOLOG", iis="on", mssql="off")
    for host in ("WEB-WRONG", "WEB-NOLOG"):
        _httperr(client, host)
    assert sql("SELECT DISTINCT channel FROM agent_streams WHERE host = 'WEB-WRONG'") == [("IIS/HTTPERR",)]
    got = _sources(client)
    assert got[("WEB-WRONG", "iis")] == ("missing", "missing", None)
    assert got[("WEB-NOLOG", "iis")] == ("on", "quiet", None)


def test_quiet_httperr_is_not_a_broken_stream(client):
    """거절된 요청이 없는 밤은 정상이다 — '수신이 끊긴 채널'(화면·규칙 1000024·보고서)에 넣지 않는다. 같은 모양의 접속 로그는 넣는다."""
    _beat(client, "WEB-CALM", iis="on", mssql="off")
    sql("UPDATE agents SET up_since = %s WHERE host = 'WEB-CALM'", (NOW - timedelta(days=9),))
    for channel in ("IIS/HTTPERR", "IIS/W3SVC1"):
        for day in range(1, 7):
            at = NOW - timedelta(days=day)
            sql("INSERT INTO agent_streams (host, source, channel, day, n, first_at, last_at) VALUES ('WEB-CALM', 'iis', %s, %s, 300, %s, %s)",
                (channel, at.date(), at, at))
    body = client.get("/api/agents", params={"since": "24h"}, headers=CSRF).json()
    assert [s["channel"] for s in body["silent_streams"] if s["host"] == "WEB-CALM"] == ["IIS/W3SVC1"]


def test_scoped_users_see_only_their_pcs(client):
    from fastapi.testclient import TestClient

    from app.main import app

    _beat(client, "WS-IIS", iis="missing", mssql="off")
    _beat(client, "SRV-IIS", iis="missing", mssql="off")
    temp = client.post("/api/users", json={"username": "ward2", "role": "viewer"}, headers=CSRF).json()
    assert client.post("/api/user-groups", json={"name": "병동", "scope_hosts": ["WS-*"], "member_ids": [temp["user"]["id"]]},
                       headers=CSRF).status_code == 200
    ward = TestClient(app)
    ward.post("/api/auth/login", json={"username": "ward2", "password": temp["temp_password"]}, headers=CSRF)
    ward.post("/api/auth/password", json={"current_password": temp["temp_password"], "new_password": "Scope#Member2026"},
              headers=CSRF)
    assert set(_sources(ward)) == {("WS-IIS", "iis")}
    assert {("WS-IIS", "iis"), ("SRV-IIS", "iis")} <= set(_sources(client))
