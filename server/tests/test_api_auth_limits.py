"""로그인 자원·기록 상한 — 통합 시험.

회귀(보안 점검에서 재현): 로그인마다 128MiB 를 쓰는 해시가 동시에 몇 개든 돌아 로그인 안 한 사람이 api 메모리를 채울 수 있었고, 동시에 보낸
로그인은 IP 제한을 모두 지났고, 차단된 뒤에도 요청마다 지울 수 없는 감사로그가 한 줄씩 쌓였고, 비밀번호 변경 화면에서는 현재 비밀번호를
끝없이 맞혀 볼 수 있었다.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time

import httpx
import psycopg
import pytest

CSRF = {"X-WLM-CSRF": "1"}
TEST_DB_NAME = os.environ["WLM_DATABASE_URL"].rpartition("/")[2]
PASSWORD = "Root#Changed2026"
LIMITED = "detail->>'reason' = 'ip_rate_limited'"


def sql(query, params=()):
    with psycopg.connect(os.environ["WLM_DATABASE_URL"], autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else None


def _new_db():
    try:
        with psycopg.connect(os.environ["WLM_ADMIN_DATABASE_URL"], autocommit=True, connect_timeout=3) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB_NAME}" WITH (FORCE)')
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    except psycopg.Error as exc:
        pytest.skip(f"테스트 DB 를 만들 수 없음: {exc}")


@pytest.fixture(autouse=True)
def _forget():
    from app.auth import service

    service._ip_failures.clear()
    service._limited.clear()
    yield
    assert service._hash_turns == 0   # 어떤 길로 끝나도 해시 차례를 돌려준다


@pytest.fixture(scope="module")
def client():
    _new_db()
    from fastapi.testclient import TestClient

    from app.auth import service
    from app.main import app

    service._ip_failures.clear()
    with TestClient(app) as c:
        initial = os.environ["WLM_ADMIN_INITIAL_PASSWORD"]
        assert _login(c, password=initial).status_code == 200
        assert c.post("/api/auth/password", json={"current_password": initial, "new_password": PASSWORD}, headers=CSRF).status_code == 200
        yield c


def _login(c, username="admin", password=PASSWORD):
    return c.post("/api/auth/login", json={"username": username, "password": password}, headers=CSRF)


def _together(client, requests, path="/api/auth/login", cookies=None):
    """[(IP, 본문)] 을 앱의 이벤트 루프에서 한꺼번에 보낸다."""
    from app.main import app

    async def one(ip, body):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 1)), base_url="http://testserver",
                                     cookies=cookies) as c:
            return await c.post(path, json=body, headers=CSRF)

    async def run():
        return await asyncio.gather(*[one(ip, body) for ip, body in requests])

    return client.portal.call(run)


def _block(ip):
    from app.auth import service

    service._ip_failures[ip].extend([time.monotonic()] * service.IP_MAX_FAILURES)


def _minute_passes():
    from app.auth import service

    for row in service._limited.values():
        row[0] -= service.LIMITED_EVERY_SEC


class _Gate:
    """해시 대신 끼워 넣는 것: 동시에 도는 수를 세고, 열어 줄 때까지(또는 잠깐) 붙잡는다."""

    def __init__(self, hold=0.03, answer=False):
        self.lock, self.running, self.most, self.calls = threading.Lock(), 0, 0, 0
        self.hold, self.answer, self.open = hold, answer, threading.Event()

    def __call__(self, *_):
        with self.lock:
            self.running += 1
            self.calls += 1
            self.most = max(self.most, self.running)
        self.open.wait(self.hold)
        with self.lock:
            self.running -= 1
        return self.answer


# ------------------------------------------------------------------ 서버를 멈출 때 (따로 띄웠다 끈다 — client 보다 먼저)

def test_refusals_not_yet_written_are_written_when_the_server_stops():
    from fastapi.testclient import TestClient

    from app.main import app

    _new_db()
    with TestClient(app) as c:
        _block("testclient")
        assert {_login(c).status_code for _ in range(5)} == {429}
        assert sql(f"SELECT detail->>'count' FROM audit_log WHERE {LIMITED}") == [("1",)]
    assert sql(f"SELECT detail->>'count' FROM audit_log WHERE {LIMITED} ORDER BY id") == [("1",), ("4",)]


# ------------------------------------------------------------------ 해시

def test_only_two_password_hashes_run_at_once(client, monkeypatch):
    from app.auth import service

    gate = _Gate()
    monkeypatch.setattr(service, "dummy_verify", gate)
    monkeypatch.setattr(service, "verify_password", gate)
    responses = _together(client, [(f"10.1.0.{i}", {"username": "admin" if i % 4 == 0 else f"nobody{i}", "password": "x"}) for i in range(12)])
    assert {r.status_code for r in responses} == {401} and gate.calls == 12
    assert gate.most <= 2
    sql("UPDATE users SET failed_count = 0, locked_until = NULL")


def test_a_full_line_is_refused_without_counting_a_failure(client, monkeypatch):
    """확인하지도 않은 비밀번호가 그 계정·IP 의 실패로 세어지면 안 된다."""
    from app.auth import service

    monkeypatch.setattr(service, "HASH_TURNS_MAX", 3)
    monkeypatch.setattr(service, "verify_password", _Gate(hold=0.2, answer=True))
    responses = _together(client, [("10.1.1.1", {"username": "admin", "password": PASSWORD})] * 6)
    refused = [r for r in responses if r.status_code == 429]
    assert len(refused) == 3 and {r.headers["X-WLM-Reason"] for r in refused} == {"busy"}
    assert sorted(r.status_code for r in responses if r not in refused) == [200, 200, 200]
    assert sql("SELECT failed_count, locked_until FROM users WHERE username = 'admin'") == [(0, None)]
    assert "10.1.1.1" not in service._ip_failures


def test_one_address_cannot_fill_the_line_alone():
    from app.auth import service

    assert service.HASH_TURNS_MAX > service.IP_MAX_FAILURES


def test_cancelled_requests_leave_the_line_and_stay_counted(client, monkeypatch):
    """보낸 쪽이 끊거나 서버가 멈춰 취소된 요청: 기다리던 해시는 돌지 않고, 차례는 돌려주고, IP 시도로는 남는다."""
    from app.auth import service

    gate = _Gate(hold=5)
    monkeypatch.setattr(service, "dummy_verify", gate)

    async def run():
        tasks = [asyncio.create_task(service.login(f"nobody{i}", "x", "10.1.2.1", None)) for i in range(10)]
        async with asyncio.timeout(10):   # 줄이 서지 않으면 끝없이 돌지 않고 실패하게
            while gate.running < 2 or service._hash_turns < 10 or service._HASH_POOL._work_queue.qsize() < 8:
                await asyncio.sleep(0.01)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        turns = service._hash_turns
        gate.open.set()
        await service._hash(lambda: None)   # 줄 끝까지 — 취소된 것은 건너뛴다
        return turns

    assert client.portal.call(run) == 0
    assert gate.calls == 2 and len(service._ip_failures["10.1.2.1"]) == 10


# ------------------------------------------------------------------ IP 제한

def test_parallel_logins_cannot_pass_the_ip_limit(client, monkeypatch):
    from app.auth import service

    gate = _Gate(hold=0.005)
    monkeypatch.setattr(service, "dummy_verify", gate)
    responses = _together(client, [("10.1.3.1", {"username": f"nobody{i}", "password": "x"}) for i in range(45)])
    codes = [r.status_code for r in responses]
    assert codes.count(401) == service.IP_MAX_FAILURES == gate.calls and codes.count(429) == 15


def test_successful_logins_behind_one_address_do_not_block_it(client):
    from app.auth import service

    assert {_login(client).status_code for _ in range(service.IP_MAX_FAILURES + 5)} == {200}
    assert "testclient" not in service._ip_failures
    assert _login(client, password="wrong").status_code == 401     # 틀린 것은 남는다
    assert _login(client).status_code == 200
    assert len(service._ip_failures["testclient"]) == 1


def test_server_errors_are_not_attempts(client, monkeypatch):
    """DB 가 잠시 끊긴 동안의 로그인이 쌓여, 돌아온 뒤 그 주소가 10분 동안 막히지 않게."""
    from app.auth import service

    async def broken(*_a, **_k):
        raise RuntimeError("db down")

    async def run():
        for _ in range(3):
            with pytest.raises(RuntimeError):
                await service.login("admin", PASSWORD, "10.1.4.1", None)

    with monkeypatch.context() as m:
        m.setattr(service.db, "fetch_one", broken)
        client.portal.call(run)
    assert "10.1.4.1" not in service._ip_failures


def test_ip_table_has_a_ceiling(monkeypatch):
    from app.auth import service

    monkeypatch.setattr(service, "IPS_MAX", 5)
    for i in range(20):
        service._ip_fail(f"10.1.5.{i}")
    assert list(service._ip_failures) == [f"10.1.5.{i}" for i in range(15, 20)]


# ------------------------------------------------------------------ 차단된 IP 의 기록

def _limited_rows(ip):
    return sql(f"SELECT action, target, (detail->>'count')::int FROM audit_log WHERE {LIMITED} AND actor_ip = %s ORDER BY id", (ip,))


def test_a_blocked_address_writes_one_row_a_minute(client):
    from app.auth import service

    _block("10.1.6.1")
    before = sql("SELECT count(*) FROM audit_log")[0][0]
    responses = _together(client, [("10.1.6.1", {"username": f"name{i % 7}", "password": "x"}) for i in range(200)])
    assert {r.status_code for r in responses} == {429} and responses[0].headers["X-WLM-Reason"] == "rate_limited"
    assert _limited_rows("10.1.6.1") == [("auth.login_failed", "name0", 1)]
    client.portal.call(service.flush_limited)                      # 1분이 안 됐다
    assert sql("SELECT count(*) FROM audit_log")[0][0] == before + 1
    _minute_passes()
    client.portal.call(service.flush_limited)                      # 요청이 멎어도 남은 수가 남는다. 아이디가 여럿이면 적지 않는다
    assert _limited_rows("10.1.6.1")[1:] == [("auth.login_failed", "", 199)]
    _minute_passes()
    _together(client, [("10.1.6.1", {"username": "kim", "password": "x"})])   # 계속되면 다음 요청이 스스로 남긴다
    assert _limited_rows("10.1.6.1")[2:] == [("auth.login_failed", "kim", 1)]
    _minute_passes()
    client.portal.call(service.flush_limited)                      # 조용해지면 잊는다
    assert not service._limited


def test_a_nul_in_the_name_does_not_hide_the_refusals(client):
    """감사로그가 받지 못하는 글자가 든 아이디만 보내면 거절 기록이 남지 않았다."""
    _block("10.1.6.9")
    _together(client, [("10.1.6.9", {"username": "a\x00b", "password": "x"})])
    assert _limited_rows("10.1.6.9") == [("auth.login_failed", "ab", 1)]


def test_more_addresses_than_the_ceiling_share_one_row(client, monkeypatch):
    from app.auth import service
    from app.rejects import OTHER_IP

    monkeypatch.setattr(service, "IPS_MAX", 3)
    ips = [f"10.1.7.{i}" for i in range(8)]
    for ip in ips:
        _block(ip)
    _together(client, [(ip, {"username": "kim", "password": "x"}) for ip in ips * 4])
    assert len(service._limited) == 4
    client.portal.call(lambda: service.flush_limited(closing=True))
    assert sum(n for ip in ips for _, _, n in _limited_rows(ip)) == 12
    assert sum(n for _, _, n in _limited_rows(OTHER_IP)) == 20   # 넘친 다섯 IP 의 것도 수는 남는다


def test_refusals_survive_a_failed_audit_write(client, monkeypatch):
    from app import db
    from app.auth import service

    async def broken(*_a, **_k):
        raise db.AuditError("auth.login_failed")

    _block("10.1.8.1")
    with monkeypatch.context() as m:
        m.setattr(service.db, "audit", broken)
        responses = _together(client, [("10.1.8.1", {"username": "kim", "password": "x"})] * 3)
        assert {r.status_code for r in responses} == {429}         # 기록이 안 돼도 답은 그대로
    assert _limited_rows("10.1.8.1") == []
    _minute_passes()
    client.portal.call(service.flush_limited)
    assert _limited_rows("10.1.8.1") == [("auth.login_failed", "kim", 3)]


# ------------------------------------------------------------------ 비밀번호 변경

def _change(c, current, new="Other#Pass2026"):
    return c.post("/api/auth/password", json={"current_password": current, "new_password": new}, headers=CSRF)


def _state():
    return sql("SELECT failed_count, locked_until IS NOT NULL FROM users WHERE username = 'admin'")[0]


def test_wrong_current_password_locks_and_ends_the_sessions(client):
    assert _login(client).status_code == 200
    assert [_change(client, "wrong").status_code for _ in range(4)] == [400] * 4
    r = _change(client, "wrong")
    assert r.status_code == 423 and r.headers["X-WLM-Reason"] == "locked" and "잠겼습니다" in r.json()["detail"]
    assert client.get("/api/auth/me").status_code == 401
    assert sql("SELECT count(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = 'admin'") == [(0,)]
    assert _login(client).status_code == 423                       # 로그인 화면과 같은 잠금
    assert sql("SELECT detail->>'stage' FROM audit_log WHERE action = 'auth.account_locked' ORDER BY id DESC LIMIT 1") == [("password",)]
    sql("UPDATE users SET failed_count = 0, locked_until = NULL")


def test_a_burst_of_password_guesses_is_capped(client):
    assert _login(client).status_code == 200
    cookies = {"wlm_session": client.cookies.get("wlm_session")}
    responses = _together(client, [("10.1.9.1", {"current_password": f"guess{i}", "new_password": "Other#Pass2026"}) for i in range(25)],
                          "/api/auth/password", cookies)
    checked = sql("SELECT count(*) FROM audit_log WHERE actor_ip = '10.1.9.1' AND detail->>'reason' = 'bad_current'")[0][0]
    assert checked == 5 and 200 not in {r.status_code for r in responses} and _state() == (5, True)
    sql("UPDATE users SET failed_count = 0, locked_until = NULL")


def test_choosing_a_new_password_does_not_use_up_attempts(client):
    assert _login(client).status_code == 200
    for weak in ("weak", "Qwer1234!", PASSWORD) * 3:
        assert _change(client, PASSWORD, weak).status_code == 400
    assert _state() == (0, False)


def test_success_clears_the_failures_even_on_the_last_attempt(client):
    assert _login(client).status_code == 200
    assert [_change(client, "wrong").status_code for _ in range(4)] == [400] * 4
    assert _change(client, PASSWORD).status_code == 200            # 다섯 번째에 맞혔다 — 잠근 채로 두지 않는다
    assert _state() == (0, False) and client.get("/api/auth/me").status_code == 200
    assert _change(client, "Other#Pass2026", PASSWORD).status_code == 200


# ------------------------------------------------------------------ 서버 정보

def test_version_is_shown_only_after_login(client):
    from app import __version__
    from app.config import settings

    client.cookies.clear()
    info = client.get("/api/auth/info")
    assert set(info.json()) == {"notice"} and __version__ not in info.text
    server = {"version": __version__, "api_docs": settings.api_docs}
    assert _login(client).json()["server"] == server and client.get("/api/auth/me").json()["server"] == server


@pytest.mark.parametrize("idle", ["nan", "inf", "-inf", "1e999", "x"])
def test_strange_idle_seconds_are_ignored(client, idle):
    """회귀: nan·inf 는 시간 계산에서 예외가 나 로그인이 필요한 모든 API 가 500 이었다."""
    assert client.get("/api/auth/me", headers={"X-WLM-Idle-Sec": idle}).status_code == 200
