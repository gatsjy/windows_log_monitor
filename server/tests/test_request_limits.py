"""받는 요청의 한계 — 본문 크기, 수집 레코드 수, 처리할 수 없는 값, 응답 머리글, 열린 실시간 스트림의 범위.

회귀: FastAPI 는 로그인을 확인하기 전에 본문을 다 읽고 해석해서, 계정 없이 보낸 큰 본문 하나로 api 메모리가 찼다(웹 점검 web-2).
"""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
import os
import time
from datetime import UTC, datetime

import psycopg
import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from psycopg import conninfo, sql

from app import main, rejects
from app.main import BodyLimit, app
from app.routers import ingest, query

CSRF = {"X-WLM-CSRF": "1"}
KEY = {"X-API-Key": "test-key"}
KB, MB = 1024, 1024 * 1024
TEST_DB_NAME = os.environ["WLM_DATABASE_URL"].rpartition("/")[2]


def call(path, chunks=(), headers=(), method="POST", target=app):
    """ASGI 로 바로 부른다 — 본문을 얼마나 읽었는지 본다. (상태, 응답 본문, 읽은 조각 수, 머리글)"""
    sent, pulled = [], []
    source, ended = iter(chunks), []

    async def receive():
        chunk = next(source, None)
        if chunk is None:
            ended.append(1)   # 다 보낸 뒤에는 끊는다
            return {"type": "http.disconnect"} if len(ended) > 1 else {"type": "http.request", "body": b"", "more_body": False}
        pulled.append(len(chunk))
        return {"type": "http.request", "body": chunk, "more_body": True}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(), "root_path": "",
             "scheme": "http", "query_string": b"", "client": ("10.0.0.9", 5), "server": ("0.0.0.0", 8000),
             "headers": [(b"content-type", b"application/json"), (b"x-wlm-csrf", b"1"), *headers]}
    asyncio.run(target(scope, receive, send))
    body = b"".join(m.get("body", b"") for m in sent)
    return sent[0]["status"], body, len(pulled), {k.decode(): v.decode() for k, v in sent[0]["headers"]}


def _length(n):
    return [(b"content-length", str(n).encode())]


# ------------------------------------------------------------ 본문 크기 (로그인 전)

@pytest.mark.parametrize(("path", "method", "limit"), [
    ("/api/auth/login", "POST", 64 * KB), ("/api/auth/mfa/verify", "POST", 64 * KB), ("/api/searches", "POST", MB),
    ("/api/dashboards/x", "PUT", MB), ("/api/agents/delete", "POST", MB), ("/api/agents/assets", "PUT", 8 * MB),
    ("/api/alerts/config", "PUT", 8 * MB), ("/api/ingest/", "POST", MB), ("/healthz", "GET", MB)])
def test_long_body_is_refused_before_it_is_read(path, method, limit):
    status, body, pulled, headers = call(path, [b"x" * KB] * 3, _length(limit + 1), method)
    assert status == 413 and pulled == 0 and f"최대 {limit // KB}KB" in json.loads(body)["detail"]
    assert "content-security-policy" in headers   # 413 에도 보안 헤더


def test_body_without_a_length_is_counted_while_reading():
    """Transfer-Encoding: chunked 로 길이를 숨기거나 거짓으로 적어도 상한에서 멈춘다."""
    long = [b"x" * 16 * KB] * 200   # 끝을 둔다 — 상한이 듣지 않으면 메모리를 다 쓰는 대신 여기서 실패하게
    for headers in ((), _length(10)):
        status, body, pulled, _ = call("/api/auth/login", long, headers)
        assert status == 413 and "64KB" in json.loads(body)["detail"] and pulled == 5   # 64KB 를 넘는 순간
    status, _, pulled, _ = call("/api/searches", long)
    assert status == 413 and pulled == 65
    # 상한에 딱 맞으면 받는다 — 해석까지 가서 형식 오류
    assert call("/api/auth/login", [b" " * 64 * KB])[0] == 422


def test_large_paths_check_the_account_before_reading():
    """크게 여는 두 경로(수집 대상 목록·알림 규칙 파일)는 로그인·권한을 확인한 뒤에 본문을 읽는다."""
    for path in BodyLimit.LARGE_PATHS:
        status, _, pulled, _ = call(path, [b"x" * MB] * 7, _length(7 * MB), "PUT")
        assert (status, pulled) == (401, 0)


def test_ingest_keeps_its_own_limit():
    seen = []

    async def inner(scope, receive, send):
        for _ in range(3):
            seen.append(len((await receive())["body"]))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    assert call("/api/ingest", [b"x" * MB] * 3, _length(3 * MB), target=BodyLimit(inner))[0] == 200
    assert seen == [MB] * 3


def test_started_response_ends_instead_of_failing():
    """응답을 시작한 뒤(실시간 스트림)에는 413 을 보낼 수 없다 — 읽는 쪽에 '끊김'으로 알린다. 응답 조각은 그대로 하나씩 나간다."""
    got = []

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"one", "more_body": True})
        while (message := await receive())["type"] != "http.disconnect":
            got.append(message["type"])
        await send({"type": "http.response.body", "body": b"two"})

    status, body, pulled, _ = call("/api/live", [b"x" * MB] * 5, method="GET", target=BodyLimit(inner))
    assert (status, body, pulled, got) == (200, b"onetwo", 2, ["http.request"])


def test_invalid_request_does_not_echo_what_was_sent():
    secret = "S3cret#" + "z" * 300
    status, body, _, _ = call("/api/auth/login", [json.dumps({"username": "kim", "password": secret}).encode()])
    detail = json.loads(body)["detail"]
    assert status == 422 and b"S3cret" not in body
    assert [set(d) for d in detail] == [{"type", "loc", "msg"}] and detail[0]["loc"] == ["body", "password"] and detail[0]["msg"]
    status, body, _, _ = call("/api/auth/login", [b'{"password": "S3cret'])   # 깨진 JSON 도
    assert status == 422 and b"S3cret" not in body


# ------------------------------------------------------------ 수집 레코드 수

def test_ingest_refuses_requests_with_too_many_records(monkeypatch):
    rejects._pending.clear()
    client = TestClient(app)   # 기동 작업(DB) 없이 — 거절은 저장보다 앞이다
    flood = gzip.compress(json.dumps([{}] * (ingest.MAX_RECORDS + 1)).encode())
    r = client.post("/api/ingest", content=flood, headers={**KEY, "Content-Encoding": "gzip"})
    assert r.status_code == 413 and "100000건" in r.json()["detail"]
    assert [(status, reason, row[0]) for (_, status, reason, _), row in rejects._pending.items()] == [(413, r.json()["detail"], 1)]
    lines = b"\n".join([b'{"a":1}'] * (ingest.MAX_RECORDS + 1))   # NDJSON 도
    assert client.post("/api/ingest", content=lines, headers=KEY).status_code == 413
    # 키가 틀리면 세지 않는다(본문을 읽기 전)
    assert client.post("/api/ingest", content=flood, headers={"X-API-Key": "x"}).status_code == 401
    rejects._pending.clear()


@pytest.mark.parametrize("unit", [b"{}", b"[]", b'{"a":[[],[]]}', b"1.5", b'"ab"', b'"\\"[",1'])
def test_object_flood_is_refused_before_parsing(monkeypatch, unit):
    """'[{},{},…]' 20MB 는 압축하면 20KB 인데 해석하면 약 500MB 였다(측정) — 해석하기 전에 거절한다."""
    monkeypatch.setattr(ingest.json, "loads", lambda *a, **k: pytest.fail("해석했다"))
    body = b"[" + b",".join([unit] * (5 * MB // (len(unit) + 1))) + b"]"
    with pytest.raises(HTTPException) as exc:
        ingest._parse_records(body)
    assert exc.value.status_code == 413
    with pytest.raises(HTTPException) as exc:   # 4MB 안이어도
        ingest._parse_records(b"[" + b"{}," * 500_000 + b"{}]")
    assert exc.value.status_code == 413


def test_many_lines_are_refused_before_each_is_parsed(monkeypatch):
    """'1\\n1\\n…' 19MB(압축 19KB)는 줄마다 해석하느라 20초 동안 서버가 멈췄다(측정)."""
    real, calls = json.loads, []
    monkeypatch.setattr(ingest.json, "loads", lambda *a, **k: calls.append(1) or real(*a, **k))
    with pytest.raises(HTTPException) as exc:
        ingest._parse_records(b"1\n" * 300_000)
    assert exc.value.status_code == 413 and len(calls) == 1


def test_the_densest_real_agent_requests_pass():
    """Fluent Bit 4.0 을 에이전트 설정(파일 버퍼·gzip·청크 하나 = 요청 하나)으로 돌려 잰 가장 촘촘한 요청:
    한 글자짜리 줄만 든 파일 — 49,149건·4.1MB, 괄호가 많은 JSON 로그 — 18,048건·괄호 18만 개·2.7MB. 상한이 그 두 배 넘게 위에 있어야 한다
    (에이전트는 413 을 받으면 그 청크를 버린다)."""
    tiny = {"date": "2026-12-22T01:02:03.123456Z", "log": "x", "agent_host": "PC", "log_source": "file"}
    dense = {**tiny, "log": '{"a":{"b":[1,2]},"c":[[0,0],[1,1]],"d":[{"e":1},{"f":2}]}'}
    assert len(ingest._parse_records(json.dumps([tiny] * 49_149, separators=(",", ":")).encode())) == 49_149
    # 같은 청크가 4MB 를 넘게 풀리더라도(제어 문자·한글이 여러 배로 늘어남) 괄호 수로는 걸리지 않는다
    padded = json.dumps([{**dense, "pad": "\x1b" * 20}] * 25_000).encode()
    assert len(padded) > 4 * MB and len(ingest._parse_records(padded)) == 25_000
    # 로그 글 안의 괄호·쉼표는 세지 않는다 — 세면 PC 사용자가 글 몇 줄로 그 청크를 버리게 만들 수 있다
    text = [tiny, *({**tiny, "log": '[,"\\' * 20_000} for _ in range(60))]
    assert len(ingest._parse_records(json.dumps(text).encode())) == 61


# ------------------------------------------------------------ 응답 머리글

def _security_headers(path, own):
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": own})
        await send({"type": "http.response.body", "body": b""})

    return call(path, method="GET", target=main.SecurityHeaders(inner))[3]


def test_security_headers_do_not_replace_the_routes_own():
    plain = _security_headers("/api/events", [])
    assert "script-src 'self'" in plain["content-security-policy"] and "'unsafe-inline'" not in plain["content-security-policy"].split("style-src")[0]
    assert plain["cache-control"] == "no-store" and "camera=()" in plain["permissions-policy"]
    # 보고서 iframe 의 더 좁은 CSP, 실시간 스트림의 no-cache 는 그대로
    own = _security_headers("/api/reports/1/html", [(b"content-security-policy", b"default-src 'none'"), (b"cache-control", b"no-cache")])
    assert own["content-security-policy"] == "default-src 'none'" and own["cache-control"] == "no-cache"
    assert "cache-control" not in _security_headers("/", [])   # 화면 파일은 UIStaticFiles 가 정한다
    assert "content-security-policy" not in _security_headers("/docs", [])


# ------------------------------------------------------------ 통합 (DB)

def _new_db():
    try:
        with psycopg.connect(os.environ["WLM_ADMIN_DATABASE_URL"], autocommit=True, connect_timeout=3) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB_NAME}" WITH (FORCE)')
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    except psycopg.Error as exc:
        pytest.skip(f"테스트 DB 를 만들 수 없음: {exc}")


def test_stopping_the_server_writes_the_folded_refusals():
    """차단된 IP 의 거절은 1분에 한 줄로 묶어 메모리에 둔다(auth/service.py) — 서버를 멈출 때 남은 수를 감사로그에 쓴다."""
    from app.auth import service

    _new_db()   # client 픽스처보다 먼저 — 서버를 켰다 끄는 시험이라 따로 띄운다
    with TestClient(app):
        service._limited[("auth.login_failed", "10.200.0.1")] = [time.monotonic(), 7, "kim"]
    with psycopg.connect(os.environ["WLM_DATABASE_URL"]) as conn:
        rows = conn.execute("SELECT detail->>'count' FROM audit_log WHERE actor_ip = '10.200.0.1'").fetchall()
    assert rows == [("7",)]


@pytest.fixture(scope="module")
def client():
    _new_db()
    lines: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(f"{record.levelname} {record.getMessage()}")
    main.log.addHandler(handler)
    key = main.settings.secret_key
    object.__setattr__(main.settings, "secret_key", "change-me-not-printed")   # 예시 값으로 기동한 것처럼 (기동 뒤 되돌린다)
    try:
        with TestClient(app) as c:
            object.__setattr__(main.settings, "secret_key", key)
            main.log.removeHandler(handler)
            c.startup = lines
            initial = os.environ["WLM_ADMIN_INITIAL_PASSWORD"]
            c.post("/api/auth/login", json={"username": "admin", "password": initial}, headers=CSRF)
            c.post("/api/auth/password", json={"current_password": initial, "new_password": "Root#Changed2026"}, headers=CSRF)
            yield c
    finally:
        object.__setattr__(main.settings, "secret_key", key)
        main.log.removeHandler(handler)


def test_startup_names_example_secrets_without_their_values(client):
    [line] = [t for t in client.startup if "예시 비밀값" in t]
    assert line.startswith("ERROR") and "WLM_SECRET_KEY" in line and "WLM_INGEST_API_KEYS" not in line
    assert "change-me" not in "\n".join(client.startup)


def test_startup_and_readiness_call_out_a_superuser_role(client):
    """앱이 DB 관리자로 붙으면 서버 로그와 운영 준비도가 알린다. 운영 권한(dbroles.py)으로 붙은 기동에는 없다."""
    def look():
        client.startup.clear()
        client.portal.call(main.log_db_account)
        items = {i["key"]: i for i in client.get("/api/readiness", headers=CSRF).json()["items"]}
        assert items["example_secrets"]["status"] == "ok"
        return items["db_role"]["status"], any(t.startswith("WARNING") and "슈퍼유저" in t for t in client.startup)

    def connect_as(url):
        object.__setattr__(main.settings, "database_url", url)
        client.portal.call(main.db.close_pool)
        client.portal.call(main.db.open_pool)

    assert not any("슈퍼유저" in t for t in client.startup)
    handler = logging.Handler()
    handler.emit = lambda record: client.startup.append(f"{record.levelname} {record.getMessage()}")
    main.log.addHandler(handler)
    limited = main.settings.database_url
    try:
        assert look() == ("ok", False)
        connect_as(os.environ["WLM_DATABASE_URL"])
        assert look() == ("warn", True)
    finally:
        connect_as(limited)
        main.log.removeHandler(handler)


def test_open_audit_tables_are_logged_daily_but_not_at_startup(client):
    """감사 표를 앱 쪽 역할이 가지면(harden.sh -- open 뒤에 잠그지 않음) 하루 한 번 알린다. 설치 중에는 늘 그 상태라 기동 때는 말하지 않는다."""
    owner = conninfo.conninfo_to_dict(main.settings.database_url)["user"] + "_owner"
    lines: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(f"{record.levelname} {record.getMessage()}")

    def look(*args):
        lines.clear()
        client.portal.call(main.log_db_account, *args)
        return [t for t in lines if t.startswith("WARNING") and "harden.sh" in t]

    main.log.addHandler(handler)
    try:
        with psycopg.connect(os.environ["WLM_DATABASE_URL"], autocommit=True) as conn:
            [before] = conn.execute("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'audit_log'::regclass").fetchone()
            assert before != owner and look() == []
            conn.execute(sql.SQL("ALTER TABLE audit_log OWNER TO {}").format(sql.Identifier(owner)))
            try:
                assert len(look()) == 1 and look(True) == []
            finally:
                conn.execute(sql.SQL("ALTER TABLE audit_log OWNER TO {}").format(sql.Identifier(before)))
            assert look() == []
    finally:
        main.log.removeHandler(handler)


@pytest.mark.parametrize(("changes", "names"), [
    ({"ingest_api_keys": ("real", "dev-ingest-key")}, ["WLM_INGEST_API_KEYS"]),
    ({"ingest_api_keys": ("change-me-ingest-key",)}, ["WLM_INGEST_API_KEYS"]),
    ({"database_url": "postgresql://wlm:wlm-dev-password@db:5432/wlm"}, ["POSTGRES_PASSWORD"]),
    ({"database_url": "postgresql://wlm:change-me-strong-password@db:5432/wlm"}, ["POSTGRES_PASSWORD"]),
    ({"secret_key": "dev-only-secret-key-change-in-production"}, ["WLM_SECRET_KEY"]),
    ({"secret_key": "change-me-generate-with-openssl-rand-hex-32"}, ["WLM_SECRET_KEY"]),
    ({"secret_key": ""}, []),
])
def test_example_secrets_are_recognized(changes, names):
    from dataclasses import replace

    clean = replace(main.settings, ingest_api_keys=("a1b2",), database_url="postgresql://wlm:9f8e@db:5432/wlm", secret_key="0f" * 32)
    assert clean.example_secrets == [] and replace(clean, **changes).example_secrets == names


def test_health_checks_do_not_tell_the_version(client):
    outside = TestClient(app)
    assert outside.get("/healthz").json() == {"status": "ok"}
    alerts = outside.get("/healthz/alerts").json()
    assert "version" not in alerts and alerts["status"] in ("ok", "warn", "down")
    assert client.get("/api/meta", headers=CSRF).json()["version"]   # 로그인 뒤에는 보인다


@pytest.mark.parametrize("params", [
    {"since": "99999999999d"}, {"since": "999999999d"}, {"event_id": "99999999999"}, {"event_id": "9" * 30}, {"level": "99999999999"},
    {"host": "a\x00b"}, {"q": "a\x00b"}, {"f.a": "a\x00b"}, {"f.a\x00": "b"}, {"user": "\x00"}, {"account": "\x00"}])
@pytest.mark.parametrize("path", ["/api/events", "/api/stats/timeseries", "/api/stats/top?field=host"])
def test_values_the_db_cannot_take_are_400(client, path, params):
    """회귀: 조회자가 보낸 이상한 값마다 500 과 긴 추적 기록이 남았다."""
    r = client.get(path, params={**({"field": "host"} if "top" in path else {}), **params}, headers=CSRF)
    assert r.status_code == 400 and isinstance(r.json()["detail"], str), r.text


def test_other_out_of_range_values_are_400(client):
    get = lambda path, **p: client.get(path, params=p, headers=CSRF).status_code
    assert get("/api/stats/timeseries", interval="99999999999d") == 400
    assert get("/api/stats/timeseries", interval="99999999d") == 400     # 날짜 축을 만들다 넘친다
    assert get("/api/agents", since="99999999999d") == 400
    assert get("/api/audit", since="99999999999d") == 400
    assert get("/api/audit", q="a\x00b") == 400
    r = client.put("/api/agents/assets", json={"text": "PC\x00-1"}, headers=CSRF)
    assert r.status_code == 400
    # 접속기록에 넣을 수 없는 글자면 결과를 내주지 않되(ADR-042) 서버 장애(503)로 답하지 않는다
    assert get("/api/events", reason="a\x00b") == 400


def test_bad_values_on_ingest_stay_500():
    """수집은 4xx 를 받으면 에이전트가 그 청크를 버린다 — 격리로도 풀지 못한 값 오류는 예전처럼 500(거절 장부의 상태와 같게)."""
    request = Request({"type": "http", "method": "POST", "path": "/api/ingest", "headers": [], "query_string": b"",
                       "server": ("x", 80), "scheme": "http"})
    with pytest.raises(psycopg.DataError):
        asyncio.run(main._bad_value(request, psycopg.DataError("x")))


def test_assets_still_take_a_long_list(client):
    text = "이름,등급,비고\n" + "\n".join(f"PC-{i:04},일반,{'설명' * 60}" for i in range(4_900))
    assert len(text.encode()) > MB   # 기본 상한보다 큰 정상 목록
    r = client.put("/api/agents/assets", json={"text": text}, headers=CSRF)
    assert r.status_code == 200 and r.json()["total"] == 4_900, r.text[:300]
    assert client.delete("/api/agents/assets", headers=CSRF).status_code == 200
    r = client.put("/api/agents/assets", json={"text": "가" * 2_000_001}, headers=CSRF)   # 8MB 안, 글자 수 상한
    assert r.status_code == 422 and "가가" not in r.text and "2000000" in r.json()["detail"][0]["msg"]
    assert client.put("/api/agents/assets", content=b"PC-1", headers=CSRF).status_code == 422   # JSON 이 아님


def test_report_page_keeps_its_own_csp(client):
    report = client.post("/api/reports", json={"kind": "daily"}, headers=CSRF).json()["id"]
    r = client.get(f"/api/reports/{report}/html", headers=CSRF)
    assert r.status_code == 200 and r.headers["content-security-policy"].startswith("default-src 'none'")
    assert r.headers["x-frame-options"] == "SAMEORIGIN" and "script-src" not in r.headers["content-security-policy"]


# ------------------------------------------------------------ 실시간 스트림

@pytest.fixture
def viewer(client):
    made = client.post("/api/users", json={"username": "streamer", "role": "viewer"}, headers=CSRF).json()
    c = TestClient(app)
    c.post("/api/auth/login", json={"username": "streamer", "password": made["temp_password"]}, headers=CSRF)
    c.post("/api/auth/password", json={"current_password": made["temp_password"], "new_password": "Live#Stream2026x"}, headers=CSRF)
    yield made["user"]["id"], c.cookies["wlm_session"]
    client.patch(f"/api/users/{made['user']['id']}", json={"is_active": False}, headers=CSRF)


def _stream(client, token, change, monkeypatch):
    """/api/live 를 열어 두고 이벤트 하나 → change() → 이벤트 하나. 나온 조각들을 돌려준다(스트림이 끝날 때까지)."""
    from app import live
    from app.auth import deps

    monkeypatch.setattr(query, "LIVE_RECHECK_SEC", -1)   # 30초를 기다리지 않고 조각마다 확인
    event = {"host": "OUT-1", "source": "winevtlog", "category": "system", "level": 4, "ts": datetime.now(UTC).isoformat(), "raw": {}}

    async def run():
        async def receive():
            await asyncio.sleep(3600)

        request = Request({"type": "http", "method": "GET", "path": "/api/live", "query_string": b"", "scheme": "http",
                           "server": ("x", 80), "client": ("10.0.0.9", 1), "headers": [(b"cookie", f"wlm_session={token}".encode())]}, receive)
        await deps.session_user(request)
        chunks = (await query.live_stream(request)).body_iterator
        out = [await anext(chunks)]
        live.broadcaster.publish([event])
        out.append(await anext(chunks))
        await asyncio.to_thread(change)
        live.broadcaster.publish([event])
        try:
            async with asyncio.timeout(5):
                async for chunk in chunks:
                    out.append(chunk)
                    if len(out) >= 4:
                        break
                    live.broadcaster.publish([event])
        finally:
            await chunks.aclose()
        return out, live.broadcaster.subscriber_count

    return client.portal.call(run)


def test_open_stream_follows_scope_role_and_session(client, viewer, monkeypatch):
    """회귀: 조회 범위를 좁히거나 관리자에서 조회자로 낮춰도 열려 있던 실시간 화면은 옛 범위의 로그를 최대 12시간 계속 받았다."""
    user_id, token = viewer
    out, left = _stream(client, token, lambda: None, monkeypatch)   # 바뀐 것이 없으면 계속 흐른다
    assert len(out) == 4 and all("OUT-1" in c for c in out[1:]) and left == 0

    def into_group():
        assert client.post("/api/user-groups", json={"name": "좁은 범위", "scope_hosts": ["MED-*"], "member_ids": [user_id]},
                           headers=CSRF).status_code == 200

    out, left = _stream(client, token, into_group, monkeypatch)
    assert len(out) == 2 and left == 0   # 범위가 바뀐 뒤의 이벤트는 나가지 않고 끝났다 (브라우저가 다시 붙는다)
    [group] = [g for g in client.get("/api/user-groups", headers=CSRF).json()["items"] if g["name"] == "좁은 범위"]
    client.delete(f"/api/user-groups/{group['id']}", headers=CSRF)

    out, _ = _stream(client, token, lambda: client.patch(f"/api/users/{user_id}", json={"role": "admin"}, headers=CSRF), monkeypatch)
    assert len(out) == 2
    out, _ = _stream(client, token, lambda: client.patch(f"/api/users/{user_id}", json={"is_active": False}, headers=CSRF), monkeypatch)
    assert len(out) == 3 and "event: logout" in out[2]
