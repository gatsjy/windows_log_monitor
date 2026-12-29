"""저장된 비밀값이 새 주소로 따라가지 않는다 — 통합 시험.

회귀(점검에서 재현): 환경설정 권한만 위임받은 사람이 메일 서버 주소를 자기 PC 로 바꾸고 [시험]을 누르면 저장된 비밀번호를 평문으로 받았다.
웹훅의 인증 헤더, Oracle 비밀번호(연결 시험·tnsnames.ora 별칭 바꾸기)도 같은 길이었다. 보내는 곳이 바뀌면 비밀값을 다시 넣어야 한다.
"""

from __future__ import annotations

import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import ClassVar

import psycopg
import pytest

CSRF = {"X-WLM-CSRF": "1"}
TEST_DB_NAME = os.environ["WLM_DATABASE_URL"].rpartition("/")[2]
MAIL_PASSWORD, TOKEN, ORACLE_PASSWORD = "Mail#Stored-2026", "Bearer stored-token-0123456789", "Ora#Stored-2026"
RULES = """settings:
  interval_sec: 30
  fallback_notify: [감시]

rules:
  - name: 로그온 실패
    match: { event_id: "4625" }
    notify: [erp-tns, 감시]
"""
TNS = """ERP, ERP_ALT =
  (DESCRIPTION = (ADDRESS = (PROTOCOL = TCP)(HOST = db1.corp.local)(PORT = 1521))
    (CONNECT_DATA = (SERVICE_NAME = ERP)))
OTHER = (DESCRIPTION = (ADDRESS = (PROTOCOL = TCP)(HOST = db9.corp.local)(PORT = 1521)) (CONNECT_DATA = (SID = X)))
"""


class _Hook(BaseHTTPRequestHandler):
    seen: ClassVar[list[str | None]] = []

    def do_POST(self):  # http.server 가 부르는 이름
        self.rfile.read(int(self.headers["Content-Length"]))
        _Hook.seen.append(self.headers.get("Authorization"))
        echo = self.path == "/echo"   # 받은 요청을 오류 본문에 그대로 돌려주는 서버
        self.send_response(400 if echo else 200)
        self.end_headers()
        self.wfile.write(f"got {self.headers.get('Authorization')}".encode() if echo else b"ok")

    def log_message(self, *args):
        pass


class _Smtp(socketserver.StreamRequestHandler):
    """로그인을 받아 주는 메일 서버 흉내 — AUTH 로 받은 줄을 남긴다."""

    lines: ClassVar[list[str]] = []

    def handle(self):
        self.wfile.write(b"220 fake\r\n")
        for raw in self.rfile:
            line = raw.decode("utf-8", "replace").strip()
            if line.upper().startswith("AUTH"):
                _Smtp.lines.append(line)
                self.wfile.write(b"235 ok\r\n")
            elif line.upper().startswith("EHLO"):
                self.wfile.write(b"250-fake\r\n250 AUTH PLAIN\r\n")
            elif line.upper() == "QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"550 no\r\n")


def sql(query, params=()):
    with psycopg.connect(os.environ["WLM_DATABASE_URL"], autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else None


def _login(client, name, first):
    client.post("/api/auth/login", json={"username": name, "password": first}, headers=CSRF)
    r = client.post("/api/auth/password", json={"current_password": first, "new_password": "Long#Changed2026"}, headers=CSRF)
    assert r.status_code == 200, r.text
    return client


@pytest.fixture(scope="module")
def ctx():
    try:
        with psycopg.connect(os.environ["WLM_ADMIN_DATABASE_URL"], autocommit=True, connect_timeout=3) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB_NAME}" WITH (FORCE)')
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    except psycopg.Error as exc:
        pytest.skip(f"테스트 DB 를 만들 수 없음: {exc}")
    from fastapi.testclient import TestClient

    from app import oracle
    from app.alerts.engine import engine
    from app.main import app

    hook, smtp = HTTPServer(("127.0.0.1", 0), _Hook), socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Smtp)
    for server in (hook, smtp):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with TestClient(app) as admin:
            _login(admin, "admin", os.environ["WLM_ADMIN_INITIAL_PASSWORD"])
            made = admin.post("/api/users", json={"username": "setter", "role": "viewer"}, headers=CSRF).json()
            r = admin.post("/api/user-groups", json={"name": "설정 위임", "permissions": ["settings.manage"],
                                                     "member_ids": [made["user"]["id"]]}, headers=CSRF)
            assert r.status_code == 200, r.text
            setter = _login(TestClient(app), "setter", made["temp_password"])
            Path(oracle.tns_file()).parent.mkdir(parents=True, exist_ok=True)
            oracle.tns_file().write_text(TNS, encoding="utf-8")
            yield {"admin": admin, "setter": setter, "hook": hook.server_port, "smtp": smtp.server_address[1]}
    finally:
        hook.shutdown()
        smtp.shutdown()
        oracle.tns_file().unlink(missing_ok=True)
        Path(os.environ["WLM_ALERTS_FILE"]).write_text("settings:\n  interval_sec: 30\n\nrules:\n", encoding="utf-8")
        engine.reload(force=True)


# ---------------------------------------------------------------- 메일 서버

SMTP = {"host": "mail.corp.local", "port": 587, "security": "starttls", "user": "logmon", "sender": "logmon@corp.local"}


def _stored_smtp():
    from app import secrets

    value, token = sql("SELECT value, secret_enc FROM app_settings WHERE key = 'smtp'")[0]
    return value, secrets.decrypt(token)


@pytest.fixture
def smtp(ctx):
    r = ctx["admin"].put("/api/settings/smtp", json={**SMTP, "password": MAIL_PASSWORD}, headers=CSRF)
    assert r.status_code == 200, r.text
    return ctx["setter"]


def test_smtp_password_does_not_follow_a_new_host(ctx, smtp):
    """점검에서 재현한 길 그대로: 주소를 내 PC 로 바꾸고 시험 메일."""
    _Smtp.lines.clear()
    r = smtp.put("/api/settings/smtp", json={**SMTP, "host": "127.0.0.1", "port": ctx["smtp"], "security": "none"}, headers=CSRF)
    assert r.status_code == 422 and "비밀번호" in r.json()["detail"] and "다시 입력" in r.json()["detail"]
    assert _stored_smtp() == (SMTP, {"password": MAIL_PASSWORD})   # 아무것도 바뀌지 않았다
    smtp.post("/api/settings/smtp/test", json={"to": "x@corp.local"}, headers=CSRF)
    assert _Smtp.lines == []
    # 비밀번호를 다시 넣으면 저장되고, 새 곳으로는 그 비밀번호만 간다
    r = smtp.put("/api/settings/smtp", json={**SMTP, "host": "127.0.0.1", "port": ctx["smtp"], "security": "none",
                                             "password": "typed-again"}, headers=CSRF)
    assert r.status_code == 200, r.text
    smtp.post("/api/settings/smtp/test", json={"to": "x@corp.local"}, headers=CSRF)
    import base64

    [line] = _Smtp.lines
    sent = base64.b64decode(line.split()[-1]).decode()
    assert sent.endswith("typed-again") and MAIL_PASSWORD not in sent


@pytest.mark.parametrize("change", [{"host": "evil.example.com"}, {"port": 2525}, {"user": "other"}, {"security": "none"}])
def test_smtp_each_destination_part_needs_the_password(smtp, change):
    r = smtp.put("/api/settings/smtp", json={**SMTP, **change, "password": None}, headers=CSRF)
    assert r.status_code == 422, r.text
    assert _stored_smtp() == (SMTP, {"password": MAIL_PASSWORD})


@pytest.mark.parametrize("change", [{}, {"sender": "알림 <new@corp.local>"}, {"security": "ssl"}])
def test_smtp_other_changes_keep_the_password(smtp, change):
    r = smtp.put("/api/settings/smtp", json={**SMTP, **change}, headers=CSRF)
    assert r.status_code == 200, r.text
    assert _stored_smtp()[1] == {"password": MAIL_PASSWORD}


def test_smtp_no_login_relay_needs_no_password_but_the_old_one_never_comes_back(ctx, smtp):
    """계정을 비우면(인증 없는 사내 릴레이) 비밀번호가 나가지 않으니 그냥 저장된다. 그 뒤 계정을 다시 넣는 것은 '바뀜'이다."""
    relay = {**SMTP, "host": "127.0.0.1", "port": ctx["smtp"], "security": "none", "user": ""}
    assert smtp.put("/api/settings/smtp", json=relay, headers=CSRF).status_code == 200
    assert smtp.put("/api/settings/smtp", json={**relay, "user": "logmon"}, headers=CSRF).status_code == 422
    assert smtp.put("/api/settings/smtp", json={**relay, "user": "logmon", "clear_password": True}, headers=CSRF).status_code == 200
    assert _stored_smtp()[1] == {}


@pytest.mark.parametrize("sender", ["a@corp.local\nBcc: x@evil.example.com", "a\u2028@corp.local"])
def test_control_characters_never_reach_mail_headers(smtp, sender):
    """머리글이 될 값(보내는 사람·받는 사람)의 줄바꿈 — 저장되면 모든 메일이 만들어지지 않는다(500·전송 실패)."""
    assert smtp.put("/api/settings/smtp", json={**SMTP, "sender": sender}, headers=CSRF).status_code == 400
    assert smtp.post("/api/settings/contacts", json={"name": "x", "email": sender}, headers=CSRF).status_code == 400
    assert smtp.post("/api/settings/smtp/test", json={"to": sender}, headers=CSRF).status_code == 400


# ------------------------------------------------------------------ 웹훅

def _channel(ctx, **body):
    r = ctx["admin"].post("/api/settings/channels", json=body, headers=CSRF)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _secret(channel_id):
    from app import secrets

    return secrets.decrypt(sql("SELECT secret_enc FROM channels WHERE id = %s", (channel_id,))[0][0])


def test_webhook_headers_do_not_follow_a_new_server(ctx):
    c, base = ctx["setter"], {"name": "메신저", "type": "webhook", "config": {"format": "json"}}
    cid = _channel(ctx, **base, url="https://hooks.corp.local/T0/secret-path", headers={"Authorization": TOKEN})
    url = f"/api/settings/channels/{cid}"
    _Hook.seen.clear()
    for moved in (f"http://127.0.0.1:{ctx['hook']}/ok", "https://hooks.corp.local:8443/T0", "http://hooks.corp.local/T0",
                  "https://x@hooks.corp.local/T0"):
        r = c.put(url, json={**base, "url": moved}, headers=CSRF)
        assert r.status_code == 422 and "추가 헤더" in r.json()["detail"], (moved, r.text)
    c.post(f"{url}/test", headers=CSRF)
    assert _Hook.seen == [] and _secret(cid) == {"url": "https://hooks.corp.local/T0/secret-path", "headers": {"Authorization": TOKEN}}

    assert next(x for x in c.get("/api/settings/channels").json()["items"] if x["id"] == cid)["has_headers"] is True
    # 같은 서버의 다른 경로, 이름·수준만 바꾸는 저장은 그대로
    assert c.put(url, json={**base, "url": "https://HOOKS.corp.local:443/T1", "min_severity": "error"}, headers=CSRF).status_code == 200
    assert c.put(url, json={**base, "description": "설명만"}, headers=CSRF).status_code == 200
    assert _secret(cid)["headers"] == {"Authorization": TOKEN}
    # 다시 넣거나 지우면(-) 옮길 수 있다 — 새 서버는 새 값만 받는다
    here = f"http://127.0.0.1:{ctx['hook']}/ok"
    assert c.put(url, json={**base, "url": here, "headers": {"Authorization": "typed again"}}, headers=CSRF).status_code == 200
    assert c.post(f"{url}/test", headers=CSRF).status_code == 200
    assert _Hook.seen == ["typed again"]
    assert c.put(url, json={**base, "url": "https://other.corp.local/x", "headers": {}}, headers=CSRF).status_code == 200
    assert _secret(cid) == {"url": "https://other.corp.local/x"}
    # 저장된 헤더가 없으면 주소만 바꿔도 된다
    assert c.put(url, json={**base, "url": here}, headers=CSRF).status_code == 200


def test_header_values_never_show_in_errors(ctx):
    """http.client 는 줄바꿈 섞인 헤더를 거절하며 값을 오류 문구에 넣고, 받은 요청을 돌려주는 서버는 토큰을 오류 본문에 넣는다."""
    c, base = ctx["admin"], {"name": "헤더 시험", "type": "webhook", "config": {"format": "json"}}
    for bad in ({"Authorization": f"{TOKEN}\nX: y"}, {f"X: {TOKEN}": "x"}):
        r = c.post("/api/settings/channels", json={**base, "url": "https://h.corp.local/x", "headers": bad}, headers=CSRF)
        assert r.status_code == 400 and "stored-token" not in r.text, r.text
    cid = _channel(ctx, **base, url=f"http://127.0.0.1:{ctx['hook']}/echo", headers={"Authorization": TOKEN})
    r = c.post(f"/api/settings/channels/{cid}/test", headers=CSRF)
    assert r.status_code == 502 and "웹훅 응답 400" in r.json()["detail"] and "stored-token" not in r.text


def test_a_broken_webhook_address_is_refused(ctx):
    """포트가 숫자가 아닌 주소는 저장된 뒤 연동 목록·알림 화면 전체를 500 으로 만들었다."""
    for url in ("https://h.corp.local:abc/x", "https://h.corp.local:99999/x", "https:///x", "https://[::1/x"):
        r = ctx["admin"].post("/api/settings/channels", json={"name": "깨진 주소", "type": "webhook", "url": url}, headers=CSRF)
        assert r.status_code == 400 and "주소" in r.json()["detail"], (url, r.text)


# ------------------------------------------------------------------ Oracle

ORA = {"mode": "service", "host": "db1.corp.local", "port": 1521, "service_name": "ERP", "user": "LOGMON"}


@pytest.fixture
def connections(monkeypatch):
    """실제로 접속하지 않고 어디로 어떤 비밀번호가 가는지만 남긴다."""
    from app import oracle

    seen: list[oracle.OracleConn] = []

    def fake(conn):
        if not conn.password:
            raise oracle.OracleError("비밀번호가 저장되어 있지 않습니다")
        seen.append(conn)
        return {"db_name": "X"}

    monkeypatch.setattr(oracle, "test_connection", fake)
    return seen


@pytest.fixture(scope="module")
def erp(ctx):
    return _channel(ctx, name="erp", type="oracle", config=ORA, password=ORACLE_PASSWORD)


@pytest.mark.parametrize("change", [
    {"host": "evil.example.com"}, {"port": 1522}, {"service_name": "X"}, {"user": "SYSTEM"},
    {"mode": "sid", "sid": "ERP"}, {"mode": "dsn", "dsn": "db1.corp.local:1521/ERP"}, {"mode": "tns", "tns_alias": "ERP"}])
def test_oracle_password_does_not_follow_a_new_connection(ctx, erp, connections, change):
    c, moved = ctx["setter"], {**ORA, **change}
    r = c.put(f"/api/settings/channels/{erp}", json={"name": "erp", "type": "oracle", "config": moved}, headers=CSRF)
    assert r.status_code == 422 and "비밀번호" in r.json()["detail"], r.text
    r = c.post("/api/settings/oracle/test-connection", json={"config": moved, "channel_id": erp}, headers=CSRF)
    assert r.status_code == 422 and "비밀번호" in r.json()["detail"], r.text
    assert connections == [] and _secret(erp) == {"password": ORACLE_PASSWORD}
    r = c.post("/api/settings/oracle/test-connection", json={"config": moved, "channel_id": erp, "password": "typed"}, headers=CSRF)
    assert r.status_code == 200 and [x.password for x in connections] == ["typed"]


def test_oracle_same_connection_keeps_the_password(ctx, erp, connections):
    c = ctx["setter"]
    same = {**ORA, "sid": "쓰지 않는 칸", "sql": "BEGIN p(:rule_name); END;"}   # 이 접속 방식이 쓰지 않는 칸·SQL 은 접속처가 아니다
    assert c.post("/api/settings/oracle/test-connection", json={"config": same, "channel_id": erp}, headers=CSRF).status_code == 200
    r = c.put(f"/api/settings/channels/{erp}", json={"name": "erp", "type": "oracle", "config": same, "description": "x"}, headers=CSRF)
    assert r.status_code == 200, r.text
    assert c.post(f"/api/settings/channels/{erp}/test", headers=CSRF).status_code == 200
    assert [x.password for x in connections] == [ORACLE_PASSWORD] * 2


def test_probe_never_uses_the_secret_of_a_webhook(ctx, connections):
    hook = _channel(ctx, name="웹훅 하나", type="webhook", url="https://h.corp.local/x", config={})
    r = ctx["setter"].post("/api/settings/oracle/test-connection", json={"config": ORA, "channel_id": hook}, headers=CSRF)
    assert r.status_code == 502 and connections == []


# ------------------------------------------------------------- tnsnames.ora

def _put_tns(ctx, text, **more):
    return ctx["setter"].put("/api/settings/oracle/tnsnames", json={"text": text, **more}, headers=CSRF)


def _notices():
    return [p["description"] for (p,) in sql("SELECT payload FROM alerts WHERE rule = '관리 작업 알림' ORDER BY id")]


def test_moving_a_tns_alias_asks_for_the_password_again(ctx, connections):
    """연동 설정은 그대로 두고 별칭의 주소만 바꾸는 길 — 저장된 비밀번호를 지우고서만 저장한다."""
    from app import oracle
    from app.alerts.engine import engine

    cid = _channel(ctx, name="erp-tns", type="oracle", config={"mode": "tns", "tns_alias": "erp", "user": "LOGMON"},
                   password=ORACLE_PASSWORD)
    _channel(ctx, name="감시", type="webhook", url="https://watch.corp.local/x", config={})
    Path(os.environ["WLM_ALERTS_FILE"]).write_text(RULES, encoding="utf-8")
    engine.reload(force=True)

    # 가리키는 곳이 그대로면(줄바꿈·주석·다른 별칭) 묻지 않는다
    same = "# 정리함\nERP = (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.corp.local)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=ERP)))\n"
    r = _put_tns(ctx, same + "OTHER = db2.corp.local:1521/Y\n")
    assert r.status_code == 200 and r.json()["passwords_dropped"] == [], r.text
    assert _secret(cid) == {"password": ORACLE_PASSWORD}
    kept = oracle.tns_file().read_text(encoding="utf-8")

    evil = same.replace("db1", "evil")
    for text in (evil, same + evil, "OTHER = db2.corp.local:1521/Y\n"):   # 바꿈 · 같은 별칭을 뒤에 하나 더 · 지움
        r = _put_tns(ctx, text)
        assert r.status_code == 422 and r.headers["X-WLM-Reason"] == "drop_passwords" and "erp-tns" in r.json()["detail"], r.text
    assert oracle.tns_file().read_text(encoding="utf-8") == kept and _secret(cid) == {"password": ORACLE_PASSWORD}
    assert [p.name for p in oracle.tns_dir().iterdir()] == ["tnsnames.ora"]   # 비교용 임시 폴더가 남지 않는다

    before = len(_notices())
    r = _put_tns(ctx, evil, drop_passwords=True)
    assert r.status_code == 200 and r.json()["passwords_dropped"] == ["erp-tns"], r.text
    assert "evil" in oracle.tns_file().read_text(encoding="utf-8") and _secret(cid) == {}
    ctx["setter"].post(f"/api/settings/channels/{cid}/test", headers=CSRF)
    assert connections == []
    row = next(x for x in ctx["admin"].get("/api/settings/channels").json()["items"] if x["id"] == cid)
    assert not row["has_secret"] and "비밀번호" in row["error"]   # 목록에 보인다
    [notice] = _notices()[before:]   # 규칙이 쓰는 연동이면 다른 사람에게 알린다
    assert "연동 erp-tns 의 접속처 변경" in notice and "'erp-tns'(으)로 보낼 수 없습니다" in notice
    [(detail,)] = sql("SELECT detail FROM audit_log WHERE action = 'settings.oracle.tnsnames.save' ORDER BY id DESC LIMIT 1")
    assert detail["passwords_dropped"] == ["erp-tns"]
    body = {"name": "erp-tns", "type": "oracle", "config": {"mode": "tns", "tns_alias": "ERP", "user": "LOGMON"}}
    # 못 쓰게 된 연동도 끄는 것은 된다. 켜 둔 채로는 비밀번호를 다시 넣어야 저장된다
    assert ctx["setter"].put(f"/api/settings/channels/{cid}", json={**body, "is_active": False}, headers=CSRF).status_code == 200
    assert ctx["setter"].put(f"/api/settings/channels/{cid}", json=body, headers=CSRF).status_code == 400
    assert ctx["setter"].put(f"/api/settings/channels/{cid}", json={**body, "password": "typed"}, headers=CSRF).status_code == 200


def test_changed_key_blocks_neither_other_targets_nor_reentry(ctx, smtp, monkeypatch):
    """회귀(점검에서 재현): WLM_SECRET_KEY 를 바꾸면 메일 비밀번호를 풀다 실패해 웹훅까지 모든 알림이 멈추고, 메일 설정 조회·저장이 모두 500 이었다."""
    import dataclasses

    from app import secrets
    from app.alerts import targets
    from app.alerts.engine import engine

    admin = ctx["admin"]
    Path(os.environ["WLM_ALERTS_FILE"]).write_text(
        'settings:\n  interval_sec: 30\nrules:\n  - name: 로그온 실패\n    match: { event_id: "4625" }\n    notify: [운영팀]\n', encoding="utf-8")
    engine.reload(force=True)   # 규칙이 받는 곳을 쓰면 저장이 앞뒤의 받는 곳을 비교한다(adminwatch)
    r = admin.post("/api/settings/channels", headers=CSRF, json={
        "name": "key-hook", "type": "webhook", "url": f"http://127.0.0.1:{ctx['hook']}/ok", "config": {"format": "json"}})
    assert r.status_code == 200, r.text
    with monkeypatch.context() as m:
        m.setattr(secrets, "settings", dataclasses.replace(secrets.settings, secret_key="old-key"))
        locked = secrets.encrypt({"password": MAIL_PASSWORD})
    sql("UPDATE app_settings SET secret_enc = %s WHERE key = 'smtp'", (locked,))

    notifiers, errors = admin.portal.call(targets.load_notifiers)
    assert "key-hook" in notifiers and "다시 입력" in errors["운영팀"]
    for path in ("/api/settings/smtp", "/api/alerts/config", "/api/readiness"):
        assert admin.get(path).status_code == 200, path
    r = smtp.post("/api/settings/smtp/test", json={"to": "x@corp.local"}, headers=CSRF)
    assert r.status_code == 502 and "다시 입력" in r.text   # 빈 비밀번호로 로그인해 보지 않는다
    assert smtp.put("/api/settings/smtp", json=SMTP, headers=CSRF).status_code == 400   # 그대로 두기
    assert smtp.put("/api/settings/smtp", json={**SMTP, "password": "New#Mail-2026"}, headers=CSRF).status_code == 200
    assert _stored_smtp() == (SMTP, {"password": "New#Mail-2026"})
    assert "운영팀" in admin.portal.call(targets.load_notifiers)[0]


def test_smtp_blank_host_goes_back_to_env_but_a_new_host_still_asks(ctx, smtp):
    r = smtp.put("/api/settings/smtp", json={**SMTP, "host": ""}, headers=CSRF)
    assert r.status_code == 200 and r.json()["source"] == "env", r.text
    # 비운 사이에도 저장된 비밀번호는 남아 있다 — 다른 서버를 넣으면 다시 묻는다
    r = smtp.put("/api/settings/smtp", json={**SMTP, "host": "127.0.0.1", "port": ctx["smtp"], "security": "none"}, headers=CSRF)
    assert r.status_code == 422, r.text
