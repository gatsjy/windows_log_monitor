"""알림 화면이 보여 주는 것의 권한 — 통합 시험 (보안 점검).

회귀(점검에서 재현): 아무 권한 없는 조회자가 알림 설정·이력에서 당직자 메일 주소, Oracle 접속 계정과 주소, 메일 서버 주소가 든 오류 문구를 봤다.
조회 범위가 있는 규칙 관리자가 '서버 응답 없음' 미리보기로 범위 밖 PC 이름을 봤다. 빈 본문 한 번의 저장으로 규칙이 모두 사라졌다.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

CSRF = {"X-WLM-CSRF": "1"}
YAML = {**CSRF, "Content-Type": "text/plain"}
TEST_DB_NAME = os.environ["WLM_DATABASE_URL"].rpartition("/")[2]
RULES = """settings:
  interval_sec: 30
  fallback_notify: [끊긴웹훅]

rules:
  - name: 로그온 실패
    match: { event_id: "4625" }
    notify: [당직팀, erp, 끊긴웹훅]
"""
# 조회자에게 어떤 응답으로도 나가면 안 되는 것
SECRETS = ("kim@corp.local", "lee@corp.local", "LOGMON", "db1.corp.local", "mail-host", "127.0.0.1", "Connection refused")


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

    from app.alerts.engine import engine
    from app.main import app

    try:
        with TestClient(app) as admin:
            _login(admin, "admin", os.environ["WLM_ADMIN_INITIAL_PASSWORD"])
            clients, ids = {}, {}
            for name in ("viewer", "ruler", "setter", "scoped"):
                made = admin.post("/api/users", json={"username": name, "role": "viewer"}, headers=CSRF).json()
                clients[name], ids[name] = _login(TestClient(app), name, made["temp_password"]), made["user"]["id"]
            for name, body in (("규칙", {"permissions": ["alerts.manage"], "member_ids": [ids["ruler"]]}),
                               ("설정", {"permissions": ["settings.manage"], "member_ids": [ids["setter"]]}),
                               ("의료", {"permissions": ["alerts.manage"], "scope_hosts": ["MED-*"], "member_ids": [ids["scoped"]]})):
                assert admin.post("/api/user-groups", json={"name": name, **body}, headers=CSRF).status_code == 200
            group = admin.post("/api/settings/groups", json={"name": "당직팀"}, headers=CSRF).json()["id"]
            for person in ("kim", "lee"):
                assert admin.post("/api/settings/contacts", json={"name": person, "email": f"{person}@corp.local", "group_ids": [group]},
                                  headers=CSRF).status_code == 200
            # 닫힌 포트 — 연결이 거절된 오류 문구에 서버 주소가 들어간다
            assert admin.put("/api/settings/smtp", json={"host": "127.0.0.1", "port": 9, "security": "none"}, headers=CSRF).status_code == 200
            for body in ({"name": "erp", "type": "oracle", "password": "x",
                          "config": {"mode": "service", "host": "db1.corp.local", "service_name": "ERP", "user": "LOGMON"}},
                         {"name": "끊긴웹훅", "type": "webhook", "url": "http://127.0.0.1:9/x", "config": {"format": "json"}},
                         {"name": "꺼둔 것", "type": "webhook", "url": "http://127.0.0.1:9/x", "is_active": False}):
                assert admin.post("/api/settings/channels", json=body, headers=CSRF).status_code == 200
            Path(os.environ["WLM_ALERTS_FILE"]).write_text(RULES, encoding="utf-8")
            engine.reload(force=True)
            yield {"admin": admin, **clients}
    finally:
        Path(os.environ["WLM_ALERTS_FILE"]).write_text("settings:\n  interval_sec: 30\n\nrules:\n", encoding="utf-8")
        engine.reload(force=True)


@pytest.fixture(scope="module")
def failed_alert(ctx):
    """메일·웹훅 모두 실패한 알림 하나 + 받는 곳이 15분 넘게 실패해 나온 '알림 전송 실패' 하나."""
    from app.alerts import health
    from app.alerts.dispatcher import dispatcher
    from app.alerts.engine import engine
    from app.alerts.message import AlertMessage
    from app.alerts.watchdog import watchdog

    portal = ctx["admin"].portal
    message = AlertMessage(rule="로그온 실패", severity="error", kind="count", group_by="host", group_key="PC-1", event_count=3,
                           threshold=1, window_sec=60, fired_at=datetime.now(UTC))
    alert_id = portal.call(engine.fire, message, ("당직팀", "끊긴웹훅"))
    sql("UPDATE alert_deliveries SET queued_at = queued_at - interval '5 minutes'")   # 메일은 잠깐 모았다 보낸다(묶음) — 그 시간이 지난 것처럼
    portal.call(dispatcher.drain)
    assert {s for (s,) in sql("SELECT status FROM alert_deliveries WHERE alert_id = %s", (alert_id,))} == {"failed"}
    dispatcher.health("당직팀").failing_since = datetime.now(UTC) - timedelta(minutes=20)
    portal.call(watchdog._check_targets, datetime.now(UTC))
    portal.call(lambda: health.current(fresh=True))
    return alert_id


def _leaks(text):
    return [s for s in SECRETS if s in text]


def test_viewer_sees_state_but_not_addresses(ctx, failed_alert):
    from app.alerts.visibility import HIDDEN_ERROR

    c = ctx["viewer"]
    system_id = sql("SELECT id FROM alerts WHERE rule = '알림 전송 실패'")[0][0]
    answers = {path: c.get(path) for path in ("/api/alerts/config", "/api/alerts?since=1d", f"/api/alerts/{failed_alert}",
                                              f"/api/alerts/{system_id}", f"/api/alerts/{failed_alert}/related")}
    assert {p: (r.status_code, _leaks(r.text)) for p, r in answers.items()} == {p: (200, []) for p in answers}

    cfg = answers["/api/alerts/config"].json()
    targets = {n["name"]: n for n in cfg["notifiers"]}
    assert (targets["당직팀"]["type"], targets["당직팀"]["target"]) == ("email", "수신자 2명")
    assert (targets["erp"]["type"], targets["erp"]["target"]) == ("oracle", "")
    assert targets["당직팀"]["health"]["state"] == "failing" and targets["당직팀"]["health"]["last_error"] == HIDDEN_ERROR
    assert targets["꺼둔 것"]["error"].startswith("지금 보낼 수 없습니다") and targets["erp"]["health"]["last_error"] is None
    # 상태 띠의 문장도 읽을 수 있게 남고 오류 문구만 빠진다
    [text] = [p["text"] for p in cfg["health"]["problems"] if p["code"] == "target_failing" and "당직팀" in p["text"]]
    assert "째 보내지 못하고 있습니다" in text and HIDDEN_ERROR in text and all("error" not in p for p in cfg["health"]["problems"])

    row = answers[f"/api/alerts/{failed_alert}"].json()
    assert {(d["status"], d["last_error"]) for d in row["deliveries"]} == {("failed", HIDDEN_ERROR)}
    system = answers[f"/api/alerts/{system_id}"].json()["payload"]["description"]
    assert system.startswith("'당직팀'(으)로 20분째 알림을 보내지 못하고 있습니다") and system.endswith(HIDDEN_ERROR)


@pytest.mark.parametrize("who", ["admin", "ruler", "setter"])
def test_managers_still_see_everything(ctx, failed_alert, who):
    c = ctx[who]
    cfg = c.get("/api/alerts/config").json()
    targets = {n["name"]: n for n in cfg["notifiers"]}
    assert targets["당직팀"]["target"] == "kim@corp.local, lee@corp.local" and targets["erp"]["target"] == "LOGMON@db1.corp.local:1521/ERP"
    assert "127.0.0.1" in targets["당직팀"]["health"]["last_error"] and "사용 안 함" in targets["꺼둔 것"]["error"]
    assert any("127.0.0.1" in p["text"] for p in cfg["health"]["problems"])
    assert "127.0.0.1" in c.get(f"/api/alerts/{failed_alert}").text


def test_skip_reasons_stay_readable(ctx):
    """건너뜀의 이유(무음·받을 수준)는 주소가 없는 우리 문구라 조회자에게도 그대로."""
    from app.alerts.visibility import scrub_deliveries

    class Viewer:
        scopes = None

        def can(self, permission):
            return False

    row = {"rule": "x", "deliveries": [{"status": "skipped", "last_error": "무음 #3: 점검"}, {"status": "sent", "last_error": None}]}
    assert [d["last_error"] for d in scrub_deliveries(Viewer(), row)["deliveries"]] == ["무음 #3: 점검", None]


def test_agent_silent_preview_stays_in_scope(ctx):
    sql("INSERT INTO agents (host, first_seen, last_seen) SELECT h, now() - interval '9 days', now() - interval '2 days'"
        " FROM unnest(%s::text[]) h ON CONFLICT DO NOTHING", (["MED-01", "ADM-SECRET-01"],))
    body = {"rule": {"name": "응답 없음", "kind": "agent_silent", "silent_for_sec": 600}, "hours": 24}
    seen = {who: {s["host"] for s in ctx[who].post("/api/alerts/rules/preview", json=body, headers=CSRF).json()["silent"]}
            for who in ("scoped", "ruler")}
    assert seen == {"scoped": {"MED-01"}, "ruler": {"MED-01", "ADM-SECRET-01"}}


def test_rule_hosts_outside_the_scope_are_only_counted(ctx):
    """규칙에 적힌 서버 이름 — 범위가 있는 조회자에게는 수만. 규칙 관리자에게는 그대로(편집기가 받은 목록을 그대로 저장한다)."""
    from fastapi.testclient import TestClient

    from app.alerts.engine import engine
    from app.main import app

    made = ctx["admin"].post("/api/users", json={"username": "med-viewer", "role": "viewer"}, headers=CSRF).json()
    assert ctx["admin"].post("/api/user-groups", json={"name": "의료 조회", "scope_hosts": ["MED-*"], "member_ids": [made["user"]["id"]]},
                             headers=CSRF).status_code == 200
    viewer = _login(TestClient(app), "med-viewer", made["temp_password"])
    hosts = ["DB-01", "MED-01", "DC-01"]
    Path(os.environ["WLM_ALERTS_FILE"]).write_text(
        RULES + f"  - name: 응답 없음\n    kind: agent_silent\n    silent_for: 10m\n    hosts: [{', '.join(hosts)}]\n    notify: [당직팀]\n", encoding="utf-8")
    engine.reload(force=True)
    try:
        def shown(client):
            return next(r for r in client.get("/api/alerts/config").json()["rules"] if r["name"] == "응답 없음")["hosts"]
        assert shown(viewer) == ["MED-01", "범위 밖 PC 2대"]
        assert shown(ctx["scoped"]) == shown(ctx["viewer"]) == shown(ctx["admin"]) == hosts
        rule = {"name": "응답 없음", "kind": "agent_silent", "silent_for_sec": 900, "hosts": shown(ctx["scoped"]), "notify": ["당직팀"]}
        r = ctx["scoped"].put("/api/alerts/rules", json={"original": "응답 없음", "rule": rule}, headers=CSRF)
        assert r.status_code == 200, r.text
        assert [list(x.hosts) for x in engine.config.rules if x.name == "응답 없음"] == [hosts]
    finally:
        Path(os.environ["WLM_ALERTS_FILE"]).write_text(RULES, encoding="utf-8")
        engine.reload(force=True)


@pytest.mark.parametrize("text", ["", "\n", "# 주석만\n", "{}", "rules:\n", "settings:\n  interval_sec: 30\nrules: []\n"])
def test_saving_no_rules_needs_a_confirmation(ctx, text):
    from app.alerts.engine import engine

    path = Path(os.environ["WLM_ALERTS_FILE"])
    path.write_text(RULES, encoding="utf-8")
    engine.reload(force=True)
    r = ctx["ruler"].put("/api/alerts/config", content=text.encode(), headers=YAML)
    assert r.status_code == 422 and "1개" in r.json()["detail"] and r.headers["X-WLM-Reason"] == "confirm_empty"
    assert path.read_text(encoding="utf-8") == RULES and len(engine.config.rules) == 1
    r = ctx["ruler"].put("/api/alerts/config?confirm_empty=1", content=text.encode(), headers=YAML)
    assert (r.status_code, r.json()) == (200, {"ok": True, "rules": 0})
    # 이미 규칙이 없으면(처음 설치) 묻지 않는다
    assert ctx["ruler"].put("/api/alerts/config", content=text.encode(), headers=YAML).status_code == 200
