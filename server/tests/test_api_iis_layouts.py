"""IIS 열 순서 영속화(ADR-037, BACKLOG B-08) 통합 테스트: 요청 사이·서버 재시작·멈춘 사이 새 파일·실패한 요청·정리,
MSSQL 줄마다(0.3.0)·묶음(0.4.0) 레코드를 섞어 넣어도 같게 세는지, HTTPERR 의 열 순서와 IIS 대시보드의 건수."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import psycopg
import pytest

CSRF = {"X-WLM-CSRF": "1"}
KEY = {"X-API-Key": "test-key"}
TEST_DB_NAME = os.environ["WLM_DATABASE_URL"].rpartition("/")[2]

# 사용자 지정 15열 — 칸 수가 기본 순서와 같아서 예전에는 재시작 뒤 기본 순서로 잘못 읽었다
FIELDS = ("date time s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "
          "cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken")
DIR = r"C:\inetpub\logs\LogFiles\W3SVC3"


def sql(query, params=None):
    with psycopg.connect(os.environ["WLM_DATABASE_URL"], autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else None


def _line(user="lee", ip="198.51.100.9", status=401):
    return f"{datetime.now(UTC):%Y-%m-%d %H:%M:%S} WEB03 10.0.0.10 POST /login - 443 {user} {ip} Mozilla/5.0 {status} 1 0 15"


def _iis(host, file, log):
    return {"log": log, "file": file, "agent_host": host, "log_source": "iis"}


@pytest.fixture(scope="module")
def client():
    try:
        with psycopg.connect(os.environ["WLM_ADMIN_DATABASE_URL"], autocommit=True, connect_timeout=3) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB_NAME}" WITH (FORCE)')
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    except psycopg.Error as exc:
        pytest.skip(f"테스트 DB 를 만들 수 없음: {exc}")
    from fastapi.testclient import TestClient

    from app import repository
    from app.main import app

    repository.forget_iis_layouts()
    with TestClient(app) as c:
        initial = os.environ["WLM_ADMIN_INITIAL_PASSWORD"]
        c.post("/api/auth/login", json={"username": "admin", "password": initial}, headers=CSRF)
        c.post("/api/auth/password", json={"current_password": initial, "new_password": "Root#Changed2026"}, headers=CSRF)
        yield c


def _ingest(client, records):
    r = client.post("/api/ingest", json=records, headers=KEY)
    assert r.status_code == 200, r.text
    return r.json()


def _items(client, **params):
    r = client.get("/api/events", params={"since": "1h", **params}, headers=CSRF)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _event(client, item):
    r = client.get(f"/api/events/{item['id']}", headers=CSRF)
    assert r.status_code == 200, r.text
    return r.json()


def test_header_only_request_is_stored_and_used_by_the_next_request(client):
    file = DIR + r"\u_ex261019.log"
    assert _ingest(client, [_iis("WEB-L1", file, "#Software: Microsoft Internet Information Services 10.0"),
                            _iis("WEB-L1", file, "#Fields: " + FIELDS)]) == {"accepted": 0, "heartbeats": 0}
    rows = sql("SELECT dir, fields FROM iis_layouts WHERE host = 'WEB-L1' AND file = %s", (file,))
    assert rows == [("C:/inetpub/logs/LogFiles/W3SVC3", FIELDS)]
    _ingest(client, [_iis("WEB-L1", file, _line())])
    [item] = _items(client, host="WEB-L1")
    assert (item["src_ip"], item["username"], item["event_id"], item["level"]) == ("198.51.100.9", "lee", 401, 3)
    assert "_layout" not in _event(client, item)["raw"]["iis"]


OTHER = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) "
         "sc-status sc-substatus sc-win32-status time-taken sc-bytes")  # 같은 폴더의 더 새 파일 — 다른 구성 (16칸)


def test_server_restart_reads_the_files_own_layout_from_db(client):
    from app import repository

    file, newer = DIR + r"\u_ex261017.log", DIR + r"\u_ex261018.log"
    _ingest(client, [_iis("WEB-R", file, "#Fields: " + FIELDS)])
    _ingest(client, [_iis("WEB-R", newer, "#Fields: " + OTHER)])  # 폴더의 '최신'은 다른 구성
    repository.forget_iis_layouts()  # 캐시를 비우지 않으면 캐시 덕분에 통과한다
    _ingest(client, [_iis("WEB-R", file, _line(user="park", ip="198.51.100.10"))])  # 늦게 온 어제 파일의 줄
    [item] = _items(client, host="WEB-R", user="park")
    assert (item["src_ip"], item["event_id"]) == ("198.51.100.10", 401)
    assert "_layout" not in _event(client, item)["raw"]["iis"]  # 폴더 순서가 아니라 그 파일의 순서로


def test_new_file_while_agent_was_stopped_uses_the_folder_layout(client):
    # 어제 파일의 머리줄은 받았고, 에이전트가 멈춘 사이 생긴 오늘 파일은 끝부터 읽혀 머리줄이 오지 않았다
    old, new = DIR + r"\u_ex261018.log", DIR + r"\u_ex261019.log"
    _ingest(client, [_iis("WEB-L2", old, "#Fields: " + FIELDS)])
    from app import repository

    repository.forget_iis_layouts()
    _ingest(client, [_iis("WEB-L2", new, _line(user="choi", ip="198.51.100.11")),
                     _iis("WEB-L2", new, "garbage line with five parts")])
    [parsed] = _items(client, host="WEB-L2", user="choi")
    assert _event(client, parsed)["raw"]["iis"]["_layout"] == "site"
    raw = [i for i in _items(client, host="WEB-L2") if i["message"] == "garbage line with five parts"]
    assert len(raw) == 1 and raw[0]["event_id"] is None  # 칸 수가 다르면 원문 그대로
    # 새 파일의 행은 생기지 않는다 (머리줄을 받은 적 없음)
    assert sql("SELECT count(*) FROM iis_layouts WHERE host = 'WEB-L2'") == [(1,)]


def test_folder_layout_learned_while_running_serves_the_next_new_file(client):
    # 서버를 다시 시작하지 않은 채: 폴더에 아무것도 없다고 캐시한 뒤 머리줄이 오면, 그 뒤 새 파일도 그 순서로
    a, b, c = (DIR + rf"\u_ex2610{d}.log" for d in ("01", "02", "03"))
    _ingest(client, [_iis("WEB-C", a, _line(user="kang", ip="198.51.100.30"))])   # 폴더 = 없음 (캐시)
    _ingest(client, [_iis("WEB-C", b, "#Fields: " + FIELDS)])
    _ingest(client, [_iis("WEB-C", c, _line(user="jung", ip="198.51.100.31"))])
    [item] = _items(client, host="WEB-C", user="jung")
    assert (item["src_ip"], _event(client, item)["raw"]["iis"]["_layout"]) == ("198.51.100.31", "site")
    assert _items(client, host="WEB-C", user="kang") == []  # 그 전 줄은 원문으로 남았다 (틀리게 읽지 않음)


def test_failed_request_does_not_teach_the_cache(client, monkeypatch):
    from app import repository

    file = DIR + r"\u_ex261020.log"

    async def broken(*args, **kwargs):
        raise RuntimeError("DB 쓰기 실패 흉내")

    monkeypatch.setattr(repository, "insert_batch", broken)
    with pytest.raises(RuntimeError):
        client.post("/api/ingest", json=[_iis("WEB-L3", file, "#Fields: " + FIELDS)], headers=KEY)
    monkeypatch.undo()
    assert ("WEB-L3", file) not in repository._IIS_FILE
    assert sql("SELECT count(*) FROM iis_layouts WHERE host = 'WEB-L3'") == [(0,)]
    # 에이전트가 청크째 다시 보내면 그때 배운다
    _ingest(client, [_iis("WEB-L3", file, "#Fields: " + FIELDS), _iis("WEB-L3", file, _line(user="han"))])
    assert [i["username"] for i in _items(client, host="WEB-L3")] == ["han"]


def test_purge_keeps_the_latest_layout_of_each_folder(client):
    from app import partitions

    now = datetime.now(UTC)
    rows = [("PURGE", "A/old.log", "A", now - timedelta(days=50)),     # 같은 폴더에 더 새 것이 있음 → 지움
            ("PURGE", "A/mid.log", "A", now - timedelta(days=40)),     # 오래됐지만 폴더 A 의 최신 → 남김
            ("PURGE", "B/old.log", "B", now - timedelta(days=60)),     # 더 새 것이 최근 → 지움
            ("PURGE", "B/new.log", "B", now - timedelta(days=1)),
            ("PURGE", "C/only.log", "C", now - timedelta(days=400))]   # 폴더에 하나뿐 → 남김
    for host, file, directory, seen in rows:
        sql("INSERT INTO iis_layouts (host, file, dir, fields, seen_at) VALUES (%s, %s, %s, 'date time', %s)",
            (host, file, directory, seen))
    client.portal.call(partitions.purge_iis_layouts)  # 앱의 이벤트 루프에서 (연결 풀은 그 루프의 것)
    left = sql("SELECT file FROM iis_layouts WHERE host = 'PURGE' ORDER BY file")
    assert [r[0] for r in left] == ["A/mid.log", "B/new.log", "C/only.log"]


def test_mssql_plain_and_multiline_records_count_the_same(client):
    stamp = datetime.now(ZoneInfo("Asia/Seoul")).strftime("%Y-%m-%d %H:%M:%S.00")
    plain = [  # 0.3.0 이하: 줄마다
        f"{stamp} Server      Microsoft SQL Server 2022 (RTM) - 16.0.1000.6 (X64)",
        "\tCopyright (C) 2022 Microsoft Corporation",
        f"{stamp} Logon       Error: 18456, Severity: 14, State: 8.",
        f"{stamp} Logon       Login failed for user 'sa'. Reason: x [CLIENT: 198.51.100.20]",
    ]
    merged = [plain[0] + "\r\n" + plain[1] + "\r\n", plain[2] + "\r\n", plain[3] + "\r\n"]  # 0.4.0: 묶여 옴
    records = [{"log": log, "agent_host": "DB-P", "log_source": "mssql", "file": r"I1\ERRORLOG"} for log in plain]
    records += [{"log": log, "agent_host": "DB-M", "log_source": "mssql", "file": r"I1\ERRORLOG"} for log in merged]
    assert _ingest(client, records)["accepted"] == 7
    for host in ("DB-P", "DB-M"):
        assert [(i["username"], i["src_ip"]) for i in _items(client, host=host, event_id="18456")] == \
            [("sa", "198.51.100.20")]
    [banner] = [i for i in _items(client, host="DB-M") if i["provider"] == "Server"]
    assert _event(client, banner)["raw"]["mssql"]["lines"] == 2


def test_custom_layout_ip_and_user_are_searchable_and_counted(client):
    file = DIR + r"\u_ex261021.log"
    _ingest(client, [_iis("WEB-T1", file, "#Fields: " + FIELDS), _iis("WEB-T1", file, _line(user="yoon", ip="198.51.100.40")),
                     _iis("WEB-T1", file, _line(user="yoon", ip="198.51.100.40")), _iis("WEB-T1", file, _line(user="seo", ip="198.51.100.41"))])
    params = {"since": "1h", "host": "WEB-T1", "category": "iis"}
    r = client.get("/api/stats/top", params={**params, "field": "ip"}, headers=CSRF)
    assert [(i["value"], i["n"]) for i in r.json()["items"]] == [("198.51.100.40", 2), ("198.51.100.41", 1)]
    r = client.get("/api/stats/top", params={**params, "field": "user"}, headers=CSRF)
    assert [(i["value"], i["n"]) for i in r.json()["items"]] == [("yoon", 2), ("seo", 1)]
    assert len(_items(client, host="WEB-T1", ip="198.51.100.41")) == 1


# ------------------------------------------------------------- HTTP.sys 오류 로그 (HTTPERR)

HTTPERR_FILE = r"C:\Windows\System32\LogFiles\HTTPERR\httperr1.log"
HTTPERR_FIELDS = "date time c-ip s-reason sc-status s-queuename cs-method cs-uri"   # 관리자가 필드를 고른 서버 — 기본 순서로는 못 읽는다


def _err(ip="198.51.100.60", tail="AppOffline 503 EMRPool GET /emr/login?x=1"):
    return f"{datetime.now(UTC):%Y-%m-%d %H:%M:%S} {ip} {tail}"


def test_httperr_layout_is_stored_and_survives_a_restart(client):
    from app import repository

    _ingest(client, [_iis("WEB-E1", HTTPERR_FILE, "#Fields: " + HTTPERR_FIELDS)])
    assert sql("SELECT dir, fields FROM iis_layouts WHERE host = 'WEB-E1'") == \
        [("C:/Windows/System32/LogFiles/HTTPERR", HTTPERR_FIELDS)]
    repository.forget_iis_layouts()
    _ingest(client, [_iis("WEB-E1", HTTPERR_FILE, _err()),
                     _iis("WEB-E1", HTTPERR_FILE.replace("1.log", "2.log"), _err(ip="198.51.100.61"))])   # 머리줄을 못 받은 다음 파일
    items = {i["src_ip"]: i for i in _items(client, host="WEB-E1")}
    assert set(items) == {"198.51.100.60", "198.51.100.61"}
    assert all((i["channel"], i["event_id"], i["level"], i["category"]) == ("IIS/HTTPERR", 503, 2, "iis") for i in items.values())
    first, second = (_event(client, items[ip])["raw"]["iis"] for ip in ("198.51.100.60", "198.51.100.61"))
    assert (first["reason"], first["app_pool"], first["uri_query"], "_layout" in first) == ("AppOffline", "EMRPool", "x=1", False)
    assert second["_layout"] == "site"


def test_httperr_and_access_logs_in_one_folder_keep_their_own_layout_in_db(client):
    from app import repository

    folder = "D:\\weblogs\\"
    _ingest(client, [_iis("WEB-E2", folder + "u_ex261018.log", "#Fields: " + FIELDS)])
    _ingest(client, [_iis("WEB-E2", folder + "httperr1.log", "#Fields: " + HTTPERR_FIELDS)])   # 폴더의 더 새 머리줄
    repository.forget_iis_layouts()
    _ingest(client, [_iis("WEB-E2", folder + "u_ex261019.log", _line(user="moon", ip="198.51.100.62")),
                     _iis("WEB-E2", folder + "httperr2.log", _err(ip="198.51.100.63"))])
    items = {i["src_ip"]: i for i in _items(client, host="WEB-E2")}
    assert {ip: (i["channel"], i["event_id"], i["username"]) for ip, i in items.items()} == \
        {"198.51.100.62": ("IIS", 401, "moon"), "198.51.100.63": ("IIS/HTTPERR", 503, None)}


def _dashboard_widgets():
    here = Path(__file__).resolve()   # 저장소: server/tests → ../../config, 컨테이너: /app/tests → /app/config
    file = next(f for p in (here.parents[1], here.parents[2]) if (f := p / "config" / "dashboards" / "iis.json").exists())
    return json.loads(file.read_text(encoding="utf-8"))["widgets"]


def test_dashboard_request_counts_leave_out_httperr_and_error_counts_include_it(client):
    file = DIR + r"\u_ex261022.log"
    _ingest(client, [_iis("WEB-E3", file, "#Fields: " + FIELDS), _iis("WEB-E3", file, _line(status=200)),
                     _iis("WEB-E3", file, _line(status=403)), _iis("WEB-E3", file, _line(status=500)),
                     _iis("WEB-E3", HTTPERR_FILE, "#Fields: " + HTTPERR_FIELDS), _iis("WEB-E3", HTTPERR_FILE, _err()),
                     _iis("WEB-E3", HTTPERR_FILE, _err(tail="Hostname 400 - GET /")),
                     *[_iis("WEB-E3", HTTPERR_FILE, _err(tail="Timer_ConnectionIdle - - - -"))] * 3])
    widgets = {w["title"]: w for w in _dashboard_widgets()}

    def count(title):
        r = client.get("/api/stats/count", params={"since": "1h", "host": "WEB-E3", **widgets[title]["query"]}, headers=CSRF)
        assert r.status_code == 200, r.text
        return r.json()["current"]

    assert (count("요청 수"), count("인증 실패·차단 (401·403·429)"), count("서버 오류 (5xx), HTTPERR 포함")) == (3, 1, 2)
    # 사유·응용 프로그램 풀 위젯은 HTTPERR 만, 평범하게 끝난 연결은 빼고
    for title, expected in (("전달되지 못한 요청의 사유 (HTTPERR)", {"AppOffline": 1, "Hostname": 1}),
                            ("오류가 많은 응용 프로그램 풀 (HTTPERR)", {"EMRPool": 1})):
        w = widgets[title]
        r = client.get("/api/stats/top", params={"since": "1h", "host": "WEB-E3", "field": w["field"], **w["query"]}, headers=CSRF)
        assert {i["value"]: i["n"] for i in r.json()["items"]} == expected


def test_every_dashboard_widget_that_counts_requests_leaves_out_httperr():
    # 수준으로 좁히지 않고 source: iis 를 세는 위젯 = 요청을 센다. HTTPERR 의 유휴 연결 종료(하루 수만 줄)가 섞이지 않게
    for w in _dashboard_widgets():
        q = w.get("query", {})
        if q.get("source") == "iis" and "2" not in q.get("level", "").split(","):
            assert q.get("query") == "-channel:IIS/HTTPERR", w["title"]
