"""대시보드 변수 (BACKLOG B-07 2단계) — DB 없는 단위 시험: 저장 전 변수 정의 검증.
화면 쪽 적용(문장에 조건 하나를 AND, Python 파서와 같은 뜻)은 server/tests/js/dashvars.test.mjs."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response

from app.routers import dashboards
from app.routers.dashboards import _validate

WIDGETS = [{"type": "events", "query": {"query": "event_id:4625"}}]


def _doc(variables):
    return {"widgets": WIDGETS, "variables": variables}


def test_valid_variables():
    _validate(_doc([{"name": "host", "key": "host", "label": "PC", "default": ""},
                    {"name": "logon_type", "key": "f.EventData.LogonType", "default": "10"},
                    {"name": "eid", "key": "event_id", "default": "4625"}]))
    _validate({"widgets": WIDGETS})   # 변수 없는 예전 대시보드


@pytest.mark.parametrize(("variables", "error"), [
    ("host", "배열"),
    ([{"name": f"v{i}", "key": "host"} for i in range(6)], "5개"),
    ([{"name": "Host", "key": "host"}], "name"),
    ([{"name": "host", "key": "host"}, {"name": "host", "key": "user"}], "겹칩니다"),
    ([{"name": "host", "key": "hostname"}], "key"),
    ([{"name": "x", "key": "f.."}], "key"),
    ([{"name": "eid", "key": "event_id", "default": "abc"}], "default"),
    ([{"name": "lvl", "key": "level", "default": 3}], "문자열"),
])
def test_bad_variables(variables, error):
    with pytest.raises(HTTPException) as exc:
        _validate(_doc(variables))
    assert exc.value.status_code == 422 and error in exc.value.detail


def test_shipped_dashboards_are_valid():
    # 저장소: server/tests → ../../config, 컨테이너: /app/tests → /app/config
    root = Path(__file__).resolve().parents[1]
    folder = next(p for p in (root / "config" / "dashboards", root.parent / "config" / "dashboards") if p.exists())
    docs = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in folder.glob("*.json")}
    for doc in docs.values():
        _validate(doc)
    assert docs["server"]["variables"][0]["key"] == "host"   # 서버 한 대 상세 — 변수의 예


CASES = json.loads((Path(__file__).resolve().parent / "dashboard_cases.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_dashboard_cases(case):
    """폼 편집기(B-07 3단계)의 저장 전 표시와 같은 규칙 — 화면 쪽은 server/tests/js/dashform.test.mjs 가 같은 표를 읽는다."""
    if case["error"] is None:
        _validate(case["doc"])
        return
    with pytest.raises(HTTPException) as exc:
        _validate(case["doc"])
    assert exc.value.status_code == 422
    assert exc.value.detail.startswith(case["error"]) and exc.value.detail[len(case["error"]):][:1] in (" ", ":"), exc.value.detail


def test_colour_that_would_run_script_is_not_saved_but_old_file_still_opens(tmp_path, monkeypatch):
    """색 검사 전에 저장된 파일(이름 색·태그가 든 색)은 그대로 열려 고칠 수 있고, 저장·위젯 추가는 그 위젯을 짚어 막는다."""
    async def no_audit(*args, **kwargs):
        return None

    monkeypatch.setattr(dashboards, "settings", SimpleNamespace(dashboard_dir=str(tmp_path)))
    monkeypatch.setattr(dashboards.db, "audit", no_audit)
    monkeypatch.setattr(dashboards, "client_ip", lambda request: None)
    user = SimpleNamespace(username="editor")
    old = {"title": "옛 파일", "widgets": [{"type": "text", "text": "a"}, {"type": "stat", "color": "red"}]}
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old, ensure_ascii=False), encoding="utf-8")
    before = path.read_bytes()

    assert asyncio.run(dashboards.get_dashboard("old", Response())) == old
    evil = {"type": "stat", "color": '"><img src=x onerror=alert(1)>'}
    for call, where in ((lambda: dashboards.save_dashboard("old", None, Response(), old, None, None, user), 1),
                        (lambda: dashboards.save_dashboard("new", None, Response(), {"widgets": [evil]}, None, None, user), 0),
                        (lambda: dashboards.add_widget("old", None, {"type": "hosts"}, user), 1)):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(call())
        assert exc.value.status_code == 422 and exc.value.detail.startswith(f"widgets[{where}].color "), exc.value.detail
    assert path.read_bytes() == before and [p.name for p in tmp_path.iterdir()] == ["old.json"]

    old["widgets"][1]["color"] = "var(--critical)"
    asyncio.run(dashboards.save_dashboard("old", None, Response(), old, None, None, user))
    assert asyncio.run(dashboards.add_widget("old", None, {"type": "stat", "color": "#d64545"}, user)) == {"ok": True, "index": 2}
