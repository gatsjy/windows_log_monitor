"""대시보드 설정 API. 대시보드는 config/dashboards/<name>.json 파일이다 (git 으로 이력 관리 가능).

위젯 종류와 옵션은 docs/PROJECT.md '대시보드 위젯' 참고.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, Response

from .. import db
from ..auth.deps import client_ip, require_permission
from ..auth.service import User
from ..config import settings
from ..filters import MAX_FIELD_FILTERS, field_filters
from ..querylang import QueryError, format_value, parse_terms

router = APIRouter(tags=["dashboards"])

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
WIDGET_TYPES = {"stat", "timeseries", "top", "events", "hosts", "text", "alerts"}


def _path(name: str) -> Path:
    # fullmatch — re.match 의 $ 는 끝 줄바꿈 앞에서도 맞아 "abc%0A" 가 줄바꿈이 든 파일 이름으로 저장됐다
    if not _NAME_RE.fullmatch(name):
        raise HTTPException(400, "대시보드 이름은 영문 소문자나 숫자로 시작해야 하며 영문 소문자, 숫자, -, _ 를 64자까지 쓸 수 있습니다.")
    return Path(settings.dashboard_dir) / f"{name}.json"


VAR_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
VAR_KEYS = ("host", "user", "ip", "channel", "provider", "source", "category", "event_id", "level")   # web/js/dashvars.js 와 같게
MAX_VARS = 5


def _validate_variables(raw: object) -> None:
    """대시보드 변수 (B-07 2단계): [{name, key, label?, default?}] — key 는 검색 키 또는 f.<원본 경로>."""
    if raw is None:
        return
    if not isinstance(raw, list) or len(raw) > MAX_VARS:
        raise HTTPException(422, f"variables 는 최대 {MAX_VARS}개의 배열이어야 합니다.")
    names = set()
    for i, v in enumerate(raw):
        where = f"variables[{i}]"
        if not isinstance(v, dict) or not isinstance(v.get("name"), str) or not VAR_NAME_RE.fullmatch(v["name"]):
            raise HTTPException(422, f"{where}.name 은 영문 소문자로 시작해야 하며 영문 소문자, 숫자, _ 를 32자까지 쓸 수 있습니다.")
        if v["name"] in names:
            raise HTTPException(422, f"{where}.name 이 겹칩니다: {v['name']}")
        names.add(v["name"])
        key = v.get("key")
        if not isinstance(key, str) or not (key in VAR_KEYS or (key.startswith("f.") and any(key[2:].split(".")))):
            raise HTTPException(422, f"{where}.key 는 {', '.join(VAR_KEYS)}, f.<원본 경로> 중 하나여야 합니다.")
        for opt in ("label", "default"):
            if opt in v and not isinstance(v[opt], str):
                raise HTTPException(422, f"{where}.{opt} 는 문자열이어야 합니다.")
        if (v.get("default") or "").strip():   # 기본값도 그 키의 값이어야 한다 (화면이 문장에 더하는 것과 같은 모양으로 확인)
            try:
                parse_terms(f"{key}:{format_value(v['default'].strip())}")
            except QueryError as exc:
                raise HTTPException(422, f"{where}.default: {exc}") from exc


MAX_TITLE = 200            # 위젯 제목 (화면 입력 칸은 80)
MAX_WIDGET_BYTES = 16_384  # 검색 화면에서 더하는 위젯 하나 — 감사로그에 줄이 남는다


def _check_text(value: object, where: str) -> None:
    """NUL·짝 없는 서로게이트는 파일에는 써지지만 감사로그(jsonb)·UTF-8 파일 쓰기에서 실패한다 — 파일과 감사로그가 어긋나지 않게
    저장 전에 막는다(검토에서 재현: NUL 제목은 파일만 바뀌고 감사 기록 없음, 반쪽 이모지는 500 + 임시 파일)."""
    if isinstance(value, str):
        if "\x00" in value:
            raise HTTPException(422, f"{where} 에 NUL 문자가 있습니다. 삭제하세요.")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise HTTPException(422, f"{where} 에 저장할 수 없는 글자가 있습니다. 삭제하세요.") from exc
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_text(k, where)
            _check_text(v, f"{where}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _check_text(v, f"{where}[{i}]")


# 숫자 옵션의 범위 (B-07 3단계 — 폼 편집기가 저장 전에 같은 규칙으로 표시한다: web/js/dashform.js NUMBER_RANGES,
# 두 쪽이 server/tests/dashboard_cases.json 을 같이 읽는다). limit·buckets 는 위젯이 부르는 API 의 상한과 같게
NUMBER_RANGES = {"w": (1, 12), "limit": (1, 1000), "buckets": (4, 400), "height": (60, 2000)}
REFRESH_MAX = 86_400
# 위젯·대시보드 기간은 상대 기간만 (절대 시각은 시간이 지나면 빈 위젯). 검색(filters.parse_duration)과 화면(livefilter.sinceDate)이
# 둘 다 읽는 꼴은 모두 받는다 — m·h·d 만 받았더니 손으로 쓴 "1w"·"86400s" 대시보드가 저장도, 검색 화면의 위젯 추가도 막혔다.
# fullmatch 로 — re.match 의 $ 는 끝 줄바꿈 앞에서도 맞아 "7d\n" 이 서버만 통과했다(화면은 못 읽음). 0 과 9999일 넘음은 막는다
RELATIVE_RE = re.compile(r"([0-9]{1,8}) *([smhdw])")
UNIT_SEC = {"s": 1, "m": 60, "h": 3_600, "d": 86_400, "w": 604_800}
RELATIVE_MAX_SEC = 9_999 * 86_400


# 위젯 색 — 화면이 SVG 속성·CSS 에 넣는 값이라 CSS 변수나 #16진수만 받는다(따옴표·꺾쇠가 든 색으로 연 사람의 세션에서 스크립트가
# 돌았다 — 재현). 화면도 따로 막는다(web/js/charts.js): 이 검사 전에 저장된 파일은 지금처럼 열리고, 저장할 때 고치게 한다
COLOR_RE = re.compile(r"var\(--[A-Za-z0-9_-]+\)|#(?:[0-9A-Fa-f]{3,4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})")


def _is_relative(value: object) -> bool:
    m = RELATIVE_RE.fullmatch(value) if isinstance(value, str) else None
    return m is not None and 0 < int(m.group(1)) * UNIT_SEC[m.group(2)] <= RELATIVE_MAX_SEC


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate(doc: dict) -> None:
    if not isinstance(doc, dict):
        raise HTTPException(422, "대시보드는 JSON 객체여야 합니다.")
    _check_text(doc, "대시보드")
    _validate_variables(doc.get("variables"))
    if "time_range" in doc and not _is_relative(doc["time_range"]):
        raise HTTPException(422, "time_range 는 9999일 이내의 상대 기간이어야 합니다. 예: 24h, 7d, 2w")
    if "refresh_sec" in doc and not (_is_int(doc["refresh_sec"]) and 0 <= doc["refresh_sec"] <= REFRESH_MAX):
        raise HTTPException(422, f"refresh_sec 는 0~{REFRESH_MAX} 정수여야 합니다. 0은 자동 동기화를 끕니다.")
    widgets = doc.get("widgets")
    if not isinstance(widgets, list):
        raise HTTPException(422, "widgets 는 배열이어야 합니다.")
    for i, widget in enumerate(widgets):
        if not isinstance(widget, dict) or widget.get("type") not in WIDGET_TYPES:
            raise HTTPException(422, f"widgets[{i}].type 은 {', '.join(sorted(WIDGET_TYPES))} 중 하나여야 합니다.")
        if "query" in widget and not isinstance(widget["query"], dict):
            raise HTTPException(422, f"widgets[{i}].query 는 객체여야 합니다.")
        if "title" in widget and not (isinstance(widget["title"], str) and len(widget["title"]) <= MAX_TITLE):
            raise HTTPException(422, f"widgets[{i}].title 은 {MAX_TITLE}자 이내 문자열이어야 합니다.")
        for key, (low, high) in NUMBER_RANGES.items():
            if key in widget and not (_is_int(widget[key]) and low <= widget[key] <= high):
                raise HTTPException(422, f"widgets[{i}].{key} 는 {low}~{high} 정수여야 합니다.")
        if "since" in widget and not _is_relative(widget["since"]):
            raise HTTPException(422, f"widgets[{i}].since 는 9999일 이내의 상대 기간이어야 합니다. 예: 7d, 2w")
        if "color" in widget and not (isinstance(widget["color"], str) and COLOR_RE.fullmatch(widget["color"])):
            raise HTTPException(422, f"widgets[{i}].color 는 var(--이름) 또는 #16진수여야 합니다. 예: var(--critical), #d64545")
        # 검색 문장(query.query)만 미리 확인한다. 옛 키는 지금처럼 그대로 저장 (기존 JSON 이 모두 저장되게)
        text = (widget.get("query") or {}).get("query")
        if text is not None:
            if not isinstance(text, str):
                raise HTTPException(422, f"widgets[{i}].query.query 는 문자열이어야 합니다.")
            budget = MAX_FIELD_FILTERS - len(field_filters({str(k): v for k, v in widget["query"].items()}))
            try:
                parse_terms(text, field_budget=budget)
            except QueryError as exc:
                raise HTTPException(422, f"widgets[{i}].query.query: {exc}") from exc


@router.get("/api/dashboards")
async def list_dashboards():
    items = []
    for path in sorted(Path(settings.dashboard_dir).glob("*.json")):
        try:
            title = json.loads(path.read_text(encoding="utf-8")).get("title") or path.stem
        except (json.JSONDecodeError, OSError):
            title = f"{path.stem} (읽기 오류)"
        items.append({"name": path.stem, "title": title})
    items.sort(key=lambda d: (d["name"] != "overview", d["name"]))
    return {"items": items}


def _etag(data: bytes) -> str:
    return f'"{hashlib.sha256(data).hexdigest()}"'


_CODING_SUFFIX = re.compile(r"-(gzip|br|deflate|zstd)$")


def _matches(if_match: str, data: bytes) -> bool:
    """If-Match 가 지금 파일의 ETag 인가. 압축하는 프록시가 W/"…"(nginx)·"…-gzip"(Apache mod_deflate)로 바꿔 돌려주므로 그 꼴도
    받는다 — 값은 파일의 sha256 이라 바뀐 꼴도 지금 판본에서만 나온다. '*' 는 파일이 있으면 맞음(검토에서 재현: 프록시 뒤에서 저장이 늘 409)."""
    want = hashlib.sha256(data).hexdigest()
    for tag in if_match.split(","):
        tag = tag.strip()
        if tag == "*":
            return True
        tag = tag.removeprefix("W/").strip().strip('"')
        if _CODING_SUFFIX.sub("", tag) == want:
            return True
    return False


@router.get("/api/dashboards/{name}")
async def get_dashboard(name: str, response: Response):
    """ETag = 파일의 sha256 — 편집기가 저장할 때 If-Match 로 돌려준다(그 사이 검색 화면에서 더한 위젯을 덮지 않게)."""
    path = _path(name)
    if not path.exists():
        raise HTTPException(404, "대시보드가 없습니다.")
    data = path.read_bytes()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(500, f"{path.name} 파일의 JSON 문법 오류: {exc}") from exc
    response.headers["ETag"] = _etag(data)
    return doc


def _write(path: Path, doc: dict) -> str:
    """원자적 저장: 임시파일에 쓴 뒤 교체. 쓴 글을 돌려준다(감사로그 해시)."""
    text = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    data = text.encode("utf-8")   # 쓰기 전에 — 인코딩 실패가 임시 파일을 남기지 않게 (_check_text 가 먼저 막는다)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException as exc:
        Path(tmp).unlink(missing_ok=True)
        if isinstance(exc, OSError):
            raise HTTPException(500, f"대시보드를 저장하지 못했습니다: {exc}") from exc
        raise
    return text


# 위젯 더하기는 파일을 읽어 덧붙이고 쓴다 — 같은 대시보드에 두 사람이 동시에 더해도 하나가 사라지지 않게 (워커 1개, ADR-006)
_APPEND_LOCK = asyncio.Lock()


@router.put("/api/dashboards/{name}")
async def save_dashboard(name: str, request: Request, response: Response, doc: dict = Body(...),
                         if_match: str | None = Header(default=None), if_none_match: str | None = Header(default=None),
                         admin: User = Depends(require_permission("dashboards.edit"))):
    """If-Match: 불러온 판본(ETag)과 파일이 다르면 409 — 편집기가 옛 JSON 으로 다른 사람이 더한 위젯을 지우지 않게.
    If-None-Match: * 는 새 이름으로 저장 — 이미 있으면 409. 헤더가 없으면 예전처럼 덮어쓴다(스크립트용)."""
    path = _path(name)
    _validate(doc)
    async with _APPEND_LOCK:
        exists = path.exists()
        if if_none_match == "*" and exists:
            raise HTTPException(409, "같은 이름의 대시보드가 이미 있습니다. 다른 이름을 입력하세요.")
        if if_match and (not exists or not _matches(if_match, path.read_bytes())):
            raise HTTPException(409, "편집 중에 대시보드가 변경되어 저장하지 못했습니다. 편집기를 다시 열어 수정하세요.")
        text = _write(path, doc)
    response.headers["ETag"] = _etag(text.encode("utf-8"))
    # 새 파일이면 dashboard.create — 감사로그만 보고도 '언제 누가 만들었나'가 보이게 (복제·새로 만들기 모두 이 길)
    await db.audit(
        admin.username,
        "dashboard.save" if exists else "dashboard.create",
        name,
        {"widgets": len(doc["widgets"]), "sha256": hashlib.sha256(text.encode()).hexdigest()},
        actor_ip=client_ip(request),
    )
    return doc


HOME = "overview"   # 메뉴의 대시보드가 여는 기본 — 지우면 첫 화면이 404


@router.delete("/api/dashboards/{name}")
async def delete_dashboard(name: str, request: Request, if_match: str | None = Header(default=None),
                           admin: User = Depends(require_permission("dashboards.edit"))):
    """대시보드 파일 삭제 (B-07 3단계). If-Match 가 있으면 연 판본일 때만 — 그 사이 더한 위젯까지 모르고 지우지 않게.
    감사로그에 지운 파일의 sha256·위젯 수를 남긴다(되살리려면 git 이력·백업에서 그 판본을 찾는다)."""
    path = _path(name)
    if name == HOME:
        raise HTTPException(409, "기본 대시보드(overview)는 삭제할 수 없습니다.")
    async with _APPEND_LOCK:
        if not path.exists():
            raise HTTPException(404, "대시보드가 없습니다.")
        data = path.read_bytes()
        if if_match and not _matches(if_match, data):
            raise HTTPException(409, "편집 중에 대시보드가 변경되어 삭제하지 못했습니다. 편집기를 다시 열어 확인한 후 삭제하세요.")
        try:
            widgets = len(json.loads(data.decode("utf-8")).get("widgets") or [])
        except (ValueError, AttributeError):
            widgets = None   # 깨진 파일도 지울 수 있게
        try:
            path.unlink()
        except OSError as exc:
            raise HTTPException(500, f"대시보드를 삭제하지 못했습니다: {exc}") from exc
    await db.audit(admin.username, "dashboard.delete", name,
                   {"widgets": widgets, "sha256": hashlib.sha256(data).hexdigest()}, actor_ip=client_ip(request))
    return {"ok": True}


@router.post("/api/dashboards/{name}/widgets")
async def add_widget(name: str, request: Request, widget: dict = Body(...),
                     admin: User = Depends(require_permission("dashboards.edit"))):
    """검색 화면의 [대시보드에 추가] (B-07 1단계): 위젯 하나를 맨 뒤에 — 파일을 서버에서 읽어 덧붙인다(화면이 옛 JSON 을 통째로
    덮어 다른 사람의 변경을 지우지 않게). 검증·감사로그는 저장과 같다."""
    path = _path(name)
    if len(json.dumps(widget, ensure_ascii=False)) > MAX_WIDGET_BYTES:
        raise HTTPException(422, f"위젯은 {MAX_WIDGET_BYTES}자 이내여야 합니다.")
    async with _APPEND_LOCK:
        if not path.exists():
            raise HTTPException(404, "대시보드가 없습니다.")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise HTTPException(409, f"{path.name} 파일의 JSON 문법 오류를 먼저 수정하세요: {exc}") from exc
        doc = {**doc, "widgets": [*(doc.get("widgets") or []), widget]}
        _validate(doc)
        text = _write(path, doc)
    query = widget.get("query") or {}
    # 감사로그(지울 수 없음)에는 짧게: 제목·문장은 잘라서, 옛 키까지 든 조건 전체는 해시로 (파일과 같은 내용은 sha256 으로 대조)
    await db.audit(admin.username, "dashboard.widget_add", name,
                   {"type": widget.get("type"), "title": str(widget.get("title") or "")[:MAX_TITLE],
                    "query": str(query.get("query") or "")[:1000],
                    "query_sha256": hashlib.sha256(json.dumps(query, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
                    "widgets": len(doc["widgets"]), "sha256": hashlib.sha256(text.encode()).hexdigest()},
                   actor_ip=client_ip(request))
    return {"ok": True, "index": len(doc["widgets"]) - 1}
