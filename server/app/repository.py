"""이벤트 저장소 (PostgreSQL). 이벤트 관련 SQL 은 전부 이 파일에만 둔다.

검색 백엔드를 바꾸거나 추가할 때(ClickHouse / OpenSearch 등, docs/DECISIONS.md ADR-004)
이 모듈의 함수 시그니처와 반환 형태를 유지한 채 구현만 교체하면 라우터/UI 는 그대로 동작한다.
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from psycopg import sql

from . import db, partitions
from .config import settings
from .filters import EventFilter
from .normalizers import Event, Heartbeat, IisContext
from .normalizers.iis import HTTPERR_CHANNEL
from .querylang import RAW_ALIAS, account_key

log = logging.getLogger(__name__)

# 집계(group/top)에 쓸 수 있는 컬럼. 그 외 이름은 원본 JSON(raw) 경로로 취급한다.
COLUMN_EXPR = {
    "host": "host",
    "channel": "channel",
    "provider": "provider",
    "source": "source",
    "event_id": "event_id::text",
    "level": "level::text",
    "category": "category",
    "user": "username",
    "account": "wlm_user_key(username)",   # 계정 표기 통일 (B-54, 마이그레이션 038) — 식 색인 events_account_ts_idx 와 글자까지 같게
    "ip": "src_ip",
}

_LIST_COLUMNS = sql.SQL(
    "id, received_at, ts, host, source, category, channel, provider, event_id, level, username, src_ip,"
    " left(message, 400) AS message,"
    # Windows 한 줄 요약(B-68)의 재료 — 라우터가 요약을 만들고 뺀다. 에이전트가 보낸 맵, 없으면 서버가 붙인 맵(ADR-038)
    " CASE WHEN source = 'winevtlog' THEN COALESCE(raw->'EventData', raw->'winevtlog'->'EventData') END AS edata"
)


# ------------------------------------------------------------------ filter

def _host_like(pattern: str) -> str:
    escaped = pattern.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return escaped.replace("*", "%")


def scope_clause(scopes, host_column: str | tuple[str, ...] = "host",
                 category_column: str | None = "category") -> tuple[sql.Composable, list[Any]]:
    """사용자 그룹 조회 범위 → (범위1) OR (범위2) … 각 범위 = 분류 AND PC 패턴."""
    ors: list[sql.Composable] = []
    params: list[Any] = []
    for scope in scopes:
        parts: list[sql.Composable] = []
        if scope.categories:
            if category_column is None:
                continue  # 분류 정보가 없는 표(agents)는 PC 조건만으로 판단할 수 없다 → 이 범위는 건너뜀
            parts.append(sql.SQL("{} = ANY(%s::text[])").format(sql.Identifier(category_column)))
            params.append(list(scope.categories))
        if scope.hosts:
            host_id = sql.Identifier(*host_column) if isinstance(host_column, tuple) else sql.Identifier(host_column)
            likes = [sql.SQL("{} ILIKE %s").format(host_id) for _ in scope.hosts]
            params.extend(_host_like(h) for h in scope.hosts)
            parts.append(sql.SQL("({})").format(sql.SQL(" OR ").join(likes)))
        ors.append(sql.SQL("({})").format(sql.SQL(" AND ").join(parts)) if parts else sql.SQL("TRUE"))
    if not ors:
        return sql.SQL("FALSE"), []
    return sql.SQL("({})").format(sql.SQL(" OR ").join(ors)), params


def _like(term: str) -> str:
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# 검색 문장의 제외(B-01): 키 → (컬럼, 배열 형). 순서 고정 = SQL 이 늘 같은 모양
_EXCLUDE_COLUMNS = (("host", "host", "text"), ("channel", "channel", "text"), ("provider", "provider", "text"),
                    ("source", "source", "text"), ("category", "category", "text"), ("user", "username", "text"),
                    ("ip", "src_ip", "text"), ("level", "level", "int"), ("event_id", "event_id", "int"))


def where_clause(f: EventFilter) -> tuple[sql.Composable, list[Any]]:
    if f.never:   # 포함 조건이 서로 겹치지 않음 (host:A host:B) — 범위와 상관없이 결과 없음
        return sql.SQL("FALSE"), []
    clauses: list[sql.Composable] = []
    params: list[Any] = []
    if f.since:
        clauses.append(sql.SQL("ts >= %s"))
        params.append(f.since)
    if f.until:
        clauses.append(sql.SQL("ts < %s"))
        params.append(f.until)
    if f.received_since:
        clauses.append(sql.SQL("received_at >= %s"))
        params.append(f.received_since)
    if f.received_before:
        clauses.append(sql.SQL("received_at < %s"))
        params.append(f.received_before)
    for column, values in (("host", f.hosts), ("channel", f.channels), ("provider", f.providers),
                           ("source", f.sources), ("category", f.categories), ("username", f.users),
                           ("src_ip", f.ips)):
        if values and column == "username":
            # user: 는 정확히 같은 표기 — 계정 열쇠 조건을 함께 써서 계정 표기 색인 하나로 user:·account: 둘 다 찾는다(B-54).
            # 이름이 같으면 열쇠도 같으니 뜻은 그대로. 예전 username 색인을 따로 두면 수집 쓰기가 10% 느렸다(PERFORMANCE.md §2.10)
            clauses.append(sql.SQL("(username IS NOT NULL AND wlm_user_key(username) = ANY(%s::text[]) AND username = ANY(%s::text[]))"))
            params.extend([list(dict.fromkeys(account_key(v) for v in values)), values])
        elif values:
            clauses.append(sql.SQL("{} = ANY(%s::text[])").format(sql.Identifier(column)))
            params.append(values)
    if f.levels:
        clauses.append(sql.SQL("level = ANY(%s::int[])"))
        params.append(f.levels)
    if f.event_ids:
        clauses.append(sql.SQL("event_id = ANY(%s::int[])"))
        params.append(f.event_ids)
    # account: (B-54) — 'username IS NOT NULL' 을 함께 써야 부분 색인(WHERE username IS NOT NULL)을 쓸 수 있다고 플래너가 안다
    if f.accounts:
        clauses.append(sql.SQL("(username IS NOT NULL AND wlm_user_key(username) = ANY(%s::text[]))"))
        params.append(f.accounts)
    # 옛 q 와 문장의 메시지 묶음은 같은 모양: q=a|b 와 query=msg:a,b 는 SQL 이 같다
    for group in ([f.q_terms] if f.q_terms else []) + f.msg_all:
        clauses.append(sql.SQL("({})").format(sql.SQL(" OR ").join(sql.SQL("message ILIKE %s") for _ in group)))
        params.extend(_like(term) for term in group)
    for path, value in f.fields:
        clause, clause_params = _raw_clause("{raw} = %s", path)
        clauses.append(clause)
        params.extend([*clause_params, value])
    for path, values in f.field_any:
        clause, clause_params = _raw_clause("{raw} = ANY(%s::text[])", path)
        clauses.append(clause)
        params.extend([*clause_params, values])
    # 제외: (포함식) IS NOT TRUE — 값이 없는(NULL·경로 없음) 이벤트는 남긴다. NOT IN / <> ALL 은 NULL 행을 버린다
    for key, column, kind in _EXCLUDE_COLUMNS:
        if f.excludes.get(key):
            clauses.append(sql.SQL("({} = ANY(%s::{}[])) IS NOT TRUE").format(sql.Identifier(column), sql.SQL(kind)))
            params.append(f.excludes[key])
    for key, values in f.excludes.items():
        if key.startswith("f."):
            clause, clause_params = _raw_clause("({raw} = ANY(%s::text[])) IS NOT TRUE", key[2:].split("."))
            clauses.append(clause)
            params.extend([*clause_params, values])
    if f.excludes.get("account"):
        clauses.append(sql.SQL("(username IS NOT NULL AND wlm_user_key(username) = ANY(%s::text[])) IS NOT TRUE"))
        params.append(f.excludes["account"])
    for term in f.msg_not:
        clauses.append(sql.SQL("(message ILIKE %s) IS NOT TRUE"))
        params.append(_like(term))
    if f.scopes is not None:
        scope_sql, scope_params = scope_clause(f.scopes)
        clauses.append(scope_sql)
        params.extend(scope_params)
    if not clauses:
        return sql.SQL("TRUE"), []
    return sql.SQL(" AND ").join(clauses), params


def _raw_clause(template: str, path: list[str]) -> tuple[sql.Composable, list[Any]]:
    """원본 경로의 글자 값을 쓰는 SQL 조각 ({raw} 자리). EventData 처럼 별칭이 있는 경로는 에이전트가 보낸 값이 먼저,
    없으면 서버가 붙인 값(raw.winevtlog.EventData — ADR-038). querylang.raw_field·web/js rawField 와 같은 뜻.
    별칭이 없는 경로는 예전과 같은 SQL 한 덩어리 (test_where_snapshot)."""
    if path and path[0] in RAW_ALIAS:
        expr = "COALESCE(raw #>> %s::text[], raw #>> %s::text[])"
        return sql.SQL(template.replace("{raw}", expr)), [path, [*RAW_ALIAS[path[0]], *path[1:]]]
    return sql.SQL(template.replace("{raw}", "raw #>> %s::text[]")), [path]


def _field_expr(field: str) -> tuple[sql.Composable, list[Any]]:
    if field in COLUMN_EXPR:
        return sql.SQL(COLUMN_EXPR[field]), []
    path = [p for p in field.removeprefix("f.").split(".") if p]
    if not path:
        raise ValueError("field 가 비어 있습니다")
    return _raw_clause("{raw}", path)


# ------------------------------------------------------------------ write

# 진짜 NUL 이스케이프만 (앞의 역슬래시가 짝수 개). 값에 글자 그대로 든 '\u0000'(JSON 으로는 \\u0000)은 건드리지 않는다
_NUL_ESCAPE = re.compile(r"(?<!\\)((?:\\\\)*)\\u0000")
_SURROGATE = re.compile("[\ud800-\udfff]")


def _json(value: Any) -> str:
    """PostgreSQL jsonb 는 \u0000 을, UTF-8 은 짝 없는 서로게이트를 받지 못한다.
    예전에는 \\u0000 을 글자로 지워, 값에 글자 그대로 '\u0000' 이 든 로그(로그온 창에 친 계정 이름 등)가 깨진 JSON 이 돼
    저장이 실패했다(B-40 이후에는 격리 — 공격자가 자기 이벤트를 규칙·검색에서 뺄 수 있었다, 검토에서 재현)."""
    text = json.dumps(value, ensure_ascii=False, default=str)
    if "\\u0000" in text:
        text = _NUL_ESCAPE.sub(r"\1", text)
    return _SURROGATE.sub("\ufffd", text)


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _flatten(obj: dict, out: dict[str, Any], prefix: str = "", depth: int = 0) -> None:
    for key, value in obj.items():
        if len(out) >= 300:
            return
        path = f"{prefix}{key}"[:200]
        if isinstance(value, dict) and value and depth < 3:
            _flatten(value, out, path + ".", depth + 1)
        else:
            out[path] = value


def field_stats_rows(events: list[Event]) -> list[tuple]:
    """필드 카탈로그에 더할 (소스, 경로, json 형, 수, 예시) — 수집이 fieldstats.note 로 넘긴다 (ADR-068)."""
    # 형·예시는 경로마다 마지막 값 하나로만 만든다 — 값마다 만들면(숫자·목록은 JSON 직렬화) 수집 CPU 의 큰 몫이었다 (ADR-068)
    stats: dict[tuple[str, str], list] = {}
    for event in events:
        flat: dict[str, Any] = {}
        _flatten(event.raw, flat)
        source = event.source
        for path, value in flat.items():
            entry = stats.get((source, path))
            if entry is None:
                stats[(source, path)] = [1, value]
            else:
                entry[0] += 1
                entry[1] = value
    merged: dict[tuple[str, str], list] = {}
    for (src, path), (n, value) in stats.items():
        # 원본 키·값의 NUL 은 TEXT 에 넣을 수 없다 — 경로·예시에서 지운다 (raw 자체는 _json 이 뺀다)
        sample = (value if isinstance(value, str) else _json(value)).replace("\x00", "")[:200]
        key = (src, path.replace("\x00", ""))
        if key in merged:   # NUL 만 다른 경로 — 하나로 센다 (예전과 같게)
            merged[key][1] += n
            merged[key][0], merged[key][2] = _json_type(value), sample
        else:
            merged[key] = [_json_type(value), n, sample]
    return [(src, path, t, n, sample) for (src, path), (t, n, sample) in sorted(merged.items())]


LATE_SEC, FUTURE_SEC = 3600, 300   # 수집 품질 (B-56): 1시간 넘게 늦은 발생 시각·5분 넘게 미래
_LAG_MAX = 2_000_000_000           # INTEGER 칸 — 0001년 같은 시각도 넣을 수 있게


def _stream_counts(events: list[Event], now: datetime) -> list[list]:
    """(PC, 소스, 채널)별 [건수, 해석 오류, 원문 그대로, 템플릿 불일치, 늦음, 미래, 가장 늦음(초)]을 열마다 — 정렬해서
    (동시 요청끼리 같은 순서로 잠근다). 수집 품질(B-56)은 같은 줄의 칸으로 센다."""
    rows: dict[tuple[str, str, str], list[int]] = {}
    for e in events:
        r = rows.setdefault((e.host, e.source, e.channel or ""), [0, 0, 0, 0, 0, 0, 0])
        r[0] += 1
        if e.flags:
            r[1] += "parse_error" in e.flags
            r[2] += "unparsed" in e.flags
            r[3] += "template_mismatch" in e.flags
        lag = (now - e.ts).total_seconds()
        if lag > LATE_SEC:
            r[4] += 1
            r[6] = max(r[6], min(int(lag), _LAG_MAX))
        elif lag < -FUTURE_SEC:
            r[5] += 1
    keys = sorted(rows)
    return [[k[0] for k in keys], [k[1] for k in keys], [k[2] for k in keys],
            *([rows[k][i] for k in keys] for i in range(7))]


# 시계 차이 (B-57): 하트비트의 (받은 시각 − PC 시각) 창 두 개 최솟값 — 마이그레이션 026
CLOCK_WINDOW_MIN = 15
_CLOCK_NEW_WINDOW = (f"(a.clock_window_at IS NULL OR a.clock_cur_ms IS NULL"
                     f" OR a.clock_window_at < now() - interval '{CLOCK_WINDOW_MIN} minutes')")
# 시계 차이 추정 (B-57) = 두 창의 최솟값. 시각이 든 하트비트가 끊긴 지 오래면(창 두 개보다 오래) 모른다 — 시각 없는 하트비트도
# last_heartbeat_at 은 새로 하므로 그것으로 보면 옛 값이 지금 값처럼 보였다(검토)
CLOCK_OFFSET_SQL = (f"CASE WHEN a.clock_window_at >= now() - interval '{2 * CLOCK_WINDOW_MIN} minutes'"
                    " THEN LEAST(a.clock_cur_ms, a.clock_prev_ms) END")
# 새 창으로 넘길 때 앞 창의 최솟값을 이어 쓰는 것은 앞 창이 방금 끝났을 때만 — PC 가 꺼졌다 켜지면(그 사이 시계를 고쳤을 수 있음)
# 몇 시간 전 값이 다시 15분 동안 보였다(검토에서 재현)
_CLOCK_CARRY = f"CASE WHEN a.clock_window_at >= now() - interval '{2 * CLOCK_WINDOW_MIN} minutes' THEN a.clock_cur_ms END"

# 수신이 heartbeat_stale_sec 넘게 끊겼다가 다시 오면 '다시 켜진 시각'을 새로 (B-37 2단계, silent_streams 가 쓴다).
# SET 의 오른쪽은 고치기 전 값을 본다 — last_seen 을 같은 문장에서 now() 로 바꿔도 이전 수신과 비교된다
# 비어 있으면(올리기 전부터 있던 PC) 끊긴 적을 보기 전까지 비워 둔다 — 올린 직후 모든 PC 의 판단이 미뤄지지 않게
_UP_SINCE = (f"CASE WHEN a.last_seen < now() - interval '{int(settings.heartbeat_stale_sec)} seconds'"
             " THEN now() ELSE a.up_since END")
# 이 묶음에 그 PC 의 로그가 syslog 뿐인데 에이전트(하트비트)가 있는 PC — 생존 상태를 바꾸지 않는다
_SYSLOG_ONLY = "%(syslog)s AND a.last_heartbeat_at IS NOT NULL"


def _event_keys(events: list[Event]) -> tuple[list[str], list[str], list[str], list[int]]:
    """이벤트 ID 가 있는 이벤트의 (PC, 소스, 채널, 이벤트 ID) — 겹치지 않게, 정렬해서 (B-37 2단계, agent_events).
    Windows 만이 아니다 — SQL Server 오류 번호·IIS 상태 코드도 규칙이 이벤트 ID 로 본다(검토)."""
    keys = sorted({(e.host, e.source, e.channel or "", e.event_id) for e in events if e.event_id is not None})
    return [k[0] for k in keys], [k[1] for k in keys], [k[2] for k in keys], [k[3] for k in keys]


async def _write(conn, events: list[Event], heartbeats: list[Heartbeat], client_ip: str | None,
                 transport: str | None = None, layouts: dict | None = None) -> None:
    async with conn.cursor() as cur:
        if events:
            async with cur.copy(
                "COPY events (ts, host, source, category, channel, provider, event_id, level, username, src_ip,"
                " message, raw) FROM STDIN"
            ) as copy:
                for e in events:
                    await copy.write_row((e.ts, e.host, e.source, e.category, e.channel, e.provider, e.event_id,
                                          e.level, e.username, e.src_ip, e.message, _json(e.raw)))

            per_host: Counter[str] = Counter(e.host for e in events)
            # syslog 수신기를 거친 경우 실제 장비 IP 는 raw.source_ip 에 있다
            host_ip = {e.host: str(e.raw.get("source_ip") or client_ip or "").replace("\x00", "")[:64] or None
                       for e in events}
            # syslog 는 인증이 없고 PC 이름이 본문에 있다 — 하트비트를 보내는 PC 는 syslog 만으로 '살아 있음'이 되지 않는다.
            # 아무나 이름만 적은 syslog 한 줄로 '서버 응답 없음' 알림을 막거나 닫을 수 있었다(재현)
            agent_hosts = {e.host for e in events if e.source != "syslog"}
            await cur.executemany(
                "INSERT INTO agents AS a (host, last_seen, last_event_at, last_ip, events_total, up_since)"
                " VALUES (%(host)s, now(), now(), %(ip)s, %(n)s, now())"
                f" ON CONFLICT (host) DO UPDATE SET up_since = CASE WHEN {_SYSLOG_ONLY} THEN a.up_since ELSE {_UP_SINCE} END,"
                f" last_seen = CASE WHEN {_SYSLOG_ONLY} THEN a.last_seen ELSE now() END, last_event_at = now(),"
                f" last_ip = CASE WHEN {_SYSLOG_ONLY} THEN a.last_ip ELSE COALESCE(EXCLUDED.last_ip, a.last_ip) END,"
                " events_total = a.events_total + EXCLUDED.events_total",
                [{"host": host, "ip": host_ip[host], "n": n, "syslog": host not in agent_hosts}
                 for host, n in sorted(per_host.items())],
            )
            # 필드 카탈로그(field_stats)는 여기서 쓰지 않는다 — 모든 요청이 같은 줄을 고쳐 커밋까지 줄을 섰다.
            # 저장한 뒤 fieldstats 가 메모리에 모았다가 10초마다 한 번에 (ADR-068)
            # 채널별 수신 (B-37) — 같은 트랜잭션. 잠금 순서는 agents → agent_streams → agent_events → iis_layouts
            # 문장 하나로 (unnest) — 줄마다 upsert 하면 PC 가 많은 묶음(수집기)에서 수집이 13% 느려졌다 (PERFORMANCE.md §2.5)
            # 수집 품질(B-56)도 같은 줄의 칸으로 — 쓰기를 늘리지 않는다 (PERFORMANCE.md §2.8)
            now = datetime.now(UTC)
            await cur.execute(
                "INSERT INTO agent_streams AS s (host, source, channel, day, n, first_at, last_at,"
                " parse_errors, unparsed, template_mismatch, late_n, future_n, max_lag_sec)"
                " SELECT h, src, ch, %s, n, %s, %s, pe, up, tm, lt, ft, ml"
                " FROM unnest(%s::text[], %s::text[], %s::text[], %s::bigint[], %s::int[], %s::int[], %s::int[], %s::int[],"
                "             %s::int[], %s::int[]) AS t(h, src, ch, n, pe, up, tm, lt, ft, ml)"
                " ON CONFLICT (host, source, channel, day) DO UPDATE SET"
                " n = s.n + EXCLUDED.n, last_at = GREATEST(s.last_at, EXCLUDED.last_at),"
                " parse_errors = s.parse_errors + EXCLUDED.parse_errors, unparsed = s.unparsed + EXCLUDED.unparsed,"
                " template_mismatch = s.template_mismatch + EXCLUDED.template_mismatch, late_n = s.late_n + EXCLUDED.late_n,"
                " future_n = s.future_n + EXCLUDED.future_n, max_lag_sec = GREATEST(s.max_lag_sec, EXCLUDED.max_lag_sec)",
                (now.date(), now, now, *_stream_counts(events, now)),
            )
            # PC 마다 보내는 이벤트 ID (B-37 2단계) — 규칙별 데이터 유무. 마지막 수신은 한 시간에 한 번만 고친다:
            # 한 시간 안에 고친 줄은 고르기에서 빼서 잠그지도 쓰지도 않는다 — ON CONFLICT … WHERE 가 거짓이어도 그 줄을 잠그고
            # WAL 을 남긴다(검토에서 확인). 거의 모든 묶음이 쓰기 없이 지나간다 (PERFORMANCE.md §2.6)
            e_hosts, e_sources, e_channels, e_ids = _event_keys(events)
            if e_hosts:
                await cur.execute(
                    "INSERT INTO agent_events AS a (host, source, channel, event_id, first_at, last_at)"
                    " SELECT h, src, ch, eid, %(now)s, %(now)s"
                    " FROM unnest(%(h)s::text[], %(s)s::text[], %(c)s::text[], %(e)s::int[]) AS t(h, src, ch, eid)"
                    " WHERE NOT EXISTS (SELECT 1 FROM agent_events f WHERE f.host = t.h AND f.source = t.src"
                    "   AND f.channel = t.ch AND f.event_id = t.eid AND f.last_at >= %(now)s - interval '1 hour')"
                    " ON CONFLICT (host, source, channel, event_id) DO UPDATE SET last_at = EXCLUDED.last_at"
                    " WHERE a.last_at < EXCLUDED.last_at - interval '1 hour'",
                    {"now": now, "h": e_hosts, "s": e_sources, "c": e_channels, "e": e_ids},
                )

        if heartbeats:
            latest = {hb.host: hb for hb in heartbeats}
            # 전송 방식은 하트비트에서만 — 에이전트가 직접 보낸 것이 확실하다 (이벤트는 수집기를 거쳐 올 수 있다)
            # 시계 차이 (B-57): (받은 시각 − PC 시각)의 창 두 개 최솟값 — 마이그레이션 026 의 설명. 시각이 없는 하트비트는 그대로 둔다
            await cur.executemany(
                "INSERT INTO agents AS a (host, last_seen, last_heartbeat_at, last_ip, meta, last_transport, up_since,"
                "                         hb_lag_ms, clock_cur_ms, clock_window_at)"
                " SELECT h, now(), now(), ip, m::jsonb, tr, now(), lag, lag, CASE WHEN lag IS NULL THEN NULL ELSE now() END"
                "   FROM (SELECT %s AS h, %s AS ip, %s AS m, %s AS tr,"
                "                (EXTRACT(EPOCH FROM now() - %s::timestamptz) * 1000)::bigint AS lag) t"
                f" ON CONFLICT (host) DO UPDATE SET up_since = {_UP_SINCE}, last_seen = now(), last_heartbeat_at = now(),"
                " last_ip = COALESCE(EXCLUDED.last_ip, a.last_ip), meta = EXCLUDED.meta,"
                " last_transport = COALESCE(EXCLUDED.last_transport, a.last_transport),"
                f" clock_prev_ms = CASE WHEN EXCLUDED.hb_lag_ms IS NULL THEN a.clock_prev_ms WHEN {_CLOCK_NEW_WINDOW}"
                f"   THEN {_CLOCK_CARRY} ELSE a.clock_prev_ms END,"
                f" clock_cur_ms = CASE WHEN EXCLUDED.hb_lag_ms IS NULL THEN a.clock_cur_ms WHEN {_CLOCK_NEW_WINDOW}"
                "   THEN EXCLUDED.hb_lag_ms ELSE LEAST(a.clock_cur_ms, EXCLUDED.hb_lag_ms) END,"
                f" clock_window_at = CASE WHEN EXCLUDED.hb_lag_ms IS NULL THEN a.clock_window_at WHEN {_CLOCK_NEW_WINDOW}"
                "   THEN now() ELSE a.clock_window_at END,"
                " hb_lag_ms = COALESCE(EXCLUDED.hb_lag_ms, a.hb_lag_ms)",
                [(host, client_ip, _json(hb.meta), transport, hb.sent_at) for host, hb in sorted(latest.items())],
            )

        if layouts:
            # 이벤트와 같은 트랜잭션 — 이벤트가 거절되면 머리줄도 남지 않고, 에이전트가 청크째 다시 보낼 때 다시 배운다.
            # 잠금 순서는 agents → agent_streams → agent_events → iis_layouts, 같은 표 안에서는 정렬 순서 (동시 요청끼리 교착 방지)
            await cur.executemany(
                "INSERT INTO iis_layouts (host, file, dir, fields) VALUES (%s, %s, %s, %s)"
                " ON CONFLICT (host, file) DO UPDATE SET fields = EXCLUDED.fields, dir = EXCLUDED.dir, seen_at = now()",
                [(host, file, directory, " ".join(fields))
                 for (host, file), (directory, fields) in sorted(layouts.items())],
            )


async def insert_batch(events: list[Event], heartbeats: list[Heartbeat], client_ip: str | None,
                       transport: str | None = None, layouts: dict | None = None) -> list[Event]:
    """layouts = IisContext.learned — 이 요청에서 만난 IIS 머리줄 (머리줄만 든 요청도 저장해야 한다).
    돌려주는 값 = 저장하지 못해 격리한 이벤트 (B-40). 레코드 하나의 값 때문에 요청 전체가 거절되면 에이전트가 같은 청크를
    끝없이 다시 보내 그 PC 의 로그가 멈춘다 → 값 오류면 반씩 나눠 저장하며 문제 레코드만 ingest_quarantine 으로 보낸다."""
    if not events and not heartbeats and not layouts:
        return []
    try:
        await _insert(events, heartbeats, client_ip, transport, layouts)
        return []
    except _DATA_ERRORS as exc:
        if not events:
            raise
        first = f"{type(exc).__name__}: {exc}"
    # 나누기·격리를 한 트랜잭션에서 (시도마다 저장점) — 중간에 연결이 끊기거나 풀이 바닥나 500 이 되면 모두 되돌린다.
    # 반쯤 커밋한 뒤 500 이면 에이전트가 청크째 다시 보내 앞부분이 두 번 저장됐다(검토에서 재현)
    budget = [ISOLATE_BUDGET]
    async with db.pool().connection() as conn:
        if heartbeats or layouts:   # 여기서도 실패하면 이벤트 문제가 아니므로 예전처럼 거절
            await _write(conn, [], heartbeats, client_ip, transport, layouts)
        bad = await _isolate(conn, events, client_ip, budget, first)
        await _quarantine(conn, bad, client_ip)
    log.warning("수집 레코드 %d건을 저장하지 못해 격리했습니다 (보낸 곳 %s): %s", len(bad), client_ip, bad[0][1][:200])
    return [e for e, _ in bad]


# 레코드의 값 때문에 저장이 실패하는 오류 — 범위 밖 숫자·잘못된 글자·색인 한도 넘는 값 등 (연결·잠금 문제는 아님).
# 알려진 것(범위 밖 숫자·NaN·짝 없는 서로게이트)은 정규화·수집 단계에서 미리 막는다 — 여기는 모르는 것을 위한 그물이다
_DATA_ERRORS = (psycopg.DataError, psycopg.errors.ProgramLimitExceeded, UnicodeError)
QUARANTINE_RECORD_MAX = 65536
# 요청 하나에서 실패해도 되는 저장 시도 수. 넘으면 요청을 거절(400)한다 — 키를 가진 쪽이 값 오류 레코드만 잔뜩 보내
# 레코드 수에 비례해 DB 를 두드리게 할 수 없게 (정상 에이전트의 문제 레코드 몇 건은 넉넉히 들어간다)
ISOLATE_BUDGET = 256


class TooManyBadRecords(Exception):
    """값 오류 레코드가 너무 많아 나누기를 멈췄다 (routers/ingest 가 400 으로)."""


async def _isolate(conn, events: list[Event], client_ip: str | None, budget: list[int],
                   known_error: str | None = None) -> list[tuple[Event, str]]:
    """반씩 나눠 저장점 안에서 저장해 보며 실패하는 이벤트만 찾는다 (문제 k건이면 시도 약 2k·log n 번).
    known_error = 이 묶음 전체가 이미 실패했다 (같은 것을 다시 시도하지 않는다)."""
    if known_error is None:
        if budget[0] <= 0:
            raise TooManyBadRecords
        try:
            async with conn.transaction():
                await _write(conn, events, [], client_ip)
            return []
        except _DATA_ERRORS as exc:
            budget[0] -= 1
            known_error = f"{type(exc).__name__}: {exc}"
    if len(events) == 1:
        return [(events[0], known_error)]
    mid = len(events) // 2
    return (await _isolate(conn, events[:mid], client_ip, budget)
            + await _isolate(conn, events[mid:], client_ip, budget))


def _printable(value: Any, limit: int) -> str:
    """어떤 글자든 TEXT 에 들어가게 (NUL 빼고, 짝 없는 서로게이트는 ?)."""
    return str(value or "").replace("\x00", "").encode("utf-8", "replace").decode("utf-8")[:limit]


async def _quarantine(conn, bad: list[tuple[Event, str]], client_ip: str | None) -> None:
    def record(raw: dict) -> str:
        # ASCII 로 이스케이프하면 NUL·서로게이트도 글자 그대로(\u0000) 남는다 — 원본을 고치지 않고 보관
        text = json.dumps(raw, ensure_ascii=True, default=str)
        return text if len(text) <= QUARANTINE_RECORD_MAX else text[:QUARANTINE_RECORD_MAX] + " …(잘림)"

    async with conn.cursor() as cur:
        await cur.executemany(
            "INSERT INTO ingest_quarantine (client_ip, host, source, category, username, src_ip, error, record)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            [(_printable(client_ip, 64) or None, _printable(e.host, 255), _printable(e.source, 64),
              _printable(e.category, 64) or None, _printable(e.username, 255) or None, _printable(e.src_ip, 64) or None,
              _printable(error, 1000), record(e.raw)) for e, error in bad])


async def add_ingest_rejections(rows: list[tuple[str, int, str, datetime, int, datetime, datetime]]) -> None:
    """수집 거절 장부에 더한다 (rejects.flush). rows = (client_ip, status, reason, 시간(정시), 횟수, 처음, 마지막)."""
    async with db.pool().connection() as conn, conn.cursor() as cur:
        await cur.executemany(
            "INSERT INTO ingest_rejections AS r (client_ip, status, reason, hour, count, first_at, last_at)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (client_ip, status, reason, hour) DO UPDATE SET"
            " count = r.count + EXCLUDED.count, first_at = LEAST(r.first_at, EXCLUDED.first_at),"
            " last_at = GREATEST(r.last_at, EXCLUDED.last_at)",
            [(_printable(ip, 64), status, _printable(reason, 200), hour, n, first, last)
             for ip, status, reason, hour, n, first, last in sorted(rows)])


async def add_field_stats(rows: list[tuple[str, str, str, int, str | None, datetime, datetime]]) -> None:
    """필드 카탈로그에 더한다 (fieldstats.flush, ADR-068). rows = (소스, 경로, json 형, 수, 예시, 처음, 마지막).
    문장 하나(unnest)로, 정렬해서 — 수집과 따로라 줄 잠금은 이 문장만 잠깐 쥔다."""
    rows = sorted(rows)
    async with db.pool().connection() as conn:
        await conn.execute(
            "INSERT INTO field_stats AS f (source, path, json_type, seen, sample, first_seen, last_seen)"
            " SELECT * FROM unnest(%s::text[], %s::text[], %s::text[], %s::bigint[], %s::text[],"
            "                      %s::timestamptz[], %s::timestamptz[])"
            " ON CONFLICT (source, path) DO UPDATE SET seen = f.seen + EXCLUDED.seen,"
            " last_seen = GREATEST(f.last_seen, EXCLUDED.last_seen),"
            " json_type = CASE WHEN EXCLUDED.last_seen >= f.last_seen THEN EXCLUDED.json_type ELSE f.json_type END,"
            " sample = CASE WHEN EXCLUDED.last_seen >= f.last_seen THEN EXCLUDED.sample ELSE f.sample END",
            [list(col) for col in zip(*rows, strict=True)] if rows else [[]] * 7,
        )


async def list_ingest_rejections(since: datetime, limit: int = 200) -> list[dict[str, Any]]:
    """보낸 곳·상태·사유마다 기간 안의 합 (시간 줄을 합친다)."""
    return await db.fetch_all(
        "SELECT client_ip, status, reason, sum(count)::bigint AS count, min(first_at) AS first_at, max(last_at) AS last_at"
        " FROM ingest_rejections WHERE hour >= date_trunc('hour', %s::timestamptz) GROUP BY client_ip, status, reason"
        " ORDER BY max(last_at) DESC LIMIT %s", (since, limit))


async def list_quarantine(since: datetime, limit: int = 100) -> list[dict[str, Any]]:
    """목록에는 원본을 싣지 않는다 (원본 열람은 get_quarantine — 접속기록을 남기는 곳 하나로)."""
    return await db.fetch_all(
        "SELECT id, received_at, client_ip, host, source, error, length(record) AS size FROM ingest_quarantine"
        " WHERE received_at >= %s ORDER BY id DESC LIMIT %s", (since, limit))


async def get_quarantine(quarantine_id: int) -> dict[str, Any] | None:
    return await db.fetch_one("SELECT id, received_at, client_ip, host, source, category, username, src_ip, error, record"
                              " FROM ingest_quarantine WHERE id = %s", (quarantine_id,))


QUALITY_COLUMNS = ("parse_errors", "unparsed", "template_mismatch", "late_n", "future_n")


async def ingest_quality(start: datetime, end: datetime, limit: int = 20) -> dict[str, Any]:
    """수집 품질 (B-56): 기간의 날들에 (PC, 소스, 채널)마다 문제 칸 합 — 문제가 있는 줄만 많은 순으로 limit, 그리고 전체 합.
    날 단위라 기간 경계의 날은 통째로 센다(점검 보고서는 하루·한 주 단위)."""
    # 날(UTC)마다 정오가 기간 안인 날만 — 날 하나가 하루 보고서 하나에만 들어간다. 경계를 둘 다 넣으면 한국 시간 하루 보고서가
    # UTC 이틀(48시간)을 세어 같은 문제가 이틀 연속 '점검 필요'에 나왔다(검토에서 재현). 시간대 차이(한국 9시간)만큼 어긋난다
    where = "day + interval '12 hours' >= %s AND day + interval '12 hours' < %s"
    params = (start, end)
    total = await db.fetch_one(f"SELECT COALESCE(sum(n), 0) AS n, {', '.join(f'COALESCE(sum({c}), 0) AS {c}' for c in QUALITY_COLUMNS)}"
                               f" FROM agent_streams WHERE {where}", params)
    rows = await db.fetch_all(
        f"SELECT host, source, channel, sum(n) AS n, {', '.join(f'sum({c}) AS {c}' for c in QUALITY_COLUMNS)},"
        f" max(max_lag_sec) AS max_lag_sec FROM agent_streams WHERE {where} GROUP BY host, source, channel"
        f" HAVING sum(parse_errors + unparsed + template_mismatch + future_n) > 0 OR sum(late_n) > 0"
        " ORDER BY sum(parse_errors + unparsed + template_mismatch + future_n) DESC, sum(late_n) DESC, host LIMIT %s",
        (*params, limit))
    return {"total": {k: int(v) for k, v in total.items()}, "rows": [{k: (int(v) if k not in ("host", "source", "channel") else v)
                                                                       for k, v in r.items()} for r in rows]}


async def ingest_problem_counts(start: datetime, end: datetime) -> dict[str, Any]:
    """점검 보고서: 기간 안의 격리 건수, 거절 (상태별 요청 수·보낸 곳 수 — 시간 줄이 기간 안인 것만)."""
    q = await db.fetch_one("SELECT count(*) AS n FROM ingest_quarantine WHERE received_at >= %s AND received_at < %s",
                           (start, end))
    rows = await db.fetch_all(
        "SELECT status, sum(count) AS n, count(DISTINCT client_ip) AS ips FROM ingest_rejections"
        " WHERE hour >= %s AND hour < %s GROUP BY status ORDER BY status", (start, end))
    return {"quarantined": q["n"], "rejected": [{"status": r["status"], "n": int(r["n"]), "ips": r["ips"]} for r in rows]}


# ---------------------------------------------------------------- 채널별 수신·끊김 (B-37, ADR-046)
STREAM_LOOKBACK_DAYS = 7     # '평소'를 보는 기간 (오늘 제외)
STREAM_MIN_DAYS = 5          # 그중 이만큼 이상 온 채널만 판단 — 가끔 오는 채널은 끊김을 말할 수 없다
STREAM_QUIET_MIN = timedelta(hours=6)
STREAM_QUIET_MAX = timedelta(days=3)
STREAM_GAP_FACTOR = 10       # 평소 간격(하루 수 / 건수)의 이 배수보다 오래 조용하면 끊김 — 하루 몇 건인 채널이 밤새 조용한 것은 정상
STREAM_KEEP_DAYS = 35


async def silent_streams(now: datetime, hosts: list[str] | None = None) -> list[dict[str, Any]]:
    """PC 는 다른 로그·하트비트를 보내는데, 지난 7일 중 5일 이상 오던 (소스, 채널)이 평소보다 훨씬 오래 조용한 것.
    PC 자체가 끊긴 것은 '연락 끊김'이 따로 알린다(여기서는 빼서 같은 일을 두 번 말하지 않는다).
    HTTPERR 는 보지 않는다 — 거절된 요청과 시간 초과만 남는 로그라 조용한 것이 정상이다."""
    today = now.date()
    since = today - timedelta(days=STREAM_LOOKBACK_DAYS)
    rows = await db.fetch_all(
        "WITH s AS (SELECT host, source, channel,"
        "   count(DISTINCT day) FILTER (WHERE day < %(today)s) AS days,"
        "   COALESCE(sum(n) FILTER (WHERE day < %(today)s), 0) AS n7, max(last_at) AS last_at"
        "   FROM agent_streams WHERE day >= %(since)s AND (%(hosts)s::text[] IS NULL OR host = ANY(%(hosts)s))"
        "   AND channel <> %(httperr)s"
        "   GROUP BY host, source, channel),"
        " q AS (SELECT s.*, a.last_seen, a.up_since, GREATEST(%(qmin)s::interval, LEAST(%(qmax)s::interval,"
        "   (s.days * interval '1 day') / GREATEST(s.n7, 1) * %(factor)s)) AS quiet_limit"
        "   FROM s JOIN agents a USING (host) WHERE s.days >= %(min_days)s)"
        " SELECT host, source, channel, days, n7, last_at, last_seen, quiet_limit FROM q"
        # PC 가 지금 보내고 있고(하트비트 간격 몇 번), 조용한 시간은 PC 가 켜져 있던 동안만 센다 — 주말 동안 꺼진 PC 의 채널을
        # 월요일 아침에 '끊김'으로 알리던 것(검토에서 재현). up_since 가 비면(올리기 전부터 있던 PC) 마지막 수신만
        " WHERE last_seen >= %(now)s - %(alive)s::interval AND GREATEST(last_at, up_since) < %(now)s - quiet_limit"
        " ORDER BY last_at, host, source, channel",
        {"today": today, "since": since, "hosts": hosts, "httperr": HTTPERR_CHANNEL, "qmin": STREAM_QUIET_MIN, "qmax": STREAM_QUIET_MAX,
         "factor": STREAM_GAP_FACTOR, "min_days": STREAM_MIN_DAYS, "now": now,
         "alive": timedelta(seconds=settings.heartbeat_stale_sec)})
    return rows


EVENT_KEEP_DAYS = 90   # agent_events: 이만큼 보이지 않은 (PC, 이벤트 ID) 는 지운다 (규칙별 데이터 유무는 30일을 본다)


async def alive_hosts(since: datetime) -> set[str]:
    rows = await db.fetch_all("SELECT host FROM agents WHERE last_seen >= %s", (since,))
    return {r["host"] for r in rows}


async def stream_presence(since_day: Any) -> list[dict[str, Any]]:
    """since_day 뒤로 받은 (PC, 소스, 채널) — 규칙별 데이터 유무(alerts/coverage.py)."""
    return await db.fetch_all("SELECT DISTINCT host, source, channel FROM agent_streams WHERE day >= %s", (since_day,))


async def log_source_last(hosts: list[str], sources: Sequence[str], since_day: Any) -> list[dict[str, Any]]:
    """이 PC 들이 그 소스를 마지막으로 보낸 때 (PC, 소스)별 한 줄 — 수집 PC 화면의 IIS·SQL Server 로그 상태(app/logsources.py).
    HTTPERR 는 뺀다: 위치가 정해져 있어 접속 로그를 못 찾은 PC 도 보낸다. 세면 '위치를 못 찾음'이 '수신 중'으로 가려진다."""
    return await db.fetch_all(
        "SELECT host, source, max(last_at) AS last_at FROM agent_streams"
        " WHERE host = ANY(%s::text[]) AND source = ANY(%s::text[]) AND day >= %s AND channel <> %s GROUP BY host, source",
        (hosts, list(sources), since_day, HTTPERR_CHANNEL))


async def event_presence(since: datetime, event_ids: list[int]) -> list[dict[str, Any]]:
    """since 뒤로 받은 (PC, 소스, 채널, 이벤트 ID) 중 규칙이 쓰는 이벤트 ID 만."""
    return await db.fetch_all(
        "SELECT host, source, channel, event_id FROM agent_events WHERE last_at >= %s AND event_id = ANY(%s::int[])",
        (since, event_ids))


async def purge_agent_events(cutoff: datetime) -> int:
    rows = await db.fetch_all("DELETE FROM agent_events WHERE last_at < %s RETURNING event_id", (cutoff,))
    return len(rows)


async def purge_agent_streams(cutoff_day: Any) -> int:
    rows = await db.fetch_all("DELETE FROM agent_streams WHERE day < %s RETURNING day", (cutoff_day,))
    return len(rows)


async def purge_ingest_problems(quarantine_cutoff: datetime | None, cutoff: datetime) -> tuple[int, int]:
    """격리 레코드(원본 로그 — 보관 등급의 가장 긴 기간, None 이면 지우지 않음)와 cutoff 보다 오래된 거절 장부 시간 줄."""
    q = [] if quarantine_cutoff is None else await db.fetch_all(
        "DELETE FROM ingest_quarantine WHERE received_at < %s RETURNING id", (quarantine_cutoff,))
    r = await db.fetch_all("DELETE FROM ingest_rejections WHERE hour < %s RETURNING status", (cutoff,))
    return len(q), len(r)


async def _insert(events: list[Event], heartbeats: list[Heartbeat], client_ip: str | None,
                  transport: str | None = None, layouts: dict | None = None) -> None:
    for attempt in (1, 2):
        try:
            async with db.pool().connection() as conn:
                await _write(conn, events, heartbeats, client_ip, transport, layouts)
            return
        except psycopg.errors.CheckViolation:
            # 이번 달 파티션이 아직 없을 때 (월이 바뀐 직후 등): 만들고 한 번 더 시도
            if attempt == 2:
                raise
            log.warning("파티션 없음 → 생성 후 재시도")
            await partitions.run_maintenance(with_integrity=False)


# IIS 열 순서 캐시 (ADR-037). 정본은 iis_layouts 표 — 이것은 요청마다 DB 에 묻지 않기 위한 것뿐이라
# 커밋한 뒤에만 넣는다(remember_iis_layouts). None = DB 에도 없음 (그것도 기억해야 매 요청 묻지 않는다).
# 워커 1개 전제(ADR-006) — 여러 워커가 되면 TTL 이 필요하다(B-20)
_IIS_FILE: dict[tuple[str, str], tuple[str, ...] | None] = {}
_IIS_SITE: dict[tuple[str, str], tuple[str, ...] | None] = {}
_IIS_CACHE_MAX = 20000


async def iis_context(keys: set[tuple[str, str, str]]) -> IisContext:
    """(host, file, dir) 들의 저장된 열 순서와 같은 폴더의 최신 열 순서. 캐시에 없는 것만 DB 에 한 번 묻는다."""
    ctx = IisContext()
    if not keys:
        return ctx
    if len(_IIS_FILE) > _IIS_CACHE_MAX or len(_IIS_SITE) > _IIS_CACHE_MAX:
        # 비우는 것은 고르기 전에 — 고른 뒤에 비우면 이미 캐시에 있던 이 요청의 열 순서까지 사라진다(검토에서 재현)
        _IIS_FILE.clear()
        _IIS_SITE.clear()
    missing = sorted(k for k in keys if (k[0], k[1]) not in _IIS_FILE or (k[0], k[2]) not in _IIS_SITE)
    if missing:
        rows = await db.fetch_all(
            "WITH k AS (SELECT * FROM unnest(%s::text[], %s::text[], %s::text[]) AS k(host, file, dir))"
            " SELECT 'file' AS kind, l.host, l.file AS name, l.fields FROM k JOIN iis_layouts l USING (host, file)"
            " UNION ALL"
            " SELECT 'site', d.host, d.dir, s.fields FROM (SELECT DISTINCT host, dir FROM k) d"
            " CROSS JOIN LATERAL (SELECT fields FROM iis_layouts l WHERE l.host = d.host AND l.dir = d.dir"
            "                     ORDER BY seen_at DESC LIMIT 1) s",
            ([k[0] for k in missing], [k[1] for k in missing], [k[2] for k in missing]),
        )
        found = {(r["kind"], r["host"], r["name"]): tuple(r["fields"].split()) for r in rows}
        for host, file, directory in missing:
            # setdefault: 조회하는 사이 다른 요청이 커밋해 넣은 새 값을 이 조회의 '없음'으로 덮지 않는다
            _IIS_FILE.setdefault((host, file), found.get(("file", host, file)))
            _IIS_SITE.setdefault((host, directory), found.get(("site", host, directory)))
    for host, file, directory in keys:
        if stored := _IIS_FILE.get((host, file)):
            ctx.stored[(host, file)] = stored
        if site := _IIS_SITE.get((host, directory)):
            ctx.site[(host, directory)] = site
    return ctx


def remember_iis_layouts(learned: dict[tuple[str, str], tuple[str, tuple[str, ...]]]) -> None:
    """insert_batch 가 커밋한 뒤에 부른다 — 실패한 요청의 머리줄이 캐시에만 남아 DB 와 어긋나지 않게."""
    for (host, file), (directory, fields) in learned.items():
        _IIS_FILE[(host, file)] = fields
        _IIS_SITE[(host, directory)] = fields


def forget_iis_layouts() -> None:
    """캐시 비우기 (시험에서 '서버 재시작'을 흉내 낼 때)."""
    _IIS_FILE.clear()
    _IIS_SITE.clear()


async def purge_iis_layouts(cutoff: datetime) -> int:
    """오래된 열 순서 삭제 — 단, 폴더마다 가장 최근 것은 남긴다(월 단위 파일·나누지 않는 파일은 머리줄이 처음 한 번뿐)."""
    async with db.pool().connection() as conn:
        cur = await conn.execute(
            "DELETE FROM iis_layouts l WHERE l.seen_at < %s AND EXISTS"
            " (SELECT 1 FROM iis_layouts n WHERE n.host = l.host AND n.dir = l.dir AND n.seen_at > l.seen_at)",
            (cutoff,),
        )
        return cur.rowcount


# ------------------------------------------------------------------ read

async def list_events(f: EventFilter, limit: int, cursor: tuple[datetime, int] | None = None,
                      extra: Sequence[str] = ()) -> list[dict]:
    """목록. extra = 더 볼 열 (B-65 3단계, 검색 화면 cols=) — 상위 값·통계와 같은 필드 식(_field_expr, f.<경로> 포함)으로 x0, x1, …"""
    where, params = where_clause(f)
    if cursor:
        where = sql.SQL("{} AND (ts, id) < (%s, %s)").format(where)
        params = [*params, *cursor]
    columns, column_params = [_LIST_COLUMNS], []
    for i, name in enumerate(extra):
        expr, p = _field_expr(name)
        columns.append(sql.SQL("{} AS {}").format(expr, sql.Identifier(f"x{i}")))
        column_params += p
    query = sql.SQL("SELECT {} FROM events WHERE {} ORDER BY ts DESC, id DESC LIMIT %s").format(
        sql.SQL(", ").join(columns), where)
    return await db.fetch_all(query, [*column_params, *params, limit])


async def event_context(host: str, source: str | None, scopes: Any, position: tuple[datetime, int], direction: str,
                        limit: int) -> list[dict]:
    """앞뒤 로그 (B-61): 같은 PC(·소스)에서 position(ts, id) 바로 앞(before, 가까운 것부터)·뒤(after)의 행. 조회 범위도 붙인다.
    PC 는 글자 그대로 같은 것만 — 검색의 host 조건은 *·쉼표를 패턴으로 읽는다(로그에서 온 PC 이름에 들어 있을 수 있다).
    같은 시각 여러 건은 번호로 나눈다((ts, id) 비교 — 목록 화면의 다음 쪽과 같은 방식)."""
    where, params = where_clause(EventFilter(scopes=scopes))
    conds, params = [where, sql.SQL("host = %s")], [*params, host]
    if source is not None:
        conds.append(sql.SQL("source = %s"))
        params.append(source)
    before = direction == "before"
    conds.append(sql.SQL("(ts, id) < (%s, %s)" if before else "(ts, id) > (%s, %s)"))
    order = sql.SQL("ts DESC, id DESC" if before else "ts, id")
    query = sql.SQL("SELECT {} FROM events WHERE {} ORDER BY {} LIMIT %s").format(
        _LIST_COLUMNS, sql.SQL(" AND ").join(conds), order)
    return await db.fetch_all(query, [*params, *position, limit])


async def get_event(event_id: int) -> dict | None:
    return await db.fetch_one("SELECT * FROM events WHERE id = %s LIMIT 1", (event_id,))


async def count_and_last(f: EventFilter) -> dict[str, Any]:
    """조건에 맞는 건수와 마지막 수신 시각 (알림 뒤 이어진 이벤트, B-35)."""
    where, params = where_clause(f)
    return await db.fetch_one(sql.SQL("SELECT count(*) AS n, max(received_at) AS last_at FROM events WHERE {}").format(where),
                              params)


async def count(f: EventFilter, compare: bool = False) -> dict[str, int | None]:
    """조건에 맞는 건수. compare=True 면 같은 길이의 직전 기간 건수도 함께."""
    if not (compare and f.since):
        where, params = where_clause(f)
        row = await db.fetch_one(sql.SQL("SELECT count(*) AS n FROM events WHERE {}").format(where), params)
        return {"current": row["n"], "previous": None}
    until = f.until or datetime.now(UTC)
    widened = replace(f, since=f.since - (until - f.since))
    where, params = where_clause(widened)
    row = await db.fetch_one(
        sql.SQL(
            "SELECT count(*) FILTER (WHERE ts >= %s) AS current, count(*) FILTER (WHERE ts < %s) AS previous"
            " FROM events WHERE {}"
        ).format(where),
        [f.since, f.since, *params],
    )
    return {"current": row["current"], "previous": row["previous"]}


async def timeseries(f: EventFilter, step: timedelta, origin: datetime, group: str) -> list[dict]:
    """[{bucket, key, n}] — 빈 구간 채우기는 호출하는 쪽에서."""
    key_expr = sql.SQL("''") if group == "none" else _field_expr(group)[0]
    key_params = [] if group == "none" else _field_expr(group)[1]
    where, params = where_clause(f)
    query = sql.SQL(
        "SELECT date_bin(%s, ts, %s) AS bucket, {} AS key, count(*) AS n FROM events WHERE {} GROUP BY 1, 2"
    ).format(key_expr, where)
    return await db.fetch_all(query, [step, origin, *key_params, *params])


# 값이 없는 로그(로컬 로그온, 시스템 이벤트 등)가 대부분인 필드. 상위 목록에서 '(없음)' 이 1위를 차지하지 않게 뺀다.
TOP_SKIP_EMPTY = ("user", "account", "ip")


async def top(f: EventFilter, field: str, limit: int) -> list[dict]:
    expr, expr_params = _field_expr(field)
    where, params = where_clause(f)
    if field in TOP_SKIP_EMPTY:
        where = sql.SQL("{} AND {} IS NOT NULL").format(where, expr)
    query = sql.SQL(
        "SELECT {} AS value, count(*) AS n FROM events WHERE {} GROUP BY 1 ORDER BY n DESC LIMIT %s"
    ).format(expr, where)
    return await db.fetch_all(query, [*expr_params, *params, limit])


async def suggest_values(f: EventFilter, field: str, prefix: str, limit: int) -> list[dict]:
    """검색 문장 자동완성 (B-65): 이 필드에서 prefix 로 시작하는(대소문자 무시) 값을 많은 순으로. LIKE 특수 글자는 글자로."""
    expr, expr_params = _field_expr(field)
    where, params = where_clause(f)
    pattern = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    query = sql.SQL("SELECT {expr} AS value, count(*) AS n FROM events WHERE {where} AND {expr} IS NOT NULL AND {expr} <> ''"
                    " AND {expr} ILIKE %s GROUP BY 1 ORDER BY n DESC, 1 LIMIT %s").format(expr=expr, where=where)
    return await db.fetch_all(query, [*expr_params, *params, *expr_params, *expr_params, *expr_params, pattern, limit])


async def group_stats(f: EventFilter, by: list[str], distinct: list[str], limit: int) -> list[dict]:
    """검색 '통계' 탭 (B-62): by 필드 조합(k0, k1, …)마다 건수·처음·마지막 발생 시각·distinct 필드의 서로 다른 값 수(d0, …).
    건수가 많은 순으로 limit 행. 필드 식은 상위 값과 같다(_field_expr — f.<경로> 포함)."""
    select, select_params = [], []
    for i, field in enumerate(by):
        expr, p = _field_expr(field)
        select.append(sql.SQL("{} AS {}").format(expr, sql.Identifier(f"k{i}")))
        select_params += p
    select.append(sql.SQL("count(*) AS n, min(ts) AS first_ts, max(ts) AS last_ts"))
    for i, field in enumerate(distinct):
        expr, p = _field_expr(field)
        select.append(sql.SQL("count(DISTINCT {}) AS {}").format(expr, sql.Identifier(f"d{i}")))
        select_params += p
    where, params = where_clause(f)
    query = sql.SQL("SELECT {} FROM events WHERE {} GROUP BY {} ORDER BY n DESC LIMIT %s").format(
        sql.SQL(", ").join(select), where, sql.SQL(", ").join(sql.Literal(i + 1) for i in range(len(by))))
    return await db.fetch_all(query, [*select_params, *params, limit])


SESSION_LOGON, SESSION_ENDS = 4624, (4634, 4647)   # 로그온 → 로그오프·사용자가 시작한 로그오프
# 짝짓기 열 — 마이그레이션 028 의 부분 색인과 글자까지 같아야 색인을 쓴다(매개변수로 넘기면 플래너가 식을 맞추지 못한다).
# _raw_clause(["EventData", "TargetLogonId"]) 와 같은 뜻(별칭: 보낸 값 → 서버가 붙인 값). {t} = 표 별칭
LOGON_ID_SQL = ("COALESCE({t}.raw #>> '{{EventData,TargetLogonId}}', {t}.raw #>> '{{winevtlog,EventData,TargetLogonId}}')")


async def logon_sessions(f: EventFilter, max_hours: int, limit: int) -> list[dict]:
    """로그온 세션 (B-63): 조건(4624 로 좁힌 f)에 맞는 로그온 최근 것부터 limit 개마다 같은 PC·같은 TargetLogonId 의 첫 4634/4647.
    Logon ID 는 재부팅 뒤 다시 쓰일 수 있다 — 끝은 max_hours 안, 그 사이 같은 PC·같은 ID 의 새 로그온이 있으면 그 앞까지만.
    ID 는 이름 경로(EventData.TargetLogonId — 보낸 값, 없으면 서버가 붙인 값, ADR-038)로 읽는다. 끝이 없으면 end_* 가 NULL."""
    where, params = where_clause(f)
    logon_type, type_params = _raw_clause("{raw}", ["EventData", "LogonType"])
    ends = ", ".join(str(e) for e in SESSION_ENDS)
    # 같은 초의 경계: 그 사이 새 로그온은 (시각, 번호)로 로그온보다 뒤이고 끝 후보와 같은 초까지 — 같은 초면 그 끝이 누구 것인지
    # 모르므로 앞 로그온의 끝으로 삼지 않는다(검토에서 재현: 같은 초의 재사용 ID 로 앞 세션이 뒤 세션의 로그오프를 가져감)
    query = sql.SQL(
        "SELECT l.id, l.host, l.ts, l.username, l.src_ip, l.logon_id, l.logon_type,"
        "       e.id AS end_id, e.ts AS end_ts, e.event_id AS end_event"
        "  FROM (SELECT id, host, ts, username, src_ip, {lid_l} AS logon_id, {ltype} AS logon_type"
        "          FROM events WHERE {where} ORDER BY ts DESC, id DESC LIMIT %s) l"
        "  LEFT JOIN LATERAL ("
        "       SELECT e.id, e.ts, e.event_id FROM events e"
        f"        WHERE e.event_id IN ({ends}) AND e.host = l.host AND {{lid_e}} = l.logon_id"
        "          AND e.ts >= l.ts AND e.ts <= l.ts + make_interval(hours => %s)"
        f"          AND NOT EXISTS (SELECT 1 FROM events n WHERE n.event_id = {SESSION_LOGON} AND n.host = l.host"
        "                            AND {lid_n} = l.logon_id"
        "                            AND (n.ts, n.id) > (l.ts, l.id) AND n.ts <= e.ts)"
        "        ORDER BY e.ts, e.id LIMIT 1) e ON l.logon_id IS NOT NULL"
        " ORDER BY l.ts DESC, l.id DESC"
    ).format(ltype=logon_type, where=where, lid_l=sql.SQL(LOGON_ID_SQL.format(t="events")),
             lid_e=sql.SQL(LOGON_ID_SQL.format(t="e")), lid_n=sql.SQL(LOGON_ID_SQL.format(t="n")))
    return await db.fetch_all(query, [*type_params, *params, limit, max_hours])


async def agents(since: datetime, scopes=None) -> list[dict]:
    """수집 PC 목록. scopes(사용자 그룹 범위)가 있으면 범위 안의 이벤트만 세고,
    범위 안 이벤트가 있었거나 PC 이름 패턴에 맞는 PC 만 보여 준다."""
    event_scope, params = sql.SQL("TRUE"), [since]
    visible = sql.SQL("")
    if scopes is not None:
        event_scope, scope_params = scope_clause(scopes)
        params += scope_params
        conds = [sql.SQL("c.host IS NOT NULL")]
        host_only = [s for s in scopes if s.hosts and not s.categories]
        if host_only:
            host_sql, host_params = scope_clause(host_only, host_column=("a", "host"), category_column=None)
            conds.append(host_sql)
            params += host_params
        visible = sql.SQL(" WHERE ") + sql.SQL(" OR ").join(conds)
    query = sql.SQL(
        "SELECT a.host, a.first_seen, a.last_seen, a.last_event_at, a.last_heartbeat_at, a.last_ip, a.last_transport,"
        "       a.events_total, a.meta, EXTRACT(EPOCH FROM now() - a.last_seen)::bigint AS silent_sec,"
        f"      {CLOCK_OFFSET_SQL} AS clock_offset_ms, a.hb_lag_ms,"
        "       COALESCE(c.total, 0) AS events, COALESCE(c.critical, 0) AS critical,"
        "       COALESCE(c.errors, 0) AS errors, COALESCE(c.warnings, 0) AS warnings,"
        "       COALESCE(c.sources, ARRAY[]::text[]) AS sources"
        "  FROM agents a"
        "  LEFT JOIN ("
        "       SELECT host, count(*) AS total,"
        "              count(*) FILTER (WHERE level = 1) AS critical,"
        "              count(*) FILTER (WHERE level <= 2) AS errors,"
        "              count(*) FILTER (WHERE level = 3) AS warnings,"
        "              array_agg(DISTINCT source) AS sources"
        "         FROM events WHERE ts >= %s AND {} GROUP BY host"
        "  ) c ON c.host = a.host{}"
        " ORDER BY a.host"
    ).format(event_scope, visible)
    return await db.fetch_all(query, params)


async def delete_agents(hosts: list[str]) -> list[dict]:
    """수집 PC 목록에서만 뺀다. 이벤트는 지우지 않는다 — 로그 삭제는 보관 정책(로테이션)만 한다(ISMS 접속기록 보관).
    에이전트가 다시 보내면 목록에 다시 나타난다.
    지운 행의 요약을 돌려준다: 감사로그에 '무엇을 지웠는지' 남겨야 나중에 되짚을 수 있다(행 자체는 사라지므로)."""
    if not hosts:
        return []
    return await db.fetch_all(
        "DELETE FROM agents WHERE host = ANY(%s)"
        " RETURNING host, last_ip, first_seen::text AS first_seen, last_seen::text AS last_seen,"
        "           events_total, meta->>'config_version' AS config_version,"
        "           EXTRACT(EPOCH FROM now() - last_seen)::bigint AS silent_sec",
        (list(hosts),),
    )


async def agent_counts(online_sec: int, stale_sec: int) -> dict[str, int]:
    row = await db.fetch_one(
        "SELECT count(*) AS total,"
        "       count(*) FILTER (WHERE last_seen >= now() - make_interval(secs => %s)) AS online,"
        "       count(*) FILTER (WHERE last_seen <  now() - make_interval(secs => %s)"
        "                          AND last_seen >= now() - make_interval(secs => %s)) AS stale"
        "  FROM agents",
        (online_sec, online_sec, stale_sec),
    )
    return {"total": row["total"], "online": row["online"], "stale": row["stale"],
            "offline": row["total"] - row["online"] - row["stale"]}


async def fields() -> list[dict]:
    return await db.fetch_all(
        "SELECT source, path, json_type, seen, first_seen, last_seen, sample FROM field_stats ORDER BY source, path"
    )


# ------------------------------------------------------------------ alerts

DISTINCT_SAMPLE = 10   # 알림 본문에 보여 줄 서로 다른 값 수


def _distinct_parts(distinct_field: str | None, distinct_min: int):
    """(SELECT 에 더할 조각, 그 인자, HAVING 에 더할 조각, 그 인자). 서로 다른 값 수 규칙이 아니면 빈 조각.
    count(DISTINCT) 는 NULL 을 세지 않는다 — 값이 없는 이벤트(사용자 없는 로그온 실패 등)는 서로 다른 값으로 치지 않는다(ADR-041)."""
    if not distinct_field:
        return sql.SQL(""), [], sql.SQL(""), []
    expr, expr_params = _field_expr(distinct_field)
    select = sql.SQL(", count(DISTINCT {e}) AS dn, (array_agg(DISTINCT {e} ORDER BY {e}))[1:%s] AS dvals").format(e=expr)
    # {e} 가 세 번 — 인자도 세 번
    select_params = [*expr_params, *expr_params, *expr_params, DISTINCT_SAMPLE]
    having = sql.SQL(" AND count(DISTINCT {}) >= %s").format(expr)
    return select, select_params, having, [*expr_params, distinct_min]


async def alert_candidates(f: EventFilter, group_by: str, threshold: int,
                           distinct_field: str | None = None, distinct_min: int = 0, *, limit: int = 100,
                           cooldown: tuple[str, datetime, datetime] | None = None) -> list[dict]:
    """규칙 조건에 맞는 이벤트를 group_by 로 묶어 threshold 이상인 묶음만. distinct_field 면 그 필드의 서로 다른 값도
    distinct_min 개 이상인 묶음만 (dn = 서로 다른 값 수, dvals = 앞의 값 10개).
    엔진은 limit 을 하나 더 달라고 해 넘쳤는지(일부만 알림) 안다 (ADR-045).
    cooldown = (규칙 이름, 재알림 간격 시작, 지금): 마지막 알림이 간격 안이고 처리 안 됨·확인함이며 무음으로 못 보낸 것도
    아닌 묶음은 뺀다 — 엔진의 _in_cooldown 과 같은 판단(엔진이 다시 확인한다). 해결된 알림(재발 판단)과 끝난 무음은 남긴다."""
    if group_by == "none":
        key_expr, key_params = sql.SQL("''"), []
    else:
        key_expr, key_params = _field_expr(group_by)
    where, params = where_clause(f)
    where, params = _skip_missing_key(where, params, key_expr, key_params, group_by)
    select, select_params, having, having_params = _distinct_parts(distinct_field, distinct_min)
    order = sql.SQL("dn" if distinct_field else "n")
    query = sql.SQL(
        "SELECT {} AS key, count(*) AS n, min(ts) AS first_ts, max(ts) AS last_ts{}"
        " FROM events WHERE {} GROUP BY 1 HAVING count(*) >= %s{}"
    ).format(key_expr, select, where, having)
    args = [*key_params, *select_params, *params, threshold, *having_params]
    if cooldown is None:
        query = sql.SQL("{} ORDER BY {} DESC LIMIT {}").format(query, order, sql.Literal(limit))
    else:
        query = sql.SQL(
            "SELECT c.* FROM ({}) c WHERE NOT EXISTS (SELECT 1 FROM (SELECT a.fired_at, a.status, s.ends_at"
            " FROM alerts a LEFT JOIN alert_silences s ON s.id = a.silence_id WHERE a.rule = %s AND a.group_key = c.key::text"
            " ORDER BY a.fired_at DESC LIMIT 1) last WHERE last.fired_at > %s AND last.status <> 'resolved'"
            " AND (last.ends_at IS NULL OR last.ends_at > %s)) ORDER BY {} DESC LIMIT {}"
        ).format(query, order, sql.Literal(limit))
        args += list(cooldown)
    return await db.fetch_all(query, args)


def _skip_missing_key(where: sql.Composable, params: list, key_expr: sql.Composable, key_params: list,
                      group_by: str) -> tuple[sql.Composable, list]:
    """묶음 값이 없는(NULL) 이벤트는 알림 후보에서 뺀다 (group_by none 은 그대로).
    IP 없는 로그온 실패(대화형·잠금 해제)가 모든 PC 에서 '빈 출발지' 하나로 합쳐져, 출발지·표본 없는 '무차별 대입'이나
    병원 전체의 오타를 '서로 다른 계정 n개'로 세는 '패스워드 스프레이'가 되었다 (벤치마킹 검토, ADR-041)."""
    if group_by == "none":
        return where, params
    return sql.SQL("{} AND {} IS NOT NULL").format(where, key_expr), [*params, *key_params]


async def rule_preview(f: EventFilter, group_by: str, window_sec: int, threshold: int,
                       distinct_field: str | None = None, distinct_min: int = 0) -> list[dict]:
    """규칙 미리보기: 조건에 맞는 이벤트를 (묶음 값, window 길이 구간)으로 세어 threshold 이상인 구간만.
    엔진은 30초마다 '최근 window' 를 보지만, 미리보기는 겹치지 않는 구간으로 근사한다."""
    if group_by == "none":
        key_expr, key_params = sql.SQL("''"), []
    else:
        key_expr, key_params = _field_expr(group_by)
    where, params = where_clause(f)
    where, params = _skip_missing_key(where, params, key_expr, key_params, group_by)
    if distinct_field:
        expr, expr_params = _field_expr(distinct_field)
        extra, extra_params = sql.SQL(", count(DISTINCT {}) AS dn").format(expr), expr_params
        having, having_params = sql.SQL(" AND count(DISTINCT {}) >= %s").format(expr), [*expr_params, distinct_min]
    else:
        extra, extra_params, having, having_params = sql.SQL(""), [], sql.SQL(""), []
    query = sql.SQL(
        "SELECT {} AS key, floor(extract(epoch FROM received_at) / %s)::bigint AS bucket, count(*) AS n{}"
        " FROM events WHERE {} GROUP BY 1, 2 HAVING count(*) >= %s{} ORDER BY 2 LIMIT 5000"
    ).format(key_expr, extra, where, having)
    return await db.fetch_all(query, [*key_params, window_sec, *extra_params, *params, threshold, *having_params])


async def last_alert(rule: str, group_key: str) -> dict | None:
    """같은 규칙·대상의 마지막 알림: fired_at, silenced_until(무음으로 못 보냈으면 그 무음이 끝나는 시각),
    처리 상태·해결 시각(해결 뒤 재발 판단, B-35)."""
    return await db.fetch_one(
        "SELECT a.id, a.fired_at, a.status, a.resolved_at, s.ends_at AS silenced_until FROM alerts a"
        " LEFT JOIN alert_silences s ON s.id = a.silence_id"
        " WHERE a.rule = %s AND a.group_key = %s ORDER BY a.fired_at DESC LIMIT 1",
        (rule, group_key),
    )


async def silent_agents(cutoff: datetime, hosts: tuple[str, ...]) -> list[dict]:
    if hosts:
        return await db.fetch_all(
            "SELECT host, last_seen FROM agents WHERE last_seen < %s AND host = ANY(%s::text[])", (cutoff, list(hosts))
        )
    return await db.fetch_all("SELECT host, last_seen FROM agents WHERE last_seen < %s", (cutoff,))


OBSERVE_REASON = "관찰 모드 규칙이라 보내지 않음"

# 알림의 개체 (B-67, ADR-064): 종류 → alerts 열. 계정은 표기 통일 열쇠(wlm_user_key)
ENTITY_KINDS = ("host", "account", "ip")
ENTITY_COLUMNS = {"host": "entity_hosts", "account": "entity_accounts", "ip": "entity_ips"}
# 알림 하나에 종류마다 서로 다른 값이 이만큼까지 — 넘으면 그 종류는 넣지 않는다(마이그레이션 046 wlm_alert_entities 의 10 과 같게)
ENTITY_MAX = 10
# 어느 PC 에나 있는 기본 계정 (표기 통일 열쇠) — 개체로 이으면 업데이트가 서비스를 300대에 깔 때 '새 서비스 설치' 알림이 모두 서로의 관련
# 알림이 되어 진짜 흐름이 50개 상한 뒤로 밀렸다(7045 AccountName = LocalSystem, 검토에서 재현). 본 값으로 두지 않고 관련 알림을 잇지도 않는다.
# 공격 대상이 되는 이름(administrator·guest)은 넣지 않는다 — 여러 PC 에 같은 이름으로 대입하는 것이 바로 이어 볼 흐름이다
MACHINE_ACCOUNTS = ("system", "localsystem", "local system", "local service", "localservice", "network service",
                    "networkservice", "anonymous logon", "iusr", "defaultaccount", "wdagutilityaccount")
MACHINE_ACCOUNT_PATTERN = "^(dwm|umfd)-[0-9]+$"   # Window Manager\DWM-1, Font Driver Host\UMFD-0


def machine_account(key: str) -> bool:
    return key in MACHINE_ACCOUNTS or re.match(MACHINE_ACCOUNT_PATTERN, key) is not None


async def alert_entities(f: EventFilter) -> dict[str, list[str]]:
    """알림 조건에 맞은 로그의 PC·계정·IP (B-67) — 종류마다 ENTITY_MAX + 1 개까지(넘었다는 것을 wlm_alert_entities 가 알게).
    기본 계정(MACHINE_ACCOUNTS)은 세지 않는다."""
    where, params = where_clause(f)
    query = sql.SQL(
        "SELECT ARRAY(SELECT DISTINCT host FROM events WHERE {w} AND host <> '' LIMIT {n}) AS host,"
        " ARRAY(SELECT DISTINCT wlm_user_key(username) FROM events WHERE {w} AND username IS NOT NULL"
        "  AND NOT (wlm_user_key(username) = ANY(%s::text[]) OR wlm_user_key(username) ~ %s) LIMIT {n}) AS account,"
        " ARRAY(SELECT DISTINCT src_ip FROM events WHERE {w} AND src_ip IS NOT NULL LIMIT {n}) AS ip"
    ).format(w=where, n=sql.Literal(ENTITY_MAX + 1))
    return await db.fetch_one(query, [*params, *params, list(MACHINE_ACCOUNTS), MACHINE_ACCOUNT_PATTERN, *params])


async def insert_alert(message: dict, notifiers: tuple[str, ...], silence: dict | None = None, observe: bool = False,
                       claim: dict | None = None, observed: dict[str, list[str]] | None = None) -> int | None:
    """alerts 한 줄 + 알림 대상별 alert_deliveries 를 넣고 새 id 를 돌려준다.
    무음(silence) 중이면 전송 상태를 처음부터 skipped(사유: 무음)로 둔다 — 발생 기록은 남기고 보내지만 않는다.
    관찰 모드 규칙(B-52)도 같은 길 (사유: 관찰 모드).
    claim = 처음 보는 값(B-47) {ns, hashes|None, state}: 같은 트랜잭션에서 그 조합들을 pending → state 로 — 이미 다른 쪽이 가져갔으면
    알림을 넣지 않고 None (서버가 멈췄다 다시 떠도·두 서버가 떠도 조합마다 알림 한 번).
    observed = 알림 조건에 맞은 로그에서 센 개체 {host, account, ip: [값…]} (B-67, alert_entities) — 개체 열은 payload 와 함께
    SQL 함수 wlm_alert_entities(마이그레이션 046)가 채운다(옛 알림을 채운 규칙과 같게). 종류가 없으면 표본 로그의 PC 로."""
    if silence:
        status, reason = "skipped", f"무음 #{silence['id']}: {silence['reason']}"
    elif observe:
        status, reason = "skipped", OBSERVE_REASON
    else:
        status, reason = "pending", None
    async with db.pool().connection() as conn:
        if claim is not None:
            cur = await conn.execute(
                "UPDATE seen_terms SET state = %s WHERE ns = %s AND state = 'pending'"
                + (" AND term_hash = ANY(%s)" if claim.get("hashes") is not None else "") + " RETURNING term_hash",
                (claim["state"], claim["ns"], *([claim["hashes"]] if claim.get("hashes") is not None else [])))
            claimed = [r["term_hash"] for r in await cur.fetchall()]
            if not claimed:
                return None
        observed = observed or {}
        cur = await conn.execute(
            "WITH p AS (SELECT %s::jsonb AS j)"
            " INSERT INTO alerts (fired_at, rule, severity, group_key, event_count, first_event_at, last_event_at,"
            " payload, silence_id, terms_host, kind, entity_hosts, entity_accounts, entity_ips)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, (SELECT j FROM p), %s, %s, %s,"
            " (SELECT wlm_alert_entities(j, 'host', %s::text[]) FROM p), (SELECT wlm_alert_entities(j, 'account', %s::text[]) FROM p),"
            " (SELECT wlm_alert_entities(j, 'ip', %s::text[]) FROM p)) RETURNING id",
            (_json(message), message["fired_at"], message["rule"], message["severity"], message["group_key"],
             message["event_count"], message["first_event_at"], message["last_event_at"],
             silence["id"] if silence else None, (message.get("terms") or {}).get("host"), message.get("kind"),
             *(observed.get(k) for k in ENTITY_KINDS)),
        )
        alert_id = (await cur.fetchone())["id"]
        async with conn.cursor() as c:
            await c.executemany(
                "INSERT INTO alert_deliveries (alert_id, notifier, status, last_error) VALUES (%s, %s, %s, %s)",
                # 겹친 받는 곳은 한 줄로 — 기본 키에 걸리면 알림 행까지 되돌려져 매 주기 같은 실패를 했다(검토)
                [(alert_id, name, status, reason) for name in dict.fromkeys(notifiers)],
            )
        if claim is not None:
            await conn.execute("UPDATE seen_terms SET alert_id = %s WHERE ns = %s AND term_hash = ANY(%s)",
                               (alert_id, claim["ns"], claimed))
    return alert_id


# ---------------------------------------------------------------- 처음 보는 값 (B-47, ADR-063)

async def new_terms_state(rule_key: str, fields: list[str]) -> dict[str, Any] | None:
    return await db.fetch_one("SELECT * FROM new_terms_state WHERE rule_key = %s AND fields = %s::text[]", (rule_key, fields))


async def create_new_terms_state(rule_key: str, fields: list[str], filter_sig: str, cursor_at: datetime, learn_until: datetime,
                                 backfill_from: datetime | None, backfill_to: datetime | None, reason: str,
                                 learn_from: datetime | None = None, learn_sec: int | None = None) -> dict[str, Any]:
    row = await db.fetch_one(
        "INSERT INTO new_terms_state (rule_key, fields, filter_sig, cursor_at, learn_until, backfill_from, backfill_to, relearn_reason,"
        " fit_pending, learn_from, learn_sec) VALUES (%s, %s::text[], %s, %s, %s, %s, %s, %s, true, %s, %s)"
        " ON CONFLICT (rule_key, fields) DO NOTHING RETURNING *",
        (rule_key, fields, filter_sig, cursor_at, learn_until, backfill_from, backfill_to, reason, learn_from, learn_sec))
    return row or await new_terms_state(rule_key, fields)


NEW_TERMS_STATE_COLUMNS = frozenset({"filter_sig", "cursor_at", "learn_until", "backfill_from", "backfill_to", "chunk_sec",
                                     "relearn_reason", "overflow_n", "learn_dropped", "fit_pending", "learn_from", "learn_sec",
                                     "dropped_from", "dropped_to"})


async def update_new_terms_state(ns: int, **values: Any) -> None:
    if bad := set(values) - NEW_TERMS_STATE_COLUMNS:
        raise ValueError(f"알 수 없는 칸: {bad}")
    sets = sql.SQL(", ").join(sql.SQL("{} = %s").format(sql.Identifier(k)) for k in values)
    await db.fetch_all(sql.SQL("UPDATE new_terms_state SET {}, updated_at = now() WHERE id = %s RETURNING id").format(sets),
                       [*values.values(), ns])


async def fit_first_learning(ns: int, f: EventFilter, learn: timedelta, anchor: datetime) -> bool:
    """배우는 기간을 규칙이 보는 것(소스·PC)이 연결된 때에 맞춘다 (B-47, ADR-063 22). 끝났으면 True, 아직 연결되지 않아 나중에 다시 볼
    것이면 False. 규칙 하나: **연결된 때가 지금 배우는 기간의 시작(anchor = learn_from)보다 늦을 때만** 그때부터 learn 을 채운다 —
    조건을 바꿔도 이미 배운 소스면 다시 늘지 않는다(늘리면 조건 한 줄 고친 뒤 몇 주 동안 새 값을 배운 값으로 삼켰다, 검토에서 재현).
    연결된 때:
    - 소스·PC 를 정하지 않은 규칙(채널만 정한 규칙 포함): DB 전체의 첫 로그 — 비었으면(새로 설치) 들어올 때까지 기다린다.
    - PC 만: 그 PC 를 처음 받은 때(agents.first_seen — 목록에서 지웠다 다시 등록됐으면 그 PC 의 더 오래된 로그로 가린다). 채널은 보지 않는다 — 오래 연결된 PC 의 조용한 채널을 '새로
      연결'로 보면 그 채널의 첫 접속(공격자일 수도)을 배운 값으로 삼켰다(검토에서 재현).
    - 소스: 그 소스(정한 PC 안)를 처음 받은 때(agent_streams). 그 표는 35일만 두고 018 전의 것은 없으니, 표가 아는 가장 이른 날과 같고
      DB 에 그보다 오래된 로그가 있으면 실제 시작을 모르는 것이라 예전부터로 본다(새로 설치한 서버는 그 날이 수집의 시작이라 그대로).
    규칙에 맞는 로그로 정하지 않는다 — 오래 모아 온 소스의 드문 이벤트 규칙(7045)이 '새 소스'가 되어 첫 공격을 삼켰다(재현)."""
    if not f.sources and not f.hosts:
        first = await oldest_received()
    elif not f.sources:
        first = (await db.fetch_one("SELECT min(first_seen) AS first FROM agents WHERE host = ANY(%s)", (f.hosts,)))["first"]
        # 수집 PC 목록에서 지웠다 다시 등록되면 first_seen 이 새로 시작한다 — 그 PC 의 로그가 그보다 하루 넘게 먼저 있으면 예전부터(재현)
        if first is not None and await _logs_before(EventFilter(hosts=list(f.hosts)), first):
            return True
    else:
        first = (await db.fetch_one(
            "SELECT min(first_at) AS first FROM agent_streams WHERE source = ANY(%s) AND (cardinality(%s::text[]) = 0 OR host = ANY(%s))",
            (f.sources, f.hosts, f.hosts)))["first"]
        known = (await db.fetch_one("SELECT min(day) AS d FROM agent_streams"))["d"]
        if first is not None and known is not None and first.date() <= known + timedelta(days=1):
            oldest = await oldest_received()
            if oldest is not None and oldest < datetime.combine(known, datetime.min.time(), UTC) - timedelta(days=1):
                return True
        # 그 소스(정한 PC 안)의 로그가 표의 첫 줄보다 하루 넘게 먼저 있으면 예전부터 — 표의 앞쪽에 빈 날(주말·장애)이 있으면 오래 모아
        # 온 소스가 '새로 연결'이 되어 몇 주 배우기만 했다(검토에서 재현)
        if first is not None and await _logs_before(EventFilter(sources=list(f.sources), hosts=list(f.hosts)), first):
            return True
    if first is None:
        return False   # 아직 연결되지 않았다 — 들어오면 그때부터 배운다
    if first <= anchor:
        return True    # 지금 배우는 기간이 시작되기 전부터 연결돼 있었다 — DB 에 있는 만큼 배웠다
    await _fit_learning(ns, first, learn)
    return True


async def _logs_before(f: EventFilter, first: datetime) -> bool:
    """f(소스·PC)의 로그가 first 보다 하루 넘게 먼저 있나 — 표(agent_streams·agents)의 첫 시각이 실제 연결보다 늦은 경우를 가린다.
    시간 초과면 있다고 본다(예전부터 → 앞으로 배우지 않음: 놓치는 쪽보다 알림)."""
    where, params = where_clause(replace(f, received_before=first - timedelta(days=1)))
    try:
        return bool(await db.fetch_one(sql.SQL("SELECT 1 AS x FROM events WHERE {} LIMIT 1").format(where), params))
    except db.QueryTimeout:
        return True


async def extend_learning(ns: int, learn_from: datetime, learn_until: datetime) -> None:
    """배우는 기간을 learn_from 부터 learn_until 까지로(끝은 늘리기만) — 그동안 알릴 차례가 된 값 중 그 기간 안의 것은 배운 것으로.
    끝만 늘리고 알릴 차례인 값을 두면, 늘린 기간 안에서 처음 본 정상 값이 거짓 '처음 보는 값'이 됐다(검토에서 재현)."""
    await db.fetch_all(
        "WITH u AS (UPDATE new_terms_state SET learn_until = GREATEST(learn_until, %s), learn_from = %s WHERE id = %s RETURNING learn_until)"
        " UPDATE seen_terms SET state = 'learned' WHERE ns = %s AND state = 'pending' AND first_seen < (SELECT learn_until FROM u)"
        " RETURNING ns", (learn_until, learn_from, ns, ns))


async def _fit_learning(ns: int, first: datetime, learn: timedelta) -> None:
    """배우는 기간을 first 부터 learn 만큼으로(늘리기만) — 그동안 알릴 차례가 된 값 중 그 기간 안의 것은 배운 것으로."""
    await db.fetch_all(
        "WITH u AS (UPDATE new_terms_state SET learn_until = GREATEST(learn_until, %s), learn_from = %s WHERE id = %s RETURNING learn_until)"
        " UPDATE seen_terms SET state = 'learned' WHERE ns = %s AND state = 'pending' AND first_seen < (SELECT learn_until FROM u)"
        " RETURNING ns", (first + learn, first, ns, ns))


async def drop_new_terms_states(rule_key: str) -> int:
    """그 열쇠의 상태(본 값과 함께)를 지운다 — 새로 만든 규칙이 지운 규칙의 번호를 다시 받아 그 상태를 이어받지 않게(검토에서 재현)."""
    return len(await db.fetch_all("DELETE FROM new_terms_state WHERE rule_key = %s RETURNING id", (rule_key,)))


async def rekey_new_terms_states(old_key: str, new_key: str) -> int:
    """규칙의 상태를 새 열쇠로 옮긴다(이름 → 번호). 새 열쇠에 같은 볼 값의 상태가 이미 있으면 그대로 둔다."""
    return len(await db.fetch_all(
        "UPDATE new_terms_state s SET rule_key = %s WHERE s.rule_key = %s AND NOT EXISTS (SELECT 1 FROM new_terms_state x"
        " WHERE x.rule_key = %s AND x.fields = s.fields) RETURNING id", (new_key, old_key, new_key)))


async def rekey_new_terms_state(ns: int, rule_key: str) -> None:
    """규칙 번호가 새로 붙어(화면에서 저장) 열쇠가 name: → sid: 로 바뀐 상태를 옮긴다 — 처음부터 다시 배우면 history 안의 값이 새 값이 된다."""
    await db.fetch_all("UPDATE new_terms_state SET rule_key = %s WHERE id = %s RETURNING id", (rule_key, ns))


async def oldest_received() -> datetime | None:
    row = await db.fetch_one("SELECT min(received_at) AS at FROM events")
    return row["at"] if row else None


async def scan_new_terms(ns: int, f: EventFilter, fields: list[str], start: datetime, end: datetime, *, history: timedelta,
                         learning: bool, learn_until: datetime, room: int, cursor: datetime | None,
                         count_from: datetime | None = None) -> dict[str, int]:
    """받은 시각 [start, end) 의 로그에서 fields 값 조합을 모아 seen_terms 에 한 문장으로 (B-47, ADR-063).
    - 처음 본 조합(또는 history 넘게 안 보였던 조합)은 learning 이거나 learn_until 전이면 learned, 아니면 pending(알릴 것)
    - 더 먼저 본 것을 찾으면(거슬러 배우기) 첫 시각을 당기고, pending 이었으면 그 먼저 본 때로 다시 판단(배우는 기간이면 learned —
      늦게 커밋된 행을 겹쳐 보다 찾은 것은 배우는 기간 뒤라 pending 그대로, 검토에서 재현)
    - 처음 본 PC·발생 시각은 그 구간의 첫 행(가장 작은 id)에서 — 각각 min() 이면 서로 다른 행의 값이 섞여 무음·경로가 엉뚱한 PC 로 갔다
    - 한 시간 안에 이미 본 조합은 쓰지 않는다(평소에는 거의 쓰기가 없게, agent_events 와 같은 방법)
    - 새 조합은 room 개까지만 — 넘는 것은 두지 않고 overflow_n 에 더한다(상한, 지우지 않음). count_from 앞(겹쳐 본 2분)은 앞 구간에서
      이미 셌으니 빼고. 평가가 자리가 다시 생기면(terms_n < max_terms) 0 으로 — 그때까지 규칙 오류가 이어져 감시가 알린다
    상태(terms_n·cursor_at)도 같은 문장에서 — 멈췄다 다시 떠도 같은 구간을 두 번 세지 않는다.
    값은 열 이름처럼 _field_expr(account 는 wlm_user_key, f.<경로>는 원본 글자) — 값이 없는(NULL·빈) 조합은 세지 않는다."""
    exprs = [_field_expr(x) for x in fields]
    where, where_params = where_clause(replace(f, received_since=start, received_before=end))
    term = sql.SQL("ARRAY[{}]::text[]").format(sql.SQL(", ").join(e for e, _ in exprs))
    nonempty = sql.SQL(" AND ").join(sql.SQL("{} <> ''").format(e) for e, _ in exprs)
    expr_params = [p for _, ps in exprs for p in ps]
    query = sql.SQL("""
WITH t AS (
  SELECT {term} AS term, min(received_at) AS frx, max(received_at) AS lrx, min(id) AS fid
  FROM events WHERE {where} AND {nonempty} GROUP BY 1
), d AS (
  SELECT t.*, x.th, s.term_hash IS NULL AS fresh, s.first_seen AS s_first, s.last_seen AS s_last, s.prev_last_seen AS s_prev,
         s.first_ts AS s_fts, s.first_event_id AS s_fid, s.first_host AS s_fhost, s.state AS s_state, s.alert_id AS s_alert,
         -- 무음으로 보내지 않은 알림의 조합 — last_seen 을 한 시간 단위가 아니라 볼 때마다 고쳐 쓴다: 무음이 끝난 뒤 한 시간 안에만 이어진
         -- 활동을 '무음 뒤 다시 알림'(reopen_silenced_terms)이 놓쳤다(검토에서 재현)
         (s.alert_id IS NOT NULL AND EXISTS (SELECT 1 FROM alerts a WHERE a.id = s.alert_id AND a.silence_id IS NOT NULL)) AS s_silenced,
         (s.term_hash IS NOT NULL AND s.last_seen < t.frx - %s) AS expired,
         -- 더 먼저 본 것 — 단 그 사이가 history 안일 때만(오래전 기록을 거슬러 배우다 찾아 history 넘게 안 보이던 새 값을 배운 값으로
         -- 돌리지 않게, 검토에서 재현). 그보다 멀면 그 행은 건드리지 않는다
         (s.term_hash IS NOT NULL AND NOT (s.last_seen < t.frx - %s) AND t.frx < s.first_seen
          AND s.first_seen - t.lrx <= %s) AS earlier
  FROM t CROSS JOIN LATERAL (SELECT wlm_terms_hash(t.term) AS th) x
  LEFT JOIN seen_terms s ON s.ns = %s AND s.term_hash = x.th
), r AS (
  SELECT d.*, (fresh OR expired) AS renew,
         CASE WHEN fresh THEN row_number() OVER (PARTITION BY fresh ORDER BY frx, th) END AS rn,
         CASE WHEN %s OR frx < %s THEN 'learned' ELSE 'pending' END AS new_state
  FROM d WHERE fresh OR expired OR s_last < lrx - interval '1 hour' OR earlier OR (s_silenced AND s_last < lrx)
), w AS (
  SELECT r.*, (fresh AND rn > %s) AS over FROM r
), ins AS (
  INSERT INTO seen_terms AS s (ns, term_hash, term, first_seen, last_seen, first_ts, first_event_id, first_host, prev_last_seen,
                               state, alert_id)
  SELECT %s, th, ARRAY(SELECT left(v, 256) FROM unnest(term) v),
         CASE WHEN renew THEN frx ELSE least(s_first, frx) END,
         CASE WHEN fresh THEN lrx ELSE greatest(s_last, lrx) END,
         CASE WHEN renew OR earlier THEN fe.ts ELSE s_fts END,
         CASE WHEN renew OR earlier THEN fid ELSE s_fid END,
         CASE WHEN renew OR earlier THEN fe.host ELSE s_fhost END,
         CASE WHEN expired THEN s_last ELSE s_prev END,
         CASE WHEN renew THEN new_state WHEN earlier AND s_state = 'pending' THEN new_state ELSE s_state END,
         CASE WHEN renew THEN NULL ELSE s_alert END
  FROM w LEFT JOIN LATERAL (SELECT e.ts, e.host FROM events e WHERE (w.renew OR w.earlier) AND e.id = w.fid
                            AND e.received_at >= %s AND e.received_at < %s LIMIT 1) fe ON true
  WHERE NOT over
  ON CONFLICT (ns, term_hash) DO UPDATE SET first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen,
    first_ts = EXCLUDED.first_ts, first_event_id = EXCLUDED.first_event_id, first_host = EXCLUDED.first_host,
    prev_last_seen = EXCLUDED.prev_last_seen, state = EXCLUDED.state, alert_id = EXCLUDED.alert_id
  RETURNING (xmax = 0) AS inserted
), st AS (
  UPDATE new_terms_state SET terms_n = terms_n + (SELECT count(*) FROM ins WHERE inserted),
    overflow_n = overflow_n + (SELECT count(*) FROM w WHERE over AND frx >= %s),
    learn_dropped = learn_dropped OR EXISTS (SELECT 1 FROM w WHERE over AND new_state = 'learned'),
    dropped_from = LEAST(dropped_from, (SELECT min(frx) FROM w WHERE over AND new_state = 'learned')),
    dropped_to = GREATEST(dropped_to, (SELECT max(lrx) FROM w WHERE over AND new_state = 'learned')),
    cursor_at = COALESCE(%s, cursor_at), updated_at = now()
  WHERE id = %s RETURNING terms_n, overflow_n
)
SELECT (SELECT count(*) FROM ins) AS written, (SELECT count(*) FROM ins WHERE inserted) AS inserted,
       (SELECT terms_n FROM st) AS terms_n, (SELECT overflow_n FROM st) AS overflow_n, (SELECT count(*) FROM w WHERE over) AS over
""").format(term=term, where=where, nonempty=nonempty)
    params = [*expr_params, *where_params, *expr_params, history, history, history, ns, learning, learn_until, room, ns, start, end,
              count_from or start, cursor, ns]
    return await db.fetch_one(query, params)


async def new_terms_preview(f: EventFilter, fields: list[str], new_since: datetime, limit: int) -> dict[str, Any]:
    """미리 보기 (B-47): f 의 받은 시각 구간에서 값 조합마다 처음 받은 시각 — new_since 뒤에 처음 보인 것이 '처음 보는 값'(근사:
    구간 앞부분이 배운 것). 조합 수(상한 가늠)·처음 보인 것 앞의 limit 개."""
    exprs = [_field_expr(x) for x in fields]
    where, where_params = where_clause(f)
    term = sql.SQL("ARRAY[{}]::text[]").format(sql.SQL(", ").join(e for e, _ in exprs))
    nonempty = sql.SQL(" AND ").join(sql.SQL("{} <> ''").format(e) for e, _ in exprs)
    expr_params = [p for _, ps in exprs for p in ps]
    query = sql.SQL("""
WITH t AS (SELECT {term} AS term, min(received_at) AS first, count(*) AS n FROM events WHERE {where} AND {nonempty} GROUP BY 1)
SELECT (SELECT count(*) FROM t) AS total, (SELECT count(*) FROM t WHERE first >= %s) AS new,
       (SELECT coalesce(json_agg(x ORDER BY x.first), '[]') FROM (SELECT term AS values, first, n FROM t WHERE first >= %s
        ORDER BY first LIMIT %s) x) AS items""").format(term=term, where=where, nonempty=nonempty)
    return await db.fetch_one(query, [*expr_params, *where_params, *expr_params, new_since, new_since, limit])


async def reopen_silenced_terms(ns: int, now: datetime, limit: int = 1000) -> int:
    """무음 중에 알린 조합 — 무음이 끝난 뒤에도 보이면 다시 알릴 차례(pending)로 (다른 규칙의 '무음이 끝나도 이어지면 다시 알림'과 같게).
    무음 중에 처음 보인 공격 출발지가 '이미 알림'이 되어 무음이 끝난 뒤에도 영영 알리지 않았다(검토에서 재현).
    last_seen 은 한 시간마다 고쳐 쓰므로 무음이 끝난 뒤 다시 알리기까지 최대 한 시간 늦을 수 있다.
    - 몰려와 한 통으로 묶은 알림은 한 조합이라도 이어지면 그 알림의 조합을 모두 함께 — 하나씩 열면 묶음 크기 아래로 흩어져 수백 통이 됐다
    - LIMIT 은 조건에 맞는 것 안에서 — 최근에 본 순으로 먼저 자르면 맞는 조합이 영영 뒤로 밀렸다(검토에서 재현)
    - 알림 뒤에도 본 것만(last_seen > 알림 시각) — 무음은 본 때로 판단하므로 이미 끝난 무음으로 기록된 알림이 매 주기 다시 열리지 않게"""
    rows = await db.fetch_all(
        "WITH due AS (SELECT DISTINCT s.alert_id FROM seen_terms s JOIN alerts a ON a.id = s.alert_id"
        " JOIN alert_silences si ON si.id = a.silence_id"
        " WHERE s.ns = %s AND s.state IN ('alerted', 'aggregated') AND si.ends_at <= %s AND s.last_seen > GREATEST(si.ends_at, a.fired_at)"
        " LIMIT %s)"
        " UPDATE seen_terms s SET state = 'pending', alert_id = NULL FROM due"
        " WHERE s.ns = %s AND s.alert_id = due.alert_id AND s.state IN ('alerted', 'aggregated') RETURNING s.term_hash",
        (ns, now, limit, ns))
    return len(rows)


async def host_silenced_alerts(ns: int, now: datetime, limit: int, *, after_id: int | None = None,
                               before_id: int | None = None) -> list[dict[str, Any]]:
    """PC 로 건 무음(대상 = PC 이름)으로 보내지 않은 처음 보는 값 알림 — 알림마다 한 줄(묶음이면 조합 열쇠들). 그 무음이 아직 걸렸거나
    끝난 지(또는 알림이 난 지) 한 시간이 안 된 것: last_seen 은 한 시간마다라 무음 뒤 다시 열기가 그동안 못 본다(검토에서 재현).
    after_id: 앞 차례 뒤에 난 새 알림 먼저, before_id: 그다음 차례 돌기(늘 최근 limit 개만 보면 오래된 것은 차례가 오지 않았다)."""
    clauses, params = [], [ns, now, now - timedelta(hours=1, minutes=5)]
    if after_id is not None:
        clauses.append("a.id > %s")
        params.append(after_id)
    if before_id is not None:
        clauses.append("a.id < %s")
        params.append(before_id)
    return await db.fetch_all(
        "SELECT a.id AS alert_id, a.fired_at, a.group_key, array_agg(s.term_hash ORDER BY s.term_hash) AS hashes,"
        " CASE WHEN count(*) = 1 THEN min(array_to_json(s.term)::text) END AS term_json"
        " FROM seen_terms s JOIN alerts a ON a.id = s.alert_id JOIN alert_silences si ON si.id = a.silence_id"
        " WHERE s.ns = %s AND s.state IN ('alerted', 'aggregated') AND si.group_key IS NOT NULL AND si.group_key <> a.group_key"
        " AND (si.ends_at > %s OR GREATEST(si.ends_at, a.fired_at) > %s)"
        + "".join(f" AND {c}" for c in clauses) + " GROUP BY a.id ORDER BY a.id DESC LIMIT %s", [*params, limit])


async def reopen_terms(ns: int, alert_id: int, term_hash: bytes, host: str, at: datetime) -> None:
    """다른 PC(또는 무음이 끝난 뒤 같은 PC)에서 본 알림을 다시 알릴 차례로 — 그 알림의 조합 모두(묶음은 다시 한 통으로). 본 조합의 PC 는
    본 PC 로(점검 중인 첫 PC 로 두면 그 PC 의 경로·조회 범위로 갔다), last_seen 도 그때로(늦은 무음 판단이 옛 시각을 쓰지 않게)."""
    await db.fetch_all(
        "UPDATE seen_terms SET state = 'pending', alert_id = NULL,"
        " first_host = CASE WHEN term_hash = %s THEN %s ELSE first_host END,"
        " last_seen = CASE WHEN term_hash = %s THEN GREATEST(last_seen, %s) ELSE last_seen END"
        " WHERE ns = %s AND alert_id = %s AND state IN ('alerted', 'aggregated') RETURNING ns",
        (term_hash, host, term_hash, at, ns, alert_id))


async def term_sightings(f: EventFilter, fields: list[str], hashes: list[bytes],
                         ranges: list[tuple[datetime, datetime | None]], limit: int) -> list[dict[str, Any]]:
    """그 조합들(전체 값 열쇠)을 본 (열쇠, PC, 그 PC 에서 마지막으로 받은 때) — 받은 시각 구간(ranges)만. 몰려온 묶음을 알리기 전 다시 보기·
    무음 판단과 번짐 확인이 같이 쓴다(seen_terms 의 첫 PC·한 시간 단위 last_seen 으로 대신하면 다른 PC 를 못 보고 옛 시각으로 판단했다)."""
    if not hashes or not ranges:
        return []
    exprs = [_field_expr(x) for x in fields]
    where, where_params = where_clause(replace(f, received_since=min(a for a, _ in ranges)))
    term = sql.SQL("ARRAY[{}]::text[]").format(sql.SQL(", ").join(e for e, _ in exprs))
    nonempty = sql.SQL(" AND ").join(sql.SQL("{} <> ''").format(e) for e, _ in exprs)
    expr_params = [p for _, ps in exprs for p in ps]
    within = sql.SQL(" OR ").join(sql.SQL("(received_at >= %s" + ("" if b is None else " AND received_at < %s") + ")")
                                  for _, b in ranges)
    range_params = [x for a, b in ranges for x in ((a,) if b is None else (a, b))]
    return await db.fetch_all(sql.SQL(
        "SELECT wlm_terms_hash({term}) AS h, host, max(received_at) AS at FROM events WHERE {where} AND {nonempty}"
        " AND ({within}) AND host IS NOT NULL AND wlm_terms_hash({term}) = ANY(%s) GROUP BY 1, 2 LIMIT %s").format(
            term=term, where=where, nonempty=nonempty, within=within),
        [*expr_params, *where_params, *expr_params, *range_params, *expr_params, hashes, limit])


async def pending_windows(ns: int, now: datetime, recent: timedelta, first_window: timedelta) -> tuple[list[bytes], list]:
    """알릴 차례인 조합의 열쇠와 다시 볼 받은 시각 구간 — 최근 하루(끝 없음)와, 그보다 오래 미뤄 둔 조합은 처음 본 때부터 한 시간씩
    (겹치면 합침). 가장 오래된 처음 본 때부터 한 문장으로 훑으면 며칠 치라 시간 초과로 모두 알렸다(검토에서 재현)."""
    rows = await db.fetch_all("SELECT term_hash, first_seen FROM seen_terms WHERE ns = %s AND state = 'pending'", (ns,))
    if not rows:
        return [], []
    lo = now - recent
    ranges: list[list] = []
    for fs in sorted(r["first_seen"] for r in rows if r["first_seen"] - timedelta(minutes=1) < lo):
        a, b = fs - timedelta(minutes=1), min(fs + first_window, lo)
        if ranges and a <= ranges[-1][1]:
            ranges[-1][1] = max(ranges[-1][1], b)
        else:
            ranges.append([a, b])
    start = max(min(r["first_seen"] for r in rows) - timedelta(minutes=1), lo)
    return [bytes(r["term_hash"]) for r in rows], [(a, b) for a, b in ranges if a < b] + [(start, None)]


async def hosts_last_seen(f: EventFilter, limit: int) -> list[dict[str, Any]]:
    """조건에 맞는 로그의 PC 와 그 PC 에서 마지막으로 받은 때 — 무음은 그 PC 를 마지막으로 본 때로 판단한다(지금으로 판단하면 점검 중에만
    보인 값이 다른 PC 의 무음이 먼저 끝나는 순간 알림이 됐다, 검토에서 재현)."""
    where, params = where_clause(f)
    return await db.fetch_all(sql.SQL("SELECT host, max(received_at) AS at FROM events WHERE {} AND host IS NOT NULL"
                                      " GROUP BY host ORDER BY max(received_at) DESC LIMIT %s").format(where), [*params, limit])


async def pending_terms(ns: int, limit: int) -> list[dict[str, Any]]:
    return await db.fetch_all(
        "SELECT term_hash, term, first_seen, first_ts, first_event_id, first_host, prev_last_seen FROM seen_terms"
        " WHERE ns = %s AND state = 'pending' ORDER BY first_seen, term_hash LIMIT %s", (ns, limit))


async def settle_terms(ns: int, hashes: list[bytes], state: str) -> None:
    """알릴 차례(pending)였던 조합을 알리지 않고 state 로 — 알릴 때 다시 보니 지금 조건(예외)에 맞는 로그가 없을 때."""
    await db.fetch_all("UPDATE seen_terms SET state = %s WHERE ns = %s AND term_hash = ANY(%s) AND state = 'pending' RETURNING ns",
                       (state, ns, hashes))


async def settle_terms_except(ns: int, keep: list[bytes], state: str) -> None:
    """알릴 차례인 조합 중 keep 이 아닌 것을 알리지 않고 state 로 (몰려온 묶음을 다시 봐서 지금 조건에 맞는 로그가 없던 것)."""
    await db.fetch_all("UPDATE seen_terms SET state = %s WHERE ns = %s AND state = 'pending' AND NOT (term_hash = ANY(%s))"
                       " RETURNING ns", (state, ns, keep))


async def count_pending_terms(ns: int) -> int:
    return (await db.fetch_one("SELECT count(*) AS n FROM seen_terms WHERE ns = %s AND state = 'pending'", (ns,)))["n"]


async def purge_seen_terms(ns: int, cutoff: datetime) -> int:
    """history 넘게 안 보인 조합 — 다시 보면 새 값이니 둘 필요가 없다(알릴 차례인 것은 남김). 둔 수를 다시 센다."""
    rows = await db.fetch_all("DELETE FROM seen_terms WHERE ns = %s AND last_seen < %s AND state <> 'pending' RETURNING ns",
                              (ns, cutoff))
    await db.fetch_all("UPDATE new_terms_state SET terms_n = (SELECT count(*) FROM seen_terms WHERE ns = %s) WHERE id = %s RETURNING id",
                       (ns, ns))
    return len(rows)


async def purge_new_terms_states(cutoff: datetime, keep: list[tuple[str, list[str]]]) -> int:
    """지운·꺼 둔 규칙의 상태 — cutoff 뒤로 손대지 않았으면 본 값과 함께 지운다 (다시 켜면 처음부터 다시 배움).
    keep: 지금 켜진 규칙의 (열쇠, 볼 값) — 서버가 오래 멈췄다 뜬 직후(엔진이 아직 한 번도 돌지 않음)에 지우지 않게(검토에서 재현)."""
    return len(await db.fetch_all(
        "DELETE FROM new_terms_state WHERE updated_at < %s AND NOT EXISTS (SELECT 1 FROM unnest(%s::text[], %s::text[]) k(rule_key, fields)"
        " WHERE k.rule_key = new_terms_state.rule_key AND k.fields = array_to_string(new_terms_state.fields, chr(31))) RETURNING id",
        (cutoff, [k for k, _ in keep], [chr(31).join(f) for _, f in keep])))


# ---------------------------------------------------------------- 자동 해결·해소 통지 (B-35 2단계, alerts/engine.py)
# 사람이 다시 연 알림(처리 기록에 reopen)은 자동으로 해결하지 않는다 — 다시 열었는데 다음 주기에 엔진이 도로 닫았다(검토에서 재현).
# 같은 대상에 새 알림이 나면 그 알림부터 다시 자동 해결 대상이다.
_NOT_REOPENED = "NOT EXISTS (SELECT 1 FROM alert_notes n WHERE n.alert_id = {0}.id AND n.action = 'reopen')"


async def unresolved_alert_keys(rule: str, fired_before: datetime, limit: int) -> list[dict]:
    """자동 해결을 볼 대상: 해결 안 된(다시 열지 않은) 알림이 있고 마지막 알림이 fired_before 보다 앞선 것.
    상한을 넘으면 무작위로 — 오래된 것부터 고르면 계속되는 대상 200개가 늘 자리를 차지해 나머지는 영영 보지 못한다."""
    return await db.fetch_all(
        "SELECT group_key, max(fired_at) AS last_fired FROM alerts a WHERE rule = %s AND status <> 'resolved'"
        f" AND {_NOT_REOPENED.format('a')} GROUP BY group_key HAVING max(fired_at) < %s ORDER BY random() LIMIT %s",
        (rule, fired_before, limit))


async def returned_agents(rule: str, alive_since: datetime) -> list[dict]:
    """PC 수신 끊김 알림이 해결 안 된 PC 중 그 뒤로 다시 들어오고 있는 것 (끊겼을 때의 마지막 수신보다 새 수신이 있고,
    지금 끊김 판정 안). 다시 끊긴 PC 는 빼고 새 끊김 알림에 맡긴다."""
    return await db.fetch_all(
        "SELECT a.group_key AS host, max(g.last_seen) AS last_seen FROM alerts a JOIN agents g ON g.host = a.group_key"
        " WHERE a.rule = %s AND a.status <> 'resolved' AND g.last_seen > COALESCE(a.last_event_at, a.fired_at)"
        f" AND g.last_seen >= %s AND {_NOT_REOPENED.format('a')} GROUP BY a.group_key", (rule, alive_since))


async def returned_streams(rule: str) -> list[dict]:
    """채널 끊김 알림(해결 안 됨·다시 열지 않음) 중 그 (PC, 소스, 채널)이 알림 때의 마지막 수신보다 뒤에 다시 들어온 것."""
    return await db.fetch_all(
        "SELECT a.group_key, max(s.last_at) AS last_at FROM alerts a JOIN agent_streams s"
        " ON s.host = a.payload->'stream'->>'host' AND s.source = a.payload->'stream'->>'source'"
        " AND s.channel = a.payload->'stream'->>'channel' AND s.day >= (a.last_event_at AT TIME ZONE 'UTC')::date"
        f" WHERE a.rule = %s AND a.status <> 'resolved' AND {_NOT_REOPENED.format('a')} AND s.last_at > a.last_event_at"
        " GROUP BY a.group_key", (rule,))


async def list_assets() -> list[dict[str, Any]]:
    """수집 대상 목록 (B-55)."""
    return await db.fetch_all("SELECT host, name, grade, note, updated_at FROM assets ORDER BY host")


async def replace_assets(items: list[dict[str, str]]) -> None:
    """목록을 통째로 바꾼다 — 한 트랜잭션(바꾸는 사이 화면이 빈 목록을 보지 않게)."""
    async with db.pool().connection() as conn, conn.transaction():
        await conn.execute("DELETE FROM assets")
        if items:
            await conn.execute(
                "INSERT INTO assets (host, name, grade, note)"
                " SELECT * FROM unnest(%s::text[], %s::text[], %s::text[], %s::text[])",
                ([i["host"] for i in items], [i["name"] for i in items], [i["grade"] for i in items], [i["note"] for i in items]))


async def agent_hosts() -> list[dict[str, Any]]:
    """보낸 적이 있는 모든 PC 와 마지막 수신 — 수집 대상 대조용 (B-55)."""
    return await db.fetch_all("SELECT host, last_seen FROM agents")


async def agents_last_seen(hosts: list[str]) -> dict[str, datetime]:
    """PC 별 마지막 수신 (agents 에 없는 이름은 빠진다 — syslog 장비 등)."""
    rows = await db.fetch_all("SELECT host, last_seen FROM agents WHERE host = ANY(%s::text[])", (hosts,))
    return {r["host"]: r["last_seen"] for r in rows}


async def auto_resolve(rule: str, group_key: str, reason: str, notify: tuple[str, ...], at: datetime,
                       notify_since: datetime) -> tuple[list[int], int]:
    """이 규칙·대상의 해결 안 된(다시 열지 않은) 알림을 모두 '해결됨(자동)'으로 바꾸고 처리 기록(auto_resolve)을 남긴다.
    - 해결 시각은 at(엔진이 건수를 센 주기의 시각)과 지금 중 이른 쪽 — 센 뒤 해결하기 전에 들어온 이벤트가 '해결 뒤 재발'로
      잡히게(늦은 시각을 쓰면 그 이벤트는 재발로 세지 않아 재알림 간격에 묻혔다).
    - 아직 보내지 못한 알림은 건너뜀으로 바꾼다 — 끝난 문제를 뒤늦게 알리고 해소는 못 알리는 것보다 낫다. 해소 통지를 넣기
      '전에' 바꾼다: 그 사이 전송기가 잡은 행은 '보내는 중'으로 보여 해소 대상에 든다(순서가 반대면 해결 뒤 알림만 나갔다).
    - 해소 통지는 그 알림을 받은 곳(보냄·보내는 중) 중 notify(지금 규칙의 받는 곳)에, 가장 최근 알림에 한 줄씩.
      몇 달 전 알림을 받았다가 이제는 규칙에서 뺀(지운) 곳까지 보내지 않는다. 보낼 차례에 전송기가 다시 본다(dispatcher._stale).
    - 가장 최근 알림이 notify_since 보다 오래면 해소 통지 없이 해결만 한다 — 이 기능을 켜고 처음 돌 때 몇 달 묵은
      끊김 알림이 한꺼번에 '해소'로 쏟아지지 않게.
    돌려주는 값 = (해결한 알림 id, 넣은 해소 통지 수). 한 트랜잭션 — 사람이 같은 때 해결해도 한쪽만 바꾼다."""
    async with db.pool().connection() as conn, conn.transaction():
        cur = await conn.execute(
            "UPDATE alerts a SET status = 'resolved', resolved_by = 'system', resolved_at = LEAST(now(), %s),"
            f" auto_resolved = true, resolution = 'auto' WHERE rule = %s AND group_key = %s AND status <> 'resolved' AND {_NOT_REOPENED.format('a')}"
            " RETURNING id, fired_at", (at, rule, group_key))
        rows = await cur.fetchall()
        if not rows:
            return [], 0
        changed = sorted(r["id"] for r in rows)
        stale = max(r["fired_at"] for r in rows) < notify_since
        await conn.execute(
            "INSERT INTO alert_notes (alert_id, author, action, text, resolution)"
            " SELECT unnest(%s::bigint[]), 'system', 'auto_resolve', %s, 'auto'",
            (changed, reason + (" (오래된 알림이라 해소 통지는 보내지 않음)" if stale and notify else "")))
        await conn.execute(
            "UPDATE alert_deliveries SET status = 'skipped', last_error = '보내기 전에 조건이 풀려 자동으로 해결됨',"
            " updated_at = now() WHERE alert_id = ANY(%s) AND action = 'trigger' AND status IN ('pending', 'failed')"
            " AND claimed_at IS NULL", (changed,))
        queued = 0
        if notify and not stale:
            cur = await conn.execute(
                "INSERT INTO alert_deliveries (alert_id, notifier, action, status)"
                " SELECT %s, d.notifier, 'resolve', 'pending' FROM alert_deliveries d"
                " WHERE d.alert_id = ANY(%s) AND d.action = 'trigger' AND (d.status = 'sent' OR d.claimed_at IS NOT NULL)"
                " AND d.notifier = ANY(%s::text[]) GROUP BY d.notifier ON CONFLICT DO NOTHING",
                (changed[-1], changed, list(notify)))
            queued = cur.rowcount
    return changed, queued


# ---------------------------------------------------------------- 알림 전송 대기열 (ADR-045, alerts/dispatcher.py)
# 대기 = status pending·failed 이고 claimed_at 이 비었고 next_attempt_at 이 지남. 보내는 중 = claimed_at 이 있음.
# 시각은 앱이 넘긴다(now) — 시험이 시간을 정할 수 있게.

_DUE = "d.status IN ('pending', 'failed') AND d.claimed_at IS NULL AND d.next_attempt_at <= %s"


async def due_notifiers(now: datetime) -> list[str]:
    """보낼 차례인 행이 있는 받는 곳 (가장 오래 기다린 곳부터)."""
    rows = await db.fetch_all(f"SELECT d.notifier, min(d.next_attempt_at) AS due FROM alert_deliveries d WHERE {_DUE}"
                              " GROUP BY d.notifier ORDER BY due", (now,))
    return [r["notifier"] for r in rows]


async def escalation_candidates(since: datetime, builtin: list[str]) -> list[dict]:
    """에스컬레이션을 볼 알림 (B-43): since 이후 발생, 해결 안 됨, 무음·관찰 모드가 아니고 내장 알림(설정 변경·관리 작업·감시)도 아님.
    알림이 무음 중에 났으면 보내지 않았으므로 다시 알릴 것도 없다(점검 중 잡음)."""
    # reopened_at = 확인 시간 초과로 마지막에 다시 연 시각 (B-43 2단계) — 그 전에 기한이 된 미확인 단계는 그때 확인돼 있었다
    return await db.fetch_all(
        "SELECT id, rule, severity, group_key, fired_at, status,"
        " (SELECT max(n.at) FROM alert_notes n WHERE n.alert_id = alerts.id AND n.action = 'ack_timeout') AS reopened_at"
        " FROM alerts WHERE fired_at >= %s AND status <> 'resolved'"
        " AND silence_id IS NULL AND NOT coalesce((payload->>'observe')::boolean, false) AND NOT (rule = ANY(%s))"
        " ORDER BY id", (since, builtin))


async def ack_timeout_candidates(acked_before: datetime, acked_after: datetime, builtin: list[str]) -> list[dict]:
    """확인 시간 초과를 볼 알림 (B-43 2단계): 확인한 채 (acked_after, acked_before] 에 확인된 것 — 무음·관찰·내장 알림은 빼고
    (에스컬레이션과 같음). 아래 경계는 늦은 기한 상한 — 정책을 새로 켜거나 줄였을 때 몇 달 묵은 확인 알림이 한꺼번에 다시 열리지 않게.
    rounds = 지난 시간 초과 횟수(다음 회차 번호)."""
    return await db.fetch_all(
        "SELECT a.id, a.rule, a.severity, a.group_key, a.acked_at, a.acked_by,"
        " (SELECT count(*) FROM alert_notes n WHERE n.alert_id = a.id AND n.action = 'ack_timeout') AS rounds"
        " FROM alerts a WHERE a.status = 'acked' AND a.acked_at <= %s AND a.acked_at > %s AND a.silence_id IS NULL"
        " AND NOT coalesce((a.payload->>'observe')::boolean, false) AND NOT (a.rule = ANY(%s)) ORDER BY a.id",
        (acked_before, acked_after, builtin))


async def reopen_ack_timeout(alert_id: int, acked_before: datetime, notify: tuple[str, ...], action: str,
                             note: str) -> tuple[bool, list[str]]:
    """확인 시간 초과 (B-43 2단계): 아직 확인 상태이고 그 확인이 acked_before 보다 앞설 때만(그 사이 해결·다시 확인·다시 열기를 덮지 않게)
    처리 안 됨으로 되돌리고, 처리 기록(ack_timeout)과 받는 곳마다 대기열 한 줄을 한 트랜잭션에. (되돌렸나, 넣은 받는 곳)."""
    async with db.pool().connection() as conn, conn.transaction():
        cur = await conn.execute(
            "UPDATE alerts SET status = 'open', acked_by = NULL, acked_at = NULL"
            " WHERE id = %s AND status = 'acked' AND acked_at <= %s RETURNING id", (alert_id, acked_before))
        if await cur.fetchone() is None:
            return False, []
        cur = await conn.execute(
            "INSERT INTO alert_deliveries (alert_id, notifier, status, action) SELECT %s, unnest(%s::text[]), 'pending', %s"
            " ON CONFLICT DO NOTHING RETURNING notifier", (alert_id, list(dict.fromkeys(notify)), action))
        added = sorted(r["notifier"] for r in await cur.fetchall())
        await conn.execute("INSERT INTO alert_notes (alert_id, author, action, text) VALUES (%s, 'system', 'ack_timeout', %s)",
                           (alert_id, f"{note}{' → ' + ', '.join(added) + ' 에 다시 알림' if added else ''}"))
    return True, added


async def queue_escalation(alert_id: int, notify: tuple[str, ...], action: str, note: str) -> list[str]:
    """에스컬레이션 한 단계 (B-43): 받는 곳마다 대기열에 한 줄(같은 단계는 기본 키로 한 번만)과 처리 기록 한 줄. 새로 넣은 받는 곳."""
    async with db.pool().connection() as conn, conn.transaction():
        cur = await conn.execute(
            "INSERT INTO alert_deliveries (alert_id, notifier, status, action) SELECT %s, unnest(%s::text[]), 'pending', %s"
            " ON CONFLICT DO NOTHING RETURNING notifier", (alert_id, list(notify), action))
        added = sorted(r["notifier"] for r in await cur.fetchall())
        if added:
            await conn.execute("INSERT INTO alert_notes (alert_id, author, action, text) VALUES (%s, 'system', 'escalate', %s)",
                               (alert_id, f"{note} → {', '.join(added)} 에 다시 알림"))
    return added


_CLAIM_ORDER = (
    # 덜 실패한 것부터 — 받는 곳이 계속 거절하는 알림 하나가 매번 먼저 잡혀 다른 알림의 차례를 막지 않게
    " ORDER BY d.attempts, CASE a.severity WHEN 'critical' THEN 4 WHEN 'error' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END DESC,"
    # 같은 알림이면 알림(trigger)을 해소(resolve)보다 먼저
    " d.next_attempt_at, d.alert_id, d.action DESC")
_CLAIM_RETURNING = (
    " RETURNING d.alert_id, d.notifier, d.action, d.attempts, d.claimed_at, d.queued_at, d.split_key, a.rule, a.severity, a.payload,"
    " a.status AS alert_status, a.resolved_at, a.auto_resolved,"
    # 해소 통지만 (B-35 2단계, dispatcher._stale): 같은 대상에 더 새 알림이 있나(있으면 지난 해소가 새 사고를 닫는다 — 같은
    # dedup_key), 이 곳으로 이번 문제의 알림이 실제로 전해졌나(같이 자동 해결된 알림들 = 같은 resolved_at), 문제의 시작
    " CASE WHEN d.action = 'resolve' THEN EXISTS (SELECT 1 FROM alerts n WHERE n.rule = a.rule"
    "   AND n.group_key = a.group_key AND n.id > a.id) END AS newer,"
    " CASE WHEN d.action = 'resolve' THEN EXISTS (SELECT 1 FROM alert_deliveries t JOIN alerts b ON b.id = t.alert_id"
    "   WHERE t.notifier = d.notifier AND t.action = 'trigger' AND t.status = 'sent' AND b.rule = a.rule"
    "   AND b.group_key = a.group_key AND b.auto_resolved AND b.resolved_at = a.resolved_at) END AS delivered,"
    " CASE WHEN d.action = 'resolve' THEN (SELECT min(b.fired_at) FROM alerts b WHERE b.rule = a.rule"
    "   AND b.group_key = a.group_key AND b.auto_resolved AND b.resolved_at = a.resolved_at) END AS started_at")


async def claim_delivery(notifier: str, now: datetime) -> dict[str, Any] | None:
    """한 행을 잡는다 — 덜 실패한 것·심각한 것·오래 기다린 것부터. 다른 쪽이 잡고 있는 행은 건너뛴다(SKIP LOCKED)."""
    return await db.fetch_one(
        f"WITH pick AS (SELECT d.alert_id, d.notifier, d.action FROM alert_deliveries d JOIN alerts a ON a.id = d.alert_id"
        f" WHERE d.notifier = %s AND {_DUE}{_CLAIM_ORDER} LIMIT 1 FOR UPDATE OF d SKIP LOCKED)"
        " UPDATE alert_deliveries d SET claimed_at = clock_timestamp() FROM pick, alerts a"
        " WHERE d.alert_id = pick.alert_id AND d.notifier = pick.notifier AND d.action = pick.action AND a.id = d.alert_id"
        + _CLAIM_RETURNING, (notifier, now))


async def claim_group(notifier: str, now: datetime, limit: int, solo_rules: Sequence[str] = ()) -> list[dict[str, Any]]:
    """묶음 전송 (B-41): 차례인 한 행(claim_delivery 와 같은 순서)과 같은 규칙·종류(action)의 다른 대기 행을 함께 잡는다.
    함께 잡는 행 = 차례가 됐거나, 아직 한 번도 보내지 않은 pending(모으는 중·간격을 기다리는 중). 재시도를 기다리는 failed 는
    제 차례에만 — 실패 간격을 건너뛰지 않게. 첫 행이 늘 들어가도록 따로 더한다(상한에 밀리지 않게).
    solo_rules(내장 알림)는 묶지 않는다 — 알림마다 내용(무엇이 바뀌었나)이 본문이다(검토에서 재현: 묶으면 변경 줄이 빠졌다)."""
    rows = await db.fetch_all(
        "WITH first AS (SELECT d.alert_id, d.notifier, d.action, d.split_key, a.rule FROM alert_deliveries d JOIN alerts a ON a.id = d.alert_id"
        f" WHERE d.notifier = %s AND {_DUE}{_CLAIM_ORDER} LIMIT 1 FOR UPDATE OF d SKIP LOCKED),"
        " mates AS (SELECT d.alert_id, d.notifier, d.action FROM first f JOIN alert_deliveries d"
        "   ON d.notifier = f.notifier AND d.action = f.action JOIN alerts a ON a.id = d.alert_id AND a.rule = f.rule"
        "   WHERE d.status IN ('pending', 'failed') AND d.claimed_at IS NULL"
        "   AND (d.next_attempt_at <= %s OR (d.status = 'pending' AND d.attempts = 0)) AND NOT (f.rule = ANY(%s::text[]))"
        # 거절된 묶음을 나눈 반쪽(split_key)은 같은 반쪽끼리만 다시 묶는다 — 새 알림은 새 알림끼리
        "   AND d.split_key IS NOT DISTINCT FROM f.split_key"
        "   ORDER BY d.alert_id LIMIT %s FOR UPDATE OF d SKIP LOCKED),"
        " pick AS (SELECT alert_id, notifier, action FROM first UNION SELECT alert_id, notifier, action FROM mates)"
        " UPDATE alert_deliveries d SET claimed_at = clock_timestamp() FROM pick, alerts a"
        " WHERE d.alert_id = pick.alert_id AND d.notifier = pick.notifier AND d.action = pick.action AND a.id = d.alert_id"
        + _CLAIM_RETURNING, (notifier, now, now, list(solo_rules), max(limit - 1, 1)))
    return sorted(rows, key=lambda r: r["alert_id"])


async def split_deliveries(jobs: list[dict[str, Any]], error: str) -> int:
    """묶음을 받는 쪽이 알림 하나의 내용 때문에 거절했을 때 (B-41 검토 보완): 행들을 반으로 나눠 다시 보낼 차례로 — 시도로 세지 않고
    지금 바로, 반쪽마다 split_key(그 반쪽 첫 알림 번호)로 그 반쪽끼리만 다시 묶인다. 또 거절되면 또 반으로 — 나쁜 알림 하나에 약 2·log2(n)통,
    혼자 남은 알림만 시도를 쓴다. 잡은 그대로인 행만 (finish_delivery 와 같은 조건)."""
    rows = sorted(jobs, key=lambda j: j["alert_id"])
    half = len(rows) // 2
    keys = [rows[0]["alert_id"] if i < half else rows[half]["alert_id"] for i in range(len(rows))]
    done = await db.fetch_all(
        "UPDATE alert_deliveries d SET split_key = j.k, claimed_at = NULL, next_attempt_at = now(), last_error = %s, updated_at = now()"
        " FROM unnest(%s::bigint[], %s::text[], %s::text[], %s::timestamptz[], %s::bigint[]) AS j(alert_id, notifier, action, claimed_at, k)"
        " WHERE d.alert_id = j.alert_id AND d.notifier = j.notifier AND d.action = j.action AND d.claimed_at = j.claimed_at"
        " RETURNING d.alert_id",
        (_printable(error, 1000), [j["alert_id"] for j in rows], [j["notifier"] for j in rows],
         [j.get("action", "trigger") for j in rows], [j["claimed_at"] for j in rows], keys))
    return len(done)


async def last_group_sent(notifier: str, rule: str, action: str, since: datetime) -> datetime | None:
    """이 받는 곳에 같은 규칙·종류로 since 뒤 마지막으로 보낸 시각 (묶음 간격, B-41)."""
    row = await db.fetch_one(
        "SELECT max(d.sent_at) AS at FROM alert_deliveries d JOIN alerts a ON a.id = d.alert_id"
        " WHERE d.notifier = %s AND d.status = 'sent' AND d.sent_at >= %s AND d.action = %s AND a.rule = %s",
        (notifier, since, action, rule))
    return row["at"] if row else None


async def hold_deliveries(jobs: list[dict[str, Any]], until: datetime) -> None:
    """잡은 행을 시도로 세지 않고 until 까지 미룬다 — 같은 규칙 알림을 모으는 중·묶음 간격 안 (B-41)."""
    await db.fetch_all(
        "UPDATE alert_deliveries d SET claimed_at = NULL, next_attempt_at = %s, updated_at = now()"
        " FROM unnest(%s::bigint[], %s::text[], %s::text[], %s::timestamptz[]) AS j(alert_id, notifier, action, claimed_at)"
        " WHERE d.alert_id = j.alert_id AND d.notifier = j.notifier AND d.action = j.action AND d.claimed_at = j.claimed_at"
        " RETURNING d.alert_id",
        (until, [j["alert_id"] for j in jobs], [j["notifier"] for j in jobs], [j.get("action", "trigger") for j in jobs],
         [j["claimed_at"] for j in jobs]))


async def finish_delivery(job: dict[str, Any], status: str, error: str | None,
                          next_attempt_at: datetime | None = None, tried: int = 1, batch_size: int | None = None) -> bool:
    """잡은 행의 결과. claimed_at 이 그대로일 때만 바꾼다 — 잡은 뒤 풀려 다른 쪽이 다시 잡았으면 늦게 온 결과는 버린다.
    batch_size = 그 통에 함께 간 알림 수 (B-41, 보냈을 때만)."""
    row = await db.fetch_one(
        "UPDATE alert_deliveries SET status = %s, last_error = %s, attempts = attempts + %s,"
        " next_attempt_at = COALESCE(%s, next_attempt_at), sent_at = CASE WHEN %s = 'sent' THEN now() ELSE sent_at END,"
        " batch_size = COALESCE(%s, batch_size),"
        " claimed_at = NULL, updated_at = now() WHERE alert_id = %s AND notifier = %s AND action = %s AND claimed_at = %s"
        " RETURNING alert_id",
        # 오류 문구는 받는 쪽 응답에서 온다 — NUL 하나로 결과를 못 써 같은 행을 끝없이 다시 잡지 않게
        (status, _printable(error, 1000) if error else None, tried, next_attempt_at, status, batch_size, job["alert_id"],
         job["notifier"], job.get("action", "trigger"), job["claimed_at"]))
    if row is None:
        log.warning("알림 #%s → %s: 이미 풀린 행의 결과라 버립니다", job["alert_id"], job["notifier"])
    return row is not None


async def finish_deliveries(jobs: list[dict[str, Any]], status: str, error: str | None,
                            next_attempt_at: datetime | None = None, tried: int = 1, batch_size: int | None = None) -> int:
    """묶어 보낸 행들의 결과를 한 문장으로 (B-41, finish_delivery 와 같은 조건 — claimed_at 이 그대로인 것만). 바꾼 행 수."""
    if not jobs:
        return 0
    rows = await db.fetch_all(
        "UPDATE alert_deliveries d SET status = %s, last_error = %s, attempts = d.attempts + %s,"
        " next_attempt_at = COALESCE(%s, d.next_attempt_at), sent_at = CASE WHEN %s = 'sent' THEN now() ELSE d.sent_at END,"
        " batch_size = COALESCE(%s, d.batch_size), claimed_at = NULL, updated_at = now()"
        " FROM unnest(%s::bigint[], %s::text[], %s::text[], %s::timestamptz[]) AS j(alert_id, notifier, action, claimed_at)"
        " WHERE d.alert_id = j.alert_id AND d.notifier = j.notifier AND d.action = j.action AND d.claimed_at = j.claimed_at"
        " RETURNING d.alert_id",
        (status, _printable(error, 1000) if error else None, tried, next_attempt_at, status, batch_size,
         [j["alert_id"] for j in jobs], [j["notifier"] for j in jobs], [j.get("action", "trigger") for j in jobs],
         [j["claimed_at"] for j in jobs]))
    if len(rows) < len(jobs):
        log.warning("알림 %d건 → %s: 이미 풀린 행의 결과라 버립니다", len(jobs) - len(rows), jobs[0]["notifier"])
    return len(rows)


async def fail_due_deliveries(notifier: str, error: str, now: datetime, backoff_sec: list[int], max_attempts: int) -> int:
    """받는 곳을 만들 수 없을 때(지워짐·설정 오류) 그 곳의 대기 행을 한 번에 실패로 — 행마다 자기 재시도 간격으로, 시도로 센다."""
    async with db.pool().connection() as conn:
        cur = await conn.execute(
            "UPDATE alert_deliveries d SET attempts = d.attempts + 1,"
            " status = CASE WHEN d.attempts + 1 >= %s THEN 'gave_up' ELSE 'failed' END,"
            " next_attempt_at = %s + make_interval(secs => (%s::int[])[LEAST(d.attempts + 1, cardinality(%s::int[]))]),"
            f" last_error = %s, updated_at = now() WHERE d.notifier = %s AND {_DUE}",
            (max_attempts, now, backoff_sec, backoff_sec, _printable(error, 1000), notifier, now))
        return cur.rowcount


async def release_delivery_claims(now: datetime, error: str, max_attempts: int,
                                  claimed_before: datetime | None = None) -> int:
    """멈춘 서버(또는 죽은 줄)가 보내던 행을 풀어 다시 보낼 차례로 (한 번 시도한 것으로 센다 — 서버를 죽이는 알림이
    끝없이 돌지 않게). claimed_before 면 그보다 오래 잡힌 것만."""
    async with db.pool().connection() as conn:
        cur = await conn.execute(
            "UPDATE alert_deliveries SET attempts = attempts + 1,"
            " status = CASE WHEN attempts + 1 >= %s THEN 'gave_up' ELSE 'failed' END,"
            " next_attempt_at = %s, last_error = %s, claimed_at = NULL, updated_at = now()"
            " WHERE claimed_at IS NOT NULL AND status IN ('pending', 'failed')"
            " AND (%s::timestamptz IS NULL OR claimed_at < %s)", (max_attempts, now, error, claimed_before, claimed_before))
        return cur.rowcount


async def unclaim_delivery(job: dict[str, Any]) -> None:
    """잡은 행을 시도 없이 되돌린다 (보내기 전·결과를 쓰다 실패했을 때)."""
    await db.fetch_one("UPDATE alert_deliveries SET claimed_at = NULL WHERE alert_id = %s AND notifier = %s AND action = %s"
                       " AND claimed_at = %s RETURNING alert_id",
                       (job["alert_id"], job["notifier"], job.get("action", "trigger"), job["claimed_at"]))


async def defer_due_deliveries(notifier: str, error: str, now: datetime, until: datetime) -> int:
    """받는 곳 자체가 안 될 때 그 곳의 다른 대기 행은 시도로 세지 않고 미루기만 한다 (방금 실패한 행과 같은 때로)."""
    async with db.pool().connection() as conn:
        cur = await conn.execute(
            f"UPDATE alert_deliveries d SET next_attempt_at = %s, last_error = %s, updated_at = now()"
            f" WHERE d.notifier = %s AND {_DUE}", (until, _printable(error, 1000), notifier, now))
        return cur.rowcount


async def expire_stale_deliveries(fired_before: datetime, error: str) -> int:
    async with db.pool().connection() as conn:
        cur = await conn.execute(
            "UPDATE alert_deliveries d SET status = 'gave_up', last_error = %s, updated_at = now() FROM alerts a"
            # 해소 통지·에스컬레이션(B-43)은 넣은 시각으로 — 이틀 끊겼던 PC 의 해소 통지나 '하루 미해결' 단계가 넣자마자 버려지지
            # 않게(검토에서 재현: after 1d 단계가 '하루가 지나 보내지 않았습니다'로 끝남)
            " WHERE a.id = d.alert_id AND d.status IN ('pending', 'failed') AND d.claimed_at IS NULL"
            " AND (CASE WHEN d.action = 'resolve' OR d.action LIKE 'escalate:%%' OR d.action LIKE 'acktimeout:%%'"
            " THEN d.queued_at ELSE a.fired_at END) < %s",
            (error, fired_before))
        return cur.rowcount


async def retry_target_now(notifier: str, now: datetime) -> int:
    """테스트 발송이 성공하면 그 곳의 실패분을 바로 보낼 차례로."""
    async with db.pool().connection() as conn:
        cur = await conn.execute(
            "UPDATE alert_deliveries SET next_attempt_at = %s WHERE notifier = %s AND status = 'failed'"
            " AND claimed_at IS NULL AND next_attempt_at > %s", (now, notifier, now))
        return cur.rowcount


async def delivery_queue(now: datetime) -> list[dict[str, Any]]:
    """받는 곳마다: 보낼 차례(due)·가장 오래 기다린 것·보내는 중·대기 전체·다음 시도."""
    return await db.fetch_all(
        "SELECT notifier,"
        " count(*) FILTER (WHERE claimed_at IS NULL AND next_attempt_at <= %s) AS due,"
        " min(next_attempt_at) FILTER (WHERE claimed_at IS NULL AND next_attempt_at <= %s) AS oldest_due_at,"
        " count(*) FILTER (WHERE claimed_at IS NOT NULL) AS sending, count(*) AS queued,"
        " min(next_attempt_at) FILTER (WHERE claimed_at IS NULL AND next_attempt_at > %s) AS next_at"
        " FROM alert_deliveries WHERE status IN ('pending', 'failed') GROUP BY notifier ORDER BY notifier",
        (now, now, now))


# 받는 곳의 시험 전송 기록 (B-34): 화면의 '테스트 발송'·환경설정의 연동 시험·Oracle SQL 시험 실행·매주 정기 시험 — detail.ok 가 결과.
# Oracle 의 '연결 시험'(settings.channel.test, type oracle)은 접속만 보고 알림 SQL 을 실행하지 않아 세지 않는다(검토)
TARGET_TEST_ACTIONS = ("alerts.test", "alerts.test.scheduled", "settings.channel.test", "settings.oracle.dry_run")


async def latest_target_tests(names: list[str], since: datetime) -> dict[str, dict[str, Any]]:
    """받는 곳마다 since 뒤의 마지막 시험 전송 {at, ok, error, scheduled}."""
    if not names:
        return {}
    rows = await db.fetch_all(
        "SELECT DISTINCT ON (target) target, at, action, detail FROM audit_log"
        " WHERE action = ANY(%s) AND target = ANY(%s::text[]) AND at >= %s"
        " AND NOT (action = 'settings.channel.test' AND detail->>'type' = 'oracle') ORDER BY target, at DESC",
        (list(TARGET_TEST_ACTIONS), names, since))
    return {r["target"]: {"at": r["at"], "ok": bool((r["detail"] or {}).get("ok")),
                          "error": (r["detail"] or {}).get("error"), "scheduled": r["action"] == "alerts.test.scheduled"}
            for r in rows}


async def count_gave_up(since: datetime) -> int:
    row = await db.fetch_one("SELECT count(*) AS n FROM alert_deliveries WHERE status = 'gave_up' AND updated_at >= %s",
                             (since,))
    return row["n"]


_ALERT_COLUMNS = (
    "a.id, a.fired_at, a.rule, a.severity, a.group_key, a.terms_host, a.kind, a.event_count, a.first_event_at, a.last_event_at,"
    " a.status, a.acked_by, a.acked_at, a.resolved_by, a.resolved_at, a.auto_resolved, a.silence_id, a.resolution,"
    " a.entity_hosts, a.entity_accounts, a.entity_ips,"   # 알림의 개체 (B-67)
    " coalesce((a.payload->>'observe')::boolean, false) AS observed,"   # 관찰 모드 규칙의 알림 (B-52)
    " (SELECT count(*) FROM alert_notes n WHERE n.alert_id = a.id AND n.action = 'note') AS note_count,"
    " (SELECT COALESCE(json_agg(json_build_object('notifier', d.notifier, 'action', d.action, 'status', d.status,"
    "        'attempts', d.attempts, 'last_error', d.last_error, 'sent_at', d.sent_at,"
    "        'claimed_at', d.claimed_at, 'next_attempt_at', d.next_attempt_at, 'batch_size', d.batch_size)"
    "        ORDER BY d.notifier, d.action DESC), '[]')"
    "    FROM alert_deliveries d WHERE d.alert_id = a.id) AS deliveries"
)

# 처리 상태 필터: unresolved = 처리 안 됨 + 확인함 (아직 해결 안 된 것 전부)
ALERT_STATUS_FILTERS = {
    "open": "a.status = 'open'",
    "acked": "a.status = 'acked'",
    "resolved": "a.status = 'resolved'",
    "unresolved": "a.status <> 'resolved'",
}


# 알림의 '대상'은 (규칙, 대상 이름, 이 값) — 처음 보는 값(B-47)은 대상 이름이 값 조합이라 PC 가 따로 있다(terms_host, 마이그레이션 040).
# 다른 알림은 ''. 조회 범위·묶어 보기·'함께 해결'·같은 대상 수는 이 셋으로 본다 — 둘만 보면 범위 밖 PC 의 같은 값 조합 알림이
# 목록·함께 해결에 섞였고(검토에서 재현), 묶어 보기만 둘이면 '모두 확인'이 다른 PC 의 알림을 남겼다
ALERT_HOST = "COALESCE(a.terms_host, '')"


async def list_alerts(since: datetime, limit: int, rule: str | None = None, severity: str | None = None,
                      group_key: str | None = None, status: str | None = None,
                      pairs: list[tuple[str, str, str]] | None = None) -> list[dict]:
    """pairs: 조회 범위가 있는 사용자에게 보이는 (규칙, 대상, 처음 보는 값의 PC) 목록. LIMIT 전에 걸러야 오래된 내 알림이 잘리지 않는다."""
    if pairs is not None and not pairs:
        return []
    clauses, params = ["a.fired_at >= %s"], [since]
    for column, value in (("rule", rule), ("severity", severity), ("group_key", group_key)):
        if value:
            clauses.append(f"a.{column} = %s")
            params.append(value)
    if status:
        clauses.append(ALERT_STATUS_FILTERS[status])
    if pairs is not None:
        clauses.append(_PAIRS_CLAUSE)
        params += _pairs_params(pairs)
    return await db.fetch_all(
        # 같은 평가 주기의 알림은 발생 시각이 같다 → id 로 순서를 고정 (새로고침 사이에 행이 뒤바뀌지 않게)
        f"SELECT {_ALERT_COLUMNS} FROM alerts a WHERE {' AND '.join(clauses)} ORDER BY a.fired_at DESC, a.id DESC LIMIT %s",
        [*params, limit],
    )


_PAIRS_CLAUSE = f"(a.rule, a.group_key, {ALERT_HOST}) IN (SELECT * FROM unnest(%s::text[], %s::text[], %s::text[]))"


def _pairs_params(pairs: list[tuple[str, str, str]]) -> list[list[str]]:
    return [[p[0] for p in pairs], [p[1] for p in pairs], [p[2] for p in pairs]]


async def alert_entity_row(alert_id: int) -> dict | None:
    """관련 알림(B-67)의 기준: 범위 판단(규칙·대상·PC)·발생 시각·개체."""
    return await db.fetch_one("SELECT id, rule, group_key, terms_host, kind, fired_at, entity_hosts, entity_accounts, entity_ips"
                              " FROM alerts WHERE id = %s", (alert_id,))


async def related_alerts(base: dict, start: datetime, end: datetime, limit: int,
                         pairs: list[tuple[str, str, str]] | None = None) -> list[dict]:
    """관련 알림 (B-67): start~end 에 발생했고 base 와 PC·계정·IP 가 하나라도 겹치는 다른 알림. shared_* = 겹친 값.
    base 의 개체는 부르는 쪽이 잇는 데 쓸 것만 남겨 넘긴다(조회 범위 밖 PC·기본 계정 뺌). pairs 는 목록과 같은 조회 범위 — LIMIT 전에 거른다.
    상한(limit)은 강하게 이어진 것부터 채운다 — 계정·IP 가 겹친 것, 겹친 값이 많은 것, 시각이 가까운 것. 발생 순서로 채우면 도메인 컨트롤러처럼
    여러 사람의 알림(계정 잠금 등)이 모이는 PC 로만 이어진 앞 시각 알림들이 자리를 차지해 5분 뒤 같은 계정의 감사 로그 삭제가 빠졌다(검토에서 재현).
    고른 순서(강한 것부터)로 돌려준다 — 상한으로 자른 뒤 발생 순서로 보이는 것은 부르는 쪽이(발생 순서로 돌려주면 자를 때 가장 늦은,
    즉 가까운 뒤 시각의 강한 연결이 빠졌다)."""
    if pairs is not None and not pairs:
        return []
    values = [base["entity_hosts"], base["entity_accounts"], base["entity_ips"]]
    if not any(values):
        return []
    clauses = ["a.fired_at BETWEEN %s AND %s", "a.id <> %s",
               "(a.entity_hosts && %s::text[] OR a.entity_accounts && %s::text[] OR a.entity_ips && %s::text[])"]
    params: list[Any] = [start, end, base["id"], *values]
    if pairs is not None:
        clauses.append(_PAIRS_CLAUSE)
        params += _pairs_params(pairs)
    shared = ", ".join(f"ARRAY(SELECT x FROM unnest(a.{c}) x WHERE x = ANY(%s::text[]) ORDER BY x) AS shared_{k}"
                       for k, c in ENTITY_COLUMNS.items())
    # 고르기는 id·겹친 값만으로(전송 상태 등 _ALERT_COLUMNS 의 하위 쿼리를 후보 전부에 돌리지 않게), 칸은 고른 것에만
    return await db.fetch_all(
        f"WITH cand AS (SELECT a.id, a.fired_at, {shared} FROM alerts a WHERE {' AND '.join(clauses)}),"
        " ranked AS (SELECT c.*, row_number() OVER (ORDER BY (cardinality(c.shared_account) + cardinality(c.shared_ip) > 0) DESC,"
        "  cardinality(c.shared_host) + cardinality(c.shared_account) + cardinality(c.shared_ip) DESC,"
        "  abs(EXTRACT(EPOCH FROM c.fired_at - %s)), c.id) AS rk FROM cand c)"
        f" SELECT {_ALERT_COLUMNS}, p.shared_host, p.shared_account, p.shared_ip FROM ranked p JOIN alerts a ON a.id = p.id"
        " WHERE p.rk <= %s ORDER BY p.rk",
        [*values, *params, base["fired_at"], limit])


async def correlation_sources(since: datetime, until: datetime, limit: int) -> list[dict]:
    """상관 알림 (B-67 2단계, ADR-065)의 재료: (since, until] 에 발생한 건수·처음 보는 값 규칙의 알림과 그 개체·태그(알릴 때의 태그).
    관찰 모드(시험 중인 규칙)·무음 중 알림(점검 잡음)은 빼고, 끊김·내장·상관 알림은 전술이 없어 뺀다. MITRE 태그가 없는 알림(운영 규칙)도
    여기서 뺀다 — 상한(limit)을 운영 잡음이 채우지 않게. 넘치면 **최근 것**을 남긴다(오래된 것을 남기면 지금 진행 중인 흐름을 못 봤다,
    검토에서 재현). 돌려줄 때는 발생 순."""
    rows = await db.fetch_all(
        "SELECT a.id, a.rule, a.severity, a.fired_at, a.group_key, a.terms_host, a.payload->'tags' AS tags,"
        " a.entity_hosts, a.entity_accounts, a.entity_ips FROM alerts a"
        " WHERE a.fired_at > %s AND a.fired_at <= %s AND a.silence_id IS NULL AND a.payload->>'kind' IN ('count', 'new_terms')"
        " AND NOT coalesce((a.payload->>'observe')::boolean, false)"
        " AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(a.payload->'tags') = 'array'"
        "   THEN a.payload->'tags' ELSE '[]'::jsonb END) t WHERE t ~* '^\\s*mitre\\s')"
        " ORDER BY a.fired_at DESC, a.id DESC LIMIT %s", (since, until, limit))
    return rows[::-1]


async def recent_correlations(rule: str, since: datetime) -> list[dict]:
    """이 상관 규칙이 since 뒤에 낸 알림의 대상·개체·묶은 알림 번호·PC 마다 단계(host_steps)·해결 시각·무음 끝 — 재알림 간격·같은 흐름을 다른 개체로
    또 울리지 않게(해결했거나 무음이 끝난 것은 그 뒤 새 단계가 더해지면 같은 대상을 막지 않는다).
    번호는 correlation.ids(묶은 알림 전부). 보이는 목록(correlation.alerts, 30개까지)으로 보면 31번째부터의 알림이 '새것'이 되어
    다음 주기에 같은 흐름을 계정·IP 로 또 알렸다(검토에서 재현)."""
    def arr(name: str, cast: str = "") -> str:
        return (f"COALESCE((SELECT array_agg(x{cast}) FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(a.payload->'correlation'->'{name}')"
                f" = 'array' THEN a.payload->'correlation'->'{name}' ELSE '[]' END) x"
                + (" WHERE x ~ '^[0-9]+$'" if cast else "") + "), '{}')")
    rows = await db.fetch_all(
        f"SELECT a.id, a.fired_at, CASE WHEN a.status = 'resolved' THEN a.resolved_at END AS resolved_at,"
        " (SELECT s.ends_at FROM alert_silences s WHERE s.id = a.silence_id) AS silenced_until,"
        f" a.group_key, {arr('ids', '::bigint')} AS ids, a.payload->'correlation'->'entity'->>'kind' AS entity_kind,"
        " a.payload->'correlation'->'entity'->>'value' AS entity_value, a.payload->'correlation'->'host_steps' AS host_steps"
        " FROM alerts a WHERE a.rule = %s AND a.fired_at >= %s", (rule, since))
    for row in rows:
        kind, value = row.pop("entity_kind"), row.pop("entity_value")
        row["entity"] = (kind, value) if kind and value else None
    return rows


async def entity_alerts(kind: str, value: str, since: datetime, limit: int,
                        pairs: list[tuple[str, str, str]] | None = None) -> list[dict]:
    """개체 페이지 (B-67): 그 PC·계정(열쇠)·IP 가 걸린 기간 안 알림, 최근 것부터."""
    if pairs is not None and not pairs:
        return []
    clauses = [f"a.{ENTITY_COLUMNS[kind]} @> ARRAY[%s]::text[]", "a.fired_at >= %s"]
    params: list[Any] = [value, since]
    if pairs is not None:
        clauses.append(_PAIRS_CLAUSE)
        params += _pairs_params(pairs)
    return await db.fetch_all(
        f"SELECT {_ALERT_COLUMNS} FROM alerts a WHERE {' AND '.join(clauses)} ORDER BY a.fired_at DESC, a.id DESC LIMIT %s",
        [*params, limit])


async def agent_row(host: str, since: datetime, scopes=None) -> dict | None:
    """개체 페이지의 PC 정보 (B-67). 조회 범위가 있으면 수집 PC 목록(agents)과 같은 판단 — since 뒤 범위 안 로그가 있었거나 PC 로만 정한
    범위에 이름이 맞을 때만. 분류로만 정한 범위는 모든 PC 이름에 맞아(allows_host) 이름만 넣어 보면 병원 전체 PC 의 수신 상태를 알 수 있었다(검토에서 재현)."""
    cond, params = sql.SQL("TRUE"), []
    if scopes is not None:
        event_scope, scope_params = scope_clause(scopes)
        conds = [sql.SQL("EXISTS (SELECT 1 FROM events WHERE host = a.host AND ts >= %s AND {})").format(event_scope)]
        params = [since, *scope_params]
        host_only = [s for s in scopes if s.hosts and not s.categories]
        if host_only:
            host_sql, host_params = scope_clause(host_only, host_column=("a", "host"), category_column=None)
            conds.append(host_sql)
            params += host_params
        cond = sql.SQL("({})").format(sql.SQL(" OR ").join(conds))
    query = sql.SQL("SELECT a.host, a.first_seen, a.last_seen, a.last_ip, EXTRACT(EPOCH FROM now() - a.last_seen)::bigint AS silent_sec"
                    " FROM agents a WHERE a.host = %s AND {}").format(cond)
    return await db.fetch_one(query, [host, *params])


async def get_alert(alert_id: int) -> dict | None:
    """상세: 목록 칸 + payload + 처리 기록(notes) + 무음 정보 + 같은 규칙·대상의 해결 안 된 다른 알림 수."""
    row = await db.fetch_one(f"SELECT {_ALERT_COLUMNS}, a.payload FROM alerts a WHERE a.id = %s", (alert_id,))
    if row is None:
        return None
    row["notes"] = (await alert_notes_for([alert_id])).get(alert_id, [])
    row["silence"] = await get_silence(row["silence_id"]) if row["silence_id"] else None
    host = row["terms_host"] or ""
    related = await db.fetch_one(
        f"SELECT count(*) AS n FROM alerts a WHERE a.rule = %s AND a.group_key = %s AND {ALERT_HOST} = %s"
        " AND a.status <> 'resolved' AND a.id <> %s",
        (row["rule"], row["group_key"], host, alert_id),
    )
    row["related_unresolved"] = related["n"]
    later = await db.fetch_one(f"SELECT 1 AS x FROM alerts a WHERE a.rule = %s AND a.group_key = %s AND {ALERT_HOST} = %s"
                               " AND a.fired_at > %s LIMIT 1", (row["rule"], row["group_key"], host, row["fired_at"]))
    row["is_latest"] = later is None   # 같은 규칙·대상의 가장 최근 알림 (뒤 이벤트 수를 이 알림에 보일지, B-35)
    return row


async def alert_refs(ids: list[int]) -> list[dict]:
    """처리 권한 확인용 최소 정보."""
    return await db.fetch_all("SELECT id, rule, group_key, status, terms_host, kind FROM alerts WHERE id = ANY(%s)", (ids,))


async def alert_notes_for(ids: list[int]) -> dict[int, list[dict]]:
    rows = await db.fetch_all(
        "SELECT id, alert_id, at, author, action, text, resolution FROM alert_notes WHERE alert_id = ANY(%s) ORDER BY at, id",
        (ids,)
    )
    out: dict[int, list[dict]] = {}
    for r in rows:
        out.setdefault(r.pop("alert_id"), []).append(r)
    return out


# 처리 동작 → (바꿀 칸, 바꿀 수 있는 지금 상태). 해결은 확인을 겸한다(확인한 사람이 없으면 해결한 사람으로).
# 다시 열기는 확인함에서도 된다 — 누구나 할 수 있는 '확인'으로 알림을 대기열에서 치운 경우 담당자가 되돌릴 수 있게
_HANDLE_SQL = {
    "ack": ("status = 'acked', acked_by = %(actor)s, acked_at = now()", "status = 'open'"),
    "resolve": (("status = 'resolved', resolved_by = %(actor)s, resolved_at = now(), auto_resolved = false,"
                 " resolution = %(resolution)s,"
                 " acked_by = COALESCE(acked_by, %(actor)s), acked_at = COALESCE(acked_at, now())"),
                "status <> 'resolved'"),
    "reopen": (("status = 'open', acked_by = NULL, acked_at = NULL, resolved_by = NULL, resolved_at = NULL,"
                " auto_resolved = false, resolution = NULL"),
               "status <> 'open'"),
}


async def handle_alerts(ids: list[int], action: str, actor: str, note: str = "", with_related: bool = False,
                        resolution: str | None = None) -> list[int]:
    """확인·해결·다시 열기. 지금 상태에서 할 수 있는 알림만 바꾸고(두 사람이 동시에 눌러도 한 번만) 바뀐 id 를 돌려준다.
    with_related: 같은 규칙·대상의 다른 알림도 함께 (개수 제한 없이 서버에서 한 문장으로 — 재발이 많아도 실패하지 않게).
    처리 기록(alert_notes)을 같은 트랜잭션에 남긴다 — 다시 열어도 이전 확인·해결 기록은 타임라인에 그대로 있다."""
    set_sql, when = _HANDLE_SQL[action]
    if with_related:
        target = (f"(a.id = ANY(%(ids)s) OR (a.rule, a.group_key, {ALERT_HOST}) IN"
                  f" (SELECT a.rule, a.group_key, {ALERT_HOST} FROM alerts a WHERE a.id = ANY(%(ids)s)))")
    else:
        target = "a.id = ANY(%(ids)s)"
    async with db.pool().connection() as conn, conn.transaction():
        cur = await conn.execute(
            f"UPDATE alerts a SET {set_sql} WHERE {target} AND {when} RETURNING a.id",
            {"actor": actor, "ids": ids, "resolution": resolution},
        )
        changed = sorted(r["id"] for r in await cur.fetchall())
        if changed:
            await conn.execute(
                "INSERT INTO alert_notes (alert_id, author, action, text, resolution)"
                " SELECT unnest(%s::bigint[]), %s, %s, %s, %s",
                (changed, actor, action, note, resolution if action == "resolve" else None),
            )
    return changed


async def add_alert_note(alert_id: int, author: str, text: str) -> dict:
    return await db.fetch_one(
        "INSERT INTO alert_notes (alert_id, author, action, text) VALUES (%s, %s, 'note', %s)"
        " RETURNING id, at, author, action, text",
        (alert_id, author, text),
    )


async def alert_group_counts(since: datetime | None = None, status: str | None = None,
                             until: datetime | None = None) -> list[dict]:
    """(규칙, 대상, 상태)별 알림 수. 조회 범위가 있는 사용자의 숫자는 라우터가 이 묶음 단위로 걸러서 센다."""
    clauses, params = ["TRUE"], []
    if since is not None:
        clauses.append("a.fired_at >= %s")
        params.append(since)
    if until is not None:
        clauses.append("a.fired_at <= %s")
        params.append(until)
    if status:
        clauses.append(ALERT_STATUS_FILTERS[status])
    return await db.fetch_all(
        # terms_host: 처음 보는 값(B-47)의 PC — 대상 이름이 값 조합이라 조회 범위를 이것으로 본다(상세만 payload 를 봐서 목록·처리에서 빠졌다)
        f"SELECT a.rule, a.group_key, a.status, a.terms_host, a.kind, count(*) AS n FROM alerts a"
        f" WHERE {' AND '.join(clauses)} GROUP BY 1, 2, 3, 4, 5",
        params,
    )


# ------------------------------------------------------------------ alert silences (무음)

_SILENCE_COLUMNS = (
    "s.id, s.rule, s.group_key, s.host_only, s.starts_at, s.ends_at, s.reason, s.created_by, s.created_at, s.ended_by,"
    " (SELECT count(*) FROM alerts a WHERE a.silence_id = s.id) AS suppressed"
)


async def active_silence(rule: str, group_key: str, at: datetime, host: str | None = None, pc: str | None = None,
                         key_is_pc: bool = False) -> dict | None:
    """이 규칙·대상에 걸린 무음 (여러 개면 가장 늦게 끝나는 것). rule·group_key 가 NULL 인 무음은 전부에 걸린다.
    host: 대상 이름이 PC 이름이 아닌 알림(채널 끊김 'PC · 채널')의 PC — 'DB-01' 로 건 PC 점검 무음도 걸리게(검토).
    PC 로만 맞추는 무음(host_only, 마이그레이션 041 — PC 범위가 정해진 사용자가 건 것)은 이 알림의 PC(pc)와, 또는 대상 이름이 PC 에서
    나온 알림(key_is_pc: PC 별 묶음·끊김·채널 끊김 'PC · 채널')이면 대상 이름과도 맞춘다 — 처음 보는 값의 값 조합과는 맞추지 않는다."""
    return await db.fetch_one(
        "SELECT id, reason, ends_at FROM alert_silences WHERE starts_at <= %s AND ends_at > %s"
        " AND (rule IS NULL OR rule = %s) AND (group_key IS NULL OR (NOT host_only AND (group_key = %s OR group_key = %s))"
        " OR (host_only AND (group_key = %s OR (%s AND group_key = %s)))) ORDER BY ends_at DESC LIMIT 1",
        (at, at, rule, group_key, host if host is not None else group_key, pc if pc is not None else host, key_is_pc,
         group_key),
    )


async def pc_silence(rule: str, pc: str, at: datetime, key: str) -> dict | None:
    """그 PC 로 건 무음만 (규칙·대상·전체 무음은 빼고) — 처음 보는 값(B-47)의 PC 를 본 때로 판단한다. 대상 이름(값 조합)과 같은 글자인
    무음은 대상 무음이라 빼고(그건 지금으로 판단), 규칙·전체 무음을 본 때로 보면 이미 끝난 무음으로 알림이 묻혔다(검토에서 재현)."""
    return await db.fetch_one(
        "SELECT id, reason, ends_at FROM alert_silences WHERE starts_at <= %s AND ends_at > %s"
        " AND (rule IS NULL OR rule = %s) AND group_key = %s AND group_key <> %s ORDER BY ends_at DESC LIMIT 1",
        (at, at, rule, pc, key))


async def list_silences(ended_since: datetime) -> list[dict]:
    """적용 중·예정인 무음과 ended_since 이후에 끝난 무음."""
    return await db.fetch_all(
        f"SELECT {_SILENCE_COLUMNS} FROM alert_silences s WHERE s.ends_at >= %s ORDER BY s.starts_at DESC, s.id DESC"
        " LIMIT 500",
        (ended_since,),
    )


async def get_silence(silence_id: int) -> dict | None:
    return await db.fetch_one(f"SELECT {_SILENCE_COLUMNS} FROM alert_silences s WHERE s.id = %s", (silence_id,))


async def insert_silence(rule: str | None, group_key: str | None, starts_at: datetime, ends_at: datetime,
                         reason: str, created_by: str, host_only: bool = False) -> int:
    row = await db.fetch_one(
        "INSERT INTO alert_silences (rule, group_key, starts_at, ends_at, reason, created_by, host_only)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (rule, group_key, starts_at, ends_at, reason, created_by, host_only),
    )
    return row["id"]


async def end_silence(silence_id: int, actor: str) -> bool:
    """일찍 해제: 행은 남기고 끝 시각을 지금으로 (시작 전이면 길이 0 = 취소). 이미 끝났거나 취소됐거나 없으면 False.
    길이 0 인 무음은 끝 시각이 아직 미래라도 끝난 것으로 본다 — 두 번 취소해 해제한 사람이 바뀌지 않게."""
    row = await db.fetch_one(
        "UPDATE alert_silences SET ends_at = GREATEST(starts_at, now()), ended_by = %s"
        " WHERE id = %s AND ended_by IS NULL AND ends_at > now() AND ends_at > starts_at RETURNING id",
        (actor, silence_id),
    )
    return row is not None


async def active_silence_refs(at: datetime) -> list[dict]:
    """지금 적용 중인 무음의 범위 (화면 상단 '무음 N개 적용 중' — 라우터가 조회 범위로 걸러서 센다)."""
    return await db.fetch_all(
        "SELECT rule, group_key, host_only FROM alert_silences WHERE starts_at <= %s AND ends_at > %s", (at, at)
    )


async def alert_stats(since: datetime) -> dict[str, Any]:
    by_rule = await db.fetch_all(
        "SELECT rule, count(*) AS n, max(fired_at) AS last_fired_at FROM alerts WHERE fired_at >= %s GROUP BY rule",
        (since,),
    )
    by_severity = await db.fetch_all(
        "SELECT severity, count(*) AS n FROM alerts WHERE fired_at >= %s GROUP BY severity", (since,)
    )
    last_ever = await db.fetch_all("SELECT rule, max(fired_at) AS t FROM alerts GROUP BY rule")
    return {
        "by_rule": {r["rule"]: {"n": r["n"], "last_fired_at": r["last_fired_at"]} for r in by_rule},
        "by_severity": {r["severity"]: r["n"] for r in by_severity},
        "last_fired": {r["rule"]: r["t"] for r in last_ever},
    }


async def alert_groups(since: datetime, limit: int, rule: str | None = None, severity: str | None = None,
                       group_key: str | None = None, status: str | None = None,
                       pairs: list[tuple[str, str, str]] | None = None) -> list[dict]:
    """알림 이력 묶어 보기 (B-44): (규칙, 대상)마다 수·상태별 수·가장 높은 심각도·처음/마지막 발생·마지막 알림 id.
    조회 범위(pairs)는 GROUP BY 전에 거른다 — 뒤에 거르면 LIMIT 에 남의 묶음이 자리를 차지한다(ADR-029 와 같은 까닭).
    처리 안 된 묶음·심각한 묶음이 위로 — 장애 때 같은 규칙이 수십 PC 에서 터져도 다른 심각 알림이 묻히지 않게."""
    if pairs is not None and not pairs:
        return []
    clauses, params = ["a.fired_at >= %s"], [since]
    for column, value in (("rule", rule), ("severity", severity), ("group_key", group_key)):
        if value:
            clauses.append(f"a.{column} = %s")
            params.append(value)
    if status:
        clauses.append(ALERT_STATUS_FILTERS[status])
    if pairs is not None:
        clauses.append(f"(a.rule, a.group_key, {ALERT_HOST}) IN (SELECT * FROM unnest(%s::text[], %s::text[], %s::text[]))")
        params += [[p[0] for p in pairs], [p[1] for p in pairs], [p[2] for p in pairs]]
    return await db.fetch_all(
        "SELECT a.rule, a.group_key, a.terms_host, count(*) AS n,"
        " count(*) FILTER (WHERE a.status = 'open') AS open, count(*) FILTER (WHERE a.status = 'acked') AS acked,"
        " count(*) FILTER (WHERE a.status = 'resolved') AS resolved,"
        # 심각도·누를 알림은 해결 안 된 것을 먼저 — 해결된 심각 알림 하나 때문에 경고만 남은 묶음이 심각으로 보이거나,
        # 가장 최근 알림이 해결됐으면 묶음을 눌러 남은 알림을 해결할 수 없었다(검토에서 재현)
        " (array_agg(a.severity ORDER BY a.status = 'resolved', " + _SEVERITY_RANK + "))[1] AS severity,"
        " min(a.fired_at) AS first_fired_at, max(a.fired_at) AS last_fired_at,"
        " COALESCE(max(a.id) FILTER (WHERE a.status <> 'resolved'), max(a.id)) AS last_id"
        f" FROM alerts a WHERE {' AND '.join(clauses)} GROUP BY a.rule, a.group_key, a.terms_host"
        " ORDER BY count(*) FILTER (WHERE a.status <> 'resolved') > 0 DESC,"
        " min(" + _SEVERITY_RANK + ") FILTER (WHERE a.status <> 'resolved'), min(" + _SEVERITY_RANK + "), max(a.fired_at) DESC"
        " LIMIT %s",
        [*params, limit],
    )


_SEVERITY_RANK = "CASE a.severity WHEN 'critical' THEN 0 WHEN 'error' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END"


async def alert_rule_quality(since: datetime) -> dict[str, dict[str, Any]]:
    """규칙별 품질 (B-44): since 이후 발생 수, 종료 분류별 수, 사람이 해결한 알림의 평균 해결 시간(초).
    오탐률 = 오탐 / (정탐 + 오탐) — 판단 불가·자동 해소·분류 없는 옛 알림은 빼고 센다(화면이 표본 수와 함께 보인다)."""
    rows = await db.fetch_all(
        "SELECT rule, count(*) AS n,"
        " count(*) FILTER (WHERE resolution IN ('tp_malicious', 'tp_expected')) AS tp,"
        " count(*) FILTER (WHERE resolution IN ('fp_rule', 'fp_data')) AS fp,"
        " count(*) FILTER (WHERE resolution = 'undetermined') AS undetermined,"
        " count(*) FILTER (WHERE resolution = 'auto') AS auto,"
        " avg(EXTRACT(EPOCH FROM resolved_at - fired_at)) FILTER (WHERE status = 'resolved' AND NOT auto_resolved) AS mttr"
        " FROM alerts WHERE fired_at >= %s GROUP BY rule", (since,))
    return {r["rule"]: {"n": r["n"], "tp": r["tp"], "fp": r["fp"], "undetermined": r["undetermined"], "auto": r["auto"],
                        "fp_rate": round(r["fp"] / (r["tp"] + r["fp"]), 3) if r["tp"] + r["fp"] else None,
                        "mttr_sec": int(r["mttr"]) if r["mttr"] is not None else None} for r in rows}


async def isms_alert_stats(since: datetime, until: datetime) -> list[dict]:
    """심사 대응 (B-73): 발생 때의 태그(payload.tags) 'ISMS …' 마다 기간 안 알림 수·해결 수·해결 시간 중앙값(사람)·정탐·오탐."""
    # 항목 번호로 묶는다(공백 차이·같은 항목 태그 두 번이어도 알림 하나는 한 번) — 파이썬 compliance.item_of 와 같은 뜻 (검토)
    return await db.fetch_all(
        "SELECT x.item, count(*) AS n, count(*) FILTER (WHERE x.status = 'resolved') AS resolved,"
        " percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM x.resolved_at - x.fired_at))"
        "   FILTER (WHERE x.status = 'resolved' AND NOT x.auto_resolved) AS median,"
        " count(*) FILTER (WHERE x.resolution IN ('tp_malicious', 'tp_expected')) AS tp,"
        " count(*) FILTER (WHERE x.resolution IN ('fp_rule', 'fp_data')) AS fp"
        f" FROM (SELECT DISTINCT a.id, a.status, a.resolved_at, a.fired_at, a.auto_resolved, a.resolution, {_ISMS_ITEM} AS item"
        f"       FROM alerts a CROSS JOIN LATERAL jsonb_array_elements_text({_TAGS}) AS t(tag)"
        "       WHERE a.fired_at >= %s AND a.fired_at < %s) x WHERE x.item IS NOT NULL GROUP BY x.item", (since, until))


async def isms_alerts(item: str, since: datetime, until: datetime, limit: int) -> list[dict]:
    """심사 대응 증적 묶음 (B-73): 그 ISMS 항목 태그로 난 기간 안 알림 (발생 순, 요약과 같은 항목 판단)."""
    return await db.fetch_all(
        "SELECT a.id, a.fired_at, a.severity, a.rule, a.group_key, a.terms_host, a.event_count, a.status, a.acked_by, a.acked_at,"
        " a.resolved_by, a.resolved_at, a.resolution FROM alerts a"
        f" WHERE a.fired_at >= %s AND a.fired_at < %s AND EXISTS (SELECT 1 FROM jsonb_array_elements_text({_TAGS}) AS t(tag)"
        f"   WHERE {_ISMS_ITEM} = %s) ORDER BY a.fired_at, a.id LIMIT %s",
        (since, until, item, limit))


# payload.tags(배열이 아니면 빈 배열)와 'ISMS x.y.z' 태그의 항목 번호 — 공백은 하나로 접어 본다 (compliance.ISMS_TAG 와 같은 뜻)
_TAGS = "CASE WHEN jsonb_typeof(a.payload->'tags') = 'array' THEN a.payload->'tags' ELSE '[]'::jsonb END"
_ISMS_ITEM = ("substring(btrim(regexp_replace(t.tag, '\\s+', ' ', 'g')) from '^ISMS ([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)$')")


async def resolution_counts(start: datetime, end: datetime) -> list[dict]:
    """점검 보고서 (B-44): 기간 안에 해결한 알림의 규칙·종료 분류별 수."""
    return await db.fetch_all(
        "SELECT rule, COALESCE(resolution, 'none') AS resolution, count(*) AS n FROM alerts"
        " WHERE status = 'resolved' AND resolved_at >= %s AND resolved_at < %s GROUP BY 1, 2 ORDER BY 1, 2", (start, end))


# ------------------------------------------------------------------ 저장한 검색 (B-64)

_SAVED_COLUMNS = "id, name, query, description, owner, shared, protected, created_at, updated_at"


async def list_saved_searches(username: str, everything: bool = False) -> list[dict[str, Any]]:
    """내 검색 + 공유된 검색 (관리자는 전부)."""
    if everything:
        return await db.fetch_all(f"SELECT {_SAVED_COLUMNS} FROM saved_searches ORDER BY lower(name)")
    return await db.fetch_all(f"SELECT {_SAVED_COLUMNS} FROM saved_searches WHERE owner = %s OR shared ORDER BY lower(name)",
                              (username,))


async def get_saved_search(search_id: int) -> dict[str, Any] | None:
    return await db.fetch_one(f"SELECT {_SAVED_COLUMNS} FROM saved_searches WHERE id = %s", (search_id,))


async def saved_search_names() -> set[str]:
    return {r["name"] for r in await db.fetch_all("SELECT name FROM saved_searches")}


async def saved_query(name: str) -> str | None:
    """알림 규칙의 match.saved — 이름으로 검색 문장."""
    row = await db.fetch_one("SELECT query FROM saved_searches WHERE name = %s", (name,))
    return row["query"] if row else None


async def insert_saved_search(name: str, query: str, description: str, owner: str, shared: bool) -> dict[str, Any] | None:
    """같은 이름이 있으면 None."""
    return await db.fetch_one(
        f"INSERT INTO saved_searches (name, query, description, owner, shared) VALUES (%s, %s, %s, %s, %s)"
        f" ON CONFLICT (name) DO NOTHING RETURNING {_SAVED_COLUMNS}", (name, query, description, owner, shared))


async def update_saved_search(search_id: int, name: str, query: str, description: str, shared: bool,
                              protected: bool) -> dict[str, Any] | None:
    try:
        return await db.fetch_one(
            f"UPDATE saved_searches SET name = %s, query = %s, description = %s, shared = %s, protected = %s, updated_at = now()"
            f" WHERE id = %s RETURNING {_SAVED_COLUMNS}", (name, query, description, shared, protected, search_id))
    except psycopg.errors.UniqueViolation:
        return None


async def delete_saved_search(search_id: int) -> dict[str, Any] | None:
    return await db.fetch_one(f"DELETE FROM saved_searches WHERE id = %s RETURNING {_SAVED_COLUMNS}", (search_id,))


async def recent_searches(username: str, since: datetime, limit: int = 10) -> list[dict[str, Any]]:
    """최근 검색 문장 — 접속기록(events.search)에서. 같은 문장은 한 번, 마지막에 쓴 순."""
    return await db.fetch_all(
        "SELECT detail->'query'->>'query' AS query, max(at) AS last_at FROM audit_log"
        " WHERE action = 'events.search' AND actor = %s AND at >= %s AND jsonb_typeof(detail->'query'->'query') = 'string'"
        " AND detail->'query'->>'query' <> ''"
        " GROUP BY 1 ORDER BY 2 DESC LIMIT %s", (username, since, limit))


# ------------------------------------------------------------------ 규칙 예외 (B-46)

_EXCEPTION_COLUMNS = ("id, rule, term, reason, created_by, created_at, expires_at, review_at, ended_at, ended_by, end_reason")


async def active_rule_exceptions(rule: str, now: datetime) -> list[str]:
    """지금 걸려 있는 이 규칙의 예외 조건(정본 표기) — 엔진이 평가할 때마다 (끝내거나 만료되면 다음 주기부터 빠진다)."""
    rows = await db.fetch_all("SELECT term FROM rule_exceptions WHERE rule = %s AND ended_at IS NULL"
                              " AND (expires_at IS NULL OR expires_at > %s) ORDER BY id", (rule, now))
    return [r["term"] for r in rows]


async def list_rule_exceptions() -> list[dict[str, Any]]:
    return await db.fetch_all(f"SELECT {_EXCEPTION_COLUMNS} FROM rule_exceptions ORDER BY ended_at IS NOT NULL, id DESC LIMIT 500")


async def add_rule_exception(rule: str, term: str, reason: str, actor: str, expires_at: datetime | None,
                             review_at: datetime | None) -> dict[str, Any]:
    return await db.fetch_one(
        f"INSERT INTO rule_exceptions (rule, term, reason, created_by, expires_at, review_at) VALUES (%s, %s, %s, %s, %s, %s)"
        f" RETURNING {_EXCEPTION_COLUMNS}", (rule, term, reason, actor, expires_at, review_at))


async def end_rule_exception(exception_id: int, actor: str, reason: str | None) -> dict[str, Any] | None:
    """끝내기 — 지우지 않는다(트리거). 이미 끝났으면 None."""
    return await db.fetch_one(
        f"UPDATE rule_exceptions SET ended_at = now(), ended_by = %s, end_reason = %s WHERE id = %s AND ended_at IS NULL"
        f" RETURNING {_EXCEPTION_COLUMNS}", (actor, reason, exception_id))


async def alert_rule_groups(since: datetime) -> list[dict]:
    """(규칙, 대상, 심각도)별 since 이후 수·마지막 발생과 전체 기간 마지막 발생 — 조회 범위가 있는 사용자의 알림 화면 숫자를
    보이는 (규칙, 대상)만으로 다시 셀 때 (B-27, alerts/visibility.alert_visible 로 거른다)."""
    return await db.fetch_all(
        "SELECT rule, group_key, severity, terms_host, kind, count(*) FILTER (WHERE fired_at >= %s) AS n,"
        " max(fired_at) FILTER (WHERE fired_at >= %s) AS last_recent, max(fired_at) AS last_ever"
        " FROM alerts GROUP BY 1, 2, 3, 4, 5", (since, since))


async def count_alerts(since: datetime) -> int:
    row = await db.fetch_one("SELECT count(*) AS n FROM alerts WHERE fired_at >= %s", (since,))
    return row["n"]


async def count_open_alerts() -> int:
    """아무도 확인하지 않은 알림 수 (사이드바 숫자)."""
    row = await db.fetch_one("SELECT count(*) AS n FROM alerts WHERE status = 'open'")
    return row["n"]


async def purge_alerts(cutoff: datetime) -> tuple[int, int]:
    """보관기간 만료 알림 삭제 (전송 상태·처리 기록은 함께 지워진다). 그 전에 끝난 무음도 정리한다.
    (지운 알림 수, 지운 무음 수) — 무음도 증적이라 몇 개 지웠는지 감사로그에 남긴다."""
    alerts = await db.fetch_all("DELETE FROM alerts WHERE fired_at < %s RETURNING id", (cutoff,))
    silences = await db.fetch_all("DELETE FROM alert_silences WHERE ends_at < %s RETURNING id", (cutoff,))
    return len(alerts), len(silences)


# ---------------------------------------------------------------- audit log

async def list_audit(since: datetime, limit: int, actor: str | None = None, action: str | None = None,
                     q: str | None = None) -> list[dict]:
    clauses, params = ["at >= %s"], [since]
    if actor:
        clauses.append("actor = %s")
        params.append(actor)
    if action:
        # 'auth.' 처럼 점으로 끝나면 접두어 검색
        if action.endswith("."):
            clauses.append("action LIKE %s")
            params.append(action.replace("%", r"\%") + "%")
        else:
            clauses.append("action = %s")
            params.append(action)
    if q:
        clauses.append("(target ILIKE %s OR detail::text ILIKE %s OR actor_ip ILIKE %s)")
        pattern = "%" + q.replace("%", r"\%").replace("_", r"\_") + "%"
        params += [pattern, pattern, pattern]
    return await db.fetch_all(
        f"SELECT id, at, actor, actor_ip, action, target, detail FROM audit_log WHERE {' AND '.join(clauses)}"
        " ORDER BY at DESC, id DESC LIMIT %s",
        [*params, limit],
    )


async def latest_audit(actions: list[str]) -> dict[str, dict]:
    """행위별 가장 최근 감사로그 한 줄 (백업 상태·보관 파일 무결성 확인 등). (action, at) 인덱스를 탄다."""
    rows = await db.fetch_all(
        "SELECT a.action, l.at, l.actor, l.target, l.detail FROM unnest(%s::text[]) AS a(action)"
        " CROSS JOIN LATERAL (SELECT at, actor, target, detail FROM audit_log WHERE action = a.action"
        "                     ORDER BY at DESC LIMIT 1) l",
        (actions,),
    )
    return {r.pop("action"): r for r in rows}


async def backup_audit() -> dict[str, Any]:
    """백업 상태(화면 '로그 보관'·점검 보고서): 행위별 최근 기록 + 마지막 성공한 복구 시험 + 첫 백업 시각.
    backup 서비스가 남긴 audit_log 를 읽는다 — 백업 파일은 api 컨테이너에서 보이지 않아도 된다."""
    latest = await latest_audit(["backup.create", "backup.failed", "backup.verify", "backup.restore", "backup.replicate"])
    verify_ok = await db.fetch_one(
        "SELECT at, target, detail FROM audit_log WHERE action = 'backup.verify' AND detail->>'ok' = 'true'"
        " ORDER BY at DESC LIMIT 1"
    )
    verify_failed = await db.fetch_one(
        "SELECT at, target, detail FROM audit_log WHERE action = 'backup.verify' AND detail->>'ok' = 'false'"
        " ORDER BY at DESC LIMIT 1"
    )
    # 실패한 복구 시험은 그 뒤에 '같은 파일이나 더 새 백업'이 성공해야 풀린다. 옛 백업을 직접 시험해 성공한 것으로는
    # 최신 백업의 실패가 가려지지 않게. 파일 이름(wlm-YYYYMMDD-HHMMSS)은 만든 순서대로 정렬된다 (before-*·(없음) 은 그보다 앞)
    superseded = verify_failed is not None and await db.fetch_one(
        "SELECT 1 AS ok FROM audit_log WHERE action = 'backup.verify' AND detail->>'ok' = 'true' AND at > %s"
        " AND target COLLATE \"C\" >= %s LIMIT 1",
        (verify_failed["at"], verify_failed["target"]),
    ) is not None
    first = await db.fetch_one("SELECT min(at) AS at FROM audit_log WHERE action = 'backup.create'")
    return {"latest": latest, "verify_ok": verify_ok, "verify_failed": verify_failed,
            "verify_failed_superseded": superseded, "first_backup_at": first["at"] if first else None}


async def audit_actions() -> list[str]:
    rows = await db.fetch_all("SELECT DISTINCT action FROM audit_log ORDER BY action")
    return [r["action"] for r in rows]


async def purge_audit(cutoff: datetime, retention_days: int, check: Any) -> dict[str, Any]:
    """보관기간 만료분 삭제. append-only 트리거의 예외 스위치를 이 트랜잭션에서만 켠다.
    알림 설정 판본(ADR-043)도 같은 보관기간 — 단 마지막 판본은 남긴다(파일이 깨진 채 다시 시작할 때 쓰는 설정).
    해시 체인(B-71):
    - 번호 순서로 앞부분만 지운다(아직 보관기간 안인 첫 행 앞까지) — 시각 순서로 지우면 오래 걸린 트랜잭션의 행이 가운데 빠져 체인이 끊긴다.
    - 지우기 전에 지울 행과 남을 첫 행을 `check`(integrity.Chain)로 맞춰 본다. 고친 행의 시각을 과거로 돌려 만료 삭제가 지우게 하면
      변조가 세탁됐다(검토에서 재현) — 맞지 않으면 지우지 않고 문제를 돌려준다.
    - 지운 마지막 번호·해시를 남기는 감사로그(retention.purge_audit)는 **같은 트랜잭션**에 넣는다 — 따로 넣다 실패하면 정상 삭제가
      '앞부분이 지워졌다'로 보였다."""
    async with db.pool().connection() as conn:
        await conn.execute("SET LOCAL wlm.audit_purge = 'on'")
        cur = await conn.execute(
            "SELECT id, row_hash FROM audit_log WHERE id < COALESCE((SELECT min(id) FROM audit_log WHERE at >= %s),"
            " (SELECT max(id) + 1 FROM audit_log)) ORDER BY id DESC LIMIT 1", (cutoff,))
        last = await cur.fetchone()
        if last is None:
            return {"deleted": 0}
        after = 0
        while True:
            cur = await conn.execute(f"SELECT {_AUDIT_CHAIN_COLUMNS} FROM audit_log WHERE id > %s AND id <= %s ORDER BY id LIMIT 5000",
                                     (after, last["id"]))
            batch = await cur.fetchall()
            if not batch:
                break
            for r in batch:
                check.feed(r)
            after = batch[-1]["id"]
        cur = await conn.execute(f"SELECT {_AUDIT_CHAIN_COLUMNS} FROM audit_log WHERE id > %s ORDER BY id LIMIT 1", (last["id"],))
        if (following := await cur.fetchone()) is not None:
            check.feed(following)
        if check.problems:
            return {"deleted": 0, "upto_id": last["id"], "refused": check.problems}
        cur = await conn.execute("DELETE FROM audit_log WHERE id <= %s", (last["id"],))
        deleted = cur.rowcount
        await conn.execute("DELETE FROM alert_config_versions WHERE applied_at < %s"
                           " AND id < (SELECT max(id) FROM alert_config_versions)", (cutoff,))
        await conn.execute("INSERT INTO audit_log (actor, action, target, detail) VALUES ('system', 'retention.purge_audit', 'audit_log', %s)",
                           (json.dumps({"deleted": deleted, "retention_days": retention_days, "cutoff": cutoff.isoformat(),
                                        "upto_id": last["id"], "last_hash": last["row_hash"]}),))
        return {"deleted": deleted, "upto_id": last["id"], "last_hash": last["row_hash"]}


# ---------------------------------------------------------------- 감사로그 해시 체인 (B-71, app/integrity.py)

# 검증 재료: 시각은 UTC 마이크로초(무한대면 NULL — 형 변환 오류로 검증이 멈추지 않게), detail 은 jsonb 의 글 모양 그대로 (트리거와 같은 재료)
_AUDIT_CHAIN_COLUMNS = (
    "id, prev_hash, row_hash, CASE WHEN isfinite(at) THEN (extract(epoch FROM at) * 1000000)::bigint END AS at_us,"
    " CASE WHEN isfinite(at) THEN at END AS at, actor, actor_ip, action, target, detail::text AS detail")


async def events_for_digest(start: datetime, end: datetime, batch: int = 5000) -> AsyncIterator[list[dict[str, Any]]]:
    """수신 시각 [start, end) 의 행을 번호 순으로 (B-71 2단계 다이제스트). 서버 쪽 커서 — 한 시간이 많아도 메모리에 다 올리지 않는다.
    칸은 보관 파일과 같다(archive.COLUMNS)."""
    async with await db.connect_autocommit() as conn, conn.transaction(), conn.cursor(name="events_digest") as cur:
        await cur.execute(
            "SELECT id, received_at, ts, host, source, category, channel, provider, event_id, level, username, src_ip, message, raw"
            " FROM events WHERE received_at >= %s AND received_at < %s ORDER BY id", (start, end))
        while rows := await cur.fetchmany(batch):
            yield rows


async def event_digest_records(since: datetime) -> list[dict[str, Any]]:
    """남긴 시간별 다이제스트(감사로그 integrity.events_digest 의 detail) — 체인이 지키는 기록."""
    rows = await db.fetch_all("SELECT detail FROM audit_log WHERE action = 'integrity.events_digest' AND at >= %s ORDER BY id",
                              (since,))
    return [r["detail"] for r in rows]


EXPORT_ACTIONS = ("audit.export", "alerts.export", "events.export", "compliance.bundle", "access_review.export",
                  "inspection.export")


# 개인정보가 보이는 조회의 접속기록 (accesslog.record) — 대량 조회 점검(B-72 3단계)이 사람마다 센다
PERSONAL_VIEW_ACTIONS = ("events.search", "events.view", "events.live", "events.context", "events.lockout", "events.stats",
                         "events.sessions", "events.quarantine.view", "alerts.playbook", "alerts.preview", "audit.list", "report.view", "report.print",
                         "inspection.view")


async def inspection_access_stats(start: datetime, end: datetime, tz: str, work_start: int, work_end: int) -> dict[str, Any]:
    """접속기록 점검 근거 (B-72 3단계): 기간의 로그인(사람마다 횟수·업무시간 외 횟수 — tz 의 work_start~work_end 시, 주말은 업무시간 외),
    인증 실패·잠김, 개인정보 조회 접속기록 사람마다 횟수."""
    logins = await db.fetch_all(
        "SELECT actor, count(*) AS n, count(*) FILTER (WHERE EXTRACT(ISODOW FROM at AT TIME ZONE %s) > 5"
        "   OR EXTRACT(HOUR FROM at AT TIME ZONE %s) < %s OR EXTRACT(HOUR FROM at AT TIME ZONE %s) >= %s) AS off_hours,"
        " min(at) AS first_at, max(at) AS last_at FROM audit_log WHERE action = 'auth.login' AND at >= %s AND at < %s"
        " GROUP BY actor ORDER BY n DESC", (tz, tz, work_start, tz, work_end, start, end))
    failures = await db.fetch_one(
        # 차단된 뒤의 반복 실패는 1분에 한 줄 {reason, count} 로 묶여 있다(auth/service.py) — 줄 수가 아니라 그 수를 더한다
        "SELECT COALESCE(sum(CASE WHEN jsonb_typeof(detail->'count') = 'number' THEN (detail->>'count')::numeric ELSE 1 END)"
        "         FILTER (WHERE action IN ('auth.login_failed', 'auth.mfa.failed')), 0)::bigint AS failed,"
        " count(*) FILTER (WHERE action = 'auth.account_locked') AS locked,"
        " count(DISTINCT actor_ip) FILTER (WHERE action IN ('auth.login_failed', 'auth.mfa.failed')) AS failed_ips"
        " FROM audit_log WHERE action IN ('auth.login_failed', 'auth.mfa.failed', 'auth.account_locked') AND at >= %s AND at < %s",
        (start, end))
    views = await db.fetch_all(
        "SELECT actor, count(*) AS n FROM audit_log WHERE action = ANY(%s) AND at >= %s AND at < %s"
        " GROUP BY actor ORDER BY n DESC LIMIT 20", (list(PERSONAL_VIEW_ACTIONS), start, end))
    return {"logins": logins, "failed": failures["failed"], "locked": failures["locked"], "failed_ips": failures["failed_ips"],
            "views": views}


async def integrity_records(start: datetime, end: datetime, actions: list[str]) -> list[dict[str, Any]]:
    """접속기록 점검 '위·변조 방지' 근거: 기간 안의 검증·앵커·백업 기록 (매일 몇 줄 — 한 달이면 수백 줄)."""
    return await db.fetch_all("SELECT id, at, action, target, detail FROM audit_log WHERE action = ANY(%s) AND at >= %s AND at < %s"
                              " ORDER BY at, id", (actions, start, end))


async def audit_exports(start: datetime, end: datetime) -> list[dict[str, Any]]:
    """기간의 개인정보 내려받기(CSV)와 사유 — 점검 보고서 '개인정보 내려받기' 절 (B-38)."""
    return await db.fetch_all(
        "SELECT at, actor, action, detail->>'reason' AS reason, (detail->>'rows')::bigint AS rows FROM audit_log"
        " WHERE action = ANY(%s) AND at >= %s AND at < %s ORDER BY at", (list(EXPORT_ACTIONS), start, end))


async def audit_chain_head() -> dict[str, Any] | None:
    """체인 머리 + 마지막 행의 시각(앵커에 함께 남긴다 — 그 행이 보관기간 만료로 지워질 만한지 판단)."""
    return await db.fetch_one(
        "SELECT c.start_hash, c.started_at, c.backfill_rows, c.backfill_max_id, c.last_id, c.last_hash,"
        " CASE WHEN isfinite(l.at) THEN l.at END AS last_at FROM audit_chain c LEFT JOIN audit_log l ON l.id = c.last_id")


class AuditSnapshot:
    """검증용 한 시점: 머리와 행을 같은 REPEATABLE READ 트랜잭션에서 읽는다 — 시간마다 도는 만료 삭제·새 기록과 겹쳐도
    머리·행·표시가 서로 맞는 한 장면을 본다(따로 읽으면 '지금 검증'이 정리와 겹칠 때 거짓 경보)."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    async def head(self) -> dict[str, Any] | None:
        cur = await self._conn.execute(
            "SELECT start_hash, started_at, backfill_rows, backfill_max_id, last_id, last_hash FROM audit_chain WHERE id = 1")
        return await cur.fetchone()

    async def rows(self, after_id: int, limit: int) -> list[dict[str, Any]]:
        cur = await self._conn.execute(f"SELECT {_AUDIT_CHAIN_COLUMNS} FROM audit_log WHERE id > %s ORDER BY id LIMIT %s",
                                       (after_id, limit))
        return await cur.fetchall()


@asynccontextmanager
async def audit_snapshot() -> AsyncIterator[AuditSnapshot]:
    async with db.pool().connection() as conn, conn.transaction():
        await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        yield AuditSnapshot(conn)


async def latest_audit_by_id(actions: list[str]) -> dict[str, dict]:
    """행위별 가장 마지막에 넣은 감사로그 한 줄 — 시각이 아니라 번호 순서. 위·변조 증명의 마지막 검증·앵커를 고를 때(트리거를 끄고
    미래 시각으로 넣은 가짜 '정상' 기록이 최신이 되어 매일 검증을 멈추게 했다 — 검토에서 재현). (action, id) 인덱스(022)를 탄다."""
    rows = await db.fetch_all(
        "SELECT a.action, l.id, l.at, l.actor, l.target, l.detail FROM unnest(%s::text[]) AS a(action)"
        " CROSS JOIN LATERAL (SELECT id, at, actor, target, detail FROM audit_log WHERE action = a.action"
        "                     ORDER BY id DESC LIMIT 1) l",
        (actions,),
    )
    return {r.pop("action"): r for r in rows}


# ---------------------------------------------------------------- 알림 설정 판본 (ADR-043)

async def latest_alert_config_version() -> dict[str, Any] | None:
    return await db.fetch_one("SELECT id, applied_at, source, actor, sha256, yaml FROM alert_config_versions"
                              " ORDER BY id DESC LIMIT 1")


async def insert_alert_config_version(source: str, actor: str, sha256: str, yaml_text: str,
                                      changes: list[dict[str, Any]], weakened: bool) -> int:
    row = await db.fetch_one(
        "INSERT INTO alert_config_versions (source, actor, sha256, yaml, changes, weakened)"
        " VALUES (%s, %s, %s, %s, %s::jsonb, %s) RETURNING id",
        (source, actor, sha256, yaml_text.replace("\x00", ""), _json(changes), weakened))
    return row["id"]


async def alert_config_history(limit: int) -> list[dict[str, Any]]:
    """최근 판본부터 (다시 켠 규칙이 마지막으로 켜져 있던 모양을 찾을 때)."""
    return await db.fetch_all("SELECT id, yaml FROM alert_config_versions ORDER BY id DESC LIMIT %s", (limit,))


async def silenced_rule_names(now: datetime, names: list[str]) -> set[str]:
    """그 이름에 지금 걸려 있거나 앞으로 걸릴 무음이 있는 규칙 이름."""
    rows = await db.fetch_all("SELECT DISTINCT rule FROM alert_silences WHERE rule = ANY(%s) AND ends_at > %s"
                              " AND ends_at > starts_at AND ended_by IS NULL", (names, now))
    return {r["rule"] for r in rows}


async def count_alerts_of_rule(rule: str, start: datetime, end: datetime) -> int:
    row = await db.fetch_one("SELECT count(*) AS n FROM alerts WHERE rule = %s AND fired_at >= %s AND fired_at < %s",
                             (rule, start, end))
    return row["n"]


async def audit_action_counts(start: datetime, end: datetime) -> dict[str, int]:
    """기간 안의 감사로그 동작별 수 (점검 보고서 '관리 작업 요약', B-36)."""
    rows = await db.fetch_all("SELECT action, count(*) AS n FROM audit_log WHERE at >= %s AND at < %s GROUP BY action",
                              (start, end))
    return {r["action"]: r["n"] for r in rows}


async def report_config_changes(start: datetime, end: datetime) -> list[dict[str, Any]]:
    """기간 안에 적용한 알림 설정 변경 (처음 기준 판본 — 차이 없음 — 은 빼고)."""
    return await db.fetch_all(
        "SELECT id, applied_at, source, actor, weakened, changes FROM alert_config_versions"
        " WHERE applied_at >= %s AND applied_at < %s AND changes <> '[]'::jsonb ORDER BY id", (start, end))


async def covering_silences(rule: str | None, group_key: str | None, now: datetime) -> list[dict[str, Any]]:
    """이 (규칙, 대상)을 덮는 — 같거나 더 넓은 범위의 — 아직 끝나지 않은 무음 (NULL = 모두)."""
    return await db.fetch_all(
        "SELECT starts_at, ends_at FROM alert_silences WHERE ends_at > %s AND ends_at > starts_at"
        " AND (rule IS NULL OR rule = %s) AND (group_key IS NULL OR group_key = %s)", (now, rule, group_key))


async def report_wide_silences(start: datetime, end: datetime) -> list[dict[str, Any]]:
    """기간 안에 건 넓은 무음 — 걸 때 판단해 감사로그에 남긴 것(이어 붙인 무음까지 합쳐 잰 값, ADR-043)."""
    return await db.fetch_all(
        "SELECT (detail->>'id')::bigint AS id, detail->>'rule' AS rule, detail->>'group_key' AS group_key,"
        " (detail->>'starts_at')::timestamptz AS starts_at,"
        " COALESCE(detail->>'covered_until', detail->>'ends_at')::timestamptz AS ends_at,"
        " detail->>'reason' AS reason, actor AS created_by FROM audit_log"
        " WHERE action = 'alerts.silence.create' AND at >= %s AND at < %s AND (detail->>'wide')::boolean"
        " ORDER BY id", (start, end))


# ---------------------------------------------------------------- reports (정기 점검 보고서, ADR-032)

async def report_alert_summary(start: datetime, end: datetime) -> dict[str, Any]:
    """기간 안에 발생한 알림의 심각도·처리 상태별 수, 보고서를 만들 때 해결 안 된 알림, 해결까지 걸린 시간(중앙값)."""
    fired = await db.fetch_all(
        "SELECT severity, status, count(*) AS n FROM alerts WHERE fired_at >= %s AND fired_at < %s GROUP BY 1, 2",
        (start, end),
    )
    open_by_severity = await db.fetch_all(
        "SELECT severity, count(*) AS n FROM alerts WHERE status <> 'resolved' AND fired_at < %s GROUP BY 1", (end,)
    )
    # 심각한 것부터, 같은 심각도는 오래된 것부터 — 점검자가 먼저 볼 순서
    oldest = await db.fetch_all(
        "SELECT id, fired_at, rule, severity, group_key, status FROM alerts WHERE status <> 'resolved' AND fired_at < %s"
        " ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'error' THEN 2 WHEN 'warning' THEN 3 ELSE 4 END, fired_at"
        " LIMIT 10",
        (end,),
    )
    # 해결까지 걸린 시간은 사람이 해결한 것만 — 자동 해결(B-35 2단계)은 조건이 풀린 시각이라 대응 시간이 아니다
    resolved = await db.fetch_one(
        "SELECT count(*) AS n, count(*) FILTER (WHERE auto_resolved) AS auto, percentile_cont(0.5) WITHIN GROUP"
        " (ORDER BY extract(epoch FROM resolved_at - fired_at)) FILTER (WHERE NOT auto_resolved) AS median_sec"
        " FROM alerts WHERE resolved_at >= %s AND resolved_at < %s",
        (start, end),
    )
    return {"fired": fired, "open_by_severity": open_by_severity, "oldest_unresolved": oldest,
            "resolved_in_period": resolved["n"], "auto_resolved_in_period": resolved["auto"],
            "median_resolve_sec": resolved["median_sec"]}


_REPORT_LIST_COLUMNS = (
    "id, kind, scheduled, period_start, period_end, created_at, created_by, attention, deliveries,"
    " reviewed_by, reviewed_at, review_note, payload->>'title' AS title"
)


async def insert_report(kind: str, scheduled: bool, start: datetime, end: datetime, payload: dict,
                        attention: int, created_by: str, deliveries: list[dict] | None = None) -> int | None:
    """정기 보고서는 같은 기간이 이미 있으면 None (여러 인스턴스·재시작에도 한 번만).
    deliveries: 보낼 곳을 '보내는 중'(pending)으로 같이 적어 둔다 — 보내다가 멈추면 다음 주기에 이어서 보낸다."""
    row = await db.fetch_one(
        "INSERT INTO reports (kind, scheduled, period_start, period_end, payload, attention, created_by, deliveries)"
        " VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s::jsonb)"
        " ON CONFLICT (kind, period_start) WHERE scheduled DO NOTHING RETURNING id",
        (kind, scheduled, start, end, _json(payload), attention, created_by, _json(deliveries or [])),
    )
    return row["id"] if row else None


async def scheduled_report_exists(kind: str, start: datetime) -> bool:
    row = await db.fetch_one(
        "SELECT 1 AS x FROM reports WHERE scheduled AND kind = %s AND period_start = %s", (kind, start)
    )
    return row is not None


async def add_report_deliveries(report_id: int, results: list[dict]) -> None:
    """보낸 결과를 덧붙인다. 이전 결과(정기 발송의 성공·실패)는 지우지 않고, 이번에 보낸 곳의 '보내는 중'만 지운다
    — 다시 보내기가 첫 발송 기록을 덮어쓰지 않게 (언제 누구에게 갔는지의 기록)."""
    names = [r["target"] for r in results]
    await db.fetch_one(
        "UPDATE reports SET deliveries = (SELECT coalesce(jsonb_agg(d ORDER BY o), '[]'::jsonb)"
        "   FROM jsonb_array_elements(deliveries) WITH ORDINALITY AS t(d, o)"
        "  WHERE NOT (d->>'status' = 'pending' AND d->>'target' = ANY(%s))) || %s::jsonb"
        " WHERE id = %s RETURNING id",
        (names, _json(results), report_id),
    )


async def reports_pending_delivery(since: datetime) -> list[dict]:
    """보내는 중에 서버가 멈춰 '보내는 중'으로 남은 보고서 (since 이후에 만든 것만)."""
    return await db.fetch_all(
        "SELECT id, payload, deliveries FROM reports"
        " WHERE created_at >= %s AND deliveries @> '[{\"status\": \"pending\"}]'::jsonb ORDER BY id",
        (since,),
    )


async def expire_pending_deliveries(before: datetime, error: str) -> int:
    """오래된 '보내는 중'은 실패로 바꾼다 (며칠 지난 보고서를 뒤늦게 보내지 않는다)."""
    rows = await db.fetch_all(
        "UPDATE reports SET deliveries = (SELECT jsonb_agg(CASE WHEN d->>'status' = 'pending'"
        "   THEN d || jsonb_build_object('status', 'failed', 'error', %s::text, 'at', now()) ELSE d END ORDER BY o)"
        "   FROM jsonb_array_elements(deliveries) WITH ORDINALITY AS t(d, o))"
        " WHERE created_at < %s AND deliveries @> '[{\"status\": \"pending\"}]'::jsonb RETURNING id",
        (error, before),
    )
    return len(rows)


async def list_reports(limit: int) -> list[dict]:
    return await db.fetch_all(f"SELECT {_REPORT_LIST_COLUMNS} FROM reports ORDER BY created_at DESC, id DESC LIMIT %s",
                              (limit,))


async def get_report(report_id: int) -> dict | None:
    return await db.fetch_one(f"SELECT {_REPORT_LIST_COLUMNS}, payload FROM reports WHERE id = %s", (report_id,))


async def review_report(report_id: int, actor: str, note: str) -> bool:
    """점검 확인은 한 번만 (두 사람이 동시에 눌러도). 이미 확인했으면 False."""
    row = await db.fetch_one(
        "UPDATE reports SET reviewed_by = %s, reviewed_at = now(), review_note = %s"
        " WHERE id = %s AND reviewed_at IS NULL RETURNING id",
        (actor, note, report_id),
    )
    return row is not None


async def count_unreviewed_reports(since: datetime) -> int:
    row = await db.fetch_one("SELECT count(*) AS n FROM reports WHERE reviewed_at IS NULL AND created_at >= %s", (since,))
    return row["n"]


async def purge_reports(cutoff: datetime) -> int:
    """보관기간 만료 보고서 삭제. 삭제 방지 트리거의 예외 스위치를 이 트랜잭션에서만 켠다 (감사로그와 같은 방식)."""
    async with db.pool().connection() as conn, conn.transaction():
        await conn.execute("SET LOCAL wlm.report_purge = 'on'")
        cur = await conn.execute("DELETE FROM reports WHERE created_at < %s", (cutoff,))
        return cur.rowcount
