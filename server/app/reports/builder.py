"""보고서 내용(payload) 만들기: 기간 [start, end) 의 로그·알림과, 만드는 시각의 수집 PC·보관·백업 상태.

payload 는 그대로 DB 에 저장되고(고칠 수 없음) 메일·화면이 모두 이것으로 그린다 — 같은 보고서는 어디서 봐도 같다.
시각은 모두 ISO 문자열(UTC)로 넣는다. 화면·메일은 표시 시간대(WLM_DISPLAY_TZ)로 바꿔 보여 준다.
"""

from __future__ import annotations

import math
from bisect import bisect_right
from dataclasses import replace
from datetime import UTC, datetime, time, timedelta, tzinfo
from typing import Any

from .. import archive, assets, backups, clock, db, dbaccount, inspection, partitions, quality, repository, tlsutil
from ..alerts import coverage, health
from ..alerts.builtin import ADMIN_RULE
from ..alerts.engine import engine
from ..auth import review
from ..config import display_zone, settings
from ..csvexport import weak_reason
from ..filters import EventFilter

PAYLOAD_VERSION = 1
KIND_LABELS = {"daily": "일간", "weekly": "주간"}
LEVEL_KEYS = {1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose"}
WEEKDAY_KO = "월화수목금토일"

# 보안 점검 항목 — 이벤트 이름은 화면의 web/js/catalog.js 와 같게. attention: 1건이라도 있으면 '점검 필요'(bad/warn)
SECURITY_ITEMS: list[dict[str, Any]] = [
    {"key": "logon_failed", "label": "로그온 실패", "ids": [4625]},
    {"key": "locked_out", "label": "계정 잠금", "ids": [4740]},
    {"key": "account_changed", "label": "계정 생성·삭제·변경", "ids": [4720, 4722, 4723, 4724, 4725, 4726, 4738]},
    {"key": "group_member_added", "label": "보안 그룹 구성원 추가", "ids": [4728, 4732, 4756], "attention": "warn"},
    {"key": "log_cleared", "label": "감사·시스템 로그 삭제", "ids": [1102, 104],
     "providers": ["Microsoft-Windows-Eventlog"], "attention": "bad"},
    {"key": "audit_policy_changed", "label": "감사 정책 변경", "ids": [4719], "attention": "warn"},
    {"key": "service_installed", "label": "서비스 설치", "ids": [7045, 4697]},
    {"key": "task_created", "label": "예약 작업 생성", "ids": [4698]},
    # 규칙 1000018 과 같게 — Application 로그로만(ERRORLOG 사본까지 세면 두 배), 잠김 18486 등 다른 'Login failed' 번호도 (B-45 검토)
    {"key": "sql_login_failed", "label": "SQL Server 로그인 실패", "ids": [18456, 18470, 18486, 18487, 18488],
     "sources": ["winevtlog"]},
]


CONFIG_ROWS = 20    # 보고서에 싣는 설정 변경·넓은 무음 (최근 것부터 이만큼, 수는 전체)
CONFIG_LINES = 8


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value else None


def period_label(kind: str, start: datetime, end: datetime) -> str:
    tz = display_zone()
    s, e = start.astimezone(tz), (end - timedelta(seconds=1)).astimezone(tz)
    if kind == "daily":
        return f"{s:%Y-%m-%d} ({WEEKDAY_KO[s.weekday()]})"
    return f"{s:%Y-%m-%d} ({WEEKDAY_KO[s.weekday()]}) ~ {e:%m-%d} ({WEEKDAY_KO[e.weekday()]})"


def report_title(kind: str, start: datetime, end: datetime) -> str:
    return f"{KIND_LABELS[kind]} 점검 보고서 · {period_label(kind, start, end)}"


def trend_buckets(kind: str, start: datetime, end: datetime, tz: tzinfo) -> list[datetime]:
    """추이 칸의 시작 시각(UTC). 일간 = 1시간, 주간 = 하루(표시 시간대의 자정).
    서머타임이 있는 시간대에서는 하루가 23·25시간이라 고정 길이로 나누면 칸이 빠지거나 하나로 뭉친다 →
    일간은 실제 시간으로 1시간씩(23·25칸), 주간은 달력 날짜의 자정으로 나눈다."""
    if kind == "daily":
        return [start + timedelta(hours=i) for i in range(math.ceil((end - start) / timedelta(hours=1)))]
    day = datetime.combine(start.astimezone(tz).date(), time(0), tzinfo=tz)
    out = []
    while (at := day.astimezone(UTC)) < end:
        out.append(max(at, start))
        day += timedelta(days=1)   # 시간대가 붙은 datetime 의 날짜 더하기는 벽시계 기준 → 다음 날 자정
    return out


def previous_window(start: datetime, end: datetime, tz: tzinfo) -> tuple[datetime, datetime]:
    """비교 기간 = 일주일 전 같은 시간 (일간 = 지난주 같은 요일, 주간 = 지난주).
    일간을 바로 전날과 비교하면 PC 를 끄는 주말·휴일 다음 보고서마다 '로그가 줄었다'는 거짓 경고가 난다."""
    week = timedelta(days=7)
    return (start.astimezone(tz) - week).astimezone(UTC), (end.astimezone(tz) - week).astimezone(UTC)


async def _events(kind: str, start: datetime, end: datetime) -> dict[str, Any]:
    tz = display_zone()
    base = EventFilter(since=start, until=end)
    total_n = (await repository.count(base))["current"]
    prev_start, prev_end = previous_window(start, end, tz)
    previous = (await repository.count(replace(base, since=prev_start, until=prev_end)))["current"]
    by_level = {LEVEL_KEYS.get(int(r["value"]), str(r["value"])): r["n"]
                for r in await repository.top(base, "level", 10) if r["value"] is not None}
    # 추이: 1시간 단위로 세어 칸(일간 1시간·주간 하루)에 나눠 담는다 — 서머타임 날에도 칸 경계가 시간 단위라 맞는다
    buckets = trend_buckets(kind, start, end, tz)
    rows = await repository.timeseries(base, timedelta(hours=1), start, "level")
    total = [0] * len(buckets)
    errors = [0] * len(buckets)
    for r in rows:
        i = bisect_right(buckets, r["bucket"]) - 1
        if i < 0:
            continue
        total[i] += r["n"]
        if str(r["key"]) in ("1", "2"):
            errors[i] += r["n"]
    step = timedelta(hours=1) if kind == "daily" else timedelta(days=1)
    return {
        "total": total_n, "previous": previous,
        "previous_label": "지난주 같은 요일" if kind == "daily" else "지난주", "by_level": by_level,
        "trend": {"step_sec": int(step.total_seconds()), "buckets": [_iso(b) for b in buckets], "total": total,
                  "errors": errors},
        "top_error_hosts": await repository.top(replace(base, levels=[1, 2]), "host", 10),
        "by_category": await repository.top(base, "category", 10),
    }


async def _security(start: datetime, end: datetime) -> dict[str, Any]:
    base = EventFilter(since=start, until=end)
    items = []
    for item in SECURITY_ITEMS:
        f = replace(base, event_ids=item["ids"], providers=item.get("providers", []), sources=item.get("sources", []))
        n = (await repository.count(f))["current"]
        items.append({"key": item["key"], "label": item["label"], "event_ids": item["ids"], "n": n,
                      "attention": item.get("attention") if n else None})
    failed = replace(base, event_ids=[4625])
    return {"items": items, "logon_failed_users": await repository.top(failed, "user", 5),
            "logon_failed_ips": await repository.top(failed, "ip", 5)}


async def _alerts(start: datetime, end: datetime) -> dict[str, Any]:
    data = await repository.report_alert_summary(start, end)
    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {"open": 0, "acked": 0, "resolved": 0}
    for r in data["fired"]:
        by_severity[r["severity"]] = by_severity.get(r["severity"], 0) + r["n"]
        by_status[r["status"]] = by_status.get(r["status"], 0) + r["n"]
    median = data["median_resolve_sec"]
    # 탐지를 바꾼 관리 작업 (ADR-043) — 알림 설정 판본과 넓은 무음
    versions = await repository.report_config_changes(start, end)
    silences = await repository.report_wide_silences(start, end)
    # 종료 분류 (B-44): 기간 안에 해결한 알림의 정탐·오탐 — 오탐이 많은 규칙부터 고칠 후보
    res = await repository.resolution_counts(start, end)
    by_resolution: dict[str, int] = {}
    fp_by_rule: dict[str, int] = {}
    for r in res:
        by_resolution[r["resolution"]] = by_resolution.get(r["resolution"], 0) + r["n"]
        if r["resolution"] in ("fp_rule", "fp_data"):
            fp_by_rule[r["rule"]] = fp_by_rule.get(r["rule"], 0) + r["n"]
    return {
        "resolutions": by_resolution,
        "false_positive_rules": [{"rule": k, "n": v} for k, v in sorted(fp_by_rule.items(), key=lambda kv: -kv[1])[:5]],
        "fired": sum(by_severity.values()), "by_severity": by_severity, "by_status": by_status,
        "unresolved_by_severity": {r["severity"]: r["n"] for r in data["open_by_severity"]},
        "unresolved_oldest": [{**r, "fired_at": _iso(r["fired_at"])} for r in data["oldest_unresolved"]],
        "resolved_in_period": data["resolved_in_period"],
        "auto_resolved_in_period": data["auto_resolved_in_period"],   # B-35 2단계 — 중앙값은 사람이 해결한 것만
        "median_resolve_min": round(float(median) / 60, 1) if median is not None else None,
        "config_changes": [
            {"version": v["id"], "at": _iso(v["applied_at"]), "source": v["source"], "actor": v["actor"],
             "weakened": v["weakened"], "n": len(v["changes"]),
             # 약해지는 변경부터 몇 줄만 (나머지는 감사로그·판본에)
             "changes": [c["text"] for c in sorted(v["changes"], key=lambda c: not c.get("weakens"))][:CONFIG_LINES]}
            for v in versions[-CONFIG_ROWS:]],
        "config_changes_total": len(versions),
        "config_changes_weakened": sum(1 for v in versions if v["weakened"]),
        "config_changes_direct": sum(1 for v in versions if v["source"] != "ui"),
        "wide_silences": [{"id": r["id"], "rule": r["rule"], "group_key": r["group_key"], "starts_at": _iso(r["starts_at"]),
                           "ends_at": _iso(r["ends_at"]), "reason": r["reason"], "created_by": r["created_by"]}
                          for r in silences[-CONFIG_ROWS:]],
        "wide_silences_total": len(silences),
        "config_error": engine.config_error,
    }


async def _tls(now: datetime) -> dict[str, Any]:
    """보안 연결 (B-31): 인증서 만료·문제, 평문으로 보내는 PC — '점검 필요'에. 끈 서버는 enabled 만."""
    st = tlsutil.status(settings, now)
    if not st.enabled:
        return {"enabled": False}
    agents = await repository.agents(now - timedelta(days=7))
    plain = sorted(a["host"] for a in agents if a.get("last_transport") in ("plain", "web"))
    # 만료는 지금 내보내는 인증서로 — 파일만 갱신하고 다시 시작하지 않으면 파일의 D-398 이 보이는 사이 옛 인증서가 만료됐다(검토에서 재현)
    not_after, days_left = st.not_after, st.days_left
    if st.served_not_after and (not_after is None or st.served_not_after < not_after):
        not_after, days_left = st.served_not_after, (st.served_not_after - now).days
    return {"enabled": True, "days_left": days_left, "not_after": _iso(not_after),
            "errors": [t for lv, t in st.problems if lv == "error"][:3], "plain_pcs": len(plain), "plain_names": plain[:10],
            "ingest_plain": settings.ingest_plain, "restart_pending": st.served_not_after is not None}


async def _agents(now: datetime) -> dict[str, Any]:
    rows = await repository.agents(now - timedelta(days=1))
    online = stale = 0
    silent = []
    for r in rows:
        if r["silent_sec"] <= settings.heartbeat_online_sec:
            online += 1
        elif r["silent_sec"] <= settings.heartbeat_stale_sec:
            stale += 1
        else:
            silent.append({"host": r["host"], "last_seen": _iso(r["last_seen"]), "last_ip": r["last_ip"]})
    silent.sort(key=lambda a: a["last_seen"] or "")
    # PC 는 보내는데 늘 오던 채널만 끊긴 것 (B-37) — GPO 변경으로 Security 수집만 멈춘 DC 같은 경우
    streams = await repository.silent_streams(now)
    # 켜진 규칙이 보는 채널을 보내지 않는 PC (B-37 2단계) — 규칙은 켜져 있는데 그 PC 에서는 데이터가 오지 않는다
    rules = engine.config.rules
    gaps = coverage.gaps(rules, await coverage.current(rules, now, fresh=True))
    # 수집 대상 대조 (B-55) — 목록에 있는데 보내지 않는 시스템(설치 안 됨·끊김)
    cov = await assets.coverage(now)
    listed = {"total": cov["total"], "collecting": cov["collecting"], "percent": cov["percent"],
              "missing_total": cov["missing_total"], "critical_missing": cov["critical_missing"],
              "missing": [{"name": m["name"], "grade": m["grade"], "status": m["status"], "last_seen": _iso(m["last_seen"])}
                          for m in cov["missing"][:15]]} if cov["total"] else None
    return {"total": len(rows), "online": online, "stale": stale, "offline": len(silent), "silent": silent[:20],
            "assets": listed, "coverage_gaps": gaps[:10],
            # 시계 (B-57) — 보고서는 고칠 수 없게 남으므로 많이 어긋난 20대까지만(수는 bad·warn 에 모두)
            "clock": {**(c := clock.assess(rows)), "off": c["off"][:20]},
            "silent_streams": [{"host": r["host"], "source": r["source"], "channel": r["channel"],
                                "last_at": _iso(r["last_at"]), "per_day": round(r["n7"] / max(r["days"], 1))}
                               for r in streams[:30]],
            "silent_streams_total": len(streams)}


async def _audit_chain(now: datetime) -> dict[str, Any]:
    """감사로그 위·변조 증명 (B-71): 체인 머리(번호·해시·시각)와 마지막 검증 — 보고서가 메일로 나가므로 이 번호·해시가 서버 밖 앵커가
    된다. notices = 판단(검증 실패·만료 삭제 멈춤·검증/앵커가 오래 없음, integrity.status) — 머리가 없어도 보고서에서 사라지지 않게."""
    from .. import integrity  # repository 와 순환 import 를 피해 여기서

    st = await integrity.status(now)
    head, chain = st["head"], st["last_verify"]
    return {"last_id": head["last_id"] if head else None, "last_hash": head["last_hash"] if head else None,
            "last_at": _iso(head["last_at"]) if head else None,
            "verify": {"at": _iso(chain["at"]), "ok": bool(chain["detail"].get("ok")),
                       "problems": chain["detail"].get("problems") or [],
                       "superseded": len(chain["detail"].get("superseded") or [])} if chain else None,
            "notices": st["notices"]}


async def _retention(now: datetime) -> dict[str, Any]:
    async with await db.connect_autocommit() as conn:
        parts = await partitions.list_partitions(conn)
    files = archive.list_archives()
    latest = await repository.latest_audit(["retention.verify_archives"])
    check = latest.get("retention.verify_archives")
    return {
        "audit_chain": await _audit_chain(now),
        "db_retention_days": settings.db_retention_days, "retention_days": settings.retention_days,
        "audit_retention_days": settings.audit_retention_days, "warnings": partitions.retention_warnings(),
        "partitions": len(parts), "rows_estimate": sum(p["rows_estimate"] for p in parts),
        "oldest_partition": _iso(min((p["from"] for p in parts), default=None)),
        "archives": len(files), "archives_missing": sum(1 for f in files if not f["exists"]),
        "last_integrity_check": {"at": _iso(check["at"]), "detail": check["detail"],
                                 "bad_count": integrity_bad_count(check)} if check else None,
    }


def integrity_bad_count(check: dict[str, Any] | None) -> int:
    """마지막 보관 파일 무결성 확인의 문제 수. 화면 확인은 문제 파일 이름 목록을, 예전 CLI 는 개수를 남겼다 — 둘 다 받는다
    (예전 형식으로 만든 보고서도 그릴 수 있어야 한다: 보고서는 고칠 수 없다)."""
    if not check:
        return 0
    if isinstance(check.get("bad_count"), int):
        return check["bad_count"]
    bad = (check.get("detail") or {}).get("bad")
    if isinstance(bad, list):
        return len(bad)
    try:
        return int(bad or 0)
    except (TypeError, ValueError):
        return 0


# 관리 작업 요약의 묶음: (이름, 감사로그 동작 앞부분들). 수가 0 인 묶음도 보인다 — '없었음'도 점검 결과다
ADMIN_GROUPS = (
    ("권한·계정", ("user.", "user_group.", "auth.mfa.reset", "auth.mfa.disable")),
    ("알림 규칙·무음", ("alerts.config.save", "alerts.config.apply", "alerts.rule.", "alerts.silence.")),
    ("알림 받는 곳", ("settings.group.", "settings.channel.save", "settings.channel.delete", "settings.contact.", "settings.smtp.save")),
    ("보관·복원", ("retention.restore_archive", "retention.rotate_now", "retention.delete_archive")),
    ("내려받기", ("audit.export", "alerts.export", "agents.package.download", "compliance.bundle")),
)


async def _admin(start: datetime, end: datetime) -> dict[str, Any]:
    counts = await repository.audit_action_counts(start, end)
    groups = [{"label": label, "n": sum(n for action, n in counts.items() if action.startswith(prefixes))}
              for label, prefixes in ADMIN_GROUPS]
    return {"groups": groups, "alerts": await repository.count_alerts_of_rule(ADMIN_RULE, start, end)}


async def _alerting() -> dict[str, Any]:
    state = await health.current(fresh=True)
    # 전송기를 끈 것(WLM_ALERT_DISPATCHER=off)은 시험용 설정이라 보고서에 싣지 않는다 — 화면·/healthz/alerts 에는 나온다
    # 오류 원문은 싣지 않는다 — 서버·메일 주소가 들어 있고, 보고서는 관리 권한이 없는 사람도 보고 메일로도 나간다
    problems = [{"level": p["level"], "code": p["code"],
                 "text": p["text"].replace(p["error"], "(오류 내용은 알림 화면에서 확인)") if p.get("error") else p["text"]}
                for p in state["problems"] if p["code"] != "dispatcher_off"]
    return {"problems": problems}


def _attention(p: dict[str, Any]) -> list[dict[str, str]]:
    """'점검 필요' — 사람이 들여다봐야 할 것만, 심각한 것부터. 없으면 빈 목록(= 특이 사항 없음)."""
    out: list[dict[str, str]] = []
    ev = p["events"]
    if ev["total"] == 0:
        out.append({"level": "bad", "text": "기간 내 수집된 로그가 없습니다. 수집 상태를 확인하세요"})
    elif ev["previous"] and ev["total"] < ev["previous"] * 0.5:
        drop = round((1 - ev["total"] / ev["previous"]) * 100)
        out.append({"level": "warn",
                    "text": f"로그 수가 {ev.get('previous_label', '직전 기간')}보다 {drop}% 감소했습니다. 수집 PC 상태를 확인하세요"})
    for problem in p["backup"]["problems"]:
        out.append({"level": "bad", "text": f"백업: {problem}"})
    for item in p["security"]["items"]:
        if item["attention"]:
            out.append({"level": item["attention"], "text": f"{item['label']} {item['n']:,}건"})
    unresolved = p["alerts"]["unresolved_by_severity"]
    serious = unresolved.get("critical", 0) + unresolved.get("error", 0)
    if serious:
        out.append({"level": "bad" if unresolved.get("critical") else "warn",
                    "text": f"미해결 심각·오류 알림 {serious:,}건"})
    for problem in (p.get("alerting") or {}).get("problems", []):   # ADR-045 이전 보고서에는 없다
        out.append({"level": problem["level"], "text": f"알림 기능: {problem['text']}"})
    al = p["alerts"]
    if al.get("config_error"):
        out.append({"level": "bad", "text": f"알림 설정 파일 오류: {al['config_error'][:200]}"})
    if al.get("config_changes_weakened"):
        out.append({"level": "warn", "text": f"탐지 약화 알림 설정 변경 {al['config_changes_weakened']:,}건"
                                             ". 변경자와 사유를 확인하세요"})
    if al.get("config_changes_direct"):
        out.append({"level": "warn", "text": f"서버 파일을 직접 수정한 알림 설정 변경 {al['config_changes_direct']:,}건"})
    if al.get("wide_silences_total"):
        out.append({"level": "warn", "text": f"넓은 무음 {al['wide_silences_total']:,}건 (모든 규칙, 모든 대상 또는 24시간 초과)"})
    ingest = p.get("ingest") or {}
    if ingest.get("quarantined"):
        out.append({"level": "warn", "text": f"저장하지 못해 격리한 수집 레코드 {ingest['quarantined']:,}건. 수집 PC 화면에서 확인하세요"})
    for r in ingest.get("rejected") or []:
        if r["status"] == 499:   # 보내는 쪽이 끊음(PC 끄기 등) — 서버가 거절한 것이 아니다
            continue
        reason = "API 키 오류로" if r["status"] == 401 else f"HTTP {r['status']} 로"
        out.append({"level": "warn", "text": f"{reason} 거절된 수집 요청 {r['n']:,}건 (보낸 곳 {r['ips']:,}곳)"
                                             + (". 변경 전 API 키를 쓰는 PC가 있는지 확인하세요" if r["status"] == 401 else "")})
    if p["agents"].get("silent_streams_total"):
        first = p["agents"]["silent_streams"][:3]
        names = ", ".join(f"{s['host']} {s['channel'] or s['source']}" for s in first)
        more = p["agents"]["silent_streams_total"] - len(first)
        out.append({"level": "warn", "text": f"수신이 끊긴 채널 {p['agents']['silent_streams_total']:,}개: {names}"
                                             + (f" 외 {more:,}개" if more > 0 else "") + ". 감사 정책·에이전트 설정을 확인하세요"})
    for g in p["agents"].get("coverage_gaps", [])[:3]:   # B-37 2단계 이전 보고서에는 없다
        names = ", ".join(g["hosts"][:3]) + (f" 외 {g['total'] - 3:,}대" if g["total"] > 3 else "")
        out.append({"level": "warn", "text": f"규칙에 필요한 채널 {g['channel']} 을(를) 보내지 않는 PC {g['total']:,}대: {names}"
                                             f". 이 PC에서는 규칙 {len(g['rules'])}개가 동작하지 않습니다. 감사 정책·에이전트 설정을 확인하세요"})
    listed = p["agents"].get("assets")   # B-55 이전 보고서에는 없다
    if listed and listed["critical_missing"]:
        names = ", ".join(m["name"] for m in listed["missing"] if m["grade"] == "critical")
        out.append({"level": "warn", "text": f"로그 수신이 없는 중요 시스템 {listed['critical_missing']}대: {names}. 에이전트 설치와 연결을 확인하세요"})
    if p["agents"]["offline"]:
        out.append({"level": "warn", "text": f"오프라인 PC {p['agents']['offline']:,}대"})
    tls = p.get("tls")   # B-31 이전 보고서에는 없다
    if tls and tls.get("enabled"):
        for err in tls["errors"]:
            out.append({"level": "bad", "text": f"보안 연결(TLS): {err}"})
        if tls["days_left"] is not None and 0 <= tls["days_left"] <= 30:   # 이미 만료면 위 오류 줄이 말한다
            out.append({"level": "bad" if tls["days_left"] <= 7 else "warn",
                        "text": f"서버 인증서가 {tls['days_left']}일 뒤 만료됩니다. 만료되면 에이전트가 로그를 보내지 못합니다. "
                                + ("갱신한 인증서 파일을 적용하려면 api 를 다시 시작하세요 (docker compose restart api)"
                                   if tls.get("restart_pending") else "python -m app.cli tls-renew 로 갱신하세요 (AIRGAP.md §13)")})
        if tls["plain_pcs"]:
            names = ", ".join(tls["plain_names"][:3]) + (f" 외 {tls['plain_pcs'] - 3:,}대" if tls["plain_pcs"] > 3 else "")
            out.append({"level": "warn", "text": f"평문으로 보내는 PC {tls['plain_pcs']:,}대: {names}. 새 설치 묶음(TLS)으로 다시 설치하세요"})
    out.extend(dbaccount.attention(p.get("db_account")))   # ADR-086 이전 보고서에는 없다
    clk = p["agents"].get("clock")   # B-57 이전 보고서에는 없다
    if clk and clk["server_suspect"]:
        out.append({"level": "bad", "text": f"시계: {clk['server_suspect']['text']}"})
    elif clk and clk["bad"]:
        bad = [o for o in clk["off"] if o["level"] == "bad"]
        out.append({"level": "warn", "text": f"시계가 5분 넘게 어긋난 PC {clk['bad']}대: "
                                             f"{', '.join(f'{o['host']}({o['text']})' for o in bad[:3])}. 시간 동기화를 확인하세요"})
    if p["retention"]["archives_missing"]:
        out.append({"level": "bad", "text": f"목록에 있는 보관 파일 {p['retention']['archives_missing']}개가 없습니다"})
    for warning in p["retention"].get("warnings") or []:
        out.append({"level": "warn", "text": f"보관기간: {warning}"})
    bad = integrity_bad_count(p["retention"]["last_integrity_check"])
    if bad:
        out.append({"level": "bad", "text": f"마지막 보관 파일 무결성 확인에서 문제 {bad}건"})
    out.extend(dict(n) for n in (p["retention"].get("audit_chain") or {}).get("notices") or [])   # B-71 이전 보고서에는 없다
    due = (p.get("rule_exceptions") or {}).get("review_due") or []   # B-46 이전 보고서에는 없다
    if due:
        out.append({"level": "warn", "text": f"검토일이 지난 알림 규칙 예외 {len(due)}건. 계속 필요한지 확인해 종료하거나 다시 설정하세요"})
    out.extend(review.attention(p.get("access_review")))   # B-72 2단계 이전 보고서에는 없다
    out.extend(inspection.attention(p.get("access_log_inspection")))   # B-72 3단계 이전 보고서에는 없다
    out.extend(quality.attention(p.get("ingest_quality")))   # B-56 이전 보고서에는 없다
    weak = (p.get("exports") or {}).get("weak_total")   # B-38 이전 보고서에는 없다
    if weak:
        out.append({"level": "warn", "text": f"사유가 짧은 개인정보 내려받기 {weak}건. 내려받은 사람과 목적을 확인하세요"})
    return sorted(out, key=lambda a: a["level"] != "bad")


EXCEPTION_SOON = timedelta(days=7)


async def _rule_exceptions(now: datetime) -> dict[str, Any]:
    open_ = [e for e in await repository.list_rule_exceptions()
             if e["ended_at"] is None and (e["expires_at"] is None or e["expires_at"] > now)]

    def row(e: dict[str, Any]) -> dict[str, Any]:
        return {"rule": e["rule"], "term": e["term"], "reason": e["reason"], "created_by": e["created_by"],
                "expires_at": _iso(e["expires_at"]), "review_at": _iso(e["review_at"])}
    return {
        "active": len(open_),
        "expiring": [row(e) for e in open_ if e["expires_at"] and e["expires_at"] <= now + EXCEPTION_SOON][:20],
        "review_due": [row(e) for e in open_ if e["review_at"] and e["review_at"] <= now][:20],
        "no_expiry": [row(e) for e in open_ if e["expires_at"] is None][:20],
    }


async def _exports(start: datetime, end: datetime) -> dict[str, Any]:
    rows = await repository.audit_exports(start, end)
    weak = [r for r in rows if weak_reason(r["reason"])]
    return {"total": len(rows), "weak_total": len(weak),
            "weak": [{"at": _iso(r["at"]), "actor": r["actor"], "action": r["action"], "reason": r["reason"] or "",
                      "rows": r["rows"]} for r in weak[:20]]}


async def build(kind: str, start: datetime, end: datetime, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    backup = await backups.backup_status(now)
    payload: dict[str, Any] = {
        "version": PAYLOAD_VERSION, "kind": kind, "title": report_title(kind, start, end),
        "period": {"start": _iso(start), "end": _iso(end), "label": period_label(kind, start, end),
                   "tz": display_zone().key},
        "generated_at": _iso(now),
        "events": await _events(kind, start, end),
        "security": await _security(start, end),
        "alerts": await _alerts(start, end),
        "agents": await _agents(now),
        "tls": await _tls(now),
        # DB 계정 (ADR-086) — 비밀번호 만료가 다가왔나, 감사 표가 앱 손에 닿나
        "db_account": await dbaccount.facts(now),
        # 수집 거절·격리 (B-40) — 에이전트 쪽 로그는 같은 출력이라 서버로 오지 못하니 여기서만 보인다
        "ingest": await repository.ingest_problem_counts(start, end),
        # 수집 품질 (B-56) — 들어오는데 해석이 깨진 것·늦게 오는 것 (PC·소스·채널마다, 날 단위)
        "ingest_quality": await repository.ingest_quality(start, end),
        # 알림 기능 자체 (ADR-045) — 보고서를 만든 시각 기준. 평가·전송이 멈췄으면 그 사이 알림은 오지 않았다
        "alerting": await _alerting(),
        # 관리 작업 요약 (B-36) — 관리자 행위 점검(ISMS 2.9.5)
        "admin": await _admin(start, end),
        # 개인정보 내려받기와 사유 (B-38) — 사유가 뜻이 없을 만큼 짧은 것은 따로
        "exports": await _exports(start, end),
        # 걸려 있는 알림 규칙 예외 (B-46) — 만료 임박·검토일 지남·만료 없음
        "rule_exceptions": await _rule_exceptions(now),
        # 권한 검토 (B-72 2단계, ISMS 2.5.6) — 주기를 넘겼나, 승인한 검토의 회수 결정이 아직 켜진 계정
        "access_review": await _access_review(now),
        # 접속기록 점검 (B-72 3단계, ISMS 2.9.5) — 계획 대비 빠진 회차
        "access_log_inspection": await inspection.overview(now, settings.access_log_inspection_days),
        "retention": await _retention(now),
        "backup": {"problems": backup["problems"],
                   "last_backup": _jsonable(backup["last_backup"]), "last_verify": _jsonable(backup["last_verify"]),
                   "last_verify_ok_at": _iso(backup["last_verify_ok_at"])},
    }
    payload["attention"] = _attention(payload)
    return payload


async def _access_review(now: datetime) -> dict[str, Any]:
    o = await review.overview(now, settings.access_review_days)
    return {**o, "last_approved_at": _iso(o["last_approved_at"])}


def _jsonable(row: dict | None) -> dict | None:
    return None if row is None else {k: _iso(v) if isinstance(v, datetime) else v for k, v in row.items()}
