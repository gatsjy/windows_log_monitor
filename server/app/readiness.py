"""운영 준비도 점검표 (BACKLOG B-75): 아직 안 된 것을 한 화면에.

1~2명이고 보안 전문가가 아닌 팀은 무엇이 아직 안 됐는지 모른다 — 신호가 사용자·알림·환경설정·수집 PC·로그 보관 화면과 서버 로그에
흩어져 있다. 여기서는 새로 판단하지 않고 각 화면·점검 보고서가 쓰는 원천(health, backups, coverage, 시험 전송 기록, 보관기간 경고 …)을
모아 빨강·노랑·초록으로 보인다. AIRGAP.md §9 설치 확인 체크리스트를 화면으로 옮긴 효과도 있다.

collect() 가 사실을 모으고 judge() 가 판정한다(판정은 DB 없이 시험).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from . import clock, db, inspection, partitions, quality, repository, tlsutil
from .auth import review
from .config import settings

TEST_LOOKBACK = timedelta(days=8)       # 받는 곳 시험 전송 — 매주 정기 시험(B-34) + 하루
CHANGE_LOOKBACK = timedelta(days=7)
CERT_WARN_DAYS, CERT_BAD_DAYS = 30, 7


@dataclass
class Item:
    key: str
    group: str
    label: str
    status: str            # ok | warn | bad | skip
    detail: str
    link: str = ""         # 고치는 화면 (#/…)
    doc: str = ""          # 문서 (AIRGAP.md 절 등)


def _dormant(users: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    days = settings.dormant_days
    if days <= 0:
        return {"days": 0, "soon": [], "kept": []}
    active = [u for u in users if u["is_active"] and u["last_used"] is not None]
    return {"days": days,
            "soon": sorted(u["username"] for u in active if now - timedelta(days=days) <= u["last_used"] < now - timedelta(days=days - 14)),
            "kept": sorted(u["username"] for u in active if u["role"] == "admin" and u["last_used"] < now - timedelta(days=days))}


def _names(names: list[str], limit: int = 5) -> str:
    shown = ", ".join(names[:limit])
    return shown + (f" 외 {len(names) - limit}" if len(names) > limit else "")


async def _account_index() -> dict[str, Any]:
    async with await db.connect_autocommit() as conn:
        return {k: v for k, v in (await partitions.account_index_status(conn)).items() if k != "missing"}


async def collect(now: datetime | None = None) -> dict[str, Any]:
    from . import assets, integrity
    from .alerts import coverage, health
    from .alerts.engine import engine
    from .alerts.targets import load_notifiers, smtp_config
    from .alerts.watchdog import watchdog
    from .backups import backup_status
    from .reports import config as report_config

    now = now or datetime.now(UTC)
    users = await db.fetch_all("SELECT username, role, is_active, must_change_password, mfa_enabled_at,"
                               " GREATEST(last_login_at, reenabled_at, created_at) AS last_used FROM users")
    rules = engine.config.rules
    enabled = [r for r in rules if r.enabled]
    fallback = await watchdog.recipients()
    delivery = engine.config.delivery_targets()   # 경로로만 받는 곳도 (B-26 검토)
    used = sorted(set(delivery) | set(fallback))
    notifiers, errors = await load_notifiers()
    smtp, _ = await smtp_config()
    agents = await repository.agents(now - timedelta(days=7))
    tls = tlsutil.status(settings, now)
    return {
        "admins": [u for u in users if u["role"] == "admin" and u["is_active"]],
        "mfa_required": settings.mfa_required, "secret_key": bool(settings.secret_key),
        "example_secrets": settings.example_secrets, "db_superuser": await db.role_is_superuser(),
        "health": await health.current(now, fresh=True),
        "enabled_rules": len(enabled),
        "observing": [r.name for r in enabled if r.mode == "observe"],   # 관찰 모드 (B-52) — 기록만, 보내지 않음
        "dormant": _dormant(users, now),   # 장기 미사용 (B-72)
        "access_review": await review.overview(now, settings.access_review_days),   # 권한 검토 (B-72 2단계)
        "access_log_inspection": await inspection.overview(now, settings.access_log_inspection_days),   # 접속기록 점검 (B-72 3단계)
        "clock": clock.assess(agents),   # 시계 차이 (B-57)
        "unknown_targets": sorted({n for n in delivery if n not in notifiers and n not in errors}),
        "broken_targets": {n: e for n, e in errors.items() if n in used},
        "used_targets": used, "fallback": fallback,
        "email_targets": sorted(n for n in used if getattr(notifiers.get(n), "type", "") == "email"),
        "smtp_host": smtp.host,
        "tests": await repository.latest_target_tests(used, now - TEST_LOOKBACK),
        "report_targets": (await report_config.load())["targets"],
        "tls": {"enabled": tls.enabled, "days_left": tls.days_left,
                "errors": [text for level, text in tls.problems if level == "error"]},
        "plain_pcs": sorted(a["host"] for a in agents if a.get("last_transport") in ("plain", "web")),
        "ingest_plain": settings.ingest_plain,
        "offline_pcs": sorted(a["host"] for a in agents if a["silent_sec"] > settings.heartbeat_stale_sec),
        "silent_streams": len(await repository.silent_streams(now)),
        # 수집 품질 (B-56) — 어제·오늘 (날마다 정오가 기간 안인 날을 센다)
        "ingest_quality": await repository.ingest_quality(now - timedelta(days=1, hours=12), now + timedelta(hours=12)),
        "assets": {k: v for k, v in (await assets.coverage(now)).items() if k != "items"},
        "coverage_gaps": coverage.gaps(rules, await coverage.current(rules, now)),
        "retention_warnings": partitions.retention_warnings(),
        "account_index": await _account_index(),
        "backup": await backup_status(now),
        "replica": settings.replica,
        "integrity": (await integrity.status(now))["notices"],
        "weakened": [v for v in await repository.report_config_changes(now - CHANGE_LOOKBACK, now) if v["weakened"]],
    }


def judge(f: dict[str, Any]) -> list[Item]:
    items: list[Item] = []
    add = items.append

    # ------------------------------------------------------------ 계정
    admins = f["admins"]
    temp = [a["username"] for a in admins if a["must_change_password"]]
    add(Item("admin_password", "계정", "첫 관리자 비밀번호",
             "bad" if temp else "ok",
             f"임시 비밀번호를 아직 바꾸지 않은 관리자: {_names(temp)}" if temp else "임시 비밀번호를 쓰는 관리자가 없습니다",
             "#/users", "AIRGAP.md §7.3"))
    personal = [a["username"] for a in admins if a["username"] != "admin"]
    add(Item("personal_admins", "계정", "담당자별 관리자 계정",
             "ok" if personal else "warn",
             f"개인 관리자 계정 {len(personal)}개 ({_names(personal)}) — 공용 admin 은 비상용으로"
             if personal else "관리자가 공용 admin 하나뿐입니다 — 누가 했는지 감사로그로 가릴 수 있게 담당자별 계정을 만드세요",
             "#/users", "AIRGAP.md §7.3, ISMS 2.5.1"))
    if f["mfa_required"] != "off" and not f["secret_key"]:
        status, detail = "bad", "WLM_SECRET_KEY 가 없어 2단계 인증을 쓸 수 없습니다 (.env)"
    elif f["mfa_required"] == "off":
        status, detail = "warn", "2단계 인증이 필수가 아닙니다 (WLM_MFA_REQUIRED=off) — 관리자는 켜 두세요"
    else:
        missing = [a["username"] for a in admins if a["mfa_enabled_at"] is None]
        status = "warn" if missing else "ok"
        detail = (f"아직 등록하지 않은 관리자: {_names(missing)} (다음 로그인 때 등록 화면)" if missing
                  else f"관리자 {len(admins)}명 모두 등록 (필수: {f['mfa_required']})")
    add(Item("mfa", "계정", "2단계 인증", status, detail, "#/users", "ADR-049, ISMS 2.5.x"))
    d = f.get("dormant") or {"days": 0, "soon": [], "kept": []}
    if d["days"] <= 0:
        status, detail = "warn", "장기 미사용 계정 잠금이 꺼져 있습니다 (WLM_DORMANT_DAYS=0) — 퇴직·이동한 계정이 남습니다"
    elif d["kept"]:
        status, detail = "warn", (f"{d['days']}일 넘게 쓰지 않은 마지막 관리자 {_names(d['kept'])} 는 잠그지 않았습니다 — 담당 관리자 계정을 "
                                  "만들고 로그인하세요")
    elif d["soon"]:
        status, detail = "warn", f"14일 안에 장기 미사용으로 꺼질 계정: {_names(d['soon'])}"
    else:
        status, detail = "ok", f"{d['days']}일 동안 로그인하지 않은 계정은 매일 정리 때 자동으로 끕니다"
    add(Item("dormant", "계정", "장기 미사용 계정", status, detail, "#/users", "B-72, ISMS 2.5.6"))
    ar = f.get("access_review")
    if ar is not None:
        problems = review.attention(ar)
        # 문제가 먼저 — 주기를 끄면(0) 주기 알림만 없어지고, 승인한 회수인데 켜진 계정은 그대로 알린다(보고서와 같게, 검토에서 재현)
        if problems:
            status, detail = ("bad" if any(p["level"] == "bad" for p in problems) else "warn"), " / ".join(p["text"] for p in problems)
        elif not ar["days"]:
            status, detail = "skip", "권한 검토 주기를 정하지 않았습니다 (WLM_ACCESS_REVIEW_DAYS=0 — 내부 관리계획에 따라 따로 점검)"
        else:
            status, detail = "ok", f"마지막 승인 {ar['age_days']}일 전('{ar['last_title']}') — 주기 {ar['days']}일"
        if ar["in_progress"] and status != "skip":
            detail += f" · 진행 중: {_names(ar['in_progress'], 2)}"
        add(Item("access_review", "계정", "권한 검토", status, detail, "#/users/reviews", "B-72, ISMS 2.5.6"))
    # 서버의 .env·DB 역할이라 고치는 화면이 없다(link 없음). 개발 스택은 원래 이렇게 돈다 — 문구가 운영과 개발을 가른다
    examples = f.get("example_secrets") or []
    add(Item("example_secrets", "계정", "비밀값 (.env)", "bad" if examples else "ok",
             f"저장소에 공개된 예시 값을 그대로 씁니다: {', '.join(examples)} — 운영 서버면 무작위 값으로 바꾸세요"
             "(.env 만 고치면 접속이 끊기는 값이 있습니다 — 순서는 아래 문서). 개발 서버면 그대로 두어도 됩니다"
             if examples else "수집 키·DB 비밀번호·암호화 키에 공개된 예시 값이 없습니다", "", "AIRGAP.md §12 '예시 비밀값 바꾸기', ISMS 2.7.2"))
    superuser = f.get("db_superuser", False)
    add(Item("db_role", "계정", "앱의 DB 역할", "warn" if superuser else "ok",
             "앱이 DB 관리자(슈퍼유저) 역할로 접속합니다 — 운영 서버면 새 묶음의 install.sh --upgrade 를 실행해 일반 역할로 나누세요."
             " 개발 서버면 그대로 두어도 됩니다"
             if superuser else "앱은 관리자 권한이 없는 DB 역할로 접속합니다", "", "AIRGAP.md §10, ISMS 2.5.5"))
    li = f.get("access_log_inspection")
    if li is not None:   # 접속기록 점검 (B-72 3단계)
        problems = inspection.attention(li)
        if problems:
            status, detail = "warn", problems[0]["text"]
        elif not li["days"]:
            status, detail = "skip", "접속기록 점검 주기를 정하지 않았습니다 (WLM_ACCESS_LOG_INSPECTION_DAYS=0)"
        else:
            status, detail = "ok", f"마지막 승인 '{li['last_title']}' — 주기 {li['days']}일"
        if li["in_progress"] and status != "skip":
            detail += f" · 진행 중: {_names(li['in_progress'], 2)}"
        add(Item("access_log_inspection", "보관", "접속기록 점검", status, detail, "#/reports/inspections", "B-72, ISMS 2.9.5"))

    # ------------------------------------------------------------ 알림
    h = f["health"]
    add(Item("alerting", "알림", "알림 기능 상태",
             {"down": "bad", "warn": "warn"}.get(h["status"], "ok"),
             "; ".join(p["text"] for p in h["problems"][:3]) or "평가·전송이 정상입니다", "#/alerts", "AIRGAP.md §9 7-1"))
    if not f["enabled_rules"] or not f["used_targets"]:
        add(Item("targets", "알림", "알림 받는 곳", "bad", "켜진 규칙이나 받는 곳이 없습니다 — 알림이 아무에게도 가지 않습니다",
                 "#/alerts/rules", "PROJECT.md §6"))
    else:
        problems = []
        if f["unknown_targets"]:
            problems.append(("bad", f"규칙이 쓰는데 없는 받는 곳: {_names(f['unknown_targets'])}"))
        for name, error in sorted(f["broken_targets"].items()):
            problems.append(("bad", f"'{name}' 을(를) 쓸 수 없음: {error[:120]}"))
        failed = sorted(n for n, t in f["tests"].items() if not t["ok"])
        never = sorted(n for n in f["used_targets"] if n not in f["tests"])
        if failed:
            problems.append(("bad", f"마지막 시험 전송이 실패한 곳: {_names(failed)}"))
        if never:
            problems.append(("warn", f"8일 안에 시험 전송한 적 없는 곳: {_names(never)} — 알림 > 알림 대상 > 테스트 발송"))
        status = "bad" if any(level == "bad" for level, _ in problems) else "warn" if problems else "ok"
        add(Item("targets", "알림", "알림 받는 곳 시험", status,
                 "; ".join(text for _, text in problems) or f"받는 곳 {len(f['used_targets'])}곳 모두 8일 안에 시험 전송 성공",
                 "#/alerts/targets", "AIRGAP.md §9 7, B-34"))
    if f["email_targets"]:
        add(Item("smtp", "알림", "메일 서버", "ok" if f["smtp_host"] else "bad",
                 f"메일 서버 {f['smtp_host']}" if f["smtp_host"]
                 else f"메일 서버가 없는데 수신 그룹({_names(f['email_targets'])})으로 알림을 보냅니다",
                 "#/settings/smtp", "AIRGAP.md §9 6"))
    add(Item("fallback", "알림", "알림 기능 문제를 받을 곳", "ok" if f["fallback"] else "warn",
             f"{_names(f['fallback'])} — 엔진 멈춤·전송 실패를 여기로" if f["fallback"]
             else "없습니다 — 메일이 멈춘 것을 메일로는 알 수 없으니 메신저 웹훅 하나를 settings.fallback_notify 나 점검 보고서 받는 곳에",
             "#/settings/reports", "ADR-045"))
    add(Item("report", "알림", "점검 보고서 받는 곳", "ok" if f["report_targets"] else "warn",
             _names(f["report_targets"]) if f["report_targets"] else "정한 곳이 없어 일간·주간 보고서가 아무에게도 가지 않습니다",
             "#/settings/reports", "ISMS 2.9.5"))

    # ------------------------------------------------------------ 수집
    t = f["tls"]
    if not t["enabled"]:
        status, detail = "warn", "화면·수집이 평문입니다 (WLM_TLS=off) — 사내망이라도 비밀번호·로그가 그대로 흐릅니다"
    elif t["errors"]:
        status, detail = "bad", "; ".join(t["errors"][:2])
    elif t["days_left"] is not None and t["days_left"] < CERT_BAD_DAYS:
        status, detail = "bad", f"서버 인증서가 {t['days_left']}일 뒤 만료됩니다 — tls-renew"
    elif t["days_left"] is not None and t["days_left"] < CERT_WARN_DAYS:
        status, detail = "warn", f"서버 인증서가 {t['days_left']}일 뒤 만료됩니다 — tls-renew"
    elif f["plain_pcs"] and f["ingest_plain"]:
        status, detail = "warn", (f"아직 평문으로 보내는 PC {len(f['plain_pcs'])}대: {_names(f['plain_pcs'])} — 새 설치 묶음으로 다시 설치한 뒤"
                                  " WLM_INGEST_PLAIN=off")
    else:
        status, detail = "ok", "화면·수집 모두 TLS" + (f" (인증서 D-{t['days_left']})" if t["days_left"] is not None else "")
    add(Item("tls", "수집", "전송 구간 암호화 (TLS)", status, detail, "#/agents", "AIRGAP.md §7.5, ISMS 2.7.1"))
    gaps = f["coverage_gaps"]
    add(Item("coverage", "수집", "규칙이 보는 데이터", "warn" if gaps else "ok",
             "; ".join(f"{g['channel']} 을(를) 보내지 않는 PC {g['total']}대 ({_names(g['hosts'], 3)})" for g in gaps[:3])
             or "켜진 규칙이 보는 채널을 모든 대상 PC 가 보냅니다", "#/alerts/rules", "ISMS.md '수집 측 권장 설정', B-37"))
    agent_problems = []
    if f["offline_pcs"]:
        agent_problems.append(f"연락이 끊긴 PC {len(f['offline_pcs'])}대 ({_names(f['offline_pcs'], 3)})")
    if f["silent_streams"]:
        agent_problems.append(f"늘 오던 로그가 끊긴 채널 {f['silent_streams']}개")
    add(Item("agents", "수집", "수집 PC", "warn" if agent_problems else "ok",
             "; ".join(agent_problems) or "최근 7일 수집 PC 가 모두 들어오고 있습니다", "#/agents", "AIRGAP.md §9 4"))
    ls = f.get("assets") or {"total": 0}
    if not ls["total"]:
        status, detail = "warn", "수집 대상 목록이 없습니다 — 에이전트를 설치하지 않은 서버는 어디에도 나타나지 않습니다 (수집 PC 화면에서 목록 붙여 넣기)"
    elif ls["missing_total"]:
        status = "bad" if ls["critical_missing"] else "warn"
        detail = (f"목록의 {ls['total']}대 중 로그가 오지 않는 시스템 {ls['missing_total']}대(중요 {ls['critical_missing']}대): "
                  + _names([m["name"] for m in ls["missing"]]))
    else:
        status, detail = "ok", f"목록의 {ls['total']}대가 모두 로그를 보내고 있습니다"
    add(Item("assets", "수집", "수집 대상 대조", status, detail, "#/agents", "BACKLOG B-55, ISMS 2.9.4"))
    if "ingest_quality" in f:   # 수집 품질 (B-56) — 들어오는데 해석이 깨진 것
        problems = quality.attention(f["ingest_quality"])
        add(Item("ingest_quality", "수집", "수집 품질 (어제·오늘)", "warn" if problems else "ok",
                 " / ".join(p["text"] for p in problems[:3]) or "해석 오류·원문 그대로·템플릿 불일치·미래 시각 로그가 없습니다",
                 "#/agents", "BACKLOG B-56, ISMS 2.9.4"))

    # 시계 차이 (B-57) — 로그 시각이 틀리면 검색·알림 구간·사고 시간선이 어긋난다
    clk = f.get("clock") or {"known": 0, "off": [], "bad": 0, "warn": 0, "server_suspect": None}
    if clk["server_suspect"]:
        add(Item("clock", "수집", "시계 (PC·서버)", "bad", clk["server_suspect"]["text"], "#/agents", "ISMS 2.9.6"))
    elif not clk["known"]:
        add(Item("clock", "수집", "시계 (PC·서버)", "skip", "시계를 알려 준 PC 가 없습니다 (최근 30분 하트비트)", "#/agents", "ISMS 2.9.6"))
    else:
        add(Item("clock", "수집", "시계 (PC·서버)", "bad" if clk["bad"] else "warn" if clk["warn"] else "ok",
                 f"{len(clk['off'])}대가 1분 넘게 어긋남: {_names([f'{o['host']} {o['text']}' for o in clk['off']], 3)}"
                 if clk["off"] else f"PC {clk['known']}대의 시계가 서버와 1분 안에서 맞습니다", "#/agents", "ISMS 2.9.6"))

    # ------------------------------------------------------------ 보관
    add(Item("retention", "보관", "법정 보관기간", "bad" if f["retention_warnings"] else "ok",
             "; ".join(f["retention_warnings"]) or "로그·감사로그 보관기간이 법정 최소 이상입니다",
             "#/settings/retention", "ISMS.md 법령 근거, ADR-040"))
    ix = f.get("account_index")   # 옛 보고서·준비도 자료에는 없다
    if ix and ix["valid"] is False:
        add(Item("account_index", "보관", "계정 표기 색인", "warn",
                 f"월 파티션 {ix['attached']}/{ix['partitions']}개 완료 — 서버가 뒤에서 만드는 중입니다(한 시간마다). 그동안 account: 검색이 느릴 수 있습니다",
                 "#/events", "BACKLOG B-54, ADR-062"))
    b = f["backup"]
    backup_problems = [p for p in b["problems"] if "복제" not in p]
    add(Item("backup", "보관", "DB 백업·복구 시험", "bad" if backup_problems else "ok",
             "; ".join(backup_problems[:2]) or "백업과 복구 시험이 정상입니다", "#/settings/retention", "AIRGAP.md §11, ISMS 2.9.3"))
    replica_problems = [p for p in b["problems"] if "복제" in p]
    if not f["replica"]:
        status, detail = "warn", "백업·보관 파일이 이 서버 디스크에만 있습니다 — 서버 장애·랜섬웨어 때 같이 잃습니다 (WLM_REPLICA=on)"
    else:
        status, detail = ("bad", "; ".join(replica_problems[:2])) if replica_problems else ("ok", "외부 저장소 복제가 정상입니다")
    add(Item("replica", "보관", "외부 저장소 복제", status, detail, "#/settings/retention", "AIRGAP.md §11, ADR-047"))
    notices = f.get("integrity") or []
    worst = "bad" if any(n["level"] == "bad" for n in notices) else "warn" if notices else "ok"
    add(Item("audit_chain", "보관", "감사로그 위·변조 증명", worst,
             "; ".join(n["text"] for n in notices[:2]) or "매일 검증·앵커가 정상입니다",
             "#/settings/retention", "ADR-050, ISMS 2.9.4"))

    observing = f.get("observing", [])
    add(Item("observing", "알림", "관찰 모드 규칙", "warn" if observing else "ok",
             f"{len(observing)}개가 알림을 기록만 하고 보내지 않습니다: {_names(observing)} — 오탐을 확인했으면 '관찰 끝내기'"
             if observing else "모든 켜진 규칙이 알림을 보냅니다", "#/alerts/rules", "B-52"))

    # ------------------------------------------------------------ 변경 감시
    weak = f["weakened"]
    add(Item("weakened", "변경 감시", "탐지를 약하게 한 변경 (7일)", "warn" if weak else "ok",
             f"판본 {len(weak)}개 — {_names([f'#{v['id']} {v['actor']}' for v in weak], 3)}. 의도한 변경인지 확인하세요"
             if weak else "최근 7일 동안 탐지를 약하게 한 설정 변경이 없습니다", "#/audit?action=alerts.config.", "ADR-043"))
    return items


async def checklist(now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    items = judge(await collect(now))
    summary = {s: sum(1 for i in items if i.status == s) for s in ("bad", "warn", "ok")}
    return {"checked_at": now, "summary": summary, "items": [asdict(i) for i in items]}
