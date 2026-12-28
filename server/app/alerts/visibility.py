"""알림의 조회 범위: 사용자 그룹으로 범위가 정해진 사용자에게 어떤 알림·무음이 보이는가 (ADR-025).

받는 곳의 자세한 것(메일 주소·연동 계정과 주소·전송 오류 문구)은 범위와 따로 관리 권한이 있는 사람에게만 (sees_targets).

알림은 이벤트가 아니라서 repository.scope_clause 를 쓸 수 없다. 규칙의 분류 조건과 대상(PC)으로 판단한다.
알림 이력·상세·처리·사이드바 숫자·무음 목록이 모두 이 함수를 쓴다 (한 곳에서만 고치기 위해).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..auth.service import User
from .builtin import ADMIN_RULE, BUILTIN_RULES, TARGET_DOWN_RULE
from .engine import engine

HIDDEN_ERROR = "상세 내용은 알림 규칙 관리 또는 환경설정 권한이 있는 사용자에게만 표시됩니다"


def sees_targets(user: User) -> bool:
    """받는 곳의 주소·계정과 전송 오류 문구(서버 주소·거절된 메일 주소가 들어 있음)를 볼 수 있나."""
    return user.can("settings.manage") or user.can("alerts.manage")


def scrub_deliveries(user: User, alert: dict[str, Any]) -> dict[str, Any]:
    """알림 한 줄에서 관리 권한이 없는 사람에게 전송 오류 문구를 가린다 — 상태(실패·재시도)는 남긴다. 건너뜀의 이유(무음·받을 수준)는
    주소가 없는 우리 문구라 그대로. 받는 곳을 다룬 내장 알림의 내용(마지막 오류·바뀐 접속처)도 첫 줄만."""
    if sees_targets(user):
        return alert
    for d in alert.get("deliveries") or []:
        if d["last_error"] and d["status"] != "skipped":
            d["last_error"] = HIDDEN_ERROR
    payload = alert.get("payload") or {}
    if alert["rule"] in (TARGET_DOWN_RULE, ADMIN_RULE) and "\n" in (payload.get("description") or ""):
        payload["description"] = payload["description"].split("\n", 1)[0] + f"\n- {HIDDEN_ERROR}"
    return alert


def scrub_problems(user: User, problems: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """알림 기능 상태(health.assess)의 문제 목록 — 관리 권한이 없으면 문장에 든 오류 문구를 가린다."""
    show = sees_targets(user)
    return [{**{k: v for k, v in p.items() if k != "error"},
             "text": p["text"] if show or not p.get("error") else p["text"].replace(p["error"], f"({HIDDEN_ERROR})")}
            for p in problems]


def public_target(user: User, target: dict[str, Any], recipients: int) -> dict[str, Any]:
    """알림 대상 한 곳(/api/alerts/config) — 관리 권한이 없으면 주소 대신 받는 사람 수만, 오류는 문구 없이."""
    if sees_targets(user):
        return target
    health = target["health"]
    return {**target, "target": f"수신자 {recipients}명" if target["type"] == "email" else "",
            "error": target["error"] and f"전송할 수 없습니다. {HIDDEN_ERROR}",
            "health": {**health, "last_error": health.get("last_error") and HIDDEN_ERROR}}


def _rule_categories(rule_name: str) -> set[str]:
    """규칙이 감시하는 분류 — match.category 뿐 아니라 검색 문장(match.query)의 category: 도 (Rule.categories)."""
    rule = next((r for r in engine.config.rules if r.name == rule_name), None)
    return set(rule.categories) if rule else set()


def alert_host(rule_name: str | None, key: str | None) -> str | None:
    """알림 대상 이름에서 PC 이름. 채널 끊김 규칙(stream_silent)의 대상은 'PC · 채널' 이라 PC 만 떼어 범위와 비교한다 —
    그대로 비교하면 'WS-02' 범위의 사용자가 'WS-02 · Security' 를 보지 못한다(와일드카드면 거꾸로 범위 밖 채널 이름을 본다)."""
    rule = next((r for r in engine.config.rules if r.name == rule_name), None)
    # 규칙을 지우거나 이름을 바꿨으면 종류를 모른다 — 'PC · 채널' 모양이면 PC 부분으로(와일드카드 범위가 채널 글자에 맞지 않게, 검토)
    if key and " · " in key and (rule is None or rule.kind == "stream_silent"):
        return key.rsplit(" · ", 1)[0]
    return key


def alert_visible(user: User, alert: dict[str, Any]) -> bool:
    """조회 범위가 있는 사용자: 그 범위의 분류를 감시하는 규칙이거나, 대상(PC)이 범위의 PC 패턴에 맞는 알림만."""
    if user.scopes is None:
        return True
    if alert["rule"] in BUILTIN_RULES:   # 설정 변경 등 내장 알림은 이 시스템 관리 정보 — 범위가 없는 사용자만 (ADR-043)
        return False
    if alert.get("kind") == "correlation":   # 상관 알림 (B-67 2단계) — 알림에 남은 종류로(규칙을 지우거나 이름을 바꿔도, 마이그레이션 047)
        return False
    cats = _rule_categories(alert["rule"])
    rule = next((r for r in engine.config.rules if r.name == alert["rule"]), None)
    if rule is not None and rule.kind == "correlation":
        # 상관 알림 (B-67 2단계)은 여러 규칙·PC 의 알림을 묶는다 — 범위가 없는 사용자만. 규칙을 지우거나 이름을 바꿔도 대상 이름이
        # 'PC DC-01' 처럼 종류가 앞에 붙어 PC 패턴에 맞지 않는다(분류 범위는 규칙 분류가 없어 맞지 않는다)
        return False
    # 처음 보는 값(B-47): 대상 이름은 값 조합 — PC 는 payload.terms.host. 목록·숫자·처리는 그 값만 뽑은 terms_host 로(같은 판단,
    # 검토에서 재현: 상세에서는 보이는데 목록·확인·해결에서는 빠졌다). 규칙을 지우거나 이름을 바꿔도 같게 값이 있으면 그것으로.
    # 없으면(몰려온 묶음) PC 범위 사용자에게 안 보임
    terms_host = alert.get("terms_host") or ((alert.get("payload") or {}).get("terms") or {}).get("host")
    if terms_host or (rule is not None and rule.kind == "new_terms"):
        host = terms_host
    else:
        host = alert_host(alert["rule"], alert["group_key"])
    for scope in user.scopes:
        cat_ok = not scope.categories or bool(cats & set(scope.categories))
        host_ok = scope.allows_host(host)
        if cat_ok and host_ok:
            return True
    return False


def entity_host_visible(user: User, rule_name: str, host: str) -> bool:
    """알림의 개체 PC (B-67) 하나가 이 사용자에게 보이는가 — 그 규칙의 분류로 그 PC 를 볼 수 있는 범위가 있을 때만(alert_visible 과 같은 판단)."""
    if user.scopes is None:
        return True
    cats = _rule_categories(rule_name)
    return any((not s.categories or bool(cats & set(s.categories))) and s.allows_host(host) for s in user.scopes)


def scrub_entities(user: User, alert: dict[str, Any]) -> dict[str, Any]:
    """알림의 개체 PC 중 이 사용자가 볼 수 없는 것을 뺀다 (B-67). 처음 보는 값 알림은 그 값을 본 PC 를 모두 개체로 두므로(관련 알림이
    이어지게) 알림의 PC 만 보는 사용자에게 범위 밖 PC 이름이 상세·목록·관련 알림으로 보였다(검토에서 재현 — 표본을 그 PC 것만 두는 것과
    같은 이유). 저장은 그대로 두고 읽을 때 사람마다 거른다. 계정·IP 는 대상 이름·표본처럼 그대로. 전송 오류 문구도 여기서 가린다
    (scrub_deliveries) — 알림을 돌려주는 API 가 모두 이 함수를 거친다."""
    scrub_deliveries(user, alert)
    if user.scopes is None:
        return alert
    for key in ("entity_hosts", "shared_host"):
        if alert.get(key):
            alert[key] = [h for h in alert[key] if entity_host_visible(user, alert["rule"], h)]
    return alert


def silence_visible(user: User, silence: dict[str, Any]) -> bool:
    """조회 범위가 있는 사용자에게는 '내 알림에 걸릴 수 있는' 무음만 보인다 (범위 밖 PC 이름·사유가 새지 않게).
    - 모든 규칙·모든 대상: 누구에게나 (내 알림도 막으므로)
    - 대상만 정함(모든 규칙): 그 대상이 내 PC 범위에 들 때
    - 규칙만 정함(모든 대상): 그 규칙의 분류가 내 범위에 들 때
    - 둘 다 정함: 그 알림이 보일 때"""
    if user.scopes is None:
        return True
    rule, key = silence["rule"], silence["group_key"]
    if rule is None and key is None:
        return True
    if rule is None:
        return any(scope.allows_host(key) for scope in user.scopes)
    if key is None:
        cats = _rule_categories(rule)
        return any(not scope.categories or bool(cats & set(scope.categories)) for scope in user.scopes)
    return alert_visible(user, _as_alert(silence))


def _as_alert(silence: dict[str, Any]) -> dict[str, Any]:
    """규칙·대상을 정한 무음을 알림처럼. PC 로만 맞추는 무음(host_only — 범위가 정해진 사용자가 건 것)은 대상 자리가 PC 라 PC 로 본다
    (처음 보는 값 규칙도 그 PC 의 알림에만 걸린다). 관리자가 건 처음 보는 값 규칙의 무음은 값 조합으로도 맞아 모든 PC 에 걸리므로
    범위가 정해진 사용자에게 안 보인다 — PC 모양인 값(계정 'ws-ops'·IP)으로 범위 밖 PC 의 알림을 막을 수 있었다(검토에서 재현)."""
    rule = next((r for r in engine.config.rules if r.name == silence["rule"]), None)
    if silence.get("host_only") and rule is not None and rule.kind == "new_terms":
        return {"rule": silence["rule"], "group_key": silence["group_key"], "terms_host": silence["group_key"]}
    return silence   # 다른 규칙은 알림처럼(채널 끊김 'PC · 채널' 은 alert_host 가 PC 를 뗀다)


def silence_target_visible(user: User, rule: str | None, group_key: str | None, host_only: bool = True) -> bool:
    """무음을 걸고 풀 수 있는 범위(routers/alerts._check_silence_scope) — 규칙·대상 한 개, 위와 같은 판단. 범위가 정해진 사용자가
    거는 무음은 PC 로만 맞춘다(host_only)."""
    if user.scopes is None:
        return True
    return rule is not None and group_key is not None and alert_visible(
        user, _as_alert({"rule": rule, "group_key": group_key, "host_only": host_only}))


def scrub_silence(user: User, silence: dict[str, Any], alert: dict[str, Any] | None = None) -> dict[str, Any]:
    """범위가 있는 사용자에게 넓은 무음의 '보내지 않은 알림 수'는 감춘다 — 범위 밖 알림까지 센 숫자라서.
    볼 수 없는 무음(처음 보는 값 알림이 여러 PC 의 점검 무음에 걸렸을 때 다른 PC 의 것)은 무음이었다는 것과 기간만 —
    범위 밖 PC 이름·사유·건 사람이 알림 상세로 샜다(검토에서 재현)."""
    # 이 알림의 규칙·대상 그대로 건 무음은 보인다(알림을 보는 사람에게 새 정보가 아니다 — '다른 대상'이라 하면 틀린 말이었다, 검토)
    own = alert is not None and silence["rule"] in (None, alert["rule"]) and silence["group_key"] in (None, alert["group_key"])
    if user.scopes is not None and not own and not silence_visible(user, silence):
        return {"id": silence["id"], "starts_at": silence["starts_at"], "ends_at": silence["ends_at"], "rule": None,
                "group_key": None, "reason": None, "created_by": None, "suppressed": None, "hidden": True}
    if user.scopes is not None and (silence["rule"] is None or silence["group_key"] is None):
        return {**silence, "suppressed": None}
    return silence


def alert_stats_for(user: User, groups: list[dict[str, Any]]) -> dict[str, Any]:
    """repository.alert_rule_groups 결과 → repository.alert_stats 와 같은 모양(by_rule·by_severity·last_fired)을
    이 사용자에게 보이는 알림만으로 (B-27 — 범위가 있는 사용자가 심각도별·규칙별 수로 병원 전체 규모를 짐작하지 않게)."""
    by_rule: dict[str, dict[str, Any]] = {}
    by_severity: Counter[str] = Counter()
    last_fired: dict[str, Any] = {}
    for g in groups:
        if not alert_visible(user, g):
            continue
        rule = g["rule"]
        if g["n"]:
            cur = by_rule.setdefault(rule, {"n": 0, "last_fired_at": None})
            cur["n"] += g["n"]
            cur["last_fired_at"] = max(filter(None, (cur["last_fired_at"], g["last_recent"])), default=None)
            by_severity[g["severity"]] += g["n"]
        last_fired[rule] = max(filter(None, (last_fired.get(rule), g["last_ever"])), default=None)
    return {"by_rule": by_rule, "by_severity": dict(by_severity), "last_fired": last_fired}


def count_by_status(user: User, groups: list[dict[str, Any]]) -> dict[str, int]:
    """repository.alert_group_counts 결과 → 이 사용자에게 보이는 알림의 상태별 수."""
    counts: Counter[str] = Counter({"open": 0, "acked": 0, "resolved": 0})
    for g in groups:
        if alert_visible(user, g):
            counts[g["status"]] += g["n"]
    return dict(counts)
