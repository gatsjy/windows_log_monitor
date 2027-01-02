"""앱이 쓰는 DB 계정의 상태 — 운영 준비도·점검 보고서·서버 로그 공용 (ADR-086, docs/DB-SECURITY.md).

계정과 권한은 서버에서 deploy/db/harden.sh 가 정한다. 여기서는 앱이 자기 자리에서 볼 수 있는 것만 본다:
관리자로 접속하는지, 감사 표가 앱 손에 닿는지, 비밀번호 사용기간이 얼마나 남았는지.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from . import db

WARN_DAYS, BAD_DAYS = 30, 7   # 서버 인증서 만료(readiness·reports)와 같게


async def facts(now: datetime | None = None) -> dict[str, Any]:
    """superuser = 앱이 관리자(슈퍼유저)로 접속. audit_sealed = 감사 표의 주인이 앱 쪽 역할이 아님(트리거를 끄거나 표를 지울 수 없음).
    passwords = 사용기간이 정해진 계정과 남은 날. 지나면 그 계정으로 새로 접속하지 못해 수집·화면이(백업 계정이면 백업이) 멈춘다."""
    now = now or datetime.now(UTC)
    row = await db.fetch_one("SELECT current_setting('is_superuser') = 'on' AS superuser,"   # pg_roles 의 rolsuper 는 관리자만 본다 (D-11)
                             " NOT pg_has_role(current_user, relowner, 'MEMBER') AS audit_sealed"
                             " FROM pg_class WHERE oid = 'audit_log'::regclass")
    # isfinite: '무한대'(제한 없음)는 psycopg 가 datetime 으로 바꾸지 못한다
    rows = await db.fetch_all("SELECT rolname AS name, rolvaliduntil AS until FROM pg_roles"
                              " WHERE rolname IN (session_user, session_user || '_backup') AND isfinite(rolvaliduntil)"
                              " ORDER BY rolvaliduntil, rolname")
    return {"superuser": bool(row and row["superuser"]), "audit_sealed": bool(row and row["audit_sealed"]),
            "passwords": [{"name": r["name"], "days_left": (r["until"] - now).days} for r in rows]}


def attention(f: dict[str, Any] | None) -> list[dict[str, str]]:
    """점검이 필요한 것. 관리자로 접속하는 서버(개발·0.9.1 이하)는 역할이 나뉘지 않은 것이라 준비도의 'DB 역할'이 따로 말한다."""
    if not f or f["superuser"]:
        return []
    out = []
    if not f["audit_sealed"]:
        out.append({"level": "warn", "text": "앱의 DB 계정으로 감사 로그 표를 변경할 수 있습니다. 서버에서 deploy/db/harden.sh 를 다시 실행하세요"})
    for p in f["passwords"]:
        if p["days_left"] < WARN_DAYS:
            when = "만료되었습니다" if p["days_left"] < 0 else f"{p['days_left']}일 뒤 만료됩니다"
            out.append({"level": "bad" if p["days_left"] < BAD_DAYS else "warn",
                        "text": f"DB 계정 {p['name']} 의 비밀번호가 {when}. 서버에서 deploy/db/rotate-password.sh 로 변경하세요"})
    return out
