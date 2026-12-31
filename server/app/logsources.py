"""PC 마다 IIS·SQL Server 로그가 들어오는지 판단 — 수집 PC 화면(GET /api/agents 의 log_sources).

'IIS 로그가 왜 안 들어오나'를 서버에서 가릴 수 있게 두 가지를 함께 본다: 에이전트가 하트비트로 알린 수집 상태(agents.meta 의 iis·mssql,
설정 0.5.0 부터)와 그 소스를 마지막으로 받은 때(agent_streams). 옛 에이전트·Linux 는 상태를 보내지 않으므로 받은 때만으로 본다.
DB 를 부르지 않는다 — 조회는 repository.log_source_last.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Any

from .repository import STREAM_KEEP_DAYS

KINDS = ("iis", "mssql")     # agent_streams 의 source 이름이면서 하트비트의 칸 이름
# on 수집 중 · off 이 PC 에 IIS·SQL Server 가 없음 · available 있는데 고르지 않음 · missing 있고 골랐는데 로그 위치를 못 찾음 (install.ps1 이 정한다)
STATES = ("on", "off", "available", "missing")
RECENT = timedelta(hours=24)  # SQL Server 는 한가해도 하루 한 번은 적는다. 이보다 짧으면 밤·주말마다 '없음'이 된다


def since_day(now: datetime) -> date:
    """받은 기록을 보는 첫 날 — agent_streams 가 남아 있는 만큼."""
    return (now - timedelta(days=STREAM_KEEP_DAYS)).date()


def heartbeat_state(meta: Any, kind: str) -> str | None:
    """하트비트가 알린 값. 아는 네 값이 아니면 모르는 것으로 (하트비트는 PC 가 보낸 글이다)."""
    value = meta.get(kind) if isinstance(meta, dict) else None
    return value if isinstance(value, str) and value in STATES else None


def status(state: str | None, last_at: datetime | None, pc_offline: bool, now: datetime) -> str | None:
    """receiving 받는 중 · quiet 수집하는데 24시간 동안 없음 · missing 위치를 못 찾음 · available 수집 안 함 ·
    absent 설치할 때 이 PC 에 IIS·SQL Server 가 없었음(받은 적은 있음) · offline PC 가 꺼짐. None = 보여 줄 것이 없다."""
    if pc_offline:
        # 꺼진 PC 는 로그 설정 문제가 아니다 — 로그 위치를 고치라고 하지 않는다. 그렇다고 빼면 '이 서버의 IIS 로그가 왜 없나'의 답이
        # 이 표에 없으므로, 받던 PC 는 오프라인이라고 보여 준다. 한 번도 보낸 적이 없으면(폐기한 PC 등) PC 목록의 '오프라인'으로 충분하다
        return "offline" if last_at else None
    if state == "available":
        return "available"
    # 상태는 설치할 때 한 번 정해진다. 적은 위치가 그때 없었어도 에이전트는 그곳을 계속 보므로(나중에 IIS 를 깐 서버), 들어오고 있으면 그것이 먼저다
    if last_at and now - last_at <= RECENT:
        return "receiving"
    if state == "missing":
        return "missing"
    # off 인데 받은 적이 있으면: IIS 를 지웠거나, 위치를 적어 설치했던 PC 에 위치 없이 다시 설치한 경우 — 말없이 끊긴 것이라 보여 준다.
    # available 과 다르다: 묶음에서 고르기만 해서는 다시 들어오지 않는다(위치를 적어야 한다)
    if state == "off":
        return "absent" if last_at else None
    return "quiet" if state == "on" or last_at else None


def _rank(source: dict[str, Any]) -> int:
    """고칠 것부터: 받던 것이 끊김 → 위치를 못 찾음 → 위치는 있는데 받은 것이 없음 → 있는데 수집 안 함 → 설치 안 됨 → 오프라인 → 받는 중.
    화면은 앞의 것만 펼쳐 보인다(web/js/logsources.js)."""
    if source["status"] in ("missing", "quiet") and source["last_at"]:
        return 0
    return ("missing", "quiet", "available", "absent", "offline", "receiving").index(source["status"]) + 1


def assess(agents: list[dict[str, Any]], received: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """agents = 이 사용자에게 보이는 PC(host, meta, status), received = repository.log_source_last 의 행."""
    last = {(r["host"], r["source"]): r["last_at"] for r in received}
    out = []
    for a in agents:
        for kind in KINDS:
            state, last_at = heartbeat_state(a.get("meta"), kind), last.get((a["host"], kind))
            what = status(state, last_at, a["status"] == "offline", now)
            if what:
                out.append({"host": a["host"], "kind": kind, "state": state, "last_at": last_at, "status": what})
    return sorted(out, key=lambda s: (_rank(s), s["host"], s["kind"]))
