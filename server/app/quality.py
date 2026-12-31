"""수집 품질 판단 (BACKLOG B-56 1단계, ISMS 2.9.4) — 점검 보고서·운영 준비도 공용.

규칙이 조용히 데이터를 못 받는 두 번째 경로는 '들어오는데 해석이 깨진 것'이다. 수집 트랜잭션이 agent_streams 의 칸으로 센 것
(repository.ingest_quality)을 사람이 읽는 줄로 바꾼다. 늦게 온 로그는 장애 뒤 밀린 로그로 흔하므로 많을 때만 알린다.
"""

from __future__ import annotations

from typing import Any

LATE_SHARE = 0.2          # 늦게 온 로그가 이 비율을 넘고
LATE_MIN = 100            # 이만큼 이상이면 알린다

# 칸 → (점검 필요 문구, 무엇을 고치나)
PROBLEMS = {
    "parse_errors": ("해석 오류로 일반 로그로 저장한 로그", "raw._ingest.error 에서 오류 내용을 확인하세요"),
    "unparsed": ("열 순서를 확인할 수 없어 원문으로 저장한 IIS 로그", "사용자·IP·상태 코드 규칙이 적용되지 않습니다. 해당 사이트의 #Fields 머리줄을 확인하세요"),
    "template_mismatch": ("필드 수가 템플릿과 다른 Windows 이벤트", "f.EventData 조건이 맞지 않을 수 있습니다"),
    "future_n": ("발생 시각이 5분 넘게 미래인 로그", "PC 시계를 확인하세요"),
}
LABELS = {"parse_errors": "해석 오류", "unparsed": "원문 저장", "template_mismatch": "템플릿 불일치", "late_n": "1시간 이상 지연",
          "future_n": "미래 시각"}


def _where(rows: list[dict[str, Any]], column: str) -> str:
    hit = [r for r in rows if r.get(column)]
    names = [f"{r['host']}({r['source']}{' · ' + r['channel'] if r['channel'] else ''})" for r in hit[:3]]
    return ", ".join(names) + (f" 외 {len(hit) - 3}곳" if len(hit) > 3 else "")


def attention(q: dict[str, Any] | None) -> list[dict[str, str]]:
    """점검 필요 줄 (warn). q = repository.ingest_quality 의 결과. 없으면(옛 보고서) 빈 목록."""
    if not q:
        return []
    total, rows, out = q["total"], q["rows"], []
    for column, (what, fix) in PROBLEMS.items():
        if total.get(column):
            out.append({"level": "warn", "text": f"{what} {total[column]:,}건: {_where(rows, column)}. {fix}"})
    late, n = total.get("late_n", 0), total.get("n", 0)
    if late >= LATE_MIN and n and late / n > LATE_SHARE:
        out.append({"level": "warn", "text": f"1시간 이상 늦게 수신한 로그 {late:,}건({round(late / n * 100)}%): {_where(rows, 'late_n')}. "
                                             "에이전트를 새로 설치한 PC면 지난 로그를 읽은 것입니다. 아니면 에이전트 연결 상태와 PC 시계를 확인하세요"})
    return out
