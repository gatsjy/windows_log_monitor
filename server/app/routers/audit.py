"""감사로그 조회 API (관리자 전용). CSV 내려받기는 ISMS 심사 증적 제출용."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .. import accesslog, db, repository
from ..auth.deps import client_ip, require_permission
from ..auth.service import User
from ..csvexport import csv_response, export_reason
from ..filters import FilterError, parse_time

router = APIRouter(tags=["audit"], dependencies=[Depends(require_permission("audit.view"))])

ACTION_LABELS = {
    "auth.login": "로그인",
    "auth.login_failed": "로그인 실패",
    "auth.account_locked": "계정 잠금",
    "auth.logout": "로그아웃",
    "auth.session_expired": "세션 만료",
    "auth.password_change": "비밀번호 변경",
    "auth.password_change_failed": "비밀번호 변경 실패",
    "auth.login_password_ok": "로그인 — 비밀번호 확인 (인증 코드 대기)",
    "auth.mfa.failed": "인증 코드 틀림",
    "auth.mfa.setup": "2단계 인증 등록 시작",
    "auth.mfa.enroll": "2단계 인증 등록",
    "auth.mfa.enroll_failed": "2단계 인증 등록 실패",
    "auth.mfa.recovery_used": "복구 코드로 로그인",
    "auth.mfa.recovery_regenerated": "복구 코드 새로 받음",
    "auth.mfa.disable": "2단계 인증 끔",
    "auth.mfa.reenroll": "2단계 인증 다시 등록 (휴대폰 바꿈)",
    "auth.mfa.reset": "2단계 인증 초기화",
    "user.create": "사용자 생성",
    "user.update": "사용자 변경",
    "user.reset_password": "비밀번호 초기화",
    "user.delete": "사용자 삭제",
    "user.unlock": "잠금 해제",
    "events.search": "이벤트 검색",
    "events.view": "이벤트 상세 조회",
    "events.quarantine.view": "격리한 수집 레코드 열람",
    "retention.purge_ingest": "격리 레코드·수집 거절 장부 만료 삭제",
    "dashboard.save": "대시보드 저장",
    "dashboard.create": "대시보드 만들기 (새로·복제)",
    "dashboard.delete": "대시보드 삭제",
    "alerts.config.save": "알림 규칙 파일 저장",
    "backup.replicate": "외부 저장소 복제",
    "alerts.config.apply": "알림 설정 적용(판본)",
    "alerts.config.invalid": "알림 설정 파일 오류",
    "alerts.health.engine_stall": "알림 평가 멈춤",
    "alerts.health.engine_restart": "알림 평가 다시 시작",
    "alerts.health.engine_resume": "알림 평가 다시 나아감",
    "alerts.health.dispatcher_restart": "알림 전송 다시 시작",
    "alerts.health.target_down": "알림 대상 전송 실패",
    "alerts.health.target_recovered": "알림 대상 전송 복구",
    "alerts.health.rule_error": "알림 규칙 동작 안 함",
    "alerts.health.rule_recovered": "알림 규칙 복구",
    "alerts.health.rule_gap": "알림 규칙 평가 공백",
    "alerts.rule.save": "알림 규칙 저장",
    "alerts.rule.delete": "알림 규칙 삭제",
    "alerts.rule.toggle": "알림 규칙 켜기/끄기",
    "alerts.rule.mode": "알림 규칙 관찰 모드/승격",
    "agents.package.download": "에이전트 설치 묶음 내려받기",
    "agent.delete": "수집 PC 삭제",
    "agent.assets.save": "수집 대상 목록 저장",
    "agent.assets.clear": "수집 대상 목록 지우기",
    "user_group.save": "사용자 그룹 저장",
    "user_group.delete": "사용자 그룹 삭제",
    "alerts.test": "알림 테스트 발송",
    "alerts.test.scheduled": "알림 정기 시험 전송",
    "alerts.health.heartbeat_fail": "Oracle 생존 신호 실패",
    "alerts.health.heartbeat_ok": "Oracle 생존 신호 회복",
    "alerts.ack": "알림 확인",
    "alerts.resolve": "알림 해결",
    "alerts.reopen": "알림 다시 열기",
    "alerts.note": "알림 메모",
    "alerts.silence.create": "알림 무음 설정",
    "alerts.silence.end": "알림 무음 해제",
    "alerts.export": "알림 이력 내려받기",
    "alerts.exception.add": "알림 규칙 예외 추가",
    "alerts.exception.end": "알림 규칙 예외 끝냄",
    "search.save": "검색 저장",
    "search.update": "저장한 검색 수정",
    "search.delete": "저장한 검색 삭제",
    "settings.smtp.save": "메일 서버 설정",
    "settings.smtp.test": "메일 서버 테스트",
    "settings.contact.save": "수신자 저장",
    "settings.contact.delete": "수신자 삭제",
    "settings.group.save": "수신 그룹 저장",
    "settings.group.delete": "수신 그룹 삭제",
    "settings.channel.save": "외부 연동 저장",
    "settings.channel.delete": "외부 연동 삭제",
    "settings.channel.test": "외부 연동 테스트",
    "settings.oracle.test": "Oracle 연결 시험",
    "settings.oracle.dry_run": "Oracle 알림 SQL 시험",
    "settings.oracle.query": "Oracle 쿼리 실행",
    "settings.oracle.tnsnames.save": "tnsnames.ora 저장",
    "audit.export": "감사로그 내려받기",
    "audit.list": "감사로그 조회",
    "events.live": "실시간 로그 보기",
    "events.context": "앞뒤 로그 보기",
    "events.lockout": "계정 잠김 원인 보기",
    "events.export": "로그·통계 내려받기",
    "report.view": "점검 보고서 열람",
    "report.print": "점검 보고서 인쇄",
    "retention.drop_partition": "보관기간 만료 로그 삭제",
    "retention.purge_alerts": "보관기간 만료 알림 삭제",
    "retention.purge_audit": "보관기간 만료 감사로그 삭제",
    "integrity.verify": "감사로그 위·변조 검증",
    "integrity.anchor": "위·변조 증명 앵커 남김",
    "integrity.anchor_failed": "위·변조 증명 앵커 실패",
    "integrity.events_digest": "수집 로그 다이제스트",
    "integrity.events_mismatch": "수집 로그가 다이제스트와 다름 (보관할 때)",
    "retention.purge_audit_refused": "감사로그 만료 삭제 멈춤 (체인 불일치)",
    "retention.archive_partition": "로그 보관 파일로 이동",
    "retention.archive_failed": "로그 보관 파일 만들기 실패",
    "retention.delete_archive": "보관기간 만료 보관 파일 삭제",
    "retention.restore_archive": "보관 파일 복원",
    "retention.verify_archives": "보관 파일 무결성 확인",
    "retention.rotate_now": "로그 로테이션 즉시 실행",
    "backup.create": "DB 백업",
    "backup.failed": "DB 백업 실패",
    "backup.verify": "백업 복구 시험",
    "backup.restore": "백업으로 DB 복원",
    "report.create": "점검 보고서 만들기",
    "report.review": "점검 보고서 확인",
    "report.send": "점검 보고서 다시 보내기",
    "report.deliver": "점검 보고서 자동 발송",
    "settings.report.save": "점검 보고서 설정",
    "retention.purge_reports": "보관기간 만료 점검 보고서 삭제",
    "events.stats": "상위 값 조회 (사용자·IP·원본 필드)",
    "events.sessions": "로그온 세션 조회",
    "alerts.playbook": "알림 조사 플레이북 조회",
    "alerts.preview": "알림 규칙 미리보기 (계정·IP 값)",
    "compliance.bundle": "심사 증적 묶음 내려받기",
    "settings.tls.ca_download": "CA 인증서 내려받기",
    "user.dormant_lock": "장기 미사용 계정 자동 잠금",
    "dashboard.widget_add": "대시보드에 위젯 추가 (검색 화면)",
    "inspection.start": "접속기록 점검 시작",
    "inspection.view": "접속기록 점검 열람 (계정·내려받기 사유가 든 근거)",
    "inspection.result": "접속기록 점검 결과 (적정·부적정·해당 없음)",
    "inspection.sign": "접속기록 점검 서명 (점검자)",
    "inspection.approve": "접속기록 점검 승인 (책임자)",
    "inspection.reject": "접속기록 점검 반려 (책임자)",
    "inspection.export": "접속기록 점검 결과서 내려받기",
    "access_review.start": "권한 검토 시작",
    "access_review.decision": "권한 검토 결정 (유지·회수·조정)",
    "access_review.sign": "권한 검토 서명 (점검자)",
    "access_review.approve": "권한 검토 승인 (책임자)",
    "access_review.reject": "권한 검토 반려 (책임자)",
    "access_review.export": "권한 검토 결과 내려받기",
}


@router.get("/api/audit")
async def list_audit(
    request: Request,
    since: str = "7d",
    actor: str | None = None,
    action: str | None = None,
    q: str | None = None,
    limit: int = Query(500, ge=1, le=10000),
    format: str = Query("json", pattern="^(json|csv)$"),
    reason: str | None = Query(None, max_length=200),
    admin: User = Depends(require_permission("audit.view")),
):
    try:
        start = parse_time(since, datetime.now(UTC))
    except FilterError as exc:
        raise HTTPException(400, str(exc)) from exc
    rows = await repository.list_audit(start, limit, actor=actor, action=action, q=q)
    if format == "json":
        # 감사로그 목록에는 직원 계정·접속 IP 가 보인다 — 조회도 접속기록에 (B-38, 같은 조건은 10분 묶음)
        conditions = {"since": since, "actor": actor, "action": action, "q": q}
        await accesslog.record(request, admin.username, "audit.list", "audit_log", {**conditions, "rows": len(rows)}, key=conditions)
        return {"items": rows, "labels": ACTION_LABELS, "actions": await repository.audit_actions()}

    await db.audit(admin.username, "audit.export", "audit_log",
                   {"since": since, "actor": actor, "action": action, "q": q, "rows": len(rows),
                    "reason": export_reason(reason)},
                   actor_ip=client_ip(request), required=True)
    return csv_response(
        ["번호", "일시(UTC)", "사용자", "접속 IP", "행위 코드", "행위", "대상", "상세"],
        ([r["id"], r["at"].isoformat(), r["actor"], r["actor_ip"] or "", r["action"], ACTION_LABELS.get(r["action"], ""),
          r["target"] or "", json.dumps(r["detail"], ensure_ascii=False, default=str)] for r in rows),
        f"audit_log_{datetime.now(UTC):%Y%m%d_%H%M%S}.csv")
