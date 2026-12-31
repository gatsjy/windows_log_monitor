"""FastAPI 앱 진입점: 라우터 등록, 시작 시 마이그레이션/파티션 준비, 정적 UI 제공."""

from __future__ import annotations

import asyncio
import logging
import mimetypes
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers, MutableHeaders

from . import __version__, db, dbaccount, fieldstats, partitions, rejects, tlsutil
from .alerts import health as alert_health
from .alerts.dispatcher import dispatcher as alert_dispatcher
from .alerts.engine import engine as alert_engine
from .alerts.watchdog import watchdog as alert_watchdog
from .auth import service as auth_service
from .auth.deps import require_user
from .config import display_zone, settings
from .reports.scheduler import scheduler as report_scheduler
from .routers import (
    agentpkg,
    alerts,
    audit,
    auth,
    compliance,
    dashboards,
    entities,
    ingest,
    inspections,
    query,
    reports,
    searches,
    users,
)
from .routers import settings as settings_router

logging.basicConfig(
    level=settings.log_level,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("app")

MAINTENANCE_INTERVAL_SEC = 3600


def log_tls_problems() -> None:
    """인증서 만료·이름·CA 문제를 로그로 (기동 때, 그리고 하루 한 번). 만료되면 에이전트가 모두 보내지 못한다."""
    for level, text in tlsutil.status(settings).problems:
        (log.error if level == "error" else log.warning)("TLS: %s", text)


async def log_db_account(starting: bool = False) -> None:
    """앱이 관리자(슈퍼유저)로 접속하는지, DB 비밀번호가 곧 만료되는지, 감사 표가 열려 있는지를 로그로 (기동 때, 그리고 하루 한 번).
    기동 때는 감사 표를 말하지 않는다 — 설치 스크립트는 앱이 뜬 뒤에 DB 를 잠그므로, 끝난 뒤 로그를 보는 사람에게 틀린 말이 된다."""
    facts = await dbaccount.facts()
    if facts["superuser"]:
        # SQL 주입 하나로 서버 파일 읽기·셸 실행까지 되고 감사로그 보호 트리거도 건너뛴다
        log.warning("앱이 DB 관리자(슈퍼유저) 역할로 접속합니다 — 운영 서버면 install.sh --upgrade 가 일반 역할로 나눕니다"
                    " (docs/AIRGAP.md, 개발 스택은 그대로 두어도 됩니다)")
    for a in dbaccount.attention(facts | {"audit_sealed": facts["audit_sealed"] or starting}):
        (log.error if a["level"] == "bad" else log.warning)("DB 계정: %s", a["text"])


async def _maintenance_loop() -> None:
    checked = None
    while True:
        await asyncio.sleep(MAINTENANCE_INTERVAL_SEC)
        try:
            await partitions.run_maintenance()
        except Exception:
            log.exception("파티션 유지보수 실패")
        if checked != (today := datetime.now(UTC).date()):
            checked = today
            log_tls_problems()
            try:
                await log_db_account()
            except Exception:
                log.exception("DB 계정 상태 확인 실패")


@asynccontextmanager
async def lifespan(_: FastAPI):
    await db.migrate()
    await db.open_pool()
    await partitions.run_maintenance(with_integrity=False)
    await auth_service.bootstrap_admin()
    if not settings.ingest_api_keys:
        log.warning("WLM_INGEST_API_KEYS 가 비어 있어 로그 수집이 거부됩니다")
    if not settings.secret_key:
        log.warning("WLM_SECRET_KEY 가 비어 있어 환경설정에서 비밀번호(SMTP·Oracle 등)를 저장할 수 없습니다")
    if display_zone().key != settings.display_tz:
        log.warning("WLM_DISPLAY_TZ '%s' 를 알 수 없어 UTC 로 표시·계산합니다 (예: Asia/Seoul)", settings.display_tz)
    log_tls_problems()
    if settings.example_secrets:
        log.error("저장소에 공개된 예시 비밀값을 그대로 쓰고 있습니다: %s — 운영 서버면 무작위 값으로 바꾸세요"
                  " (순서: docs/AIRGAP.md §12, 개발 스택은 그대로 두어도 됩니다)", ", ".join(settings.example_secrets))
    await log_db_account(starting=True)
    task = asyncio.create_task(_maintenance_loop())
    # 전송기를 먼저 — 엔진이 첫 주기에 넣은 알림을 바로 보낸다 (ADR-045). 끄는 것은 시험(conftest)뿐
    alert_dispatcher.task = asyncio.create_task(alert_dispatcher.run_forever()) if settings.alert_dispatcher else None
    if not settings.alert_dispatcher:
        log.error("WLM_ALERT_DISPATCHER=off — 알림이 기록만 되고 나가지 않습니다")
    alert_engine.task = asyncio.create_task(alert_engine.run_forever())
    # 감시: 멈춘 평가·전송 작업을 다시 시작하고 알림 기능 자체의 문제를 알린다 (ADR-045 2단계). 시험에서는 끈다(전송기와 함께)
    watchdog_task = None
    if settings.alert_dispatcher:
        alert_watchdog.start(lambda: asyncio.create_task(alert_engine.run_forever()),
                             lambda: asyncio.create_task(alert_dispatcher.run_forever()))
        watchdog_task = asyncio.create_task(alert_watchdog.run_forever())
    rejects_task = asyncio.create_task(rejects.run_forever())
    fieldstats_task = asyncio.create_task(fieldstats.run_forever())   # 필드 카탈로그 (ADR-068)
    limited_task = asyncio.create_task(auth_service.limited_forever())   # 차단된 IP 의 로그인 거절을 1분에 한 줄로
    report_task = asyncio.create_task(report_scheduler.run_forever()) if settings.report_scheduler else None
    index_task = asyncio.create_task(partitions.account_index_loop()) if settings.partition_index_build else None
    log.info("Log Monitor %s 시작 (보관기간: 로그 %s일 · 알림 %s일 · 감사로그 %s일 · 점검 보고서 %s일)", __version__,
             settings.retention_days, settings.alert_retention_days, settings.audit_retention_days,
             settings.report_retention_days)
    if settings.mfa_required != "off" and not settings.secret_key:
        log.warning("WLM_MFA_REQUIRED=%s 이지만 WLM_SECRET_KEY 가 없어 2단계 인증을 강제하지 않습니다 (.env 확인)",
                    settings.mfa_required)
    for warning in partitions.retention_warnings():
        log.warning("보관기간 확인 필요: %s", warning)
    try:
        yield
    finally:
        task.cancel()
        if watchdog_task:
            watchdog_task.cancel()
        alert_watchdog.stop()
        # 감시가 다시 시작했을 수 있으니 지금 작업을 끈다. 알림 기록은 한 트랜잭션이라 중간에 멈춰도 반쪽이 남지 않고,
        # 보내던 알림은 '보내는 중'으로 남아 다음 시작 때 다시 보낸다
        for running in (alert_engine.task, alert_dispatcher.task):
            if running:
                running.cancel()
        rejects_task.cancel()
        fieldstats_task.cancel()
        limited_task.cancel()
        if report_task:
            report_task.cancel()
        if index_task:
            index_task.cancel()
        try:   # 모아 둔 수집 거절을 남기고 끝낸다
            await rejects.flush()
        except Exception:
            log.exception("수집 거절 장부 기록 실패")
        try:   # 모아 둔 필드 카탈로그도
            await fieldstats.flush()
        except Exception:
            log.exception("필드 카탈로그 기록 실패")
        await auth_service.close_limited()
        await db.close_pool()


INGEST_PORT_PATHS = ("/api/ingest", "/healthz")
# 평문 수집(8001)·TLS 수집(8002)·수집기 전용 내부 수집(8003) — app/serve.py
INGEST_LISTEN_PORTS = (settings.ingest_listen_port, settings.ingest_tls_listen_port, settings.internal_ingest_listen_port)


class IngestPortGuard:
    """수집 전용 포트로 들어온 요청은 수집·상태 확인만 허용한다 (화면·로그인·조회 API 는 404).
    판단 기준은 서버 소켓의 포트(scope["server"])라 요청 헤더로 속일 수 없다."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            port = (scope.get("server") or (None, None))[1]
            if port in INGEST_LISTEN_PORTS and scope.get("path") not in INGEST_PORT_PATHS:
                if scope["type"] == "websocket":
                    return await send({"type": "websocket.close", "code": 1008})
                response = JSONResponse({"detail": "수집 전용 포트입니다. 화면은 WLM_PORT(기본 8080)로 접속하세요"}, 404)
                return await response(scope, receive, send)
        return await self.app(scope, receive, send)


class BodyLimit:
    """요청 본문 크기 상한 (순수 ASGI 미들웨어 — 응답 스트리밍에 영향 없음).
    FastAPI 는 로그인을 확인하기 전에 본문을 다 읽고 JSON 으로 푼다(메모리는 본문의 20배 넘게) — 계정 없이 보낸 요청 하나로
    서버가 메모리 부족으로 죽지 않게, 길이를 적었으면 읽지 않고, 안 적었으면 받으면서 세다가 넘는 순간 413.
    수집은 뺀다 — 키를 확인한 뒤에 읽고 자기 상한(WLM_MAX_BODY_MB)이 있다."""

    DEFAULT = 1024 * 1024
    AUTH = 64 * 1024
    # 수집 대상 목록(200만 자)·알림 규칙 파일. 크게 여는 경로는 권한을 확인한 뒤 처리기 안에서 본문을 읽어야 한다
    LARGE = 8 * 1024 * 1024
    LARGE_PATHS = frozenset({"/api/agents/assets", "/api/alerts/config"})

    def __init__(self, app):
        self.app = app

    def limit(self, path: str) -> int:
        if path.startswith("/api/auth/"):
            return self.AUTH
        return self.LARGE if path in self.LARGE_PATHS else self.DEFAULT

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/api/ingest":
            return await self.app(scope, receive, send)
        limit = self.limit(scope["path"])
        text = f"요청 본문이 너무 큽니다 (최대 {limit // 1024}KB)"
        length = Headers(scope=scope).get("content-length", "")
        if length.isdecimal() and int(length) > limit:
            return await JSONResponse({"detail": text}, 413)(scope, receive, send)
        received, started = 0, False

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                if started:   # 이미 응답 중(실시간 스트림)이면 상태를 바꿀 수 없다 — 끊긴 것으로 알려 스트림을 끝낸다
                    return {"type": "http.disconnect"}
                raise HTTPException(413, text)   # 본문을 읽던 쪽을 지나 앱의 오류 처리기가 413 으로 답한다
            return message

        async def tracked_send(message):
            nonlocal started
            started = True
            await send(message)

        return await self.app(scope, limited_receive, tracked_send)


class SecurityHeaders:
    """기본 보안 헤더 (순수 ASGI 미들웨어 — SSE 스트리밍에 영향 없음).
    HSTS 는 https 응답에만, WLM_HSTS_MAX_AGE 를 정했을 때만 — 그 이름의 모든 포트에 걸리고 되돌리기 어려워 기본은 끈다.
    되돌릴 때는 0 으로 두어 'max-age=0' 을 보내야 브라우저가 지운다(헤더를 아예 안 보내면 기억이 남는다).
    includeSubDomains 는 넣지 않는다(같은 도메인의 다른 사내 서비스까지 묶지 않게).
    CSP 는 이스케이프가 한 곳 빠져도 스크립트가 돌지 않게 하는 두 번째 벽이다 — 그래서 인라인 스크립트·onclick 을 쓰지 않는다.
    스타일은 위젯이 style 속성으로 폭·색을 정하므로 인라인을 허용한다. 화면마다 더 좁은 값(보고서 iframe)은 그쪽이 먼저 정한다."""

    CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
           "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    # API 문서 화면(Swagger UI)은 인라인 스크립트와 외부 주소를 쓴다 — 개발에서만 켜는 화면이라 CSP 를 걸지 않는다
    NO_CSP_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/openapi.json"})

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("X-Frame-Options", "DENY")
                headers.setdefault("Referrer-Policy", "same-origin")
                headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
                path = scope.get("path", "")
                if path not in self.NO_CSP_PATHS:
                    headers.setdefault("Content-Security-Policy", self.CSP)
                if path.startswith("/api/"):   # 로그·계정이 든 응답이 공용 PC 의 브라우저 캐시에 남지 않게
                    headers.setdefault("Cache-Control", "no-store")
                if settings.hsts_max_age is not None and scope.get("scheme") == "https":
                    headers.setdefault("Strict-Transport-Security", f"max-age={settings.hsts_max_age}")
            await send(message)

        await self.app(scope, receive, send_with_headers)


# 슬림 이미지에는 글꼴 MIME 정보가 없어 octet-stream 으로 나간다
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("image/svg+xml", ".svg")


class UIStaticFiles(StaticFiles):
    """UI 파일은 브라우저에 캐시하지 않는다(no-store) → 파일 수정 후 새로고침만 하면 반영된다.
    (no-cache 만으로는 일부 브라우저가 메모리 캐시의 CSS/모듈을 재사용했다. 파일이 작아 비용은 미미)"""

    def file_response(self, full_path, *args, **kwargs):
        response = super().file_response(full_path, *args, **kwargs)
        # 글꼴은 크고(2MB) 바뀌지 않는다 → 하루 캐시. 나머지는 수정 즉시 반영되도록 no-store
        is_font = str(full_path).endswith((".woff2", ".woff"))
        response.headers["Cache-Control"] = "public, max-age=86400" if is_font else "no-store"
        return response


app = FastAPI(
    title="Log Monitor API", version=__version__, lifespan=lifespan,
    docs_url="/docs" if settings.api_docs else None, redoc_url=None,
    openapi_url="/openapi.json" if settings.api_docs else None,
)
app.add_middleware(BodyLimit)   # 가장 안쪽 — 413 에도 보안 헤더가 붙는다
app.add_middleware(SecurityHeaders)
app.add_middleware(IngestPortGuard)
# 공개: 수집(API 키로 보호), 로그인. 그 외 /api/* 는 로그인 필수, 변경 작업은 엔드포인트에서 관리자 확인
@app.exception_handler(query.QueryRejected)
async def _query_rejected(_: Request, exc: query.QueryRejected) -> JSONResponse:
    return JSONResponse(exc.body(), status_code=400)


def _timeout_message(path: str, exc: db.QueryTimeout) -> str:
    """그 화면에서 할 수 있는 고치는 방법만 안내한다 (수집 PC·규칙 미리보기에는 검색 문장 칸이 없다)."""
    if exc.busy:
        return f"동시 조회가 많아 {exc.seconds}초 안에 처리하지 못했습니다. 잠시 후 다시 시도하세요."
    if path.startswith(("/api/events", "/api/stats")):
        return (f"검색 시간이 {exc.seconds}초를 초과해 중단했습니다. 기간을 줄이거나 PC·이벤트 ID 조건을 추가하세요."
                " 2글자 이하 단어는 앞뒤 단어와 함께 따옴표로 묶으세요.")
    if path.startswith("/api/alerts/rules/preview"):
        return (f"미리보기 시간이 {exc.seconds}초를 초과해 중단했습니다. 규칙 조건을 좁히세요."
                " 2글자 이하 단어는 앞뒤 단어와 함께 따옴표로 묶으세요.")
    return f"조회 시간이 {exc.seconds}초를 초과해 중단했습니다. 기간을 줄이세요."


@app.exception_handler(db.QueryTimeout)
async def _query_timeout(request: Request, exc: db.QueryTimeout) -> JSONResponse:
    # 경고 줄은 경로만 — 전체 주소(조건)는 같은 요청의 접근 로그 줄에, 검색 조건은 감사로그(events.search)에도 있다
    log.warning("조회 시간 상한 %s초 %s: %s %s", exc.seconds, "자리 대기 초과" if exc.busy else "초과",
                request.method, request.url.path)
    return JSONResponse({"detail": _timeout_message(request.url.path, exc)}, status_code=503)


@app.exception_handler(RequestValidationError)
async def _invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
    # 받은 값(input·ctx)은 돌려주지 않는다 — 비밀번호가 응답에 되돌아왔고 큰 본문도 그대로 되돌아갔다. 화면은 msg 만 쓴다
    return JSONResponse({"detail": [{k: e[k] for k in ("type", "loc", "msg")} for e in exc.errors()]}, status_code=422)


@app.exception_handler(psycopg.DataError)
async def _bad_value(request: Request, exc: psycopg.DataError) -> JSONResponse:
    # DB 가 받지 못하는 값(NUL 문자·범위를 넘는 수)은 보낸 쪽 문제 — 500 과 긴 추적 기록 대신 400
    if request.url.path == "/api/ingest":   # 수집은 거절 장부에 남긴 상태(500)와 같게, 4xx 면 에이전트가 로그를 버린다
        raise exc
    log.warning("DB 가 받지 못하는 값: %s %s (%s)", request.method, request.url.path, type(exc).__name__)
    return JSONResponse({"detail": "처리할 수 없는 값이 있습니다. 숫자 범위와 제어 문자(NUL)를 확인하세요."},
                        status_code=400)


@app.exception_handler(db.AuditError)
async def _audit_failed(request: Request, exc: db.AuditError) -> JSONResponse:
    # 개인정보가 보이는 조회·내려받기는 접속기록을 남기지 못하면 결과를 내주지 않는다 (ADR-042)
    if isinstance(exc.__cause__, psycopg.DataError):   # 조건에 기록할 수 없는 글자 — 서버 장애(503)가 아니다
        return await _bad_value(request, exc.__cause__)
    log.error("접속기록을 남기지 못해 응답을 거부함: %s %s (%s)", request.method, request.url.path, exc)
    return JSONResponse({"detail": "접속기록을 저장할 수 없어 조회를 거부했습니다. 잠시 후 다시 시도하고, 계속되면 관리자에게 문의하세요."},
                        status_code=503)


app.include_router(ingest.router)
app.include_router(auth.router)
app.include_router(query.router, dependencies=[Depends(require_user)])
app.include_router(dashboards.router, dependencies=[Depends(require_user)])
app.include_router(alerts.router, dependencies=[Depends(require_user)])
app.include_router(reports.router, dependencies=[Depends(require_user)])
app.include_router(searches.router, dependencies=[Depends(require_user)])
app.include_router(compliance.router, dependencies=[Depends(require_user)])
app.include_router(inspections.router, dependencies=[Depends(require_user)])
app.include_router(entities.router, dependencies=[Depends(require_user)])
app.include_router(users.router)
app.include_router(audit.router)
app.include_router(settings_router.router)
app.include_router(agentpkg.router)  # 관리자 전용 (엔드포인트에서 확인)


@app.get("/healthz", tags=["ops"])
async def healthz():
    await db.fetch_one("SELECT 1")
    return {"status": "ok"}   # 버전은 로그인 뒤(/api/meta)에만 — 알려진 취약점이 맞는 서버인지 바로 가리지 못하게


@app.get("/healthz/alerts", tags=["ops"])
async def healthz_alerts(strict: bool = False):
    """알림 기능 상태 — 사내 감시 도구(Zabbix·PRTG·curl -f)용, 로그인 없음 (ADR-045).
    수와 코드만(규칙·받는 곳 이름, 오류 문구 없음), 10초 캐시. down 이면 503, strict 면 warn 도 503.
    수집 포트에서는 열리지 않는다(INGEST_PORT_PATHS 는 정확한 경로만). /healthz 는 DB 만 본다 —
    Docker HEALTHCHECK·install.sh 가 메일 서버 문제로 흔들리지 않게."""
    view = alert_health.public_view(await alert_health.current())
    bad = view["status"] == "down" or (strict and view["status"] == "warn")
    return JSONResponse(jsonable_encoder(view), status_code=503 if bad else 200)


# API 라우트를 모두 등록한 뒤 마지막에 마운트해야 /api/* 를 가리지 않는다
app.mount("/", UIStaticFiles(directory=settings.web_dir, html=True), name="ui")
