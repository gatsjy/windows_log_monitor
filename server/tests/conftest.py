"""테스트 공통 설정.

app 모듈이 import 되기 전에 환경변수를 바꿔야 한다 (settings 는 import 시점에 정해짐).
- DB: 개발 DB 대신 같은 서버의 별도 DB(<이름>_test)를 쓴다. 통합 테스트(test_api_*.py)만 실제로 접속한다.
  앱은 운영 서버와 같은 권한의 계정으로 붙는다(dbroles.py) — 시험이 직접 여는 연결(WLM_DATABASE_URL)은 관리자다.
- 비밀번호 해시 비용을 낮춰 테스트를 빠르게 한다.
- 알림 엔진이 실제 메일을 보내지 않도록 존재하지 않는 규칙 파일을 가리킨다.
"""

from __future__ import annotations

import os
import tempfile

import pytest

_dev_url = os.environ.get("WLM_DATABASE_URL", "postgresql://wlm:wlm@localhost:5432/wlm")
_base, _, _dbname = _dev_url.rpartition("/")
TEST_DB_NAME = f"{_dbname}_test"
os.environ["WLM_DATABASE_URL"] = f"{_base}/{TEST_DB_NAME}"
os.environ["WLM_ADMIN_DATABASE_URL"] = _dev_url  # 테스트 DB 를 만들고 지울 때 접속할 곳
os.environ["WLM_PASSWORD_HASH_N"] = str(2**12)
os.environ["WLM_ADMIN_INITIAL_PASSWORD"] = "Init#Pass2026"
os.environ["WLM_INGEST_API_KEYS"] = "test-key"
_tmp = tempfile.mkdtemp(prefix="wlm-test-")
os.environ["WLM_ALERTS_FILE"] = os.path.join(_tmp, "alerts.yaml")
os.environ["WLM_DASHBOARD_DIR"] = os.path.join(_tmp, "dashboards")
os.environ["WLM_ARCHIVE_DIR"] = os.path.join(_tmp, "archive")
os.environ["WLM_RETENTION_CONFIG"] = os.path.join(_tmp, "retention.yaml")   # 없음 = 등급 없음 (시험이 써 넣는다)
os.environ["WLM_AGENT_INSTALLERS_DIR"] = os.path.join(_tmp, "agent-installers")
os.environ["WLM_INGEST_PORT"] = "6976"
os.environ["WLM_DB_RETENTION_DAYS"] = "90"
os.environ["WLM_RETENTION_DAYS"] = "365"
# compose 가 .env 의 값을 api 컨테이너에 넘기므로, 운영자가 바꿔 둔 값에 테스트 결과가 흔들리지 않게 고정한다
os.environ["WLM_DISPLAY_TZ"] = "Asia/Seoul"
os.environ["WLM_BACKUP_TIME"] = "02:30"
os.environ["WLM_BACKUP_KEEP"] = "14"
os.environ["WLM_BACKUP_VERIFY_WEEKDAY"] = "7"
os.environ["WLM_SECRET_KEY"] = "test-secret-key-0123456789abcdef"
# 점검 보고서 정기 실행은 실제 시각으로 돌아 테스트 DB 에 보고서를 만들어 버린다 → 끄고, 테스트가 tick(now) 을 직접 부른다
os.environ["WLM_REPORT_SCHEDULER"] = "off"
os.environ["WLM_PARTITION_INDEX_BUILD"] = "off"   # 계정 표기 색인(B-54)은 시험이 build_account_indexes 를 직접 부른다
# 개발 서버를 TLS 로 띄워 둔 채(WLM_TLS=on, AIRGAP.md §13) 시험을 돌려도 평문 전제의 시험이 흔들리지 않게 고정한다
os.environ["WLM_TLS"] = "off"
os.environ["WLM_INGEST_PLAIN"] = "on"
os.environ["WLM_TRUSTED_PROXIES"] = ""
os.environ["WLM_HSTS_MAX_AGE"] = ""
os.environ["WLM_COOKIE_SECURE"] = "false"
os.environ["WLM_SEARCH_TIMEOUT_SEC"] = "30"
os.environ["WLM_SENSITIVE_ACCESS_LOG"] = "off"
# 권한 검토 주기 (B-72) — 개발 .env 값과 상관없이 기본값으로 (시험이 주기 넘김·끔을 따로 본다)
os.environ["WLM_ACCESS_REVIEW_DAYS"] = "92"
# 알림 전송기는 시험에서 돌지 않는다 — 시험이 dispatcher.drain() 으로 보낸다 (ADR-045, 백그라운드와 겨루지 않게)
os.environ["WLM_ALERT_DISPATCHER"] = "off"
os.environ["WLM_ALERT_RULE_TIMEOUT_SEC"] = "20"
# 정기 시험 전송은 감시가 실제 시각으로 보낸다 — 시험에서는 끄고 watchdog.scheduled_tests(now) 를 직접 부른다 (B-34)
os.environ["WLM_ALERT_TEST_WEEKDAY"] = "0"
# 2단계 인증은 시험에서 끈다 — 로그인하는 모든 시험이 등록부터 해야 한다. MFA 시험(test_api_mfa.py)이 설정을 바꿔 켠다 (B-74)
os.environ["WLM_MFA_REQUIRED"] = "off"


@pytest.fixture(scope="session", autouse=True)
def db_roles():
    """앱의 DB 권한을 운영 서버(deploy/db/harden.sh)와 같게 — 개발 DB 의 관리자 계정으로는 되고 운영에서만 막히는 SQL 을 잡는다 (ADR-086)."""
    import dbroles

    return dbroles.install()


@pytest.fixture(scope="module", autouse=True)
def _fresh_alert_engine():
    """통합 시험 모듈마다 시험 DB 를 새로 만든다 → 알림 엔진도 처음 설치한 서버처럼 시작한다.
    엔진은 프로세스에 하나라, 앞 모듈이 적용한 설정이 다음 모듈의 새 DB 에 '설정 변경'으로 기록·알림되지 않게 (ADR-043)."""
    from app import fieldstats
    from app.alerts import newterms
    from app.alerts.dispatcher import dispatcher
    from app.alerts.engine import engine

    engine.forget()
    newterms.forget()   # 처음 보는 값의 메모리도 상태 번호 열쇠라 새 DB 의 같은 번호가 앞 모듈 값을 이어받았다
    fieldstats.forget()   # 필드 카탈로그도 메모리에 모았다가 쓴다 — 앞 모듈의 것을 새 DB 에 쓰지 않게 (ADR-068)
    # 받는 곳 상태(실패 시작 시각 등)도 프로세스 메모리 — 앞 모듈이 실패로 남긴 받는 곳이 전체 실행이 느려 15분을 넘기면
    # 다음 모듈의 감시가 '알림 전송 실패'를 하나 더 냈다(부하가 있을 때만 실패하던 시험)
    dispatcher.targets.clear()
    yield


# 감사로그 해시 체인(B-71)을 다시 잇는다 — 체인 트리거가 시각을 지금으로 정하므로, 오래전에 쌓인 기록을 흉내 내는 시험은 트리거를
# 건너뛰어(session_replication_role = replica, 이 연결만) 넣거나 시각을 돌린 뒤 이것으로 '그때부터 이어져 온' 체인을 만든다.
# 머리를 먼저 잠가 그 사이 앱이 넣는 기록이 끼지 않게 한다
_RECHAIN = """
DO $$
DECLARE h TEXT; r RECORD;
BEGIN
    SELECT start_hash INTO h FROM audit_chain WHERE id = 1 FOR UPDATE;
    FOR r IN SELECT id, at, actor, actor_ip, action, target, detail FROM audit_log ORDER BY id LOOP
        UPDATE audit_log SET prev_hash = h,
               row_hash = audit_log_hash(audit_log_canonical(h, r.id, r.at, r.actor, r.actor_ip, r.action, r.target, r.detail))
         WHERE id = r.id RETURNING row_hash INTO h;
    END LOOP;
    UPDATE audit_chain SET last_id = COALESCE((SELECT max(id) FROM audit_log), 0), last_hash = h WHERE id = 1;
END
$$
"""


@pytest.fixture
def rechain():
    import psycopg

    def run():
        with psycopg.connect(os.environ["WLM_DATABASE_URL"], autocommit=True) as conn:
            conn.execute("SET session_replication_role = replica")
            conn.execute(_RECHAIN)

    return run
