-- 주요정보통신기반시설 DBMS D-17 (ADR-086): 감사 표를 지키는 함수를 모두 다시 정의한다. 앱 계정의 비밀번호를 얻은 사람도 자기 흔적을 지우지
-- 못하게 하는 것이 목적이다. 해시 체인(022)은 지워진 뒤에 '지워졌다'고 알려 줄 뿐이다. 이 함수들의 주인은 관리자(wlm_dba)다(deploy/db/harden.sh).
-- 0.9.5 까지는 앱 계정이 주인이라 바꿔 끼울 수 있었다 → 내용이 그대로인 함수도 여기서 다시 넣는다.
--
-- 1) 이름을 찾는 곳을 pg_catalog 로 못 박고(SET search_path), 우리 표와 함수는 public. 을 붙여 부른다. 트리거는 기록을 넣고 지우는 계정의 설정으로
--    돈다. 앱 쪽이 public 에 now() 나 > 와 이름이 같은 것을 만들어 앞세우면 아래 검사가 그것을 불러, 방금 남은 기록을 지우고 체인 머리까지
--    되돌릴 수 있었다(재현). pg_temp 를 맨 뒤에 적는 까닭: 적지 않으면 임시 표를 가장 먼저 찾는다.
-- 2) 보관기간 정리 스위치(wlm.audit_purge)로도 1년이 안 된 기록은 지우지 못한다. 스위치는 앱 계정이 스스로 켤 수 있다. 1년은 접속기록 보관의 법정
--    최소다(개인정보의 안전성 확보조치 기준 제8조). 기본 보관기간(3년) 정리는 그대로 된다. 시각은 트리거가 정하고 고칠 수 없어 꾸밀 수 없다.
-- 3) 체인 머리는 방금 받은 번호로만 옮긴다. 가장 큰 번호로 밀어 두면 그 뒤의 기록이 모두 실패해 감사를 끄는 것과 같았다(재현).
-- 4) 트리거도 처음 모양으로 다시 건다(맨 아래). 같은 까닭으로, 조건(WHEN)을 붙여 두거나 꺼 두었을 수 있다.

CREATE OR REPLACE FUNCTION audit_log_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('wlm.audit_purge', true) = 'on' THEN
        IF OLD.at < now() - interval '365 days' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit_log 의 1년이 안 된 기록은 삭제할 수 없습니다 (append-only)';
    END IF;
    RAISE EXCEPTION 'audit_log 는 수정하거나 삭제할 수 없습니다 (append-only)';
END
$$;

-- 022 와 같다. 넣은 뒤의 번호·시각·해시는 여기서만 정한다
CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    head RECORD;
BEGIN
    SELECT last_hash INTO head FROM public.audit_chain WHERE id = 1 FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit_chain 머리가 없어 감사로그를 남길 수 없습니다 (위·변조 증명, B-71)';
    END IF;
    NEW.id := nextval(pg_get_serial_sequence('public.audit_log', 'id'));
    NEW.at := clock_timestamp();
    NEW.prev_hash := head.last_hash;
    NEW.row_hash := public.audit_log_hash(public.audit_log_canonical(NEW.prev_hash, NEW.id, NEW.at, NEW.actor, NEW.actor_ip,
                                                                     NEW.action, NEW.target, NEW.detail));
    UPDATE public.audit_chain SET last_id = NEW.id, last_hash = NEW.row_hash WHERE id = 1;
    RETURN NEW;
END
$$;

-- currval = 이 연결이 방금 받은 번호. 받은 적이 없으면 오류가 나 그때도 막힌다
CREATE OR REPLACE FUNCTION audit_chain_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.id = OLD.id AND NEW.start_hash = OLD.start_hash AND NEW.started_at = OLD.started_at
       AND NEW.backfill_rows = OLD.backfill_rows AND NEW.backfill_max_id = OLD.backfill_max_id AND NEW.last_id > OLD.last_id
       AND NEW.last_id = currval(pg_get_serial_sequence('public.audit_log', 'id')) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_chain 은 감사로그 INSERT 만 앞으로 옮길 수 있습니다 (위·변조 증명, B-71)';
END
$$;

-- 022 와 한 글자도 같다(app/integrity.canonical 과도). 위의 audit_log_chain 이 못 박은 search_path 안에서 불리므로 여기에는 SET 을 달지 않는다
CREATE OR REPLACE FUNCTION audit_log_canonical(p_prev TEXT, p_id BIGINT, p_at TIMESTAMPTZ, p_actor TEXT, p_ip TEXT,
                                               p_action TEXT, p_target TEXT, p_detail JSONB) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
    SELECT concat_ws('|',
        CASE WHEN p_prev IS NULL THEN 'N' ELSE char_length(p_prev) || ':' || p_prev END,
        p_id::text,
        ((extract(epoch FROM p_at) * 1000000)::bigint)::text,
        CASE WHEN p_actor IS NULL THEN 'N' ELSE char_length(p_actor) || ':' || p_actor END,
        CASE WHEN p_ip IS NULL THEN 'N' ELSE char_length(p_ip) || ':' || p_ip END,
        CASE WHEN p_action IS NULL THEN 'N' ELSE char_length(p_action) || ':' || p_action END,
        CASE WHEN p_target IS NULL THEN 'N' ELSE char_length(p_target) || ':' || p_target END,
        CASE WHEN p_detail IS NULL THEN 'N' ELSE char_length(p_detail::text) || ':' || p_detail::text END)
$$;

CREATE OR REPLACE FUNCTION audit_log_hash(p_canonical TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$ SELECT encode(sha256(convert_to(p_canonical, 'UTF8')), 'hex') $$;

-- 결재 기록(032, 036): 언제나 거절
CREATE OR REPLACE FUNCTION access_reviews_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION '% 는 수정하거나 삭제할 수 없습니다 (권한 검토 결재 증적)', TG_TABLE_NAME;
END
$$;

CREATE OR REPLACE FUNCTION inspections_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION '% 는 수정하거나 삭제할 수 없습니다 (접속기록 점검 결재 증적)', TG_TABLE_NAME;
END
$$;

-- 알림 설정 판본(015)도 같은 스위치·같은 보관기간이라 함께. 이 표의 주인은 앱 쪽(wlm_owner)이다
CREATE OR REPLACE FUNCTION alert_config_versions_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('wlm.audit_purge', true) = 'on' THEN
        IF OLD.applied_at < now() - interval '365 days' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'alert_config_versions 의 1년이 안 된 기록은 삭제할 수 없습니다 (append-only)';
    END IF;
    RAISE EXCEPTION 'alert_config_versions 는 수정하거나 삭제할 수 없습니다 (append-only)';
END
$$;

-- 꺼져 있던 것도 켜진다. 앞의 정의는 003, 022, 032, 036
CREATE OR REPLACE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_guard();
CREATE OR REPLACE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_log_guard();
CREATE OR REPLACE TRIGGER audit_log_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_chain();
CREATE OR REPLACE TRIGGER audit_chain_guard BEFORE UPDATE OR DELETE ON audit_chain FOR EACH ROW EXECUTE FUNCTION audit_chain_guard();
CREATE OR REPLACE TRIGGER audit_chain_no_truncate BEFORE TRUNCATE ON audit_chain FOR EACH STATEMENT EXECUTE FUNCTION audit_chain_guard();
CREATE OR REPLACE TRIGGER access_reviews_append_only BEFORE UPDATE OR DELETE ON access_reviews FOR EACH ROW EXECUTE FUNCTION access_reviews_guard();
CREATE OR REPLACE TRIGGER access_reviews_no_truncate BEFORE TRUNCATE ON access_reviews FOR EACH STATEMENT EXECUTE FUNCTION access_reviews_guard();
CREATE OR REPLACE TRIGGER access_review_entries_append_only BEFORE UPDATE OR DELETE ON access_review_entries
    FOR EACH ROW EXECUTE FUNCTION access_reviews_guard();
CREATE OR REPLACE TRIGGER access_review_entries_no_truncate BEFORE TRUNCATE ON access_review_entries
    FOR EACH STATEMENT EXECUTE FUNCTION access_reviews_guard();
CREATE OR REPLACE TRIGGER inspections_append_only BEFORE UPDATE OR DELETE ON inspections FOR EACH ROW EXECUTE FUNCTION inspections_guard();
CREATE OR REPLACE TRIGGER inspections_no_truncate BEFORE TRUNCATE ON inspections FOR EACH STATEMENT EXECUTE FUNCTION inspections_guard();
CREATE OR REPLACE TRIGGER inspection_entries_append_only BEFORE UPDATE OR DELETE ON inspection_entries FOR EACH ROW EXECUTE FUNCTION inspections_guard();
CREATE OR REPLACE TRIGGER inspection_entries_no_truncate BEFORE TRUNCATE ON inspection_entries
    FOR EACH STATEMENT EXECUTE FUNCTION inspections_guard();
