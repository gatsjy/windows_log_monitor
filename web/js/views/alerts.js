// 알림 화면: 탭 줄(오른쪽에 엔진 상태 한마디·기간) → 문제가 있을 때만 띠 → 탭 내용. 정상일 때의 사실(주기·대기·묶음)은 그것을 쓰는 탭에만 둔다
//   이력(#/alerts?status=&severity=) — 지금 처리할 것이 또렷하고 끝난 것은 물러나는 목록. 날짜마다 묶음, 일괄 확인·해결, CSV
//   규칙 관리(#/alerts/rules) — Snort 처럼 규칙 묶음(왼쪽) + 규칙 표(오른쪽). 켜기/끄기, 추가·수정은 오른쪽 패널(ruleform.js)
//   알림 대상(#/alerts/targets) — 수신 그룹·외부 연동, 테스트 발송
//   무음(#/alerts/silences)   — 점검 시간대 등 알림을 잠시 보내지 않는 기간 (발생 기록은 남음)
//   예외(#/alerts/exceptions) — 규칙에서 빼는 조건 (알림 규칙 관리 권한만)
import * as api from '../api.js';
import { can } from '../auth.js';
import {
  ALERT_STATUS, GROUP_LABELS, SILENCE_DURATIONS, alertFlags, conditionView, deliveryChips, entityText, matchText, openAlert, queryView, resolutionSelect,
  resolutionText, silenceScope, statusMark,
} from '../alertdetail.js';
import { closeDrawer, openDrawer } from '../drawer.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { SEVERITIES, severityBadge } from '../levels.js';
import { setPage } from '../pagebar.js';
import { field, keepFocus, openRuleEditor, qualityText, row } from '../ruleform.js';
import { confirmModal, errorBox, fmtDuration, fmtNum, fmtRelative, fmtTime, html, qs, replaceParams, ruleTag, store, toast, ts, visible } from '../util.js';

const TYPE_LABELS = { email: '메일 수신 그룹', webhook: '웹훅', oracle: 'Oracle DB', '-': '설정 오류' };
// '전체' = 보관기간 안 전부 (서버 보관기간보다 넉넉한 10년) — 사이드바 숫자(확인 안 된 알림 전체)와 맞추려고
const RANGES = [['24h', '24시간'], ['7d', '7일'], ['30d', '30일'], ['365d', '1년'], ['3650d', '전체']];
const TABS = [['', '알림 이력'], ['rules', '규칙 관리'], ['targets', '알림 대상'], ['silences', '무음'], ['exceptions', '예외']];
const STATUS_FILTERS = [['open', ALERT_STATUS.open], ['acked', ALERT_STATUS.acked], ['resolved', ALERT_STATUS.resolved], ['', '전체']];
const EMPTY_TEXT = { open: '처리할 알림이 없습니다.', acked: '확인하고 해결하지 않은 알림이 없습니다.',
  resolved: '이 기간에 해결한 알림이 없습니다.', '': '이 기간에 발생한 알림이 없습니다.' };
const DAY = new Intl.DateTimeFormat('ko-KR', { month: 'long', day: 'numeric', weekday: 'long' });
const PERIOD_TABS = new Set(['', 'rules', 'silences']);   // 기간이 뜻을 갖는 탭만 — 알림 대상·예외는 지금 상태라 기간을 고를 것이 없다
const HISTORY_LIMIT = 200;
const RULE_STATES = [['all', '전체', () => true], ['on', '사용', (r) => r.enabled], ['observe', '관찰', (r) => r.mode === 'observe'], ['off', '꺼짐', (r) => !r.enabled]];

export async function mount(root, params, sub) {
  // 예외 탭(B-46)은 규칙을 관리하는 사람만 — 서버도 alerts.manage 로 막는다
  const tabs = TABS.filter(([k]) => k !== 'exceptions' || can('alerts.manage'));
  const tab = tabs.some(([k]) => k === sub) ? sub : '';
  let status = STATUS_FILTERS.some(([k]) => k === params.status) ? params.status : '';
  // 처리할 알림 목록(처리 안 됨·확인함)은 오래된 것까지 봐야 하므로 기본 기간을 '전체'로 (사이드바 숫자와 맞춤)
  let since = params.since || (status === 'open' || status === 'acked' ? '3650d' : '7d');
  // 규칙 하나만 (B-41): 묶음 알림 메일·메신저의 '자세히 보기'가 그 규칙의 알림 목록으로 온다
  let ruleFilter = tab ? '' : (params.rule || '');
  let severity = !tab && SEVERITIES[params.severity] ? params.severity : '';
  const severityCounts = { key: '', n: null };   // 심각도를 거르지 않고 받았을 때 센 수 — 하나로 좁힌 뒤에도 옆의 수가 사라지지 않게
  let config = null;
  let timer;
  const selected = new Set(); // 이력에서 체크한 알림 id (자동 새로고침해도 유지)
  // 이력 보기 (B-44): 알림마다 | 규칙 › 대상으로 묶어 — 장애 때 같은 규칙이 수십 PC 에서 터져도 다른 심각 알림이 묻히지 않게
  let view = store.get('wlm.alerts.view') === 'groups' ? 'groups' : 'list';
  // 규칙 관리 화면 상태 (묶음 선택·검색은 브라우저에 기억)
  const ui = { group: store.get('wlm.rules.group') || '', q: '', state: 'all' };

  // 이력의 주소: 지금 거른 조건을 그대로 — 다른 탭에 다녀와도, 주소를 나눠도 같은 목록
  const rangeName = () => RANGES.find(([v]) => v === since)?.[1] ?? since;
  const historyParams = () => ({ since, status, severity, rule: ruleFilter });
  const tabHref = (k) => `#/alerts${k ? `/${k}` : ''}?${qs(k ? { since } : historyParams())}`;

  root.innerHTML = html`
    <h1 class="page-title">알림</h1>
    <div class="det-bar">
      <div class="tabs" role="tablist">${tabs.map(([k, l]) => html`
        <a role="tab" href="${tabHref(k)}" class="${k === tab ? 'on' : ''}" aria-selected="${k === tab}">${l}<span class="tab-count" data-tabcount="${k}"></span></a>`)}</div>
      <span class="det-engine" data-engine></span>
      ${PERIOD_TABS.has(tab) ? html`<div class="seg" role="group" data-seg aria-label="기간">${RANGES.map(([v, l]) => html`<button type="button" data-v="${v}" class="${v === since ? 'on' : ''}" aria-pressed="${v === since}">${l}</button>`)}</div>` : ''}
    </div>
    <div data-problems></div>
    <div data-tab><div class="skeleton"></div></div>`;
  const pane = root.querySelector('[data-tab]');
  // 메뉴에 없는 탭은 헤더 제목도 그 탭 이름으로 (이력·규칙은 메뉴 이름 그대로)
  if (['targets', 'silences', 'exceptions'].includes(tab)) setPage({ title: tabs.find(([k]) => k === tab)[1] });

  root.querySelectorAll('[data-seg] button').forEach((b) => b.addEventListener('click', () => {
    since = b.dataset.v;
    root.querySelectorAll('[data-seg] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    moved();
    load();
  }));

  /** 조건이 바뀌었다: 주소창과 탭 링크를 맞춘다 */
  function moved() {
    replaceParams(`alerts${tab ? `/${tab}` : ''}`, tab ? { since } : historyParams());
    root.querySelectorAll('.tabs a').forEach((a, i) => { a.href = tabHref(tabs[i][0]); });
  }

  // ----------------------------------------------------------- 상단 공통
  // 상태 (ADR-045): 예전에는 설정 오류·마지막 오류가 비어 있으면 늘 초록이었다 — 평가가 멈춰도, 메일이 하루 종일 실패해도.
  // 정상이면 탭 줄 끝의 흐린 한마디(자세한 것은 도움말), 문제가 있을 때만 그 아래에 띠가 크게 뜬다
  let allProblems = tab === '';   // 다른 탭에서는 첫 줄만 — 휴대폰에서 탭마다 화면 절반을 차지했다
  const cycleText = () => (config.cycle_sec == null ? '' : `${config.cycle_sec < 10 ? config.cycle_sec.toFixed(1) : Math.round(config.cycle_sec)}초`);
  const waiting = () => config.notifiers.reduce((n, t) => n + (t.health?.queued || 0), 0);

  function renderStatus() {
    const problems = [
      ...(config.config_error ? [{ level: 'bad', text: `설정 파일 오류: ${config.config_error}` }] : []),
      ...(config.last_error ? [{ level: 'bad', text: `평가 오류: ${config.last_error}` }] : []),
      ...(config.health?.problems ?? []),
    ];
    const last = config.last_run_at ? fmtRelative(config.last_run_at) : '';
    const engine = root.querySelector('[data-engine]');
    engine.textContent = problems.length ? '' : last ? `엔진 정상, ${last} 평가` : '첫 평가 대기 중';
    engine.title = [`마지막 평가 ${last || '없음'}${cycleText() ? `, ${cycleText()} 소요` : ''}`, `평가 주기 ${config.interval_sec}초`,
      `사용 중인 규칙 ${config.rules.filter((r) => r.enabled).length}/${config.rules.length}개`, `전송 대기 ${fmtNum(waiting())}건`].join('\n');

    const el = root.querySelector('[data-problems]');
    el.onclick = (e) => { if (e.target.closest('[data-more]')) { allProblems = true; renderStatus(); } };
    const down = problems.some((p) => p.level === 'bad');
    const shown = allProblems ? problems : problems.slice(0, 1);
    keepFocus(el, () => {
      el.innerHTML = problems.length ? html`<div class="det-problems ${down ? 'down' : 'warn'}" role="status"><b>${down ? '알림 멈춤' : '확인 필요'}</b>
        <ul>${shown.map((p) => html`<li class="${p.level === 'bad' ? 'bad' : ''}">${p.text}</li>`)}</ul>
        ${problems.length > shown.length ? html`<button type="button" class="btn sm ghost" data-more>외 ${problems.length - shown.length}건 보기</button>` : ''}</div>` : '';
    });
    root.querySelector('[data-tabcount="rules"]').textContent = String(config.rules.length);
    root.querySelector('[data-tabcount="targets"]').textContent = String(config.notifiers.length);
    root.querySelector('[data-tabcount="silences"]').textContent = config.silences_active ? String(config.silences_active) : '';
    const clock = root.querySelector('[data-clock]');   // 규칙 탭의 평가 주기 (refreshRuns 가 표를 그대로 두고 이것만 바꾼다)
    if (clock) clock.innerHTML = engineFacts();
  }

  // ---------------------------------------------------------------- 이력
  /** 심각도마다 몇 건인지: 지금 목록(심각도를 거르지 않고 모두 받았을 때) → 기간 전체 통계 → 좁히기 전에 센 수. 모르면 수를 쓰지 않는다 */
  function countSeverities(items) {
    const key = [since, status, ruleFilter].join('|');
    if (severityCounts.key !== key) Object.assign(severityCounts, { key, n: null });
    if (!severity && items && items.length < HISTORY_LIMIT) {
      severityCounts.n = {};
      items.forEach((a) => { severityCounts.n[a.severity] = (severityCounts.n[a.severity] ?? 0) + 1; });
    } else if (!status && !ruleFilter) severityCounts.n = config.by_severity;
    return severityCounts.n;
  }

  /** 이력 도구줄: 처리 상태 | 심각도 | 규칙 조건 … 무음 · 보기 · 끝(end) */
  function historyBar(counts, items, end = '') {
    const total = counts.open + counts.acked + counts.resolved;
    const bySeverity = countSeverities(items);
    return html`<div class="det-tools">
      <div class="seg" role="group" data-status aria-label="처리 상태">${STATUS_FILTERS.map(([v, l]) => html`
        <button type="button" data-v="${v}" class="${v === status ? 'on' : ''}" aria-pressed="${v === status}">${l}<span class="seg-count">${fmtNum(v ? counts[v] : total)}</span></button>`)}</div>
      <div class="seg det-sev" role="group" data-sev aria-label="심각도">${Object.entries(SEVERITIES).map(([v]) => {
        const n = bySeverity ? bySeverity[v] ?? 0 : null;
        return html`<button type="button" data-v="${v}" class="${v === severity ? 'on' : ''} ${n === 0 ? 'zero' : ''}" aria-pressed="${v === severity}"
          title="${v === severity ? '심각도 조건 해제' : '이 심각도만 보기'}">${severityBadge(v)}${n == null ? '' : html`<span class="seg-count">${fmtNum(n)}</span>`}</button>`;
      })}</div>
      ${ruleFilter ? html`<span class="chip on det-rule">규칙: ${ruleFilter}
        <button type="button" class="btn ghost sm x" data-rule-clear aria-label="규칙 조건 해제">${icon('close')}</button></span>` : ''}
      ${config.silences_active ? html`<a class="tag dashed" href="#/alerts/silences?since=${since}" title="적용 중인 무음 보기">무음 ${config.silences_active}개</a>` : ''}
      <span class="end det-acts">
        <span class="seg" role="group" data-view aria-label="보기">${[['list', '알림별'], ['groups', '규칙·대상별']].map(([v, l]) => html`
          <button type="button" data-v="${v}" class="${v === view ? 'on' : ''}" aria-pressed="${v === view}">${l}</button>`)}</span>
        ${end}</span></div>`;
  }

  function bindHistoryToolbar(el) {
    const refilter = () => { selected.clear(); moved(); load(); };
    el.querySelectorAll('[data-status] button').forEach((b) => b.addEventListener('click', () => { status = b.dataset.v; refilter(); }));
    el.querySelectorAll('[data-sev] button').forEach((b) => b.addEventListener('click', () => { severity = severity === b.dataset.v ? '' : b.dataset.v; refilter(); }));
    el.querySelectorAll('[data-view] button').forEach((b) => b.addEventListener('click', () => {
      if (view === b.dataset.v) return;
      view = b.dataset.v;
      store.set('wlm.alerts.view', view);
      refilter();
    }));
    el.querySelector('[data-rule-clear]')?.addEventListener('click', () => { ruleFilter = ''; refilter(); });
  }

  const ruleCell = (a) => html`<td class="c-rule"><div class="line"><button type="button" class="row-open" data-open="${a.id}" title="${a.rule}">${a.rule}</button>${alertFlags(a)}</div></td>`;
  const targetCell = (a) => html`<td class="mono c-tgt" title="${a.group_key || ''}${a.terms_host ? ` (PC ${a.terms_host})` : ''}">${visible(a.group_key) || '–'}${a.terms_host ? html` <span class="muted">${visible(a.terms_host)}</span>` : ''}</td>`;

  /** 같은 규칙끼리 모은다(서버가 준 미해결·심각도 순서에서 처음 나온 자리로). same = 바로 위 줄과 같은 규칙 */
  function byRule(items) {
    const rules = new Map();
    items.forEach((g) => {
      const key = `${g.severity} ${g.rule}`;
      rules.set(key, [...(rules.get(key) ?? []), g]);
    });
    return [...rules.values()].flatMap((list) => list.map((g, i) => ({ ...g, same: i > 0 })));
  }

  /** 묶어 보기 (B-44): 규칙 › 대상마다 한 줄, 규칙은 첫 줄에 한 번만. 행을 누르면 그 묶음의 가장 최근 알림 — 상세의 '함께 해결'이 묶음 전체를 처리한다 */
  function renderGroups(res, counts) {
    const el = pane;
    const items = byRule(res?.items ?? []);
    const mark = (g, st) => (g[st] ? html`<span class="ast ${st}">${ALERT_STATUS[st]} ${fmtNum(g[st])}</span>` : '');
    el.innerHTML = html`<section class="card">
      ${historyBar(counts, null)}
      ${items.length ? html`<div class="table-wrap"><table class="table alert-table by-group">
        <thead><tr><th class="c-sev">심각도</th><th class="c-rule">규칙</th><th class="c-tgt">대상</th><th class="c-n r">알림</th><th class="c-st">처리</th><th class="c-time">마지막 발생</th><th class="c-act"></th></tr></thead>
        <tbody>${items.map((g, i) => html`<tr class="clickable ${g.open + g.acked ? '' : 'row-done'} ${g.same ? 'same' : ''}" data-g="${i}">
          <td class="c-sev">${severityBadge(g.severity)}</td>
          <td class="c-rule" title="${g.rule}"><b>${g.rule}</b></td>
          <td class="mono c-tgt"><button type="button" class="row-open" data-g-open="${i}" aria-label="${g.rule}, ${g.group_key || '대상 없음'}">${visible(g.group_key) || '–'}</button>${g.terms_host ? html` <span class="muted">${visible(g.terms_host)}</span>` : ''}</td>
          <td class="r c-n"><span>${fmtNum(g.n)}</span></td>
          <td class="c-st">${mark(g, 'open')}${mark(g, 'acked')}${mark(g, 'resolved')}</td>
          <td class="c-time" title="처음 발생 ${fmtTime(g.first_fired_at)}">${ts(g.last_fired_at)}</td>
          <td class="r c-act">${g.open ? html`<button type="button" class="btn ghost sm" data-g-ack="${i}" title="이 묶음의 처리 안 됨 알림을 모두 확인으로 표시">모두 확인</button>` : ''}</td>
        </tr>`)}</tbody></table></div>
        ${res.truncated ? html`<p class="table-note">미해결, 심각도 순으로 ${fmtNum(res.limit)}개까지 표시합니다.</p>` : ''}`
        : emptyHistory()}
    </section>`;
    bindHistoryToolbar(el);
    el.querySelectorAll('tr[data-g]').forEach((tr) => tr.addEventListener('click', (e) => {
      if (e.target.closest('[data-g-ack]')) return;
      openAlert(items[Number(tr.dataset.g)].last_id, { onChange: load });
    }));
    el.querySelectorAll('[data-g-ack]').forEach((b) => b.addEventListener('click', async () => {
      const g = items[Number(b.dataset.gAck)];
      b.disabled = true;
      try {
        const r = await api.send('POST', '/api/alerts/handle', { ids: [g.last_id], action: 'ack', with_related: true });
        toast(`${g.rule} · ${g.group_key || '전체'}: ${fmtNum(r.changed.length)}건을 확인했습니다.`, { type: 'success' });
        load();
      } catch (err) {
        b.disabled = false;
        toast(err.message, { type: 'error' });
      }
    }));
  }

  /** 상태 뒤의 곁말: 처리 안 됨은 얼마나 기다렸나, 확인함은 누가, 해결됨은 어떻게·누가 */
  function handling(a) {
    const who = a.status === 'acked' ? a.acked_by : a.status === 'resolved' && !a.auto_resolved ? a.resolved_by : '';
    const how = a.status === 'open' ? fmtRelative(a.fired_at).replace(/ 전$/, '째') : resolutionText(a);
    return html`${statusMark(a)} <span class="c-how">${how}${who ? html` <span class="mono">${who}</span>` : ''}${a.note_count ? html`<span class="c-notes">메모 ${a.note_count}</span>` : ''}</span>`;
  }

  const emptyHistory = () => html`<div class="empty">${severity || ruleFilter ? '조건에 맞는 알림이 없습니다.' : EMPTY_TEXT[status]}</div>`;

  /** 발생한 날마다 한 묶음 — 줄마다 같은 날짜를 되풀이하지 않는다. 마지막 묶음은 상한에 잘렸을 수 있어 수를 쓰지 않는다 */
  function byDay(items) {
    const days = [];
    items.forEach((a) => {
      const key = new Date(a.fired_at).toDateString();
      if (days.at(-1)?.key !== key) days.push({ key, at: new Date(a.fired_at), items: [] });
      days.at(-1).items.push(a);
    });
    const today = new Date().toDateString();
    const yesterday = new Date(Date.now() - 86400000).toDateString();
    return days.map((d, i) => ({ items: d.items, n: i === days.length - 1 && items.length >= HISTORY_LIMIT ? '' : `${fmtNum(d.items.length)}건`,
      name: d.key === today ? '오늘' : d.key === yesterday ? '어제' : '', date: `${d.at.getFullYear() === new Date().getFullYear() ? '' : `${d.at.getFullYear()}년 `}${DAY.format(d.at)}` }));
  }

  function renderHistory(items, counts) {
    const el = pane;
    const shown = new Set(items.map((a) => a.id));
    [...selected].forEach((id) => { if (!shown.has(id)) selected.delete(id); });
    el.innerHTML = html`<section class="card">
      <div class="det-bars">
        ${historyBar(counts, items, html`
          ${items.length ? html`<label class="pick-all-narrow"><input type="checkbox" data-all="bar"> 모두 선택</label>` : ''}
          <button type="button" class="btn ghost sm" data-csv title="지금 조건의 알림과 처리 기록">${icon('download')}CSV</button>`)}
        <div class="bulk-bar" data-bulk hidden>
          <b data-bulk-count></b>
          <input class="input" data-bulk-note maxlength="2000" placeholder="조치 내용 (선택)" aria-label="조치 내용">
          <button type="button" class="btn" data-bulk-act="ack">확인</button>
          ${can('alerts.handle') ? html`${resolutionSelect('bulk')}<button type="button" class="btn primary" data-bulk-act="resolve">해결</button>` : ''}
          <button type="button" class="btn ghost" data-bulk-clear>선택 해제</button>
          <div data-bulk-msg></div>
        </div>
      </div>
      ${items.length ? html`<div class="table-wrap"><table class="table alert-table">
        <thead><tr><th class="pick"><input type="checkbox" data-all="head" aria-label="보이는 알림 모두 선택"></th><th class="c-sev">심각도</th><th class="c-time">발생</th><th class="c-rule">규칙</th><th class="c-tgt">대상</th><th class="c-n r">건수</th><th class="c-st">처리</th><th class="c-dlv">전송</th></tr></thead>
        ${byDay(items).map((d) => html`<tbody><tr class="day"><th colspan="8" scope="rowgroup">${d.name ? html`<b>${d.name}</b> ` : ''}${d.date}${d.n ? html` <span>${d.n}</span>` : ''}</th></tr>
        ${d.items.map((a) => html`<tr class="clickable is-${a.status} ${a.status === 'resolved' ? 'row-done' : ''}" data-id="${a.id}">
          <td class="pick"><input type="checkbox" data-sel="${a.id}" ${selected.has(a.id) ? 'checked' : ''} aria-label="알림 #${a.id} 선택"></td>
          <td class="c-sev">${severityBadge(a.severity)}</td>
          <td class="c-time" title="${fmtTime(a.fired_at)}">${ts(a.fired_at, { date: false })}</td>
          ${ruleCell(a)}
          ${targetCell(a)}
          <td class="r c-n">${a.event_count ? html`<span>${fmtNum(a.event_count)}</span>` : '–'}</td>
          <td class="c-st">${handling(a)}</td>
          <td class="c-dlv">${deliveryChips(a.deliveries)}</td>
        </tr>`)}</tbody>`)}</table></div>
        ${items.length >= HISTORY_LIMIT ? html`<p class="table-note">최근 ${HISTORY_LIMIT}건까지 표시합니다. 전체 목록은 CSV로 내려받으세요(최대 1만 건).</p>` : ''}`
        : emptyHistory()}
    </section>`;

    el.querySelector('[data-csv]').addEventListener('click', () => exportCsv('/api/alerts', historyParams(), { what: '알림 이력' }));
    bindHistoryToolbar(el);
    el.querySelectorAll('tr[data-id]').forEach((tr) => tr.addEventListener('click', (e) => {
      if (e.target.closest('.pick')) return;
      openAlert(tr.dataset.id, { onChange: load });
    }));
    const bar = el.querySelector('[data-bulk]');
    const boxes = [...el.querySelectorAll('[data-sel]')];
    // 모두 선택: 표 머리줄 + 도구줄(좁은 화면은 머리줄이 숨으므로)
    const alls = [...el.querySelectorAll('[data-all]')];
    const sync = () => {
      bar.hidden = !selected.size;
      bar.querySelector('[data-bulk-count]').textContent = `${fmtNum(selected.size)}건 선택`;
      alls.forEach((all) => {
        all.checked = selected.size > 0 && selected.size === boxes.length;
        all.indeterminate = selected.size > 0 && selected.size < boxes.length;
      });
    };
    boxes.forEach((cb) => cb.addEventListener('change', () => {
      if (cb.checked) selected.add(Number(cb.dataset.sel)); else selected.delete(Number(cb.dataset.sel));
      sync();
    }));
    alls.forEach((all) => all.addEventListener('change', () => {
      boxes.forEach((cb) => { cb.checked = all.checked; if (all.checked) selected.add(Number(cb.dataset.sel)); else selected.delete(Number(cb.dataset.sel)); });
      sync();
    }));
    bar.querySelector('[data-bulk-clear]').addEventListener('click', () => { selected.clear(); boxes.forEach((cb) => { cb.checked = false; }); sync(); });
    bar.querySelectorAll('[data-bulk-act]').forEach((b) => b.addEventListener('click', async () => {
      const action = b.dataset.bulkAct;
      const label = action === 'resolve' ? '해결로 표시' : '확인으로 표시';
      const resolution = action === 'resolve' ? bar.querySelector('[data-bulk-resolution]').value : null;
      if (action === 'resolve' && !resolution) {
        bar.querySelector('[data-bulk-msg]').innerHTML = errorBox(new Error('종료 분류를 선택하세요.'));
        bar.querySelector('[data-bulk-resolution]').focus();
        return;
      }
      const ok = await confirmModal({ title: `알림 ${label}`, message: `선택한 알림 ${selected.size}건을 ${label}하시겠습니까?`, confirmText: label });
      if (!ok) return;
      b.disabled = true;
      try {
        const res = await api.send('POST', '/api/alerts/handle', { ids: [...selected], action, resolution,
          note: bar.querySelector('[data-bulk-note]').value.trim() });
        selected.clear();
        await load();
        const skipped = res.unchanged.length ? ` 이미 처리된 ${res.unchanged.length}건은 제외했습니다.` : '';
        toast(`${res.changed.length}건을 ${action === 'resolve' ? '해결' : '확인'}했습니다.${skipped}`, { type: 'success' });
      } catch (err) {
        b.disabled = false;
        bar.querySelector('[data-bulk-msg]').innerHTML = errorBox(err);
      }
    }));
    sync();
  }

  // ------------------------------------------------------------------ 무음
  /** 상태와 그 아래 작은 줄: 남은 시간 / 시작까지 / 일찍 해제한 사람 */
  function silenceState(m) {
    const until = (at) => fmtDuration(Math.max(0, Math.round((new Date(at) - Date.now()) / 1000)));
    const [label, left] = m.state === 'active' ? ['적용 중', `${until(m.ends_at)} 남음`]
      : m.state === 'upcoming' ? ['예정', `${until(m.starts_at)} 뒤 시작`]
        : m.ended_by ? ['해제', html`<span class="mono">${m.ended_by}</span>`] : ['끝남', ''];
    return html`<div>${label}</div>${left ? html`<div class="sub">${left}</div>` : ''}`;
  }

  function renderSilences(data) {
    const el = pane;
    const handler = can('alerts.handle');
    const order = { active: 0, upcoming: 1, ended: 2 };
    const items = [...data.items].sort((a, b) => order[a.state] - order[b.state] || new Date(b.starts_at) - new Date(a.starts_at));
    el.innerHTML = html`<section class="card">
      <div class="det-tools">
        <p class="ad-note">무음 중 발생한 알림은 이력에만 남고 보내지 않습니다. 한 번에 최대 ${data.max_days}일까지 지정할 수 있습니다.</p>
        ${handler ? html`<button type="button" class="btn primary end" data-new>무음 추가</button>` : ''}
      </div>
      ${items.length ? html`<div class="table-wrap"><table class="table silence-table">
        <thead><tr><th>상태</th><th>무음 범위</th><th>기간</th><th>사유</th><th class="r">보내지 않은 알림</th><th>만든 사람</th><th></th></tr></thead>
        <tbody>${items.map((m) => html`<tr class="sil-${m.state} ${m.state === 'ended' ? 'row-done' : ''}">
            <td class="nowrap c-state">${silenceState(m)}</td>
            <td class="c-key"><div>${m.rule ?? '모든 규칙'}</div><div class="sub ${m.group_key ? 'mono' : ''}">${m.group_key == null ? '모든 대상' : visible(m.group_key) || '(대상 없음)'}</div></td>
            <td class="nowrap run">${ts(m.starts_at, { seconds: false })} ~ ${ts(m.ends_at, { seconds: false, date: new Date(m.starts_at).toDateString() !== new Date(m.ends_at).toDateString() })}</td>
            <td class="c-why">${m.reason}</td>
            <td class="r">${m.suppressed ? `${fmtNum(m.suppressed)}건` : html`<span class="muted">0건</span>`}</td>
            <td class="nowrap"><span class="mono">${m.created_by}</span><div class="sub">${fmtRelative(m.created_at)}</div></td>
            <td class="r nowrap">${handler && m.state !== 'ended' ? html`<button type="button" class="btn sm" data-end="${m.id}">${m.state === 'active' ? '해제' : '취소'}</button>` : ''}</td>
          </tr>`)}</tbody></table></div>`
        : html`<div class="empty">${rangeName()} 안에 적용했거나 예정된 무음이 없습니다.</div>`}
    </section>`;
    el.querySelector('[data-new]')?.addEventListener('click', openSilenceEditor);
    el.querySelectorAll('[data-end]').forEach((b) => b.addEventListener('click', async () => {
      const m = items.find((x) => String(x.id) === b.dataset.end);
      const verb = m.state === 'active' ? '해제' : '취소';
      // 확인창 기본 '취소' 버튼과 '무음 취소'가 같은 글자가 되지 않게 닫기 버튼 문구를 바꾼다
      const ok = await confirmModal({ title: `무음 ${verb}`, message: `'${silenceScope(m)}' 무음을 ${verb}하시겠습니까?`,
        confirmText: `무음 ${verb}`, cancelText: '닫기', danger: m.state === 'active' });
      if (!ok) return;
      b.disabled = true;
      try {
        await api.send('DELETE', `/api/alerts/silences/${m.id}`);
        toast(`무음을 ${verb}했습니다.`, { type: 'success' });
        load();
      } catch (err) {
        b.disabled = false;
        toast(err.message, { type: 'error' });
      }
    }));
  }

  function openSilenceEditor() {
    const toInput = (d) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    const start = new Date();
    const body = openDrawer({ title: '무음 추가', subtitle: '점검·배포 중 알림 전송을 중지합니다.' });
    body.innerHTML = html`<div class="fs">
      ${field('규칙', html`<select class="select" data-rule>
        <option value="">모든 규칙</option>
        ${[...config.rules].sort((a, b) => (a.sid ?? 1e9) - (b.sid ?? 1e9)).map((r) => html`<option value="${r.name}">${r.sid ? `${r.sid} · ` : ''}${r.name}</option>`)}
      </select>`)}
      ${field('대상', html`<input class="input mono" data-key maxlength="500" placeholder="비우면 모든 대상. 예: WEB-01">`)}
      <div class="fr" data-target-kind hidden><span>대상 종류</span><div><div class="seg" role="group" aria-label="대상 종류">
        <button type="button" data-v="pc" class="on">PC 이름</button><button type="button" data-v="value">값 조합 (구분자 ·)</button></div></div></div>
      ${row('기간', html`<input class="input at" type="datetime-local" data-start value="${toInput(start)}" aria-label="시작"><span>~</span>
        <input class="input at" type="datetime-local" data-end value="${toInput(new Date(start.getTime() + 3600e3))}" aria-label="끝">`)}
      ${row('', html`<span class="muted">시작부터</span>${SILENCE_DURATIONS.map(([sec, label]) => html`<button type="button" class="btn sm" data-sec="${sec}">${label}</button>`)}`)}
      ${field(html`사유 <em>*</em>`, html`<input class="input" data-reason maxlength="500" placeholder="예: 정기 패치 작업 (변경 요청 CR-1234)">`)}
      <p class="fs-note">모든 규칙·모든 대상으로 지정하면 해당 기간에 알림을 보내지 않습니다. 감사 로그에 기록됩니다.</p>
      <div data-msg></div></div>
      <div class="form-actions"><span class="grow"></span><button type="button" class="btn" data-cancel>취소</button><button type="button" class="btn primary" data-save>무음 걸기</button></div>`;
    body.querySelector('[data-cancel]').addEventListener('click', closeDrawer);
    const startEl = body.querySelector('[data-start]');
    const endEl = body.querySelector('[data-end]');
    // 처음 보는 값 규칙은 대상 자리가 PC 인지 값 조합인지 골라야 한다 — PC 범위 사용자는 PC 로만 걸 수 있고 서버가 target=pc 로 구분한다
    const ruleEl = body.querySelector('[data-rule]');
    const kindBox = body.querySelector('[data-target-kind]');
    const syncKind = () => { kindBox.hidden = config.rules.find((r) => r.name === ruleEl.value)?.kind !== 'new_terms'; };
    ruleEl.addEventListener('change', syncKind);
    kindBox.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
      kindBox.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
    }));
    body.querySelectorAll('[data-sec]').forEach((b) => b.addEventListener('click', () => {
      const from = startEl.value ? new Date(startEl.value) : new Date();
      endEl.value = toInput(new Date(from.getTime() + Number(b.dataset.sec) * 1000));
    }));
    body.querySelector('[data-save]').addEventListener('click', async (e) => {
      const reason = body.querySelector('[data-reason]').value.trim();
      if (!reason) { body.querySelector('[data-reason]').focus(); return; }
      if (!endEl.value) { endEl.focus(); return; }
      const key = body.querySelector('[data-key]').value.trim();
      e.target.disabled = true;
      try {
        const pcTarget = !kindBox.hidden && kindBox.querySelector('.on')?.dataset.v === 'pc' && key;
        await api.send('POST', '/api/alerts/silences', {
          rule: ruleEl.value || null, group_key: key || null, reason,
          starts_at: startEl.value ? new Date(startEl.value).toISOString() : null, ends_at: new Date(endEl.value).toISOString(),
          ...(pcTarget ? { target: 'pc' } : {}),
        });
        closeDrawer();
        load();
      } catch (err) {
        e.target.disabled = false;
        body.querySelector('[data-msg]').innerHTML = errorBox(err);
      }
    });
  }

  // ------------------------------------------------------------ 규칙 관리
  function groupsOf(rules) {
    const order = [];
    rules.forEach((r) => { if (!order.includes(r.group)) order.push(r.group); });
    return order.map((g) => {
      const items = rules.filter((r) => r.group === g);
      return { name: g, total: items.length, on: items.filter((r) => r.enabled).length };
    });
  }

  /** 규칙별 데이터 유무 (B-37 2단계): 이 규칙이 보는 채널·이벤트를 보낸 PC / 대상 PC — 채널이 빠진 PC 가 있으면 경고 색, 이벤트 ID 는 드물 수 있어 숫자만 */
  function coverageLine(r) {
    const c = r.coverage;
    if (!c || !c.pcs) return '';
    const seen = c.event_pcs ?? c.channel_pcs;   // 소스만 보는 규칙은 채널·이벤트 수가 없다
    const text = c.missing_total ? `${fmtNum(c.missing_total)}대 데이터 없음` : seen != null ? `PC ${fmtNum(seen)}/${fmtNum(c.pcs)}대` : `PC ${fmtNum(c.pcs)}대`;
    const tip = [
      `대상 PC ${fmtNum(c.pcs)}대 (최근 7일 안에 같은 소스를 보낸 PC)`,
      // 규칙이 채널을 정하지 않으면 그 이벤트 ID 가 실제로 오는 채널로 본다 (4625 → Security)
      c.channel_pcs != null ? `채널 ${c.channels.join(', ')}: 7일 안에 보낸 PC ${fmtNum(c.channel_pcs)}대${c.channels_implied ? ' (이벤트 ID 기준 채널)' : ''}` : '',
      c.event_pcs != null ? `이벤트 ${c.event_ids.join(', ')}: 30일 안에 보낸 PC ${fmtNum(c.event_pcs)}대` : '',
      c.missing_total ? `채널을 보내지 않는 PC ${fmtNum(c.missing_total)}대: ${c.missing.join(', ')}${c.missing_total > c.missing.length ? ' …' : ''}\n감사 정책과 에이전트 설정을 확인하세요.` : '',
      r.enabled ? runTip(r) : '',
    ].filter(Boolean).join('\n');
    return html`<div class="run-chip ${c.missing_total ? 'warn' : 'ok'}" title="${tip}">${text}</div>`;
  }

  function criteria(r) {
    if (r.kind === 'agent_silent') return `${fmtDuration(r.silent_for_sec)} 이상 수신 없음`;
    if (r.kind === 'stream_silent') return '평소보다 오래 채널 수신 없음 (PC는 수신 중)';
    if (r.kind === 'new_terms') {
      return `처음 보는 ${r.fields.map((k) => GROUP_LABELS[k] ?? k.replace(/^f\./, '')).join(' + ')} · ${fmtDuration(r.history_sec)} 동안 없던 값`;
    }
    if (r.kind === 'correlation') return `${fmtDuration(r.window_sec)} 안에 서로 다른 전술 ${fmtNum(r.min_tactics)}개 이상 · ${entityText(r.entities)}마다`;
    const by = r.group_by === 'none' ? '전체 합산' : `${GROUP_LABELS[r.group_by] ?? r.group_by.replace(/^f\./, '')}별`;
    const distinct = r.distinct?.field ? ` · 서로 다른 ${GROUP_LABELS[r.distinct.field] ?? r.distinct.field} ${fmtNum(r.distinct.min)} 이상` : '';
    return `${fmtDuration(r.window_sec)} 동안 ${fmtNum(r.threshold)}건 이상${distinct} · ${by}`;
  }

  // 규칙 평가 상태 (ADR-045)
  const RUN_LEVEL = { error: 'bad', timeout: 'bad', stale: 'bad', truncated: 'warn', slow: 'warn' };

  const runTip = ({ run }) => (run?.last_run_at ? `마지막 평가 ${fmtRelative(run.last_run_at)}, ${(run.duration_ms / 1000).toFixed(2)}초 소요`
    + `\n기준 초과 묶음 ${fmtNum(run.candidates || 0)}개, 알림 ${fmtNum(run.fired || 0)}건` : '');

  /** 평가 상태. 정상이면 말하지 않는다(그 자리에는 데이터를 보낸 PC 수가 있다) — 오류·지연만 글로 */
  function runChip(r) {
    const run = r.run || {};
    const terms = r.kind === 'new_terms' && r.enabled ? termsChip(run.terms) : '';
    if (run.state === 'ok' || run.state === 'off') return html`${terms}`;   // 꺼짐은 스위치(볼 수만 있으면 첫 칸의 글)가 이미 말한다
    return html`<div class="run-chip ${RUN_LEVEL[run.state] ?? ''}" title="${runTip(r)}">${run.label ?? '–'}</div>${terms}`;
  }

  // 처음 보는 값 규칙(B-47): 배우는 중이면 알리지 않는다는 것을 보여 준다 — '조용함'을 '처음 보는 값 없음'으로 읽지 않게
  function termsChip(t) {
    if (!t) return '';
    const held = `값 ${fmtNum(t.terms)}/${fmtNum(t.max)}`;
    if (t.backfilling) {
      // 남은 구간 — 주기마다 남은 것 기준의 % 는 거의 끝날 때까지 몇 %에 머물렀다(검토)
      return html`<div class="run-chip" title="과거 로그를 학습하는 동안 알림을 보류합니다.${t.reason ? ` 사유: ${t.reason}` : ''}">과거 로그 학습 중</div><div class="sub">${fmtDuration(t.backfill_left_sec)} 남음, ${held}</div>`;
    }
    const learning = t.learn_until && new Date(t.learn_until) > new Date();
    if (learning) {
      const days = Math.ceil((new Date(t.learn_until) - new Date()) / 86400000);
      return html`<div class="run-chip" title="학습 기간에는 처음 보는 값을 알리지 않습니다.">학습 중</div><div class="sub">${days}일 남음, ${held}</div>`;
    }
    return html`<div class="run-chip sub ${t.overflow ? 'bad' : t.spread_timeouts ? 'warn' : ''}">${held}${t.overflow ? ` · 상한 초과 ${fmtNum(t.overflow)}` : ''}${
      t.spread_timeouts ? html` · <span title="PC 무음으로 보내지 않은 알림이 다른 PC로 확산됐는지 시간 안에 확인하지 못했습니다. 규칙 조건을 좁히세요.">확산 여부 확인 시간 초과 ${fmtNum(t.spread_timeouts)}</span>` : ''}</div>`;
  }

  function runError(r) {
    const run = r.run || {};
    if (run.state !== 'error' && run.state !== 'timeout') return '';
    const since = run.error_since ? `${fmtRelative(run.error_since).replace(/ 전$/, '')}째 ` : '';
    return html`<div class="rule-run-error">${since}동작하지 않음: ${run.error}${run.state === 'timeout'
      ? '. 조건을 좁힌 뒤 미리보기로 확인하세요.' : ''}</div>`;
  }

  // 규칙 탭은 입력 중일 수 있어 표를 다시 그리지 않고 상태 줄과 평가·발생 칸만 바꾼다
  async function refreshRuns() {
    try {
      config = await api.get('/api/alerts/config', { since });
    } catch {
      return;
    }
    if (!root.isConnected) return;
    renderStatus();
    for (const r of config.rules) {
      const cell = root.querySelector(`[data-run="${CSS.escape(r.name)}"]`);
      if (cell) cell.innerHTML = runChip(r);
      const err = root.querySelector(`[data-run-error="${CSS.escape(r.name)}"]`);
      if (err) err.innerHTML = runError(r);
      cell?.closest('tr').classList.toggle('rule-bad', isBroken(r));
      const fired = root.querySelector(`[data-fired="${CSS.escape(r.name)}"]`);
      if (fired) fired.innerHTML = firedCell(r);
    }
  }

  // ---- 규칙 표의 칸
  const isBroken = (r) => r.enabled && RUN_LEVEL[r.run?.state] === 'bad';
  const NOISY_FP = 0.5;      // 분류한 알림의 절반 이상이 오탐이고
  const NOISY_MIN = 5;       // 5건 넘게 분류했으면 규칙을 손봐야 한다 — 그 아래는 우연일 수 있다

  function firedCell(r) {
    return html`<div class="${r.fired ? '' : 'muted'}">${fmtNum(r.fired)}</div>${r.last_fired_at ? html`<div class="sub" title="마지막 발생 ${fmtTime(r.last_fired_at)}">${fmtRelative(r.last_fired_at)}</div>` : ''}`;
  }

  function tagCell(r) {
    const mitre = r.tags.filter((t) => /^MITRE\s/i.test(t));
    const rest = r.tags.filter((t) => !/^MITRE\s/i.test(t));
    // 기법과 항목은 표 안의 두 열 — 없는 쪽도 자리를 비워 두어 아래위가 맞는다
    const line = (tags) => html`<span>${tags.slice(0, 1).map(ruleTag)}${tags.length > 1 ? html` <span class="muted small">+${tags.length - 1}</span>` : ''}</span>`;
    // 전술은 상관 알림이 세는 값 — 줄에는 번호만, 이름은 올렸을 때
    return html`<td class="r-tags" title="${[r.tags.join(', '), r.tactics?.length ? `전술: ${r.tactics.join(' · ')}` : ''].filter(Boolean).join('\n')}"><div>${line(mitre)}${line(rest)}</div></td>`;
  }

  function condCell(r) {
    // PC 이름은 하이픈에서 줄이 나뉘지 않게 하나씩 묶는다
    const names = (list, all) => (list?.length ? list.map((x, i) => html`<span class="mono nowrap">${x}${i < list.length - 1 ? ',' : ''}</span> `) : all);
    const plain = (list, all) => (list?.length ? list.join(', ') : all);
    const [tip, view] = r.kind === 'agent_silent' ? [plain(r.hosts, '모든 PC'), names(r.hosts, '모든 PC')]
      : r.kind === 'stream_silent' ? [`PC: ${plain(r.hosts, '모든 PC')}\n채널: ${plain(r.channels, '모든 채널')}`, html`${names(r.hosts, '모든 PC')} <span class="muted">${plain(r.channels, '모든 채널')}</span>`]
      : r.kind === 'correlation' ? ['다른 규칙의 알림을 태그의 MITRE 전술로 묶습니다.', '다른 규칙의 알림']
      : [matchText(r.match), conditionView(r.match)];
    return html`<td class="r-cond"><div class="line" title="${tip}">${view}</div><div class="sub line" title="${criteria(r)}">${criteria(r)}</div></td>`;
  }

  /** 이름 아래 셋째 줄: 문제가 있을 때만. 평가 오류는 따로 두어 새로고침이 그것만 바꾼다 */
  function issues(r) {
    const q = r.quality;
    const judged = q ? q.tp + q.fp : 0;
    const lines = [
      r.unknown_notify.length ? `없는 받는 곳: ${r.unknown_notify.join(', ')}` : '',
      r.unknown_tactic_tags?.length ? `전술을 알 수 없는 태그: ${r.unknown_tactic_tags.join(', ')}` : '',
      judged >= NOISY_MIN && q.fp_rate >= NOISY_FP ? `오탐 ${Math.round(q.fp_rate * 100)}% (분류한 ${fmtNum(judged)}건 중)` : '',
    ].filter(Boolean);
    return html`<div data-run-error="${r.name}">${runError(r)}</div>${lines.map((l) => html`<div class="rule-issue">${l}</div>`)}`;
  }

  /** 받는 곳 경로(B-26)·에스컬레이션(B-43): 자주 볼 일이 없어 접어 두고, 펼친 것은 기억한다 */
  function routesBox() {
    const routes = config.routes ?? [];
    const steps = config.escalations ?? [];
    if (!routes.length && !steps.length) return '';
    const sev = (list) => list.map((s) => SEVERITIES[s]?.label ?? s).join('·');
    return html`<details class="rule-routes" ${store.get('wlm.rules.routes') === '1' ? 'open' : ''}>
      <summary>${[routes.length ? `받는 곳 경로 ${routes.length}개` : '', steps.length ? `에스컬레이션 ${steps.length}개` : ''].filter(Boolean).join(' · ')}</summary>
      ${routes.length ? html`<p class="ad-note">받는 곳 경로: 조건에 맞는 알림의 받는 곳을 추가하거나 대체합니다. 위에서부터 적용하며 YAML 편집의 <code>routes</code>에서 설정합니다.</p>
        <ul>${routes.map((r) => html`<li><b>${r.name}</b>
          <span class="muted">${[r.groups.length ? `묶음 ${r.groups.join(', ')}` : '', r.tags.length ? `태그 ${r.tags.join(', ')}` : '',
            r.severities.length ? sev(r.severities) : '', r.rules.length ? `규칙 ${r.rules.join(', ')}` : '',
            r.hosts.length ? `PC ${r.hosts.join(', ')}` : ''].filter(Boolean).join(' · ') || '모든 알림'}</span>
          → ${r.replace ? '대체: ' : '추가: '}${r.notify.join(', ')}${r.continue ? ' (다음 경로도 확인)' : ''}</li>`)}</ul>` : ''}
      ${steps.length ? html`<p class="ad-note">에스컬레이션: 기한 안에 확인 또는 해결하지 않은 알림을 다른 받는 곳에 다시 알립니다. YAML 편집의 <code>escalations</code>에서 설정합니다.</p>
        <ul>${steps.map((p) => html`<li><b>${p.name}</b>
          <span class="muted">${p.severities.length ? sev(p.severities) : '모든 심각도'}${p.rules.length ? ` · 규칙 ${p.rules.join(', ')}` : ''}</span>:
          ${p.steps.map((s) => `${fmtDuration(s.after_sec)} ${s.unless === 'acked' ? '미확인' : '미해결'} → ${s.notify.join(', ')}`).join(' / ')}
          ${p.ack_timeout_sec ? ` / 확인한 뒤 ${fmtDuration(p.ack_timeout_sec)} 미해결 → 다시 열기, ${p.steps[0].notify.join(', ')}` : ''}</li>`)}</ul>` : ''}</details>`;
  }

  /** 묶음 목록 아래의 작은 표: 엔진이 이 규칙들을 얼마나 자주, 얼마나 걸려 보는지 */
  const engineFacts = () => html`<dt>평가 주기</dt><dd>${config.interval_sec}초</dd>
    <dt>소요 시간</dt><dd>${cycleText() || '–'}</dd><dt>마지막 평가</dt><dd>${config.last_run_at ? fmtRelative(config.last_run_at) : '대기 중'}</dd>`;

  function shownRules() {
    const q = ui.q.trim().toLowerCase();
    return config.rules.filter((r) => (!ui.group || r.group === ui.group)
      && RULE_STATES.find(([k]) => k === ui.state)[2](r)
      && (!q || [r.name, r.description, String(r.sid ?? ''), ...r.tags, matchText(r.match)].join(' ').toLowerCase().includes(q)))
      .sort((a, b) => (a.sid ?? 1e9) - (b.sid ?? 1e9));
  }

  function renderRules() {
    const el = pane;
    const admin = can('alerts.manage');
    const groups = groupsOf(config.rules);
    if (ui.group && !groups.some((g) => g.name === ui.group)) ui.group = '';
    // 묶음의 수: 모두 켜져 있으면 개수만, 하나라도 꺼져 있으면 '켠 수/전체'
    const count = (on, total) => html`<span class="group-count ${on < total ? 'part' : ''}" title="사용 ${on}개, 전체 ${total}개">${on < total ? `${on}/${total}` : total}</span>`;

    el.innerHTML = html`<div class="rules-layout">
      <div class="rule-side">
        <nav class="rule-groups" aria-label="규칙 묶음">
          <div class="group-item ${ui.group ? '' : 'on'}"><button type="button" class="group-pick" data-group="" aria-pressed="${!ui.group}">
            <span class="group-name">모든 규칙</span>${count(config.rules.filter((r) => r.enabled).length, config.rules.length)}</button></div>
          ${groups.map((g) => html`<div class="group-item ${ui.group === g.name ? 'on' : ''}">
            <button type="button" class="group-pick" data-group="${g.name}" aria-pressed="${ui.group === g.name}" title="${g.name}">
              <span class="group-name">${g.name}</span>${count(g.on, g.total)}</button>
            ${admin ? html`<button type="button" class="switch ${g.on === g.total ? 'on' : g.on ? 'part' : ''}" role="switch"
              aria-checked="${g.on === g.total ? 'true' : g.on ? 'mixed' : 'false'}" data-group-toggle="${g.name}" aria-label="${g.name} 묶음 사용"
              title="${g.on === g.total ? '묶음 전체 끄기' : '묶음 전체 켜기'}"></button>` : ''}
          </div>`)}
        </nav>
        <dl class="rule-clock" data-clock>${engineFacts()}</dl>
      </div>
      <section class="rule-main">
        <div class="det-tools">
          <input class="input" type="search" data-q value="${ui.q}" placeholder="이름·SID·태그·조건 검색" aria-label="규칙 검색">
          <div class="seg" role="group" data-state aria-label="규칙 상태">${RULE_STATES.map(([k, l, is]) => html`
            <button type="button" data-v="${k}" class="${ui.state === k ? 'on' : ''}" aria-pressed="${ui.state === k}">${l}<span class="seg-count">${config.rules.filter(is).length}</span></button>`)}</div>
          <span class="end det-acts"><span data-promote-box></span>
            ${admin ? html`<button type="button" class="btn ghost" data-yaml title="config/alerts.yaml 편집">YAML 편집</button>
              <button type="button" class="btn primary" data-new>규칙 추가</button>` : ''}</span>
        </div>
        ${routesBox()}
        <div class="rule-list" data-rules></div>
        ${admin ? '' : html`<p class="table-note">규칙을 변경하려면 관리자 또는 알림 규칙 관리 권한이 필요합니다.</p>`}
      </section>
    </div>`;
    renderRuleList();

    el.querySelectorAll('[data-group]').forEach((b) => b.addEventListener('click', () => {
      ui.group = b.dataset.group;
      store.set('wlm.rules.group', ui.group);
      el.querySelectorAll('[data-group]').forEach((x) => { x.parentElement.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      renderRuleList();
    }));
    // 표만 다시 그린다 — 입력 칸까지 갈아 끼우면 한글을 조합하던 중에 글자가 끊긴다
    el.querySelector('[data-q]').addEventListener('input', (e) => { ui.q = e.target.value; renderRuleList(); });
    el.querySelectorAll('[data-state] button').forEach((b) => b.addEventListener('click', () => {
      ui.state = b.dataset.v;
      el.querySelectorAll('[data-state] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      renderRuleList();
    }));
    el.querySelector('.rule-routes')?.addEventListener('toggle', (e) => store.set('wlm.rules.routes', e.target.open ? '1' : ''));
    el.querySelector('[data-new]')?.addEventListener('click', () => openRuleEditor({
      config, onSaved: load, rule: null, defaults: { group: ui.group } }));
    el.querySelector('[data-yaml]')?.addEventListener('click', openYamlEditor);
    el.querySelectorAll('[data-group-toggle]').forEach((sw) => sw.addEventListener('click', async () => {
      const items = config.rules.filter((r) => r.group === sw.dataset.groupToggle);
      const turnOn = items.some((r) => !r.enabled);
      if (!turnOn) {
        const ok = await confirmModal({
          title: '규칙 묶음 끄기',
          message: `'${sw.dataset.groupToggle}' 묶음의 규칙 ${items.length}개를 모두 끄시겠습니까?`,
          confirmText: '모두 끄기',
        });
        if (!ok) return;
      }
      toggle(items.map((r) => r.name), turnOn, sw);
    }));
  }

  function renderRuleList() {
    const el = pane.querySelector('[data-rules]');
    const admin = can('alerts.manage');
    const shown = shownRules();
    const observing = shown.filter((r) => r.mode === 'observe');
    el.innerHTML = shown.length ? html`<div class="table-wrap"><table class="table rules-table">
      <thead><tr><th class="r-sw">사용</th><th class="r-sid">SID</th><th class="r-sev">심각도</th><th class="r-name">규칙</th><th class="r-cond">조건과 기준</th><th class="r-tags">태그</th>
        <th class="r-to">받는 곳</th><th class="r-run">상태·데이터</th><th class="r-fp r" title="최근 90일, 종료 분류한 알림 기준">오탐률</th><th class="r-n r" title="선택한 기간에 발생한 알림">${rangeName()} 발생</th></tr></thead>
      <tbody>${shown.map((r) => {
        const judged = r.quality ? r.quality.tp + r.quality.fp : 0;
        return html`<tr class="${admin ? 'clickable' : ''} ${r.enabled ? '' : 'rule-off'} ${isBroken(r) ? 'rule-bad' : ''}" data-rule="${r.name}">
          <td class="r-sw">${admin ? html`<button type="button" class="switch ${r.enabled ? 'on' : ''}" role="switch" aria-checked="${r.enabled}"
              data-toggle="${r.name}" aria-label="${r.name} 사용"></button>`
            : html`<span class="muted">${r.enabled ? '사용' : '꺼짐'}</span>`}</td>
          <td class="r-sid mono">${r.sid ?? '–'}</td>
          <td class="r-sev">${severityBadge(r.severity)}</td>
          <td class="r-name"><div class="line">${admin ? html`<button type="button" class="row-open" data-edit="${r.name}" title="${r.name}">${r.name}</button>` : html`<b title="${r.name}">${r.name}</b>`}${r.mode === 'observe'
              ? html` <span class="tag dashed" title="관찰 모드: 알림을 기록만 하고 보내지 않습니다.">관찰</span>` : ''}</div>
            ${r.description ? html`<div class="sub line" title="${r.description}">${r.description}</div>` : ''}${issues(r)}</td>
          ${condCell(r)}
          ${tagCell(r)}
          <td class="r-to" title="${r.notify.join(', ')}">${r.notify.join(', ') || html`<span class="muted">없음</span>`}</td>
          <td class="r-run"><div data-run="${r.name}">${runChip(r)}</div>${coverageLine(r)}</td>
          <td class="r-fp r" title="${qualityText(r.quality)}">${judged ? html`<div>${Math.round(r.quality.fp_rate * 100)}%</div><div class="sub">${fmtNum(judged)}건 중</div>` : html`<span class="muted">–</span>`}</td>
          <td class="r-n r" data-fired="${r.name}">${firedCell(r)}</td>
        </tr>`;
      })}</tbody></table></div>`
      : html`<div class="empty">${config.rules.length ? '조건에 맞는 규칙이 없습니다.' : '규칙이 없습니다. \'규칙 추가\'로 만드세요.'}</div>`;
    setPage({ count: `${fmtNum(shown.length)}개` });

    const box = pane.querySelector('[data-promote-box]');
    box.innerHTML = admin && observing.length ? html`<button type="button" class="btn" data-promote title="관찰 중인 규칙의 알림 전송을 시작합니다.">관찰 끝내기 ${observing.length}</button>` : '';
    box.querySelector('[data-promote]')?.addEventListener('click', async (e) => {
      const names = observing.map((r) => r.name);
      const btn = e.currentTarget;
      const ok = await confirmModal({
        title: '관찰 끝내기',
        message: `관찰 중인 규칙 ${names.length}개(${names.slice(0, 5).join(', ')}${names.length > 5 ? ' …' : ''})의 알림 전송을 시작하시겠습니까?`,
        confirmText: '관찰 끝내기',
      });
      if (!ok) return;
      btn.disabled = true;
      try {
        await api.send('POST', '/api/alerts/rules/mode', { names, mode: 'active' });
        toast(`규칙 ${names.length}개의 관찰을 끝냈습니다.`, { type: 'success' });
        load();
      } catch (err) {
        btn.disabled = false;
        toast(err.message, { type: 'error' });
      }
    });
    el.querySelectorAll('tr[data-rule]').forEach((tr) => tr.addEventListener('click', (e) => {
      if (!admin || e.target.closest('[data-toggle]')) return;
      openRuleEditor({ config, onSaved: load, rule: config.rules.find((r) => r.name === tr.dataset.rule) });
    }));
    el.querySelectorAll('[data-toggle]').forEach((sw) => sw.addEventListener('click', () => {
      const rule = config.rules.find((r) => r.name === sw.dataset.toggle);
      toggle([rule.name], !rule.enabled, sw);
    }));
  }

  async function toggle(names, enabled, sw) {
    // 기다리는 동안 꺼 둔 스위치는 초점을 잃는다 — 다시 그린 뒤 같은 스위치로 돌려준다
    const mark = document.activeElement === sw ? [...sw.attributes].find((x) => /^data-(group-)?toggle$/.test(x.name)) : null;
    sw.disabled = true;
    try {
      await api.send('POST', '/api/alerts/rules/enabled', { names, enabled });
      config.rules.forEach((r) => { if (names.includes(r.name)) r.enabled = enabled; });
      renderStatus();
      keepFocus(pane, renderRules);
      if (mark) pane.querySelector(`[${mark.name}="${CSS.escape(mark.value)}"]`)?.focus({ preventScroll: true });
      toast(names.length > 1 ? `규칙 ${names.length}개를 ${enabled ? '켰습니다' : '껐습니다'}.` : `규칙을 ${enabled ? '켰습니다' : '껐습니다'}.`, { type: 'success' });
    } catch (err) {
      sw.disabled = false;
      toast(err.message, { type: 'error' });
    }
  }

  function openYamlEditor() {
    const body = openDrawer({ title: '규칙 파일 편집', subtitle: html`<span class="mono">config/alerts.yaml</span> · 오류가 있으면 저장되지 않습니다.` });
    body.closest('.drawer').classList.add('rule-drawer');
    body.classList.add('re');
    body.innerHTML = html`
      <textarea class="input editor yaml" spellcheck="false" data-yaml aria-label="규칙 파일">${config?.yaml ?? ''}</textarea>
      <div class="re-foot"><div data-msg></div>
        <div class="re-acts"><button type="button" class="btn" data-cancel>취소</button><button type="button" class="btn primary" data-save>검증 후 저장</button></div></div>`;
    body.querySelector('[data-cancel]').addEventListener('click', closeDrawer);
    const msg = body.querySelector('[data-msg]');
    const save = async (confirmed) => {
      try {
        const res = await api.send('PUT', `/api/alerts/config${confirmed ? '?confirm_empty=1' : ''}`, body.querySelector('[data-yaml]').value);
        msg.innerHTML = html`<div class="callout">저장했습니다. 규칙 ${res.rules}개</div>`;
        setTimeout(() => { closeDrawer(); load(); }, 700);
      } catch (err) {
        msg.innerHTML = errorBox(err);
        // 규칙이 하나도 남지 않는 저장은 서버가 한 번 막는다 — 정말 비우려는 것인지 묻고 다시 보낸다
        if (!confirmed && err.reason === 'confirm_empty' && await confirmModal({
          title: '알림 규칙 모두 삭제', message: err.message, danger: true, confirmText: '모두 삭제하고 저장', cancelText: '취소' })) save(true);
      }
    };
    body.querySelector('[data-save]').addEventListener('click', () => save(false));
  }

  // ------------------------------------------------------------ 알림 대상
  const tested = new Map();   // 테스트 발송 결과(이름 → html) — 15초마다 표를 다시 그려도 남게

  // 받는 곳마다 최근 전송 상태 (ADR-045, 서버를 다시 시작하면 처음부터). 정상은 흐린 한 줄, 실패만 또렷하게
  function targetState(n) {
    const h = n.health || {};
    if (n.error || h.state === 'error') return html`<div class="dlv gave_up">설정 오류</div>${n.error ? html`<div class="sub bad">${n.error}</div>` : ''}`;
    if (h.state === 'failing') {
      return html`<div class="dlv gave_up">${fmtRelative(h.failing_since).replace(/ 전$/, '')}째 전송 실패</div>
        <div class="sub bad">${h.last_error ?? ''}</div>`;
    }
    return html`<div class="muted">${h.state === 'ok' ? `정상, ${fmtRelative(h.last_ok_at)} 전송` : '서버 시작 후 전송 없음'}</div>`;
  }

  /** 이 받는 곳이 받는 알림: 규칙 수와 심각도별 수, 그 아래 규칙 이름. 괄호 안 이름은 규칙이 아닌 길(경로·에스컬레이션·대체 경로) */
  function receives(n) {
    if (!n.used_by.length) return html`<span class="muted">받는 알림 없음</span>`;
    const rules = config.rules.filter((r) => n.used_by.includes(r.name));
    const ways = n.used_by.filter((x) => /^\(.*\)$/.test(x)).map((x) => x.slice(1, -1));
    const bySeverity = Object.entries(SEVERITIES).map(([k, s]) => [s.label, rules.filter((r) => r.severity === k).length]).filter(([, c]) => c).map(([l, c]) => `${l} ${c}`);
    return html`<div>${rules.length ? html`규칙 ${rules.length}개 <span class="muted">${bySeverity.join(', ')}</span>` : ways.join(', ')}</div>
      ${rules.length ? html`<div class="sub line">${[...ways, ...rules.map((r) => r.name)].join(', ')}</div>` : ''}`;
  }

  function renderNotifiers() {
    const el = pane;
    const g = config.grouping;
    const queued = waiting();
    const admin = can('alerts.manage');
    const settings = can('settings.manage') ? html`<a class="btn end" href="#/settings/groups">수신자·연동 설정</a>` : '';
    el.innerHTML = html`<section class="card">
      <div class="det-tools"><p class="ad-note"><span class="${queued ? 'det-wait' : ''}">전송 대기 ${fmtNum(queued)}건.</span> ${!g ? '' : g.interval_sec
        ? `메일·메신저는 같은 규칙의 알림을 ${fmtDuration(g.wait_sec)} 모아 ${fmtDuration(g.interval_sec)} 간격으로 묶어 보냅니다. 심각은 모으지 않고 1분 간격으로 보냅니다.`
        : '묶음 전송을 사용하지 않습니다.'}</p>${settings}</div>
      ${!config.notifiers.length ? html`<div class="empty">알림 대상이 없습니다. 환경설정에서 수신 그룹이나 외부 연동을 추가하세요.</div>` : html`
      <div class="table-wrap"><table class="table target-table">
      <thead><tr><th>받는 곳</th><th>주소</th><th>받는 알림</th><th>상태</th><th class="r">대기</th>${admin ? html`<th></th>` : ''}</tr></thead>
      <tbody>${config.notifiers.map((n) => html`<tr>
        <td class="nowrap"><b>${n.name}</b><div class="sub">${TYPE_LABELS[n.type] ?? n.type}</div></td>
        <td class="mono c-addr">${n.target || '–'}</td>
        <td class="c-used" title="${n.used_by.join(', ')}">${receives(n)}</td>
        <td class="c-state">${targetState(n)}<div data-result="${n.name}">${tested.get(n.name) ?? ''}</div></td>
        <td class="r ${n.health?.queued ? '' : 'muted'}">${fmtNum(n.health?.queued || 0)}건</td>
        ${admin ? html`<td class="r nowrap"><button type="button" class="btn sm" data-test="${n.name}">테스트 발송</button></td>` : ''}
      </tr>`)}</tbody></table></div>`}
      ${can('settings.manage') ? '' : html`<p class="table-note">받는 곳은 환경설정에서 관리자가 관리합니다.</p>`}</section>`;
    el.querySelectorAll('[data-test]').forEach((b) => b.addEventListener('click', async () => {
      const name = b.dataset.test;
      const show = (content) => {
        tested.set(name, content);
        const out = root.querySelector(`[data-result="${CSS.escape(name)}"]`);   // 기다리는 동안 표를 다시 그렸을 수 있다
        if (out) out.innerHTML = content;
      };
      b.disabled = true;
      show(html`<div class="sub">전송 중…</div>`);
      try {
        await api.send('POST', `/api/alerts/test/${encodeURIComponent(name)}`);
        show(html`<div class="sub good">테스트: 전송했습니다. 받는 곳에서 확인하세요.</div>`);
      } catch (err) {
        show(html`<div class="sub bad">테스트: ${err.message}</div>`);
      } finally {
        b.disabled = false;
      }
    }));
  }

  // ------------------------------------------------------------------ 규칙 예외 (B-46)
  const EXCEPTION_STATE = { active: '적용 중', expired: '만료', ended: '끝냄' };

  function renderExceptions(data) {
    const el = pane;
    const overdue = (e) => e.state === 'active' && e.review_at && new Date(e.review_at) < new Date();
    el.innerHTML = html`<section class="card">
      <div class="det-tools">
        <p class="ad-note">조건에 맞는 이벤트를 규칙에서 제외합니다. 만료가 없는 예외에는 검토일을 지정하세요.</p>
        <button type="button" class="btn primary end" data-new>예외 추가</button></div>
      ${data.items.length ? html`<div class="table-wrap"><table class="table"><thead><tr>
          <th>상태</th><th>규칙과 제외 조건</th><th>사유</th><th>만료</th><th>검토일</th><th>만든 사람</th><th></th></tr></thead>
        <tbody>${data.items.map((e) => html`<tr class="exc-${e.state} ${e.state === 'active' ? '' : 'row-done'}">
          <td class="nowrap"><div>${EXCEPTION_STATE[e.state] ?? e.state}</div>${e.ended_by ? html`<div class="sub mono">${e.ended_by}</div>` : ''}</td>
          <td class="c-key"><div>${e.rule}</div>${queryView(e.term)}</td>
          <td class="c-why">${e.reason}</td>
          <td class="nowrap">${e.expires_at ? ts(e.expires_at, { seconds: false }) : html`<span class="muted">없음</span>`}</td>
          <td class="nowrap">${e.review_at ? ts(e.review_at, { seconds: false }) : html`<span class="muted">없음</span>`}${overdue(e) ? html`<div class="sub warn">검토일 지남</div>` : ''}</td>
          <td class="nowrap"><span class="mono">${e.created_by}</span><div class="sub">${fmtTime(e.created_at, { seconds: false })}</div></td>
          <td class="r nowrap">${e.state === 'active' ? html`<button type="button" class="btn sm" data-end="${e.id}">끝내기</button>` : ''}</td></tr>`)}</tbody></table></div>`
        : html`<div class="empty">규칙 예외가 없습니다.</div>`}
    </section>`;
    el.querySelector('[data-new]').addEventListener('click', () => exceptionForm(data.rules));
    el.querySelectorAll('[data-end]').forEach((b) => b.addEventListener('click', async () => {
      const e = data.items.find((x) => String(x.id) === b.dataset.end);
      const ok = await confirmModal({ title: '예외 끝내기', message: `'${e.rule}' 규칙의 예외 ${e.term} 적용을 끝내시겠습니까?`,
        confirmText: '끝내기', cancelText: '취소' });
      if (!ok) return;
      try {
        await api.send('POST', `/api/alerts/exceptions/${e.id}/end`, {});
        toast('예외를 끝냈습니다. 다음 평가부터 다시 탐지합니다.', { type: 'success' });
        load();
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    }));
    if (params.rule && params.term && !renderExceptions.prefilled) {   // 알림 상세의 '예외로 빼기'에서 왔으면 한 번 열어 준다
      renderExceptions.prefilled = true;
      exceptionForm(data.rules, { rule: params.rule, term: params.term });
    }
  }

  function exceptionForm(rules, preset = {}) {
    const body = openDrawer({ title: '규칙 예외 추가', subtitle: '조건에 맞는 이벤트를 규칙에서 제외합니다.' });
    const date = (d) => (d ? new Date(`${d}T23:59:59`).toISOString() : null);
    body.innerHTML = html`<div class="fs">
      ${field('규칙', html`<select class="select" data-rule>${rules.map((r) => html`<option ${r === preset.rule ? 'selected' : ''}>${r}</option>`)}</select>`)}
      ${field(html`제외 조건 <em>*</em>`, html`<input class="input mono" data-term placeholder="하나만. 예: user:svc_backup, ip:10.0.0.5,10.0.0.6, host:BACKUP-01">`)}
      ${field(html`사유 <em>*</em>`, html`<input class="input" data-reason placeholder="예: 백업 서비스 계정, 매일 02시 정상 로그온">`)}
      <div class="fs-grid">${field('만료', html`<input class="input" type="date" data-expires>`)}${field('검토일', html`<input class="input" type="date" data-review>`)}</div>
      <p class="fs-note">만료를 비우면 끝낼 때까지 적용됩니다.</p>
      <div data-effect aria-live="polite"></div></div>
      <div class="form-actions"><button type="button" class="btn" data-preview>미리보기 (최근 24시간)</button><span class="grow"></span>
        <button type="button" class="btn primary" data-save>예외 추가</button></div>`;
    body.querySelector('[data-term]').value = preset.term || '';
    const value = () => ({ rule: body.querySelector('[data-rule]').value, term: body.querySelector('[data-term]').value.trim(),
      reason: body.querySelector('[data-reason]').value.trim(), expires_at: date(body.querySelector('[data-expires]').value),
      review_at: date(body.querySelector('[data-review]').value) });
    const effect = body.querySelector('[data-effect]');
    body.querySelector('[data-preview]').addEventListener('click', async () => {
      try {
        const r = await api.send('POST', '/api/alerts/exceptions/preview', value());
        effect.innerHTML = html`<div class="callout ${r.matched && r.removed === r.matched ? 'warn' : ''}">최근 ${r.hours}시간 동안 규칙에 맞은 ${fmtNum(r.matched)}건 중 ${fmtNum(r.removed)}건이 제외됩니다. 조건: ${queryView(r.term)}</div>`;
      } catch (err) {
        effect.innerHTML = errorBox(err);
      }
    });
    body.querySelector('[data-save]').addEventListener('click', async () => {
      try {
        const r = await api.send('POST', '/api/alerts/exceptions', value());
        closeDrawer();
        toast(`예외를 추가하고 다른 관리자에게 알렸습니다. 최근 24시간 기준 ${fmtNum(r.removed)}건이 제외됩니다.`, { type: 'success' });
        load();
      } catch (err) {
        effect.innerHTML = errorBox(err);
      }
    });
  }

  /** 헤더의 건수 = 지금 목록의 건수. 심각도·규칙으로 좁히면 서버가 센 수(상태별)가 아니라 받은 줄을 센다 */
  function historyCount(items, c) {
    if (!severity && !ruleFilter) return `${fmtNum(status ? c[status] : c.open + c.acked + c.resolved)}건`;
    return view === 'groups' ? '' : `${fmtNum(items.length)}건${items.length >= HISTORY_LIMIT ? ' 이상' : ''}`;
  }

  async function load() {
    try {
      // 다른 탭에서도 이력 탭의 숫자(기간 안 전체)를 보여 주려고 counts 만 가볍게 받는다
      const [cfg, history, silences] = await Promise.all([
        api.get('/api/alerts/config', { since }),
        api.get('/api/alerts', tab || view === 'groups' ? { since, limit: 1 } : { ...historyParams(), limit: HISTORY_LIMIT }),
        tab === 'silences' ? api.get('/api/alerts/silences', { since })
          : tab === 'exceptions' ? api.get('/api/alerts/exceptions')
            : !tab && view === 'groups' ? api.get('/api/alerts/groups', historyParams()) : null,
      ]);
      if (!root.isConnected) return;   // 그 사이 다른 화면으로 옮겼다 — 헤더의 건수를 덮지 않게
      config = cfg;
      renderStatus();
      const c = history.counts;
      root.querySelector('[data-tabcount=""]').textContent = fmtNum(c.open + c.acked + c.resolved);
      // 15초마다 다시 그려도 키보드로 보던 자리가 남게
      keepFocus(pane, () => {
        if (tab === 'rules') renderRules();
        else if (tab === 'targets') renderNotifiers();
        else if (tab === 'silences') renderSilences(silences);
        else if (tab === 'exceptions') renderExceptions(silences);
        else if (view === 'groups') renderGroups(silences, c);
        else renderHistory(history.items, c);
      });
      if (tab !== 'rules') setPage({ count: tab ? '' : historyCount(history.items, c) });   // 규칙 수는 renderRuleList 가 적는다
    } catch (err) {
      const box = root.querySelector('[data-tab]');
      if (box) box.innerHTML = errorBox(err); // 세션 만료로 로그인 화면이 화면을 갈아 끼운 뒤 끝난 요청이면 무시
    }
  }

  await load();
  // 규칙 관리 화면은 입력 중일 수 있어 자동 새로고침하지 않는다. 이력에서 알림을 고르는 중일 때도 멈춘다
  timer = setInterval(() => {
    if (document.hidden || document.querySelector('.drawer')) return;
    if (tab === 'rules') refreshRuns();
    else if (tab === 'exceptions') return;   // 예외는 바뀔 일이 드물고 표를 다시 그리면 끝내기 확인이 어긋난다
    else if (!selected.size) load();
  }, 15000);
  return () => clearInterval(timer);
}
