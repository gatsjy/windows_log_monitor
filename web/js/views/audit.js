// 감사 로그 (관리자 전용): 누가 언제 어디서 무엇을 했는지. CSV 로 내려받아 심사 증적으로 제출.
// 원장 모양: 날짜마다 묶고 시각 → 행위 → 사람 → 접속 IP → 대상과 내용 → 번호 순서로 읽는다.
import * as api from '../api.js';
import { can } from '../auth.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { RESOLUTIONS } from '../alertdetail.js';
import { LEVELS } from '../levels.js';
import { setPage } from '../pagebar.js';
import { dayLabel, errorBox, fmtNum, fmtTime, html, mono, replaceParams, visible } from '../util.js';

const RANGES = [['24h', '24시간'], ['7d', '7일'], ['30d', '30일'], ['90d', '90일'], ['365d', '1년']];
const GROUPS = [
  ['', '전체 행위'], ['auth.', '로그인·세션'], ['user.', '사용자 관리'], ['access_review.', '권한 검토'], ['events.', '로그 조회'],
  ['alerts.', '알림 설정'], ['alerts.config.', '알림 설정 변경(판본)'], ['dashboard.', '대시보드'], ['settings.', '환경설정'], ['retention.', '보관기간 만료 삭제'], ['report.', '점검 보고서'], ['backup.', 'DB 백업'], ['audit.', '감사 로그 조회·내려받기'],
];
const BAD = new Set(['auth.login_failed', 'auth.account_locked', 'auth.password_change_failed', 'auth.mfa.failed', 'auth.mfa.enroll_failed']);
const MAX = 500;

// 상세의 이름을 우리말로. 없는 이름은 기록된 그대로 보이고, 원래 이름은 펼친 줄에 함께 나온다
const LABELS = {
  reason: '사유', query: '문장', note: '의견', text: '내용', term: '조건', error: '오류', rule: '규칙', changes: '변경', role: '역할', display_name: '이름', email: '메일',
  rows: '결과', alerts: '알림', rules: '규칙', since: '기간', until: '까지', host: 'PC', username: '사용자', user: '사용자', ip: 'IP', src_ip: '출발지 IP', event_id: '이벤트 ID', category: '분류', channel: '채널', level: '수준', source: '소스',
  hours: '시간', fields: '필드', by: '묶음', timeout_sec: '시간 제한(초)', anchors_checked: '대조한 앵커', anchors_expired: '만료된 앵커', events_hours: '대조한 로그(시간)', distinct: '서로 다른 값', field: '필드', key: '값', q: '검색', actor: '사용자', action: '행위', format: '형식', truncated: '상한까지만', title: '제목', kind: '종류', type: '종류', name: '이름',
  ids: '알림 번호', targets: '대상 수', resolution: '종료 분류', with_related: '함께 해결', unchanged: '바뀌지 않음', group_key: '대상', wide: '넓은 범위', host_only: 'PC만', starts_at: '시작', ends_at: '끝', covered_until: '적용 끝', expires_at: '만료', review_at: '재검토', removed_24h: '24시간 제외 건수',
  member_ids: '구성원 번호', members: '구성원 번호', permissions: '권한', scope_hosts: 'PC 범위', scope_categories: '분류 범위', groups: '수신 그룹', active: '사용', enabled: '사용', is_active: '활성', min_severity: '최소 심각도', config: '설정', secret_changed: '바뀐 비밀값', password_changed: '비밀번호 변경', sql_changed: 'SQL 변경', shared: '공유', used_by: '쓰는 규칙', old_query: '이전 문장', old_name: '이전 이름',
  version: '판본', weakened: '탐지 약화', sha256: 'SHA-256', previous_sha256: '이전 SHA-256', manifest_sha256: 'MANIFEST SHA-256', ca_sha256: 'CA SHA-256', attention: '점검 필요', scheduled: '자동 작성', period_start: '기간 시작', period_end: '기간 끝', results: '전송 결과', all: '전체 전송',
  ok: '결과', problems: '문제', last_id: '마지막 번호', last_hash: '마지막 해시', file: '파일', files: '파일 수', bytes: '크기', retention_days: '보관 일수', deleted: '삭제 건수', count: '건수', failures: '실패 횟수', minutes: '잠금(분)', left: '남은 복구 코드', recovery_codes: '복구 코드', mfa: '2단계 인증', item: '항목', result: '결과', id: '번호', week_of: '시험한 주', widgets: '위젯 수', server: '서버', port: '포트', steps: '단계 수', user_agent: '브라우저',
};
// 사람이 쓴 글과 조건부터, 기간(시작 → 끝)과 결과는 끝에
const FIRST = ['reason', 'query', 'note', 'text', 'term', 'error', 'changes', 'rule'];
const LAST = ['period_start', 'starts_at', 'period_end', 'ends_at', 'since', 'until', 'rows'];
// 줄에는 넣지 않고 펼치면 보이는 것: 로그인마다 같은 브라우저 글, 화면이 붙이는 값, 빈 값
const QUIET = new Set(['user_agent', 'cols', 'follow', 'limit', 'id']);
const ISO = /^\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)$/;
// 값이 없어도 뜻이 있는 것(권한·조회 범위를 비움)과 '아니요'는 줄에도 남긴다. 늘 꺼져 있는 선택지만 뺀다
const EMPTY = { scope_hosts: '제한 없음', scope_categories: '제한 없음', permissions: '없음', member_ids: '없음', members: '없음', groups: '없음' };
const OFF = new Set(['truncated', 'with_related', 'wide', 'host_only', 'scheduled', 'all', 'weakened', 'secret_changed', 'password_changed', 'sql_changed']);
const blank = (k, v) => v === null || v === '' || (v === false && OFF.has(k)) || (Array.isArray(v) && !v.length && !EMPTY[k]);
const isChange = (v) => v !== null && typeof v === 'object' && 'from' in v && 'to' in v;

/** 줄에 보일 값: 시각은 표시 시간대로, 해시는 앞부분만. 원문은 펼친 줄에 */
function short(k, v) {
  if (k === 'ok') return v ? '성공' : '실패';
  if (k === 'rows' && typeof v === 'number') return `${fmtNum(v)}건`;
  if (v === true) return '예';
  if (v === false) return '아니요';
  if (k === 'role') return { admin: '관리자', viewer: '조회자' }[v] ?? String(v);
  if (k === 'resolution' && typeof v === 'string') return RESOLUTIONS[v]?.[0] ?? v;
  if (k === 'level' && /^[1-5](,[1-5])*$/.test(String(v))) return String(v).split(',').map((n) => LEVELS[n].label).join(', ');
  if (k === 'since' && /^\d+[mhdw]$/.test(String(v))) return `최근 ${parseInt(v, 10)}${{ m: '분', h: '시간', d: '일', w: '주' }[v.at(-1)]}`;
  if (isChange(v)) return `${short(k, v.from)} → ${short(k, v.to)}`;
  if (v === null || v === '' || (Array.isArray(v) && !v.length)) return EMPTY[k] ?? '없음';
  if (Array.isArray(v)) return v.map((x) => (x !== null && typeof x === 'object' ? JSON.stringify(x) : x)).join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  if (typeof v === 'string' && ISO.test(v)) return fmtTime(v, { seconds: false });
  if (typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)) return `${v.slice(0, 12)}…`;
  return String(v);
}

/** 상세 → [이름, 값]. 검색 조건처럼 한 겹 더 든 값은 펴서 같은 줄에 잇는다 */
function brief(detail, target) {
  const flat = Object.entries(detail || {}).flatMap(([k, v]) => (v !== null && typeof v === 'object' && !Array.isArray(v) && !isChange(v) ? Object.entries(v) : [[k, v]]));
  const rank = ([k]) => (FIRST.includes(k) ? FIRST.indexOf(k) - FIRST.length : LAST.indexOf(k) + 1);
  return flat.filter(([k, v]) => !QUIET.has(k) && !(k === 'field' && v === target) && !blank(k, v)).sort((x, y) => rank(x) - rank(y)).map(([k, v]) => [LABELS[k] ?? k, short(k, v)]);
}

/** 시각은 천분의 일 초까지 — 같은 초에 여러 줄이 남는다 */
function clock(at) {
  const d = new Date(at);
  return html`<time class="ts" title="${fmtTime(d)}">${fmtTime(d, { date: false })}<span class="ms">.${String(d.getMilliseconds()).padStart(3, '0')}</span></time>`;
}

function dayRow(day, n) {
  // data-labeled: 좁은 화면 보정(responsive.js)이 이 줄을 '시각' 칸으로 보지 않게
  return html`<tr class="day-row" data-labeled="1"><th colspan="6" scope="rowgroup">${dayLabel(day)}<span class="day-n">${fmtNum(n)}건</span></th></tr>`;
}

export async function mount(root, params) {
  let state = { since: params.since || '7d', action: params.action || '', actor: params.actor || '', q: params.q || '' };
  let items = [];
  let labels = {};
  let turn = 0;

  root.innerHTML = html`
    <h1 class="page-title">감사 로그</h1>
    <div class="toolbar filter-row" data-filter></div>
    <p class="ledger-note">수정하거나 삭제할 수 없는 기록입니다. 각 기록은 앞 기록의 SHA-256 해시와 이어지며, 보관기간이 지나면 자동 파기됩니다.
      ${can('settings.manage') ? html`<a href="#/settings/retention">위·변조 검증 결과</a>` : ''}</p>
    <div data-table><div class="skeleton"></div></div>`;
  const table = root.querySelector('[data-table]');

  function renderFilter() {
    const el = root.querySelector('[data-filter]');
    el.innerHTML = html`
      <select class="select" data-k="action" aria-label="행위">${GROUPS.map(([v, l]) => html`<option value="${v}" ${v === state.action ? 'selected' : ''}>${l}</option>`)}</select>
      <input class="input mono audit-actor" data-k="actor" placeholder="사용자 아이디" aria-label="사용자 아이디" value="${state.actor}">
      <input class="input grow" data-k="q" placeholder="대상·상세·IP 검색 (Enter)" aria-label="대상·상세·IP 검색" value="${state.q}">
      <div class="seg" role="group" data-since aria-label="기간">${RANGES.map(([v, l]) => html`<button type="button" data-v="${v}" class="${v === state.since ? 'on' : ''}" aria-pressed="${v === state.since}">${l}</button>`)}</div>
      <button type="button" class="btn ghost" data-csv title="내려받는 사유를 입력하며, 내려받은 사실도 감사 로그에 남습니다.">${icon('download')}CSV 내려받기</button>`;
    el.querySelectorAll('[data-k]').forEach((input) => {
      const key = input.dataset.k;
      const commit = () => { state = { ...state, [key]: input.value.trim() }; load(); };
      // Enter 는 값이 같아도 다시 조회한다. 바로 뒤따르는 change 는 이미 반영됐으므로 두 번 조회하지 않는다
      input.addEventListener('change', () => { if (input.value.trim() !== state[key]) commit(); });
      if (input.tagName === 'INPUT') input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing) commit(); });
    });
    const spans = [...el.querySelectorAll('[data-since] button')];
    spans.forEach((b) => b.addEventListener('click', () => {
      state = { ...state, since: b.dataset.v };
      spans.forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      load();
    }));
    el.querySelector('[data-csv]').addEventListener('click', () => exportCsv('/api/audit', { ...state, limit: 10000 }, { what: '감사 로그' }));
  }

  const row = (r) => {
    const what = brief(r.detail, r.target);
    const target = r.target && r.target !== r.actor ? r.target : '';   // 로그인처럼 자기 자신이 대상이면 같은 이름을 두 번 적지 않는다
    return html`<tr class="${BAD.has(r.action) ? 'bad' : ''}" data-id="${r.id}">
      <td class="at">${clock(r.at)}</td>
      <td class="act"><button type="button" class="row-open" aria-expanded="false" title="${r.action}">${labels[r.action] || r.action}</button></td>
      <td class="who mono">${visible(r.actor)}</td>
      <td class="ip mono">${r.actor_ip || '–'}</td>
      <td class="det" title="${[target, ...what.map((x) => x.join(' '))].filter(Boolean).join(' · ')}">${target ? html`<span class="tgt">${visible(target)}</span>` : ''}${what.map(([k, v]) => html`<span><i>${k}</i> ${v}</span>`)}</td>
      <td class="no">${r.id}</td>
    </tr>`;
  };

  function render() {
    if (!items.length) {
      table.innerHTML = html`<div class="empty">조건에 맞는 기록이 없습니다.</div>`;
      return;
    }
    const days = new Map();
    for (const r of items) {
      const day = fmtTime(r.at).slice(0, 10);
      days.set(day, [...(days.get(day) ?? []), r]);
    }
    table.innerHTML = html`<div class="table-wrap ledger-wrap"><table class="table audit-table no-stack">
      <thead><tr><th>시각</th><th>행위</th><th>사용자</th><th>접속 IP</th><th>대상과 내용</th><th class="no">번호</th></tr></thead>
      <tbody>${[...days].map(([day, list]) => [dayRow(day, list.length), list.map(row)])}</tbody></table></div>
      ${items.length >= MAX ? html`<p class="table-note">최근 ${fmtNum(MAX)}건만 표시합니다. 전체는 CSV로 내려받으세요.</p>` : ''}`;
  }

  // 펼치면 기록된 그대로: 줄에서 줄이거나 뺀 값과 행위 코드·원래 이름까지. 누를 때만 만들어 500줄이 무거워지지 않게
  const parts = (detail) => Object.entries(detail || {}).flatMap(([k, v]) => (v !== null && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length
    ? Object.entries(v).map(([n, x]) => [`${k}.${n}`, LABELS[n], x]) : [[k, LABELS[k], v]]));
  const full = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v, null, 1) : String(v));
  function toggle(tr) {
    const btn = tr.querySelector('.row-open');
    const open = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', String(open));
    tr.classList.toggle('open', open);
    if (!open) { tr.nextElementSibling.remove(); return; }
    const r = items.find((x) => x.id === Number(tr.dataset.id));
    const more = document.createElement('tr');
    more.className = 'more-row';
    more.innerHTML = html`<td colspan="6"><dl class="kv">
      <dt>행위 코드</dt><dd class="mono">${r.action}</dd>${r.target ? html`<dt>대상</dt><dd class="${mono(r.target)}">${visible(r.target)}</dd>` : ''}
      ${parts(r.detail).map(([k, label, v]) => html`<dt>${label ? html`${label} ` : ''}<code>${k}</code></dt><dd class="${mono(full(v))}">${visible(full(v))}</dd>`)}</dl></td>`;
    tr.after(more);
  }
  table.addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-id]');
    if (tr && getSelection().isCollapsed) toggle(tr);   // 글을 끌어 고르는 중이면 펼치지 않는다
  });

  async function load() {
    const my = ++turn;
    replaceParams('audit', state);
    try {
      const res = await api.get('/api/audit', { ...state, limit: MAX });
      if (my !== turn || !root.isConnected) return;   // 늦게 온 앞 조건의 답이나 떠난 화면의 답
      ({ items, labels } = res);
      setPage({ count: `${fmtNum(items.length)}건${items.length >= MAX ? ' 이상' : ''}` });
      render();
    } catch (err) {
      if (my === turn && root.isConnected) table.innerHTML = errorBox(err);
    }
  }

  renderFilter();
  await load();
}
