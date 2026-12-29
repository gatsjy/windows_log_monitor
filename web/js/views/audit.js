// 감사 로그 (관리자 전용): 누가 언제 어디서 무엇을 했는지. CSV 로 내려받아 심사 증적으로 제출.
// 원장 모양: 날짜마다 묶고 시각 → 행위 → 사람 → 대상 → 접속 IP → 상세 순서로 읽는다.
import * as api from '../api.js';
import { can } from '../auth.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { lockNote } from '../ledger.js';
import { setPage } from '../pagebar.js';
import { errorBox, fmtNum, fmtTime, html, replaceParams } from '../util.js';

const RANGES = [['24h', '24시간'], ['7d', '7일'], ['30d', '30일'], ['90d', '90일'], ['365d', '1년']];
const GROUPS = [
  ['', '전체 행위'], ['auth.', '로그인·세션'], ['user.', '사용자 관리'], ['access_review.', '권한 검토'], ['events.', '로그 조회'],
  ['alerts.', '알림 설정'], ['alerts.config.', '알림 설정 변경(판본)'], ['dashboard.', '대시보드'], ['settings.', '환경설정'], ['retention.', '보관기간 만료 삭제'], ['report.', '점검 보고서'], ['backup.', 'DB 백업'], ['audit.', '감사로그 조회·내려받기'],
];
const BAD = new Set(['auth.login_failed', 'auth.account_locked', 'auth.password_change_failed', 'auth.mfa.failed', 'auth.mfa.enroll_failed']);
const WEEKDAYS = ['일', '월', '화', '수', '목', '금', '토'];
const MAX = 500;

const text = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
const entriesOf = (detail) => Object.entries(detail || {});
// 줄에는 브라우저 종류(user_agent)를 넣지 않는다 — 로그인마다 같은 긴 글이라 다른 값을 밀어낸다. 펼치면 보인다
const brief = (detail) => entriesOf(detail).filter(([k]) => k !== 'user_agent');

/** 시각은 천분의 일 초까지 — 같은 초에 여러 줄이 남는다 */
function clock(at) {
  const d = new Date(at);
  return html`<time class="ts" title="${fmtTime(d)}">${fmtTime(d, { date: false })}<span class="ms">.${String(d.getMilliseconds()).padStart(3, '0')}</span></time>`;
}

function dayRow(day, n) {
  const name = WEEKDAYS[new Date(`${day}T00:00:00`).getDay()];
  // data-labeled: 좁은 화면 보정(responsive.js)이 이 줄을 '시각' 칸으로 보지 않게
  return html`<tr class="day-row" data-labeled="1"><th colspan="8" scope="rowgroup"><span class="mono">${day}</span> (${name}) <span class="day-n">${fmtNum(n)}건</span></th></tr>`;
}

export async function mount(root, params) {
  let state = { since: params.since || '7d', action: params.action || '', actor: params.actor || '', q: params.q || '' };
  let items = [];
  let labels = {};
  let turn = 0;

  root.innerHTML = html`
    <h1 class="page-title">감사 로그</h1>
    <div class="toolbar filter-row" data-filter></div>
    <section class="card">
      <div class="ledger-head">${lockNote(html`수정하거나 삭제할 수 없는 기록입니다. 각 기록은 앞 기록의 SHA-256 해시와 이어지며, 보관기간이 지나면 자동 파기됩니다.`)}
        ${can('settings.manage') ? html`<a class="quiet-link" href="#/settings/retention">위·변조 검증 결과</a>` : ''}</div>
      <div data-table><div class="skeleton"></div></div></section>`;
  const table = root.querySelector('[data-table]');

  function renderFilter() {
    const el = root.querySelector('[data-filter]');
    el.innerHTML = html`
      <select class="select" data-k="since" aria-label="기간">${RANGES.map(([v, l]) => html`<option value="${v}" ${v === state.since ? 'selected' : ''}>최근 ${l}</option>`)}</select>
      <select class="select" data-k="action" aria-label="행위">${GROUPS.map(([v, l]) => html`<option value="${v}" ${v === state.action ? 'selected' : ''}>${l}</option>`)}</select>
      <input class="input mono audit-actor" data-k="actor" placeholder="사용자 아이디" aria-label="사용자 아이디" value="${state.actor}">
      <input class="input grow" data-k="q" placeholder="대상·상세·IP 검색 (Enter)" aria-label="대상·상세·IP 검색" value="${state.q}">
      <button type="button" class="btn" data-csv title="내려받는 사유를 입력하며, 내려받은 사실도 감사 로그에 남습니다.">${icon('download')}CSV 내려받기</button>`;
    el.querySelectorAll('[data-k]').forEach((input) => {
      const key = input.dataset.k;
      const commit = () => { state = { ...state, [key]: input.value.trim() }; load(); };
      // Enter 는 값이 같아도 다시 조회한다. 바로 뒤따르는 change 는 이미 반영됐으므로 두 번 조회하지 않는다
      input.addEventListener('change', () => { if (input.value.trim() !== state[key]) commit(); });
      if (input.tagName === 'INPUT') input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing) commit(); });
    });
    el.querySelector('[data-csv]').addEventListener('click', () => exportCsv('/api/audit', { ...state, limit: 10000 }, { what: '감사 로그' }));
  }

  const row = (r) => {
    const detail = brief(r.detail);
    return html`<tr class="${BAD.has(r.action) ? 'bad' : ''}" data-id="${r.id}">
      <td class="at">${clock(r.at)}</td>
      <td class="no mono">${r.id}</td>
      <td class="act" title="${r.action}">${BAD.has(r.action) ? icon('alert') : ''}${labels[r.action] || r.action}</td>
      <td class="who mono">${r.actor}</td>
      <td class="tgt" title="${r.target || ''}">${r.target || ''}</td>
      <td class="ip mono">${r.actor_ip || '–'}</td>
      <td class="det mono" title="${detail.map(([k, v]) => `${k}=${text(v)}`).join(' · ')}">${detail.map(([k, v]) => html`<span><i>${k}=</i>${text(v)}</span>`)}</td>
      <td class="more">${entriesOf(r.detail).length ? html`<button type="button" class="btn ghost sm icon" data-more aria-expanded="false" aria-label="상세 펼치기">${icon('chevron')}</button>` : ''}</td>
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
      <thead><tr><th>시각</th><th class="no">번호</th><th>행위</th><th>사용자</th><th>대상</th><th>접속 IP</th><th>상세</th><th><span class="sr-only">펼치기</span></th></tr></thead>
      <tbody>${[...days].map(([day, list]) => [dayRow(day, list.length), list.map(row)])}</tbody></table></div>
      ${items.length >= MAX ? html`<p class="table-note">최근 ${fmtNum(MAX)}건만 표시합니다. 전체는 CSV로 내려받으세요.</p>` : ''}`;
  }

  // 상세를 펼친다: 줄에서 잘린 값과 행위 코드·브라우저 정보까지. 누를 때만 만들어 500줄이 무거워지지 않게
  function toggle(tr) {
    const btn = tr.querySelector('[data-more]');
    if (!btn) return;
    const open = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', String(open));
    btn.setAttribute('aria-label', open ? '상세 접기' : '상세 펼치기');
    tr.classList.toggle('open', open);
    if (!open) { tr.nextElementSibling.remove(); return; }
    const r = items.find((x) => x.id === Number(tr.dataset.id));
    const more = document.createElement('tr');
    more.className = 'more-row';
    more.innerHTML = html`<td colspan="8"><dl class="kv mono">
      <dt>기록 번호</dt><dd>#${r.id}</dd><dt>행위 코드</dt><dd>${r.action}</dd>${r.target ? html`<dt>대상</dt><dd>${r.target}</dd>` : ''}
      ${entriesOf(r.detail).map(([k, v]) => html`<dt>${k}</dt><dd>${text(v)}</dd>`)}</dl></td>`;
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
