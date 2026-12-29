// 운영 준비도 점검표 (B-75): 아직 안 된 것을 한 화면에 — 조치 필요·확인 필요·정상. 관리자만.
// 판정은 서버(app/readiness.py)가 각 화면·점검 보고서와 같은 원천으로 한다. 여기서는 그리기만.
import * as api from '../api.js';
import { icon } from '../icons.js';
import { references } from '../ledger.js';
import { setPage } from '../pagebar.js';
import { errorBox, fmtNum, fmtTime, html } from '../util.js';

const MARK = { bad: ['alert', '조치 필요'], warn: ['help', '확인 필요'], ok: ['check', '정상'], skip: ['minus', '해당 없음'] };

export async function mount(root) {
  root.innerHTML = html`
    <h1 class="page-title">운영 준비도</h1>
    <div class="toolbar filter-row">
      <div class="seg" data-filter-status role="group" aria-label="상태별 보기"></div>
      <span class="page-sub grow" data-checked></span>
      <button type="button" class="btn" data-reload>${icon('reset')}다시 점검</button>
    </div>
    <section class="card"><div data-list><div class="skeleton"></div></div></section>`;
  const list = root.querySelector('[data-list]');
  let data = null;
  let only = '';   // 상태 하나만 보기 ('' = 전체)

  function renderFilter() {
    const count = { '': data.items.length };
    for (const i of data.items) count[i.status] = (count[i.status] ?? 0) + 1;
    if (only && !count[only]) only = '';
    root.querySelector('[data-filter-status]').innerHTML = html`${[['', '전체'], ...Object.entries(MARK).map(([k, [, label]]) => [k, label])].filter(([k]) => count[k]).map(([k, label]) => html`
      <button type="button" data-only="${k}" class="${k === only ? 'on' : ''}" aria-pressed="${k === only}">${label}<span class="seg-count">${fmtNum(count[k])}</span></button>`)}`;
  }

  function render() {
    renderFilter();
    const shown = data.items.filter((i) => !only || i.status === only);
    const groups = [...new Set(shown.map((i) => i.group))];
    list.innerHTML = html`<div class="table-wrap"><table class="table ready-table">
      <thead><tr><th>상태</th><th>항목</th><th>내용</th><th>근거·문서</th><th><span class="sr-only">바로 가기</span></th></tr></thead>
      ${groups.map((g) => html`<tbody><tr class="group-row" data-labeled="1"><th colspan="5" scope="rowgroup">${g}</th></tr>
        ${shown.filter((i) => i.group === g).map((i) => html`<tr class="${i.status}">
          <td class="nowrap"><span class="ready-mark ${i.status}">${icon(MARK[i.status][0])}${MARK[i.status][1]}</span></td>
          <td class="nowrap ready-label">${i.label}</td>
          <td class="ready-detail">${i.detail}</td>
          <td class="refs">${references(i.doc)}</td>
          <td class="nowrap r run row-acts">${i.link ? html`<a class="btn ghost sm" href="${i.link}" aria-label="${i.label} 열기">열기</a>` : ''}</td>
        </tr>`)}</tbody>`)}</table></div>`;
  }

  async function load() {
    const btn = root.querySelector('[data-reload]');
    btn.disabled = true;
    try {
      const res = await api.get('/api/readiness');
      if (!root.isConnected) return;
      data = res;
      setPage({ count: data.summary.bad ? `조치 필요 ${fmtNum(data.summary.bad)}건` : '' });
      root.querySelector('[data-checked]').innerHTML = html`점검 시각 <span class="mono">${fmtTime(data.checked_at)}</span>`;
      render();
    } catch (err) {
      if (root.isConnected) list.innerHTML = errorBox(err);
    } finally {
      btn.disabled = false;
    }
  }

  root.querySelector('[data-filter-status]').addEventListener('click', (e) => {
    const b = e.target.closest('[data-only]');
    if (!b) return;
    only = b.dataset.only;
    render();
    root.querySelector(`[data-only="${only}"]`)?.focus();
  });
  root.querySelector('[data-reload]').addEventListener('click', load);
  await load();
}
