// 접속기록 점검 결과서 (BACKLOG B-72 3단계, ISMS 2.9.5, ADR-060): 점검 보고서 화면의 '접속기록 점검' 탭(#/reports/inspections).
// 항목마다 근거(시작 때 모은 그 기간의 숫자)를 보고 적정·부적정·해당 없음과 조치를 적는다 → 점검자 서명 → 다른 사람이 승인·반려.
import * as api from '../api.js';
import { currentUser } from '../auth.js';
import { openDrawer } from '../drawer.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { approvalForm, approvalSteps, lockNote, records, redraw, references, trackDrafts } from '../ledger.js';
import { setPage } from '../pagebar.js';
import { errorBox, fmtNum, fmtTime, html, promptModal, toast, ts } from '../util.js';

/** 탭과 그 줄 오른쪽 끝의 단추 — 단추만 있는 줄을 따로 두지 않는다 */
export const REPORT_TABS = (on, actions = '') => html`<div class="tabbar"><div class="tabs" role="tablist">
  <a role="tab" href="#/reports" class="${on === '' ? 'on' : ''}" aria-selected="${on === ''}">보고서</a>
  <a role="tab" href="#/reports/inspections" class="${on === 'inspections' ? 'on' : ''}" aria-selected="${on === 'inspections'}">접속기록 점검</a></div>
  <div class="toolbar">${actions}</div></div>`;

const STATUS = { open: ['stale', '진행 중'], signed: ['stale', '승인 대기'], approved: ['online', '승인됨'] };
const RESULTS = [['ok', '적정'], ['issue', '부적정'], ['na', '해당 없음']];
const RESULT_LABEL = Object.fromEntries(RESULTS);
const RESULT_TAG = { ok: 'good', issue: 'bad', na: '' };
const ENTRY_LABEL = { result: '결과', sign: '서명', approve: '승인', reject: '반려' };

function statusChip(status) {
  const [cls, label] = STATUS[status] ?? ['offline', status];
  return html`<span class="status ${cls}"><span class="dot"></span>${label}</span>`;
}

export async function mountInspections(root) {
  let disposed = false;
  root.innerHTML = html`
    <h1 class="page-title">접속기록 점검</h1>
    ${REPORT_TABS('inspections', html`<button type="button" class="btn sm primary" data-start>지난달 점검 시작</button>`)}
    <section class="card"><div data-list><div class="skeleton"></div></div>
      <div class="card-foot" data-foot>${lockNote('점검 결과, 서명, 승인, 반려 기록은 수정하거나 삭제할 수 없습니다. 점검자가 서명하면 다른 사람이 승인합니다 (ISMS 2.9.5).')}</div></section>`;

  let defaults = null;
  async function load() {
    let data;
    try {
      data = await api.get('/api/inspections');
    } catch (err) {
      root.querySelector('[data-list]').innerHTML = errorBox(err);
      return;
    }
    if (disposed || !root.isConnected) return;
    defaults = data.default_period;
    setPage({ count: data.items.length ? `${fmtNum(data.items.length)}건` : '' });
    root.querySelector('[data-list]').innerHTML = data.items.length ? html`<div class="table-wrap"><table class="table">
        <thead><tr><th>점검</th><th>기간</th><th>상태</th><th class="r">결과 입력</th><th class="r">부적정</th><th>서명</th><th>승인</th><th>승인 시각</th></tr></thead>
        <tbody>${data.items.map((r) => html`<tr class="clickable" data-insp="${r.id}">
          <td class="nowrap"><button type="button" class="row-open">${r.title}</button></td>
          <td class="nowrap run">${ts(r.period_start, { seconds: false })} ~ ${ts(r.period_end, { seconds: false })}</td>
          <td class="nowrap">${statusChip(r.status)}</td>
          <td class="r num">${r.done} / ${r.items}</td>
          <td class="r num">${r.issues ? html`<span class="tag bad">${r.issues}</span>` : html`<span class="muted">0</span>`}</td>
          <td class="nowrap mono">${r.signed_by || html`<span class="muted">–</span>`}</td>
          <td class="nowrap mono">${r.approved_by || html`<span class="muted">–</span>`}</td>
          <td class="nowrap">${r.approved_by ? ts(r.approved_at, { seconds: false }) : html`<span class="muted">–</span>`}</td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">접속기록 점검이 없습니다. '지난달 점검 시작'을 누르세요.</div>`;
    root.querySelector('[data-cycle]')?.remove();
    if (data.days) {
      root.querySelector('[data-foot]').insertAdjacentHTML('beforeend', html`<p class="form-note" data-cycle>점검 주기 ${data.days}일(<code>WLM_ACCESS_LOG_INSPECTION_DAYS</code>). 마지막 승인 점검의 기간이 끝나고 한 주기와 여유 ${data.grace_days}일이 지나도 다음 점검이 승인되지 않으면 운영 준비도와 점검 보고서에 표시됩니다.</p>`);
    }
    root.querySelectorAll('[data-insp]').forEach((tr) => tr.addEventListener('click', () => open(Number(tr.dataset.insp))));
  }

  root.querySelector('[data-start]').addEventListener('click', async () => {
    const title = await promptModal({ title: '접속기록 점검 시작', message: '지난달 1일~말일(표시 시간대 기준)의 점검 근거를 수집합니다.',
      defaultValue: defaults?.title ?? '접속기록 점검', confirmText: '시작' });
    if (title == null) return;
    try {
      const res = await api.send('POST', '/api/inspections', { title: title.trim() });
      toast('접속기록 점검을 시작했습니다.', { type: 'success' });
      await load();
      open(res.id);
    } catch (err) {
      toast(err.message, { type: 'error' });
    }
  });

  let panel = null;   // 열려 있는 점검의 패널 본문
  async function post(id, body) {
    const into = panel;   // 기다리는 사이 다른 점검을 열었으면 그 패널에 그리지 않게 지금 것을 잡아 둔다
    await api.send('POST', `/api/inspections/${id}/entries`, body);
    await load();
    await open(id, into, body.item ?? null);
  }

  function evidence(it) {
    const problems = it.evidence?.problems ?? [];
    const total = it.evidence?.problem_count ?? problems.length;
    if (problems.length <= 3) return '';
    return html`<details><summary>기간 중 문제 ${total}건 ${total > problems.length ? `중 ${problems.length}건(빈 구간 우선)` : '모두'} 보기</summary>
      <ul class="evidence">${problems.map((p) => html`<li>${ts(p.at, { seconds: false })}<span>${p.text}</span></li>`)}</ul></details>`;
  }

  function item(it, editable) {
    return html`<li class="check-item">
      <div class="check-head"><b>${it.label}</b><span class="refs">${references(it.basis)}</span>
        ${it.result ? html`<span class="tag ${RESULT_TAG[it.result.result]}">${RESULT_LABEL[it.result.result]}</span>` : html`<span class="tag dashed">미입력</span>`}</div>
      <p class="check-sum">${it.summary}</p>
      ${evidence(it)}
      ${editable ? html`<div class="check-form">
          <select class="select" data-result="${it.key}" data-field="${it.key}/result" aria-label="${it.label} 결과"><option value="">결과 선택</option>
            ${RESULTS.map(([v, l]) => html`<option value="${v}" ${it.result?.result === v ? 'selected' : ''}>${l}</option>`)}</select>
          <input class="input" data-note="${it.key}" data-field="${it.key}/note" maxlength="2000" placeholder="조치·의견 (부적정은 필수)" value="${it.result?.note || ''}" aria-label="${it.label} 조치">
          <button type="button" class="btn" data-save="${it.key}">저장</button></div>`
        : it.result?.note ? html`<p class="check-note">${it.result.note}</p>` : ''}
      ${it.result ? html`<p class="check-by"><span class="mono">${it.result.author}</span> ${ts(it.result.at, { seconds: false })}</p>` : ''}</li>`;
  }

  /** into = 이미 열린 패널 본문(저장한 뒤) — 패널을 새로 열지 않고 본문만 다시 그린다 */
  async function open(id, into = null, saved = null) {
    let r;
    try {
      r = await api.get(`/api/inspections/${id}`);
    } catch (err) {
      toast(err.message, { type: 'error' });
      return;
    }
    if (disposed || !root.isConnected || (into && !into.isConnected)) return;   // 그 사이 패널을 닫았으면 다시 열지 않는다
    const editable = r.status === 'open';
    const content = html`<div class="doc-view">
      ${approvalSteps(r, '항목 점검', `${r.items.length - r.missing.length} / ${r.items.length}개 입력${r.issues.length ? `, 부적정 ${r.issues.length}개` : ''}`)}
      ${r.rejected && editable ? html`<div class="callout warn">반려됨 (<span class="mono">${r.rejected.author}</span>): ${r.rejected.note}</div>` : ''}
      <ol class="check-items">${r.items.map((it) => item(it, editable))}</ol>
      ${r.status === 'approved' ? '' : html`<h3 class="section-title">결재</h3>
        ${approvalForm(r, { mine: r.signed?.author === currentUser().username, missing: `결과를 입력하지 않은 항목이 ${r.missing.length}개 있습니다.`,
          selfNote: '서명한 본인은 승인·반려할 수 없습니다.', max: 2000 })}`}
      <h3 class="section-title">기록</h3>
      ${records(r.entries, ENTRY_LABEL, (e) => (e.item ? html`<span>${r.items.find((i) => i.key === e.item)?.label ?? e.item}: ${RESULT_LABEL[e.result]}</span>` : ''))}</div>`;
    const body = into ?? openDrawer({ title: r.title, subtitle: html`기간 <span class="mono">${fmtTime(r.period_start, { seconds: false })} ~ ${fmtTime(r.period_end, { seconds: false })}</span> · <span class="mono">${r.started_by}</span> 시작`,
      actions: html`<button type="button" class="btn sm" data-csv>${icon('download')}결과서 CSV</button>` });
    redraw(body, content, saved);
    if (!into) {
      panel = body;
      trackDrafts(body);
      document.querySelector('.drawer [data-csv]')?.addEventListener('click', () =>
        exportCsv(`/api/inspections/${id}/csv`, {}, { what: '접속기록 점검 결과서', format: '' }));
    }

    const run = async (fn) => { try { await fn(); } catch (err) { toast(err.message, { type: 'error' }); } };
    body.querySelectorAll('[data-save]').forEach((b) => b.addEventListener('click', () => run(async () => {
      const key = b.dataset.save;
      const result = body.querySelector(`[data-result="${key}"]`).value;
      if (!result) { toast('적정·부적정·해당 없음 중 하나를 선택하세요.', { type: 'error' }); return; }
      await post(id, { kind: 'result', item: key, result, note: body.querySelector(`[data-note="${key}"]`).value });
    })));
    body.querySelector('[data-sign]')?.addEventListener('click', () => run(() => post(id, { kind: 'sign', note: body.querySelector('[data-sign-note]').value })));
    body.querySelector('[data-approve]')?.addEventListener('click', () => run(() => post(id, { kind: 'approve', note: body.querySelector('[data-approve-note]').value })));
    body.querySelector('[data-reject]')?.addEventListener('click', () => run(() => post(id, { kind: 'reject', note: body.querySelector('[data-approve-note]').value })));
  }

  await load();
  return () => { disposed = true; };
}
