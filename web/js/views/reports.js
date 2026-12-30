// 점검 보고서 (BACKLOG B-05, ADR-032): 일간·주간 보고서 이력, 열람(메일과 같은 HTML), 점검 확인, 지금 만들기, 다시 보내기.
// 하위 주소: #/reports/<번호> = 그 보고서를 바로 연다 (메일·메신저의 링크)
// 보고서 내용은 서버가 만든 HTML 을 sandbox iframe 으로 보여 준다 — 메일·인쇄본과 화면이 같은 내용이 되게.
import * as api from '../api.js';
import { can } from '../auth.js';
import { closeDrawer, openDrawer } from '../drawer.js';
import { icon } from '../icons.js';
import { bindCopy, hash, lockNote } from '../ledger.js';
import { setPage } from '../pagebar.js';
import { confirmModal, errorBox, fmtNum, fmtTime, html, stepper, toast, ts } from '../util.js';
import { REPORT_TABS, mountInspections } from './inspections.js';

const WEEKDAYS = ['', '월', '화', '수', '목', '금', '토', '일'];
const DELIVERY = { sent: ['check', '전송됨', ''], failed: ['alert', '실패', 'bad'], pending: ['clock', '전송 중', 'dashed'] };

// 받는 곳마다 마지막 결과. 전송 기록은 다시 보낼 때마다 덧붙으므로(첫 발송 결과도 남김) 화면에는 마지막 것만
function latest(list = []) {
  const by = new Map();
  for (const d of list) by.set(d.target, { ...d, tries: (by.get(d.target)?.tries ?? 0) + 1 });
  return [...by.values()];
}

function deliveries(list = []) {
  if (!list.length) return html`<span class="muted">전송 안 함</span>`;
  return html`<span class="tags">${latest(list).map((d) => {
    const [mark, label, cls] = DELIVERY[d.status] ?? ['help', d.status, ''];
    const tip = `${label}${d.error ? `: ${d.error}` : ''}${d.tries > 1 ? ` (${d.tries}회 전송)` : ''}`;
    return html`<span class="tag ${cls}" title="${tip}">${icon(mark)}${d.target}${d.status === 'sent' ? '' : ` ${label}`}</span>`;
  })}</span>`;
}

const attention = (n) => (n ? html`<span class="tag warn">점검 필요 ${fmtNum(n)}건</span>` : html`<span class="muted">특이 사항 없음</span>`);
const author = (r) => (r.scheduled ? '자동 작성' : html`<span class="mono">${r.created_by}</span>`);

export async function mount(root, params, sub) {
  if (sub === 'inspections') return mountInspections(root);   // 접속기록 점검 결과서 (B-72 3단계)
  root.innerHTML = html`
    <h1 class="page-title">점검 보고서</h1>
    ${REPORT_TABS('', html`
      <button type="button" class="btn sm" data-make="daily" title="어제 보고서를 만듭니다. 전송하지 않습니다.">일간 지금 만들기</button>
      <button type="button" class="btn sm" data-make="weekly" title="지난주 보고서를 만듭니다. 전송하지 않습니다.">주간 지금 만들기</button>`)}
    <section class="card">
      <div class="card-head" data-status hidden></div>
      <div data-list><div class="skeleton"></div></div>
      <div class="card-foot">${lockNote('저장된 보고서와 점검 확인은 수정할 수 없습니다. 담당자의 확인은 ISMS 2.9.5의 점검 기록으로 남습니다.')}</div>
    </section>`;

  let data = null;
  // 화면을 떠난 뒤에 끝난 요청(지금 만들기 등)이 다른 화면의 [data-list] 를 덮어쓰거나 서랍을 열지 않게
  let alive = true;

  function renderStatus() {
    const s = data.schedule;
    const plan = [s.daily.enabled && `매일 ${s.daily.time} (어제)`, s.weekly.enabled && `매주 ${WEEKDAYS[s.weekly.weekday]} ${s.weekly.time} (지난주)`]
      .filter(Boolean).join(', ') || '꺼짐';
    setPage({ count: `${fmtNum(data.items.length)}건` });
    const head = root.querySelector('[data-status]');
    head.hidden = false;
    head.innerHTML = html`
      <span class="status ${data.unreviewed_30d ? 'stale' : 'online'}"><span class="dot"></span>${data.unreviewed_30d ? `미확인 ${fmtNum(data.unreviewed_30d)}건 (최근 30일)` : '미확인 보고서 없음'}</span>
      <span class="facts"><span>정기 작성 <b>${plan}</b></span><span>시간대 <b>${data.tz}</b></span><span>받는 곳 <b>${s.targets.length ? s.targets.join(', ') : '없음 (저장만)'}</b></span>
        ${can('settings.manage') ? html`<a class="quiet-link" href="#/settings/reports">일정·받는 곳 설정</a>` : ''}</span>
      ${data.scheduler.last_error ? html`<div class="error-box">보고서 작업 오류: ${data.scheduler.last_error}</div>` : ''}`;
  }

  function renderList() {
    const el = root.querySelector('[data-list]');
    if (!data.items.length) {
      el.innerHTML = html`<div class="empty">보고서가 없습니다.</div>`;
      return;
    }
    el.innerHTML = html`<div class="table-wrap"><table class="table">
      <thead><tr><th class="r">번호</th><th>보고서</th><th>점검 결과</th><th>점검 확인</th><th>확인 시각</th><th>전송</th><th>작성</th><th>작성 시각</th></tr></thead>
      <tbody>${data.items.map((r) => html`<tr class="clickable ${r.reviewed_at ? 'row-done' : ''}" data-id="${r.id}">
        <td class="r mono muted">${r.id}</td>
        <td class="nowrap"><button type="button" class="row-open">${r.title ?? `보고서 #${r.id}`}</button></td>
        <td class="nowrap">${attention(r.attention)}</td>
        <td class="nowrap">${r.reviewed_at ? html`<span class="done" title="${r.review_note}">${icon('check')}<span class="mono">${r.reviewed_by}</span></span>`
          : html`<span class="status stale"><span class="dot"></span>확인 필요</span>`}</td>
        <td class="nowrap">${r.reviewed_at ? ts(r.reviewed_at, { seconds: false }) : html`<span class="muted">–</span>`}</td>
        <td class="${r.deliveries?.length ? '' : 'nowrap'}">${deliveries(r.deliveries)}</td>
        <td class="nowrap">${author(r)}</td>
        <td class="nowrap">${ts(r.created_at, { seconds: false })}</td>
      </tr>`)}</tbody></table></div>`;
    el.querySelectorAll('tr[data-id]').forEach((tr) => tr.addEventListener('click', () => openReport(tr.dataset.id)));
  }

  async function load() {
    try {
      const res = await api.get('/api/reports', { limit: 200 });
      if (!alive || !root.isConnected) return;
      data = res;
      renderStatus();
      renderList();
    } catch (err) {
      if (alive) root.querySelector('[data-list]').innerHTML = errorBox(err);
    }
  }

  async function openReport(id) {
    if (!alive || !root.isConnected) return;
    const at = data?.items.find((x) => String(x.id) === String(id));
    const body = openDrawer({ title: at?.title ?? '점검 보고서', subtitle: `보고서 #${id}` });
    body.innerHTML = html`<div class="doc-view"><div class="skeleton"></div></div>`;   // 폭은 처음부터 문서 폭으로 (ops.css .doc-view)
    let r;
    try {
      r = await api.get(`/api/reports/${id}`);
    } catch (err) {
      if (alive) body.innerHTML = errorBox(err);
      return;
    }
    if (!alive) return;
    // 보내기: 기본은 아직 못 받은 곳만 (이미 받은 곳에 또 보내지 않게). 모두 받았으면 '모두 다시 보내기'
    const targets = data?.schedule.targets ?? [];
    const got = new Set(latest(r.deliveries).filter((d) => d.status === 'sent').map((d) => d.target));
    const unsent = targets.filter((t) => !got.has(t));
    const sendButton = !can('settings.manage') ? ''
      : targets.length && !unsent.length ? html`<button type="button" class="btn sm" data-send="all">모두 다시 보내기</button>`
        : html`<button type="button" class="btn sm" data-send title="${unsent.join(', ')}">${targets.some((t) => got.has(t)) ? '못 받은 곳으로 다시 보내기' : '설정된 받는 곳으로 보내기'}${unsent.length ? ` (${unsent.length}곳)` : ''}</button>`;
    const by = (name, when) => html`<span class="mono">${name} · ${fmtTime(when, { seconds: false })}</span>`;
    body.innerHTML = html`<div class="doc-view">
      ${at ? '' : html`<b>${r.payload.title}</b>`}
      ${stepper([{ label: '작성', note: by(r.scheduled ? '자동' : r.created_by, r.created_at) },
        { label: '점검 확인', note: r.reviewed_at ? by(r.reviewed_by, r.reviewed_at) : '대기' }], 1, r.reviewed_at ? 'good' : 'warn')}
      <dl class="kv doc-facts">
        <dt>점검 결과</dt><dd>${attention(r.attention)}</dd>
        <dt>전송</dt><dd>${deliveries(r.deliveries)}</dd>
        <dt>내용 해시</dt><dd>${hash(r.sha256, 24)}</dd>
      </dl>
      ${r.reviewed_at ? html`<ol class="timeline"><li>${ts(r.reviewed_at)}<span class="tl-act approve">점검 확인</span><span class="mono">${r.reviewed_by}</span>
          ${r.review_note ? html`<div class="tl-text">${r.review_note}</div>` : ''}</li></ol>`
        : html`<div class="review-form"><label class="field"><span>점검 내용과 조치 (선택, 저장 후 수정 불가)</span>
            <textarea class="input" rows="2" maxlength="4000" data-note placeholder="예: 로그 삭제 1건은 정기 작업(변경 CR-77)으로 확인. 수신이 끊긴 PC 2대는 폐기 예정."></textarea></label>
          <button type="button" class="btn primary" data-review>점검 확인 남기기</button><div data-msg></div></div>`}
      <div class="toolbar doc-tools">
        <a class="btn sm" href="/api/reports/${r.id}/html?print=1" target="_blank" rel="noopener">인쇄용으로 열기</a>
        ${sendButton}
      </div>
      <iframe class="report-frame" sandbox="allow-same-origin" title="보고서 내용" src="/api/reports/${r.id}/html"></iframe></div>`;
    bindCopy(body.firstElementChild);
    body.querySelector('[data-review]')?.addEventListener('click', async (e) => {
      e.target.disabled = true;
      try {
        await api.send('POST', `/api/reports/${r.id}/review`, { note: body.querySelector('[data-note]').value.trim() });
        toast('점검 확인을 저장했습니다.', { type: 'success' });
        await load();
        openReport(r.id);
      } catch (err) {
        if (!alive) return;
        e.target.disabled = false;
        body.querySelector('[data-msg]').innerHTML = errorBox(err);
      }
    });
    body.querySelector('[data-send]')?.addEventListener('click', async (e) => {
      const all = e.target.dataset.send === 'all';
      if (all && !await confirmModal({ title: '모두 다시 보내기', message: '이미 받은 곳에도 이 보고서를 다시 보내시겠습니까?', confirmText: '보내기' })) return;
      e.target.disabled = true;
      try {
        const res = await api.send('POST', `/api/reports/${r.id}/send`, { all });
        toast(res.ok ? '전송했습니다.' : '일부 받는 곳에 전송하지 못했습니다. 전송 항목의 툴팁에서 사유를 확인하세요.', { type: res.ok ? 'success' : 'error' });
        await load();
        openReport(r.id);
      } catch (err) {
        if (!alive) return;
        e.target.disabled = false;
        toast(err.message, { type: 'error' });
      }
    });
  }

  root.querySelectorAll('[data-make]').forEach((b) => b.addEventListener('click', async () => {
    b.disabled = true;
    try {
      const res = await api.send('POST', '/api/reports', { kind: b.dataset.make });
      await load();
      openReport(res.id);
    } catch (err) {
      toast(err.message, { type: 'error' });   // 다른 화면에 있어도 실패는 알린다 (만들기는 서버에서 끝났거나 실패했다)
    } finally {
      b.disabled = false;
    }
  }));

  await load();
  if (/^\d+$/.test(sub)) openReport(sub);
  return () => {
    alive = false;
    closeDrawer();
  };
}
