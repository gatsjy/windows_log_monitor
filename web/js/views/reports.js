// 점검 보고서 (BACKLOG B-05, ADR-032): 일간·주간 보고서 이력, 열람(메일과 같은 HTML), 점검 확인, 지금 만들기, 다시 보내기.
// 하위 주소: #/reports/<번호> = 그 보고서를 바로 연다 (메일·메신저의 링크)
// 보고서 내용은 서버가 만든 HTML 을 sandbox iframe 으로 보여 준다 — 메일·인쇄본과 화면이 같은 내용이 되게.
import * as api from '../api.js';
import { can } from '../auth.js';
import { closeDrawer, openDrawer } from '../drawer.js';
import { bindCopy, hash, section, signature } from '../ledger.js';
import { setPage } from '../pagebar.js';
import { confirmModal, errorBox, fmtNum, fmtTime, html, stepper, toast } from '../util.js';
import { REPORT_TABS, mountInspections } from './inspections.js';

const WEEKDAYS = ['', '월', '화', '수', '목', '금', '토', '일'];
// 받는 곳마다 마지막 결과. 전송 기록은 다시 보낼 때마다 덧붙으므로(첫 발송 결과도 남김) 화면에는 마지막 것만
function latest(list = []) {
  const by = new Map();
  for (const d of list) by.set(d.target, { ...d, tries: (by.get(d.target)?.tries ?? 0) + 1 });
  return [...by.values()];
}

/** 받는 곳: 잘 간 것은 이름만, 못 간 것은 까닭까지. brief = 목록(까닭은 패널에서) */
function deliveries(list = [], brief = false) {
  if (!list.length) return html`<span class="muted">${brief ? '–' : '전송 안 함'}</span>`;
  const last = latest(list);
  const sent = last.filter((d) => d.status === 'sent').map((d) => d.target);
  return html`<span class="sends">${sent.length ? html`<span>${sent.join(', ')}</span>` : ''}${last.filter((d) => d.status !== 'sent').map((d) => (d.status === 'pending'
    ? html`<span class="muted">${d.target} 전송 중</span>`
    : html`<span class="bad">${d.target} 실패${!brief && d.error ? `: ${d.error}` : ''}${!brief && d.tries > 1 ? ` (${d.tries}회 시도)` : ''}</span>`))}</span>`;
}

const attention = (n) => (n ? html`<b class="due">점검 필요 ${fmtNum(n)}건</b>` : html`<span class="muted">특이 사항 없음</span>`);

export async function mount(root, params, sub) {
  if (sub === 'inspections') return mountInspections(root);   // 접속기록 점검 결과서 (B-72 3단계)
  root.innerHTML = html`
    <h1 class="page-title">점검 보고서</h1>
    ${REPORT_TABS('', html`
      <button type="button" class="btn sm" data-make="daily" title="어제 보고서를 만듭니다. 전송하지 않습니다.">일간 보고서 만들기</button>
      <button type="button" class="btn sm" data-make="weekly" title="지난주 보고서를 만듭니다. 전송하지 않습니다.">주간 보고서 만들기</button>`)}
    <div data-list><div class="skeleton"></div></div>
    <div data-status></div>`;

  let data = null;
  // 화면을 떠난 뒤에 끝난 요청(지금 만들기 등)이 다른 화면의 [data-list] 를 덮어쓰거나 서랍을 열지 않게
  let alive = true;

  // 일정은 결재할 것 뒤에: 한 번 정하면 거의 바꾸지 않는다
  function renderStatus() {
    const s = data.schedule;
    const plan = [s.daily.enabled && `매일 ${s.daily.time} 어제 보고서`, s.weekly.enabled && `매주 ${WEEKDAYS[s.weekly.weekday]}요일 ${s.weekly.time} 지난주 보고서`].filter(Boolean);
    setPage({ count: data.unreviewed_30d ? `확인 대기 ${fmtNum(data.unreviewed_30d)}건` : '' });
    root.querySelector('[data-status]').innerHTML = section('정기 작성', '', html`
      ${data.scheduler.last_error ? html`<div class="error-box">보고서 작업 오류: ${data.scheduler.last_error}</div>` : ''}
      <dl class="kv"><dt>일정</dt><dd>${plan.length ? `${plan.join(', ')} (${data.tz})` : '꺼짐'}</dd>
        <dt>받는 곳</dt><dd>${s.targets.length ? s.targets.join(', ') : '없음. 작성한 보고서를 저장만 합니다.'}</dd></dl>
      <p class="form-note">저장된 보고서와 점검 확인은 수정할 수 없습니다. 담당자의 확인은 ISMS 2.9.5의 점검 기록으로 남습니다.</p>`, can('settings.manage') ? html`<a href="#/settings/reports">일정과 받는 곳 설정</a>` : '');
  }

  function renderList() {
    const el = root.querySelector('[data-list]');
    const waiting = data.items.filter((r) => !r.reviewed_at);
    const done = data.items.filter((r) => r.reviewed_at);
    const name = (r) => r.title ?? `보고서 #${r.id}`;
    el.innerHTML = html`<section class="doc-sec"><h2>확인 대기${waiting.length ? html` <span class="n">${fmtNum(waiting.length)}</span>` : ''}</h2>
        ${waiting.length ? html`<ul class="doc-wait">${waiting.map((r) => html`<li data-id="${r.id}"><button type="button" class="row-open">${name(r)}</button>
          ${attention(r.attention)}<small>${r.scheduled ? '자동 작성' : html`<span class="mono">${r.created_by}</span> 작성`}, ${fmtTime(r.created_at, { seconds: false })}</small>
          <small>${r.deliveries?.length ? deliveries(r.deliveries, true) : '전송 안 함'}</small></li>`)}</ul>`
          : html`<p class="form-note">${data.items.length ? '모든 보고서를 확인했습니다.' : '보고서가 없습니다.'}</p>`}</section>
      ${done.length ? html`<section class="doc-sec flush"><h2>확인한 보고서 <span class="n">${fmtNum(done.length)}</span></h2><div class="table-wrap"><table class="table doc-table">
        <thead><tr><th>보고서</th><th class="r">점검 필요</th><th>점검 확인</th><th>의견</th><th>전송</th></tr></thead>
        <tbody>${done.map((r) => html`<tr class="clickable" data-id="${r.id}">
          <td class="nowrap"><button type="button" class="row-open">${name(r)}</button></td>
          <td class="r num ${r.attention ? '' : 'muted'}">${fmtNum(r.attention)}</td>
          <td class="nowrap run">${signature(r.reviewed_by, r.reviewed_at)}</td>
          <td class="fill" title="${r.review_note}">${r.review_note || html`<span class="muted">–</span>`}</td>
          <td class="nowrap">${deliveries(r.deliveries, true)}</td></tr>`)}</tbody></table></div></section>` : ''}`;
    el.querySelectorAll('[data-id]').forEach((row) => row.addEventListener('click', () => openReport(row.dataset.id)));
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
    // 읽고 나서 확인한다: 문서가 먼저, 확인 칸은 아래에 붙어 늘 보인다
    body.innerHTML = html`<div class="doc-view">
      ${at ? '' : html`<b>${r.payload.title}</b>`}
      ${stepper([{ label: '작성', note: by(r.scheduled ? '자동' : r.created_by, r.created_at) },
        { label: '점검 확인', note: r.reviewed_at ? by(r.reviewed_by, r.reviewed_at) : '대기' }], 1, r.reviewed_at ? '' : 'warn')}
      <dl class="kv">
        ${r.review_note ? html`<dt>확인 의견</dt><dd class="doc-note">${r.review_note}</dd>` : ''}
        <dt>점검 결과</dt><dd>${attention(r.attention)}</dd>
        <dt>전송</dt><dd>${deliveries(r.deliveries)}</dd>
        <dt>내용 해시</dt><dd>${hash(r.sha256, 24)}</dd>
      </dl>
      <div class="toolbar">
        <a class="btn sm" href="/api/reports/${r.id}/html?print=1" target="_blank" rel="noopener">인쇄용으로 열기</a>
        ${sendButton}
      </div>
      <iframe class="report-frame" sandbox="allow-same-origin" title="보고서 내용" src="/api/reports/${r.id}/html"></iframe>
      ${r.reviewed_at ? '' : html`<div class="doc-sign"><label class="field"><span>점검 내용과 조치 (선택, 저장 후 수정 불가)</span>
            <textarea class="input" rows="2" maxlength="4000" data-note placeholder="예: 로그 삭제 1건은 정기 작업(변경 CR-77)으로 확인. 수신이 끊긴 PC 2대는 폐기 예정."></textarea></label>
          <button type="button" class="btn primary" data-review>점검 확인</button><div data-msg></div></div>`}</div>`;
    // 문서 길이만큼 늘려 막대가 두 줄이 되지 않게. 글꼴·그림이 늦게 와 길이가 바뀌면 따라간다
    const frame = body.querySelector('.report-frame');
    frame.addEventListener('load', () => {
      const doc = frame.contentDocument?.documentElement;
      if (!doc) return;
      const fit = () => { frame.style.height = `${Math.ceil(doc.getBoundingClientRect().height) + 2}px`; };
      fit();
      new ResizeObserver(fit).observe(doc);
    });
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
        toast(res.ok ? '전송했습니다.' : '일부 받는 곳에 전송하지 못했습니다. 전송 항목에서 사유를 확인하세요.', { type: res.ok ? 'success' : 'error' });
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
