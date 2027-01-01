// 운영 준비도 점검표 (B-75): 아직 안 된 것을 한 화면에 — 조치 필요 → 확인 필요 → 정상. 관리자만.
// 판정은 서버(app/readiness.py)가 각 화면·점검 보고서와 같은 원천으로 한다. 여기서는 그리기만.
import * as api from '../api.js';
import { icon } from '../icons.js';
import { setPage } from '../pagebar.js';
import { errorBox, fmtNum, fmtTime, html } from '../util.js';

const TODO = [['bad', '조치 필요'], ['warn', '확인 필요']];
const DONE = [['ok', '정상'], ['skip', '해당 없음']];
// 고치러 가는 화면의 이름. '열기'가 스무 번 되풀이되면 어디로 가는지 눌러 봐야 안다
const PLACES = { '#/users': '사용자·권한', '#/users/reviews': '권한 검토', '#/reports/inspections': '접속기록 점검', '#/alerts': '알림 이력', '#/alerts/targets': '알림 대상', '#/alerts/rules': '탐지 규칙',
  '#/settings/smtp': '메일 서버', '#/settings/reports': '점검 보고서 설정', '#/settings/retention': '백업·로그 보관', '#/settings/tls': '보안 연결', '#/agents': '수집 PC', '#/audit': '감사 로그' };

const go = (i) => (i.link ? html`<a class="ready-go" href="${i.link}" aria-label="${i.label}: ${PLACES[i.link.split('?')[0]] ?? ''} 화면 열기">${PLACES[i.link.split('?')[0]] ?? '열기'}</a>` : '');

export async function mount(root) {
  root.innerHTML = html`
    <h1 class="page-title">운영 준비도</h1>
    <div class="toolbar filter-row"><span class="page-sub grow" data-checked></span><button type="button" class="btn" data-reload>다시 점검</button></div>
    <div data-list><div class="skeleton"></div></div>`;
  const list = root.querySelector('[data-list]');

  function render(data) {
    const by = (status) => data.items.filter((i) => i.status === status);
    const open = new Set([...list.querySelectorAll('details[open]')].map((d) => d.dataset.status));   // 다시 점검해도 펼친 것은 그대로
    list.innerHTML = html`${TODO.map(([status, label]) => [status, label, by(status)]).filter(([, , items]) => items.length).map(([status, label, items]) => html`
      <section class="ready ${status}"><h2>${label} <span class="n">${fmtNum(items.length)}</span></h2>
        <ul>${items.map((i) => html`<li><b>${i.label}</b><div class="ready-detail"><p>${i.detail}</p>${i.doc ? html`<small>근거 ${i.doc}</small>` : ''}</div>${go(i)}</li>`)}</ul></section>`)}
      ${DONE.map(([status, label]) => [status, label, by(status)]).filter(([, , items]) => items.length).map(([status, label, items]) => html`
      <details class="ready ${status}" data-status="${status}" ${open.has(status) ? 'open' : ''}><summary><h2>${label} <span class="n">${fmtNum(items.length)}</span></h2><span class="ready-names">${items.map((i) => i.label).join(', ')}</span>${icon('chevron')}</summary>
        <ul>${items.map((i) => html`<li><b>${i.label}</b><div class="ready-detail"><p>${i.detail}</p>${i.doc ? html`<small>근거 ${i.doc}</small>` : ''}</div>${go(i)}</li>`)}</ul></details>`)}`;
  }

  async function load() {
    const btn = root.querySelector('[data-reload]');
    const pressed = document.activeElement === btn;
    btn.disabled = true;
    try {
      const data = await api.get('/api/readiness');
      if (!root.isConnected) return;
      setPage({ count: data.summary.bad ? `조치 필요 ${fmtNum(data.summary.bad)}건` : '' });
      root.querySelector('[data-checked]').textContent = `점검 시각 ${fmtTime(data.checked_at)}`;
      render(data);
    } catch (err) {
      if (root.isConnected) list.innerHTML = errorBox(err);
    } finally {
      btn.disabled = false;
      if (pressed && document.activeElement === document.body) btn.focus({ preventScroll: true });   // 잠근 사이 잃은 초점을 누르던 단추로
    }
  }

  root.querySelector('[data-reload]').addEventListener('click', load);
  await load();
}
