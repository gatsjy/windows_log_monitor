// PC 현황. 먼저 로그가 늦거나 끊긴 PC 를 크게, 그 아래 정상인 PC 는 이름·오류·경고만 여러 단으로 (수백 대여도 한눈에 훑게).
// 이름을 누르면 그 PC 의 이벤트 검색.
// 실시간: 오류·경고 수와 상태가 바로 바뀐다. 순서는 다시 조회할 때만 — 1초마다 자리가 바뀌면 읽던 줄을 놓친다.
import * as api from '../api.js';
import { can, isAdmin } from '../auth.js';
import { observeWidth } from '../charts.js';
import { icon } from '../icons.js';
import { STATUS, sourceLabel } from '../levels.js';
import { confirmModal, fmtNum, fmtRelative, fmtTime, html, toast, visible } from '../util.js';
import { redraw } from './redraw.js';

const COL = 236;        // 이름·오류·경고가 읽히는 한 단의 가장 좁은 폭
const LATE_ROWS = 4;    // 늦거나 끊긴 PC 를 크게 보이는 줄 수. 더 많으면 수집 PC 화면에서
const FINE_ROWS = 10;   // 정상인 PC 는 오류가 많은 것부터 이만큼, 나머지는 접는다 — 수백 대가 아래의 알림을 화면 밖으로 밀지 않게

const byErrors = (a, b) => b.errors - a.errors || b.warnings - a.warnings || a.host.localeCompare(b.host, 'ko', { numeric: true });
const byLastSeen = (a, b) => String(a.last_seen).localeCompare(String(b.last_seen));   // 오래 끊긴 것부터

/** 정상인 PC 를 위에서 아래로 채우는 단. 마지막 단이 통째로 비지 않게 단 수를 줄인다 */
function columns(items, most) {
  const rows = Math.ceil(items.length / Math.max(1, most));
  return Array.from({ length: Math.ceil(items.length / rows) || 0 }, (_, i) => items.slice(i * rows, (i + 1) * rows));
}

const tip = (a) => `${visible(a.host)}\n${a.sources.map(sourceLabel).join(', ') || '이벤트 없음'}\n전체 ${fmtNum(a.events)}건, 마지막 수신 ${fmtTime(a.last_seen)}`;
const count = (n, word, cls = '') => html`<span class="hc-n ${n ? cls : 'none'}"><span class="sr-only">${word} </span>${fmtNum(n)}<span class="sr-only">건</span></span>`;

function draw(body, ctx, st) {
  ctx.side(body, html`<span class="card-unit">${fmtNum(st.items.length)}대</span><a class="card-link" href="#/agents">수집 PC${icon('right')}</a>`);
  if (!st.items.length) {
    body.innerHTML = html`<div class="empty">등록된 PC가 없습니다.${can('agents.deploy') ? html` <a href="#/agents/install">에이전트를 설치</a>하세요.` : ''}</div>`;
    return;
  }
  const late = st.items.filter((a) => a.status !== 'online').sort(byLastSeen);
  const fine = st.items.filter((a) => a.status === 'online');
  const most = Math.max(1, Math.floor((st.width || 1) / COL));
  const rest = fine.length - FINE_ROWS * most;
  const cols = columns(rest > 0 && !st.all ? fine.slice(0, FINE_ROWS * most) : fine, most);
  const shown = late.slice(0, LATE_ROWS * most);
  const admin = isAdmin();
  body.innerHTML = html`${late.length ? html`<ul class="hosts-late" aria-label="로그가 늦거나 끊긴 PC">${shown.map((a) => html`<li>
      <button type="button" class="host-name" data-host="${a.host}" data-key="${a.host}" title="${tip(a)}">${visible(a.host)}</button>
      <span class="host-state"><span class="pc-state ${a.status}">${STATUS[a.status]}</span><span>${fmtRelative(a.last_seen)} 수신</span>${a.errors ? html`<span>오류 ${fmtNum(a.errors)}건</span>` : ''}</span>
      ${admin ? html`<button type="button" class="host-del" data-del="${a.host}" data-key="삭제 ${a.host}" title="PC 삭제" aria-label="${a.host} 삭제">${icon('trash')}</button>` : ''}</li>`)}
      ${late.length > shown.length ? html`<li class="more"><a href="#/agents">외 ${fmtNum(late.length - shown.length)}대</a></li>` : ''}</ul>` : ''}
    ${fine.length ? html`<div class="hosts" style="grid-template-columns:repeat(${cols.length},minmax(0,1fr))">${cols.map((list) => html`<div class="host-col">
      <div class="host-head" aria-hidden="true"><span>PC</span><span>오류</span><span>경고</span></div>
      <ul>${list.map((a) => html`<li><button type="button" class="host-name" data-host="${a.host}" data-key="${a.host}" title="${tip(a)}">${visible(a.host)}</button>${
        count(a.errors, '오류', 'errors')}${count(a.warnings, '경고')}</li>`)}</ul></div>`)}</div>` : ''}
    ${rest > 0 ? html`<div class="hosts-more"><button type="button" class="btn sm" data-all data-key="all" aria-expanded="${Boolean(st.all)}">${st.all ? '간단히 보기' : `나머지 ${fmtNum(rest)}대 보기`}</button></div>` : ''}`;
  body.querySelector('[data-all]')?.addEventListener('click', () => { st.all = !st.all; redraw(body, () => draw(body, ctx, st)); });
  body.querySelectorAll('[data-host]').forEach((btn) => btn.addEventListener('click', () => ctx.drill({}, { host: btn.dataset.host })));
  body.querySelectorAll('[data-del]').forEach((btn) => btn.addEventListener('click', async () => {
    const host = btn.dataset.del;
    const ok = await confirmModal({
      title: 'PC 삭제',
      message: `'${host}' PC를 수집 목록에서 삭제하시겠습니까?\n기존 로그는 남습니다. PC가 로그를 다시 보내면 자동 등록됩니다.`,
      danger: true,
      confirmText: '삭제',
    });
    if (!ok) return;
    try {
      await api.send('DELETE', `/api/agents/${encodeURIComponent(host)}`);
      st.items = st.items.filter((item) => item.host !== host);
      if (body._live === st) draw(body, ctx, st);
      toast(`'${host}' PC를 삭제했습니다.`, { type: 'success' });
    } catch (err) {
      toast(err.message, { type: 'error' });
    }
  }));
}

export default {
  label: 'PC 현황',
  flush: true,
  async render(body, cfg, ctx) {
    const { items } = await api.get('/api/agents', { since: ctx.query(cfg).since });
    const st = { items: items.sort(byErrors), width: body.clientWidth, all: body._live?.all };   // 펼쳐 둔 것은 다시 조회해도 그대로
    body._live = st;
    redraw(body, () => draw(body, ctx, st));
    observeWidth(body, (w) => {
      if (body._live !== st || Math.floor(w / COL) === Math.floor(st.width / COL)) return;
      st.width = w;
      redraw(body, () => draw(body, ctx, st));
    });
  },

  live(body, cfg, ctx, events) {
    const st = body._live;
    if (!st || !events.length) return;
    const now = new Date().toISOString();
    for (const ev of events) {
      const agent = st.items.find((a) => a.host === ev.host);
      if (!agent) { ctx.resync(body); return; } // 처음 보는 PC
      agent.events += 1;
      if (ev.level <= 2) agent.errors += 1;
      if (ev.level === 3) agent.warnings += 1;
      if (!agent.sources.includes(ev.source)) agent.sources.push(ev.source);
      agent.last_seen = now;
      agent.status = 'online';
    }
    redraw(body, () => draw(body, ctx, st));
  },
};
