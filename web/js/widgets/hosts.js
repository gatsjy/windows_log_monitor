// PC 현황 격자. 오류가 많은 PC 가 앞에 온다. 한 칸을 누르면 그 PC 의 이벤트 검색.
// 실시간: 오류/경고/전체 수와 '마지막 수신'이 바로 바뀐다.
import * as api from '../api.js';
import { can, isAdmin } from '../auth.js';
import { icon } from '../icons.js';
import { sourceLabel, statusBadge } from '../levels.js';
import { confirmModal, fmtCompact, fmtNum, fmtRelative, html, toast } from '../util.js';
import { redraw } from './redraw.js';

const STATUS_ORDER = { online: 0, stale: 1, offline: 2 };

function draw(body, ctx, st) {
  const quiet = st.items.filter((a) => a.status !== 'online').length;
  ctx.side(body, html`<span class="card-unit">${fmtNum(st.items.length)}대${quiet ? html`, <b>지연·오프라인 ${fmtNum(quiet)}대</b>` : ''}</span><a class="card-link" href="#/agents">수집 PC${icon('right')}</a>`);
  if (!st.items.length) {
    body.innerHTML = html`<div class="empty">등록된 PC가 없습니다.${can('agents.deploy') ? html` <a href="#/agents/install">에이전트를 설치</a>하세요.` : ''}</div>`;
    return;
  }
  const admin = isAdmin();
  const sorted = [...st.items].sort((a, b) =>
    b.errors - a.errors || b.warnings - a.warnings
    || STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || a.host.localeCompare(b.host));
  // 칸 전체가 눌리지만 단추는 PC 이름 하나 — 삭제 단추를 단추 안에 넣지 않는다
  body.innerHTML = html`<div class="hosts">${sorted.map((a) => html`
    <div class="host-cell">
      <button type="button" class="host-name" data-host="${a.host}" data-key="${a.host}" title="${a.host}">${a.host}</button>
      <span class="host-src">${a.sources.length ? a.sources.map(sourceLabel).join(', ') : '이벤트 없음'}</span>
      <span class="host-state">${statusBadge(a.status)}
        ${admin ? html`<button type="button" class="host-del" data-del="${a.host}" data-key="삭제 ${a.host}" title="PC 삭제" aria-label="${a.host} 삭제">${icon('trash')}</button>` : ''}</span>
      <span class="host-counts">
        <span class="${a.errors ? 'host-errors' : ''}" title="심각·오류 합계">오류 <b>${fmtNum(a.errors)}</b></span>
        <span>경고 <b>${fmtNum(a.warnings)}</b></span>
        <span>전체 <b>${fmtCompact(a.events)}</b></span></span>
      <span class="host-seen" title="마지막 수신">${fmtRelative(a.last_seen)}</span>
    </div>`)}</div>`;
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
    const st = { items };
    body._live = st;
    redraw(body, () => draw(body, ctx, st));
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
