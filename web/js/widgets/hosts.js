// PC 현황 격자. 오류가 많은 PC 가 앞에 온다. 한 칸을 누르면 그 PC 의 이벤트 검색.
// 실시간: 오류/경고/전체 수와 '마지막 수신'이 바로 바뀐다.
import * as api from '../api.js';
import { isAdmin } from '../auth.js';
import { icon } from '../icons.js';
import { sourceLabel, statusBadge } from '../levels.js';
import { confirmModal, fmtCompact, fmtNum, fmtRelative, html, toast } from '../util.js';

const STATUS_ORDER = { online: 0, stale: 1, offline: 2 };

function draw(body, ctx, st) {
  if (!st.items.length) {
    body.innerHTML = html`<div class="empty">등록된 PC가 없습니다. '수집 PC' 화면의 설치 안내를 참고하세요.</div>`;
    return;
  }
  const admin = isAdmin();
  const sorted = [...st.items].sort((a, b) =>
    b.errors - a.errors || b.warnings - a.warnings
    || STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || a.host.localeCompare(b.host));
  body.innerHTML = html`<div class="hosts">${sorted.map((a) => html`
    <div role="button" tabindex="0" class="host-card ${a.errors ? 'has-errors' : ''}" data-host="${a.host}">
      <div class="host-top">
        <span class="host-name" title="${a.host}">${a.host}</span>
        <span class="host-state">${statusBadge(a.status)}
          ${admin ? html`<button type="button" class="host-del" data-del="${a.host}" title="${a.host} 삭제">${icon('close')}</button>` : ''}
        </span>
      </div>
      <div class="host-counts">
        <span class="host-errors" title="심각·오류 합계">오류 <b>${fmtNum(a.errors)}</b></span>
        <span>경고 <b>${fmtNum(a.warnings)}</b></span>
        <span>전체 <b>${fmtCompact(a.events)}</b></span>
      </div>
      <div class="host-sub">
        <span>${a.sources.length ? a.sources.map(sourceLabel).join(', ') : '이벤트 없음'}</span>
        <span title="마지막 수신">${fmtRelative(a.last_seen)}</span>
      </div>
    </div>`)}</div>`;
  body.querySelectorAll('[data-host]').forEach((card) => {
    card.addEventListener('click', (e) => {
      if (e.target.closest('[data-del]')) return;
      ctx.drill({}, { host: card.dataset.host });
    });
    card.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        if (e.target.closest('[data-del]')) return;
        ctx.drill({}, { host: card.dataset.host });
      }
    });
  });
  body.querySelectorAll('[data-del]').forEach((btn) => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      e.preventDefault();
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
        draw(body, ctx, st);
        toast(`'${host}' PC를 삭제했습니다.`, { type: 'success' });
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    });
  });
}

export default {
  label: 'PC 현황',
  async render(body, cfg, ctx) {
    const { items } = await api.get('/api/agents', { since: ctx.query(cfg).since });
    body._live = { items };
    draw(body, ctx, body._live);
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
    draw(body, ctx, st);
  },
};
