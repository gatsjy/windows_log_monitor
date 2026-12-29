// 최근 알림 목록.  limit: 개수 (기본 5). 누르면 알림 상세.
// 실시간 스트림 대상이 아니라서 대시보드 동기화 주기(refresh_sec)마다 갱신된다.
import * as api from '../api.js';
import { deliveryChips, openAlert, statusChip } from '../alertdetail.js';
import { icon } from '../icons.js';
import { severityBadge } from '../levels.js';
import { fmtNum, fmtRelative, fmtTime, html, ruleTag } from '../util.js';

// 태그는 알림이 아니라 규칙에 있다. 거의 바뀌지 않으므로 5분에 한 번만 묻고, 못 받으면 태그 없이 그린다
const TAGS_MS = 5 * 60_000;
let tags = { at: 0, byRule: null };
function ruleTags() {
  if (!tags.byRule || Date.now() - tags.at > TAGS_MS) {
    const mine = { at: Date.now(), byRule: api.get('/api/alerts/config').then((c) => new Map(c.rules.map((r) => [r.name, r.tags ?? []]))).catch(() => {
      if (tags === mine) tags = { at: 0, byRule: null };   // 다음 동기화 때 다시
      return new Map();
    }) };
    tags = mine;
  }
  return tags.byRule;
}

export default {
  label: '최근 알림',
  flush: true,
  async render(body, cfg, ctx) {
    const [{ items }, byRule] = await Promise.all([api.get('/api/alerts', { since: ctx.query(cfg).since, limit: cfg.limit || 5 }), ruleTags()]);
    ctx.side(body, html`<a class="card-link" href="#/alerts">모든 알림${icon('right')}</a>`);
    if (!items.length) {
      body.innerHTML = html`<div class="empty">이 기간에 발생한 알림이 없습니다.</div>`;
      return;
    }
    body.innerHTML = html`<div class="table-wrap"><table class="table no-stack alerts-mini">
      <thead><tr><th>심각도</th><th>발생</th><th>규칙</th><th>대상</th><th class="r">이벤트</th><th>처리 상태</th><th>전송</th></tr></thead>
      <tbody>${items.map((a) => html`
      <tr class="clickable${a.silence_id || a.observed ? ' quiet' : ''}" data-id="${a.id}" tabindex="0" aria-label="${a.rule} 알림 상세">
        <td class="nowrap am-sev">${severityBadge(a.severity)}</td>
        <td class="nowrap muted am-time" title="${fmtTime(a.fired_at)}">${fmtRelative(a.fired_at)}</td>
        <td class="am-rule"><b>${a.rule}</b>${(byRule.get(a.rule) ?? []).map((t) => html` ${ruleTag(t)}`)}</td>
        <td class="mono am-target" title="${a.group_key || ''}">${a.group_key || '–'}${a.terms_host ? html`<span class="muted"> · ${a.terms_host}</span>` : ''}</td>
        <td class="r num am-n">${a.event_count ? `${fmtNum(a.event_count)}건` : '–'}</td>
        <td class="nowrap am-status">${statusChip(a)}</td>
        <td class="am-dlv">${deliveryChips(a.deliveries)}</td>
      </tr>`)}</tbody></table></div>`;
    body.querySelectorAll('[data-id]').forEach((tr) => {
      const open = () => openAlert(tr.dataset.id, { onChange: () => ctx.resync(body) });
      tr.addEventListener('click', open);
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target === tr) open(); });
    });
  },
};
