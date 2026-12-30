// 숫자 카드.
//   metric: "count"(기본) | "agents" | "rate"
//   query:  이벤트 조건 (count 일 때)
//   up_is_good: true 면 증가를 초록, false 면 빨강, 생략하면 중립
//   color:  작은 막대 색 (예: "var(--critical)", 기본 var(--data))
// 모양: 제목 … 증감 / 숫자 | 작은 막대 / 이전 기간 값 — 세 줄, 약 78px. 누르면 카드 전체가 그 조건의 검색
// 실시간: count 는 새 이벤트가 오면 숫자·작은 막대가 바로 올라가고, rate 는 브라우저가 받은 속도로 갱신된다.
import * as api from '../api.js';
import { sparkline } from '../charts.js';
import { icon } from '../icons.js';
import { statusBadge } from '../levels.js';
import { fmtCompact, fmtNum, html, navigate, rangeLabel, tzOffset } from '../util.js';

function deltaHtml(current, previous, upIsGood) {
  if (previous == null) return '';
  const diff = current - previous;
  let text;
  if (previous === 0) text = current === 0 ? '변화 없음' : '신규';
  // 이전 값이 아주 작으면 '345560.0%' 처럼 읽을 수 없는 숫자가 나온다 — 10배가 넘으면 배수로, 100배가 넘으면 뭉뚱그린다
  else if (current >= previous * 10) text = `${current >= previous * 100 ? '100배 이상' : `${Math.round(current / previous)}배`}`;
  else text = `${Math.abs((diff / previous) * 100).toFixed(diff === 0 ? 0 : 1)}%`;
  let tone = 'flat';
  if (diff !== 0 && upIsGood != null) tone = (diff > 0) === upIsGood ? 'good' : 'bad';
  return html`<span class="delta ${tone}">${previous === 0 || diff === 0 ? '' : html`<span role="img" aria-label="${diff > 0 ? '증가' : '감소'}">${icon(diff > 0 ? 'up' : 'down')}</span>`}${text}</span>`;
}

export default {
  label: '숫자 카드',
  async render(body, cfg, ctx) {
    const metric = cfg.metric || 'count';

    if (metric === 'agents') {
      const { agents } = await api.get('/api/stats/summary');
      body._live = null;
      body.innerHTML = html`<button type="button" class="stat clickable" data-go title="수집 PC 보기">
        <span class="stat-value">${fmtNum(agents.online)}<small>/ ${fmtNum(agents.total)}대</small></span>
        <span class="stat-meta">${agents.stale || agents.offline ? '' : agents.total ? '모두 온라인' : '등록된 PC 없음'}
          ${agents.stale ? html`<span>${statusBadge('stale')} ${agents.stale}</span>` : ''}
          ${agents.offline ? html`<span>${statusBadge('offline')} ${agents.offline}</span>` : ''}</span>
        ${agents.total ? html`<span class="spark"><span class="meter" role="img" aria-label="온라인 ${agents.online}대, 지연 ${agents.stale}대, 오프라인 ${agents.offline}대">${
          ['online', 'stale', 'offline'].filter((k) => agents[k]).map((k) => html`<i class="${k}" style="flex:${Number(agents[k])}"></i>`)}</span></span>` : ''}</button>`;
      body.querySelector('[data-go]').addEventListener('click', () => navigate('agents'));
      return;
    }

    if (metric === 'rate') {
      const s = await api.get('/api/stats/summary');
      body._live = null;
      if (s.ingest_per_min == null) {   // 조회 범위가 있으면 전체 수집 속도는 보이지 않는다 (B-27)
        body.innerHTML = html`<div class="stat"><div class="stat-value">–</div>
          <div class="stat-meta">조회 범위가 제한된 계정에는 표시되지 않습니다.</div></div>`;
        return;
      }
      body.innerHTML = html`<div class="stat">
        <div class="stat-value"><span data-value>${fmtCompact(Math.round(s.ingest_per_min))}</span><small>건/분</small></div>
        <div class="stat-meta">5분 평균 ${fmtNum(Math.round(s.ingest_per_min_5m))}건/분</div></div>`;
      body._live = { rate: true };
      return;
    }

    const q = ctx.query(cfg);
    const [count, series] = await Promise.all([
      api.get('/api/stats/count', { ...q, compare: true }),
      api.get('/api/stats/timeseries', { ...q, group: 'none', buckets: 24, tz_offset: tzOffset() }),
    ]);
    const values = series.series[0]?.values ?? series.buckets.map(() => 0);
    const color = cfg.color || 'var(--data)';
    const delta = deltaHtml(count.current, count.previous, cfg.up_is_good);
    const beside = ctx.side(body, delta);   // 제목 없는 카드면 아래 줄에
    body.innerHTML = html`<button type="button" class="stat clickable" data-go title="클릭하여 이벤트 검색">
      <span class="stat-value"><span data-value>${fmtNum(count.current)}</span><small>건</small></span>
      <span class="stat-meta">${beside ? '' : delta}${count.previous == null ? '' : html`<span>이전 ${rangeLabel(q.since).replace('최근 ', '')} ${fmtNum(count.previous)}</span>`}</span>
      <span class="spark">${sparkline(values, color)}</span></button>`;
    body.querySelector('[data-go]').addEventListener('click', () => ctx.drill(cfg.query || {}));
    body._live = { count: count.current, values, color };
  },

  live(body, cfg, ctx, events) {
    const st = body._live;
    if (!st) return;
    if (st.rate) {
      body.querySelector('[data-value]').textContent = fmtCompact(Math.round(ctx.ratePerMin()));
      return;
    }
    if (!events.length) return;
    st.count += events.length;
    st.values[st.values.length - 1] += events.length;
    body.querySelector('[data-value]').textContent = fmtNum(st.count);
    body.querySelector('.spark').innerHTML = sparkline(st.values, st.color);
  },
};
