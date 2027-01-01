// 숫자 하나. 같은 줄의 숫자들은 선 하나로 나뉜 한 띠로 읽힌다.
//   metric: "count"(기본) | "agents" | "rate"
//   query:  이벤트 조건 (count 일 때)
//   up_is_good: false 면 눈에 띄게 늘었을 때, true 면 줄었을 때 비교 글이 붉다. 생략하면 늘 흐리게
//   color:  작은 막대 색 (예: "var(--critical)", 기본 var(--data))
// 모양: 이름 / 숫자 + 이전 기간과의 비교 / 작은 막대. 누르면 칸 전체가 그 조건의 검색
// 실시간: count 는 새 이벤트가 오면 숫자·비교·작은 막대가 바로 바뀌고, rate 는 브라우저가 받은 속도로 갱신된다.
import * as api from '../api.js';
import { sparkline } from '../charts.js';
import { fmtCompact, fmtNum, html, navigate, tzOffset } from '../util.js';

const UNITS = { s: '초', m: '분', h: '시간', d: '일', w: '주' };
const spanLabel = (since) => String(since).replace(/^(\d+)\s*([smhdw])$/, (_, n, u) => `${n}${UNITS[u]}`);

/** 이전 기간과의 비교를 말로. bad = 나빠진 것 — 몇 건 차이로 늘 붉으면 정작 급한 날에 보이지 않는다.
 *  그래서 1할, 적은 건수에서는 늘 있는 출렁임(제곱근)보다 크게 달라졌을 때만 */
export function compareText(current, previous, since, upIsGood) {
  const before = `이전 ${spanLabel(since)}`;
  const diff = current - previous;
  const worse = upIsGood != null && diff !== 0 && (diff > 0) !== upIsGood && Math.abs(diff) >= Math.max(previous * 0.1, Math.sqrt(previous));
  const ratio = current / previous;
  let text;
  if (diff === 0) text = current ? `${before}과 같음` : `${before}에도 없음`;
  else if (previous === 0) text = `${before}에는 없었음`;
  else if (previous >= 20 && current >= previous * 3) text = `${before}의 ${ratio < 10 ? Math.round(ratio * 10) / 10 : fmtNum(Math.round(ratio))}배`;
  else text = `${before}보다 ${fmtCompact(Math.abs(diff))}건 ${diff > 0 ? '많음' : '적음'}`;
  return { text, bad: worse };
}

const meta = (st) => {
  if (st.previous == null) return '';
  const { text, bad } = compareText(st.count, st.previous, st.since, st.upIsGood);
  return html`<span class="${bad ? 'tag-bad' : ''}" title="이전 ${spanLabel(st.since)} ${fmtNum(st.previous)}건">${text}</span>`;
};

export default {
  label: '숫자 카드',
  async render(body, cfg, ctx) {
    const metric = cfg.metric || 'count';

    if (metric === 'agents') {
      const { agents } = await api.get('/api/stats/summary');
      body._live = null;
      // 모두 켜져 있으면 말로만, 지연·오프라인은 색과 함께
      body.innerHTML = html`<button type="button" class="stat" data-go title="수집 PC 보기"><span class="stat-line">
        <span class="stat-value">${fmtNum(agents.online)}<small>/ ${fmtNum(agents.total)}대</small></span>
        <span class="stat-meta">${agents.offline ? html`<span class="tag-bad">오프라인 ${fmtNum(agents.offline)}대</span>` : ''}
          ${agents.stale ? html`<span class="tag-warn">지연 ${fmtNum(agents.stale)}대</span>` : ''}
          ${agents.stale || agents.offline ? '' : agents.total ? '모두 온라인' : '등록된 PC 없음'}</span></span></button>`;
      body.querySelector('[data-go]').addEventListener('click', () => navigate('agents'));
      return;
    }

    if (metric === 'rate') {
      const s = await api.get('/api/stats/summary');
      body._live = null;
      const limited = s.ingest_per_min == null;   // 조회 범위가 있으면 전체 수집 속도는 보이지 않는다 (B-27)
      body.innerHTML = html`<div class="stat"><span class="stat-line">
        <span class="stat-value"><span data-value>${limited ? '–' : fmtCompact(Math.round(s.ingest_per_min))}</span>${limited ? '' : html`<small>건/분</small>`}</span>
        <span class="stat-meta">${limited ? '조회 범위가 제한된 계정에는 표시되지 않습니다.' : `5분 평균 ${fmtNum(Math.round(s.ingest_per_min_5m))}건/분`}</span></span></div>`;
      if (!limited) body._live = { rate: true };
      return;
    }

    const q = ctx.query(cfg);
    const color = cfg.color || 'var(--data)';
    // 조건 없는 전체 건수의 흐름은 시간대별 그래프가 보인다 — 같은 그림을 작게 한 번 더 그리지 않는다
    const sketch = Object.values(cfg.query || {}).some((v) => v !== '' && v != null);
    const [count, series] = await Promise.all([
      api.get('/api/stats/count', { ...q, compare: true }),
      sketch ? api.get('/api/stats/timeseries', { ...q, group: 'none', buckets: 24, tz_offset: tzOffset() }) : null,
    ]);
    const values = series ? series.series[0]?.values ?? series.buckets.map(() => 0) : null;
    const st = { count: count.current, previous: count.previous, since: q.since, upIsGood: cfg.up_is_good, values, color };
    body.innerHTML = html`<button type="button" class="stat" data-go title="클릭하여 이벤트 검색"><span class="stat-line">
      <span class="stat-value"><span data-value>${fmtNum(st.count)}</span><small>건</small></span>
      <span class="stat-meta" data-meta>${meta(st)}</span></span>
      ${values ? html`<span class="spark">${sparkline(values, color)}</span>` : ''}</button>`;
    body.querySelector('[data-go]').addEventListener('click', () => ctx.drill(cfg.query || {}));
    body._live = st;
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
    body.querySelector('[data-value]').textContent = fmtNum(st.count);
    body.querySelector('[data-meta]').innerHTML = html`${meta(st)}`;
    if (!st.values) return;
    st.values[st.values.length - 1] += events.length;
    body.querySelector('.spark').innerHTML = sparkline(st.values, st.color);
  },
};
