// 개체 페이지 (B-67, ADR-064): PC·계정·IP 하나에 걸린 알림과 로그를 한 화면에서. 주소 #/entity/host|user|ip/<값>?since=7d
// 알림은 /api/entities (개체 열·조회 범위·접속기록), 로그는 검색 API 를 서버가 준 문장으로 부른다 — 조회 범위·시간 상한·접속기록이
// 그쪽에서 그대로 붙는다. 계정은 표기 통일 열쇠(account:)로 — HOSP\kim·kim@hosp.local 이 한 화면.
import * as api from '../api.js';
import { alertRows, bindAlertRows } from '../alertdetail.js';
import { barList, columnChart, legend, seriesColors, seriesLabel } from '../charts.js';
import { EVENT_HEAD, bindRows, emptyRow, eventRow } from '../eventtable.js';
import { icon } from '../icons.js';
import { SEVERITIES, STATUS, categoryLabel, levelColor } from '../levels.js';
import { setPage } from '../pagebar.js';
import { ENTITY_LABELS, entityHash, errorBox, fmtNum, fmtRelative, fmtTime, html, navigate, qs, replaceParams, tzOffset, visible } from '../util.js';

const PERIODS = [['24h', '24시간'], ['7d', '7일'], ['30d', '30일']];
// 이 개체의 로그에 함께 나온 다른 개체: [검색 필드, 개체 종류, 제목]
const PEERS = {
  host: [['account', 'user', '관련 계정'], ['ip', 'ip', '출발지 IP']],
  user: [['host', 'host', '관련 PC'], ['ip', 'ip', '출발지 IP']],
  ip: [['host', 'host', '접속 대상 PC'], ['account', 'user', '관련 계정']],
};
const RECENT = 20;
const ALERT_ROWS = 8;   // 더 있으면 접는다 — 아래의 관련 계정·로그가 화면 밖으로 밀리지 않게

export async function mount(root, params, sub) {
  const slash = sub.indexOf('/');
  const kind = slash > 0 ? sub.slice(0, slash) : sub;
  let value = '';
  try { value = decodeURIComponent(sub.slice(slash + 1)); } catch { /* 잘린 % 표기 — 아래에서 잘못된 주소로 */ }
  if (!ENTITY_LABELS[kind] || slash <= 0 || !value) {
    root.innerHTML = html`<div class="error-box">개체 주소가 잘못되었습니다. 형식: #/entity/host|user|ip/&lt;값&gt;</div>`;
    return null;
  }
  let since = PERIODS.some(([v]) => v === params.since) ? params.since : '7d';
  let alive = true;
  let token = 0;
  let alertsOpen = false;
  let recent = [];   // 최근 로그 표의 행 — 클릭 처리는 한 번만 붙이고 이 값만 바꾼다

  // 이름은 헤더에. 이 화면은 메뉴에 없어 main.js 는 '개체'까지만 안다
  const showTitle = (v) => setPage({ title: v, count: ENTITY_LABELS[kind] });
  showTitle(value);
  // 위에서 아래로 읽는다: 지금 상태 → 언제(로그의 흐름과 알림이 난 때) → 무엇(알림) → 누구와(관련 계정·PC·IP) → 원문(최근 로그)
  root.innerHTML = html`
    <h1 class="page-title">${ENTITY_LABELS[kind]} <span data-title>${value}</span></h1>
    <div class="page-head">
      <div class="facts" data-agent>${kind === 'user' ? html`<span>도메인 표기(<span class="mono">도메인\\${value}</span>, <span class="mono">${value}@도메인</span>)와 대소문자가 다른 기록도 함께 표시합니다.</span>` : ''}</div>
      <div class="toolbar">
        <div class="seg" role="group" data-period aria-label="기간">${PERIODS.map(([v, l]) => html`<button type="button" data-v="${v}" class="${v === since ? 'on' : ''}" aria-pressed="${v === since}">${l}</button>`)}</div>
        <a class="btn" data-search href="#/events">${icon('search')}이벤트 검색에서 보기</a>
      </div>
    </div>
    <section class="card"><div class="card-head"><h2 class="card-title">시간대별 로그 <span class="card-unit" data-total></span></h2><div class="card-side" data-legend></div></div>
      <div class="card-body" data-hist><div class="skeleton"></div></div></section>
    <section class="card"><div class="card-head"><h2 class="card-title">알림 <span class="card-unit" data-alert-note></span></h2></div>
      <div class="ent-alerts" data-alerts><div class="skeleton"></div></div></section>
    <div class="grid">
      ${[['category', '분류'], ...PEERS[kind].map(([f, , t]) => [f, t])].map(([f, t]) => html`
        <section class="card" style="grid-column: span 4"><div class="card-head"><h2 class="card-title">${t}</h2></div>
          <div class="card-body" data-top="${f}"><div class="skeleton"></div></div></section>`)}
    </div>
    <section class="card"><div class="card-head"><h2 class="card-title">최근 로그 <span class="card-unit" data-recent></span></h2></div>
      <div class="table-wrap"><table class="table ev-table"><thead>${EVENT_HEAD}</thead><tbody data-events>
        <tr class="ev-none"><td colspan="7"><div class="skeleton"></div></td></tr></tbody></table></div></section>`;

  // 행 클릭은 한 번만 붙인다 — load 마다 붙이면 기간을 바꾸거나 알림을 처리한 뒤 한 번 누를 때 지난 목록의 로그까지 열려
  // 보지 않은 로그의 열람 기록(events.view, 고칠 수 없음)이 남았다(검토에서 재현)
  bindRows(root.querySelector('[data-events]'), (k) => recent[Number(k)]);
  bindAlertRows(root.querySelector('[data-alerts]'), () => load());

  async function load() {
    const my = ++token;
    const stale = () => !alive || my !== token;
    recent = [];
    let data;
    try {
      data = await api.get(`/api/entities/${kind}/${encodeURIComponent(value)}`, { since });
    } catch (err) {
      if (stale()) return;
      root.querySelector('[data-alerts]').innerHTML = errorBox(err);
      root.querySelectorAll('.skeleton').forEach((x) => { x.outerHTML = '<div class="empty">–</div>'; });   // 나머지 칸이 계속 읽는 중으로 보이지 않게
      return;
    }
    if (stale()) return;
    const q = { query: data.query, since };
    root.querySelector('[data-title]').textContent = data.value;   // 계정은 표기 통일 열쇠로 바뀐다
    showTitle(data.value);
    root.querySelector('[data-search]').href = `#/events?${qs(q)}`;
    renderAgent(data.agent);
    renderAlerts(data);
    // 로그 쪽은 서로 기다리지 않는다 — 하나가 시간 초과여도 나머지는 그린다
    const part = async (fn, box) => {
      try { await fn(); } catch (err) { if (!stale()) box.innerHTML = errorBox(err); }
    };
    part(async () => {
      const series = await api.get('/api/stats/timeseries', { ...q, group: 'level', buckets: 48, tz_offset: tzOffset() });
      if (stale()) return;
      const colors = seriesColors('level', series.series.map((s) => s.key));
      const ser = series.series.map((s) => ({ key: s.key, label: seriesLabel('level', s.key), color: colors[s.key], values: s.values, total: s.total }));
      const hist = root.querySelector('[data-hist]');
      root.querySelector('[data-legend]').innerHTML = html`${legend(ser)}`;
      root.querySelector('[data-total]').textContent = `${fmtNum(ser.reduce((n, s) => n + s.total, 0))}건`;
      hist.innerHTML = '<div data-chart></div>';
      columnChart(hist.querySelector('[data-chart]'), { buckets: series.buckets, intervalSec: series.interval_sec, series: ser, height: 150,
        marks: data.alerts.map((a) => ({ at: a.fired_at, label: a.rule, level: SEVERITIES[a.severity]?.level ?? 5 }))
          .sort((a, b) => a.level - b.level).map((m) => ({ ...m, color: levelColor(m.level) })),   // 한 칸에 여럿이면 가장 무거운 것의 색
        onSelect: (range) => navigate('events', { ...q, ...range }) });
    }, root.querySelector('[data-hist]'));
    for (const [field, peer] of [['category', null], ...PEERS[kind].map(([f, k]) => [f, k])]) {
      const box = root.querySelector(`[data-top="${field}"]`);
      part(async () => {
        const top = await api.get('/api/stats/top', { ...q, field, limit: 8 });
        if (stale()) return;
        barList(box, top.items.map((t) => ({ label: field === 'category' ? categoryLabel(t.value) : html`<span class="${field === 'host' ? '' : 'mono'}">${visible(t.value)}</span>`,
          title: t.value ?? '', value: t.n, raw: t.value ?? null })),
          (row) => { location.hash = peer ? entityHash(peer, row.raw) : `#/events?${qs({ ...q, query: `${data.query} category:${row.raw}` })}`; });
      }, box);
    }
    part(async () => {
      const page = await api.get('/api/events', { ...q, limit: RECENT });
      if (stale()) return;
      recent = page.items;
      root.querySelector('[data-recent]').textContent = page.items.length ? `${fmtNum(page.items.length)}건` : '';
      root.querySelector('[data-events]').innerHTML = page.items.length ? html`${page.items.map((ev, i) => eventRow(ev, i, { focusable: true }))}`
        : emptyRow('이 기간에 로그가 없습니다.');
    }, root.querySelector('[data-events]'));
  }

  function renderAgent(agent) {
    if (!agent) return;
    root.querySelector('[data-agent]').innerHTML = html`<span class="pc-state ${agent.status}">${STATUS[agent.status] ?? agent.status}</span>
      <span title="${fmtTime(agent.last_seen)}">마지막 수신 ${fmtRelative(agent.last_seen)}</span>
      ${agent.last_ip ? html`<span>보낸 곳 <a class="mono" href="${entityHash('ip', agent.last_ip)}">${agent.last_ip}</a></span>` : ''}
      <span title="${fmtTime(agent.first_seen)}">${fmtTime(agent.first_seen).slice(0, 10)}부터 수집</span>
      <a href="#/agents">수집 PC</a>`;
  }

  function renderAlerts(data) {
    const box = root.querySelector('[data-alerts]');
    const { alerts } = data;
    const open = alerts.filter((a) => a.status !== 'resolved').length;
    root.querySelector('[data-alert-note]').innerHTML = alerts.length
      ? html`${data.truncated ? `최근 ${fmtNum(alerts.length)}건` : `${fmtNum(alerts.length)}건`}${open ? html`, <b class="tag-bad">미해결 ${fmtNum(open)}건</b>` : ', 모두 해결됨'}` : '';
    if (!alerts.length) {
      box.innerHTML = html`<div class="empty">이 기간에 발생한 알림이 없습니다.</div>`;
      return;
    }
    const rest = alerts.length - ALERT_ROWS;
    const draw = (all) => {
      box.innerHTML = html`${alertRows(all ? alerts : alerts.slice(0, ALERT_ROWS))}
        <div class="table-note log-note"><span>알림 대상이 아니어도 조건에 맞은 로그에 이 ${ENTITY_LABELS[kind]}의 값이 있으면 표시합니다.</span>${
          rest > 0 && !all ? html`<button type="button" class="btn sm" data-more>나머지 ${fmtNum(rest)}건 보기</button>` : ''}</div>`;
      box.querySelector('[data-more]')?.addEventListener('click', () => { alertsOpen = true; draw(true); box.querySelectorAll('.row-open')[ALERT_ROWS]?.focus({ preventScroll: true }); });
    };
    draw(alertsOpen);   // 알림을 처리한 뒤 다시 불러와도 펼친 채로
  }

  root.querySelectorAll('[data-period] button').forEach((b) => b.addEventListener('click', () => {
    since = b.dataset.v;
    root.querySelectorAll('[data-period] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    replaceParams(`entity/${kind}/${encodeURIComponent(value)}`, { since });
    load();
  }));
  load();
  return () => { alive = false; };
}
