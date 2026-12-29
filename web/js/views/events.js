// 로그 작업 화면(첫 화면): 도구 줄(실시간·기간·내보내기) → PC 탭 → 지표 넷 → 검색 문장 → 시간대별 오류·경고 → 칩 → 결과 표 | 통계 | 세션 | 필드.
// 실시간: SSE(/api/live)는 '조건에 맞는 새 로그가 왔다'는 신호로만 쓰고, 행은 목록 API(follow=<초>)에서 받아 번호로 이어 붙인다 —
// SSE 의 로그에는 번호가 없어 앞뒤 로그·코드 풀이를 볼 수 없고, 목록과 겹치는지도 알 수 없다. 읽는 중(행을 고름·아래로 내림)이면 알림만.
// 옛 링크(host=…&q=a|b)로 들어오면 문장으로 접어 주소를 바꾼다 (filterState). 같은 주소 = 같은 조건.
import * as api from '../api.js';
import { can } from '../auth.js';
import { openAddToDashboard } from '../dashadd.js';
import { sparkline } from '../charts.js';
import { closeDrawer, openDrawer, openEvent } from '../drawer.js';
import { emptyRow, eventHead, eventRow, rowNavigator } from '../eventtable.js';
import { filterBar, filterState, levelsOf } from '../filterbar.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { categoryLabel, levelLabel, sourceLabel } from '../levels.js';
import { mergePage } from '../livemerge.js';
import { alignSeries, logHistogram } from '../loghist.js';
import { closePopover, openPopover } from '../popover.js';
import { addTerm, dropKey, includedValues, parseTerms, setKey, setLevels } from '../querylang.js';
import { searchChanged, setSearchContext } from '../searchctx.js';
import { serverBar } from '../serverbar.js';
import { errorBox, fmtDuration, fmtNum, html, pastRanges, popRange, pushParams, qs, replaceParams, store, toast, tzOffset, ts } from '../util.js';

// 로그온 세션 (B-63): LogonType → 방식
const LOGON_TYPES = { 2: '대화형', 3: '네트워크', 4: '배치', 5: '서비스', 7: '잠금 해제', 8: '네트워크(평문)', 9: '새 자격 증명', 10: '원격 데스크톱', 11: '캐시된 자격 증명' };

// 통계 탭 (B-62): 묶을 칸. 원본 필드는 f.<경로> 를 직접 적는다(예: f.EventData.LogonType)
const STATS_FIELDS = [['user', '사용자'], ['host', 'PC'], ['ip', 'IP'], ['event_id', '이벤트 ID'], ['category', '분류'],
  ['source', '소스'], ['channel', '채널'], ['provider', '공급자'], ['level', '수준']];
const FIELD_LABEL = Object.fromEntries(STATS_FIELDS);
const INT_FIELDS = new Set(['event_id', 'level']);
// 목록에 더 볼 열 (B-65 3단계, URL cols=): 기본 열(수준·시각·PC·채널·이벤트 ID·공급자·메시지)에 없는 것과 원본 필드 f.<경로>. 서버도 6개까지
const COL_CHOICES = [['user', '사용자'], ['ip', 'IP'], ['category', '분류'], ['source', '소스']];
const MAX_COLS = 6;
const RAW_COL = /^f\.(?=[^\s,]*[^.\s,])[^\s,]+$/;   // 점만 있는 경로('f..')는 서버가 400 — 화면에서 먼저 막는다
// 채널·공급자는 기본 열이 됐다 — 예전 링크의 cols=channel 은 조용히 빠진다(같은 값이 두 번 보이지 않게)
const colLabel = (c) => Object.fromEntries(COL_CHOICES)[c] ?? c.replace(/^f\./, '');
const colValue = (c, v) => (v == null ? null : c === 'category' ? categoryLabel(v) : c === 'source' ? sourceLabel(v) : v);

const PAGE = 100;
const MAX_ROWS = 1000;          // 실시간으로 쌓이는 행. 넘으면 아래쪽을 덜어 내고 '더 보기'가 거기서 잇는다
const FOLLOW_MS = 1500;         // 신호가 온 뒤 모아서 한 번
const FOLLOW_ROWS = 200;
const OVERLAP_SEC = 20;         // 받은 시각은 저장을 시작한 때라 신호보다 앞선다 — 그만큼 겹쳐 묻고 번호로 거른다
const CATCH_UP_MS = 9 * 60_000; // 서버의 이어 보기 상한(10분)보다 조금 짧게
const RETRY_MS = 5000;
const HIDDEN_MS = 30_000;
const SUMMARY_MS = 30_000;      // 지표·분포를 다시 세는 간격 (그 사이는 신호로 더해 보인다)
const SUMMARY_LONG_MS = 300_000;// 하루가 넘는 기간은 세는 데 오래 걸린다
const LIVE_KEY = 'wlm.events.live';
const LAST_ID = '9223372036854775807';   // cursor '시각|번호' 에서 '그 시각의 모든 로그까지'

function parseCols(text) {
  const ok = (c) => COL_CHOICES.some(([k]) => k === c) || RAW_COL.test(c);
  return [...new Set(String(text || '').split(',').map((c) => c.trim()).filter(ok))].slice(0, MAX_COLS);
}

export async function mount(root, params) {
  const initial = filterState({ since: '24h', ...params }, { showTime: true });
  let state = initial.state;
  let cols = parseCols(params.cols);
  const urlParams = () => ({ ...state, cols: cols.join(',') });   // 열은 검색 조건이 아니라 state 밖에 — 주소에만
  if (initial.changed) replaceParams('events', urlParams());
  let servers = null;    // 위쪽 PC 탭 (serverbar.js)
  let bar = null;        // 필터 막대는 PC·채널 목록을 받은 뒤에 생긴다 — 그 전의 조작은 state 로 받고 생기면 맞춘다
  // 문장으로 옮기지 못한 옛 조건(막대의 '서버는 그대로 적용' 칩) — 대시보드 위젯에도 그대로 넘긴다(빼면 검색보다 넓게 센다)
  const leftovers = () => Object.fromEntries(Object.entries(state).filter(([k]) => !['since', 'until', 'query'].includes(k)));
  let disposed = false;
  let loadedAt = null;   // 지금 보이는 결과를 불러온 시각 ('링크 복사'가 그 구간으로 고정)
  let items = [];        // 발생 시각이 늦은 것부터
  const byId = new Map();
  let cursor = null;
  let token = 0;

  root.innerHTML = html`<div class="ws">
    <header class="ws-bar">
      <h1 class="ws-title">이벤트 검색 <span class="count num" data-count></span></h1>
      <div class="toolbar">
        <div class="live-ctl" data-live-ctl><span class="live-state" data-live-state><span class="pulse off"></span>실시간</span>
          <button class="btn sm" type="button" data-live-toggle></button></div>
        <div data-range></div>
        <button class="btn sm" type="button" data-export aria-haspopup="dialog" aria-expanded="false" title="내보내기">${icon('download', 18)}<span class="lbl">내보내기</span></button>
      </div>
    </header>
    <div class="srv-bar" data-servers></div>
    <div class="kpis" data-kpis>${[0, 1, 2, 3].map(() => html`<div class="kpi"><div class="skeleton" style="height:48px"></div></div>`)}</div>
    <div data-filter></div>
    <div class="list-bar">
      <div class="seg" data-tab><button type="button" data-v="list" class="on">목록</button><button type="button" data-v="stats">통계</button><button type="button" data-v="sessions">세션</button><button type="button" data-v="fields">필드</button></div>
      <p class="kbd-hint muted"><kbd>↑</kbd><kbd>↓</kbd> 이동 <kbd>Enter</kbd> 상세 <kbd>Esc</kbd> 닫기</p>
      <div class="toolbar">${can('dashboards.edit') ? html`<button class="btn ghost sm" type="button" data-dash-add title="대시보드에 추가">${icon('chartAdd', 18)}<span class="lbl">대시보드에 추가</span></button>` : ''}
        <button class="btn ghost sm" type="button" data-cols title="표시할 열 선택">${icon('columns', 18)}<span class="lbl">열</span></button></div>
    </div>
    <section class="card ws-pane" data-list>
      <button class="new-pill" type="button" data-new hidden></button>
      <div class="ws-scroll" data-scroll tabindex="-1"><table class="table ev-table"><thead data-head></thead><tbody data-rows></tbody></table>
        <div class="ws-foot" data-foot></div></div>
    </section>
    <section class="card ws-pane ws-scroll" data-stats hidden>
      <div class="card-body">
        <p class="muted" style="font-size:var(--fs-sm);margin:0 0 10px">선택한 필드로 묶어 건수를 집계합니다. 행을 누르면 해당 조건의 목록이 열립니다.</p>
        <div class="toolbar" style="flex-wrap:wrap;gap:8px">
          ${[0, 1, 2].map((i) => html`<input class="input" list="stats-fields" data-by="${i}" placeholder="${i ? '추가 필드 (선택)' : '기준 필드 (예: 사용자)'}" style="width:170px">`)}
          <input class="input" list="stats-fields" data-distinct placeholder="서로 다른 값 수 (선택)" style="width:190px">
          <button class="btn primary sm" type="button" data-stats-run>집계</button>
        </div>
        <datalist id="stats-fields">${STATS_FIELDS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</datalist>
        <div data-stats-out style="margin-top:12px"></div>
      </div>
    </section>
    <section class="card ws-pane ws-scroll" data-fields hidden>
      <div class="card-body">
        <p class="muted" style="font-size:var(--fs-sm);margin:0 0 10px" data-fields-note></p>
        <div class="field-grid" data-fields-out></div>
      </div>
    </section>
    <section class="card ws-pane ws-scroll" data-sessions hidden>
      <div class="card-body">
        <p class="muted" style="font-size:var(--fs-sm);margin:0 0 10px">Windows 로그온(4624)과 로그오프(4634·4647)를 로그온 ID로 연결합니다. 검색 문장에 다른 이벤트 ID 조건이 있으면 결과가 없습니다.</p>
        <div class="toolbar" style="gap:8px;flex-wrap:wrap">
          <label class="muted" style="font-size:var(--fs-base)">로그오프 조회 범위 <select class="select" data-sess-hours>
            <option value="24">1일</option><option value="72">3일</option><option value="168">7일</option></select></label>
          <button class="btn primary sm" type="button" data-sess-run>조회</button></div>
        <div data-sess-out style="margin-top:12px"></div>
      </div>
    </section></div>`;

  const rowsEl = root.querySelector('[data-rows]');
  const footEl = root.querySelector('[data-foot]');
  const scrollEl = root.querySelector('[data-scroll]');
  const nav = rowNavigator(rowsEl, { lookup: (k) => byId.get(k), more: () => { if (cursor && !loadingMore) loadMore(); } });
  const headEl = root.querySelector('[data-head]');
  const extraOf = (ev) => cols.map((c, j) => ({ label: colLabel(c), value: colValue(c, ev.cols?.[j] ?? null) }));
  const rowHtml = (ev, opt = {}) => eventRow(ev, ev.id, { ...opt, extra: extraOf(ev) });
  function renderHead() {
    headEl.innerHTML = eventHead(cols.map((c) => html`${colLabel(c)}<button type="button" class="btn ghost sm x" data-col-remove="${c}"
      aria-label="${colLabel(c)} 열 제거" title="열 제거">${icon('close')}</button>`));
  }
  renderHead();
  headEl.addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-col-remove]');
    if (b) setCols(cols.filter((c) => c !== b.dataset.colRemove));
  });
  function setCols(next) {
    cols = next;
    renderHead();
    replaceParams('events', urlParams());
    load();
  }
  // 이전 구간 (B-65): 막대로 고를 때마다 떠난 구간을 브라우저 기록에 쌓는다
  const updateBack = () => hist.setBack(pastRanges().length > 0);
  // 주소가 같아진 기록(구간을 고른 뒤 구간을 다시 해제)으로 돌아가면 hashchange 가 없어 화면이 그대로다 — 단추도 따라 맞춘다(검토에서 재현)
  window.addEventListener('popstate', updateBack);

  function renderFoot() {
    footEl.innerHTML = cursor
      ? html`<button class="btn sm" type="button" data-more>더 보기</button>`
      : html`<span class="muted">${items.length ? '마지막 결과입니다.' : ''}</span>`;
    footEl.querySelector('[data-more]')?.addEventListener('click', loadMore);
  }

  function setItems(next) {
    items = next;
    byId.clear();
    items.forEach((ev) => byId.set(String(ev.id), ev));
  }

  let loadingMore = false;
  async function loadMore() {
    const my = token;
    loadingMore = true;
    let page;
    try {
      page = await api.get('/api/events', { ...state, cols: cols.join(','), limit: PAGE, cursor });
    } catch (err) {
      if (my !== token) return;
      // 이미 받은 결과는 두고 안내 + 다시 시도 단추 (뒤 페이지일수록 오래 걸려 시간 상한에 걸릴 수 있다)
      footEl.innerHTML = html`${errorBox(err)}<button class="btn sm" type="button" data-more>다시 시도</button>`;
      footEl.querySelector('[data-more]').addEventListener('click', loadMore);
      return;
    } finally {
      if (my === token) loadingMore = false;
    }
    if (my !== token) return;
    const fresh = page.items.filter((ev) => !byId.has(String(ev.id)));
    setItems(items.concat(fresh));
    cursor = page.next_cursor;
    rowsEl.insertAdjacentHTML('beforeend', String(html`${fresh.map((ev) => rowHtml(ev))}`));
    renderFoot();
  }

  // ------------------------------------------------------------ 지표·분포
  const count = (n) => { const el = root.querySelector('[data-count]'); if (el) el.textContent = n == null ? '' : `${fmtNum(n)}건`; };
  const histEl = Object.assign(document.createElement('section'), { className: 'ws-hist' });
  histEl.setAttribute('aria-label', '시간대별 로그 수');
  const hist = logHistogram(histEl, {
    onSelect: (range) => {
      if (range.since === state.since && range.until === state.until) return;   // 이미 그 칸 하나만 보고 있다
      const left = { since: state.since, until: state.until };
      state = { ...state, ...range };
      pushParams('events', urlParams(), left);
      showRange();
    },
    onView: () => paintHist(),
    // 기간만 되돌린다 — 좁힌 뒤에 고른 PC·문장은 남긴다 (모두 되돌리는 것은 브라우저의 '뒤로')
    onBack: () => {
      const range = popRange();
      if (!range) { updateBack(); return; }
      state = { ...state, since: range.since, until: range.until };
      replaceParams('events', urlParams());
      showRange();
    },
  });
  function showRange() { updateBack(); bar?.setState(state); load(); }
  updateBack();
  let histData = null;
  const kpiEl = root.querySelector('[data-kpis]');
  let summary = null;     // { all: {수준: 값들}, sec: {수준: 값들}, shown: 화면에 걸린 조건의 건수 }
  let summaryAt = 0;
  const sentence = () => bar?.query ?? state.query ?? '';
  const sum = (values) => values.reduce((a, b) => a + b, 0);
  const bySeries = (r) => Object.fromEntries(r.series.map((s) => [s.key, s.values]));
  const pickLevels = (map, levels) => levels.reduce((acc, lv) => (map[lv] ? acc.map((v, i) => v + (map[lv][i] || 0)) : acc), Array(Math.max(1, ...Object.values(map).map((v) => v.length))).fill(0));

  function renderKpis() {
    if (!summary) return;
    let terms = [];
    try { terms = parseTerms(sentence()); } catch { /* 문장이 틀리면 고른 표시만 없다 */ }
    const lv = terms.filter((x) => x.key === 'level');
    const only = (list) => lv.length === 1 && !lv[0].neg && String([...lv[0].values].sort()) === String(list);
    const isSec = terms.some((x) => x.key === 'channel' && !x.neg && x.values.length === 1 && x.values[0] === 'Security');
    const sec = summary.sec;   // null = 보안 감사만 세지 못함
    const cards = [
      { key: 'all', label: '전체 이벤트', values: pickLevels(summary.all, [1, 2, 3, 4, 5]), color: 'var(--data)', on: false, title: '전체 수준' },
      { key: 'error', label: '심각·오류', values: pickLevels(summary.all, [1, 2]), color: 'var(--critical)', on: only([1, 2]), title: '심각·오류' },
      { key: 'warn', label: '경고', values: pickLevels(summary.all, [3]), color: 'var(--lvl-3)', on: only([3]), title: '경고' },
      { key: 'security', label: '보안 감사', values: sec && pickLevels(sec, [1, 2, 3, 4, 5]), color: 'var(--data)', on: isSec, title: 'Security 채널',
        note: sec ? `실패 ${fmtNum(sum(pickLevels(sec, [1, 2, 3])))}` : '' },
    ];
    // 단추는 한 번만 만들고 속만 바꾼다 — 실시간으로 몇 초마다 갈아 끼우면 누르던 단추가 사라지고 키보드 초점이 풀린다
    if (!kpiEl.querySelector('[data-kpi]')) {
      kpiEl.innerHTML = html`${cards.map((c) => html`<button type="button" class="kpi" data-kpi="${c.key}" title="${c.title}">
        <span class="kpi-label">${c.label}<em class="num" data-note></em></span><span class="kpi-value num"></span><span class="kpi-spark"></span></button>`)}`;
    }
    for (const c of cards) {
      const b = kpiEl.querySelector(`[data-kpi="${c.key}"]`);
      b.classList.toggle('on', c.on);
      b.setAttribute('aria-pressed', c.on);
      b.querySelector('[data-note]').textContent = c.note ?? '';
      b.querySelector('.kpi-value').textContent = c.values ? fmtNum(sum(c.values)) : '–';
      b.querySelector('.kpi-spark').innerHTML = html`${c.values ? sparkline(c.values, c.color, 32) : ''}`;
    }
  }
  kpiEl.addEventListener('click', (e) => {
    const b = e.target.closest('[data-kpi]');
    if (!b) return;
    const on = b.getAttribute('aria-pressed') === 'true';
    try {
      const q = sentence();
      if (b.dataset.kpi === 'security') applySentence(setKey(q, 'channel', on ? '' : 'Security'));
      else applySentence(setLevels(q, on || b.dataset.kpi === 'all' ? [] : b.dataset.kpi === 'error' ? [1, 2] : [3]));
    } catch { toast('검색 문장의 오류를 수정하세요.', { type: 'error' }); }
  });

  /** 지표(수준 조건을 뺀 문장)·보안 감사·분포(지금 문장). 수준 조건이 없으면 지표와 분포는 같은 결과라 한 번만 묻는다 */
  async function loadSummary() {
    const my = token;
    const asked = state;
    const q = asked.query ?? '';
    const base = setLevels(q, []);
    const levelled = base !== q && parseTerms(q).some((x) => x.key === 'level');
    const ask = (query, more) => api.get('/api/stats/timeseries', { ...asked, query, ...more, group: 'level', buckets: 60, tz_offset: tzOffset() });
    // 채널은 문장이 아니라 파라미터로 — 문장에 더하면 PC 를 많이 고른 긴 문장이 한도(500자)를 넘어 지표가 모두 비었다(검토에서 재현)
    const security = asked.channel ? ask(addTerm(base, { key: 'channel', values: ['Security'] })) : ask(base, { channel: 'Security' });
    const [all, sec, shown] = await Promise.all([ask(base), security.catch(() => null), levelled ? ask(q) : null]);
    if (my !== token || disposed) return;
    const main = shown ?? all;
    summary = { all: bySeries(all), sec: sec && bySeries(sec), shown: main.series.reduce((n, s) => n + s.total, 0) };
    summaryAt = Date.now();
    paintSummary();
    const terms = parseTerms(q);
    const levels = levelsOf(terms);
    histData = { buckets: main.buckets, intervalSec: main.interval_sec, since: main.since, until: asked.until, levels: bySeries(main), lanes: null,
      // PC 별 값은 나중에 묻기도 한다 — '최근 24시간'을 그때 다시 재면 막대와 다른 기간이 되므로 잰 구간 그대로
      asked: { ...asked, since: main.since, until: main.until },
      picked: includedValues(terms, 'host') ?? [], forceAll: Boolean(levels) && !levels.some((lv) => lv <= 3) };
    await Promise.all([paintHist(), countHosts(q)]);
  }
  /** 막대 그래프. PC별 보기면 PC마다의 값을 물은 뒤에 한 번에 그린다 — 합계가 잠깐 보였다 바뀌지 않게 */
  async function paintHist() {
    const my = token;
    const data = histData;
    if (!data) return;
    const want = state.level ? null : hist.splitMode(data.picked, data.forceAll);
    const parts = want === 'err' ? { error: '1,2', warn: '3' } : want === 'all' ? { all: null } : {};
    const missing = Object.entries(parts).filter(([k]) => !data.lanes?.[k]);
    if (missing.length) {
      try {
        const got = await Promise.all(missing.map(async ([k, level]) => [k, alignSeries(await api.get('/api/stats/timeseries',
          { ...data.asked, ...(level ? { level } : {}), group: 'host', buckets: 60, tz_offset: tzOffset() }), data.buckets)]));
        data.lanes = { ...data.lanes, ...Object.fromEntries(got) };
        data.laneError = false;
      } catch { data.laneError = true; }
      if (my !== token || disposed || data !== histData) return;
    }
    hist.update(data);
  }
  /** PC 탭의 심각·오류 수: 지금 조건에서 PC·수준만 뺀 것. 탭만 바꿨으면 같은 물음이라 다시 묻지 않는다 */
  let hostCount = { key: '', at: 0 };
  async function countHosts(q) {
    if (state.level || state.host) { servers.setCounts(null); return; }
    const params = { ...state, query: dropKey(setLevels(q, []), 'host') };
    const key = JSON.stringify(params);
    if (hostCount.key === key && Date.now() - hostCount.at < SUMMARY_MS - 1000) return;
    const my = token;
    try {
      const r = await api.get('/api/stats/top', { ...params, level: '1,2', field: 'host', limit: 100 });
      if (my !== token || disposed) return;
      hostCount = { key, at: Date.now() };
      servers.setCounts(Object.fromEntries(r.items.map((i) => [i.value, i.n])), r.items.length < 100);
    } catch { if (my === token && !disposed) { hostCount = { key: '', at: 0 }; servers.setCounts(null); } }
  }
  function paintSummary() {
    count(summary?.shown);
    renderKpis();
    bar?.setLevelCounts(summary && Object.fromEntries([1, 2, 3, 4, 5].map((lv) => [lv, sum(summary.all[lv] ?? [])])));
  }

  // 결과를 못 얻었을 때 이전 검색의 건수·막대가 새 조건의 결과처럼 남지 않게 비운다
  function clearResults(message = '결과를 불러오지 못했습니다.') {
    if (!root.querySelector('[data-count]')) return;   // 세션이 끝나 로그인 화면이 화면을 갈아 끼운 뒤 끝난 요청 (콘솔 오류로 발견)
    summary = null;
    count(null);
    bar?.setLevelCounts(null);
    kpiEl.innerHTML = html`${['전체 이벤트', '심각·오류', '경고', '보안 감사'].map((l) => html`<div class="kpi"><span class="kpi-label">${l}</span><span class="kpi-value">–</span></div>`)}`;
    histData = null;
    hist.clear(message);
    hostCount = { key: '', at: 0 };
    servers.setCounts(null);
    if (tab === 'fields') renderFields();
  }

  async function load() {
    // 화면을 떠나는 중에 검색 칸이 포커스를 잃으며 확정하면 떠난 화면이 다시 불러 주소까지 바꿨다 (콘솔 오류로 발견)
    if (disposed) return;
    const my = ++token;
    loadedAt = new Date();
    loadingMore = false;
    nav.clear();
    rowsEl.innerHTML = '';
    scrollEl.scrollTop = 0;
    listReady = false;
    behind = Date.now();   // 목록을 뽑은 때와 신호를 받기 시작한 때 사이에 온 것까지 첫 이어 붙이기가 가져온다
    setWaiting(0);
    // 새 조건의 결과가 오기 전(또는 실패하면) 필드 탭이 옛 조건의 값을 지금 것처럼 보이고 +/− 로 문장에 넣지 않게 (검토에서 재현)
    setItems([]);
    cursor = null;
    Object.keys(full).forEach((k) => delete full[k]);
    // 문장이 틀렸으면 서버에 묻지 않는다 (입력 칸이 틀린 곳을 보여 준다) — 옛 링크·손으로 고친 주소로 들어온 경우
    try { parseTerms(state.query ?? ''); } catch {
      disconnect();
      clearResults('검색 문장의 오류를 수정하세요.');
      footEl.innerHTML = '';
      return;
    }
    connect();   // 목록보다 먼저 — 그 사이 온 로그를 놓치지 않게 (겹치면 번호로 거른다)
    footEl.innerHTML = '<div class="skeleton" style="height:120px"></div>';
    // 목록은 오는 대로 먼저 보인다 — 긴 기간의 지표를 세는 동안 기다리지 않게
    loadSummary().catch((err) => {
      if (my !== token || disposed) return;
      clearResults(err.message);
    });
    try {
      const page = await api.get('/api/events', { ...state, cols: cols.join(','), limit: PAGE });
      if (my !== token || disposed) return;
      setItems(page.items);
      cursor = page.next_cursor;
      Object.keys(full).forEach((k) => delete full[k]);
      if (tab === 'fields') renderFields();
      rowsEl.innerHTML = items.length ? html`${items.map((ev) => rowHtml(ev))}` : emptyRow('조건에 맞는 로그가 없습니다.', cols.length);
      renderFoot();
      listReady = true;
      schedule();
    } catch (err) {
      if (my !== token || disposed) return;
      clearResults();
      footEl.innerHTML = errorBox(err);
      bar?.showServerError(err);   // 문장 오류면 입력 칸에서 틀린 곳을 칠한다
    }
  }

  // ------------------------------------------------------------ 실시간
  let source = null;
  let liveOn = store.get(LIVE_KEY, true) !== false;
  let liveKind = 'off';
  let waiting = 0;         // 받았지만 아직 목록에 넣지 않은 로그 (신호로 센 수)
  let behind = null;       // 이 시각 뒤에 온 로그가 목록에 없을 수 있다. null = 다 맞음
  let listReady = false;   // 첫 쪽을 그린 뒤에만 이어 붙인다 — 실패한 검색에 새 로그 몇 건만 보이면 그것이 전부로 읽힌다
  let following = false;
  let followTimer = null;
  let followGap = FOLLOW_MS;
  let retryTimer = null;
  let retryGap = RETRY_MS;
  let hideTimer = null;
  const newBtn = root.querySelector('[data-new]');
  const liveBtn = root.querySelector('[data-live-toggle]');

  function paintLive() {
    const fixed = Boolean(state.until);   // 끝이 정해진 구간에는 새 로그가 들어오지 않는다
    const on = liveOn && !fixed;
    root.querySelector('[data-live-state]').innerHTML = html`<span class="pulse ${!on ? 'off' : liveKind === 'ok' ? 'on' : liveKind === 'error' ? 'bad' : 'off'}"></span>${
      fixed ? '구간 고정' : !on ? '일시정지' : liveKind === 'error' ? '재연결 중' : '실시간'}`;
    if (liveBtn.dataset.on !== String(liveOn)) {   // 누르는 중에 갈아 끼우면 클릭이 사라진다
      liveBtn.dataset.on = String(liveOn);
      liveBtn.innerHTML = html`${icon(liveOn ? 'pause' : 'play', 18)}<span class="lbl">${liveOn ? '일시정지' : '재개'}</span>`;
    }
    liveBtn.disabled = fixed;
    liveBtn.title = fixed ? '종료 시각이 지정된 구간은 실시간으로 갱신되지 않습니다.' : liveOn ? '일시정지' : '재개';   // 상세가 붙으면 아이콘만 남는다
  }
  paintLive();   // 첫 조회가 실패해도(틀린 문장의 링크) 단추가 비지 않게
  function setWaiting(n) {
    waiting = n;
    paintNew();
  }
  // 낮거나 좁은 화면에서는 표가 아니라 창이 스크롤된다 (app.css .ws-scroll) — 표의 위쪽 끝이 화면 밖인지도 본다
  const scrolled = () => scrollEl.scrollTop > 24 || scrollEl.getBoundingClientRect().top < -24;
  const reading = () => !liveOn || document.hidden || tab !== 'list' || nav.selected != null || scrolled();
  // 서버가 '최근 받은 것'으로 이어 줄 수 있는 시간(10분)을 넘게 놓쳤다 — 목록을 통째로 다시 받아야 한다
  const tooOld = () => behind != null && Date.now() - behind > CATCH_UP_MS;
  // 읽는 중(고른 줄이 있거나 아래로 내려감)일 때만 단추로 알린다 — 맨 위에 있으면 몇 초 안에 저절로 붙는다
  function paintNew() {
    newBtn.hidden = !listReady || !liveOn || Boolean(state.until) || !reading() || !(waiting || tooOld());
    if (!newBtn.hidden) newBtn.textContent = waiting ? `새 로그 ${waiting > 999 ? '999+' : fmtNum(waiting)}건` : '목록 새로 고침';
  }

  function disconnect() {
    source?.close();
    source = null;
    liveKind = 'off';
    clearTimeout(followTimer);
    clearTimeout(retryTimer);
    followTimer = null;
  }
  // 멈췄거나 보이지 않는 탭은 연결을 쥐지 않는다 — 브라우저는 서버 하나에 여섯 개까지만 연결하므로 탭 여섯이면 화면이 모두 멈춘다
  function connect() {
    const failed = liveKind === 'error';
    disconnect();
    if (failed) liveKind = 'error';   // 다시 이어질 때까지는 '재연결 중'
    paintLive();
    if (disposed || state.until || !liveOn || document.hidden) return;
    const { since, ...live } = state;
    const mine = new EventSource(`/api/live?${qs(live)}`);
    source = mine;
    mine.onopen = () => {
      liveKind = 'ok';
      retryGap = RETRY_MS;
      paintLive();
      schedule();   // 연결이 없던 사이에 온 것
    };
    mine.onerror = () => {
      if (mine !== source) return;
      liveKind = 'error';
      behind = Math.min(behind ?? Infinity, beatAt, Date.now() - 30_000);
      paintLive();
      // 서버가 오류로 답하면(DB 재시작 중 등) 브라우저는 다시 연결하지 않는다
      if (mine.readyState === EventSource.CLOSED) {
        clearTimeout(retryTimer);
        retryTimer = setTimeout(connect, retryGap);
        retryGap = Math.min(retryGap * 2, 60_000);
      }
    };
    mine.addEventListener('events', (e) => {
      const batch = JSON.parse(e.data);
      if (summary) {
        summary.shown += batch.length;
        for (const ev of batch) {
          for (const map of ev.channel === 'Security' && summary.sec ? [summary.all, summary.sec] : [summary.all]) {
            const values = map[ev.level] ??= Array(60).fill(0);
            values[values.length - 1] += 1;
          }
        }
      }
      behind ??= Date.now();
      setWaiting(waiting + batch.length);
      schedule();
    });
  }
  // PC 가 절전에서 깨어나면 끊긴 때를 알 수 없다 — 마지막으로 깨어 있던 때를 적어 둔다
  let beatAt = Date.now();
  const beat = setInterval(() => {
    if (source && Date.now() - beatAt > 90_000) { behind = Math.min(behind ?? Infinity, beatAt); schedule(); }
    beatAt = Date.now();
  }, 20_000);

  // 읽는 중이면 넣지 않는다. 다만 새 로그가 있는지 모르면(연결이 없던 사이) 한 번 물어 단추에 수를 보인다
  const due = () => behind != null && listReady && liveOn && !document.hidden && !state.until && (!reading() || !waiting);
  function schedule() {
    if (followTimer || disposed) return;
    followTimer = setTimeout(async () => {
      followTimer = null;
      if (!liveOn || document.hidden) return;
      if (summary) paintSummary();
      const long = !/^(\d+[smh]|24h|1d)$/.test(state.since ?? '24h');
      if (summary && Date.now() - summaryAt > (long ? SUMMARY_LONG_MS : SUMMARY_MS)) { summaryAt = Date.now(); loadSummary().catch(() => {}); }
      if (due()) await follow();
    }, followGap);
  }

  /** 놓친 때부터 서버가 받은 것 중 아직 없는 번호만 목록에 넣는다 */
  async function follow() {
    if (following || !listReady || behind == null) return;
    if (tooOld()) { if (reading()) paintNew(); else load(); return; }
    following = true;
    const my = token;
    const taken = waiting;
    const started = Date.now();
    try {
      const page = await api.get('/api/events', { ...state, cols: cols.join(','), limit: FOLLOW_ROWS,
        follow: Math.max(1, Math.ceil((started - behind) / 1000)) + OVERLAP_SEC });
      if (my !== token || disposed) return;
      // 조회가 느리면(본문 검색 등) 그만큼 띄엄띄엄 — 열어 둔 화면이 서버를 계속 붙잡지 않게
      followGap = Math.max(FOLLOW_MS, (Date.now() - started) * 6);
      if (reading()) {   // 묻는 사이 행을 골랐거나, 읽던 화면으로 돌아왔다 — 수만 알린다
        const unseen = page.items.filter((ev) => !byId.has(String(ev.id))).length;
        if (!unseen && waiting === taken) { behind = null; setWaiting(0); } else setWaiting(Math.max(waiting, unseen));
        return;
      }
      insert(mergePage(items, cursor, page));
      loadedAt = new Date(started);   // '링크 복사'의 끝 시각 — 방금 붙은 로그까지 들어가게
      behind = waiting > taken ? started : null;   // 묻는 사이 온 신호는 이 쪽에 없을 수 있다
      setWaiting(waiting - taken);
    } catch { followGap = 15_000; } finally {
      following = false;
      if (due()) schedule();
    }
  }

  function insert({ items: merged, cursor: next, added, cut }) {
    if (!added.length) return;
    const isNew = new Set(added.map((ev) => ev.id));
    setItems(merged);
    cursor = next;
    if (cut) rowsEl.innerHTML = html`${merged.map((ev) => rowHtml(ev, { flash: isNew.has(ev.id) }))}`;
    else {
      rowsEl.querySelector('.ev-none')?.remove();
      for (let i = merged.length - 1; i >= 0; i -= 1) {   // 아래부터 — 끼울 자리의 바로 아래 행은 늘 이미 있다
        if (!isNew.has(merged[i].id)) continue;
        const below = merged[i + 1] && rowsEl.querySelector(`tr[data-k="${merged[i + 1].id}"]`);
        const row = String(rowHtml(merged[i], { flash: true }));
        if (below) below.insertAdjacentHTML('beforebegin', row); else rowsEl.insertAdjacentHTML('beforeend', row);
      }
    }
    trim();
    renderFoot();
  }
  /** 오래 열어 둔 화면이 끝없이 커지지 않게 아래쪽을 덜어 낸다. 같은 시각의 로그가 갈리지 않게 시각이 바뀌는 곳에서 자른다 */
  function trim() {
    if (items.length <= MAX_ROWS) return;
    const edge = items[MAX_ROWS - 200].ts;
    const keep = items.findIndex((ev) => ev.ts === edge);
    if (keep <= 0) return;
    items.slice(keep).forEach((ev) => rowsEl.querySelector(`tr[data-k="${ev.id}"]`)?.remove());
    setItems(items.slice(0, keep));
    cursor = `${edge}|${LAST_ID}`;
  }

  liveBtn.addEventListener('click', () => {
    liveOn = !liveOn;
    store.set(LIVE_KEY, liveOn);
    if (liveOn) { connect(); showNew(); return; }
    behind ??= Date.now();
    disconnect();
    paintLive();
    paintNew();
  });
  function showNew() {
    nav.clear();
    closeDrawer();
    scrollEl.scrollTop = 0;
    if (scrolled()) root.querySelector('[data-list]').scrollIntoView({ block: 'start' });
    follow();
  }
  newBtn.addEventListener('click', showNew);
  const onScroll = () => { paintNew(); if (due()) schedule(); };
  scrollEl.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('scroll', onScroll, { passive: true });
  const onVisible = () => {
    clearTimeout(hideTimer);
    if (document.hidden) {   // 잠깐 다른 탭을 보는 것은 그대로 둔다
      hideTimer = setTimeout(() => { if (source) { behind ??= Date.now(); disconnect(); } }, HIDDEN_MS);
      return;
    }
    if (!source) connect();
    paintNew();
    schedule();
  };
  document.addEventListener('visibilitychange', onVisible);

  // ---- 목록 | 통계 탭, CSV (B-62)
  let tab = 'list';
  let lastStats = null;   // 지금 보이는 통계의 by·distinct (CSV 가 같은 표를 받게)
  const statsOut = root.querySelector('[data-stats-out]');
  root.querySelectorAll('[data-tab] button').forEach((b) => b.addEventListener('click', () => {
    tab = b.dataset.v;
    root.querySelectorAll('[data-tab] button').forEach((x) => x.classList.toggle('on', x === b));
    root.querySelector('[data-list]').hidden = tab !== 'list';
    root.querySelector('[data-stats]').hidden = tab !== 'stats';
    root.querySelector('[data-sessions]').hidden = tab !== 'sessions';
    root.querySelector('[data-fields]').hidden = tab !== 'fields';
    if (tab === 'fields') renderFields();
    paintNew();
    if (due()) schedule();
  }));
  root.querySelector('[data-export]').addEventListener('click', (e) => {
    const stats = tab === 'stats' && lastStats;
    const pop = openPopover(e.currentTarget, html`<div class="pop-menu">
      ${stats ? html`<button type="button" class="pop-item" data-x="stats">통계 표 <span class="muted">CSV</span></button>` : ''}
      <button type="button" class="pop-item" data-x="csv">로그 목록 <span class="muted">CSV</span></button>
      <button type="button" class="pop-item" data-x="jsonfile">로그 목록 <span class="muted">JSON</span></button>
      <p class="muted pop-empty">현재 조건 기준 최대 1만 건. 내보낸 사유는 접속기록에 남습니다.</p></div>`, { align: 'end', label: '내보내기', width: 232 });
    pop?.querySelector('button').focus();
    pop?.addEventListener('click', (ev) => {
      const kind = ev.target.closest('[data-x]')?.dataset.x;
      if (!kind) return;
      closePopover();
      if (kind === 'stats') exportCsv('/api/stats/group', { ...state, ...lastStats }, { what: '통계 표' });
      else exportCsv('/api/events', { ...state, cols: cols.join(',') }, { what: '로그 목록(최대 1만 건)', format: kind });
    });
  });
  root.querySelector('[data-cols]').addEventListener('click', openCols);
  // 대시보드에 추가 (B-07 1단계): 목록·통계는 시간대별 막대, 필드 탭은 그 카드의 상위 값
  root.querySelector('[data-dash-add]')?.addEventListener('click', () =>
    openAddToDashboard({ query: bar?.query ?? state.query ?? '', extra: leftovers(), since: state.since, kind: tab === 'list' ? 'timeseries' : tab === 'fields' ? 'top' : 'timeseries' }));

  // ---- 열 고르기 (B-65 3단계)
  async function openCols() {
    const body = openDrawer({ title: '열 선택', subtitle: `최대 ${MAX_COLS}개. 선택한 열은 주소에 포함됩니다.` });
    let picked = [...cols];
    const known = await api.get('/api/fields').then((r) => r.items.map((f) => `f.${f.path}`)).catch(() => []);
    const draw = () => {
      body.innerHTML = html`
        <div class="field-grid" style="grid-template-columns:repeat(auto-fill,minmax(120px,1fr))">${COL_CHOICES.map(([k, l]) => html`
          <label><input type="checkbox" data-col="${k}" ${picked.includes(k) ? 'checked' : ''}> ${l}</label>`)}</div>
        <div class="section-title">원본 필드</div>
        <div class="toolbar" style="gap:6px;flex-wrap:wrap">
          <input class="input" data-raw list="col-raw-fields" placeholder="f.EventData.LogonType" style="flex:1;min-width:200px" aria-label="원본 필드 경로">
          <button class="btn sm" type="button" data-raw-add>추가</button></div>
        <datalist id="col-raw-fields">${known.slice(0, 300).map((p) => html`<option value="${p}"></option>`)}</datalist>
        ${picked.filter((c) => RAW_COL.test(c)).length ? html`<ul class="ref-list">${picked.filter((c) => RAW_COL.test(c)).map((c) => html`
          <li>${c} <button class="btn ghost sm" type="button" data-raw-remove="${c}">제거</button></li>`)}</ul>` : ''}
        <p class="muted" style="font-size:var(--fs-sm)">${picked.length}/${MAX_COLS}개 선택. 선택한 순서로 표시됩니다.</p>
        <div class="toolbar"><button class="btn primary" type="button" data-apply>적용</button><button class="btn ghost" type="button" data-clear>모두 제거</button></div>`;
      body.querySelectorAll('[data-col]').forEach((c) => c.addEventListener('change', () => {
        picked = c.checked ? [...picked, c.dataset.col] : picked.filter((x) => x !== c.dataset.col);
        draw();
      }));
      const addRaw = () => {
        let v = body.querySelector('[data-raw]').value.trim();
        if (v && !v.startsWith('f.')) v = `f.${v}`;
        if (!RAW_COL.test(v)) { toast('원본 필드는 f.<경로> 형식으로 입력하세요. 예: f.EventData.LogonType', { type: 'error' }); return; }
        if (!picked.includes(v)) picked = [...picked, v];
        draw();
      };
      body.querySelector('[data-raw-add]').addEventListener('click', addRaw);
      body.querySelector('[data-raw]').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addRaw(); } });
      body.querySelectorAll('[data-raw-remove]').forEach((b) => b.addEventListener('click', () => {
        picked = picked.filter((x) => x !== b.dataset.rawRemove);
        draw();
      }));
      body.querySelector('[data-clear]').addEventListener('click', () => { picked = []; draw(); });
      body.querySelector('[data-apply]').addEventListener('click', () => {
        if (picked.length > MAX_COLS) { toast(`열은 최대 ${MAX_COLS}개까지 선택할 수 있습니다.`, { type: 'error' }); return; }
        closeDrawer();
        setCols(picked);
      });
    };
    draw();
  }
  const fieldOf = (text) => {
    const v = text.trim();
    return STATS_FIELDS.find(([key, label]) => v === key || v === label)?.[0] ?? v;
  };
  async function runStats() {
    const by = [...root.querySelectorAll('[data-by]')].map((i) => fieldOf(i.value)).filter(Boolean);
    const distinct = fieldOf(root.querySelector('[data-distinct]').value);
    if (!by.length) { statsOut.innerHTML = html`<p class="muted">기준 필드를 하나 이상 입력하세요.</p>`; return; }
    statsOut.innerHTML = '<div class="skeleton" style="height:120px"></div>';
    let res;
    try {
      res = await api.get('/api/stats/group', { ...state, by: by.join(','), distinct, limit: 200 });
    } catch (err) {
      statsOut.innerHTML = errorBox(err);
      return;
    }
    lastStats = { by: by.join(','), distinct };
    const label = (f) => FIELD_LABEL[f] || f;
    statsOut.innerHTML = res.items.length ? html`
      <div class="table-wrap"><table class="table"><thead><tr>${res.by.map((f) => html`<th>${label(f)}</th>`)}<th class="r">건수</th>
        ${res.distinct.map((f) => html`<th class="r">서로 다른 ${label(f)}</th>`)}<th>처음</th><th>마지막</th></tr></thead>
        <tbody>${res.items.map((it, n) => html`<tr data-stats-row="${n}" title="해당 조건의 목록 보기" style="cursor:pointer">
          ${it.keys.map((k) => html`<td class="nowrap">${k ?? html`<span class="muted">(없음)</span>`}</td>`)}
          <td class="r num"><b>${fmtNum(it.n)}</b></td>${it.distinct.map((d) => html`<td class="r num">${fmtNum(d)}</td>`)}
          <td class="nowrap">${ts(it.first_ts)}</td><td class="nowrap">${ts(it.last_ts)}</td></tr>`)}</tbody></table></div>
      ${res.truncated ? html`<p class="muted" style="font-size:var(--fs-sm)">상위 ${fmtNum(res.limit)}개 조합만 표시합니다. 조건을 좁히거나 CSV(최대 1천 행)로 내보내세요.</p>` : ''}`
      : html`<p class="muted">조건에 맞는 로그가 없습니다.</p>`;
    statsOut.querySelectorAll('[data-stats-row]').forEach((tr) => tr.addEventListener('click', () => {
      // 그 조합으로 좁힌 목록: 값이 있는 칸만 조건으로 (빈 값을 고르는 문장은 아직 없다 — B-29)
      const it = res.items[Number(tr.dataset.statsRow)];
      let text = bar?.query ?? state.query ?? '';
      res.by.forEach((f, i) => {
        const v = it.keys[i];
        if (v == null || v === '') return;
        const term = f.startsWith('f.') ? { key: 'f', path: f.slice(2).split('.'), values: [v] }
          : { key: f, values: [INT_FIELDS.has(f) ? Number(v) : v] };
        text = addTerm(text, term);
      });
      root.querySelector('[data-tab] button[data-v="list"]').click();
      applySentence(text);
    }));
  }
  root.querySelector('[data-stats-run]').addEventListener('click', runStats);

  // ---- 필드 탭 (B-65): 필드마다 많은 값 — 불러온 로그 기준(바로), '전체 기준'은 서버가 지금 조건 전체로(/api/stats/top).
  // 값을 누르면 좁히기(+)·제외(−) — 실제 표기(대소문자·도메인)를 몰라 0건이 나오던 것을 줄인다
  const EVENT_KEY = { user: 'username', ip: 'src_ip' };
  const SHOW = { category: categoryLabel, level: (v) => levelLabel(Number(v)), source: sourceLabel };
  const fieldsOut = root.querySelector('[data-fields-out]');
  const full = {};   // 필드 → 서버 결과 (조건이 바뀌면 비운다)
  function topOfLoaded(field) {
    const counts = new Map();
    for (const ev of items) {
      const v = ev[EVENT_KEY[field] || field];
      if (v == null || v === '') continue;
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([value, n]) => ({ value, n }));
  }
  function renderFields() {
    root.querySelector('[data-fields-note]').textContent = `불러온 로그 ${fmtNum(items.length)}건 기준입니다. '전체 기준'을 누르면 조건에 맞는 모든 로그로 집계합니다.`;
    fieldsOut.innerHTML = html`${STATS_FIELDS.map(([field, label]) => {
      const rows = full[field] ?? topOfLoaded(field);
      const total = full[field] ? null : items.length;
      return html`<div class="field-card"><div class="field-card-head"><b>${label}</b>
          ${full[field] ? html`<span class="muted">전체 기준</span>` : html`<button type="button" class="btn ghost sm" data-full="${field}">전체 기준</button>`}
          ${can('dashboards.edit') ? html`<button type="button" class="btn ghost sm" data-dash-field="${field}" title="상위 값 위젯을 대시보드에 추가">${icon('chartAdd')}대시보드</button>` : ''}</div>
        ${rows.length ? html`<ul>${rows.map((r) => html`<li><span class="field-val" title="${r.value}">${SHOW[field] ? SHOW[field](r.value) : r.value}</span>
          <span class="num muted">${fmtNum(r.n)}${total ? ` · ${Math.round((r.n / total) * 100)}%` : ''}</span>
          <button type="button" class="btn ghost sm" data-narrow="${field}" data-v="${r.value}" aria-label="${r.value} 포함" title="조건에 추가">${icon('plus')}</button>
          <button type="button" class="btn ghost sm" data-exclude="${field}" data-v="${r.value}" aria-label="${r.value} 제외" title="제외 조건에 추가">${icon('minus')}</button></li>`)}</ul>`
          : html`<p class="muted" style="margin:6px 0 0">값 없음</p>`}</div>`;
    })}`;
    fieldsOut.querySelectorAll('[data-full]').forEach((b) => b.addEventListener('click', async () => {
      b.disabled = true;
      const my = token;   // 그 사이 조건이 바뀌면(막대 선택·새 검색) 늦게 온 결과를 새 조건의 '전체 기준'으로 보이지 않게
      try {
        const res = await api.get('/api/stats/top', { ...state, field: b.dataset.full, limit: 6 });
        if (my !== token || disposed) return;
        // 값이 없는 로그(syslog 의 이벤트 ID·채널 등)는 서버가 빈 값 한 줄로 센다 — +/− 가 event_id:0·channel:"" 이 되므로 뺀다
        full[b.dataset.full] = res.items.filter((i) => i.value != null && i.value !== '').slice(0, 5).map((i) => ({ value: i.value, n: i.n }));
        renderFields();
      } catch (err) {
        if (my !== token || disposed) return;
        b.disabled = false;
        b.replaceWith(Object.assign(document.createElement('span'), { className: 'tag-bad', textContent: err.message }));
      }
    }));
    fieldsOut.querySelectorAll('[data-dash-field]').forEach((b) => b.addEventListener('click', () =>
      openAddToDashboard({ query: bar?.query ?? state.query ?? '', extra: leftovers(), since: state.since, kind: 'top', field: b.dataset.dashField })));
    const apply = (field, value, neg) => {
      if (value === '') return;
      const term = { key: field, values: [INT_FIELDS.has(field) ? Number(value) : value], ...(neg ? { neg: true } : {}) };
      const text = addTerm(bar?.query ?? state.query ?? '', term);
      root.querySelector('[data-tab] button[data-v="list"]').click();
      applySentence(text);
    };
    fieldsOut.querySelectorAll('[data-narrow]').forEach((b) => b.addEventListener('click', () => apply(b.dataset.narrow, b.dataset.v, false)));
    fieldsOut.querySelectorAll('[data-exclude]').forEach((b) => b.addEventListener('click', () => apply(b.dataset.exclude, b.dataset.v, true)));
  }

  // ---- 세션 탭 (B-63)
  const sessOut = root.querySelector('[data-sess-out]');
  async function runSessions() {
    sessOut.innerHTML = '<div class="skeleton" style="height:120px"></div>';
    let res;
    try {
      res = await api.get('/api/stats/sessions', { ...state, max_hours: root.querySelector('[data-sess-hours]').value, limit: 200 });
    } catch (err) {
      sessOut.innerHTML = errorBox(err);
      return;
    }
    const kind = (t) => (t == null ? '–' : LOGON_TYPES[t] ? `${LOGON_TYPES[t]} (${t})` : String(t));
    sessOut.innerHTML = res.items.length ? html`
      <div class="table-wrap"><table class="table"><thead><tr><th>로그온</th><th>PC</th><th>사용자</th><th>방식</th><th>출발지 IP</th>
        <th>로그오프</th><th class="r">지속 시간</th></tr></thead>
        <tbody>${res.items.map((s, n) => html`<tr data-sess-row="${n}" title="로그온 로그 상세" style="cursor:pointer">
          <td class="nowrap">${ts(s.ts)}</td><td class="nowrap">${s.host}</td><td class="nowrap">${s.username ?? '–'}</td>
          <td class="nowrap">${kind(s.logon_type)}</td><td class="nowrap mono">${s.src_ip ?? '–'}</td>
          <td class="nowrap">${s.end_ts ? html`${ts(s.end_ts)} <span class="muted">${s.end_event === 4647 ? '사용자가 로그오프' : ''}</span>`
            : html`<span class="muted">로그오프 기록 없음</span>`}</td>
          <td class="r num">${s.duration_sec == null ? '–' : fmtDuration(s.duration_sec)}</td></tr>`)}</tbody></table></div>
      ${res.truncated ? html`<p class="muted" style="font-size:var(--fs-sm)">최근 로그온 ${fmtNum(res.limit)}건만 표시합니다. 기간이나 조건을 좁히세요.</p>` : ''}`
      : html`<p class="muted">조건에 맞는 로그온(4624)이 없습니다.</p>`;
    sessOut.querySelectorAll('[data-sess-row]').forEach((tr) => tr.addEventListener('click', () => openEvent(res.items[Number(tr.dataset.sessRow)].id)));
  }
  root.querySelector('[data-sess-run]').addEventListener('click', runSessions);

  /** 문장을 바꿔 바로 검색 (사이드바·지표·상세 패널·통계 행이 모두 이 길로). 막대가 아직 없으면 state 로 바로 */
  function applySentence(text) {
    if (bar?.broken) { toast('검색 문장의 오류를 수정하세요.', { type: 'error' }); return; }   // 고치던 글을 덮지 않는다
    if (bar) { bar.applySentence(text); return; }
    state = { ...state, query: text };
    replaceParams('events', urlParams());
    load();
    searchChanged();
  }

  filterBar(root.querySelector('[data-filter]'), state, {
    rangeEl: root.querySelector('[data-range]'),
    chartEl: histEl,
    onChange: (next) => { if (disposed) return; state = next; replaceParams('events', urlParams()); load(); searchChanged(); },
    loadedAt: () => loadedAt,
    linkParams: () => ({ cols: cols.join(',') }),
  }).then((b) => {
    if (disposed) { b.destroy(); return; }
    bar = b;
    b.setState(state);   // 막대가 생기기 전에 막대 그래프로 구간을 골랐을 수 있다
    if (summary) paintSummary();
  });
  setSearchContext({ query: sentence, apply: applySentence, broken: () => Boolean(bar?.broken) });
  servers = serverBar(root.querySelector('[data-servers]'));
  load();
  document.body.classList.add('ws-open');
  return () => {
    disposed = true;
    token++;
    disconnect();
    closePopover();
    nav.destroy();
    bar?.destroy();
    hist.destroy();
    servers.destroy();
    setSearchContext(null);
    document.body.classList.remove('ws-open');
    clearInterval(beat);
    clearTimeout(hideTimer);
    document.removeEventListener('visibilitychange', onVisible);
    window.removeEventListener('scroll', onScroll);
    window.removeEventListener('popstate', updateBack);
  };
}
