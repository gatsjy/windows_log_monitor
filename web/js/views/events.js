// 로그 작업 화면(첫 화면): 검색 문장·기간·내보내기 → PC 탭 → 수준별 건수와 시간대별 막대 → 보기 탭·빠른 조건 → 결과 표 | 통계 | 세션 | 필드.
// 위쪽을 네 줄로 접어 1440×900 에 로그가 스물여덟 줄 들어온다. 실시간 상태·일시정지와 건수는 헤더에 있다 (pagebar.js).
// 실시간: SSE(/api/live)는 '조건에 맞는 새 로그가 왔다'는 신호로만 쓰고, 행은 목록 API(follow=<초>)에서 받아 번호로 이어 붙인다 —
// SSE 의 로그에는 번호가 없어 앞뒤 로그·코드 풀이를 볼 수 없고, 목록과 겹치는지도 알 수 없다. 읽는 중(행을 고름·아래로 내림)이면 알림만.
// 옛 링크(host=…&q=a|b)로 들어오면 문장으로 접어 주소를 바꾼다 (filterState). 같은 주소 = 같은 조건.
import * as api from '../api.js';
import { can } from '../auth.js';
import { openAddToDashboard } from '../dashadd.js';
import { closeDrawer, openDrawer, openEvent } from '../drawer.js';
import { emptyRow, eventHead, eventRow, rateMeter, rowNavigator } from '../eventtable.js';
import { filterBar, filterState, levelsOf } from '../filterbar.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { categoryLabel, levelLabel, sourceLabel } from '../levels.js';
import { mergePage } from '../livemerge.js';
import { MAX_COLS, RAW_COL, columnChoices, columnLabel, columnState, isWholeView, kindOf, quickOf, toggleQuick, valueNote, viewOf } from '../logviews.js';
import { alignSeries, logHistogram } from '../loghist.js';
import { setLive, setPage } from '../pagebar.js';
import { closePopover, openPopover } from '../popover.js';
import { addTerm, dropKey, formatQuery, formatTerm, includedValues, parseTerms, setLevels } from '../querylang.js';
import { searchChanged, setSearchContext } from '../searchctx.js';
import { serverBar } from '../serverbar.js';
import { TIME_RANGES, errorBox, fmtDuration, fmtNum, html, pastRanges, popRange, pushParams, qs, replaceParams, store, toast, tzOffset, ts, wheelX } from '../util.js';

// 로그온 세션 (B-63): LogonType → 방식
const LOGON_TYPES = { 2: '대화형', 3: '네트워크', 4: '배치', 5: '서비스', 7: '잠금 해제', 8: '네트워크(평문)', 9: '새 자격 증명', 10: '원격 데스크톱', 11: '캐시된 자격 증명' };

// 통계 탭 (B-62): 묶을 칸. 원본 필드는 f.<경로> 를 직접 적는다(예: f.EventData.LogonType)
const STATS_FIELDS = [['user', '사용자'], ['host', 'PC'], ['ip', 'IP'], ['event_id', '이벤트 ID'], ['category', '분류'],
  ['source', '소스'], ['channel', '채널'], ['provider', '공급자'], ['level', '수준']];
const FIELD_LABEL = Object.fromEntries(STATS_FIELDS);
// 통계 탭을 열면 바로 누를 수 있는 것: [이름, 묶을 필드들, 서로 다른 값 수]
const STATS_QUICK = [['사용자별 접속 IP 수', ['user'], 'ip'], ['IP별 사용자 수', ['ip'], 'user'], ['PC별 이벤트 ID', ['host', 'event_id']], ['공급자별 수준', ['provider', 'level']]];
const NUMERIC = /(^|[._])(time_taken|duration|bytes|size|count|elapsed)$/i;   // 크기를 견주는 수 — 열을 오른쪽에 맞춘다
const INT_FIELDS = new Set(['event_id', 'level']);
const MONO_FIELDS = new Set(['user', 'account', 'ip', 'event_id']);
// 목록에 더 볼 열 (B-65 3단계, URL cols=): 기본 열(수준·시각·PC·채널·이벤트 ID·공급자·메시지)에 없는 것과 원본 필드 f.<경로>.
// IIS·SQL Server 보기는 고르지 않아도 맞는 열이 붙는다 (logviews.js columnState)
const colValue = (c, v) => (v == null ? null : c === 'category' ? categoryLabel(v) : c === 'source' ? sourceLabel(v) : v);

const PAGE = 100;
const BUCKETS = 120;            // 시간대별 막대의 수 (서버가 칸 단위를 고른다)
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

export async function mount(root, params) {
  const initial = filterState({ since: '24h', ...params }, { showTime: true });
  let state = initial.state;
  const columns = columnState(params.cols, state.query);
  let view = viewOf(state.query);   // 서버 로그 보기(IIS · SQL Server). 문장에서 읽는다 — 아니면 null
  let cols = columns.list(state.query);
  const urlParams = () => ({ ...state, cols: columns.param(state.query) });   // 열은 검색 조건이 아니라 state 밖에 — 주소에만 (보기의 기본 열은 적지 않는다)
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
  let kept = null;       // 다시 불러오기 전에 골랐던 로그 (rowNavigator 의 열쇠)

  root.innerHTML = html`<div class="ws">
    <h1 class="ws-title">이벤트 검색</h1>
    <div data-filter></div>
    <section class="ws-pane" data-list>
      <button class="new-pill" type="button" data-new hidden></button>
      <div class="ws-scroll" data-scroll tabindex="-1"><table class="table ev-table"><thead data-head></thead><tbody data-rows></tbody></table>
        <div class="ws-foot" data-foot></div></div>
    </section>
    <section class="ws-pane ws-scroll ws-sheet" data-stats hidden>
      <div class="toolbar">
        <span class="muted">묶을 필드</span>${[0, 1, 2].map((i) => html`<input class="input" list="stats-fields" data-by="${i}" placeholder="${i ? '추가 (선택)' : '예: 사용자'}" aria-label="묶을 필드 ${i + 1}">`)}
        <span class="muted">서로 다른 값 수</span><input class="input" list="stats-fields" data-distinct placeholder="선택" aria-label="서로 다른 값 수를 셀 필드">
        <button class="btn primary" type="button" data-stats-run>집계</button>
      </div>
      <datalist id="stats-fields">${STATS_FIELDS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</datalist>
      <div class="toolbar stats-quick" role="group" aria-label="자주 쓰는 집계">${STATS_QUICK.map(([label], i) => html`<button type="button" class="btn sm" data-stats-quick="${i}">${label}</button>`)}</div>
      <div class="ws-out" data-stats-out><p class="muted">필드 값의 조합마다 건수와 처음·마지막 시각을 집계합니다. 지금 검색 조건이 그대로 적용됩니다.</p></div>
    </section>
    <section class="ws-pane ws-scroll ws-sheet" data-fields hidden>
      <p class="muted" data-fields-note></p>
      <div class="field-grid" data-fields-out></div>
    </section>
    <section class="ws-pane ws-scroll ws-sheet" data-sessions hidden>
      <div class="toolbar">
        <label class="field-inline">로그오프 조회 범위 <select class="select" data-sess-hours>
          <option value="24">1일</option><option value="72">3일</option><option value="168">7일</option></select></label>
        <button class="btn primary" type="button" data-sess-run>조회</button></div>
      <div class="ws-out" data-sess-out><p class="muted">Windows 로그온(4624)과 로그오프(4634·4647)를 로그온 ID로 연결합니다. 검색 문장에 다른 이벤트 ID 조건이 있으면 결과가 없습니다.</p></div>
    </section></div>`;

  // 조건 막대(filterbar.js)의 줄에 끼우는 이 화면의 도구
  const piece = (className, content) => Object.assign(document.createElement('div'), { className, innerHTML: content });
  const toolsEl = piece('fb-actions', html`<button class="btn ghost sm" type="button" data-export aria-haspopup="dialog" aria-expanded="false" title="내려받기">${icon('download', 18)}<span class="lbl">내려받기</span></button>`);
  const hostsEl = piece('srv-bar', '');
  const leadEl = piece('fb-views', html`${[['list', '목록'], ['stats', '통계'], ['sessions', '세션'], ['fields', '필드']].map(([v, label]) => html`<button type="button" data-v="${v}" aria-pressed="${v === 'list'}">${label}</button>`)}`);
  leadEl.setAttribute('role', 'group');
  leadEl.setAttribute('aria-label', '보기');
  // 서버 로그 보기의 빠른 조건: '자주 찾는 이벤트 ID' 자리에 대신 선다 (logs.css) — 줄이 늘지 않아 표가 밀리지 않는다
  const quickEl = piece('fb-ids fb-quick', '');
  quickEl.hidden = true;
  quickEl.setAttribute('role', 'group');
  wheelX(quickEl);
  const barEls = document.createDocumentFragment();
  barEls.append(leadEl, quickEl);
  const tailEl = piece('fb-actions', html`<a class="btn ghost sm" data-dash hidden>${icon('dashboard', 18)}<span class="lbl">대시보드</span></a>
    <button class="btn ghost sm" type="button" data-cols title="표시할 열 선택">${icon('columns', 18)}<span class="lbl">열</span></button>
    ${can('dashboards.edit') ? html`<button class="btn ghost sm icon" type="button" data-dash-add title="대시보드에 추가" aria-label="대시보드에 추가">${icon('chartAdd', 18)}</button>` : ''}`);

  const rowsEl = root.querySelector('[data-rows]');
  const footEl = root.querySelector('[data-foot]');
  const scrollEl = root.querySelector('[data-scroll]');
  const nav = rowNavigator(rowsEl, { lookup: (k) => byId.get(k), more: () => { if (cursor && !loadingMore) loadMore(); } });
  const headEl = root.querySelector('[data-head]');
  const colLabel = (c) => columnLabel(c, view);
  const extraOf = (ev) => cols.map((c, j) => ({ label: colLabel(c), value: colValue(c, ev.cols?.[j] ?? null), note: valueNote(c, ev.cols?.[j]), numeric: NUMERIC.test(c) }));
  const rowHtml = (ev, opt = {}) => eventRow(ev, ev.id, { ...opt, extra: extraOf(ev) });
  let headFor = null;
  function renderHead() {
    const same = JSON.stringify([view?.id, cols]);
    if (headFor === same) return;   // 열이 그대로면 갈아 끼우지 않는다 (누르던 '열 제거'가 사라지지 않게)
    headFor = same;
    headEl.innerHTML = eventHead(cols.map((c) => ({ numeric: NUMERIC.test(c), head: html`${colLabel(c)}<button type="button" class="btn ghost sm x" data-col-remove="${c}"
      aria-label="${colLabel(c)} 열 제거" title="열 제거">${icon('close')}</button>` })));
  }
  headEl.addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-col-remove]');
    if (b) setCols(cols.filter((c) => c !== b.dataset.colRemove));
  });
  /** next: 고른 열, null = 기본 열로 */
  function setCols(next) {
    if (next) columns.choose(state.query, next); else columns.reset(state.query);
    syncView();
    replaceParams('events', urlParams());
    load();
  }

  /** 서버 로그 보기에 로그가 하나도 없을 때: 옛 에이전트는 상태도 알리지 않아 수집 PC 화면에 줄이 없다 — 무엇을 할지 여기서 말한다 */
  const noLogs = () => html`이 기간에 받은 ${view.name} 로그가 없습니다.<br>
    ${view.id === 'iis' ? '웹 서버' : 'DB 서버'}의 에이전트를 ${can('agents.deploy') ? html`<a href="#/agents/install">새 설치 묶음</a>` : '새 설치 묶음'}으로 다시 설치하면 수집합니다.
    이미 설치했으면 <a href="#/agents">수집 PC</a> 화면에서 상태를 확인하세요.`;

  /** 결과가 없을 때: 무엇 때문에 비었는지 조건을 하나씩 빼 보거나 기간을 넓힌다 */
  function noResult() {
    if (isWholeView(state.query, state.since, state.until)) return noLogs();
    const terms = parseTerms(state.query ?? '');
    const span = (v) => { const [, n, u] = /^(\d+)([mhdw])$/.exec(v ?? '') ?? []; return n ? n * { m: 1, h: 60, d: 1440, w: 10080 }[u] : Infinity; };
    const wider = state.until ? null : TIME_RANGES.find(([k]) => span(k) > span(state.since || '24h'));   // 목록에 없는 기간(3d)에서도 더 긴 것으로
    return html`조건에 맞는 로그가 없습니다.
      <div class="ev-try">${terms.map((t, i) => html`<button type="button" class="btn sm" data-drop="${i}" title="이 조건을 빼고 검색"><code>${formatTerm(t)}</code>${icon('close')}</button>`)}${
        wider ? html`<button type="button" class="btn sm" data-wider="${wider[0]}">${wider[1]}까지 넓히기</button>` : ''}</div>`;
  }
  rowsEl.addEventListener('click', (e) => {
    const b = e.target.closest('[data-drop], [data-wider]');
    if (!b) return;
    if (b.dataset.drop) { applySentence(formatQuery(parseTerms(state.query ?? '').filter((_, i) => i !== Number(b.dataset.drop)))); bar?.focus(); return; }
    state = { ...state, since: b.dataset.wider };
    replaceParams('events', urlParams());
    showRange();
    bar?.focus();   // 누른 단추가 사라진다
  });

  /** 문장이 바뀌면 보기·열·빠른 조건을 맞춘다. 불러오기 전에 부른다 — 열이 정해진 뒤 한 번만 묻게 */
  function syncView() {
    const before = quickEl.dataset.view ?? '';
    view = viewOf(state.query);
    cols = columns.list(state.query);
    const quick = quickOf(state.query);
    renderHead();
    // IIS 접속 로그의 공급자는 늘 'IIS' 다. Windows 이벤트만 볼 때는 어느 서비스인지 알려 준다
    headEl.closest('table').classList.toggle('no-src', view?.id === 'iis' && kindOf(state.query)?.id !== 'service');
    // 보기가 같으면 단추는 그대로 두고 눌린 표시만 바꾼다 — 누르는 순간 입력 칸이 문장을 확정해 다시 그리면 첫 클릭이 사라진다
    if (before !== (view?.id ?? '')) {
      quickEl.dataset.view = view?.id ?? '';
      quickEl.hidden = !view;
      quickEl.scrollLeft = 0;
      quickEl.setAttribute('aria-label', view ? `${view.name} 로그 빠른 조건` : '');
      quickEl.innerHTML = html`${view?.quick.map((q) => html`<button type="button" class="fb-q" data-quick="${q.id}" title="${q.title}">${q.code ? html`<span class="mono">${q.code}</span>` : ''}${q.label}</button>`)}`;
      const dash = tailEl.querySelector('[data-dash]');
      dash.hidden = !view;
      if (view) { dash.href = view.dashboard; dash.title = `${view.name} 대시보드 열기`; }
    }
    quickEl.querySelectorAll('[data-quick]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.quick === quick?.id)));
  }
  syncView();
  quickEl.addEventListener('click', (e) => {
    const id = e.target.closest('[data-quick]')?.dataset.quick;
    if (!id) return;
    let next;
    try { next = toggleQuick(sentence(), id); } catch (err) { toast(err.message, { type: 'error' }); return; }   // PC 를 많이 골라 문장이 500자를 넘을 때
    if (next !== sentence()) applySentence(next);
  });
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
  const count = (n) => setPage({ count: n == null ? '' : `${fmtNum(n)}건` });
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
  let summary = null;     // { all: {수준: 값들}, sec: {수준: 값들}, shown: 화면에 걸린 조건의 건수 }
  let summaryAt = 0;
  const sentence = () => bar?.query ?? state.query ?? '';
  const sum = (values) => values.reduce((a, b) => a + b, 0);
  const bySeries = (r) => Object.fromEntries(r.series.map((s) => [s.key, s.values]));

  /** 수준별 건수(수준 조건을 뺀 문장 — 하나를 눌러도 나머지 수가 그대로 보인다)·보안 로그·분포(지금 문장). 수준 조건이 없으면 앞뒤가 같은 결과라 한 번만 묻는다 */
  async function loadSummary() {
    const my = token;
    const asked = state;
    const q = asked.query ?? '';
    const base = setLevels(q, []);
    const levelled = base !== q && parseTerms(q).some((x) => x.key === 'level');
    const ask = (query, more) => api.get('/api/stats/timeseries', { ...asked, query, ...more, group: 'level', buckets: BUCKETS, tz_offset: tzOffset() });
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
          { ...data.asked, ...(level ? { level } : {}), group: 'host', buckets: BUCKETS, tz_offset: tzOffset() }), data.buckets)]));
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
    bar?.setLevelCounts(summary && { ...Object.fromEntries([1, 2, 3, 4, 5].map((lv) => [lv, sum(summary.all[lv] ?? [])])),
      audit: summary.sec && sum(summary.sec[3] ?? []) });   // null = 보안 로그만 세지 못함
  }

  // 결과를 못 얻었을 때 이전 검색의 건수·막대가 새 조건의 결과처럼 남지 않게 비운다
  function clearResults(message = '결과를 불러오지 못했습니다.') {
    if (!root.querySelector('[data-list]')) return;   // 세션이 끝나 로그인 화면이 화면을 갈아 끼운 뒤 끝난 요청 (콘솔 오류로 발견)
    summary = null;
    count(null);
    bar?.setLevelCounts(null);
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
    kept = nav.selected ?? kept;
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
    footEl.innerHTML = '<div class="skeleton"></div>';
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
      rowsEl.innerHTML = items.length ? html`${items.map((ev) => rowHtml(ev))}` : emptyRow(noResult(), cols.length);
      nav.restore(kept);
      kept = null;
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
  let connected = false;   // 한 번이라도 이어졌다 — 조건을 바꿀 때마다 '연결 중'이 깜박이지 않게
  const rate = rateMeter();

  /** 헤더의 연결 상태 (pagebar.js). 건/분은 이 조건에 맞아 들어온 로그 */
  function paintLive() {
    if (disposed) return;
    const fixed = Boolean(state.until);   // 끝이 정해진 구간에는 새 로그가 들어오지 않는다
    const on = liveOn && !fixed;
    setLive({
      kind: !on ? 'off' : liveKind === 'ok' ? 'on' : liveKind === 'error' ? 'bad' : 'off',
      label: fixed ? '구간 고정' : !on ? '일시정지' : liveKind === 'error' ? '재연결 중' : connected ? '실시간' : '연결 중',
      rate: on && connected ? rate.text() : '',
      hint: fixed ? '종료 시각이 지정된 구간은 실시간으로 갱신되지 않습니다.' : '',
      paused: !liveOn, disabled: fixed, toggle: toggleLive,
    });
  }
  paintLive();   // 첫 조회가 실패해도(틀린 문장의 링크) 헤더에 상태가 보이게
  function setWaiting(n) {
    waiting = n;
    paintNew();
  }
  // 낮거나 좁은 화면에서는 표가 아니라 창이 스크롤된다 (logs.css .ws-scroll) — 표의 위쪽 끝이 화면 밖인지도 본다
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
      connected = true;
      rate.start();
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
      rate.add(batch.length);
      if (summary) {
        summary.shown += batch.length;
        for (const ev of batch) {
          for (const map of ev.channel === 'Security' && summary.sec ? [summary.all, summary.sec] : [summary.all]) {
            const values = map[ev.level] ??= [0];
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
  const rateTimer = setInterval(paintLive, 5000);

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

  function toggleLive() {
    liveOn = !liveOn;
    store.set(LIVE_KEY, liveOn);
    if (liveOn) { connect(); showNew(); return; }
    behind ??= Date.now();
    disconnect();
    paintLive();
    paintNew();
  }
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
  const tabBtns = [...leadEl.children];
  const showList = () => tabBtns[0].click();
  tabBtns.forEach((b) => b.addEventListener('click', () => {
    tab = b.dataset.v;
    tabBtns.forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    root.querySelector('[data-list]').hidden = tab !== 'list';
    root.querySelector('[data-stats]').hidden = tab !== 'stats';
    root.querySelector('[data-sessions]').hidden = tab !== 'sessions';
    root.querySelector('[data-fields]').hidden = tab !== 'fields';
    if (tab === 'fields') renderFields();
    paintNew();
    if (due()) schedule();
  }));
  toolsEl.querySelector('[data-export]').addEventListener('click', (e) => {
    const stats = tab === 'stats' && lastStats;
    const pop = openPopover(e.currentTarget, html`<div class="pop-menu">
      ${stats ? html`<button type="button" class="pop-item" data-x="stats">통계 표 <span class="muted">CSV</span></button>` : ''}
      <button type="button" class="pop-item" data-x="csv">로그 목록 <span class="muted">CSV</span></button>
      <button type="button" class="pop-item" data-x="jsonfile">로그 목록 <span class="muted">JSON</span></button>
      <p class="muted pop-empty">현재 조건 기준 최대 1만 건. 내려받은 사유는 접속기록에 남습니다.</p></div>`, { align: 'end', label: '내려받기', width: 232 });
    pop?.querySelector('button').focus();
    pop?.addEventListener('click', (ev) => {
      const kind = ev.target.closest('[data-x]')?.dataset.x;
      if (!kind) return;
      closePopover();
      if (kind === 'stats') exportCsv('/api/stats/group', { ...state, ...lastStats }, { what: '통계 표' });
      // 사용자·IP 는 파일에 늘 있다 — 저절로 붙은 열 때문에 같은 칸이 두 번 들어가지 않게 (직접 고른 열은 그대로)
      else exportCsv('/api/events', { ...state, cols: (columns.isDefault(state.query) ? cols.filter((c) => RAW_COL.test(c)) : cols).join(',') }, { what: '로그 목록(최대 1만 건)', format: kind });
    });
  });
  tailEl.querySelector('[data-cols]').addEventListener('click', openCols);
  // 대시보드에 추가 (B-07 1단계): 목록·통계는 시간대별 막대, 필드 탭은 그 카드의 상위 값
  tailEl.querySelector('[data-dash-add]')?.addEventListener('click', () =>
    openAddToDashboard({ query: bar?.query ?? state.query ?? '', extra: leftovers(), since: state.since, kind: tab === 'list' ? 'timeseries' : tab === 'fields' ? 'top' : 'timeseries' }));

  // ---- 열 고르기 (B-65 3단계)
  async function openCols() {
    const body = openDrawer({ title: '열 선택', subtitle: '선택한 열은 주소에 포함됩니다.' });
    let picked = [...cols];
    const choices = columnChoices(view);
    const listed = (c) => choices.some(([k]) => k === c);
    const known = await api.get('/api/fields').then((r) => r.items.map((f) => `f.${f.path}`)).catch(() => []);
    const draw = () => {
      body.innerHTML = html`
        <div class="col-choices">${choices.map(([k, l]) => html`
          <label><input type="checkbox" data-col="${k}" ${picked.includes(k) ? 'checked' : ''}> ${l}</label>`)}</div>
        <div class="section-title">원본 필드</div>
        <div class="toolbar">
          <input class="input grow mono" data-raw list="col-raw-fields" placeholder="f.EventData.LogonType" aria-label="원본 필드 경로">
          <button class="btn" type="button" data-raw-add>추가</button></div>
        <datalist id="col-raw-fields">${known.slice(0, 300).map((p) => html`<option value="${p}"></option>`)}</datalist>
        ${picked.some((c) => !listed(c)) ? html`<ul class="col-raw">${picked.filter((c) => !listed(c)).map((c) => html`
          <li><span class="mono">${c}</span><button class="btn ghost sm" type="button" data-raw-remove="${c}">제거</button></li>`)}</ul>` : ''}
        <p class="muted small">${picked.length}/${MAX_COLS}개 선택. 선택한 순서로 표시됩니다.</p>
        <div class="toolbar"><button class="btn primary" type="button" data-apply>적용</button><button class="btn ghost" type="button" data-clear>모두 제거</button>
          ${view ? html`<button class="btn ghost" type="button" data-default>기본 열로</button>` : ''}</div>`;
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
      body.querySelector('[data-default]')?.addEventListener('click', () => { closeDrawer(); setCols(null); });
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
    statsOut.innerHTML = '<div class="skeleton"></div>';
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
        <tbody>${res.items.map((it, n) => html`<tr data-stats-row="${n}" class="clickable" title="해당 조건의 목록 보기">
          ${it.keys.map((k, i) => html`<td class="nowrap${MONO_FIELDS.has(res.by[i]) || res.by[i].startsWith('f.') ? ' mono' : ''}">${k ?? html`<span class="muted">(없음)</span>`}</td>`)}
          <td class="r num"><b>${fmtNum(it.n)}</b></td>${it.distinct.map((d) => html`<td class="r num">${fmtNum(d)}</td>`)}
          <td class="nowrap">${ts(it.first_ts)}</td><td class="nowrap">${ts(it.last_ts)}</td></tr>`)}</tbody></table></div>
      ${res.truncated ? html`<p class="muted small">상위 ${fmtNum(res.limit)}개 조합만 표시합니다. 조건을 좁히거나 CSV(최대 1천 행)로 내려받으세요.</p>` : ''}`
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
      showList();
      applySentence(text);
    }));
  }
  root.querySelector('[data-stats-run]').addEventListener('click', runStats);
  root.querySelectorAll('[data-stats-quick]').forEach((b) => b.addEventListener('click', () => {
    const [, by, distinct] = STATS_QUICK[Number(b.dataset.statsQuick)];
    const labelOf = (f) => STATS_FIELDS.find(([v]) => v === f)?.[1] ?? f ?? '';
    root.querySelectorAll('[data-by]').forEach((input, i) => { input.value = labelOf(by[i]); });
    root.querySelector('[data-distinct]').value = labelOf(distinct);
    runStats();
  }));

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
    root.querySelector('[data-fields-note]').textContent = `불러온 로그 ${fmtNum(items.length)}건에서 센 값입니다. '전체 기준'은 조건에 맞는 모든 로그를 집계합니다.`;
    fieldsOut.innerHTML = html`${STATS_FIELDS.map(([field, label]) => {
      const rows = full[field] ?? topOfLoaded(field);
      const total = full[field] ? summary?.shown : items.length;
      return html`<div class="field-card"><div class="field-card-head"><b>${label}</b>
          ${full[field] ? html`<span class="muted small">전체 기준</span>` : html`<button type="button" class="btn ghost sm" data-full="${field}">전체 기준</button>`}
          ${can('dashboards.edit') ? html`<button type="button" class="btn ghost sm" data-dash-field="${field}" title="상위 값 위젯을 대시보드에 추가" aria-label="${label} 상위 값을 대시보드에 추가">${icon('chartAdd')}</button>` : ''}</div>
        ${rows.length ? html`<ul>${rows.map((r) => html`<li><span class="field-share" style="--share:${Math.min(1, r.n / (total || rows[0].n)).toFixed(3)}"></span><span class="field-val${MONO_FIELDS.has(field) ? ' mono' : ''}" title="${r.value}">${SHOW[field] ? SHOW[field](r.value) : r.value}</span>
          <span class="num">${fmtNum(r.n)}${total ? html`<span class="muted">${Math.round((r.n / total) * 100)}%</span>` : ''}</span>
          <span class="field-act"><button type="button" class="btn ghost icon" data-narrow="${field}" data-v="${r.value}" aria-label="${r.value} 포함" title="포함">${icon('plus')}</button>
          <button type="button" class="btn ghost icon" data-exclude="${field}" data-v="${r.value}" aria-label="${r.value} 제외" title="제외">${icon('minus')}</button></span></li>`)}</ul>`
          : html`<p class="muted small">값 없음</p>`}</div>`;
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
      showList();
      applySentence(text);
    };
    fieldsOut.querySelectorAll('[data-narrow]').forEach((b) => b.addEventListener('click', () => apply(b.dataset.narrow, b.dataset.v, false)));
    fieldsOut.querySelectorAll('[data-exclude]').forEach((b) => b.addEventListener('click', () => apply(b.dataset.exclude, b.dataset.v, true)));
  }

  // ---- 세션 탭 (B-63)
  const sessOut = root.querySelector('[data-sess-out]');
  async function runSessions() {
    sessOut.innerHTML = '<div class="skeleton"></div>';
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
        <tbody>${res.items.map((s, n) => html`<tr data-sess-row="${n}" class="clickable" tabindex="0" title="로그온 로그 상세">
          <td class="nowrap">${ts(s.ts)}</td><td class="nowrap">${s.host}</td><td class="nowrap mono">${s.username ?? '–'}</td>
          <td class="nowrap">${kind(s.logon_type)}</td><td class="nowrap mono">${s.src_ip ?? '–'}</td>
          <td class="nowrap">${s.end_ts ? html`${ts(s.end_ts)} <span class="muted">${s.end_event === 4647 ? '사용자가 로그오프' : ''}</span>`
            : html`<span class="muted">로그오프 기록 없음</span>`}</td>
          <td class="r num">${s.duration_sec == null ? '–' : fmtDuration(s.duration_sec)}</td></tr>`)}</tbody></table></div>
      ${res.truncated ? html`<p class="muted small">최근 로그온 ${fmtNum(res.limit)}건만 표시합니다. 기간이나 조건을 좁히세요.</p>` : ''}`
      : html`<p class="muted">조건에 맞는 로그온(4624)이 없습니다.</p>`;
    sessOut.querySelectorAll('[data-sess-row]').forEach((tr) => tr.addEventListener('click', () => openEvent(res.items[Number(tr.dataset.sessRow)].id)));
  }
  root.querySelector('[data-sess-run]').addEventListener('click', runSessions);

  /** 문장을 바꿔 바로 검색 (사이드바·건수·상세 패널·통계 행이 모두 이 길로). 막대가 아직 없으면 state 로 바로 */
  function applySentence(text) {
    if (bar?.broken) { toast('검색 문장의 오류를 수정하세요.', { type: 'error' }); return; }   // 고치던 글을 덮지 않는다
    if (bar) { bar.applySentence(text); return; }
    state = { ...state, query: text };
    syncView();
    replaceParams('events', urlParams());
    load();
    searchChanged();
  }

  filterBar(root.querySelector('[data-filter]'), state, {
    slots: { tools: toolsEl, hosts: hostsEl, chart: histEl, lead: barEls, tail: tailEl },
    onChange: (next) => { if (disposed) return; state = next; syncView(); replaceParams('events', urlParams()); load(); searchChanged(); },
    loadedAt: () => loadedAt,
    linkParams: () => ({ cols: columns.param(state.query) }),
  }).then((b) => {
    if (disposed) { b.destroy(); return; }
    bar = b;
    b.setState(state);   // 막대가 생기기 전에 막대 그래프로 구간을 골랐을 수 있다
    if (summary) paintSummary();
  });
  setSearchContext({ query: sentence, apply: applySentence, broken: () => Boolean(bar?.broken) });
  servers = serverBar(hostsEl);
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
    clearInterval(rateTimer);
    clearTimeout(hideTimer);
    document.removeEventListener('visibilitychange', onVisible);
    window.removeEventListener('scroll', onScroll);
    window.removeEventListener('popstate', updateBack);
  };
}
