// 실시간 로그: 서버가 받는 즉시 SSE(/api/live)로 밀어주는 이벤트를 위에서부터 쌓는다.
// 위의 그래프는 최근 10분의 흐름이다 — 서버에 묻지 않고 받은 로그로 그린다. 눈에 띄는 때를 누르면 그 구간의 이벤트 검색으로 간다.
// 연결 상태·일시정지·분당 수신량은 헤더에 있다 (pagebar.js). 조건(검색 문장)은 서버가 거른다(filters.matches). 조건을 바꾸면 이미 보이는 행도 같은 규칙(querylang.compileQuery)으로 다시 거른다.
import * as api from '../api.js';
import { EVENT_HEAD, eventRow, rateMeter, rowNavigator } from '../eventtable.js';
import { filterBar, filterState, levelsOf } from '../filterbar.js';
import { icon } from '../icons.js';
import { setLive, setPage } from '../pagebar.js';
import { logHistogram } from '../loghist.js';
import { compileQuery, formatTerm, parseTerms } from '../querylang.js';
import { searchChanged, setSearchContext } from '../searchctx.js';
import { serverBar } from '../serverbar.js';
import { fmtNum, html, navigate, qs, replaceParams, toast } from '../util.js';

const MAX_ROWS = 300;
const SLOT = 5000;    // 그래프 한 칸 (ms)
const SLOTS = 120;    // 10분
const MAX_RECENT = 20000;   // 조건을 좁힐 때 다시 세려고 들고 있는 로그 — 쏟아지는 서버에서 브라우저 메모리를 지킨다

export async function mount(root, params) {
  const initial = filterState(params, { showTime: false });
  let state = initial.state;
  if (initial.changed) replaceParams('live', state);
  let bar = null;
  let disposed = false;
  let source = null;
  let paused = false;
  let pending = [];
  let seq = 0;
  let total = 0;            // 이 화면을 연 뒤 받은 수 (조건을 바꿔도 줄지 않는다)
  // 최근 10분에 받은 로그. 그래프와 수준 단추의 수가 모두 여기서 나온다 — 둘이 다른 것을 세면 어느 쪽도 믿을 수 없다
  let recent = [];          // {at: 칸 번호, ev}
  const flow = new Map();   // 칸 번호 → {수준: 건수, audit}
  const events = new Map(); // key → event (상세 보기용)
  const rate = rateMeter();

  root.innerHTML = html`<div class="ws">
    <h1 class="ws-title">실시간 로그</h1>
    <div data-filter></div>
    <section class="ws-pane">
      <div class="ws-scroll"><table class="table ev-table"><thead>${EVENT_HEAD}</thead><tbody data-rows></tbody></table>
        <p class="ws-wait" data-empty>수신된 로그가 없습니다.</p></div>
    </section></div>`;
  const piece = (className, content) => Object.assign(document.createElement('div'), { className, innerHTML: content });
  const hostsEl = piece('srv-bar', '');
  const tailEl = piece('fb-actions', html`<button class="btn ghost sm" type="button" data-clear title="화면 비우기">${icon('trash', 18)}<span class="lbl">화면 비우기</span></button>`);

  const histEl = Object.assign(document.createElement('section'), { className: 'ws-hist' });
  histEl.setAttribute('aria-label', '최근 10분의 로그 수');
  const hist = logHistogram(histEl, { modeKey: 'wlm.live.hist', mode: 'all', onSelect: (range) => navigate('events', { ...state, ...range }) });

  const rowsEl = root.querySelector('[data-rows]');
  const emptyEl = root.querySelector('[data-empty]');
  const nav = rowNavigator(rowsEl, { lookup: (k) => events.get(k) });

  let status = ['off', '연결 중'];   // [표시, 글자]
  function setStatus(kind, text) {
    status = [kind, text];
    paintLive();
  }
  /** 헤더의 연결 상태. 건/분은 이 조건으로 받은 수 */
  function paintLive() {
    if (disposed) return;
    setLive({ kind: status[0], label: status[1], rate: rate.text(), paused, toggle: togglePause,
      action: paused && pending.length ? `재개 (대기 ${fmtNum(pending.length)}건)` : undefined });
    setPage({ count: `누적 ${fmtNum(total)}건` });
  }

  function tally(batch) {
    for (const ev of batch) {
      const at = Math.floor(Date.parse(ev.ts) / SLOT);
      const slot = flow.get(at) ?? {};
      slot[ev.level] = (slot[ev.level] ?? 0) + 1;
      if (ev.level === 3 && ev.channel === 'Security') slot.audit = (slot.audit ?? 0) + 1;
      flow.set(at, slot);
      recent.push({ at, ev });
    }
    if (recent.length > MAX_RECENT) recent.splice(0, recent.length - MAX_RECENT);
  }
  /** 조건이 바뀌면 그래프와 수를 새 조건에 맞춘다. 좁혔으면 받아 둔 로그를 걸러 다시 세고, 넓혔으면 그동안 오지 않은 로그가 있어 지금부터 센다 */
  function recount(before) {
    const terms = (q) => { try { return parseTerms(q.query ?? '').map(formatTerm); } catch { return null; } };
    const [was, now] = [terms(before), terms(state)];
    const same = Object.keys({ ...before, ...state }).every((k) => k === 'query' || before[k] === state[k]);
    const keep = compileQuery(state);
    const kept = same && was && now && was.every((t) => now.includes(t)) ? recent.filter((r) => keep(r.ev)).map((r) => r.ev) : [];
    recent = [];
    flow.clear();
    tally(kept);
  }
  /** 일시정지 중에도 그린다 — 멈춘 사이 무엇이 들어오는지 보고 다시 시작할지 정한다 */
  function paintFlow() {
    if (disposed) return;
    const first = Math.floor(Date.now() / SLOT) - SLOTS + 1;
    for (const at of flow.keys()) if (at < first) flow.delete(at);
    recent = recent.filter((r) => r.at >= first);
    let only = null;
    try { only = levelsOf(parseTerms(state.query ?? '')); } catch { /* 문장이 틀리면 받은 그대로 */ }
    // 받지 않는 수준은 0 이 아니라 모르는 것이다 — 수를 적지 않는다
    const counts = Object.fromEntries((only ?? [1, 2, 3, 4, 5]).map((lv) => [lv, 0]));
    if (counts[3] != null) counts.audit = 0;
    for (const slot of flow.values()) for (const k of Object.keys(slot)) if (k in counts) counts[k] += slot[k];
    bar?.setLevelCounts(counts);
    // 좁은 화면에서는 세 칸을 하나로 — 1px 막대는 무슨 색인지 보이지 않는다. 칸의 시작은 시각에 맞춰 두어 5초마다 모양이 바뀌지 않는다
    const wide = histEl.clientWidth < 700 ? 3 : 1;
    const from = Math.ceil(first / wide) * wide;
    const slots = Array.from({ length: SLOTS / wide }, (_, i) => from + i * wide);
    const sum = (at, lv) => { let n = 0; for (let i = 0; i < wide; i++) n += flow.get(at + i)?.[lv] ?? 0; return n; };
    hist.update({ buckets: slots.map((at) => new Date(at * SLOT).toISOString()), intervalSec: (SLOT * wide) / 1000, lanes: null, picked: [],
      levels: Object.fromEntries((only ?? [1, 2, 3, 4, 5]).map((lv) => [lv, slots.map((at) => sum(at, lv))])),
      forceAll: Boolean(only) && !only.some((lv) => lv <= 3), none: '최근 10분 동안 받은 로그가 없습니다.' });
  }

  function addRows(batch) {
    const ordered = [...batch].sort((a, b) => a.ts.localeCompare(b.ts));
    let rows = '';
    for (const ev of ordered) {
      const key = String(++seq);
      events.set(key, ev);
      rows = String(eventRow(ev, key, { flash: true })) + rows;
    }
    rowsEl.insertAdjacentHTML('afterbegin', rows);
    while (rowsEl.children.length > MAX_ROWS) {
      events.delete(rowsEl.lastElementChild.dataset.k);
      rowsEl.lastElementChild.remove();
    }
    emptyEl.hidden = rowsEl.children.length > 0;
  }

  function connect() {
    source?.close();
    setStatus('off', '연결 중');
    const mine = new EventSource(`/api/live?${qs(state)}`);
    source = mine;
    source.onopen = () => { rate.start(); live(); };
    source.onerror = async () => {
      if (mine.readyState !== EventSource.CLOSED) { setStatus('bad', '재연결 중'); return; }
      // 400 등으로 끊김(EventSource 는 본문을 못 읽는다) → 해석 API 로 문장 오류 위치를 받아 보여 준다
      try {
        await api.get('/api/search/parse', state);
        setStatus('bad', '연결이 끊겼습니다. 새로 고침하세요.');
      } catch (err) {
        setStatus('bad', err.queryError ? '검색 문장 오류' : '연결이 끊겼습니다.');
        bar?.showServerError(err);
      }
    };
    source.addEventListener('events', (e) => {
      const batch = JSON.parse(e.data);
      total += batch.length;
      tally(batch);
      rate.add(batch.length);
      if (paused) pending = pending.concat(batch).slice(-MAX_ROWS);
      else addRows(batch);
      paintLive();
      paintFlow();
    });
  }

  const live = () => setStatus(paused ? 'off' : 'on', paused ? '일시정지' : '실시간');
  function togglePause() {
    paused = !paused;
    if (!paused && pending.length) { addRows(pending); pending = []; }
    // 끊긴 동안 누른 것은 표시를 바꾸지 않는다 — 다시 이어지면 onopen 이 맞춘다
    if (source?.readyState === EventSource.OPEN) live(); else paintLive();
  }
  tailEl.querySelector('[data-clear]').addEventListener('click', () => {
    rowsEl.innerHTML = '';
    events.clear();
    emptyEl.hidden = false;
  });

  // 조건이 바뀌면 이미 보이는 행·대기 중인 행도 새 조건으로 거른다 (서버와 같은 규칙)
  function refilter() {
    const keep = compileQuery(state);
    for (const tr of [...rowsEl.children]) {
      if (!keep(events.get(tr.dataset.k))) { events.delete(tr.dataset.k); tr.remove(); }
    }
    pending = pending.filter(keep);
    emptyEl.hidden = rowsEl.children.length > 0;
  }

  // 떠나는 중에 검색 칸이 포커스를 잃으며 확정해도 떠난 화면이 주소를 바꾸거나 다시 연결하지 않게 (events.js 와 같은 까닭)
  const onChange = (next) => {
    if (disposed) return;
    const before = state;
    state = next;
    replaceParams('live', state);
    refilter();
    recount(before);
    paintFlow();
    connect();
    searchChanged();
  };
  filterBar(root.querySelector('[data-filter]'), state, { showTime: false, slots: { hosts: hostsEl, chart: histEl, tail: tailEl }, onChange }).then((b) => {
    if (disposed) { b.destroy(); return; }
    bar = b;
    b.setState(state);   // 막대가 생기기 전에 PC 탭·사이드바로 조건을 바꿨을 수 있다
    paintFlow();
    searchChanged();
  });
  setSearchContext({
    query: () => bar?.query ?? state.query ?? '',
    broken: () => Boolean(bar?.broken),
    apply: (text) => {
      if (bar?.broken) toast('검색 문장의 오류를 수정하세요.', { type: 'error' });   // 고치던 글을 덮지 않는다
      else if (bar) bar.applySentence(text); else onChange({ ...state, query: text });
    },
  });
  const servers = serverBar(hostsEl);
  connect();
  const timer = setInterval(() => { paintLive(); paintFlow(); }, 5000);
  document.body.classList.add('ws-open');

  return () => { disposed = true; source?.close(); clearInterval(timer); nav.destroy(); bar?.destroy(); hist.destroy(); servers.destroy(); setSearchContext(null); document.body.classList.remove('ws-open'); };
}
