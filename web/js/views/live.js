// 실시간 로그: 서버가 받는 즉시 SSE(/api/live)로 밀어주는 이벤트를 위에서부터 쌓는다.
// 연결 상태·일시정지·분당 수신량은 헤더에 있다 (pagebar.js). 조건(검색 문장)은 서버가 거른다(filters.matches). 조건을 바꾸면 이미 보이는 행도 같은 규칙(querylang.compileQuery)으로 다시 거른다.
import * as api from '../api.js';
import { EVENT_HEAD, eventRow, rateMeter, rowNavigator } from '../eventtable.js';
import { filterBar, filterState } from '../filterbar.js';
import { icon } from '../icons.js';
import { setLive, setPage } from '../pagebar.js';
import { compileQuery } from '../querylang.js';
import { searchChanged, setSearchContext } from '../searchctx.js';
import { serverBar } from '../serverbar.js';
import { fmtNum, html, qs, replaceParams, toast } from '../util.js';

const MAX_ROWS = 300;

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
  let total = 0;
  const events = new Map(); // key → event (상세 보기용)
  const rate = rateMeter();

  root.innerHTML = html`<div class="ws">
    <h1 class="ws-title">실시간 로그</h1>
    <div data-filter></div>
    <section class="ws-pane">
      <div class="ws-scroll"><table class="table ev-table"><thead>${EVENT_HEAD}</thead><tbody data-rows></tbody></table>
        <div class="empty" data-empty>수신된 로그가 없습니다.</div></div>
    </section></div>`;
  const piece = (className, content) => Object.assign(document.createElement('div'), { className, innerHTML: content });
  const hostsEl = piece('srv-bar', '');
  const tailEl = piece('fb-actions', html`<button class="btn ghost sm" type="button" data-clear title="화면 비우기">${icon('trash', 18)}<span class="lbl">화면 비우기</span></button>`);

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
      rate.add(batch.length);
      if (paused) pending = pending.concat(batch).slice(-MAX_ROWS);
      else addRows(batch);
      paintLive();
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
  const onChange = (next) => { if (disposed) return; state = next; replaceParams('live', state); refilter(); connect(); searchChanged(); };
  filterBar(root.querySelector('[data-filter]'), state, { showTime: false, slots: { hosts: hostsEl, tail: tailEl }, onChange }).then((b) => {
    if (disposed) { b.destroy(); return; }
    bar = b;
    b.setState(state);   // 막대가 생기기 전에 PC 탭·사이드바로 조건을 바꿨을 수 있다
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
  const timer = setInterval(paintLive, 5000);
  document.body.classList.add('ws-open');

  return () => { disposed = true; source?.close(); clearInterval(timer); nav.destroy(); bar?.destroy(); servers.destroy(); setSearchContext(null); document.body.classList.remove('ws-open'); };
}
