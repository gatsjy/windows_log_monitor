// 이벤트 목록 표 (검색 화면, 실시간 화면, 대시보드 위젯에서 공용).
import { eventDoc } from './catalog.js';
import { openEvent } from './drawer.js';
import { eventBadge, sourceLabel } from './levels.js';
import { fmtNum, html, visible } from './util.js';

const pad = (n, w = 2) => String(n).padStart(w, '0');
/** 'MM-DD HH:mm:ss.SSS'. 원본이 초까지만 주면(윈도 이벤트의 TimeCreated) 밀리초를 붙이지 않는다 — .000 은 잰 값이 아니다 */
export function shortTime(value) {
  const d = new Date(value);
  const ms = d.getMilliseconds();
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${ms ? `.${pad(ms, 3)}` : ''}`;
}

// 긴 이름의 앞부분(모든 공급자가 같다)은 줄이고, 전체 이름은 마우스를 올리면
const shortName = (name) => String(name ?? '').replace(/^Microsoft-Windows-/, '');

/** 머리글. 시각이 첫 칸이다 — 로그는 시간 순서로 훑는다. extra = 더 볼 열의 머리글 칸 내용(검색 화면 cols=, B-65) — 메시지 앞에 */
export function eventHead(extra = []) {
  return html`<tr>
  <th class="nowrap ev-time">발생 시각</th><th class="nowrap ev-lv">수준</th><th class="ev-host">PC</th><th class="ev-ch">채널</th><th class="nowrap ev-id">이벤트 ID</th><th class="ev-src">공급자</th>${extra.map((x) => html`<th class="nowrap ev-extra${x.numeric ? ' r' : ''}">${x.head}</th>`)}<th>메시지</th></tr>`;
}
export const EVENT_HEAD = eventHead();
const BASE_COLS = 7;

const isAudit = (ev) => ev.channel === 'Security' && ev.provider === 'Microsoft-Windows-Security-Auditing';   // levels.eventBadge 와 같은 판단
// 줄 왼쪽 끝의 가는 막대: 심각·오류·경고와 감사 실패만 (정보까지 칠하면 눈에 띄는 줄이 없다). 배지가 같은 뜻을 글자로 알린다
const severity = (ev) => (ev.level > 3 || !ev.level ? '' : ev.level === 3 && isAudit(ev) ? ' sev-audit' : ` sev-${ev.level}`);

/** extra = [{label, value, note?, numeric?}] — 더 볼 열 (B-65). numeric = 크기를 견주는 수라 오른쪽 정렬. 모바일 카드에 그 열 이름이 보이게 칸마다 data-label.
 * note = 코드로만 적힌 값의 뜻(HTTPERR 사유): 칸에는 뜻을 보이고 코드는 마우스를 올리면 — 메시지와 상세에도 코드가 있다 */
export function eventRow(ev, key, { flash = false, extra = [], focusable = false } = {}) {
  const doc = ev.source === 'iis' && ev.event_id < 400 ? '' : eventDoc(ev.event_id, ev.source);   // 정상 응답의 뜻('HTTP OK')은 메시지의 '→ 200' 을 되풀이할 뿐이다
  // Windows 이벤트는 서버가 만든 한 줄 요약(B-68)을 먼저 — 없으면 이벤트 ID 의 뜻 + 메시지 첫 줄
  const firstLine = visible((ev.message || '').split(/\r?\n/, 1)[0]);
  const channel = ev.channel || sourceLabel(ev.source);
  const time = shortTime(ev.ts);
  return html`<tr class="clickable${severity(ev)}${flash ? ' flash' : ''}" data-k="${key}" data-min="${time.slice(0, 11)}" ${focusable ? html`tabindex="0" data-key="${ev.id ?? `${ev.ts}|${ev.host}|${ev.event_id}`}"` : ''}>
    <td class="nowrap mono ev-time"><span class="ev-min">${time.slice(0, 11)}</span>${time.slice(11, 14)}<span class="muted">${time.slice(14)}</span></td>
    <td class="nowrap ev-lv">${eventBadge(ev)}</td>
    <td class="nowrap ev-host">${visible(ev.host)}</td>
    <td class="ev-ch" title="${channel}">${shortName(channel)}</td>
    <td class="nowrap mono ev-id">${ev.event_id ?? html`<span class="muted">–</span>`}</td>
    <td class="ev-src" title="${ev.provider ?? ''}">${ev.provider ? shortName(ev.provider) : html`<span class="muted">–</span>`}</td>
    ${extra.map((c) => html`<td class="nowrap ${c.note ? '' : 'mono '}ev-extra${c.numeric ? ' r' : ''}" data-label="${c.label}" title="${visible(c.note ? `${c.note} (${c.value})` : c.value)}">${c.value == null ? html`<span class="muted">–</span>` : c.note || visible(c.value)}</td>`)}
    <td class="msg" title="${firstLine}">${ev.summary ? visible(ev.summary) : html`${doc ? html`<b class="${firstLine ? 'ev-doc' : ''}">${doc}</b> ` : ''}${firstLine}`}</td>
  </tr>`;
}

export const emptyRow = (text, extra = 0) => html`<tr class="ev-none"><td colspan="${BASE_COLS + extra}" class="empty">${text}</td></tr>`;

export function eventTable(el, items, { emptyText = '이벤트가 없습니다.' } = {}) {
  if (!items.length) {
    el.innerHTML = html`<div class="empty">${emptyText}</div>`;
    return;
  }
  el.innerHTML = html`<div class="table-wrap"><table class="table ev-table">
    <thead>${EVENT_HEAD}</thead>
    <tbody>${items.map((ev, i) => eventRow(ev, i, { focusable: true }))}</tbody></table></div>`;
  bindRows(el, (k) => items[Number(k)]);
}

/**
 * 시각의 리듬: 윗줄과 같은 분이면 날짜·시·분을 흐리게 둬 분이 바뀌는 줄만 또렷하다. 글자는 그대로라 복사·화면 읽기에는 빠지는 것이 없다.
 * 줄은 여러 길로 바뀐다(실시간으로 끼우기·더 보기·아래쪽 덜어 내기·다시 거르기) — 부르는 곳마다 맞추지 않고 표가 바뀔 때마다 여기서 이웃과 견준다
 */
function keepPace(el) {
  const pace = () => {
    let above = null;
    for (const tr of el.querySelectorAll('tr[data-min]')) {
      tr.classList.toggle('same-min', tr.dataset.min === above);
      above = tr.dataset.min;
    }
  };
  pace();
  const watch = new MutationObserver(pace);
  watch.observe(el, { childList: true, subtree: true });
  return watch;
}

const detail = (item) => (item.raw ? item : item.id);

/** tbody 안 행 클릭 → 상세. lookup(key) 로 이벤트를 찾는다 */
export function bindRows(el, lookup) {
  if (el._rows) { el._rows.lookup = lookup; return; }   // 위젯은 새 로그마다 같은 요소에 다시 그린다 — 누를 때마다 여러 번 열리지 않게
  el._rows = { lookup };
  keepPace(el);
  el.addEventListener('click', (ev) => {
    const tr = ev.target.closest('tr[data-k]');
    const item = tr && el._rows.lookup(tr.dataset.k);
    if (item) openEvent(detail(item));
  });
}

/**
 * 표를 화살표로 훑기: ↑/↓(또는 k/j) 고르기, Enter 상세, 상세가 열려 있으면 고르는 대로 따라 바뀐다.
 * 입력 칸·단추에 있을 때와 다른 창(설정 패널·확인 창)이 떠 있을 때는 건드리지 않는다.
 * @param {HTMLElement} rowsEl tbody
 * @param {{lookup: (key: string) => object|undefined, more?: () => void, scroller?: () => HTMLElement|null}} opt
 */
export function rowNavigator(rowsEl, { lookup, more }) {
  let selected = null;   // 고른 행의 key
  let timer = null;
  const pace = keepPace(rowsEl);
  const rowOf = (key) => rowsEl.querySelector(`tr[data-k="${CSS.escape(String(key))}"]`);
  const inspecting = () => Boolean(document.querySelector('.drawer.dock'));

  function mark(tr) {
    rowsEl.querySelectorAll('tr.sel').forEach((x) => { x.classList.remove('sel'); x.removeAttribute('aria-selected'); });
    selected = tr?.dataset.k ?? null;
    tr?.classList.add('sel');
    tr?.setAttribute('aria-selected', 'true');
  }
  function open() {
    const item = selected != null && lookup(selected);
    if (item) openEvent(detail(item), { nav: { prev: () => move(-1), next: () => move(1) } });
  }
  function move(step) {
    const now = selected != null ? rowOf(selected) : null;
    let next = now ? (step > 0 ? now.nextElementSibling : now.previousElementSibling) : rowsEl.querySelector('tr[data-k]');
    if (!next?.dataset.k) { if (step > 0) more?.(); return; }
    mark(next);
    next.scrollIntoView({ block: 'nearest' });
    // 화살표를 누르고 있는 동안 지나가는 행마다 서버에 묻지 않게 — 멈춘 행만 연다
    if (inspecting()) { clearTimeout(timer); timer = setTimeout(open, 140); }
  }
  const onClick = (e) => {
    const tr = e.target.closest('tr[data-k]');
    if (!tr) return;
    clearTimeout(timer);
    mark(tr);
    open();
  };
  const onKey = (e) => {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
    if (!rowsEl.offsetParent) return;   // 다른 탭(통계·세션·필드)을 보는 중 — 안 보이는 목록이 움직이지 않게
    if (document.querySelector('.drawer-overlay, .modal-overlay, .pop') || document.body.classList.contains('nav-open')) return;
    const t = e.target;
    if (t.closest?.('input, select, textarea, button, a, [contenteditable], .drawer')) return;
    if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); move(1); }
    else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); move(-1); }
    else if (e.key === 'Enter' && selected != null) { e.preventDefault(); open(); }
  };
  rowsEl.addEventListener('click', onClick);
  document.addEventListener('keydown', onKey);
  return {
    get selected() { return selected; },
    clear() { mark(null); },
    /** 목록을 다시 불러온 뒤: 옆에 상세가 열려 있으면 그 로그의 줄을 다시 고른다 — 아니면 이전·다음이 첫 줄로 간다 */
    restore(key) { const tr = key != null && inspecting() ? rowOf(key) : null; if (tr) mark(tr); },
    destroy() { clearTimeout(timer); pace.disconnect(); rowsEl.removeEventListener('click', onClick); document.removeEventListener('keydown', onKey); },
  };
}

/** 헤더의 분당 수신량. 연결한 지 1분이 안 됐으면 지난 시간으로 나눠 어림하고, 첫 10초는 비운다 — 그대로 세면 연결 직후마다 0건/분으로 보인다 */
export function rateMeter() {
  let since = 0;
  let got = [];   // [받은 때, 건수]
  return {
    start() { since = Date.now(); got = []; },
    add(n) { got.push([Date.now(), n]); },
    text() {
      const now = Date.now();
      const span = Math.min(60_000, now - since);
      if (!since || span < 10_000) return '';
      got = got.filter(([at]) => at >= now - 60_000);
      return `${fmtNum(Math.round((got.reduce((sum, [, n]) => sum + n, 0) * 60_000) / span))}건/분`;
    },
  };
}
