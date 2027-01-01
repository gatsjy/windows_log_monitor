// 얇은 막대 그래프: 왼쪽은 수준별 건수(filterbar.js 가 끼운다 — 그래프의 범례이자 누르면 걸리는 수준 조건), 가운데는 시간대별 막대, 오른쪽은 보기 단추.
// 막대를 누르면 그 시간대로, 끌면 여러 칸으로 좁힌다. 실시간 화면은 받은 로그로 최근 몇 분을 그린다.
// PC 를 두 대 이상 고르면 PC 마다 한 줄씩 나눠 같은 눈금으로 견줄 수 있다. 조건·조회는 화면(events.js)이 맡고 여기는 그리기만.
import { axisWidth, columnAt, observeWidth, stackColumn, tickLabel } from './charts.js';
import { icon } from './icons.js';
import { levelColor, levelLabel } from './levels.js';
import * as tooltip from './tooltip.js';
import { fmtCompact, fmtNum, fmtTime, html, raw, store } from './util.js';

const MODE_KEY = 'wlm.events.hist';        // 'err' | 'all'
const SPLIT_KEY = 'wlm.events.hist.split'; // PC 별로 나눠 보기
const TOP = 5;         // 가장 큰 값의 눈금이 잘리지 않게
const PLOT = 45;       // 한 줄일 때 막대 높이. 눈금까지 더해 64px
const AXIS = 14;
const LANE = 20;       // PC 별 한 줄
const NOT_PICKED = '선택한 시간대 없음';   // 화면 읽기가 칸 번호만 읽지 않게
// PC별 줄은 두 번만 묻는다(심각·오류 / 경고) — 합계 줄은 이미 받은 수준별 값으로 셋을 나눠 그린다
const ERR = [{ key: 'error', label: '심각·오류', levels: [1, 2], color: 'var(--critical)' }, { key: 'warn', label: '경고', levels: [3], color: 'var(--lvl-3)' }];
export const MAX_LANES = 7;   // 서버가 이름을 나눠 주는 수 (routers/query._MAX_SERIES). 넘으면 합계만

const byName = new Intl.Collator('ko', { numeric: true }).compare;   // PC 탭(serverbar.js)과 같은 순서
const own = (o, k) => (o && Object.hasOwn(o, k) ? o[k] : undefined);   // PC 이름은 보낸 쪽이 정한다 — 'constructor' 같은 이름이 내장 속성을 집지 않게
const total = (values) => values.reduce((a, b) => a + b, 0);
const add = (lists, n) => Array.from({ length: n }, (_, i) => lists.reduce((sum, v) => sum + (v?.[i] || 0), 0));

/** 수준별 값 {1: [...], …} → 쌓을 조각. 무거운 수준이 바닥 — 정보가 수백 배 많아도 오류가 같은 자리에서 보인다 */
export function stackOf(levels, n, mode) {
  const shown = mode === 'err' ? [1, 2, 3] : [1, 2, 3, 4, 5].filter((lv) => levels[lv]);
  return shown.map((lv) => ({ key: String(lv), label: levelLabel(lv), color: levelColor(lv), values: add([levels[lv]], n) }));
}

/**
 * 눈금의 꼭대기. 몇 칸만 유난히 크면(장애·배포 직후) 거기에 맞춘 눈금에서 나머지가 모두 1px 로 눌려 평소의 오르내림을 읽을 수 없다 —
 * 그때는 나머지에 맞추고, 넘는 칸은 꼭대기에서 끊어 그린 뒤 수를 적는다
 */
export function scaleTop(totals) {
  const sorted = totals.filter((v) => v > 0).sort((a, b) => b - a);
  const few = Math.max(1, Math.floor(totals.length * 0.1));
  const rest = sorted[few] ?? 0;
  // 스무 건이 안 되면 한 건도 2px 이상이라 끊지 않아도 읽힌다
  const cut = sorted[0] >= 20 && sorted.length >= few * 3 && sorted[0] >= rest * 6;
  return cut ? Math.ceil(rest * 1.5) : sorted[0] ?? 0;
}

/** 따로 물은 결과를 기준 칸에 맞춘다 — 상대 기간(24h)은 묻는 사이 칸이 하나 밀릴 수 있다 */
export function alignSeries(result, buckets) {
  const at = new Map(buckets.map((b, i) => [Date.parse(b), i]));
  return Object.fromEntries(result.series.map((s) => {
    const values = Array(buckets.length).fill(0);
    result.buckets.forEach((b, i) => { const j = at.get(Date.parse(b)); if (j !== undefined) values[j] = s.values[i] || 0; });
    return [s.key, values];
  }));
}

/** 막대 lo~hi 의 시간대. 첫 막대와 끝 막대는 조회한 기간 밖까지 걸친다 — 세지 않은 시간은 빼야 누른 결과가 막대의 수와 같다 */
export function slotRange(buckets, intervalSec, lo, hi, { since, until } = {}) {
  let start = Date.parse(buckets[lo]);
  let end = Date.parse(buckets[hi]) + intervalSec * 1000;
  const from = Date.parse(since);
  const to = Date.parse(until);
  if (from > start && from < end) start = from;
  if (to < end && to > start) end = to;
  return { start: new Date(start), end: new Date(end) };
}

/** 고른 칸을 새 그래프의 같은 시각으로 옮긴다 (실시간이면 칸이 하나씩 밀린다). 사라진 칸이면 null */
export function moveCursor(cursor, before, after) {
  if (!cursor || !before) return null;
  const at = new Map(after.map((b, i) => [Date.parse(b), i]));
  const next = cursor.map((i) => at.get(Date.parse(before[i])));
  return next.includes(undefined) ? null : next;
}

/** PC 별 값을 지금 보기(오류·경고 | 전체)로 다 받았나 — 아니면 0 으로 그리지 않고 합계를 보인다 */
export const lanesReady = (lanes, mode) => Boolean(lanes) && (mode === 'err' ? ERR.map((s) => s.key) : ['all']).every((k) => lanes[k]);

/** 칸 단위 → '30분 단위' */
export function unitLabel(sec) {
  const [n, unit] = sec % 86400 === 0 ? [sec / 86400, '일'] : sec % 3600 === 0 ? [sec / 3600, '시간'] : sec % 60 === 0 ? [sec / 60, '분'] : [sec, '초'];
  return `${n}${unit} 단위`;
}

/**
 * @param {HTMLElement} el
 * @param {{onSelect: (range: {since: string, until: string}) => void, onView?: () => void, onBack?: () => void, modeKey?: string, mode?: string}} opt
 *   onView: '정보 포함'·'PC별'을 바꿨다 — 필요한 값을 다시 물어 update() 를 부른다
 *   modeKey·mode: '정보 포함'을 기억하는 이름과 처음 값 (실시간 화면은 흐름을 보는 곳이라 처음부터 모두)
 */
export function logHistogram(el, { onSelect, onView = () => {}, onBack = () => {}, modeKey = MODE_KEY, mode: first = 'err' }) {
  let mode = store.get(modeKey, first) === 'all' ? 'all' : 'err';
  let split = store.get(SPLIT_KEY, false) === true;
  let data = null;      // {buckets, intervalSec, since, until, levels, forceAll, picked, lanes: {error, warn, all}|null, laneError}
  let note = '';
  let width = 0;
  let cursor = null;    // 키보드로 고르는 칸 [기준, 끝]
  let drawn = null;     // 지금 그려진 칸들 — cursor 는 이 칸의 번호
  let dragging = false;
  let redrawing = false;
  let byKey = false;    // 키보드로 다루는 중 — 다시 그린 뒤 초점을 되돌린다(마우스로 눌렀을 때 되돌리면 테두리만 남는다)

  el.innerHTML = html`<h2 class="sr-only" data-title></h2>
    <div class="lh-body chart-wrap" data-body><div class="skeleton"></div></div>
    <div class="lh-side">
      <button type="button" class="lh-view" data-mode><span class="cbx">${icon('check')}</span>정보 포함</button>
      <button type="button" class="lh-view" data-split hidden><span class="cbx">${icon('check')}</span>PC별</button>
      <button type="button" class="btn ghost sm" data-back hidden>${icon('back')}이전 구간</button>
      <span class="lh-warn" data-warn role="status" hidden>PC별 집계를 불러오지 못했습니다.</span>
    </div>`;
  const body = el.querySelector('[data-body]');
  const q = (name) => el.querySelector(`[data-${name}]`);
  const shownMode = () => (data?.forceAll ? 'all' : mode);
  const canSplit = () => data?.picked.length >= 2 && data.picked.length <= MAX_LANES;

  function paintHead() {
    const now = shownMode();
    q('title').textContent = now === 'err' ? '시간대별 오류·경고' : '시간대별 로그';
    q('warn').hidden = !(data?.laneError && split && canSplit() && !lanesReady(data.lanes, now));
    el.dataset.shown = now;   // 그래프에 없는 수준은 범례의 표시를 비운다 (logs.css)
    const set = (b, on, off, title) => { b.setAttribute('aria-pressed', String(on)); b.disabled = off; b.title = title; };
    set(q('mode'), now === 'all', Boolean(data?.forceAll), data?.forceAll ? '검색 문장의 수준 조건에 오류·경고가 없습니다.' : '정보·상세 수준도 막대에 표시');
    q('split').hidden = !(data?.picked.length >= 2);
    set(q('split'), split && canSplit(), !canSplit(), canSplit() ? '선택한 PC를 한 줄씩 표시' : `PC별 보기는 ${MAX_LANES}대까지입니다.`);
  }

  /** 그릴 줄 — [{name, stack}] . PC 별이면 고른 PC 마다(로그가 없어도 빈 줄), 아니면 합계 한 줄 */
  function lanes() {
    const n = data.buckets.length;
    const now = shownMode();
    if (!split || !canSplit() || !lanesReady(data.lanes, now)) return [{ name: '', stack: stackOf(data.levels, n, now) }];
    const zero = Array(n).fill(0);
    return [...data.picked].sort(byName).map((h) => ({ name: h, stack: now === 'err'
      ? ERR.map((s) => ({ ...s, values: own(data.lanes[s.key], h) ?? zero }))
      : [{ key: 'all', label: '전체', color: 'var(--data)', values: own(data.lanes.all, h) ?? zero }] }));
  }

  function draw() {
    if (!width || dragging) return;
    const focused = byKey && body.contains(document.activeElement);
    const empty = (text) => { body.innerHTML = html`<div class="lh-empty muted">${text}</div>`; };
    if (note) { empty(note); return; }
    if (!data) return;
    const { buckets, intervalSec } = data;
    const rows = lanes();
    const totals = rows.map((r) => buckets.map((_, i) => r.stack.reduce((sum, s) => sum + (s.values[i] || 0), 0)));
    const many = rows.length > 1;
    const max = scaleTop(totals.flat());   // PC 끼리도 같은 눈금으로 견준다
    const labels = [];
    cursor = moveCursor(cursor, drawn, buckets);
    drawn = buckets;
    const unit = unitLabel(intervalSec);
    if (!max) { cursor = null; empty(data.none ?? (shownMode() === 'err' ? '이 기간에 오류·경고가 없습니다.' : '이 기간에 로그가 없습니다.')); return; }

    const laneH = many ? LANE : PLOT;
    const top = many ? 0 : TOP;
    const left = many ? Math.min(150, Math.round(width * 0.3), Math.max(56, Math.round(axisWidth(rows.map((r) => r.name)) * 1.12) + 10)) : Math.max(24, axisWidth([fmtCompact(max)]));   // 24: 첫 시각 글자의 왼쪽 절반
    const right = many ? 48 : 0;
    const n = buckets.length;
    const band = (width - left - right) / n;
    const plotH = rows.length * laneH;
    const height = top + plotH + AXIS;
    const room = laneH - (many ? 5 : 1);
    let s = '';
    if (!many) {
      s += html`<text class="tick" x="${left - 8}" y="${top + 1.5}" text-anchor="end" dominant-baseline="middle">${fmtCompact(max)}</text>`;
      s += html`<line class="grid-line" x1="${left}" x2="${width - right}" y1="${top + 0.5}" y2="${top + 0.5}"/>`;
    }
    rows.forEach((r, k) => {
      const floor = top + (k + 1) * laneH;
      s += html`<line class="base-line" x1="${left}" x2="${width - right}" y1="${floor - 0.5}" y2="${floor - 0.5}"/>`;
      if (many) {
        const chars = Math.max(6, Math.floor((left - 10) / 7.2));
        s += html`<text class="lane-name" x="0" y="${floor - 5}">${r.name.length > chars ? `${r.name.slice(0, chars - 1)}…` : r.name}<title>${r.name}</title></text>`;
        s += html`<text class="tick" x="${width}" y="${floor - 5}" text-anchor="end">${fmtCompact(total(totals[k]))}</text>`;
      }
      buckets.forEach((_, i) => {
        const [x, w] = columnAt(left, band, i);
        const sum = totals[k][i];
        for (const p of stackColumn(r.stack.map((g) => ({ v: g.values[i] || 0, color: g.color })), floor - 1, room / Math.max(max, sum))) {
          s += html`<rect class="bar" x="${x}" y="${p.y}" width="${w}" height="${p.h}" fill="${p.color}"/>`;
        }
        if (sum <= max) return;
        // 눈금을 넘은 막대: 끊긴 틈과 실제 건수. 이웃한 여러 칸이 함께 넘으면 가장 큰 칸에만 적는다
        s += html`<rect class="cut" x="${x - 1}" y="${many ? floor - room + 2 : top + 9}" width="${w + 2}" height="${many ? 1 : 2}"/>`;
        if (many) return;   // 줄이 낮아 글자 자리가 없다 — 올리면 건수가 보인다
        const near = totals[k].slice(Math.max(0, i - 6), i + 7);
        if (sum < Math.max(...near) || totals[k].indexOf(sum, Math.max(0, i - 6)) < i) return;
        // 글자는 함께 넘은 막대들의 바깥에 — 그 사이에 두면 어느 막대의 수인지도, 글자도 읽을 수 없다
        let a = i; while (a > 0 && totals[k][a - 1] > max) a -= 1;
        let b = i; while (b < n - 1 && totals[k][b + 1] > max) b += 1;
        const label = fmtNum(sum);
        const room2 = label.length * 7 + 10;
        const at = columnAt(left, band, a)[0];
        const before = at - left > room2;
        const [bx, bw] = columnAt(left, band, b);
        labels.push(html`<rect class="over-bg" x="${before ? at - room2 : bx + bw + 2}" y="${top - 1}" width="${room2 - 2}" height="14"/>
          <text class="tick over" x="${before ? at - 6 : bx + bw + 6}" y="${top + 6}" text-anchor="${before ? 'end' : 'start'}" dominant-baseline="middle">${label}</text>`);
      });
    });
    const every = Math.ceil(n / Math.max(2, Math.floor((width - left - right) / 84)));
    const span = n * intervalSec;
    for (let i = 0; i < n; i += every) {
      const x = left + i * band + band / 2;
      if (x > width - unit.length * 9 - 26) break;   // 오른쪽 끝은 칸 단위의 자리
      s += html`<text class="tick" x="${x}" y="${height - 2}" text-anchor="middle">${tickLabel(buckets[i], intervalSec, span)}</text>`;
    }
    s += html`${labels}`;   // 건수는 막대를 다 그린 뒤에 — 먼저 그리면 뒤에 오는 막대가 글자를 덮는다
    s += html`<text class="tick unit" x="${width}" y="${height - 2}" text-anchor="end">${unit}</text>`;
    redrawing = true;   // 초점이 있던 그림을 지우면 blur 가 먼저 온다 — 고르던 칸을 잃지 않게
    body.innerHTML = html`<svg class="chart selectable" width="${width}" height="${height}" tabindex="0" role="slider" aria-label="${q('title').textContent}. 좌우 화살표로 시간대를 고르고 Enter로 검색"
      aria-valuemin="1" aria-valuemax="${n}" aria-valuenow="${(cursor?.[1] ?? n - 1) + 1}" aria-valuetext="${NOT_PICKED}"><rect class="hover-band" y="0" width="${band}" height="${top + plotH}" visibility="hidden"/>${raw(s)}<rect
      class="sel-band" y="0" width="${band}" height="${top + plotH}" visibility="hidden"/><rect class="hit" x="${left}" y="0" width="${width - left - right}" height="${height}"/></svg>`;   // s 는 위의 html`` 조각뿐

    redrawing = false;

    const svg = body.firstElementChild;
    const hover = svg.querySelector('.hover-band');
    const sel = svg.querySelector('.sel-band');
    const range = (a, b) => {
      const lo = Math.min(a, b), hi = Math.max(a, b);
      return { lo, hi, ...slotRange(buckets, intervalSec, lo, hi, data) };
    };
    const span2 = ({ start, end }) => {
      const seconds = Boolean(start.getSeconds() || end.getSeconds());
      return `${fmtTime(start, { seconds })} – ${fmtTime(end, { seconds, date: start.toDateString() !== end.toDateString() })}`;
    };
    const counts = (r, lo, hi) => r.stack.map((seg) => ({ seg, n: total(seg.values.slice(lo, hi + 1)) }));
    const pick = (a, b) => { const r = range(a, b); tooltip.hide(); onSelect({ since: r.start.toISOString(), until: r.end.toISOString() }); };
    const place = (box, lo, hi) => { box.setAttribute('x', left + lo * band); box.setAttribute('width', (hi - lo + 1) * band); box.setAttribute('visibility', 'visible'); };
    const tip = (a, b, lane, x, y) => {
      const r = range(a, b);
      const shown = lane == null ? { name: '', stack: rows[0].stack } : rows[lane];
      const list = counts(shown, r.lo, r.hi).filter((c) => c.n > 0).reverse();
      tooltip.show(html`<div class="tt-title">${span2(r)}</div>${shown.name ? html`<div class="tt-row">${shown.name}</div>` : ''}
        ${list.length ? list.map((c) => html`<div class="tt-row"><span class="sw" style="background:${c.seg.color}"></span>${c.seg.label}<span class="v">${fmtNum(c.n)}</span></div>`) : html`<div class="tt-row muted">0건</div>`}
        ${a === b ? html`<div class="muted tt-hint">클릭하여 이 시간대 검색</div>` : ''}`, x, y);
    };
    const slot = (ev) => Math.max(0, Math.min(n - 1, Math.floor((ev.clientX - svg.getBoundingClientRect().left - left) / band)));
    const laneAt = (ev) => (many ? Math.max(0, Math.min(rows.length - 1, Math.floor((ev.clientY - svg.getBoundingClientRect().top - top) / laneH))) : 0);

    // 누른 막대부터 놓은 막대까지. 누르고 바로 놓으면 그 막대 하나 (charts.columnChart 와 같은 조작)
    let anchor = null;
    svg.addEventListener('pointerdown', (ev) => {
      if (ev.button !== 0 || !ev.target.classList.contains('hit')) return;
      anchor = slot(ev);
      dragging = true;
      byKey = false;
      svg.setPointerCapture(ev.pointerId);
    });
    svg.addEventListener('pointermove', (ev) => {
      if (anchor !== null) {
        const r = range(anchor, slot(ev));
        place(sel, r.lo, r.hi);
        tip(anchor, slot(ev), laneAt(ev), ev.clientX, ev.clientY);
      } else if (ev.target.classList.contains('hit')) {
        place(hover, slot(ev), slot(ev));
        tip(slot(ev), slot(ev), laneAt(ev), ev.clientX, ev.clientY);
      }
    });
    svg.addEventListener('pointerleave', () => { if (anchor === null) { hover.setAttribute('visibility', 'hidden'); tooltip.hide(); } });
    const finish = (ev, apply) => {
      if (anchor === null) return;
      const from = anchor;
      anchor = null;
      dragging = false;
      sel.setAttribute('visibility', 'hidden');
      tooltip.hide();
      if (apply) pick(from, slot(ev)); else draw();
    };
    svg.addEventListener('pointerup', (ev) => finish(ev, true));
    svg.addEventListener('pointercancel', (ev) => finish(ev, false));

    const paintCursor = () => {
      if (!cursor) { sel.setAttribute('visibility', 'hidden'); svg.setAttribute('aria-valuetext', NOT_PICKED); return; }
      cursor = cursor.map((i) => Math.max(0, Math.min(n - 1, i)));
      const r = range(...cursor);
      place(sel, r.lo, r.hi);
      svg.setAttribute('aria-valuenow', cursor[1] + 1);
      svg.setAttribute('aria-valuetext', `${span2(r)}, ${rows.map((row) => `${row.name ? `${row.name} ` : ''}${counts(row, r.lo, r.hi).map((c) => `${c.seg.label} ${fmtNum(c.n)}건`).join(', ')}`).join('; ')}`);
    };
    const tipAtCursor = () => {
      const b = svg.getBoundingClientRect();
      const r = range(...cursor);
      tip(cursor[0], cursor[1], many ? null : 0, b.left + left + ((r.lo + r.hi + 1) / 2) * band, b.top + top + plotH);
    };
    svg.addEventListener('keydown', (ev) => {
      byKey = true;
      const step = { ArrowLeft: -1, ArrowRight: 1, Home: -n, End: n }[ev.key];
      if (step && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        const to = cursor ? cursor[1] + step : ev.key === 'Home' ? 0 : n - 1;
        cursor = ev.shiftKey && cursor ? [cursor[0], to] : [to, to];
        paintCursor();
        if (!many) tipAtCursor();
      } else if ((ev.key === 'Enter' || ev.key === ' ') && cursor) {
        const [a, b] = cursor;
        cursor = null;
        pick(a, b);
      } else if (ev.key === 'Escape' && cursor) {
        cursor = null;
        paintCursor();
        tooltip.hide();
      } else return;
      ev.preventDefault();
      ev.stopPropagation();   // 화살표·Enter 가 목록의 행 이동으로 가지 않게
    });
    svg.addEventListener('blur', () => { if (!dragging && !redrawing) { cursor = null; paintCursor(); tooltip.hide(); } });
    if (focused) {
      svg.focus({ preventScroll: true });
      paintCursor();
      if (cursor && !many) tipAtCursor(); else tooltip.hide();
    }
  }

  q('mode').addEventListener('click', () => {
    mode = shownMode() === 'all' ? 'err' : 'all';
    store.set(modeKey, mode);
    paintHead();
    if (split && canSplit()) onView(); else draw();
  });
  q('split').addEventListener('click', () => {
    split = !split;
    store.set(SPLIT_KEY, split);
    paintHead();
    if (split) onView(); else draw();
  });
  q('back').addEventListener('click', onBack);
  observeWidth(body, (w) => { width = w; draw(); });
  paintHead();

  return {
    /** 화면이 PC 별 값도 물어야 하나 — 'err' | 'all' | null */
    splitMode: (picked, forceAll) => (split && picked.length >= 2 && picked.length <= MAX_LANES ? (forceAll ? 'all' : mode) : null),
    update(next) { data = next; note = ''; paintHead(); draw(); },
    /** 결과를 못 얻었을 때: 이전 그래프가 새 조건의 것처럼 남지 않게 */
    clear(message) { data = null; note = message; cursor = null; dragging = false; paintHead(); draw(); },
    setBack(on) { q('back').hidden = !on; },
    destroy() { body._ro?.disconnect(); tooltip.hide(); },
  };
}
