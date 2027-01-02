// 의존성 없는 SVG 차트. 규칙: 가는 막대(최대 24px, 모서리는 각지게), 막대·조각 사이는 바탕색 틈,
// 흐린 1px 격자선 두세 줄 + 진한 기준선, 마우스·키보드로 칸을 고르면 툴팁. 색은 CSS 변수(var(--...))로만 받는다.
// 색·높이는 대시보드 JSON 에서 그대로 온다(누가 언제 저장했는지 모르는 옛 파일도) — 그래서 SVG 조각도 모두 html`` 로 만든다.
import { fmtCompact, fmtNum, html, fmtTime, raw } from './util.js';
import * as tooltip from './tooltip.js';
import { categoryLabel, levelColor, levelLabel, sourceLabel } from './levels.js';

const GAP = 2;    // 막대 사이
const SEAM = 1;   // 쌓은 조각 사이

/** i 번째 칸의 막대 [x, 폭]. 칸의 경계를 정수로 맞춰 막대가 번지지 않고 틈이 어디서나 같다 */
export function columnAt(left, band, i) {
  if (band < 1) return [left + i * band, band];   // 1px 보다 좁은 칸은 정수로 맞추면 두 칸이 같은 자리에 겹쳐 앞 칸의 오류를 덮는다
  const a = Math.round(left + i * band);
  const w = Math.round(left + (i + 1) * band) - a;
  const bar = Math.max(1, Math.min(24, w - (band > 4 ? GAP : 1)));
  return [a + Math.floor((w - bar) / 2), bar];
}

/** 한 칸에 쌓을 조각 [{y, h, color}]. 정수 픽셀이고, 0 이 아니면 1px 이상 — 수백 건 위의 오류 한두 건도 사라지지 않는다.
 *  틈은 맞닿은 두 조각이 모두 3px 이상일 때만 (얇은 조각이 막대에서 떨어져 떠 보였다) */
export function stackColumn(parts, floor, scale) {
  let base = floor, sum = 0, below = 0;
  return parts.filter((p) => p.v > 0).map((p) => {
    sum += p.v;
    const y = Math.min(base - 1, Math.round(floor - sum * scale));
    const h = base - y;
    const seam = below >= 3 && h >= 3 ? SEAM : 0;
    base = y;
    below = h;
    return { y, h: h - seam, color: p.color };
  });
}

/** 왼쪽 눈금이 차지하는 폭 (11px 글자, 한글은 한 칸이 넓다) — 가장 긴 눈금이 구역 제목과 같은 선에서 시작하게 */
export const axisWidth = (labels) => Math.ceil(Math.max(0, ...labels.map((t) => [...String(t)].reduce((w, c) => w + (c > '\u00ff' ? 11 : /[.,]/.test(c) ? 3.2 : 6.9), 0)))) + 8;

// ---------------------------------------------------------------- 색/라벨
const CHANNEL_COLORS = {
  System: 'var(--s1)',
  Application: 'var(--s2)',
  Security: 'var(--s3)',
  Setup: 'var(--s4)',
  'Microsoft-Windows-PowerShell/Operational': 'var(--s5)',
  ForwardedEvents: 'var(--s6)',
  'Microsoft-Windows-Sysmon/Operational': 'var(--s7)',
};

// 분류마다 고정 색 (8가지 범주색 안에서. 나머지 분류는 남은 색 → 기타)
const CATEGORY_COLORS = {
  security: 'var(--s1)', system: 'var(--s2)', application: 'var(--s3)', iis: 'var(--s4)',
  mssql: 'var(--s5)', powershell: 'var(--s7)', syslog: 'var(--s6)', rdp: 'var(--s8)',
};

/** 그룹 값마다 고정 색. 순위가 아니라 값(이름)에 색이 붙도록 해서 필터를 바꿔도 색이 유지된다. */
export function seriesColors(group, keys) {
  const map = {};
  if (group === 'level') {
    keys.forEach((k) => { map[k] = levelColor(Number(k)); });
    return map;
  }
  const used = new Set();
  if (group === 'category') {
    keys.forEach((k) => { if (CATEGORY_COLORS[k]) { map[k] = CATEGORY_COLORS[k]; used.add(CATEGORY_COLORS[k]); } });
  }
  if (group === 'channel') {
    keys.forEach((k) => { if (CHANNEL_COLORS[k]) { map[k] = CHANNEL_COLORS[k]; used.add(CHANNEL_COLORS[k]); } });
  }
  const free = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => `var(--s${i})`).filter((c) => !used.has(c));
  [...keys].sort().forEach((k) => {
    if (map[k]) return;
    map[k] = k === '__other__' ? 'var(--s-other)' : free.shift() || 'var(--s-other)';
  });
  return map;
}

export function seriesLabel(group, key) {
  if (key === '__other__') return '기타';
  if (key === '' || key == null) return '(없음)';
  if (group === 'level') return levelLabel(Number(key));
  if (group === 'source') return sourceLabel(key);
  if (group === 'category') return categoryLabel(key);
  return key;
}

// ------------------------------------------------------------- 크기 감지
export function observeWidth(el, cb) {
  el._ro?.disconnect();
  let last = 0;
  const ro = new ResizeObserver(([entry]) => {
    const w = Math.floor(entry.contentRect.width);
    if (w > 0 && w !== last) { last = w; cb(w); }
  });
  ro.observe(el);
  el._ro = ro;
}

/** 눈금: 딱 떨어지는 값 둘에서 넷. 맨 위는 눈금이 아니라 가장 큰 막대 — 눈금까지 올리면 그래프의 절반이 빈 칸이 된다 */
function niceScale(max, ticks) {
  const rough = Math.max(max, 1) / ticks;
  const mag = 10 ** Math.floor(Math.log10(rough));
  const norm = rough / mag;
  const step = Math.max(1, (norm <= 1.5 ? 1 : norm <= 3 ? 2 : norm <= 7 ? 5 : 10) * mag);
  return { step, top: Math.max(max, 1) * 1.04 };
}

export function tickLabel(date, intervalSec, spanSec) {
  const d = new Date(date);
  const p = (n) => String(n).padStart(2, '0');
  const day = `${p(d.getMonth() + 1)}-${p(d.getDate())}`;   // 표의 시각과 같은 모양
  if (intervalSec >= 86400) return day;
  if (spanSec > 36 * 3600) return `${day} ${p(d.getHours())}:${p(d.getMinutes())}`;
  return `${p(d.getHours())}:${p(d.getMinutes())}${intervalSec < 60 ? `:${p(d.getSeconds())}` : ''}`;
}

// ------------------------------------------------------------- 누적 막대
/**
 * 시간대별 누적 막대.
 * @param {HTMLElement} el
 * @param {{buckets:string[], intervalSec:number, series:{key,label,color,values:number[]}[],
 *          height?:number, marks?:{at:string, label:string, color:string}[], cursor?:{at?:string|null, focus?:boolean},
 *          onSelect?:(range:{since:string,until:string})=>void}} opt
 *   series 순서 = 아래에서 위로 쌓는 순서
 *   marks  = 그래프 위의 줄에 찍는 시각 (개체 페이지: 알림이 난 때). 한 칸에 여럿이면 앞에 준 것의 색
 *   cursor = 키보드로 고르던 칸 {at, focus}. 실시간으로 다시 그리는 쪽이 복사해 두었다가 다시 준다 — 초점과 고른 칸이 이어진다
 */
export function columnChart(el, opt) {
  const { buckets, intervalSec, series, onSelect, marks = [], cursor = {} } = opt;
  const height = Number(opt.height) || 200;   // 옛 대시보드 JSON 의 글자 높이도 숫자로 — 글자 그대로면 svg height="…" 에서 태그로 새어 나왔다(재현)
  if (!buckets.length || !series.some((s) => s.values.some((v) => v > 0))) {
    el._ro?.disconnect();
    el.innerHTML = '<div class="empty">이 기간에 데이터가 없습니다.</div>';
    return;
  }
  el.classList.add('chart-wrap');
  const spanSec = buckets.length * intervalSec;
  let drawn = null;   // 폭이 바뀌어 다시 그릴 때의 앞 그림

  observeWidth(el, (width) => {
    const n = buckets.length;
    const totals = buckets.map((_, i) => series.reduce((a, s) => a + (s.values[i] || 0), 0));
    const { step, top } = niceScale(Math.max(...totals), height < 180 ? 2.5 : 3.5);   // 낮은 차트는 눈금도 적게
    const labels = marks.length ? ['알림'] : [];
    for (let v = 0; v <= top; v += step) labels.push(fmtCompact(v));
    const M = { top: marks.length ? 24 : 7, right: 0, bottom: 20, left: axisWidth(labels) };
    const pw = width - M.left - M.right;
    const ph = height - M.top - M.bottom;
    const y = (v) => M.top + ph - (v / top) * ph;
    const band = pw / n;

    let s = '';
    for (let v = 0; v <= top; v += step) {
      const yy = Math.round(y(v)) + 0.5;
      s += html`<line class="${v === 0 ? 'base-line' : 'grid-line'}" x1="${M.left}" x2="${width - M.right}" y1="${yy}" y2="${yy}"/>`;
      s += html`<text class="tick" x="${M.left - 8}" y="${yy}" text-anchor="end" dominant-baseline="middle">${fmtCompact(v)}</text>`;
    }
    // 알림이 난 때: 위의 줄에 한 칸에 하나씩. 로그의 오르내림과 같은 시간축에서 견준다
    const first = Date.parse(buckets[0]);
    const marked = new Map();
    for (const m of marks) {
      const i = Math.floor((Date.parse(m.at) - first) / (intervalSec * 1000));
      if (i >= 0 && i < n) marked.set(i, [...(marked.get(i) ?? []), m]);
    }
    if (marks.length) s += html`<text class="tick" x="${M.left - 8}" y="8" text-anchor="end" dominant-baseline="middle">알림</text>`;
    marked.forEach((list, i) => {
      const x = Math.round(M.left + i * band + band / 2);
      s += html`<path class="mark" d="M${x - 4} 3h8l-4 8z" fill="${list[0].color}"/>`;
    });
    s += html`<rect class="hover-band" x="0" y="${M.top}" width="${band}" height="${ph}" visibility="hidden"/>`;
    s += html`<rect class="sel-band" x="0" y="${M.top}" width="${band}" height="${ph}" visibility="hidden"/>`;

    buckets.forEach((_, i) => {
      const [x, w] = columnAt(M.left, band, i);
      for (const r of stackColumn(series.map((se) => ({ v: se.values[i] || 0, color: se.color })), M.top + ph, ph / top)) {
        s += html`<rect class="bar" x="${x}" y="${r.y}" width="${w}" height="${r.h}" fill="${r.color}"/>`;
      }
    });

    const maxLabels = Math.max(2, Math.floor(pw / 90));
    const every = Math.ceil(n / maxLabels);
    for (let i = 0; i < n; i += every) {
      const label = tickLabel(buckets[i], intervalSec, spanSec);
      const half = label.length * 3.4;   // 날짜까지 적은 마지막 눈금이 카드 밖으로 나가지 않게 (11px 숫자 한 글자 약 6.8px)
      s += html`<text class="tick" x="${Math.round(Math.min(M.left + i * band + band / 2, width - half))}" y="${height - 4}" text-anchor="middle">${label}</text>`;
    }
    buckets.forEach((_, i) => {
      s += html`<rect class="hit" data-i="${i}" x="${M.left + i * band}" y="0" width="${band}" height="${M.top + ph}"/>`;
    });

    const kept = drawn && drawn === document.activeElement ? { focus: true, at: cursor.at } : null;   // 지우는 순간 blur 가 와서 고르던 칸을 잊는다
    const sum = fmtNum(totals.reduce((a, b) => a + b, 0));
    el.innerHTML = html`<svg class="chart${onSelect ? ' selectable' : ''}" width="${width}" height="${height}" ${onSelect
      ? html`tabindex="0" role="slider" aria-valuemin="1" aria-valuemax="${n}" aria-valuenow="${n}" aria-valuetext="선택한 시간대 없음" aria-label="시간대별 건수, 합계 ${sum}건. 좌우 화살표로 시간대를 고르고 Enter로 검색"`
      : html`role="img" aria-label="시간대별 건수, 합계 ${sum}건"`}>${raw(s)}</svg>`;   // s 는 위의 html`` 조각뿐
    const svg = el.firstElementChild;
    drawn = svg;
    if (kept) Object.assign(cursor, kept);
    const hoverBand = svg.querySelector('.hover-band');
    const slotOf = (i) => [new Date(buckets[i]), new Date(Date.parse(buckets[i]) + intervalSec * 1000)];

    function show(i, x, y) {
      hoverBand.setAttribute('x', M.left + i * band);
      hoverBand.setAttribute('visibility', 'visible');
      const [start, end] = slotOf(i);
      const rows = [...series].reverse().filter((se) => se.values[i] > 0);
      const alerts = marked.get(i) ?? [];
      tooltip.show(html`
        <div class="tt-title">${fmtTime(start, { seconds: false })} – ${fmtTime(end, { seconds: false, date: false })}</div>
        ${rows.map((se) => html`<div class="tt-row"><span class="sw" style="background:${se.color}"></span>${se.label}<span class="v">${fmtNum(se.values[i])}</span></div>`)}
        ${rows.length === 1 ? '' : html`<div class="tt-row tt-total">합계<span class="v">${fmtNum(totals[i])}</span></div>`}
        ${alerts.length ? html`<div class="tt-total">${alerts.slice(0, 4).map((m) => html`<div>알림: ${m.label}</div>`)}${alerts.length > 4 ? html`<div>외 ${fmtNum(alerts.length - 4)}건</div>` : ''}</div>` : ''}
        ${onSelect ? html`<div class="muted tt-hint">클릭하여 이 시간대 검색</div>` : ''}
      `, x, y);
    }
    const hide = () => { hoverBand.setAttribute('visibility', 'hidden'); tooltip.hide(); };
    svg.addEventListener('mousemove', (ev) => {
      const i = ev.target.dataset?.i;
      if (i !== undefined) show(Number(i), ev.clientX, ev.clientY);
    });
    svg.addEventListener('mouseleave', hide);

    if (onSelect) {
      // 키보드: 좌우로 칸, Enter 로 그 시간대. 검색 화면의 그래프(loghist.js)와 같은 조작
      const point = () => {
        const i = buckets.indexOf(cursor.at);
        if (i < 0) { hide(); return; }
        const box = svg.getBoundingClientRect();
        show(i, box.left + M.left + (i + 0.5) * band, box.top + M.top + ph);
        svg.setAttribute('aria-valuenow', i + 1);
        svg.setAttribute('aria-valuetext', `${slotOf(i).map((t) => fmtTime(t, { seconds: false })).join(' – ')}, ${fmtNum(totals[i])}건`);
      };
      svg.addEventListener('keydown', (ev) => {
        const move = { ArrowLeft: -1, ArrowRight: 1, Home: -n, End: n }[ev.key];
        const at = buckets.indexOf(cursor.at);
        if (move && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
          cursor.at = buckets[Math.max(0, Math.min(n - 1, at < 0 ? (ev.key === 'Home' ? 0 : n - 1) : at + move))];
          point();
        } else if (ev.key === 'Enter' && at >= 0) {
          const [start, end] = slotOf(at);
          hide();
          onSelect({ since: start.toISOString(), until: end.toISOString() });
        } else if (ev.key === 'Escape' && at >= 0) {
          cursor.at = null;
          hide();
        } else return;
        ev.preventDefault();
      });
      svg.addEventListener('blur', () => { cursor.at = null; hide(); });
      if (cursor.focus) { cursor.focus = false; svg.focus({ preventScroll: true }); point(); }
    }
    if (onSelect) {
      // 끌어 고르기 (B-65 3단계): 누른 막대부터 놓은 막대까지. 누르고 바로 놓으면 그 막대 하나(예전 클릭과 같음).
      // 포인터를 잡아 두고 x 좌표로 칸을 정한다 — 터치에서는 손가락이 막대 밖으로 나가도 이어진다(세로 끌기는 화면 스크롤, CSS pan-y)
      const selBand = svg.querySelector('.sel-band');
      const at = (ev) => Math.max(0, Math.min(n - 1, Math.floor((ev.clientX - svg.getBoundingClientRect().left - M.left) / band)));
      const range = (a, b) => {
        const lo = Math.min(a, b), hi = Math.max(a, b);
        return [lo, hi, new Date(buckets[lo]), new Date(new Date(buckets[hi]).getTime() + intervalSec * 1000)];
      };
      let anchor = null;
      svg.addEventListener('pointerdown', (ev) => {
        if (ev.button !== 0 || ev.target.dataset?.i === undefined) return;
        anchor = Number(ev.target.dataset.i);
        svg.setPointerCapture(ev.pointerId);
        el.dataset.dragging = '1';   // 실시간 위젯이 끄는 동안 다시 그리지 않게 (다시 그리면 끌던 것이 사라진다)
      });
      svg.addEventListener('pointermove', (ev) => {
        if (anchor === null) return;
        const [lo, hi, start, end] = range(anchor, at(ev));
        selBand.setAttribute('x', M.left + lo * band);
        selBand.setAttribute('width', (hi - lo + 1) * band);
        selBand.setAttribute('visibility', 'visible');
        if (hi > lo) {
          tooltip.show(html`<div class="tt-title">${fmtTime(start, { seconds: false })} – ${fmtTime(end, { seconds: false, date: start.toDateString() !== end.toDateString() })}</div>
            <div class="tt-row tt-total">합계<span class="v">${fmtNum(totals.slice(lo, hi + 1).reduce((a, b) => a + b, 0))}</span></div>`, ev.clientX, ev.clientY);
        }
      });
      const finish = (ev, apply) => {
        if (anchor === null) return;
        const [, , start, end] = range(anchor, at(ev));
        anchor = null;
        delete el.dataset.dragging;
        selBand.setAttribute('visibility', 'hidden');
        tooltip.hide();
        if (apply) onSelect({ since: start.toISOString(), until: end.toISOString() });
      };
      svg.addEventListener('pointerup', (ev) => finish(ev, true));
      svg.addEventListener('pointercancel', (ev) => finish(ev, false));
    }
  });
}

/** 범례 겸 합계: 2개 이상 계열일 때만. items = [{label, color, total}] */
export function legend(items) {
  if (items.length < 2) return '';
  return html`<div class="legend">${items.map((it) => html`
    <span class="legend-item"><span class="sw" style="background:${it.color}"></span>${it.label}
      ${it.total != null ? html`<span class="v">${fmtCompact(it.total)}</span>` : ''}</span>`)}</div>`;
}

// ------------------------------------------------------------ 가로 막대 목록
/**
 * 한 줄 = 이름, 건수, 막대. 건수의 오른쪽 끝과 막대의 왼쪽 끝이 모든 줄에서 같은 선이라 수와 길이를 함께 견준다
 * @param {{label, sub?, value:number, color?:string, title?:string, raw?:unknown}[]} rows raw 가 null 이면 (없음) 줄 — 누를 수 없다
 * @param {(row, index) => void} onClick
 */
export function barList(el, rows, onClick) {
  if (!rows.length) {
    el.innerHTML = '<div class="empty">데이터가 없습니다.</div>';
    return;
  }
  const max = Math.max(...rows.map((r) => r.value), 1);
  el.innerHTML = html`<div class="barlist">${rows.map((r, i) => html`
    <button type="button" class="bl-row" data-i="${i}" data-key="${r.key ?? i}" title="${r.title ?? ''}" ${r.raw === null ? 'disabled' : ''}>
      <span class="bl-label">${r.label}${r.sub ? html` <span class="sub">${r.sub}</span>` : ''}</span>
      <span class="bl-value">${fmtNum(r.value)}<span class="sr-only">건</span></span>
      <span class="bl-track"><span class="bl-bar" style="width:${(r.value / max) * 100}%"></span></span>
    </button>`)}</div>`;
  // 색은 style 글에 넣지 않는다 — '; position:fixed' 를 덧붙인 색이 화면을 통째로 덮었다(재현). 이 길은 색 하나만 받는다
  el.querySelectorAll('.bl-bar').forEach((bar, i) => { if (rows[i].color) bar.style.backgroundColor = rows[i].color; });
  if (onClick) {
    el.querySelectorAll('.bl-row').forEach((btn) => {
      btn.addEventListener('click', () => onClick(rows[Number(btn.dataset.i)], Number(btn.dataset.i)));
    });
  }
}

// --------------------------------------------------------------- 숫자 밑의 작은 막대
/** 구간마다 막대 하나 — 건수라서 이어진 선이 아니라 큰 차트와 같은 막대로. 바닥선은 그리는 쪽의 선을 쓴다. 마지막 막대(지금)만 또렷하게 */
export function sparkline(values, color = 'var(--data)', most = values?.length) {
  if (!values?.length) return '';
  const k = Math.ceil(values.length / most);   // 좁은 자리에서는 이웃한 칸을 묶어 막대 수를 줄인다 — 1px 도 안 되는 틈은 얼룩으로 보인다
  // 합이 아니라 칸마다의 평균: 마지막 묶음은 칸이 모자랄 수 있어, 합으로 그리면 늘 '방금 반으로 줄었다'로 보인다
  const means = Array.from({ length: Math.ceil(values.length / k) }, (_, i) => {
    const group = values.slice(i * k, (i + 1) * k);
    return group.reduce((a, b) => a + b, 0) / group.length;
  });
  const max = Math.max(...means) || 1;
  const step = 100 / means.length;
  return html`<svg viewBox="0 0 100 32" preserveAspectRatio="none" shape-rendering="crispEdges" aria-hidden="true">${
    means.map((v, i) => {
      if (v <= 0) return '';
      const h = Math.max(1.5, (v / max) * 32);
      return html`<rect x="${(i * step).toFixed(2)}" y="${(32 - h).toFixed(2)}" width="${(step * 0.8).toFixed(2)}" height="${h.toFixed(2)}" fill="${color}"${i === means.length - 1 ? '' : html` opacity="0.5"`}/>`;
    })}</svg>`;
}
