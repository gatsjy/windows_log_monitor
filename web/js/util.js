// 공용 유틸: 안전한 HTML 템플릿, 숫자/시간 포맷, 라우팅 헬퍼.

/** html`` 결과물. 문자열로 쓰면 그대로 HTML 이 된다 (innerHTML = html`...`). */
export class SafeHTML {
  constructor(s) { this.s = s; }
  toString() { return this.s; }
}

/** 이미 안전하다고 확인된 문자열을 이스케이프 없이 넣을 때 */
export const raw = (s) => new SafeHTML(String(s ?? ''));

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ESC[c]);

function part(v) {
  if (v == null || v === false) return '';
  if (v instanceof SafeHTML) return v.s;
  if (Array.isArray(v)) return v.map(part).join('');
  return esc(v);
}

/** 템플릿 안의 값은 자동 이스케이프된다. 중첩 html`` 은 그대로 들어간다. */
export function html(strings, ...values) {
  let out = strings[0];
  // 거짓은 빈 글이 되지만(조건 && html``) aria-pressed="" 는 '꺼짐'이 아니라 '속성 없음'으로 읽힌다 — aria-* 값이면 글자 false 로
  values.forEach((v, i) => { out += (v === false && /\saria-[a-z]+="$/.test(strings[i]) ? 'false' : part(v)) + strings[i + 1]; });
  return new SafeHTML(out);
}

// ------------------------------------------------------------- numbers
const nf = new Intl.NumberFormat('ko-KR');
const compact = new Intl.NumberFormat('ko-KR', { notation: 'compact', maximumFractionDigits: 1 });

export const fmtNum = (n) => (n == null ? '–' : nf.format(n));
/** 1만 이상은 '1.2만' 처럼 줄여서 */
export const fmtCompact = (n) => (n == null ? '–' : Math.abs(n) < 10000 ? nf.format(n) : compact.format(n));

// --------------------------------------------------------------- times
const pad = (n) => String(n).padStart(2, '0');

/** 브라우저 시간대 기준 'YYYY-MM-DD HH:mm:ss' */
export function fmtTime(value, { seconds = true, date = true } = {}) {
  if (!value) return '–';
  const d = value instanceof Date ? value : new Date(value);
  const day = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}${seconds ? ':' + pad(d.getSeconds()) : ''}`;
  return date ? `${day} ${time}` : time;
}

/** 표에 쓰는 시각 — 고정폭 숫자·같은 색으로 줄끼리 자리가 맞는다 (app.css .ts). 문장 안의 시각은 fmtTime 그대로 */
export const ts = (value, opt) => (value ? html`<time class="ts">${fmtTime(value, opt)}</time>` : '–');

/** 기계가 남긴 글만 고정폭으로. 한글이 섞인 글('관리 작업')은 고정폭 글꼴에 한글이 없어 자리가 벌어진다 */
export const mono = (text) => (/[ㄱ-힣]/.test(String(text ?? '')) ? 'plain' : 'mono');

/** 날짜로 묶은 줄의 머리: '오늘 2027-01-01 (금)', '어제 …'. @param {string} day 브라우저 시간대의 'YYYY-MM-DD' */
export function dayLabel(day) {
  const week = '일월화수목금토'[new Date(`${day}T12:00:00`).getDay()] ?? '';
  const near = { [fmtTime(new Date()).slice(0, 10)]: '오늘', [fmtTime(new Date(Date.now() - 86400000)).slice(0, 10)]: '어제' }[day];
  return html`${near ? html`<b>${near}</b> ` : ''}${day}${week ? ` (${week})` : ''}`;
}

/** 규칙 태그 하나를 고리 배지로: 'MITRE T1110' → T1110(기법 색), 'ISMS 2.11.5' → 2.11.5(항목 색), 그 밖은 글 그대로. 전체 글은 title 로 */
export function ruleTag(tag) {
  const [, kind, id] = /^(MITRE|ISMS(?:-P)?)\s+(\S+)$/i.exec(tag) ?? [];
  if (!kind) return html`<span class="tag">${tag}</span>`;
  const mitre = kind.toUpperCase() === 'MITRE';
  return html`<span class="tag ${mitre ? 'mitre' : 'isms'}" title="${mitre ? `MITRE ATT&CK ${id}` : `ISMS-P ${id}`}">${id}</span>`;
}

/** 처리 단계 (처리 안 됨 → 확인 → 해결, 작성 → 서명 → 승인). now = 지금 단계의 번호, 앞 단계는 지난 것으로 그린다.
 *  @param {{label: string, note?: unknown}[]} steps note = 누가·언제 (한 줄) */
export const stepper = (steps, now, tone = '') => html`<ol class="steps ${tone}">${steps.map((st, i) => html`<li class="${i < now ? 'past' : i === now ? 'now' : ''}" ${i === now ? html`aria-current="step"` : ''}><b>${st.label}</b>${st.note ? html`<span>${st.note}</span>` : ''}</li>`)}</ol>`;

let locks = 0;
/** 뒤 화면의 스크롤을 잠근다(수정 패널·확인 창). 돌려준 함수를 부르면 풀린다 — 패널 위에 확인 창이 겹쳐도 마지막 것이 닫힐 때.
 *  막대가 사라진 폭(--sbw)을 채워 뒤 화면이 옆으로 튀지 않게 한다 */
export function lockScroll() {
  if (!locks) document.body.style.setProperty('--sbw', `${innerWidth - document.documentElement.clientWidth}px`);
  locks += 1;
  document.body.classList.add('locked');
  let held = true;
  return () => {
    if (!held) return;
    held = false;
    locks -= 1;
    if (!locks) document.body.classList.remove('locked');
  };
}

/** 창이 열린 동안 나머지 화면을 누르거나 Tab 으로 갈 수 없게 한다 (토스트·로그인 화면은 그대로). 돌려주는 함수로 푼다 */
export function isolate(el) {
  const rest = [...document.body.children].filter((x) => x !== el && !x.inert && !x.matches('script, #auth-root, #tooltip, .toast-container'));
  rest.forEach((x) => { x.inert = true; });
  return () => rest.forEach((x) => { x.inert = false; });
}

/** 저장·삭제한 뒤 목록을 다시 그려도 키보드 초점이 그 줄이나 누르던 단추에 남게. reload = 다시 그리는 함수 */
export async function keepPlace(root, reload) {
  const at = root.contains(document.activeElement) ? document.activeElement : null;
  const holder = at?.closest('[data-edit], [data-id], [data-add]');
  const attr = holder && ['data-edit', 'data-id', 'data-add'].find((n) => holder.hasAttribute(n));
  const where = attr ? `[${attr}="${CSS.escape(holder.getAttribute(attr))}"]` : at?.name ? `[name="${CSS.escape(at.name)}"]` : at?.type === 'submit' ? '[type="submit"]' : '';
  await reload();
  if (!where || document.activeElement !== document.body) return;
  const next = root.querySelector(where);
  (next?.matches('tr') ? next.querySelector('.row-open') : next)?.focus({ preventScroll: true });
}

/** 글자의 방향을 뒤집는 보이지 않는 문자를 눈에 보이게 — 이 문자를 넣은 'report[U+202E]gnp.exe' 는 화면에 'reportexe.png' 로 보인다 */
export const visible = (text) => String(text ?? '').replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase()}]`);

/** 옆으로 미는 줄(막대를 숨긴 것)을 마우스 휠로도 밀게 */
export function wheelX(el) {
  el.addEventListener('wheel', (e) => {
    if (!e.deltaY || e.deltaX || e.ctrlKey) return;
    const before = el.scrollLeft;
    el.scrollLeft += e.deltaY;
    if (el.scrollLeft !== before) e.preventDefault();
  }, { passive: false });
}

export function fmtRelative(value) {
  if (!value) return '–';
  const s = (Date.now() - new Date(value).getTime()) / 1000;
  if (s < 0) return '방금';
  if (s < 10) return '방금';
  if (s < 60) return `${Math.floor(s)}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}

export function fmtDuration(sec) {
  if (sec < 60) return `${sec}초`;
  if (sec < 3600) return `${Math.round(sec / 60)}분`;
  if (sec < 86400) return `${Math.round(sec / 3600)}시간`;
  return `${Math.round(sec / 86400)}일`;
}

export const TIME_RANGES = [
  ['15m', '최근 15분'], ['1h', '최근 1시간'], ['6h', '최근 6시간'], ['24h', '최근 24시간'],
  ['7d', '최근 7일'], ['30d', '최근 30일'], ['90d', '최근 90일'],
];
export const rangeLabel = (v) => (TIME_RANGES.find(([k]) => k === v) || [, v])[1];

// -------------------------------------------------------------- misc
export function debounce(fn, ms = 300) {
  let t;
  return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
}

/** 빈 값을 뺀 쿼리 문자열 */
export function qs(params = {}) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    sp.set(k, Array.isArray(v) ? v.join(',') : v);
  }
  return sp.toString();
}

/** 다른 화면으로 이동: navigate('events', { host: 'WEB-01' }) */
export function navigate(view, params = {}) {
  const q = qs(params);
  location.hash = `#/${view}${q ? '?' + q : ''}`;
}

/** 현재 화면에 머물면서 주소창의 파라미터만 바꾼다 (화면 재마운트 없음) */
export function replaceParams(view, params = {}) {
  const q = qs(params);
  history.replaceState(history.state, '', `#/${view}${q ? '?' + q : ''}`);   // pushParams 가 남긴 구간을 지우지 않게
}

/** 화면에 머물면서 기록을 하나 더한다 — 브라우저 '뒤로'가 이전 조건으로 (hashchange → 다시 마운트). left = 떠나는 구간 {since, until} */
export function pushParams(view, params, left) {
  const q = qs(params);
  history.pushState({ ranges: [...pastRanges(), left] }, '', `#/${view}${q ? '?' + q : ''}`);
}
/** 좁혀 온 구간들(먼저 본 것부터). 새로 고쳐도 남는다 */
export const pastRanges = () => history.state?.ranges ?? [];
export function popRange() {
  const all = pastRanges();
  history.replaceState({ ...history.state, ranges: all.slice(0, -1) }, '');
  return all.at(-1);
}

export const tzOffset = () => -new Date().getTimezoneOffset();

/** 개체 페이지 주소 (B-67): kind = host | user | ip. 값에 '/'·'?'·'#' 가 있어도 한 조각으로 */
export const ENTITY_LABELS = { host: 'PC', user: '계정', ip: 'IP' };
export const entityHash = (kind, value) => `#/entity/${kind}/${encodeURIComponent(value)}`;

/** localStorage 는 사생활 보호 모드 등에서 실패할 수 있다 */
export const store = {
  get(key, fallback = null) { try { const v = localStorage.getItem(key); return v == null ? fallback : JSON.parse(v); } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* 무시 */ } },
};

export function errorBox(err) {
  return html`<div class="error-box" role="alert">${err?.message || String(err)}</div>`;
}

export { alertModal, confirmModal, promptModal, toast } from './dialog.js';
