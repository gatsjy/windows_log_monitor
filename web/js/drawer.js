// 오른쪽에서 열리는 상세 패널 + 이벤트 상세 보기.
// 두 가지로 열린다: 설정·편집은 화면을 덮는 패널(overlay), 이벤트 상세는 목록 옆에 붙는 패널(dock) — 목록을 보며 다음 로그로 넘어간다.
import * as api from './api.js';
import { can } from './auth.js';
import { eventDoc } from './catalog.js';
import { eventXml } from './eventxml.js';
import { icon } from './icons.js';
import { jsonView } from './jsonview.js';
import { LEVELS, categoryLabel, eventBadge, levelBadge, sourceLabel } from './levels.js';
import { parsedValues } from './logviews.js';
import { closePopover, openPopover } from './popover.js';
import { accountKey, addTerm, aliasPath, formatTerm, parseTerms } from './querylang.js';
import { runTest } from './ruletest.js';
import { searchContext as currentSearch } from './searchctx.js';
import { ENTITY_LABELS, entityHash, errorBox, fmtNum, fmtRelative, fmtTime, html, isolate, lockScroll, navigate, toast, ts, visible } from './util.js';

// 이벤트 검색·실시간 화면이 열려 있으면 상세 패널의 값에서 지금 검색을 '좁히기'(조건 추가)·'제외'(-조건)할 수 있다 (B-01, searchctx.js)
export { setSearchContext } from './searchctx.js';

let current = null;
let opener = null;   // 덮는 패널을 연 단추 — 닫으면 초점을 돌려준다

const INT_KEYS = new Set(['event_id', 'level']);

/** {host: 'WEB-01'} 같은 옛 조건 → 문장 term. 문장으로 쓸 수 없는 원본 경로면 null */
function termOf(filter) {
  const [[key, value]] = Object.entries(filter);
  const term = key.startsWith('f.')
    ? { key: 'f', path: key.slice(2).split('.'), values: [String(value)], neg: false }
    : { key, path: [], values: [INT_KEYS.has(key) ? Number(value) : String(value)], neg: false };
  // 문장으로 쓴 뒤 다시 읽어 '같은 조건'일 때만 (경로에 ':' 가 든 원본 키 등은 문장으로 못 써서 옛 f. 검색만)
  try {
    const parsed = parseTerms(formatTerm(term));
    const p = parsed[0];
    if (/[\r\n]/.test(String(value))) return null;   // 한 줄 입력 칸을 거치며 줄바꿈이 띄어쓰기로 바뀐다 — 다른 조건이 된다
    const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
    return parsed.length === 1 && p.key === term.key && same(p.path, term.path) && same(p.values, term.values) ? term : null;
  } catch {
    return null;
  }
}

const isWide = () => window.matchMedia('(min-width: 1240px)').matches;   // 패널이 목록 옆에 붙는 폭 (app.css .drawer.dock)

/** 이 값으로 할 수 있는 것. 문장으로 쓸 수 없는 값(빈 값·아주 긴 값·줄바꿈)은 검색 화면에서 더하거나 뺄 수 없다 — 단추를 두면 지금 검색을 통째로 갈아 치운다(검토에서 재현) */
const canAct = (kind, filter) => Boolean(termOf(filter)) || (kind === 'narrow' && !currentSearch() && canSearch(filter));
/** 이 값 하나로 검색을 열 수 있나 (빈 값은 조건이 되지 않고, 줄바꿈은 문장에 남지 않는다) */
const canSearch = (filter) => { const v = String(Object.values(filter)[0]); return v !== '' && !/[\r\n]/.test(v); };

/** 값 옆의 + (포함)·− (제외). 검색 화면이면 지금 문장에 더하고, 아니면 그 조건으로 검색을 연다 */
function plusMinus(filter, label) {
  const inSearch = Boolean(currentSearch());
  const enc = JSON.stringify(filter);
  return html`${canAct('narrow', filter) ? html`<button type="button" class="btn ghost icon" data-act="narrow" data-filter="${enc}" aria-label="${label} 포함" title="${inSearch ? '포함' : '이 값으로 검색'}">${icon('plus')}</button>` : ''}${
    canAct('exclude', filter) ? html`<button type="button" class="btn ghost icon" data-act="exclude" data-filter="${enc}" aria-label="${label} 제외" title="${inSearch ? '제외' : '제외하고 검색'}">${icon('minus')}</button>` : ''}`;
}

function act(kind, filter) {
  const term = termOf(filter);
  const ctx = currentSearch();
  if (kind === 'only' && term?.key === 'account') { searchBy({ query: formatTerm(term) }); return; }   // account 는 주소 파라미터가 없다
  if (kind === 'only' || !term) { searchBy(filter); return; }
  if (!ctx) {
    if (kind === 'exclude') searchBy({ query: formatTerm({ ...term, neg: true }) });
    else if (term.key === 'account') searchBy({ query: formatTerm(term) });
    else searchBy(filter);
    return;
  }
  // 고치던 틀린 문장이 있으면 덮지 않는다 — 화면이 알린다(applySentence). 그때는 패널도 그대로
  let next;
  try { next = addTerm(ctx.query(), kind === 'exclude' ? { ...term, neg: true } : term); } catch {
    toast('검색 문장의 오류를 수정하세요.', { type: 'error' });
    return;
  }
  // 목록 옆에 붙은 패널은 열어 둔다 — 조건을 이어서 더할 수 있게. 목록을 덮는 좁은 화면에서는 결과가 보이게 닫는다
  if (!isWide() && !ctx.broken?.()) closeDrawer();
  ctx.apply(next);
}

/** 값을 눌렀을 때의 메뉴: 이 값만 검색 · 포함 · 제외 · 복사 */
function pickMenu(anchor, filter, text) {
  const inSearch = Boolean(currentSearch());
  const term = termOf(filter);
  const pop = openPopover(anchor, html`<div class="pop-menu ins-menu"><code>${text}</code>
    ${canSearch(filter) ? html`<button type="button" class="pop-item" data-m="only">${inSearch ? '이 값만 검색' : '이 값으로 검색'}</button>` : ''}
    ${inSearch && term ? html`<button type="button" class="pop-item" data-m="narrow">검색 문장에 추가</button>` : ''}
    ${term ? html`<button type="button" class="pop-item" data-m="exclude">${inSearch ? '검색 문장에서 제외' : '제외하고 검색'}</button>` : ''}
    <button type="button" class="pop-item" data-m="copy">값 복사</button></div>`, { label: '값으로 검색', width: 236 });
  pop?.querySelector('button').focus();
  pop?.addEventListener('click', async (e) => {
    const kind = e.target.closest('[data-m]')?.dataset.m;
    if (!kind) return;
    closePopover();
    if (kind !== 'copy') { act(kind, filter); return; }
    try { await navigator.clipboard.writeText(String(Object.values(filter)[0])); toast('복사했습니다.', { type: 'success' }); } catch { toast('복사하지 못했습니다.', { type: 'error' }); }
  });
}

export function closeDrawer() {
  const close = current;
  current = null;
  close?.();
}

/**
 * dock: 목록 옆에 붙는 패널 — 화면을 가리지 않고 본문이 그만큼 좁아진다(좁은 화면에서는 위에 겹친다).
 * @returns {HTMLElement} 본문 요소
 */
export function openDrawer({ title, subtitle = '', actions = '', dock = false }) {
  if (!document.activeElement?.closest('#drawer-root')) opener = document.activeElement;
  const from = opener;
  const still = dock && Boolean(document.querySelector('.drawer.dock'));   // 다음 로그로 넘어갈 때마다 미끄러져 들어오지 않게
  closeDrawer();
  const root = document.getElementById('drawer-root');
  root.innerHTML = html`
    ${dock ? '' : html`<div class="drawer-overlay"></div>`}
    <aside class="drawer${dock ? ' dock' : ''}${still ? ' still' : ''}" role="${dock ? 'complementary' : 'dialog'}" aria-label="${title}" ${dock ? '' : html`aria-modal="true" tabindex="-1"`}>
      <div class="drawer-head">
        <div class="drawer-title"><h2>${title}</h2>${subtitle ? html`<div class="page-sub">${subtitle}</div>` : ''}</div>
        <div class="toolbar">${actions}<button class="btn ghost sm icon" type="button" data-close aria-label="닫기" title="닫기 (Esc)">${icon('close', 18)}</button></div>
      </div>
      <div class="drawer-body"></div>
    </aside>`;
  document.body.classList.toggle('docked', dock);
  const unlock = dock ? null : lockScroll();   // 뒤 화면의 막대와 패널의 막대가 나란히 두 줄 보였다
  const release = dock ? null : isolate(root);   // 덮는 패널이 열린 동안 Tab 이 뒤 화면의 단추로 가지 않게
  // 안의 입력 칸이 Esc 를 이미 썼으면(자동완성 닫기·되돌리기) 패널은 닫지 않는다
  const onKey = (ev) => { if (ev.key === 'Escape' && !ev.defaultPrevented) closeDrawer(); };
  document.addEventListener('keydown', onKey);
  root.querySelector('.drawer-overlay')?.addEventListener('click', closeDrawer);
  root.querySelector('[data-close]').addEventListener('click', closeDrawer);
  current = () => { document.removeEventListener('keydown', onKey); document.body.classList.remove('docked'); unlock?.(); release?.(); root.innerHTML = '';
    if (dock || document.activeElement !== document.body) return;
    // 뒤의 목록이 그 사이 다시 그려졌으면 같은 줄을 찾는다
    const back = from?.isConnected ? from : from?.dataset?.key && [...document.querySelectorAll('[data-key]')].find((x) => x.dataset.key === from.dataset.key);
    if (back) back.focus({ preventScroll: true }); };
  if (!dock) root.querySelector('.drawer').focus({ preventScroll: true });   // 옆에 붙는 패널은 초점을 옮기지 않는다 — 목록에서 ↑↓ 로 넘긴다
  return root.querySelector('.drawer-body');
}

function searchBy(params) {
  closeDrawer();
  navigate('events', params);
}

// 앞뒤 로그 (B-61): 같은 PC(·소스)에서 이 로그 바로 앞·뒤. 누를 때만 불러온다 — 사용자·IP 가 보이는 조회라 접속기록에 남고(서버),
// 상세를 열 때마다 이웃까지 읽지 않게. 행을 누르면 그 로그의 상세로
const CONTEXT_PAGE = 10;

function contextLogs(body, ev) {
  const box = body.querySelector('[data-ctx]');
  const state = { same: 'host', before: [], after: [], more: { before: null, after: null }, open: false };
  const seg = body.querySelector('[data-ctx-same]');

  async function page(direction, cursor) {
    return api.get(`/api/events/${ev.id}/context`, { direction, same: state.same, limit: CONTEXT_PAGE, cursor });
  }
  async function load() {
    box.innerHTML = '<div class="skeleton"></div>';
    try {
      const [before, after] = await Promise.all([page('before'), page('after')]);
      Object.assign(state, { before: before.items, after: after.items, open: true,
        more: { before: before.next_cursor, after: after.next_cursor } });
      render();
    } catch (err) {
      box.innerHTML = errorBox(err);
    }
  }
  async function more(direction) {
    try {
      const res = await page(direction, state.more[direction]);
      state[direction] = [...state[direction], ...res.items];
      state.more[direction] = res.next_cursor;
      render();
    } catch (err) {
      box.insertAdjacentHTML('beforeend', errorBox(err));
    }
  }
  function render() {
    const rows = [...[...state.before].reverse(), { ...ev, base: true }, ...state.after];
    const edge = (direction, label, none) => (state.more[direction]
      ? html`<button class="btn sm" type="button" data-ctx-more="${direction}">${label}</button>`
      : html`<span class="muted small">${none}</span>`);
    box.innerHTML = html`<div class="ctx-edge">${edge('before', `이전 ${CONTEXT_PAGE}건 더 보기`, '이전 로그가 없습니다.')}</div>
      <div class="table-wrap"><table class="table ctx-table"><tbody>${rows.map((r) => html`<tr class="${r.base ? 'ctx-base' : ''}"
          ${r.base ? '' : html`data-ctx-id="${r.id}" title="상세 보기" tabindex="0"`}>
        <td class="nowrap">${ts(r.ts)}</td><td>${levelBadge(r.level)}</td>
        <td class="nowrap ink-2">${sourceLabel(r.source)}${r.event_id != null ? ` · ${r.event_id}` : ''}</td>
        <td class="ctx-msg">${(r.message || '').slice(0, 160)}</td></tr>`)}</tbody></table></div>
      <div class="ctx-edge">${edge('after', `다음 ${CONTEXT_PAGE}건 더 보기`, '다음 로그가 없습니다.')}</div>`;
    box.querySelectorAll('[data-ctx-more]').forEach((b) => b.addEventListener('click', () => more(b.dataset.ctxMore)));
    box.querySelectorAll('[data-ctx-id]').forEach((tr) => tr.addEventListener('click', () => openEvent(Number(tr.dataset.ctxId))));
  }
  body.querySelector('[data-ctx-open]').addEventListener('click', load);
  seg.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
    state.same = b.dataset.v;
    seg.querySelectorAll('button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    if (state.open) load();
  }));
}

// 계정 잠김 원인 (B-68): 같은 사용자의 로그온 실패(4625·4771·4776)를 접속지·PC 마다. 헬프데스크가 4740 → 4771 → 4625 를 손으로 따라가던 것
const LOCKOUT_EVENTS = { 4625: '로그온 실패', 4771: 'Kerberos 사전 인증 실패', 4776: 'NTLM 인증 실패' };

// 규칙 시험 (B-52): 규칙 목록은 고를 때 한 번만 불러온다 (상세를 열 때마다 알림 설정을 읽지 않게)
function ruleTest(body, ev) {
  const select = body.querySelector('[data-rt-rule]');
  let loaded = false;
  select.addEventListener('focus', async () => {
    if (loaded) return;
    loaded = true;
    try {
      const cfg = await api.get('/api/alerts/config');
      const rules = cfg.rules.filter((r) => r.kind === 'count' || r.kind === 'new_terms');
      select.insertAdjacentHTML('beforeend', String(html`${rules.map((r) => html`<option value="${r.name}">${r.name}${r.enabled ? '' : ' (꺼짐)'}</option>`)}`));
    } catch (err) {
      body.querySelector('[data-rt-out]').innerHTML = errorBox(err);
    }
  });
  body.querySelector('[data-rt-run]').addEventListener('click', () => {
    if (!select.value) { select.focus(); return; }
    runTest(body.querySelector('[data-rt-out]'), { name: select.value, event_id: ev.id });
  });
}

async function lockoutCause(box, ev) {
  box.innerHTML = '<div class="skeleton"></div>';
  let res;
  try {
    res = await api.get(`/api/events/${ev.id}/lockout`);
  } catch (err) {
    box.innerHTML = errorBox(err);
    return;
  }
  box.innerHTML = res.items.length ? html`<p class="muted small">
      실패 횟수가 많은 순입니다. 이전 비밀번호가 저장된 메일 앱, 네트워크 드라이브, 예약 작업, 서비스 계정을 확인하세요.</p>
    <div class="table-wrap"><table class="table ctx-table"><thead><tr><th>접속지 IP</th><th>기록 PC</th><th>이벤트</th>
      <th class="r">횟수</th><th>처음</th><th>마지막</th></tr></thead>
      <tbody>${res.items.map((i) => html`<tr><td class="nowrap mono">${i.ip ?? html`<span class="muted">(없음)</span>`}</td>
        <td class="nowrap">${i.host}</td><td class="nowrap ink-2">${LOCKOUT_EVENTS[i.event_id] ?? i.event_id}</td>
        <td class="r num"><b>${fmtNum(i.n)}</b></td><td class="nowrap">${ts(i.first_ts)}</td>
        <td class="nowrap">${ts(i.last_ts)}</td></tr>`)}</tbody></table></div>`
    : html`<p class="muted">계정 잠금 전후(30분 전~5분 뒤)에 ${res.username} 계정의 로그온 실패가 없습니다. 도메인 컨트롤러의 감사 정책(Kerberos 인증, 자격 증명 확인)을 확인하세요.</p>`;
}

// Windows 보안 감사의 작업 범주(Task) — 이벤트 뷰어의 '작업 범주' 칸. 에이전트는 번호만 보낸다
const AUDIT_TASKS = {
  12544: '로그온', 12545: '로그오프', 12546: '계정 잠금', 12548: '특수 로그온', 13312: '프로세스 생성', 13313: '프로세스 종료',
  13568: '감사 정책 변경', 13824: '사용자 계정 관리', 13825: '컴퓨터 계정 관리', 13826: '보안 그룹 관리',
  14336: '자격 증명 확인', 14337: 'Kerberos 서비스 티켓', 14339: 'Kerberos 인증',
};
function taskCategory(ev) {
  const task = ev.raw?.Task;
  if (task == null || task === '' || Number(task) === 0) return null;
  const name = ev.provider === 'Microsoft-Windows-Security-Auditing' ? AUDIT_TASKS[task] : null;
  return name ? html`${name} <span class="muted mono">${task}</span>` : html`<span class="mono">${task}</span>`;
}

/** 누르면 잠깐 결과를 보이는 복사 단추. 글자 없는 단추는 그림만 바뀌므로 결과를 알림으로도 */
function bindCopy(btn, text) {
  const before = btn?.innerHTML;
  btn?.addEventListener('click', async () => {
    let ok = true;
    try { await navigator.clipboard.writeText(text()); } catch { ok = false; }
    if (btn.classList.contains('icon')) { toast(ok ? '복사했습니다.' : '복사하지 못했습니다.', { type: ok ? 'success' : 'error' }); return; }
    btn.innerHTML = html`${icon(ok ? 'check' : 'close')}${ok ? '복사됨' : '복사 실패'}`;
    setTimeout(() => { btn.innerHTML = before; }, 1400);
  });
}

/** 제목: 이 로그가 말하는 것. 서버가 만든 한 줄 요약 → 원문의 첫 줄 → 이벤트 ID 의 뜻. 원문이 그 한 줄뿐이면 whole — 아래에서 되풀이하지 않는다 */
const TITLE_MAX = 180;
function headline(ev, doc) {
  const message = (ev.message || '').trim();
  const first = message.split(/\r?\n/, 1)[0].trim();
  // IIS 는 한 줄 끝에 User-Agent 가 길게 붙는다 — 해석한 값에 따로 있다
  const text = ev.summary || (ev.source === 'iis' ? first.split(' · ', 1)[0] : first) || doc || ev.provider || ev.channel || sourceLabel(ev.source);
  return { text, whole: text === message && message.length <= TITLE_MAX };
}

let lastPane = null;   // 다음 로그로 넘어가도 보던 구역 그대로. null = 맨 위 (첫 구역은 로그마다 다르다)
let lastRaw = 'json';
const MESSAGE_LINES = 12;   // 이보다 긴 원문은 접어 두고 '전체 보기' — 바로 아래의 원본이 밀려나지 않게
let opening = 0;

/**
 * 이벤트 하나의 상세. ev 에 raw 가 있으면(실시간 화면) 그대로, 아니면 id 로 조회.
 * nav: 목록에서 열었을 때 이전·다음 로그로 {prev, next}
 */
export async function openEvent(evOrId, { nav = null } = {}) {
  const my = ++opening;
  const body = openDrawer({
    title: '이벤트 상세', dock: true,
    actions: html`<button class="btn ghost sm icon" type="button" data-copy-msg aria-label="메시지 복사" title="메시지 복사">${icon('copy', 18)}</button>${nav ? html`<button class="btn ghost sm icon" type="button" data-prev aria-label="이전 로그" title="이전 로그 (↑)">${icon('up', 18)}</button>
      <button class="btn ghost sm icon" type="button" data-next aria-label="다음 로그" title="다음 로그 (↓)">${icon('down', 18)}</button>` : ''}`,
  });
  const panel = body.closest('.drawer');
  panel.querySelector('[data-prev]')?.addEventListener('click', () => nav.prev());
  panel.querySelector('[data-next]')?.addEventListener('click', () => nav.next());
  body.innerHTML = '<div class="skeleton"></div>';
  let ev;
  try {
    ev = typeof evOrId === 'object' && evOrId.raw ? evOrId : await api.get(`/api/events/${typeof evOrId === 'object' ? evOrId.id : evOrId}`);
  } catch (err) {
    if (my === opening) body.innerHTML = errorBox(err);
    return;
  }
  if (my !== opening || !body.isConnected) return;   // 그 사이 다른 로그로 넘어갔거나 닫았다

  const doc = eventDoc(ev.event_id, ev.source);
  const xml = ev.source === 'winevtlog' ? eventXml(ev.raw) : null;
  const task = taskCategory(ev);
  const valueButton = (className, value, filter, text) => html`<button type="button" class="${className}" data-val='${JSON.stringify(filter)}' data-text="${text}" aria-haspopup="dialog" aria-expanded="false">${value}</button>`;
  // 한 줄: 이름 | 값(누르면 메뉴) | 개체 페이지 · 포함 · 제외. filter 가 없는 줄(시각 등)은 값만. 값이 없으면 줄도 없다
  const row = (label, value, { filter = null, text = '', entity = null, mono = true, wrap = false } = {}) => {
    if (value == null || value === '') return '';
    return html`<div class="ins-row${wrap ? ' wrap' : ''}"><dt>${label}</dt>
      <dd>${filter
        ? valueButton(`ins-val${mono ? ' mono' : ''}`, value, filter, text || value)
        : html`<span class="ins-val${mono ? ' mono' : ''}">${value}</span>`}</dd>
      <span class="ins-act">${entity ? html`<a class="btn ghost icon" href="${entityHash(entity[0], entity[1])}" aria-label="${text || value} ${ENTITY_LABELS[entity[0]]}별 알림·로그" title="${ENTITY_LABELS[entity[0]]}별 알림·로그">${icon('activity')}</a>` : ''}${
        filter ? plusMinus(filter, `${label} ${text || value}`) : ''}</span></div>`;
  };
  const ms = new Date(ev.ts).getMilliseconds();
  const account = ev.username ? accountKey(ev.username) : null;
  // IIS·ERRORLOG 는 한 줄 원문보다 해석한 값이 먼저다. 같은 값을 아래 공통 줄에서 되풀이하지 않는다
  const parsed = parsedValues(ev);
  const common = (key, ...args) => (parsed?.hide.includes(key) ? '' : row(...args));
  const lines = (ev.message || '').split(/\r?\n/).length;
  const long = lines > MESSAGE_LINES || (ev.message || '').length > 1200;

  const title = headline(ev, doc);
  const extras = Boolean(ev.decoded?.length) || (ev.event_id === 4740 && ev.source === 'winevtlog' && ev.id != null);

  panel.querySelector('.drawer-title').innerHTML = html`<div class="ins-top">${valueButton('ins-lv', eventBadge(ev), { level: ev.level }, LEVELS[ev.level]?.label ?? String(ev.level))}
      <span class="muted">${doc && doc !== title.text ? doc : sourceLabel(ev.source)}</span></div>
    <h2>${visible(title.text)}</h2>`;
  panel.setAttribute('aria-label', visible(title.text));

  body.classList.add('ins');
  body.classList.toggle('ins-log', Boolean(parsed));
  body.innerHTML = html`
    <dl class="ins-sum">
      ${row('시각', html`${fmtTime(ev.ts)}${ms ? html`<span class="muted">.${String(ms).padStart(3, '0')}</span>` : ''} <span class="muted ins-rel">${fmtRelative(ev.ts)}</span>`)}
      ${row('PC', ev.host, { filter: { host: ev.host }, entity: ['host', ev.host] })}
      ${parsed ? parsed.rows.map((r) => row(r.label, html`${visible(r.value)}${r.note ? html` <span class="muted ins-note">${r.note}</span>` : ''}`,
        { filter: r.filter, text: visible(r.text ?? r.value), entity: r.entity, wrap: r.wrap })) : ''}
      ${common('user', '사용자', ev.username, { filter: { user: ev.username } })}
      ${account ? row('계정', account, { filter: { account }, entity: ['user', account] }) : ''}
      ${common('ip', 'IP', ev.src_ip, { filter: { ip: ev.src_ip }, entity: ['ip', ev.src_ip] })}
      ${common('event_id', ev.source === 'iis' ? 'HTTP 상태' : '이벤트 ID', ev.event_id, { filter: { event_id: ev.event_id } })}
      ${common('channel', '채널', ev.channel, { filter: { channel: ev.channel }, mono: false })}
      ${common('provider', '공급자', ev.provider, { filter: { provider: ev.provider }, mono: false })}
      ${row('분류', ev.category && categoryLabel(ev.category), { filter: { category: ev.category }, mono: false })}
      ${task ? row('작업 범주', task, { mono: false }) : ''}
      ${row('소스', sourceLabel(ev.source), { filter: { source: ev.source }, mono: false })}
      ${row('수집 시각', fmtTime(ev.received_at))}
    </dl>
    <nav class="tabs ins-tabs" aria-label="상세 구역">${[!title.whole || extras ? ['message', '메시지'] : null, ['raw', xml ? '원본 JSON·XML' : '원본 JSON'], ['context', '앞뒤 로그']].filter(Boolean).map(([k, label]) => html`
      <button type="button" data-pane-tab="${k}">${label}</button>`)}</nav>

    ${!title.whole || extras ? html`<section class="ins-pane" data-pane="message" aria-label="메시지">
      ${title.whole ? '' : html`<pre class="message-box${long ? ' folded' : ''}">${ev.message ? visible(ev.message).replace(/:\t+/g, ':\t').replace(/^\t+/gm, '  ') : '(메시지 없음)'}</pre>`}
      ${long ? html`<button class="btn ghost sm ins-more" type="button" data-msg-more>전체 보기 <span class="muted num">${fmtNum(lines)}줄</span></button>` : ''}
      ${ev.decoded?.length ? html`<h3>코드 의미</h3>
        <dl class="ins-codes">${ev.decoded.map((d) => html`<dt>${d.field}</dt><dd><code>${d.value}</code> ${d.meaning}</dd>`)}</dl>` : ''}
      ${ev.event_id === 4740 && ev.source === 'winevtlog' && ev.id != null ? html`<div class="code-head"><h3>계정 잠금 원인</h3>
          <button class="btn sm" type="button" data-lockout>조회</button></div>
        <p class="muted small">잠금 30분 전부터 5분 뒤까지의 로그온 실패</p><div data-lockout-out></div>` : ''}
    </section>` : ''}

    <section class="ins-pane" data-pane="raw" aria-label="수집 원본">
      <div class="code-head"><h3>수집 원본</h3>${xml ? html`<span class="seg" role="group" aria-label="원본 형식" data-raw-kind><button type="button" data-v="json">JSON</button><button type="button" data-v="xml">XML</button></span>` : ''}
        <button class="btn ghost sm" type="button" data-copy>${icon('copy')}복사</button></div>
      <div data-raw="json" data-json></div>
      ${xml ? html`<div data-raw="xml" hidden><p class="muted small">수집한 값을 이벤트 뷰어의 XML 형식으로 변환한 내용입니다.</p>
        <pre class="message-box mono">${visible(xml)}</pre></div>` : ''}
    </section>

    <section class="ins-pane" data-pane="context" aria-label="앞뒤 로그">
      ${ev.id != null ? html`<div class="code-head"><h3>앞뒤 로그</h3><span class="seg" role="group" aria-label="앞뒤 로그의 범위" data-ctx-same><button type="button" data-v="host" class="on" aria-pressed="true">같은 PC</button><button type="button" data-v="source" aria-pressed="false">같은 소스</button></span>
          <button class="btn sm" type="button" data-ctx-open>조회</button></div>
        <div data-ctx></div>` : html`<h3>앞뒤 로그</h3><p class="muted small">이벤트 검색 화면에서 조회할 수 있습니다.</p>`}
    </section>
    ${ev.id != null && can('alerts.manage') ? html`<section class="ins-pane" aria-label="규칙 시험"><h3>규칙 시험</h3>
      <div class="toolbar"><select class="select grow" data-rt-rule aria-label="시험할 규칙"><option value="">이 로그에 적용할 규칙 선택</option></select>
        <button class="btn" type="button" data-rt-run>시험</button></div>
      <div data-rt-out></div></section>` : ''}`;

  body.querySelectorAll('[data-act]').forEach((b) => b.addEventListener('click', () => act(b.dataset.act, JSON.parse(b.dataset.filter))));
  panel.querySelectorAll('[data-val]').forEach((b) => b.addEventListener('click', () => pickMenu(b, JSON.parse(b.dataset.val), b.dataset.text)));

  // 구역 단추: 한 줄로 이어진 상세에서 그 구역으로 민다. 다음 로그로 넘어가도 보던 구역 그대로
  const tabsEl = body.querySelector('.ins-tabs');
  const paneEls = [...body.querySelectorAll('[data-pane]')];
  const firstPane = paneEls[0].dataset.pane;   // 원문이 제목 한 줄뿐인 로그에는 메시지 구역이 없다
  let jumpedAt = 0;
  function markPane(name) {
    lastPane = name === firstPane ? null : name;
    body.querySelectorAll('[data-pane-tab]').forEach((b) => {
      b.classList.toggle('on', b.dataset.paneTab === name);
      b.setAttribute('aria-current', String(b.dataset.paneTab === name));
    });
  }
  function showPane(name) {
    const pane = paneEls.find((x) => x.dataset.pane === name) ?? paneEls[0];
    markPane(pane.dataset.pane);
    jumpedAt = Date.now();
    body.scrollTop += pane.getBoundingClientRect().top - body.getBoundingClientRect().top - tabsEl.offsetHeight;
    // 첫 구역은 요약까지 함께 보이게 맨 위로
    if (pane === paneEls[0]) body.scrollTop = 0;
  }
  body.querySelectorAll('[data-pane-tab]').forEach((b) => b.addEventListener('click', () => showPane(b.dataset.paneTab)));
  body.addEventListener('scroll', () => {
    if (Date.now() - jumpedAt < 300) return;   // 끝까지 밀리지 않는 마지막 구역을 골랐을 때 고른 표시가 되돌아가지 않게
    const line = tabsEl.getBoundingClientRect().bottom + 24;
    markPane([...paneEls].reverse().find((x) => x.getBoundingClientRect().top <= line)?.dataset.pane ?? firstPane);
  }, { passive: true });

  const rawKind = () => (xml ? lastRaw : 'json');
  function showRaw(kind) {
    lastRaw = kind;
    body.querySelectorAll('[data-raw]').forEach((x) => { x.hidden = x.dataset.raw !== kind; });
    body.querySelectorAll('[data-raw-kind] button').forEach((b) => { b.classList.toggle('on', b.dataset.v === kind); b.setAttribute('aria-pressed', String(b.dataset.v === kind)); });
  }
  body.querySelectorAll('[data-raw-kind] button').forEach((b) => b.addEventListener('click', () => showRaw(b.dataset.v)));
  if (xml) showRaw(lastRaw);

  const rawFilter = (path, value) => ({ [`f.${aliasPath(path)}`]: value });
  jsonView(body.querySelector('[data-json]'), ev.raw, (path, value, anchor) => pickMenu(anchor, rawFilter(path, value), `${aliasPath(path)} = ${value}`), {
    onAct: (kind, path, value) => act(kind, rawFilter(path, value)),
    canAct: (kind, path, value) => canAct(kind, rawFilter(path, value)),
  });
  body.querySelector('[data-msg-more]')?.addEventListener('click', (e) => {
    body.querySelector('.message-box').classList.remove('folded');
    e.currentTarget.remove();
  });
  if (ev.id != null) contextLogs(body, ev);
  if (body.querySelector('[data-rt-rule]')) ruleTest(body, ev);
  body.querySelector('[data-lockout]')?.addEventListener('click', () => lockoutCause(body.querySelector('[data-lockout-out]'), ev));
  bindCopy(panel.querySelector('[data-copy-msg]'), () => ev.message || '');
  bindCopy(body.querySelector('[data-copy]'), () => (rawKind() === 'xml' ? xml : JSON.stringify(ev.raw, null, 2)));
  if (lastPane) showPane(lastPane); else markPane(firstPane);
}
