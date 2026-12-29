// 오른쪽에서 열리는 상세 패널 + 이벤트 상세 보기.
// 두 가지로 열린다: 설정·편집은 화면을 덮는 패널(overlay), 이벤트 상세는 목록 옆에 붙는 패널(dock) — 목록을 보며 다음 로그로 넘어간다.
import * as api from './api.js';
import { can } from './auth.js';
import { eventDoc } from './catalog.js';
import { eventXml } from './eventxml.js';
import { icon } from './icons.js';
import { jsonView } from './jsonview.js';
import { categoryLabel, eventBadge, levelBadge, levelLabel, sourceLabel } from './levels.js';
import { accountKey, addTerm, aliasPath, formatTerm, parseTerms } from './querylang.js';
import { runTest } from './ruletest.js';
import { searchContext as currentSearch } from './searchctx.js';
import { ENTITY_LABELS, entityHash, errorBox, fmtNum, fmtRelative, fmtTime, html, lockScroll, navigate, ts } from './util.js';

// 이벤트 검색·실시간 화면이 열려 있으면 상세 패널의 값에서 지금 검색을 '좁히기'(조건 추가)·'제외'(-조건)할 수 있다 (B-01, searchctx.js)
export { setSearchContext } from './searchctx.js';

let current = null;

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
    const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
    return parsed.length === 1 && p.key === term.key && same(p.path, term.path) && same(p.values, term.values) ? term : null;
  } catch {
    return null;
  }
}

function actions(filter) {
  const term = termOf(filter);
  const enc = (v) => JSON.stringify(v);
  if (currentSearch() && term) {
    return html` <a href="#" class="filter-link" data-act="only" data-filter='${enc(filter)}'>이 값만</a>
      <a href="#" class="filter-link" data-act="narrow" data-filter='${enc(filter)}' title="검색 문장에 추가">포함</a>
      <a href="#" class="filter-link" data-act="exclude" data-filter='${enc(filter)}' title="검색 문장에 제외 조건 추가">제외</a>`;
  }
  return html` <a href="#" class="filter-link" data-act="only" data-filter='${enc(filter)}'>이 값으로 검색</a>
    ${term ? html`<a href="#" class="filter-link" data-act="without" data-filter='${enc(filter)}'>제외하고 검색</a>` : ''}`;
}

// 값 + 개체 페이지 링크 (B-67) — 그 PC·계정·IP 의 알림·로그를 한 화면에서
function entityValue(kind, value, text) {
  if (value == null || value === '') return text || '–';
  return html`${text} <a class="filter-link" href="${entityHash(kind, value)}" title="${ENTITY_LABELS[kind]}별 알림·로그">개체 페이지</a>`;
}

function act(kind, filter) {
  const term = termOf(filter);
  if (kind === 'only' && term?.key === 'account') { searchBy({ query: formatTerm(term) }); return; }   // account 는 주소 파라미터가 없다
  if (kind === 'only' || !term) { searchBy(filter); return; }
  if (kind === 'without') { searchBy({ query: formatTerm({ ...term, neg: true }) }); return; }
  const ctx = currentSearch();
  closeDrawer();
  ctx.apply(addTerm(ctx.query(), kind === 'exclude' ? { ...term, neg: true } : term));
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
  const still = dock && Boolean(document.querySelector('.drawer.dock'));   // 다음 로그로 넘어갈 때마다 미끄러져 들어오지 않게
  closeDrawer();
  const root = document.getElementById('drawer-root');
  root.innerHTML = html`
    ${dock ? '' : html`<div class="drawer-overlay"></div>`}
    <aside class="drawer${dock ? ' dock' : ''}${still ? ' still' : ''}" role="${dock ? 'complementary' : 'dialog'}" aria-label="${title}" ${dock ? '' : html`aria-modal="true"`}>
      <div class="drawer-head">
        <div class="drawer-title"><h2>${title}</h2>${subtitle ? html`<div class="page-sub">${subtitle}</div>` : ''}</div>
        <div class="toolbar">${actions}<button class="btn ghost sm icon" type="button" data-close aria-label="닫기" title="닫기 (Esc)">${icon('close', 18)}</button></div>
      </div>
      <div class="drawer-body"></div>
    </aside>`;
  document.body.classList.toggle('docked', dock);
  const unlock = dock ? null : lockScroll();   // 뒤 화면의 막대와 패널의 막대가 나란히 두 줄 보였다
  // 안의 입력 칸이 Esc 를 이미 썼으면(자동완성 닫기·되돌리기) 패널은 닫지 않는다
  const onKey = (ev) => { if (ev.key === 'Escape' && !ev.defaultPrevented) closeDrawer(); };
  document.addEventListener('keydown', onKey);
  root.querySelector('.drawer-overlay')?.addEventListener('click', closeDrawer);
  root.querySelector('[data-close]').addEventListener('click', closeDrawer);
  current = () => { document.removeEventListener('keydown', onKey); document.body.classList.remove('docked'); unlock?.(); root.innerHTML = ''; };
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
      : html`<span class="muted" style="font-size:var(--fs-sm)">${none}</span>`);
    box.innerHTML = html`<div style="margin:4px 0 6px">${edge('before', `이전 ${CONTEXT_PAGE}건 더 보기`, '이전 로그가 없습니다.')}</div>
      <div class="table-wrap"><table class="table ctx-table"><tbody>${rows.map((r) => html`<tr class="${r.base ? 'ctx-base' : ''}"
          ${r.base ? '' : html`data-ctx-id="${r.id}" title="상세 보기"`}>
        <td class="nowrap">${ts(r.ts)}</td><td>${levelBadge(r.level)}</td>
        <td class="nowrap ink-2">${sourceLabel(r.source)}${r.event_id != null ? ` · ${r.event_id}` : ''}</td>
        <td class="ctx-msg">${(r.message || '').slice(0, 160)}</td></tr>`)}</tbody></table></div>
      <div style="margin:6px 0 4px">${edge('after', `다음 ${CONTEXT_PAGE}건 더 보기`, '다음 로그가 없습니다.')}</div>`;
    box.querySelectorAll('[data-ctx-more]').forEach((b) => b.addEventListener('click', () => more(b.dataset.ctxMore)));
    box.querySelectorAll('[data-ctx-id]').forEach((tr) => tr.addEventListener('click', () => openEvent(Number(tr.dataset.ctxId))));
  }
  body.querySelector('[data-ctx-open]').addEventListener('click', load);
  seg.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
    state.same = b.dataset.v;
    seg.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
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
  box.innerHTML = res.items.length ? html`<p class="muted" style="font-size:var(--fs-sm);margin:0 0 6px">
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

const copyLabel = () => html`${icon('copy')}복사`;
function bindCopy(btn, text) {
  btn?.addEventListener('click', async () => {
    let ok = true;
    try { await navigator.clipboard.writeText(text()); } catch { ok = false; }
    btn.innerHTML = html`${icon(ok ? 'check' : 'close')}${ok ? '복사됨' : '복사 실패'}`;
    setTimeout(() => { btn.innerHTML = copyLabel(); }, 1400);
  });
}

let lastPane = 'message';   // 다음 로그로 넘어가도 보던 탭 그대로
let lastRaw = 'json';
let opening = 0;

/**
 * 이벤트 하나의 상세. ev 에 raw 가 있으면(실시간 화면) 그대로, 아니면 id 로 조회.
 * nav: 목록에서 열었을 때 이전·다음 로그로 {prev, next}
 */
export async function openEvent(evOrId, { nav = null } = {}) {
  const my = ++opening;
  const body = openDrawer({
    title: '이벤트 상세', dock: true,
    actions: nav ? html`<button class="btn ghost sm icon" type="button" data-prev aria-label="이전 로그" title="이전 로그 (↑)">${icon('up', 18)}</button>
      <button class="btn ghost sm icon" type="button" data-next aria-label="다음 로그" title="다음 로그 (↓)">${icon('down', 18)}</button>` : '',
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
  const row = (label, value, filter) => html`
    <dt>${label}</dt>
    <dd>${value ?? '–'}${filter ? actions(filter) : ''}</dd>`;
  const mono = (v) => (v == null || v === '' ? null : html`<span class="mono">${v}</span>`);
  const task = taskCategory(ev);

  panel.querySelector('.drawer-title').innerHTML = html`<div class="ins-top">${eventBadge(ev)}
      <span class="muted mono">${ev.event_id != null ? `${ev.source === 'iis' ? 'HTTP' : 'ID'} ${ev.event_id}` : sourceLabel(ev.source)}</span></div>
    <h2>${doc || ev.summary || ev.provider || ev.channel || sourceLabel(ev.source)}</h2>`;

  body.innerHTML = html`
    ${doc && ev.summary ? html`<p class="summary-line">${ev.summary}</p>` : ''}
    <dl class="kv">
      ${row(ev.source === 'iis' ? 'HTTP 상태' : '이벤트 ID', mono(ev.event_id), ev.event_id != null ? { event_id: ev.event_id } : null)}
      ${row('공급자', ev.provider, ev.provider ? { provider: ev.provider } : null)}
      ${ev.username ? row('사용자', ev.username, { user: ev.username }) : row('사용자', null)}
      ${ev.username ? row('계정', html`<span title="도메인과 대소문자를 뺀 계정 이름">${accountKey(ev.username)}</span>${entityValue('user', accountKey(ev.username), '')}`,
        { account: accountKey(ev.username) }) : ''}
      ${row('PC', entityValue('host', ev.host, ev.host), { host: ev.host })}
      ${ev.src_ip ? row('접속 IP', entityValue('ip', ev.src_ip, mono(ev.src_ip)), { ip: ev.src_ip }) : ''}
      ${task ? row('작업 범주', task) : ''}
      ${row('분류', categoryLabel(ev.category), ev.category ? { category: ev.category } : null)}
      ${row('채널', ev.channel, ev.channel ? { channel: ev.channel } : null)}
      ${row('소스', sourceLabel(ev.source), { source: ev.source })}
      ${row('수준', levelLabel(ev.level), { level: ev.level })}
      ${row('발생 시각', html`<span class="mono">${fmtTime(ev.ts)}</span> <span class="muted">${fmtRelative(ev.ts)}</span>`)}
      ${row('수집 시각', mono(fmtTime(ev.received_at)))}
    </dl>
    <div class="tabs ins-tabs" role="tablist">${[['message', '메시지'], ['raw', xml ? '원본 JSON·XML' : '원본 JSON'], ['context', '앞뒤 로그']].map(([k, label]) => html`
      <button type="button" role="tab" data-pane-tab="${k}">${label}</button>`)}</div>

    <div data-pane="message">
      <div class="code-head"><span class="muted">원문</span><button class="btn ghost sm" type="button" data-copy-msg>${copyLabel()}</button></div>
      <pre class="message-box">${ev.message || '(메시지 없음)'}</pre>
      ${ev.decoded?.length ? html`<div class="section-title">코드 의미</div>
        <dl class="kv">${ev.decoded.map((d) => html`<dt>${d.field}</dt><dd><code>${d.value}</code> <span class="ink-2">${d.meaning}</span></dd>`)}</dl>` : ''}
      ${ev.event_id === 4740 && ev.source === 'winevtlog' && ev.id != null ? html`<div class="section-title split-title">
        <span>계정 잠금 원인 <span class="muted">잠금 30분 전부터 5분 뒤까지의 로그온 실패</span></span>
        <button class="btn sm" type="button" data-lockout>조회</button></div><div data-lockout-out></div>` : ''}
    </div>

    <div data-pane="raw" hidden>
      <div class="code-head">${xml ? html`<span class="seg" data-raw-kind><button type="button" data-v="json">JSON</button><button type="button" data-v="xml">XML</button></span>`
          : html`<span class="muted">수집 원본</span>`}
        <button class="btn ghost sm" type="button" data-copy>${copyLabel()}</button></div>
      <div data-raw="json">
        <p class="muted ins-note">${currentSearch() ? '값을 누르면 검색 조건에 추가할 수 있습니다.' : '값을 누르면 해당 값으로 검색합니다.'}</p>
        <div data-picked></div>
        <div data-json></div>
      </div>
      ${xml ? html`<div data-raw="xml" hidden><p class="muted ins-note">수집한 값을 이벤트 뷰어의 XML 형식으로 변환한 내용입니다. 수집 원본은 JSON입니다.</p>
        <pre class="message-box mono">${xml}</pre></div>` : ''}
    </div>

    <div data-pane="context" hidden>
      ${ev.id != null ? html`<div class="code-head"><span class="seg" data-ctx-same><button type="button" data-v="host" class="on">같은 PC</button><button type="button" data-v="source">같은 소스</button></span>
          <button class="btn sm" type="button" data-ctx-open>앞뒤 로그 조회</button></div>
        <div data-ctx></div>` : html`<p class="muted">실시간 화면에서는 앞뒤 로그를 조회할 수 없습니다. 이벤트 검색에서 조회하세요.</p>`}
      ${ev.id != null && can('alerts.manage') ? html`<div class="section-title">규칙 시험 <span class="muted">조건별 일치 여부</span></div>
        <div class="toolbar"><select class="select grow" data-rt-rule aria-label="시험할 규칙"><option value="">규칙 선택</option></select>
          <button class="btn sm" type="button" data-rt-run>시험</button></div>
        <div data-rt-out></div>` : ''}
    </div>`;

  const bind = (root) => root.querySelectorAll('[data-act]').forEach((a) => a.addEventListener('click', (e) => {
    e.preventDefault();
    act(a.dataset.act, JSON.parse(a.dataset.filter));
  }));
  bind(body);

  function showPane(name) {
    lastPane = name;
    body.querySelectorAll('[data-pane]').forEach((x) => { x.hidden = x.dataset.pane !== name; });
    body.querySelectorAll('[data-pane-tab]').forEach((b) => {
      b.classList.toggle('on', b.dataset.paneTab === name);
      b.setAttribute('aria-selected', String(b.dataset.paneTab === name));
    });
  }
  body.querySelectorAll('[data-pane-tab]').forEach((b) => b.addEventListener('click', () => showPane(b.dataset.paneTab)));
  showPane(lastPane);

  const rawKind = () => (xml ? lastRaw : 'json');
  function showRaw(kind) {
    lastRaw = kind;
    body.querySelectorAll('[data-raw]').forEach((x) => { x.hidden = x.dataset.raw !== kind; });
    body.querySelectorAll('[data-raw-kind] button').forEach((b) => b.classList.toggle('on', b.dataset.v === kind));
  }
  body.querySelectorAll('[data-raw-kind] button').forEach((b) => b.addEventListener('click', () => showRaw(b.dataset.v)));
  if (xml) showRaw(lastRaw);

  jsonView(body.querySelector('[data-json]'), ev.raw, (path, value) => {
    const filter = { [`f.${aliasPath(path)}`]: value };
    if (!currentSearch()) { searchBy(filter); return; }
    // 검색 화면에서는 고를 수 있게: 이 값만 / 좁히기 / 제외
    const picked = body.querySelector('[data-picked]');
    picked.innerHTML = html`<div class="picked-bar"><code>${aliasPath(path)} = ${value}</code>${actions(filter)}</div>`;
    bind(picked);
  });
  if (ev.id != null) contextLogs(body, ev);
  if (body.querySelector('[data-rt-rule]')) ruleTest(body, ev);
  body.querySelector('[data-lockout]')?.addEventListener('click', () => lockoutCause(body.querySelector('[data-lockout-out]'), ev));
  bindCopy(body.querySelector('[data-copy-msg]'), () => ev.message || '');
  bindCopy(body.querySelector('[data-copy]'), () => (rawKind() === 'xml' ? xml : JSON.stringify(ev.raw, null, 2)));
}
