// 왼쪽 사이드바의 로그 탐색 부분: PC 고르기 · Windows 로그 채널(확인 안 한 오류 수) · 저장한 필터.
// 여기서 고르면 검색 문장이 바뀐다(searchctx.editSearch) — 검색 화면이 아니면 이벤트 검색을 연다. 고른 표시도 문장에서 읽는다.
import * as api from './api.js';
import { forgetHosts, hostList, hostScope, loadHosts, onHosts, openHostPicker, pickedHosts, pickedLabel, statusDot, statusOf } from './hostpicker.js';
import { icon } from './icons.js';
import { formatQuery, includedValues, parseTerms, setKey } from './querylang.js';
import { openSavedSearches } from './savedsearch.js';
import { editSearch, onSavedChange, onSearchChange, searchContext } from './searchctx.js';
import { fmtNum, html, store, toast } from './util.js';

const CHANNELS = [['Application', 'Application', 'app'], ['System', 'System', 'cpu'], ['Security', 'Security', 'shield'], ['Setup', 'Setup', 'package'], ['ForwardedEvents', 'Forwarded Events', 'inbox']];
// 서버에 저장하지 않는 기본 필터. 사용자가 저장한 검색(/api/searches)이 그 아래 이어진다
const PRESETS = [
  { name: '로그온 실패, 계정 잠금', id: '4625', query: 'event_id:4625,4740' },
  { name: '서비스 상태, 중단', id: '7036', query: 'event_id:7031,7034,7036' },
  { name: '비정상 종료, 재부팅', id: '6008', query: 'event_id:41,6008' },
  { name: '응용 프로그램 오류', id: '1000', query: 'channel:Application event_id:1000,1002' },
];
const MAX_SAVED = 6;
const REFRESH_MS = 60_000;
const SEEN = 'wlm.channels.seen';   // 채널 → 마지막으로 연 시각. 그 뒤의 오류만 '확인 안 함'으로 센다
const DAY = 86_400_000;

let unseen = {};
let saved = [];
let timer = null;
let seq = 0;

const $ = (sel) => document.querySelector(sel);

function terms() {
  try { return parseTerms(searchContext()?.query() ?? ''); } catch { return []; }
}
/** 문장에서 그 키의 포함 조건이 값 하나면 그 값 */
function single(list, key) {
  const inc = list.filter((t) => t.key === key && !t.neg);
  return inc.length === 1 && inc[0].values.length === 1 ? String(inc[0].values[0]) : null;
}
const withoutHost = (list) => formatQuery(list.filter((t) => t.key !== 'host'));

function edit(fn) {
  try { editSearch(fn); } catch { toast('검색 문장의 오류를 수정하세요.', { type: 'error' }); }
}

// ------------------------------------------------------------ 그리기
// 바뀐 것만 다시 그린다. 검색 칸에 치던 글은 여기를 누르는 순간(초점이 떠나며) 확정된다 — 그때 단추를 갈아 끼우면 첫 클릭이 사라진다.
// 그래서 고른 표시(on)는 그림에 넣지 않고 따로 켜고 끈다
function paint(el, content) {
  const next = String(content);
  if (el._painted === next) return;
  el._painted = next;
  el.innerHTML = content;
}
const press = (b, on) => { b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); };

function renderHost() {
  const { picked: now, excluded } = hostScope();
  const all = hostList().map((h) => h.host).filter((h) => !excluded.includes(h));
  const scope = now?.length ? now : now ? all : [];
  const online = scope.filter((h) => statusOf(h) === 'online').length;
  // 여러 대면 한 대라도 끊겼을 때 '지연' 색 — 켜진 수는 옆의 숫자로
  paint($('#host-picker'), html`${statusDot(!online ? 'offline' : now?.length && online < scope.length ? 'stale' : 'online')}
    <span class="hp-name">${pickedLabel(now, excluded)}</span><span class="hp-count num">${scope.length > 1 ? `${online}/${scope.length}` : ''}</span>${icon('chevron')}`);
}

function renderChannels() {
  const now = searchContext() ? single(terms(), 'channel') : null;
  const tree = $('#channel-tree');
  paint(tree, html`${CHANNELS.map(([value, label, glyph]) => {
    const n = value === now ? 0 : unseen[value] ?? 0;
    return html`<button type="button" class="sb-item" data-channel="${value}">
      ${icon(glyph)}<span class="sb-name">${label}</span>${n ? html`<span class="sb-badge" title="미확인 ${value === 'Security' ? '감사 실패·오류' : '오류'} ${fmtNum(n)}건 (최근 24시간)">${n > 999 ? '999+' : n}</span>` : ''}</button>`;
  })}`);
  tree.querySelectorAll('[data-channel]').forEach((b) => press(b, b.dataset.channel === now));
}

function renderViews() {
  const list = terms();
  const now = list.length ? withoutHost(list) : null;
  const same = (q) => { try { return now !== null && withoutHost(parseTerms(q)) === now; } catch { return false; } };
  const item = (v, i, kind) => html`<button type="button" class="sb-item" data-${kind}="${i}" title="${v.query}">
    ${icon('bookmark')}<span class="sb-name">${v.name}</span>${v.id ? html`<span class="sb-hint mono">${v.id}</span>` : ''}</button>`;
  const box = $('#saved-views');
  paint(box, html`${PRESETS.map((v, i) => item(v, i, 'preset'))}${saved.slice(0, MAX_SAVED).map((v, i) => item(v, i, 'saved'))}
    <button type="button" class="sb-item sb-more" data-manage>${saved.length > MAX_SAVED ? `전체 보기 (${saved.length})` : '필터 관리'}</button>`);
  box.querySelectorAll('[data-preset]').forEach((b) => press(b, same(PRESETS[Number(b.dataset.preset)].query)));
  box.querySelectorAll('[data-saved]').forEach((b) => press(b, same(saved[Number(b.dataset.saved)].query)));
}

function renderAll() { renderHost(); renderChannels(); renderViews(); }

// ------------------------------------------------------------ 불러오기
const seenAt = () => store.get(SEEN, {}) || {};
function markSeen(channel) { store.set(SEEN, { ...seenAt(), [channel]: new Date().toISOString() }); }

/** 채널마다 '마지막으로 연 뒤'의 오류 수. 연 적 없는 채널은 한 번에(상위 값), 연 채널만 따로 센다 */
async function loadUnseen(host) {
  const seen = seenAt();
  const dayAgo = Date.now() - DAY;
  const visited = CHANNELS.map(([c]) => c).filter((c) => c === 'Security' || Date.parse(seen[c]) > dayAgo);
  const since = (c) => (Date.parse(seen[c]) > dayAgo ? seen[c] : '24h');
  const [top, ...counts] = await Promise.all([
    api.get('/api/stats/top', { field: 'channel', since: '24h', source: 'winevtlog', level: '1,2', host, limit: 30 }),
    // Security 채널의 문제는 감사 실패(경고 수준)로 온다 — 심각·오류만 세면 늘 0 이다
    ...visited.map((c) => api.get('/api/stats/count', { channel: c, source: 'winevtlog', level: c === 'Security' ? '1,2,3' : '1,2', host, since: since(c) })),
  ]);
  const out = Object.fromEntries(top.items.map((i) => [i.value, i.n]));
  visited.forEach((c, i) => { out[c] = counts[i].current; });
  return out;
}

async function refresh() {
  const my = ++seq;
  const current = single(terms(), 'channel');
  if (current) markSeen(current);   // 보고 있는 채널은 새 오류가 와도 확인한 것으로
  const [, u, s] = await Promise.allSettled([loadHosts(), loadUnseen(pickedHosts()?.join(',')), api.get('/api/searches')]);
  if (my !== seq) return;
  if (u.status === 'fulfilled') unseen = u.value;
  if (s.status === 'fulfilled') saved = s.value.items;
  renderAll();
}

/** 문장을 통째로 바꾸되 고른 PC 는 남긴다 — PC 고르기는 필터보다 바깥의 범위다 */
function applyView(query) {
  edit((q) => {
    const now = includedValues(parseTerms(q), 'host');
    return now?.length && !parseTerms(query).some((t) => t.key === 'host') ? setKey(query, 'host', now) : query;
  });
}

// 묶음 접기: 접은 묶음은 이 브라우저에 기억한다
const FOLDED = 'wlm.sidebar.folded';
function initFolds() {
  document.querySelectorAll('[data-fold]').forEach((b) => {
    const body = document.getElementById(b.getAttribute('aria-controls'));
    const show = (open) => { b.setAttribute('aria-expanded', String(open)); body.hidden = !open; };
    show(!(store.get(FOLDED, []) || []).includes(b.dataset.fold));
    b.addEventListener('click', () => {
      const open = b.getAttribute('aria-expanded') !== 'true';
      show(open);
      const rest = (store.get(FOLDED, []) || []).filter((x) => x !== b.dataset.fold);
      store.set(FOLDED, open ? rest : [...rest, b.dataset.fold]);
    });
  });
}

export function initSidebar() {
  initFolds();
  $('#host-picker').addEventListener('click', (e) => openHostPicker(e.currentTarget));
  onHosts(renderHost);
  $('#channel-tree').addEventListener('click', (e) => {
    const c = e.target.closest('[data-channel]')?.dataset.channel;
    if (!c) return;
    const on = searchContext() && single(terms(), 'channel') === c;
    markSeen(c);
    unseen[c] = 0;
    edit((q) => setKey(q, 'channel', on ? '' : c));
    renderChannels();
  });
  $('#saved-views').addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.preset) applyView(PRESETS[Number(b.dataset.preset)].query);
    else if (b.dataset.saved) applyView(saved[Number(b.dataset.saved)].query);
    else openSavedSearches({ query: () => searchContext()?.query() ?? '', apply: applyView });
  });
  let host = '';
  onSearchChange(() => {
    renderAll();
    const next = String(pickedHosts() ?? '');
    const changed = next !== host;
    host = next;
    if (timer && changed) refresh();   // PC 를 바꾸면 채널의 오류 수도 그 PC 것으로
  });
  onSavedChange(() => { if (timer) refresh(); });
}

export function startSidebar() {
  clearInterval(timer);
  renderAll();
  refresh();
  timer = setInterval(() => { if (!document.hidden) refresh(); }, REFRESH_MS);
}

export function stopSidebar() {
  clearInterval(timer);
  timer = null;
  seq++;
  unseen = {}; saved = [];
  forgetHosts();
}
