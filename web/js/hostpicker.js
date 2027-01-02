// 수집 PC 목록(사이드바·위쪽 PC 줄·자동완성이 같이 쓴다)과 여러 대를 고르는 창.
// 고른 PC 는 따로 저장하지 않는다 — 검색 문장의 host: 조건이 정본이다 (searchctx.js).
import * as api from './api.js';
import { icon } from './icons.js';
import { STATUS } from './levels.js';
import { closePopover, openPopover } from './popover.js';
import { dropKey, includedValues, parseTerms, setKey } from './querylang.js';
import { editSearch, searchContext } from './searchctx.js';
import { fmtNum, html, toast } from './util.js';

const FRESH_MS = 20_000;   // 화면을 열 때 여러 곳이 함께 묻는다 — 그 사이는 받아 둔 것으로
const MAX_SHOWN = 200;

let hosts = [];            // [{host, status, errors}] — errors 는 최근 24시간의 심각·오류 수
let loadedAt = 0;
let inflight = null;
let generation = 0;
const listeners = new Set();

export const hostList = () => hosts;

export function onHosts(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function loadHosts({ force = false } = {}) {
  if (inflight) return inflight;
  if (!force && Date.now() - loadedAt < FRESH_MS) return Promise.resolve(hosts);
  const my = generation;
  inflight = api.get('/api/agents').then((r) => {
    if (my !== generation) return hosts;   // 그 사이 로그아웃했다
    hosts = r.items.map(({ host, status, errors }) => ({ host, status, errors }));
    loadedAt = Date.now();
    listeners.forEach((fn) => fn(hosts));
    return hosts;
  }).finally(() => { inflight = null; });
  return inflight;
}

/** 로그아웃: 다음 사용자의 조회 범위가 다를 수 있다 */
export function forgetHosts() {
  generation += 1;
  hosts = [];
  loadedAt = 0;
}

export const statusOf = (host) => hosts.find((h) => h.host === host)?.status ?? 'offline';
export const statusDot = (status) => html`<span class="status ${status}" title="${STATUS[status] ?? status}"><span class="dot"></span></span>`;

/** 켜져 있는 PC 는 말하지 않는다 — 지연·오프라인만 글자로. 목록이 아직 안 왔거나 모르는 이름이면 빈 글 */
export function hostTrouble(host) {
  const status = hosts.find((h) => h.host === host)?.status;
  return status === 'stale' || status === 'offline' ? html`<span class="host-trouble ${status}">${STATUS[status]}</span>` : '';
}

/** 지금 검색 문장의 PC 조건. picked: 고른 PC([] = 없음, null = 조건끼리 겹치지 않음), excluded: 제외한 PC(-host:) */
export function hostScope() {
  try {
    const terms = parseTerms(searchContext()?.query() ?? '');
    return { picked: includedValues(terms, 'host'), excluded: [...new Set(terms.filter((t) => t.key === 'host' && t.neg).flatMap((t) => t.values))] };
  } catch { return { picked: [], excluded: [] }; }
}
export const pickedHosts = () => hostScope().picked;

/** 고른 PC 로 바꾼 문장. 비면 제외까지 지운 '전체'. 문장이 틀렸거나 한도(500자·값 50개)를 넘으면 {error} */
function sentenceWith(list) {
  const ctx = searchContext();
  let text;
  try {
    if (ctx?.broken?.()) throw new Error();
    text = list.length ? setKey(ctx?.query() ?? '', 'host', list) : dropKey(ctx?.query() ?? '', 'host');
  } catch { return { error: '검색 문장의 오류를 수정하세요.' }; }
  try { parseTerms(text); } catch (err) { return { error: `PC ${fmtNum(list.length)}대를 선택할 수 없습니다. ${err.message}` }; }
  return { text };
}

/** 고른 PC 로 바꿔 바로 검색. 바꿀 수 없으면 문장을 건드리지 않고 알린다 */
export function chooseHosts(list) {
  const { text, error } = sentenceWith(list);
  if (error) toast(error, { type: 'error' }); else editSearch(() => text);
}

/** 고른 PC → 단추에 쓸 이름 */
export function pickedLabel(picked, excluded = []) {
  if (picked === null) return '일치하는 PC 없음';
  if (!picked.length) return excluded.length ? `전체 PC (제외 ${excluded.length})` : '전체 PC';
  return picked.length === 1 ? picked[0] : `${picked[0]} 외 ${picked.length - 1}대`;
}

/**
 * 여러 대 고르기. [적용]·바깥 누르기·Ctrl+Enter 는 적용, Esc 는 취소.
 * @param {HTMLElement} anchor
 * @param {{align?: 'start'|'end', onClosed?: () => void}} opt
 */
export function openHostPicker(anchor, { align = 'start', onClosed = null } = {}) {
  const picked = pickedHosts();
  const before = picked ?? [];
  let draft = new Set(before);
  // 처음 열 때의 순서를 지킨다(고른 것 먼저) — 고를 때마다 줄이 움직이면 다음 줄을 잘못 누른다
  const known = new Map(hosts.map((h) => [h.host, h]));
  const order = [...before, ...hosts.map((h) => h.host).filter((h) => !draft.has(h))];
  const chosen = () => order.filter((h) => draft.has(h));
  let off = null;
  const apply = () => {
    const next = chosen();
    if (picked === null || next.length !== before.length || next.some((h) => !before.includes(h))) chooseHosts(next);
  };
  const applyNow = () => { anchor.focus(); closePopover('apply'); };   // 초점 먼저 — 적용하면 단추가 새로 그려진다
  const el = openPopover(anchor, html`<input class="input" type="search" placeholder="PC 이름" aria-label="PC 이름으로 찾기" autocomplete="off" spellcheck="false"
      role="combobox" aria-expanded="true" aria-controls="host-list" aria-autocomplete="list">
    <div class="pop-list" id="host-list" role="listbox" aria-multiselectable="true" aria-label="PC"></div>
    <p class="pop-err" data-limit role="alert" hidden></p>
    <div class="pop-foot"><span class="muted num" data-n aria-live="polite"></span>
      <button type="button" class="btn ghost sm" data-none>선택 해제</button><button type="button" class="btn primary sm" data-apply>적용</button></div>`,
  { align, label: 'PC 선택', width: 292, onClose: (why) => { off?.(); if (['outside', 'same', 'apply'].includes(why)) apply(); onClosed?.(); } });
  if (!el) return;
  const input = el.querySelector('input');
  const listEl = el.querySelector('.pop-list');
  let at = -1;
  const items = () => [...listEl.querySelectorAll('.pop-item')];

  let failed = false;
  let limit = '';
  function paintCount() {
    el.querySelector('[data-n]').textContent = draft.size ? `${fmtNum(draft.size)}대 선택` : loadedAt ? `전체 ${fmtNum(hosts.length)}대` : '';
    el.querySelector('[data-none]').disabled = !draft.size;
    // 한도는 고르는 동안 알린다 — 적용한 뒤에 알리면 고른 것을 모두 잃는다
    limit = draft.size ? sentenceWith(chosen()).error ?? '' : '';
    el.querySelector('[data-limit]').textContent = limit;
    el.querySelector('[data-limit]').hidden = !limit;
    el.querySelector('[data-apply]').disabled = Boolean(limit);
  }
  function draw() {
    const q = input.value.trim().toLowerCase();
    const found = order.filter((h) => h.toLowerCase().includes(q));
    listEl.innerHTML = html`${found.slice(0, MAX_SHOWN).map((name, i) => {
      const h = known.get(name);
      const on = draft.has(name);
      return html`<button type="button" class="pop-item host-opt${on ? ' on' : ''}" role="option" id="host-opt-${i}" tabindex="-1" aria-selected="${on}" data-host="${name}">
        <span class="cbx">${icon('check')}</span><span class="hp-name">${name}</span>${hostTrouble(name)}${
        h?.errors ? html`<span class="host-err num" title="최근 24시간 심각·오류">${fmtNum(h.errors)}</span>` : ''}</button>`;
    })}
      ${found.length ? '' : html`<p class="muted pop-empty">${loadedAt ? '일치하는 PC가 없습니다.' : failed ? 'PC 목록을 불러오지 못했습니다.' : 'PC 목록을 불러오는 중입니다.'}</p>`}
      ${found.length > MAX_SHOWN ? html`<p class="muted pop-empty">${MAX_SHOWN}대까지 표시합니다. 이름으로 검색하세요.</p>` : ''}`;
    at = -1;
    input.removeAttribute('aria-activedescendant');
    paintCount();
  }
  function toggle(b) {
    const name = b.dataset.host;
    const on = !draft.has(name);
    if (on) draft.add(name); else draft.delete(name);
    b.classList.toggle('on', on);
    b.setAttribute('aria-selected', String(on));
    paintCount();
  }
  draw();
  // 목록이 아직 안 왔거나 그 사이 새 PC 가 생겼으면 끝에 더한다 (이미 보이는 줄의 순서는 그대로)
  off = onHosts(() => {
    const added = hosts.filter((h) => !order.includes(h.host)).map((h) => h.host);
    hosts.forEach((h) => known.set(h.host, h));
    order.push(...added);
    if (added.length || !items().length) draw();
  });
  loadHosts().catch(() => { failed = true; if (el.isConnected && !loadedAt) draw(); });
  input.addEventListener('input', draw);
  // 줄을 눌러도 초점은 찾기 칸에 — 이어서 치고 화살표로 고를 수 있게
  listEl.addEventListener('mousedown', (e) => { if (e.target.closest('[data-host]')) e.preventDefault(); });
  listEl.addEventListener('click', (e) => { const b = e.target.closest('[data-host]'); if (b) toggle(b); });
  el.querySelector('[data-none]').addEventListener('click', () => { draft = new Set(); draw(); input.focus(); });
  el.querySelector('[data-apply]').addEventListener('click', applyNow);
  el.addEventListener('keydown', (e) => {
    const all = items();
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (!all.length) return;
      e.preventDefault();
      at = Math.max(0, Math.min(all.length - 1, at + (e.key === 'ArrowDown' ? 1 : -1)));
      all.forEach((x, i) => x.classList.toggle('at', i === at));
      all[at].scrollIntoView({ block: 'nearest' });
      input.setAttribute('aria-activedescendant', all[at].id);   // 초점은 칸에 둔 채 고른 줄을 읽어 준다
    } else if (e.key === 'Enter' && e.target === input && !e.isComposing) {
      e.preventDefault();
      if (e.ctrlKey || e.metaKey) { if (!limit) applyNow(); return; }
      const b = all[at] ?? (input.value.trim() && all.length === 1 ? all[0] : null);
      if (b) toggle(b);
    }
  });
  input.focus();
}
