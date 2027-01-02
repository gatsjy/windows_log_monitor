// 검색/실시간 화면 위쪽의 조건 막대 (B-01: 검색 문장이 조건의 정본). 위에서부터 무엇을 → 어디서 → 얼마나 → 어떻게 보나:
//   문장·기간·도구  /  PC 탭  /  수준별 건수 + 막대그래프  /  보기 탭 + 이벤트 ID·분류·채널 + 열
// 상태: { since, until, query, ...옛 파라미터 중 문장으로 옮기지 못한 것 }. 드롭다운·수준 단추는 문장을 보여 주고 고치는 창이다:
//   문장 → 컨트롤: 그 키의 포함 조건이 값 하나면 그 값, 아니면 '문장 조건'  /  컨트롤 → 문장: querylang.setKey·setLevels
// 화면에 들어올 때 옛 링크(host=…&q=a|b&f.X=1)는 filterState() 가 문장으로 접는다 (뜻이 똑같이 옮겨지는 것만).
import * as api from './api.js';
import { hostList, loadHosts } from './hostpicker.js';
import { icon } from './icons.js';
import { LEVELS, categoryLabel, sourceLabel } from './levels.js';
import { closePopover, openPopover } from './popover.js';
import { sinceDate } from './livefilter.js';
import { KEY_LABELS, queryBox } from './querybox.js';
import { foldParams, parseTerms, setKey, setLevels, toggleId } from './querylang.js';
import { openSavedSearches } from './savedsearch.js';
import { TIME_RANGES, fmtNum, fmtTime, html, qs, toast, wheelX } from './util.js';

const KNOWN_KEYS = ['since', 'until', 'host', 'source', 'category', 'channel', 'provider', 'user', 'account', 'ip', 'level', 'event_id', 'q', 'query'];
const SENTENCE = '__sentence__';
const ALL_LEVELS = [1, 2, 3, 4, 5];
// 한 번 눌러 거르는 이벤트 ID (점검에서 가장 자주 찾는 것). 더 넓은 묶음은 사이드바의 저장한 필터
const QUICK_IDS = [[4625, '로그온 실패'], [4740, '계정 잠금'], [4624, '로그온'], [7036, '서비스 상태'], [7031, '서비스 중단'], [1000, '앱 오류'], [6008, '비정상 종료']];
// 수준별 건수이자 그래프의 범례이자 수준 조건. 감사 실패는 서버가 경고로 바꿔 둔 것(ADR-008)이라 경고 바로 밑에, 그중 몇 건인지로 선다
const LEGEND = [...[1, 2, 3].map((lv) => [lv, LEVELS[lv]]), ['audit', { key: 'audit', label: '감사 실패' }], ...[4, 5].map((lv) => [lv, LEVELS[lv]])];
const RANGE_SHORT = { '15m': '15분', '1h': '1시간', '6h': '6시간', '24h': '24시간', '7d': '7일', '30d': '30일', '90d': '90일' };

function clean(state) {
  return Object.fromEntries(Object.entries(state).filter(([, v]) => v !== undefined && v !== null && v !== ''));
}

export const isFilterKey = (k) => KNOWN_KEYS.includes(k) || k.startsWith('f.');

/** 화면 주소의 파라미터 → 필터 상태 (옛 파라미터를 문장으로 접음). 바뀌었으면 changed */
export function filterState(params, { showTime = true } = {}) {
  const picked = Object.fromEntries(Object.entries(params).filter(([k]) => isFilterKey(k) && (showTime || (k !== 'since' && k !== 'until'))));
  const { query, rest } = foldParams(picked);
  const state = clean({ ...rest, query });
  const changed = JSON.stringify(state) !== JSON.stringify(clean(picked));
  return { state, changed };
}

/** 문장 → 켤 수준 (포함 조건들의 교집합 − 제외). 수준 조건이 없으면 null (= 전체, 모두 꺼짐) */
export function levelsOf(terms) {
  const level = terms.filter((t) => t.key === 'level');
  if (!level.length) return null;
  let allowed = [...ALL_LEVELS];
  for (const t of level.filter((x) => !x.neg)) allowed = allowed.filter((v) => t.values.includes(v));
  const excluded = new Set(level.filter((x) => x.neg).flatMap((x) => x.values));
  return allowed.filter((v) => !excluded.has(v));
}

/** '감사 실패'가 켜진 문장인가: Security 채널의 경고만 */
const auditOnly = (terms) => selectOf(terms, 'channel').value === 'Security' && String(levelsOf(terms)) === '3';

/** 문장 → 드롭다운 값: '' (조건 없음) | 값 하나 | SENTENCE (여러 값·여러 조건) */
function selectOf(terms, key) {
  const inc = terms.filter((t) => t.key === key && !t.neg);
  const exc = terms.filter((t) => t.key === key && t.neg).reduce((n, t) => n + t.values.length, 0);
  if (!inc.length) return { value: '', excluded: exc };
  if (inc.length === 1 && inc[0].values.length === 1) return { value: inc[0].values[0], excluded: exc };
  return { value: SENTENCE, excluded: exc, count: inc.length };
}

/**
 * @param {HTMLElement} el
 * @param {object} initial  filterState() 의 state
 * @param {{showTime?: boolean, slots?: {tools?: HTMLElement, hosts?: HTMLElement, chart?: HTMLElement, lead?: HTMLElement, tail?: HTMLElement},
 *   onChange: (state) => void, loadedAt?: () => Date|null, linkParams?: () => object}} opt
 *   slots: 화면이 만든 요소를 끼울 곳 — tools(문장 줄의 오른쪽 끝), hosts(PC 탭), chart(막대그래프 — 수준별 건수가 그 왼쪽에 선다), lead·tail(목록 바로 위 줄의 앞뒤)
 *   loadedAt: 지금 보이는 결과를 불러온 시각 — '링크 복사'가 그 구간으로 고정한다
 *   linkParams: 검색 조건은 아니지만 링크에 함께 넣을 것 (표시할 열)
 * @returns {Promise<{setState(state), showServerError(err), terms(): any[]|null, destroy()}>}
 */
export async function filterBar(el, initial, { showTime = true, slots = {}, onChange, loadedAt = () => null, linkParams = () => ({}) }) {
  let state = clean(initial);
  el.innerHTML = html`<div class="filterbar">
    <div class="fb-top">
      <div class="fb-query" data-query></div>
      <div class="fb-tools">
        ${showTime ? html`<div class="fb-range" data-range></div>` : ''}
        <div class="fb-actions">
          <button type="button" class="btn ghost sm icon" data-saved title="저장한 검색" aria-label="저장한 검색">${icon('bookmark', 18)}</button>
          ${showTime ? html`<button type="button" class="btn ghost sm icon" data-copy title="현재 구간을 고정한 링크 복사" aria-label="링크 복사">${icon('link', 18)}</button>` : ''}
          <button type="button" class="btn ghost sm icon" data-reset title="조건 초기화" aria-label="조건 초기화">${icon('reset', 18)}</button>
        </div>
      </div>
    </div>
    <div class="fb-scope"></div>
    <div class="fb-bar">
      <div class="fb-ids" role="group" aria-label="자주 찾는 이벤트 ID" data-ids></div>
      <div class="fb-selects" data-selects></div>
    </div>
    <div class="fb-active" data-active hidden></div>
  </div>`;
  const part = (name) => el.querySelector(`[data-${name}]`);
  let destroyed = false;
  const rangeEl = part('range');
  if (slots.tools) el.querySelector('.fb-tools').append(slots.tools);
  el.querySelector('.fb-scope').append(slots.hosts);
  el.querySelector('.fb-scope').after(slots.chart);
  // 단추는 한 번만 만들고 눌림·건수만 바꾼다 — 실시간으로 몇 초마다 갈아 끼우면 누르던 단추가 사라지고 키보드 초점이 풀린다
  const levelsEl = Object.assign(document.createElement('div'), { className: 'lv-box', innerHTML: html`${LEGEND.map(([k, m]) => html`
    <button type="button" class="lv-b ${m.key}" data-level="${k}" aria-pressed="false"><span class="lv-name">${m.label}</span><span class="lv-n num none" data-n>–</span></button>`)}` });
  levelsEl.setAttribute('role', 'group');
  levelsEl.setAttribute('aria-label', '수준별 건수');
  slots.chart.prepend(levelsEl);
  if (slots.lead) el.querySelector('.fb-bar').prepend(slots.lead);
  if (slots.tail) el.querySelector('.fb-bar').append(slots.tail);
  wheelX(part('ids'));

  // 고르기 목록은 뒤에 온다 — 그동안에도 문장을 치고 칩을 누를 수 있게 기다리지 않는다
  const lists = { category: [], channel: [] };
  let sources = [];
  let listsAt = 0;
  Promise.all([
    loadHosts().catch(() => {}),
    api.get('/api/stats/top', { field: 'channel', since: '7d', limit: 30 }).catch(() => ({ items: [] })),
    api.get('/api/meta').catch(() => ({ sources: [] })),
  ]).then(([, channels, meta]) => {
    if (destroyed) return;
    lists.category = Object.keys(meta.categories || {});
    lists.channel = channels.items.map((c) => c.value).filter(Boolean);
    sources = Object.keys(meta.sources || {});
    listsAt = 1;
    renderControls();
  });

  let ready = false;   // queryBox 가 만들어지면서 한 번 해석을 부른다 — box 가 생긴 뒤에만 컨트롤을 그린다
  const box = queryBox(part('query'), {
    value: state.query ?? '',
    since: () => state.since,
    slashShortcut: true,
    plain: true,
    // 서버와 같은 셈: 경로가 남는 f. 파라미터만 (filters.from_params)
    fieldBudget: () => 10 - Object.keys(state).filter((k) => k.startsWith('f.') && k.slice(2).split('.').some(Boolean)).length,
    suggestions: () => ({ host: hostList().map((h) => h.host), channel: lists.channel, source: sources }),
    // 서버의 실제 값 (B-65) — 지금 기간 안에서. 받아 둔 목록(수집 PC·최근 채널)에 없는 사용자·IP 표기도
    fetchValues: async (key, prefix) => (await api.get('/api/suggest', { key, prefix, since: state.since || '7d', until: state.until, limit: 15 }))
      .items.map((i) => i.value),
    onCommit: (text) => commit({ query: text }),
    onAnalyze: () => { if (ready) renderControls(); },
  });
  ready = true;

  let undoToast = null;

  function emit() { onChange({ ...state }); }

  function commit(patch) {
    const sinceBefore = [state.since, state.until].join('|');
    state = clean({ ...state, ...patch });
    if ([state.since, state.until].join('|') !== sinceBefore) box.refresh();   // 긴 기간 린트는 기간에 달렸다
    renderControls();
    emit();
  }

  /** 컨트롤이 문장을 고친다. 여러 조건·여러 값·제외를 한꺼번에 바꿨으면 되돌리기 토스트 */
  function editSentence(next, label, touched) {
    const before = box.committed;
    box.set(next, { commit: true });
    if (touched.length > 1 || touched.some((t) => t.neg || t.values.length > 1)) {
      undoToast?.remove();
      // 화면을 떠난 뒤 누르면 아무것도 하지 않는다 (떠난 화면의 주소·연결을 되살리지 않게)
      undoToast = toast(`${label} 조건을 변경했습니다.`, {
        action: { label: '되돌리기', onClick: () => { if (!destroyed) box.set(before, { commit: true }); } }, duration: 6000,
      });
    }
  }

  function options(key, current, allLabel, label = (v) => v) {
    const values = lists[key];
    const list = current.value && current.value !== SENTENCE && !values.includes(current.value) ? [current.value, ...values] : values;
    const all = current.excluded ? `${allLabel} (제외 ${current.excluded})` : allLabel;
    return html`<option value="" ${current.excluded ? 'data-x' : ''} ${current.value === '' ? 'selected' : ''}>${all}</option>
      ${current.value === SENTENCE ? html`<option value="${SENTENCE}" selected>문장 조건 (${current.count}개)</option>` : ''}
      ${list.map((v) => html`<option value="${v}" ${v === current.value ? 'selected' : ''}>${label(v)}</option>`)}`;
  }

  // ------------------------------------------------------------ 기간 (문장 줄의 오른쪽)
  const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
  // 1분보다 좁은 막대를 고른 구간은 초까지 — 빼면 시작과 끝이 같은 시각으로 보인다
  const exact = (a, b) => [a, b].some((t) => new Date(t).getSeconds() > 0);
  const rangeText = (a, b, seconds = exact(a, b) && new Date(b) - new Date(a) < 600_000) => {   // 긴 구간의 초는 읽을 일이 없고 좁은 도구 줄에서 끝이 잘린다
    return `${fmtTime(a, { seconds }).slice(5)} – ${fmtTime(b, { seconds }).slice(sameDay(a, b) ? 11 : 5)}`;
  };
  const isCustom = () => Boolean(state.until || (state.since && !TIME_RANGES.some(([k]) => k === state.since)));
  const localValue = (d, exact) => new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, exact && d.getSeconds() ? 19 : 16);
  const pickSince = (since) => commit({ since, until: '' });

  let lastRange = '';
  /** 넓으면 한 번에 누르는 단추들, 좁으면(상세가 붙음·휴대폰) 고르기 단추 하나 — 어느 쪽을 보일지는 폭이 정한다 (logs.css) */
  function renderRange() {
    const signature = `${state.since}|${state.until}`;
    if (!rangeEl || signature === lastRange) return;
    lastRange = signature;
    const custom = isCustom();
    const text = custom && state.until ? rangeText(state.since, state.until) : '';
    const full = text ? rangeText(state.since, state.until, exact(state.since, state.until)) : '';
    rangeEl.innerHTML = html`<div class="seg fb-range-all" role="group" aria-label="기간">
      ${TIME_RANGES.map(([v, label]) => html`<button type="button" data-since="${v}" class="${!custom && state.since === v ? 'on' : ''}" aria-pressed="${!custom && state.since === v}" title="${label}">${RANGE_SHORT[v]}</button>`)}
      <button type="button" data-custom class="${custom ? 'on' : ''}" title="${full || '기간 직접 지정'}" aria-haspopup="dialog" aria-expanded="false">${text || '직접'}</button></div>
      <button type="button" class="btn sm fb-range-one${custom ? ' on' : ''}" data-range-menu title="${full || '기간'}" aria-label="기간: ${full || RANGE_SHORT[state.since] || '직접'}" aria-haspopup="dialog" aria-expanded="false">${icon('clock')}<span class="num">${text || RANGE_SHORT[state.since] || '직접'}</span>${icon('chevron')}</button>`;
    rangeEl.querySelectorAll('[data-since]').forEach((b) => b.addEventListener('click', () => pickSince(b.dataset.since)));
    rangeEl.querySelector('[data-custom]').addEventListener('click', (e) => openRange(e.currentTarget, false));
    rangeEl.querySelector('[data-range-menu]').addEventListener('click', (e) => openRange(e.currentTarget, true));
  }
  function openRange(anchor, presets) {
    const custom = isCustom();
    const from = sinceDate(state.since || '24h') ?? new Date(Date.now() - 86_400_000);
    const a0 = localValue(from, custom);
    const b0 = localValue(state.until ? new Date(state.until) : new Date(), Boolean(state.until));
    const step = (v) => (v.length > 16 ? 1 : 60);
    const pop = openPopover(anchor, html`${presets ? html`<div class="pop-presets" role="group" aria-label="최근 기간">${TIME_RANGES.map(([v, label]) => html`
        <button type="button" class="chip ${!custom && state.since === v ? 'on' : ''}" data-preset="${v}" aria-pressed="${!custom && state.since === v}" title="${label}">${RANGE_SHORT[v]}</button>`)}</div>` : ''}
      <form class="pop-form">
        <label class="field"><span>시작</span><input class="input" type="datetime-local" name="from" required step="${step(a0)}" value="${a0}"></label>
        <label class="field"><span>종료</span><input class="input" type="datetime-local" name="to" required step="${step(b0)}" value="${b0}"></label>
        <div data-err></div>
        <button class="btn primary" type="submit">적용</button></form>`, { align: 'end', label: '기간 지정', width: 248 });
    pop?.querySelectorAll('[data-preset]').forEach((b) => b.addEventListener('click', () => { closePopover(); pickSince(b.dataset.preset); }));
    const form = pop?.querySelector('form');
    form?.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const a = new Date(form.elements.from.value);
      const b = new Date(form.elements.to.value);
      if (!(a < b)) { form.querySelector('[data-err]').innerHTML = html`<div class="error-box">종료 시각은 시작 시각보다 늦어야 합니다.</div>`; return; }
      closePopover();
      commit({ since: a.toISOString(), until: b.toISOString() });
    });
  }

  const levelBtns = [...levelsEl.querySelectorAll('[data-level]')];
  levelBtns.forEach((b) => b.addEventListener('click', () => {
    const cur = parseTerms(box.value);
    if (b.dataset.level === 'audit') {
      const on = auditOnly(cur);
      editSentence(setLevels(setKey(box.value, 'channel', on ? '' : 'Security'), on ? [] : [3]), '감사 실패', on ? [] : cur.filter((t) => t.key === 'level' || t.key === 'channel'));
      return;
    }
    const lv = Number(b.dataset.level);
    if (lv === 3 && auditOnly(cur)) { editSentence(setKey(box.value, 'channel', ''), '채널', []); return; }   // 감사 실패에서 경고 전체로 넓힌다
    const now = new Set(levelsOf(cur) ?? []);
    now.has(lv) ? now.delete(lv) : now.add(lv);
    editSentence(setLevels(box.value, [...now]), '수준', cur.filter((t) => t.key === 'level'));
  }));
  function paintLevels(terms, lockTitle) {
    const on = terms ? levelsOf(terms) : null;
    const audit = Boolean(terms) && auditOnly(terms);
    levelBtns.forEach((b) => {
      const k = b.dataset.level;
      b.disabled = !terms;
      b.setAttribute('aria-pressed', String(k === 'audit' ? audit : Boolean(on?.includes(Number(k))) && !(audit && k === '3')));
      b.title = lockTitle || (k === 'audit' ? '보안 로그의 감사 실패만 보기. 경고 수준에 포함됩니다.' : `${LEVELS[k].label} 수준만 보기`);
    });
  }

  let lastControls = '';
  // 다시 그려도 키보드로 있던 단추·고르기 칸에 초점을 남긴다
  const KEEP = ['since', 'custom', 'eventId', 'sel'];
  function keepFocus(draw) {
    const at = el.contains(document.activeElement) ? document.activeElement : null;
    const key = at && KEEP.find((k) => k in at.dataset);
    draw();
    if (!key || at.isConnected) return;
    const attr = key === 'eventId' ? 'event-id' : key;
    el.querySelector(`[data-${attr}="${CSS.escape(at.dataset[key])}"]`)?.focus({ preventScroll: true });
  }
  function renderControls() { keepFocus(drawControls); }
  function drawControls() {
    renderRange();
    let terms = null;
    try { terms = parseTerms(box.value); } catch { /* 문장이 틀리면 컨트롤을 잠근다 */ }
    // 보이는 것이 같으면 다시 그리지 않는다 — 입력 칸이 포커스를 잃으며(change) 확정할 때 다시 그리면,
    // 그 순간 누르던 칩·드롭다운·단추가 사라져 첫 클릭이 먹히지 않는다
    const leftovers = Object.entries(state).filter(([k]) => !['since', 'until', 'query'].includes(k));
    const signature = JSON.stringify([terms && terms.map(({ span, ...t }) => t), leftovers, listsAt]);
    if (signature === lastControls) return;
    lastControls = signature;
    const locked = !terms;
    const lockTitle = locked ? '검색 문장의 오류를 수정하세요.' : '';
    paintLevels(terms, lockTitle);
    const ids = (terms ?? []).filter((t) => t.key === 'event_id' && !t.neg);
    const idOn = (id) => ids.length === 1 && ids[0].values.includes(id);
    const sel = (key) => (terms ? selectOf(terms, key) : { value: '', excluded: 0 });
    part('ids').innerHTML = html`${QUICK_IDS.map(([id, label]) => html`<button type="button" class="fb-q" data-event-id="${id}" aria-pressed="${idOn(id)}" ${locked ? 'disabled' : ''} title="${lockTitle || `이벤트 ID ${id}`}"><span class="mono">${id}</span>${label}</button>`)}`;
    part('selects').innerHTML = html`<select class="select" data-sel="category" aria-label="분류" ${locked ? 'disabled' : ''} title="${lockTitle || '분류'}">${options('category', sel('category'), '전체 분류', categoryLabel)}</select>
      <select class="select" data-sel="channel" aria-label="채널" ${locked ? 'disabled' : ''} title="${lockTitle || '채널'}">${options('channel', sel('channel'), '전체 채널')}</select>`;
    part('active').hidden = !leftovers.length;
    part('active').innerHTML = html`${leftovers.map(([k, v]) => html`<span class="chip on" title="검색 문장에 포함되지 않은 이전 링크의 조건">${k.startsWith('f.') ? `원본 ${k.slice(2)}` : KEY_LABELS[k === 'q' ? 'msg' : k] ?? k} = ${k === 'source' ? sourceLabel(v) : v}
      <button type="button" class="btn ghost sm x" data-remove="${k}" aria-label="해제">${icon('close')}</button></span>`)}`;

    part('ids').querySelectorAll('[data-event-id]').forEach((b) => b.addEventListener('click', () => {
      const cur = parseTerms(box.value).filter((t) => t.key === 'event_id' && !t.neg);
      editSentence(toggleId(box.value, Number(b.dataset.eventId)), '이벤트 ID', cur.length > 1 ? cur : []);
    }));
    part('selects').querySelectorAll('select[data-sel]').forEach((s) => s.addEventListener('change', () => {
      const key = s.dataset.sel;
      if (s.value === SENTENCE) return;
      const cur = parseTerms(box.value);
      const touched = cur.filter((t) => t.key === key && (!t.neg || t.values.includes(s.value)));
      editSentence(setKey(box.value, key, s.value), KEY_LABELS[key], touched);
    }));
    part('active').querySelectorAll('[data-remove]').forEach((b) => b.addEventListener('click', () => commit({ [b.dataset.remove]: '' })));
  }

  part('saved').addEventListener('click', () => openSavedSearches({
    query: () => box.committed,
    apply: (text) => { if (!destroyed) box.set(text, { commit: true }); },
  }));
  part('reset').addEventListener('click', () => {
    state = showTime ? { since: '24h' } : {};
    box.set('');
    renderControls();
    emit();
  });
  part('copy')?.addEventListener('click', async () => {
    // 상대 기간(24h)은 나중에 열면 다른 결과 → 지금 보이는 결과를 불러온 구간으로 고정해서 복사
    const loaded = loadedAt() ?? new Date();
    const until = state.until ? new Date(state.until) : loaded;
    const relative = /^\d+\s*[smhdw]$/.test(state.since || '24h');
    const since = relative ? new Date(loaded.getTime() - (Date.now() - sinceDate(state.since || '24h').getTime())) : new Date(state.since);
    const params = { ...state, ...linkParams(), since: since.toISOString(), until: until.toISOString() };
    const url = `${location.origin}${location.pathname}#/events?${qs(params)}`;
    try {
      await navigator.clipboard.writeText(url);
      toast('현재 구간의 링크를 복사했습니다.', { type: 'success' });
    } catch {
      toast('링크를 복사하지 못했습니다. 주소창의 주소를 복사하세요.', { type: 'error' });
    }
  });

  renderControls();

  return {
    setState(next) {
      state = clean(next);
      if ((state.query ?? '') !== box.committed) box.set(state.query ?? '');
      box.refresh();
      renderControls();
    },
    /** 서버가 400 으로 거절: 문장 오류면 입력 칸에 위치를 칠한다 */
    showServerError(err) {
      if (err?.queryError) box.showServerError(err.queryError, state.query ?? '');
    },
    /** 상세 패널의 '좁히기·제외': 문장에 조건 하나를 더해 바로 확정 */
    applySentence(text) { box.set(text, { commit: true }); },
    get query() { return box.committed; },
    focus() { box.input.focus({ preventScroll: true }); },
    get broken() { return box.broken; },
    /** 수준별 건수 {1: n, …, audit: n} | null(모름). 값이 null 이면 그 칸만 모름 */
    setLevelCounts(next) { levelBtns.forEach((b) => { const n = next?.[b.dataset.level]; const el = b.querySelector('[data-n]'); el.textContent = n == null ? '–' : fmtNum(n); el.classList.toggle('none', !n); }); },
    destroy() {
      destroyed = true;
      undoToast?.remove();
      closePopover();
      box.destroy();
    },
  };
}
