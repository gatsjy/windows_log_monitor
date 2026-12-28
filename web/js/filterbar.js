// 검색/실시간 화면 상단의 필터 막대 (B-01: 검색 문장이 조건의 정본).
// 상태: { since, until, query, ...옛 파라미터 중 문장으로 옮기지 못한 것 }. 드롭다운·수준 칩은 문장을 보여 주고 고치는 창이다:
//   문장 → 컨트롤: 그 키의 포함 조건이 값 하나면 그 값, 아니면 '문장 조건'  /  컨트롤 → 문장: querylang.setKey·setLevels
// 화면에 들어올 때 옛 링크(host=…&q=a|b&f.X=1)는 filterState() 가 문장으로 접는다 (뜻이 똑같이 옮겨지는 것만).
import * as api from './api.js';
import { hostList, loadHosts } from './hostpicker.js';
import { icon } from './icons.js';
import { LEVELS, categoryLabel, levelIcon, sourceLabel } from './levels.js';
import { closePopover, openPopover } from './popover.js';
import { sinceDate } from './livefilter.js';
import { KEY_LABELS, queryBox } from './querybox.js';
import { foldParams, parseTerms, setKey, setLevels, toggleId } from './querylang.js';
import { openSavedSearches } from './savedsearch.js';
import { TIME_RANGES, fmtCompact, fmtTime, html, qs, toast } from './util.js';

const KNOWN_KEYS = ['since', 'until', 'host', 'source', 'category', 'channel', 'provider', 'user', 'account', 'ip', 'level', 'event_id', 'q', 'query'];
const SENTENCE = '__sentence__';
const ALL_LEVELS = [1, 2, 3, 4, 5];
// 한 번 눌러 거르는 이벤트 ID (점검에서 가장 자주 찾는 것). 더 넓은 묶음은 사이드바의 저장한 필터
const QUICK_IDS = [[4625, '로그온 실패'], [4740, '계정 잠금'], [4624, '로그온'], [7036, '서비스 상태'], [7031, '서비스 중단'], [1000, '앱 오류'], [6008, '비정상 종료']];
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

/** 문장 → 수준 칩에 켤 수준 (포함 조건들의 교집합 − 제외). 수준 조건이 없으면 null (= 전체, 칩 모두 꺼짐) */
export function levelsOf(terms) {
  const level = terms.filter((t) => t.key === 'level');
  if (!level.length) return null;
  let allowed = [...ALL_LEVELS];
  for (const t of level.filter((x) => !x.neg)) allowed = allowed.filter((v) => t.values.includes(v));
  const excluded = new Set(level.filter((x) => x.neg).flatMap((x) => x.values));
  return allowed.filter((v) => !excluded.has(v));
}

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
 * @param {{showTime?: boolean, rangeEl?: HTMLElement|null, chartEl?: HTMLElement|null, onChange: (state) => void, loadedAt?: () => Date|null, linkParams?: () => object}} opt
 *   rangeEl: 기간 단추를 둘 곳 (화면 위 도구 줄). 없으면 막대 안의 드롭다운
 *   chartEl: 검색 칸 바로 아래에 둘 그래프 (loghist.js)
 *   loadedAt: 지금 보이는 결과를 불러온 시각 — '링크 복사'가 그 구간으로 고정한다
 *   linkParams: 검색 조건은 아니지만 링크에 함께 넣을 것 (표시할 열)
 * @returns {Promise<{setState(state), showServerError(err), terms(): any[]|null, destroy()}>}
 */
export async function filterBar(el, initial, { showTime = true, rangeEl = null, chartEl = null, onChange, loadedAt = () => null, linkParams = () => ({}) }) {
  let state = clean(initial);
  el.innerHTML = '<div class="filterbar"><div class="skeleton" style="height:72px;flex:1"></div></div>';
  if (chartEl) el.firstElementChild.append(chartEl);

  const [, channels, meta] = await Promise.all([
    loadHosts().catch(() => {}),
    api.get('/api/stats/top', { field: 'channel', since: '7d', limit: 30 }).catch(() => ({ items: [] })),
    api.get('/api/meta').catch(() => ({ sources: [] })),
  ]);
  const lists = {
    category: Object.keys(meta.categories || {}),
    channel: channels.items.map((c) => c.value).filter(Boolean),
  };
  const sources = Object.keys(meta.sources || {});

  el.innerHTML = html`<div class="filterbar">
    <div class="fb-query" data-query></div>
    <div class="fb-controls" data-controls></div>
  </div>`;
  if (chartEl) el.querySelector('[data-query]').after(chartEl);
  const controls = el.querySelector('[data-controls]');
  let ready = false;   // queryBox 가 만들어지면서 한 번 해석을 부른다 — box 가 생긴 뒤에만 컨트롤을 그린다
  const box = queryBox(el.querySelector('[data-query]'), {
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

  let destroyed = false;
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

  // ------------------------------------------------------------ 기간 단추 (화면 위 도구 줄)
  const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
  // 1분보다 좁은 막대를 고른 구간은 초까지 — 빼면 시작과 끝이 같은 시각으로 보인다
  const exact = (a, b) => [a, b].some((t) => new Date(t).getSeconds() > 0);
  const rangeText = (a, b, seconds = exact(a, b) && new Date(b) - new Date(a) < 600_000) => {   // 긴 구간의 초는 읽을 일이 없고 좁은 도구 줄에서 끝이 잘린다
    return `${fmtTime(a, { seconds }).slice(5)} – ${fmtTime(b, { seconds }).slice(sameDay(a, b) ? 11 : 5)}`;
  };
  const isCustom = () => Boolean(state.until || (state.since && !TIME_RANGES.some(([k]) => k === state.since)));
  const localValue = (d, exact) => new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, exact && d.getSeconds() ? 19 : 16);
  function renderRange() {
    const custom = isCustom();
    rangeEl.innerHTML = html`<div class="seg" role="group" aria-label="기간">
      ${TIME_RANGES.map(([v, label]) => html`<button type="button" data-since="${v}" class="${!custom && state.since === v ? 'on' : ''}" aria-pressed="${!custom && state.since === v}" title="${label}">${RANGE_SHORT[v]}</button>`)}
      <button type="button" data-custom class="${custom ? 'on' : ''}" title="${custom && state.until ? rangeText(state.since, state.until, exact(state.since, state.until)) : ''}" aria-haspopup="dialog" aria-expanded="false">${custom && state.until
        ? rangeText(state.since, state.until) : '직접'}</button></div>`;
    rangeEl.querySelectorAll('[data-since]').forEach((b) => b.addEventListener('click', () => commit({ since: b.dataset.since, until: '' })));
    rangeEl.querySelector('[data-custom]').addEventListener('click', (e) => {
      const from = sinceDate(state.since || '24h') ?? new Date(Date.now() - 86_400_000);
      const a0 = localValue(from, custom);
      const b0 = localValue(state.until ? new Date(state.until) : new Date(), Boolean(state.until));
      const step = (v) => (v.length > 16 ? 1 : 60);
      const pop = openPopover(e.currentTarget, html`<form class="pop-form">
        <label class="field"><span>시작</span><input class="input" type="datetime-local" name="from" required step="${step(a0)}" value="${a0}"></label>
        <label class="field"><span>종료</span><input class="input" type="datetime-local" name="to" required step="${step(b0)}" value="${b0}"></label>
        <div data-err></div>
        <button class="btn primary" type="submit">적용</button></form>`, { align: 'end', label: '기간 지정', width: 248 });
      const form = pop?.querySelector('form');
      form?.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const a = new Date(form.elements.from.value);
        const b = new Date(form.elements.to.value);
        if (!(a < b)) { form.querySelector('[data-err]').innerHTML = html`<div class="error-box">종료 시각은 시작 시각보다 늦어야 합니다.</div>`; return; }
        closePopover();
        commit({ since: a.toISOString(), until: b.toISOString() });
      });
    });
  }

  let counts = null;   // 수준별 건수 (검색 화면이 결과와 함께 알려 준다) — 칩이 막대그래프의 범례를 겸한다
  function paintCounts() {
    controls.querySelectorAll('[data-lv-n]').forEach((x) => { x.textContent = counts ? fmtCompact(counts[x.dataset.lvN] ?? 0) : ''; });
  }

  let lastControls = '';
  function renderControls() {
    let terms = null;
    try { terms = parseTerms(box.value); } catch { /* 문장이 틀리면 컨트롤을 잠근다 */ }
    // 보이는 것이 같으면 다시 그리지 않는다 — 입력 칸이 포커스를 잃으며(change) 확정할 때 다시 그리면,
    // 그 순간 누르던 칩·드롭다운·단추가 사라져 첫 클릭이 먹히지 않는다
    const signature = JSON.stringify([terms && terms.map(({ span, ...t }) => t), Object.entries(state).filter(([k]) => k !== 'query')]);
    if (signature === lastControls) return;
    lastControls = signature;
    if (rangeEl) renderRange();
    const locked = !terms;
    const lockTitle = locked ? '검색 문장의 오류를 수정하세요.' : '';
    const levels = terms ? levelsOf(terms) : null;
    const ids = (terms ?? []).filter((t) => t.key === 'event_id' && !t.neg);
    const idOn = (id) => ids.length === 1 && ids[0].values.includes(id);
    const custom = isCustom();
    const leftovers = Object.entries(state).filter(([k]) => !['since', 'until', 'query'].includes(k));
    const sel = (key) => (terms ? selectOf(terms, key) : { value: '', excluded: 0 });
    controls.innerHTML = html`<div class="fb-row">
      <div class="fb-group fb-levels" role="group" aria-label="수준">
        ${Object.entries(LEVELS).map(([lv, m]) => {
          const on = Boolean(levels?.includes(Number(lv)));
          return html`<button type="button" class="chip lvl-chip ${m.key} ${on ? 'on' : ''}" data-level="${lv}" aria-pressed="${on}" ${locked ? 'disabled' : ''} title="${lockTitle}">${levelIcon(Number(lv))}${m.label}<span class="chip-n num" data-lv-n="${lv}"></span></button>`;
        })}
        ${levels && !levels.length ? html`<span class="muted fb-hint">일치하는 수준이 없습니다.</span>` : ''}
      </div>
      <div class="fb-group fb-actions">
        <button type="button" class="btn ghost sm" data-saved title="저장한 검색">${icon('bookmark', 18)}<span class="lbl">저장한 검색</span></button>
        ${showTime ? html`<button type="button" class="btn ghost sm" data-copy title="현재 구간을 고정한 링크 복사">${icon('link', 18)}<span class="lbl">링크 복사</span></button>` : ''}
        <button type="button" class="btn ghost sm" data-reset title="초기화">${icon('reset', 18)}<span class="lbl">초기화</span></button>
      </div>
      </div><div class="fb-row">
      <div class="fb-group fb-ids" role="group" aria-label="자주 찾는 이벤트 ID">
        ${QUICK_IDS.map(([id, label]) => html`<button type="button" class="chip ${idOn(id) ? 'on' : ''}" data-event-id="${id}" aria-pressed="${idOn(id)}" ${locked ? 'disabled' : ''} title="${lockTitle || `이벤트 ID ${id}`}"><span class="mono">${id}</span>${label}</button>`)}
      </div>
      <div class="fb-group fb-selects">
        ${showTime && !rangeEl ? html`<select class="select" data-k="since" aria-label="기간">
          ${custom ? html`<option value="" selected>사용자 지정 구간</option>` : ''}
          ${TIME_RANGES.map(([v, label]) => html`<option value="${v}" ${!custom && state.since === v ? 'selected' : ''}>${label}</option>`)}
        </select>` : ''}
        <select class="select" data-sel="category" aria-label="분류" ${locked ? 'disabled' : ''} title="${lockTitle}">${options('category', sel('category'), '전체 분류', categoryLabel)}</select>
        <select class="select" data-sel="channel" aria-label="채널" ${locked ? 'disabled' : ''} title="${lockTitle}">${options('channel', sel('channel'), '전체 채널')}</select>
      </div>
      </div>
      ${(custom && state.until && !rangeEl) || leftovers.length ? html`<div class="fb-group fb-active">
        ${custom && state.until && !rangeEl ? html`<span class="chip on">${fmtTime(state.since, { seconds: false })} – ${fmtTime(state.until, { seconds: false, date: false })}
          <button type="button" class="btn ghost sm x" data-clear-range aria-label="구간 해제">${icon('close')}</button></span>` : ''}
        ${leftovers.map(([k, v]) => html`<span class="chip on" title="검색 문장에 포함되지 않은 이전 링크의 조건">${k.startsWith('f.') ? `원본 ${k.slice(2)}` : KEY_LABELS[k === 'q' ? 'msg' : k] ?? k} = ${k === 'source' ? sourceLabel(v) : v}
          <button type="button" class="btn ghost sm x" data-remove="${k}" aria-label="해제">${icon('close')}</button></span>`)}
      </div>` : ''}`;

    paintCounts();
    controls.querySelectorAll('[data-event-id]').forEach((b) => b.addEventListener('click', () => {
      const cur = parseTerms(box.value).filter((t) => t.key === 'event_id' && !t.neg);
      editSentence(toggleId(box.value, Number(b.dataset.eventId)), '이벤트 ID', cur.length > 1 ? cur : []);
    }));
    controls.querySelector('[data-k="since"]')?.addEventListener('change', (e) => commit({ since: e.target.value, until: '' }));
    controls.querySelectorAll('select[data-sel]').forEach((s) => s.addEventListener('change', () => {
      const key = s.dataset.sel;
      if (s.value === SENTENCE) return;
      const cur = parseTerms(box.value);
      const touched = cur.filter((t) => t.key === key && (!t.neg || t.values.includes(s.value)));
      editSentence(setKey(box.value, key, s.value), KEY_LABELS[key], touched);
    }));
    controls.querySelectorAll('[data-level]').forEach((b) => b.addEventListener('click', () => {
      const cur = parseTerms(box.value);
      const now = new Set(levelsOf(cur) ?? []);
      const lv = Number(b.dataset.level);
      now.has(lv) ? now.delete(lv) : now.add(lv);
      editSentence(setLevels(box.value, [...now]), '수준', cur.filter((t) => t.key === 'level'));
    }));
    controls.querySelectorAll('[data-remove]').forEach((b) => b.addEventListener('click', () => commit({ [b.dataset.remove]: '' })));
    controls.querySelector('[data-clear-range]')?.addEventListener('click', () => commit({ since: '24h', until: '' }));
    controls.querySelector('[data-saved]').addEventListener('click', () => openSavedSearches({
      query: () => box.committed,
      apply: (text) => { if (!destroyed) box.set(text, { commit: true }); },
    }));
    controls.querySelector('[data-reset]').addEventListener('click', () => {
      state = showTime ? { since: '24h' } : {};
      box.set('');
      renderControls();
      emit();
    });
    controls.querySelector('[data-copy]')?.addEventListener('click', async () => {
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
  }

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
    get broken() { return box.broken; },
    /** 수준별 건수 {1: n, …} | null(모름) — 수준 칩 옆에 */
    setLevelCounts(next) { counts = next; paintCounts(); },
    destroy() {
      destroyed = true;
      undoToast?.remove();
      closePopover();
      box.destroy();
    },
  };
}
