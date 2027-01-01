// 대시보드 편집 패널 (B-07 3단계): 폼(위젯 목록·끌어 옮기기·위젯별 칸) + JSON 탭. 둘은 같은 초안(draft)을 고친다.
// 폼 ↔ JSON 변환·저장 전 검사는 dashform.js(node 로 시험) — 파일 형식은 그대로, 폼이 모르는 키는 남긴다.
// 저장은 연 판본(ETag)으로만(If-Match) — 그 사이 검색 화면에서 더한 위젯을 덮지 않게. 새로 만들기·복제는 If-None-Match: *.
import * as api from './api.js';
import { VAR_KEYS } from './dashvars.js';
import {
  COLORS, GROUPS, METRICS, NAME_RE, TOP_FIELDS, TYPE_LABELS, WIDGET_TYPES,
  formToWidget, moveItem, newDashboard, newWidget, takesQuery, validateDashboard, widgetToForm,
} from './dashform.js';
import { closeDrawer, openDrawer } from './drawer.js';
import { icon } from './icons.js';
import { queryBox } from './querybox.js';
import { TIME_RANGES, confirmModal, errorBox, html, navigate, promptModal, toast } from './util.js';

const REFERENCE = html`
  <div class="section-title">위젯 종류 (type)</div>
  <ul class="ref-list">
    <li><code>stat</code> 숫자 카드: <code>metric</code>(count | agents | rate), <code>up_is_good</code>, <code>color</code>(var(--이름) 또는 #16진수)</li>
    <li><code>timeseries</code> 시간대별 막대: <code>group</code>(level | channel | host | source | event_id | f.경로), <code>buckets</code>(4~400), <code>height</code></li>
    <li><code>top</code> 상위 값: <code>field</code>(host | user | account | ip | event_id | provider | channel | category | source | level | f.경로), <code>limit</code></li>
    <li><code>events</code> 최근 로그 표: <code>limit</code></li>
    <li><code>hosts</code> PC 현황</li>
    <li><code>text</code> 안내문: <code>text</code></li>
    <li><code>alerts</code> 최근 알림: <code>limit</code></li>
  </ul>
  <div class="section-title">공통 옵션</div>
  <ul class="ref-list">
    <li><code>title</code> 제목(200자), <code>w</code> 너비(1~12칸)</li>
    <li><code>query</code> 조건(검색 문장): <code>{"query":"event_id:4625 -user:svc_backup"}</code>. 이전 형식의 키(<code>host</code>·<code>level</code>·<code>f.경로</code> 등)도 사용할 수 있습니다.</li>
    <li><code>since</code> 위젯 기간. 9999일 이내의 상대 기간(단위 s·m·h·d·w). 예: "7d", "2w"</li>
  </ul>
  <div class="section-title">대시보드 옵션</div>
  <ul class="ref-list">
    <li><code>time_range</code> 기본 기간, <code>refresh_sec</code> 동기화 주기(초, 0 = 끔)</li>
    <li><code>variables</code> 변수(5개까지): <code>[{"name":"host", "key":"host", "label":"PC", "default":""}]</code>. 주소의 <code>?var-host=EMR-DB-01</code> 은
      위젯 조건에 <code>host:EMR-DB-01</code> 로 추가됩니다.</li>
  </ul>
  <p class="muted small">파일 위치: <code>config/dashboards/&lt;이름&gt;.json</code></p>`;

const clone = (v) => JSON.parse(JSON.stringify(v));
const option = (value, label, current) => html`<option value="${value}" ${value === current ? 'selected' : ''}>${label}</option>`;
/** 목록에 없는 지금 값도 선택지로 (손으로 쓴 값을 폼이 말없이 바꾸지 않게) */
const options = (list, current, blank) => {
  const known = list.some(([v]) => v === current) || (blank && current === '');
  return html`${blank ? option('', blank, current) : ''}${list.map(([v, l]) => option(v, l, current))}${known ? '' : option(current, `${current} (현재 값)`, current)}`;
};

/**
 * @param {{name: string, onSaved: () => void}} opt
 */
export async function openDashboardEditor({ name, onSaved }) {
  const body = openDrawer({ title: '대시보드 편집', subtitle: `config/dashboards/${name}.json` });
  body.innerHTML = '<div class="skeleton"></div>';
  // 편집은 지금 파일로 — 화면을 연 뒤 검색 화면에서 더한 위젯이 있을 수 있다. 저장할 때 이 판본(ETag)이 아니면 서버가 409
  let fresh;
  try {
    fresh = await api.getWithEtag(`/api/dashboards/${name}`);
  } catch (err) {
    body.innerHTML = errorBox(err);
    return;
  }
  let draft = clone(fresh.data);
  let mode = 'form';
  let nextId = 0;
  let ids = (draft.widgets || []).map(() => nextId++);   // 위젯마다 고정 번호 — 순서를 바꿔도 펼침 상태가 따라가게
  const open = new Set();
  let dragFrom = null;

  body.innerHTML = html`
    <div class="toolbar dw-bar">
      <div class="seg" role="group" data-mode aria-label="편집 방식"><button type="button" data-v="form" class="on" aria-pressed="true">폼</button><button type="button" data-v="json" aria-pressed="false">JSON</button></div>
      <button type="button" class="btn sm ghost" data-new>${icon('plus')}새 대시보드</button>
      <button type="button" class="btn sm ghost" data-copy>${icon('copy')}복제</button>
      ${name === 'overview' ? '' : html`<button type="button" class="btn sm ghost danger" data-delete>${icon('trash')}삭제</button>`}
    </div>
    <div data-pane></div>
    <div data-ref hidden>${REFERENCE}</div>
    <div class="form-actions dw-save">
      <div data-problems></div>
      <div data-msg></div>
      <span class="grow"></span><button type="button" class="btn primary" data-save>저장</button>
    </div>`;
  const pane = body.querySelector('[data-pane]');
  const msg = body.querySelector('[data-msg]');

  // ------------------------------------------------------------------ 폼
  function renderForm() {
    const d = draft;
    pane.innerHTML = html`
      <section class="form-section">
        <h3>대시보드</h3>
        <label class="field"><span>제목</span><input class="input" data-doc="title" value="${d.title ?? ''}" maxlength="200" placeholder="${name}"></label>
        <label class="field"><span>설명</span><input class="input" data-doc="description" value="${d.description ?? ''}" placeholder="화면 맨 아래에 표시"></label>
        <div class="form-row">
          <label class="field"><span>기본 기간</span><select class="select" data-doc="time_range">${options(TIME_RANGES, d.time_range ?? '', '24시간 (기본)')}</select></label>
          <label class="field"><span>동기화 주기 (초)</span><input class="input num" data-doc="refresh_sec" inputmode="numeric" value="${d.refresh_sec ?? ''}" placeholder="60 (0 = 끔)"></label>
        </div>
      </section>
      <section class="form-section">
        <h3>변수 <span class="dw-hint">입력한 값이 위젯 조건에 추가됩니다.</span></h3>
        <datalist id="dash-var-keys">${VAR_KEYS.map((k) => html`<option value="${k}">`)}<option value="f.EventData.LogonType"></datalist>
        ${(d.variables || []).map((v, i) => html`<div class="form-row dw-var" data-vi="${i}">
          <label class="field"><span>이름 (주소 var-이름)</span><input class="input mono" data-v="name" value="${v.name ?? ''}" placeholder="host"></label>
          <label class="field"><span>검색 키</span><input class="input mono" data-v="key" list="dash-var-keys" value="${v.key ?? ''}" placeholder="host"></label>
          <label class="field"><span>표시 이름</span><input class="input" data-v="label" value="${v.label ?? ''}" placeholder="PC"></label>
          <label class="field"><span>기본값</span><input class="input" data-v="default" value="${v.default ?? ''}" placeholder="비우면 전체"></label>
          <button type="button" class="btn icon ghost danger" data-var-del="${i}" title="변수 삭제" aria-label="변수 ${v.name ?? ''} 삭제">${icon('trash')}</button>
        </div>`)}
        ${(d.variables || []).length < 5 ? html`<button type="button" class="btn sm" data-var-add>${icon('plus')}변수 추가</button>` : ''}
      </section>
      <section class="form-section">
        <h3>위젯 <span class="dw-hint"><span data-count>${(d.widgets || []).length}</span>개. 손잡이를 끌거나 화살표 단추로 순서를 바꿉니다.</span></h3>
        <ol class="dw-list" data-widgets>${(d.widgets || []).map((w, i) => itemHtml(w, i))}</ol>
        <div class="toolbar">
          <select class="select" data-add-type aria-label="추가할 위젯 종류">${WIDGET_TYPES.map((t) => option(t, TYPE_LABELS[t], 'timeseries'))}</select>
          <button type="button" class="btn" data-add>${icon('plus')}위젯 추가</button>
        </div>
      </section>`;
    (draft.widgets || []).forEach((_, i) => mountQuery(i));
  }

  function itemHtml(w, i) {
    const id = ids[i];
    const isOpen = open.has(id);
    return html`<li class="dw-item ${isOpen ? 'open' : ''}" data-wi="${i}">
      <div class="dw-head">
        <span class="dw-handle" draggable="true" title="끌어서 순서 변경" aria-hidden="true">${icon('grip')}</span>
        <button type="button" class="dw-toggle" data-toggle aria-expanded="${String(isOpen)}">
          ${icon('chevron')}<span class="dw-title" data-head-title>${w.title || '(제목 없음)'}</span>
          <span class="tag-bad dw-bad" data-head-bad></span>
          <span class="dw-type">${TYPE_LABELS[w.type] ?? w.type ?? '?'}</span>
          <span class="dw-w" data-head-w>${w.w ?? 12}칸</span>
        </button>
        <span class="dw-actions">
          <button type="button" class="btn sm icon ghost" data-up ${i === 0 ? 'disabled' : ''} title="위로" aria-label="위로">${icon('up')}</button>
          <button type="button" class="btn sm icon ghost" data-down ${i === draft.widgets.length - 1 ? 'disabled' : ''} title="아래로" aria-label="아래로">${icon('down')}</button>
          <button type="button" class="btn sm icon ghost" data-dup title="위젯 복제" aria-label="위젯 복제">${icon('copy')}</button>
          <button type="button" class="btn sm icon ghost danger" data-del title="위젯 삭제" aria-label="위젯 삭제">${icon('trash')}</button>
        </span>
      </div>
      ${isOpen ? html`<div class="dw-body">${fieldsHtml(w)}</div>` : ''}
    </li>`;
  }

  function fieldsHtml(w) {
    const f = widgetToForm(w);
    const widths = Array.from({ length: 12 }, (_, k) => [String(k + 1), `${k + 1}칸${k + 1 === 12 ? ' (한 줄)' : k + 1 === 6 ? ' (1/2)' : k + 1 === 4 ? ' (1/3)' : k + 1 === 3 ? ' (1/4)' : ''}`]);
    const ranges = TIME_RANGES.map(([v, l]) => [v, l]);
    const legacy = Object.entries(f.legacy);
    return html`
      <div class="form-row">
        <label class="field"><span>종류</span><select class="select" data-k="type">${options(WIDGET_TYPES.map((t) => [t, TYPE_LABELS[t]]), f.type)}</select></label>
        <label class="field"><span>너비</span><select class="select" data-k="w">${options(widths, f.w, '12칸 (기본)')}</select></label>
      </div>
      <label class="field"><span>제목</span><input class="input" data-k="title" value="${f.title}" maxlength="200"></label>
      ${takesQuery(w) || f.query || legacy.length || f.since ? html`
        <div class="field"><span>조건 (검색 문장, 비우면 모든 로그)</span><div data-qb></div>
          ${legacy.length ? html`<div class="chips dw-legacy"><span class="muted small">이전 형식 조건 (AND)</span>
            ${legacy.map(([k, v]) => html`<span class="chip mono">${k} = ${String(v)}<button type="button" class="btn ghost x" data-legacy-del="${k}" aria-label="${k} 조건 삭제">${icon('close')}</button></span>`)}</div>` : ''}</div>
        <label class="field"><span>기간</span><select class="select" data-k="since">${options(ranges, f.since, '대시보드 기간 사용')}</select></label>` : ''}
      ${w.type === 'stat' ? html`<div class="form-row">
        <label class="field"><span>표시 값</span><select class="select" data-k="metric">${options(METRICS, f.metric, '건수 (기본)')}</select></label>
        ${(f.metric || 'count') === 'count' ? html`<label class="field"><span>증가 시 색상</span><select class="select" data-k="up_is_good">
          ${options([['true', '초록'], ['false', '빨강']], f.up_is_good, '구분 없음')}</select></label>` : ''}
        <label class="field"><span>숫자 색</span><select class="select" data-k="color">${options(COLORS, f.color, '기본')}</select></label></div>` : ''}
      ${w.type === 'timeseries' ? html`<div class="form-row">
        <label class="field"><span>구분 기준</span><input class="input" data-k="group" list="dash-groups" value="${f.group}" placeholder="level (기본)">
          <datalist id="dash-groups">${GROUPS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</datalist></label>
        <label class="field"><span>막대 수</span><input class="input num" data-k="buckets" inputmode="numeric" value="${f.buckets}" placeholder="48 (4~400)"></label>
        <label class="field"><span>높이 (px)</span><input class="input num" data-k="height" inputmode="numeric" value="${f.height}" placeholder="160"></label></div>` : ''}
      ${w.type === 'top' ? html`<div class="form-row">
        <label class="field"><span>필드</span><input class="input" data-k="field" list="dash-top-fields" value="${f.field}" placeholder="host (기본) 또는 f.경로">
          <datalist id="dash-top-fields">${TOP_FIELDS.map(([v, l]) => html`<option value="${v}">${l}</option>`)}</datalist></label>
        <label class="field"><span>개수</span><input class="input num" data-k="limit" inputmode="numeric" value="${f.limit}" placeholder="8"></label>
        <label class="field"><span>막대 색</span><select class="select" data-k="color">${options(COLORS, f.color, '기본')}</select></label></div>` : ''}
      ${['events', 'alerts'].includes(w.type) ? html`<label class="field dw-short"><span>개수</span>
        <input class="input num" data-k="limit" inputmode="numeric" value="${f.limit}" placeholder="${w.type === 'events' ? 10 : 5}"></label>` : ''}
      ${w.type === 'text' ? html`<label class="field"><span>안내문</span><textarea class="input" data-k="text" rows="4">${f.text}</textarea></label>` : ''}
      <div class="tag-bad small" data-item-errors></div>`;
  }

  function mountQuery(i) {
    const el = pane.querySelector(`[data-wi="${i}"] [data-qb]`);
    if (!el) return;
    const w = draft.widgets[i];
    queryBox(el, {
      value: w.query?.query ?? '',
      label: '위젯 조건',
      placeholder: '예: event_id:4625 -user:svc_backup',
      staleNote: false,
      onCommit: () => {},
      onAnalyze: (_terms, text) => {
        const li = el.closest('[data-wi]');
        if (!li) return;   // 다시 그려 떨어진 칸
        const at = Number(li.dataset.wi);
        if ((draft.widgets[at]?.query?.query ?? '') === text.replace(/\r\n?|\n/g, ' ').trim()) return;
        applyWidget(at, { query: text });
        showProblems();
      },
      fetchValues: async (key, prefix) => (await api.get('/api/suggest', { key, prefix, since: '7d', limit: 15 })).items.map((x) => x.value),
    });
  }

  function rerenderItem(i) {
    const li = pane.querySelector(`[data-wi="${i}"]`);
    if (!li) return;
    li.outerHTML = itemHtml(draft.widgets[i], i).toString();
    mountQuery(i);
    showProblems();
  }

  function rerenderList() {
    const ol = pane.querySelector('[data-widgets]');
    ol.innerHTML = html`${draft.widgets.map((w, i) => itemHtml(w, i))}`.toString();
    pane.querySelector('[data-count]').textContent = String(draft.widgets.length);
    draft.widgets.forEach((_, i) => mountQuery(i));
    showProblems();
  }

  function applyWidget(i, patch) {
    const before = draft.widgets[i];
    draft.widgets[i] = formToWidget(before, { ...widgetToForm(before), ...patch });
    return draft.widgets[i];
  }

  function setDoc(key, value) {
    const v = String(value).trim();
    if (v === '') delete draft[key];
    else draft[key] = key === 'refresh_sec' && /^-?\d+$/.test(v) ? Number(v) : v;
  }

  function setVar(i, key, value) {
    const v = { ...draft.variables[i] };
    // 표시 이름·기본값: 비우면 원래 없던 키는 만들지 않고, 있던 키는 빈 글로 둔다 (손으로 쓴 "default": "" 가 그대로)
    if (value === '' && ['label', 'default'].includes(key) && !(key in (fresh.data.variables?.[i] ?? {}))) delete v[key];
    else v[key] = key === 'default' || key === 'label' ? value : value.trim();
    draft.variables[i] = v;
  }

  // ------------------------------------------------------------------ 오류 표시
  function showProblems() {
    const errors = mode === 'form' ? validateDashboard(draft) : [];
    pane.querySelectorAll('[aria-invalid="true"]').forEach((el) => el.removeAttribute('aria-invalid'));
    pane.querySelectorAll('[data-head-bad], [data-item-errors]').forEach((el) => { el.textContent = ''; });
    const perItem = new Map();
    for (const e of errors) {
      const path = e.path.replace(/^대시보드\.?/, '');
      let m = path.match(/^widgets\[(\d+)\](?:\.(\w+))?/);
      if (m) {
        const i = Number(m[1]);
        perItem.set(i, [...(perItem.get(i) || []), `${fieldLabel(m[2])}: ${e.message}`]);
        const li = pane.querySelector(`[data-wi="${i}"]`);
        const el = m[2] === 'query' ? li?.querySelector('.qb-input') : li?.querySelector(`[data-k="${m[2]}"]`);
        el?.setAttribute('aria-invalid', 'true');
        continue;
      }
      m = path.match(/^variables\[(\d+)\]\.(\w+)/);
      if (m) { pane.querySelector(`[data-vi="${m[1]}"] [data-v="${m[2]}"]`)?.setAttribute('aria-invalid', 'true'); continue; }
      pane.querySelector(`[data-doc="${path}"]`)?.setAttribute('aria-invalid', 'true');
    }
    for (const [i, list] of perItem) {
      const li = pane.querySelector(`[data-wi="${i}"]`);
      if (!li) continue;
      li.querySelector('[data-head-bad]').innerHTML = html`${icon('alert')} ${list.length}`;
      const box = li.querySelector('[data-item-errors]');
      if (box) box.innerHTML = html`${list.map((t) => html`<div>${t}</div>`)}`;
    }
    const problems = body.querySelector('[data-problems]');
    problems.innerHTML = errors.length ? html`<div class="dw-problems" role="alert">
      <b>수정할 항목 ${errors.length}개</b>
      <ul>${errors.slice(0, 8).map((e) => html`<li>${placeLabel(e.path)}: ${e.message}</li>`)}</ul></div>` : '';
    body.querySelector('[data-save]').disabled = errors.length > 0;
  }

  const FIELD_LABELS = { type: '종류', title: '제목', w: '너비', since: '기간', query: '조건', metric: '표시 값', group: '구분 기준', buckets: '막대 수',
    height: '높이', field: '필드', limit: '개수', text: '안내문', color: '색', up_is_good: '증가 시 색상' };
  const VAR_LABELS = { name: '이름', key: '검색 키', label: '표시 이름', default: '기본값' };
  const fieldLabel = (k) => FIELD_LABELS[k] ?? k ?? '위젯';
  function placeLabel(path) {
    const p = path.replace(/^대시보드\.?/, '');
    let m = p.match(/^widgets\[(\d+)\](?:\.(\w+))?/);
    if (m) return `위젯 ${Number(m[1]) + 1} '${draft.widgets[Number(m[1])]?.title ?? ''}' ${fieldLabel(m[2])}`;
    m = p.match(/^variables\[(\d+)\](?:\.(\w+))?/);
    if (m) return `변수 ${Number(m[1]) + 1}${m[2] ? ` ${VAR_LABELS[m[2]] ?? m[2]}` : ''}`;
    return { title: '제목', description: '설명', time_range: '기본 기간', refresh_sec: '동기화 주기', variables: '변수', widgets: '위젯' }[p] ?? (p || '대시보드');
  }

  // ------------------------------------------------------------------ 이벤트 (위임 — 다시 그려도 잃지 않게)
  pane.addEventListener('input', (e) => {
    const t = e.target;
    if (t.closest('[data-qb]')) return;   // 조건 칸은 queryBox 의 onAnalyze 가
    if (t.dataset.doc) setDoc(t.dataset.doc, t.value);
    else if (t.dataset.v && t.closest('[data-vi]')) setVar(Number(t.closest('[data-vi]').dataset.vi), t.dataset.v, t.value);
    else if (t.dataset.k && t.closest('[data-wi]')) {
      const li = t.closest('[data-wi]');
      const i = Number(li.dataset.wi);
      const w = applyWidget(i, { [t.dataset.k]: t.value });
      if (t.dataset.k === 'title') li.querySelector('[data-head-title]').textContent = w.title || '(제목 없음)';
      if (t.dataset.k === 'w') li.querySelector('[data-head-w]').textContent = `${w.w ?? 12}칸`;
      // 종류·숫자 종류가 바뀌면 보이는 칸이 달라진다
      if (t.dataset.k === 'type' || t.dataset.k === 'metric') { rerenderItem(i); pane.querySelector(`[data-wi="${i}"] [data-k="${t.dataset.k}"]`)?.focus(); return; }
    } else return;
    showProblems();
  });
  pane.addEventListener('click', (e) => {
    const t = e.target.closest('button');
    if (!t) return;
    const li = t.closest('[data-wi]');
    const i = li ? Number(li.dataset.wi) : -1;
    if (t.matches('[data-toggle]')) {
      const id = ids[i];
      if (open.has(id)) open.delete(id); else open.add(id);
      rerenderItem(i);
      pane.querySelector(`[data-wi="${i}"] [data-toggle]`)?.focus();   // 줄을 다시 그려도 키보드 자리는 그대로
    } else if (t.matches('[data-up], [data-down]')) {
      move(i, t.matches('[data-up]') ? i - 1 : i + 1);
    } else if (t.matches('[data-dup]')) {
      const copy = { ...clone(draft.widgets[i]), ...(draft.widgets[i].title ? { title: `${draft.widgets[i].title} (복제)`.slice(0, 200) } : {}) };
      draft.widgets.splice(i + 1, 0, copy);
      ids.splice(i + 1, 0, nextId);
      open.add(nextId++);
      rerenderList();
    } else if (t.matches('[data-del]')) {
      draft.widgets.splice(i, 1);
      ids.splice(i, 1);
      rerenderList();
    } else if (t.matches('[data-legacy-del]')) {
      const { [t.dataset.legacyDel]: _, ...rest } = widgetToForm(draft.widgets[i]).legacy;
      applyWidget(i, { legacy: rest });
      rerenderItem(i);
    } else if (t.matches('[data-add]')) {
      draft.widgets = [...(draft.widgets || []), newWidget(pane.querySelector('[data-add-type]').value)];
      ids.push(nextId);
      open.add(nextId++);
      rerenderList();
      pane.querySelector(`[data-wi="${draft.widgets.length - 1}"]`)?.scrollIntoView({ block: 'nearest' });
    } else if (t.matches('[data-var-add]')) {
      const used = new Set((draft.variables || []).map((v) => v.name));
      const nameFor = ['host', 'user', 'ip', 'channel', 'source'].find((n) => !used.has(n)) ?? `v${used.size + 1}`;
      draft.variables = [...(draft.variables || []), { name: nameFor, key: VAR_KEYS.includes(nameFor) ? nameFor : 'host', label: '', default: '' }];
      renderForm();
      showProblems();
    } else if (t.matches('[data-var-del]')) {
      draft.variables.splice(Number(t.dataset.varDel), 1);
      if (!draft.variables.length && !('variables' in fresh.data)) delete draft.variables;
      renderForm();
      showProblems();
    }
  });

  function move(from, to) {
    if (to < 0 || to >= draft.widgets.length || from === to) return;
    draft.widgets = moveItem(draft.widgets, from, to);
    ids = moveItem(ids, from, to);
    rerenderList();
    pane.querySelector(`[data-wi="${to}"] ${to < from ? '[data-up]' : '[data-down]'}`)?.focus();
  }

  // 끌어 옮기기 — 손잡이(⠿)만 끌 수 있다(입력 칸 안에서 글자를 고르다 위젯이 끌리지 않게)
  pane.addEventListener('dragstart', (e) => {
    const li = e.target.closest?.('[data-wi]');
    if (!li || !e.target.matches('.dw-handle')) return;
    dragFrom = Number(li.dataset.wi);
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', String(dragFrom));
    e.dataTransfer.setDragImage(li, 20, 20);
    li.classList.add('dragging');
  });
  pane.addEventListener('dragover', (e) => {
    const li = e.target.closest?.('[data-wi]');
    if (dragFrom === null || !li) return;
    e.preventDefault();
    pane.querySelectorAll('.drop-target').forEach((x) => x.classList.remove('drop-target'));
    li.classList.add('drop-target');
  });
  pane.addEventListener('drop', (e) => {
    const li = e.target.closest?.('[data-wi]');
    if (dragFrom === null || !li) return;
    e.preventDefault();
    const to = Number(li.dataset.wi);
    const from = dragFrom;
    dragFrom = null;
    move(from, to);
  });
  pane.addEventListener('dragend', () => {
    dragFrom = null;
    pane.querySelectorAll('.dragging, .drop-target').forEach((x) => x.classList.remove('dragging', 'drop-target'));
  });

  // ------------------------------------------------------------------ JSON 탭
  function renderJson() {
    pane.innerHTML = html`<textarea class="input editor" spellcheck="false" data-json aria-label="대시보드 JSON">${JSON.stringify(draft, null, 2)}</textarea>`;
  }
  /** JSON 탭의 글 → 초안. 문법 오류면 false (탭을 바꾸거나 저장하지 않는다) */
  function takeJson() {
    try {
      const parsed = JSON.parse(pane.querySelector('[data-json]').value);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('JSON 객체여야 합니다.');
      if (Array.isArray(parsed.widgets) && parsed.widgets.length !== ids.length) ids = parsed.widgets.map(() => nextId++);
      draft = parsed;
      return true;
    } catch (err) {
      msg.innerHTML = errorBox(new Error(`JSON 문법 오류: ${err.message}`));
      return false;
    }
  }

  function setMode(next) {
    if (next === mode) return;
    if (mode === 'json' && !takeJson()) return;
    if (next === 'form' && !Array.isArray(draft.widgets)) {
      msg.innerHTML = errorBox(new Error('widgets 배열이 없어 폼으로 열 수 없습니다. JSON 탭에서 수정하세요.'));
      return;
    }
    msg.innerHTML = '';
    mode = next;
    body.querySelectorAll('[data-mode] button').forEach((b) => { b.classList.toggle('on', b.dataset.v === mode); b.setAttribute('aria-pressed', String(b.dataset.v === mode)); });
    body.querySelector('[data-ref]').hidden = mode !== 'json';
    if (mode === 'form') renderForm(); else renderJson();
    showProblems();
  }
  body.querySelector('[data-mode]').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-v]');
    if (b) setMode(b.dataset.v);
  });

  // ------------------------------------------------------------------ 저장·복제·새로·삭제
  /** 저장할 초안 — JSON 탭이면 글을 먼저 읽는다. 폼에서 이미 보인 오류는 서버까지 보내지 않는다 */
  function current() {
    if (mode === 'json' && !takeJson()) return null;
    const errors = validateDashboard(draft);
    if (errors.length) {
      msg.innerHTML = errorBox(new Error(`${placeLabel(errors[0].path)}: ${errors[0].message}`));
      return null;
    }
    return draft;
  }

  body.querySelector('[data-save]').addEventListener('click', async () => {
    const doc = current();
    if (!doc) return;
    try {
      await api.put(`/api/dashboards/${name}`, doc, fresh.etag ? { 'If-Match': fresh.etag } : {});
      closeDrawer();
      toast('대시보드를 저장했습니다.', { type: 'success' });
      onSaved?.();
    } catch (err) {
      msg.innerHTML = errorBox(err);
    }
  });

  async function askName(title, suggested) {
    const value = await promptModal({ title, message: '파일 이름을 입력하세요. 영문 소문자, 숫자, -, _ 를 64자까지 쓸 수 있습니다.', defaultValue: suggested, confirmText: '만들기' });
    if (value == null) return null;
    const target = value.trim();
    if (!NAME_RE.test(target)) {
      msg.innerHTML = errorBox(new Error('이름은 영문 소문자나 숫자로 시작해야 하며 영문 소문자, 숫자, -, _ 를 64자까지 쓸 수 있습니다.'));
      return null;
    }
    return target;
  }
  async function create(target, doc) {
    try {
      await api.put(`/api/dashboards/${target}`, doc, { 'If-None-Match': '*' });
      closeDrawer();
      toast(`'${target}' 대시보드를 만들었습니다.`, { type: 'success' });
      navigate(`dashboard/${target}`);
    } catch (err) {
      msg.innerHTML = errorBox(err);
    }
  }
  body.querySelector('[data-copy]').addEventListener('click', async () => {
    const doc = current();
    if (!doc) return;
    const target = await askName('대시보드 복제', `${name}-copy`.slice(0, 64));
    if (target) create(target, { ...clone(doc), title: `${doc.title || name} (복제)` });
  });
  body.querySelector('[data-new]').addEventListener('click', async () => {
    const target = await askName('새 대시보드', '');
    if (target) create(target, newDashboard(target));
  });
  body.querySelector('[data-delete]')?.addEventListener('click', async () => {
    const ok = await confirmModal({
      title: '대시보드 삭제',
      message: `'${draft.title || name}' 대시보드(config/dashboards/${name}.json)를 삭제하시겠습니까?\n위젯 ${(fresh.data.widgets || []).length}개도 함께 삭제되며 되돌릴 수 없습니다.`,
      confirmText: '삭제',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.send('DELETE', `/api/dashboards/${name}`, undefined, fresh.etag ? { 'If-Match': fresh.etag } : {});
      closeDrawer();
      toast('대시보드를 삭제했습니다.', { type: 'success' });
      navigate('dashboard/overview');
    } catch (err) {
      msg.innerHTML = errorBox(err);
    }
  });

  renderForm();
  showProblems();
}
