// 필드 탐색: 에이전트가 보내는 원본 JSON 에 어떤 필드가 있고, 실제로 어떤 값이 들어오는지.
import * as api from '../api.js';
import { barList } from '../charts.js';
import { fieldDoc } from '../catalog.js';
import { aliasPath } from '../querylang.js';
import { sourceLabel } from '../levels.js';
import { setPage } from '../pagebar.js';
import { errorBox, fmtCompact, fmtNum, fmtRelative, html, navigate, replaceParams, ts, visible } from '../util.js';

// 긴 경로는 앞부분을 흐리게, 접히면 마지막 점 뒤에서 (winevtlog.EventData. | LogonType)
function pathLabel(path) {
  const at = path.lastIndexOf('.') + 1;
  return at ? html`<span class="muted">${path.slice(0, at)}</span><wbr>${path.slice(at)}` : path;
}

export async function mount(root, params) {
  let all = [];
  let source = params.source || '';
  let search = '';
  let selected = params.path ? `${params.source}|${params.path}` : null;
  let since = '24h';

  root.innerHTML = html`<h1 class="page-title">필드 탐색</h1>
    <div class="split">
      <section aria-label="필드 목록">
        <div class="filter-row field-bar">
          <div class="seg" role="group" data-sources aria-label="소스"></div>
          <input class="input field-search" type="search" data-search placeholder="필드 이름 검색" aria-label="필드 이름 검색" spellcheck="false">
        </div>
        <div data-list><div class="skeleton"></div></div>
      </section>
      <section class="sticky-card" aria-label="고른 필드" data-detail><div class="empty">필드를 선택하면 상위 값을 표시합니다.</div></section>
    </div>`;

  const listEl = root.querySelector('[data-list]');
  const detailEl = root.querySelector('[data-detail]');

  function renderSources() {
    const sources = [...new Set(all.map((f) => f.source))];
    const seg = root.querySelector('[data-sources]');
    seg.innerHTML = html`${['', ...sources].map((s) => html`<button type="button" data-v="${s}" class="${s === source ? 'on' : ''}" aria-pressed="${s === source}">${s ? sourceLabel(s) : '전체'}</button>`)}`;
    seg.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
      source = b.dataset.v;
      seg.querySelectorAll('button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      renderList();
    }));
  }

  function renderList() {
    const rows = all.filter((f) => (!source || f.source === source) && (!search || f.path.toLowerCase().includes(search)));
    if (root.isConnected) setPage({ count: rows.length === all.length ? `${fmtNum(all.length)}개` : `${fmtNum(rows.length)}/${fmtNum(all.length)}개` });
    if (!rows.length) {
      listEl.innerHTML = '<div class="empty">표시할 필드가 없습니다.</div>';
      return;
    }
    // 전체를 볼 때는 소스마다 묶는다 — 줄마다 같은 소스 이름을 되풀이하지 않게
    const groups = source ? [[source, rows]] : [...new Set(rows.map((f) => f.source))].map((name) => [name, rows.filter((f) => f.source === name)]);
    listEl.innerHTML = html`<div class="table-wrap"><table class="table packed fields">
      <thead><tr><th>필드</th><th>예시 값</th><th>타입</th><th class="r">누적 수신</th><th class="r">마지막 수신</th></tr></thead>
      ${groups.map(([name, list]) => html`<tbody>${source ? '' : html`<tr class="group"><th colspan="5" scope="rowgroup">${sourceLabel(name)} <span>${fmtNum(list.length)}개</span></th></tr>`}${list.map((f) => {
        const key = `${f.source}|${f.path}`;
        return html`<tr class="clickable field-row ${key === selected ? 'sel' : ''}" data-key="${key}">
          <td class="field-name pk-name"><button type="button" class="cell-link mono" aria-pressed="${key === selected}">${pathLabel(f.path)}</button></td>
          <td class="msg mono pk-bare pk-line" title="${visible(f.sample)}">${visible(f.sample)}</td>
          <td class="muted pk-bare">${f.json_type}</td>
          <td class="r num nowrap">${fmtCompact(f.seen)}</td>
          <td class="r nowrap muted">${fmtRelative(f.last_seen)}</td>
        </tr>`;
      })}</tbody>`)}</table></div>`;
    listEl.querySelectorAll('[data-key]').forEach((tr) => tr.addEventListener('click', () => {
      selected = tr.dataset.key;
      listEl.querySelectorAll('.field-row').forEach((r) => { r.classList.toggle('sel', r === tr); r.querySelector('button').setAttribute('aria-pressed', String(r === tr)); });
      renderDetail();
      // 한 줄로 쌓인 화면에서는 상세가 목록 위에 있다 — 아래쪽 줄을 누르면 바뀐 것이 보이지 않는다
      if (matchMedia('(max-width: 1199px)').matches) detailEl.scrollIntoView({ block: 'start' });
    }));
  }

  function renderDetail() {
    const field = all.find((f) => `${f.source}|${f.path}` === selected);
    if (!field) return;
    replaceParams('fields', { source: field.source, path: field.path });
    const doc = fieldDoc(field.source, field.path);
    detailEl.innerHTML = html`
      <div class="field-detail"><h2 class="mono">${pathLabel(field.path)}</h2>
        ${doc ? html`<p class="field-doc">${doc}</p>` : ''}
        <dl class="kv">
          <dt>소스</dt><dd>${sourceLabel(field.source)}</dd>
          <dt>타입</dt><dd>${field.json_type}</dd>
          <dt>누적 수신</dt><dd class="num">${fmtNum(field.seen)}회</dd>
          <dt>첫 수신</dt><dd>${ts(field.first_seen)}</dd>
          <dt>마지막 수신</dt><dd>${ts(field.last_seen)}<span class="muted">${fmtRelative(field.last_seen)}</span></dd>
        </dl>
        <div class="section-title split-title"><span>상위 값</span>
          <div class="seg" role="group" data-since aria-label="집계 기간">${[['1h', '1시간'], ['24h', '24시간'], ['7d', '7일']].map(([v, l]) =>
            html`<button type="button" data-v="${v}" class="${v === since ? 'on' : ''}" aria-pressed="${v === since}">${l}</button>`)}</div></div>
        <div data-values><div class="skeleton"></div></div>
      </div>`;
    detailEl.querySelectorAll('[data-since] button').forEach((b) => b.addEventListener('click', () => {
      since = b.dataset.v;
      detailEl.querySelectorAll('[data-since] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      loadValues(field);
    }));
    loadValues(field);
  }

  // 기간만 바꾸면 값만 다시 — 상세를 통째로 그리면 누른 기간 단추의 초점이 사라진다
  async function loadValues(field) {
    const valuesEl = detailEl.querySelector('[data-values]');
    const asked = since;
    if (field.json_type === 'object') {
      valuesEl.innerHTML = '<div class="empty">객체 필드는 하위 필드를 선택하세요.</div>';
      return;
    }
    try {
      const data = await api.get('/api/stats/top', { field: `f.${aliasPath(field.path)}`, source: field.source, since: asked, limit: 15 });
      if (asked !== since) return;   // 그 사이 다른 기간을 눌렀으면 그 답을 기다린다
      barList(valuesEl, data.items.map((it) => ({
        label: it.value == null ? '(없음)' : html`<span class="mono">${visible(it.value.length > 80 ? `${it.value.slice(0, 80)}…` : it.value)}</span>`,
        title: it.value ?? '', value: it.n, raw: it.value ?? null,
      })), (row) => {
        navigate('events', { since, source: field.source, [`f.${aliasPath(field.path)}`]: row.raw });
      });
    } catch (err) {
      if (asked === since) valuesEl.innerHTML = errorBox(err);
    }
  }

  root.querySelector('[data-search]').addEventListener('input', (e) => {
    search = e.target.value.trim().toLowerCase();
    renderList();
  });

  try {
    all = (await api.get('/api/fields')).items;
    renderSources();
    renderList();
    if (selected) renderDetail();
  } catch (err) {
    listEl.innerHTML = errorBox(err);
  }
}
