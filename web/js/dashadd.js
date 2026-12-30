// 검색 화면의 [대시보드에 추가] (B-07 1단계): 지금 검색 문장으로 위젯 하나를 만들어 고른 대시보드 맨 뒤에 붙인다.
// 서버가 파일을 읽어 덧붙인다(POST /api/dashboards/<이름>/widgets) — 옛 JSON 을 통째로 덮지 않게.
// 기간은 기본으로 대시보드의 기간을 따른다(위젯에 since 를 박으면 대시보드 기간을 바꿔도 그 위젯만 그대로라 헷갈린다).
import * as api from './api.js';
import { closeDrawer, openDrawer } from './drawer.js';
import { errorBox, html, navigate, toast } from './util.js';

const KINDS = [
  ['timeseries', '시간대별 막대', 12], ['events', '최근 로그 표', 12], ['top', '상위 값', 4], ['stat', '숫자 카드', 3],
];
const TOP_FIELDS = [['host', 'PC'], ['user', '사용자'], ['account', '계정(표기 통일)'], ['ip', 'IP'], ['event_id', '이벤트 ID'], ['channel', '채널'],
  ['provider', '공급자'], ['category', '분류'], ['source', '소스'], ['level', '수준']];
const RELATIVE = /^\d+[mhd]$/;

/** 위젯 JSON (화면·시험 공용) */
export function buildWidget({ kind, title, query, extra = {}, field, since, keepSince }) {
  const w = KINDS.find(([k]) => k === kind)?.[2] ?? 12;
  // extra: 문장으로 옮기지 못한 옛 조건(filterbar 의 '서버는 그대로 적용' 칩) — 빼면 위젯이 검색보다 넓게 센다
  const cond = { ...extra, ...(query ? { query } : {}) };
  const widget = { type: kind, title: title.trim(), w, ...(Object.keys(cond).length ? { query: cond } : {}) };
  if (kind === 'timeseries') widget.group = 'level';
  if (kind === 'events') widget.limit = 20;
  if (kind === 'top') Object.assign(widget, { field, limit: 8 });
  if (kind === 'stat') widget.metric = 'count';
  if (keepSince && RELATIVE.test(since || '')) widget.since = since;
  return widget;
}

export async function openAddToDashboard({ query = '', extra = {}, since = '', kind = 'timeseries', field = 'host' } = {}) {
  const body = openDrawer({ title: '대시보드에 추가', subtitle: '현재 검색 문장의 위젯을 추가합니다.' });
  body.innerHTML = '<div class="skeleton"></div>';
  let list;
  try {
    list = (await api.get('/api/dashboards')).items;
  } catch (err) {
    body.innerHTML = errorBox(err);
    return;
  }
  const relative = RELATIVE.test(since);
  body.innerHTML = html`
    <form class="inline-form" data-form>
      <label class="field"><span>대시보드</span><select class="select" name="dash">${list.map((d) => html`<option value="${d.name}">${d.title}</option>`)}</select></label>
      <div class="form-row">
        <label class="field"><span>위젯</span><select class="select" name="kind">${KINDS.map(([k, l]) => html`<option value="${k}" ${k === kind ? 'selected' : ''}>${l}</option>`)}</select></label>
        <label class="field" data-field-row ${kind === 'top' ? '' : 'hidden'}><span>필드</span><select class="select" name="field">${TOP_FIELDS.map(([k, l]) => html`
          <option value="${k}" ${k === field ? 'selected' : ''}>${l}</option>`)}</select></label>
      </div>
      <label class="field"><span>제목</span><input class="input" name="title" maxlength="80" required value="${query ? Array.from(query).slice(0, 60).join('') : '전체 로그'}"></label>
      <div class="field"><span>조건</span><div class="dw-cond">${query ? html`<code>${query}</code>` : Object.keys(extra).length ? '' : html`<span class="muted">모든 로그</span>`}
        ${Object.entries(extra).map(([k, v]) => html` <span class="chip mono">${k} = ${v}</span>`)}</div></div>
      ${relative ? html`<label class="check-row"><input type="checkbox" name="keep"> 기간 고정: ${since} (해제 시 대시보드 기간 사용)</label>`
        : since ? html`<p class="muted small dw-note">대시보드 기간을 사용합니다. 선택한 구간은 저장되지 않습니다.</p>` : ''}
      <div data-msg></div>
      <div class="toolbar"><button class="btn primary" type="submit">추가</button></div>
    </form>`;
  const form = body.querySelector('[data-form]');
  const f = form.elements;   // form.title 은 폼 자신의 title 속성이다 — 칸은 elements 로
  f.kind.addEventListener('change', () => { form.querySelector('[data-field-row]').hidden = f.kind.value !== 'top'; });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const widget = buildWidget({ kind: f.kind.value, title: f.title.value, query, extra, field: f.field.value, since,
      keepSince: f.keep?.checked });
    try {
      await api.send('POST', `/api/dashboards/${encodeURIComponent(f.dash.value)}/widgets`, widget);
      const target = f.dash.value;
      closeDrawer();
      toast('대시보드에 추가했습니다.', { type: 'success', action: { label: '열기', onClick: () => navigate(`dashboard/${target}`) } });
    } catch (err) {
      body.querySelector('[data-msg]').innerHTML = errorBox(err);
    }
  });
}
