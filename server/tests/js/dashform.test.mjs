// 대시보드 폼 편집 (B-07 3단계): 폼으로 열었다 저장한 JSON 이 손으로 쓴 JSON 과 같고, 저장 전 검사가 서버와 같은 곳에서 막는다.
//   node --test 'server/tests/js/*.test.mjs'
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';

import {
  TYPE_OPTIONS, WIDGET_TYPES, formToWidget, moveItem, newDashboard, newWidget, validateDashboard, widgetToForm,
} from '../../../web/js/dashform.js';

const CASES = JSON.parse(readFileSync(new URL('../dashboard_cases.json', import.meta.url), 'utf8')).cases;
const DASH_DIR = new URL('../../../config/dashboards/', import.meta.url);
const SHIPPED = readdirSync(DASH_DIR).filter((f) => f.endsWith('.json'))
  .map((f) => [f, JSON.parse(readFileSync(new URL(f, DASH_DIR), 'utf8'))]);

for (const c of CASES) {
  test(`검사 케이스 표 (서버와 같은 표): ${c.name}`, () => {
    const errors = validateDashboard(c.doc);
    if (c.error === null) assert.deepEqual(errors, []);
    else assert.equal(errors[0]?.path, c.error, JSON.stringify(errors));
  });
}

test('기본 대시보드는 모두 통과하고, 폼으로 열었다 그대로 저장하면 같은 JSON (키 순서까지)', () => {
  for (const [file, doc] of SHIPPED) {
    assert.deepEqual(validateDashboard(doc), [], file);
    for (const w of doc.widgets) {
      const again = formToWidget(w, widgetToForm(w));
      assert.equal(JSON.stringify(again), JSON.stringify(w), `${file}: ${w.title}`);
    }
  }
});

test('폼으로 만든 위젯 = 손으로 쓴 위젯', () => {
  const hand = { type: 'top', title: '실패 계정', w: 4, field: 'user', limit: 8, query: { query: 'event_id:4625' } };
  const form = { ...widgetToForm(newWidget('top')), title: '실패 계정', w: '4', field: 'user', limit: '8', query: 'event_id:4625' };
  assert.deepEqual(formToWidget(null, form), hand);
  // 빈 칸은 키를 지운다, 숫자 칸은 숫자로, 참/거짓 칸은 불리언으로
  const stat = formToWidget({ type: 'stat', title: 'x', w: 3, up_is_good: false },
    { ...widgetToForm({ type: 'stat' }), title: 'x', w: '', up_is_good: 'true', metric: 'count' });
  assert.deepEqual(stat, { type: 'stat', title: 'x', up_is_good: true, metric: 'count' });
});

test('모르는 키·옛 조건 키는 남기고, 옛 키는 폼에서 빼면 사라진다', () => {
  const w = { type: 'stat', icon_level: 2, title: 't', query: { host: 'WEB-01', query: 'level:오류', 'f.iis.status': '500' } };
  const form = widgetToForm(w);
  assert.deepEqual(form.legacy, { host: 'WEB-01', 'f.iis.status': '500' });
  assert.equal(form.query, 'level:오류');
  const { host, ...rest } = form.legacy;
  assert.equal(host, 'WEB-01');
  assert.deepEqual(formToWidget(w, { ...form, legacy: rest, query: '' }), { type: 'stat', icon_level: 2, title: 't', query: { 'f.iis.status': '500' } });
  assert.deepEqual(formToWidget(w, { ...form, legacy: {}, query: '' }), { type: 'stat', icon_level: 2, title: 't' });
  // 여러 줄로 붙여 넣은 문장은 한 줄로 (문장에서 줄바꿈 = 띄어쓰기)
  assert.equal(formToWidget(w, { ...form, query: 'a\nb' }).query.query, 'a b');
});

test('종류를 바꾸면 다른 종류의 옵션은 지운다', () => {
  const w = { type: 'top', title: 't', field: 'host', limit: 8, color: 'var(--critical)' };
  const changed = formToWidget(w, { ...widgetToForm(w), type: 'events' });
  assert.deepEqual(changed, { type: 'events', title: 't', limit: 8 });
  for (const type of WIDGET_TYPES) {
    const made = formToWidget(null, widgetToForm(newWidget(type)));
    assert.deepEqual(made, newWidget(type), type);
    assert.deepEqual(validateDashboard({ widgets: [made] }), [], type);
    for (const k of Object.keys(made)) assert.ok(['type', 'title', 'w', ...TYPE_OPTIONS[type]].includes(k), `${type}.${k}`);
  }
});

test('잘못된 숫자는 버리지 않고 저장 전 표시로', () => {
  const w = formToWidget({ type: 'events' }, { ...widgetToForm({ type: 'events' }), w: '열둘', limit: '2.5' });
  assert.deepEqual([w.w, w.limit], ['열둘', '2.5']);
  assert.deepEqual(validateDashboard({ widgets: [w] }).map((e) => e.path), ['widgets[0].w', 'widgets[0].limit']);
});

test('제목 길이는 코드 포인트로 — 서버(Python len)와 같게', () => {
  assert.deepEqual(validateDashboard({ widgets: [{ type: 'stat', title: '😀'.repeat(200) }] }), []);
  assert.equal(validateDashboard({ widgets: [{ type: 'stat', title: '😀'.repeat(201) }] })[0].path, 'widgets[0].title');
});

test('순서 옮기기·새 대시보드', () => {
  assert.deepEqual(moveItem(['a', 'b', 'c'], 0, 2), ['b', 'c', 'a']);
  assert.deepEqual(moveItem(['a', 'b', 'c'], 2, 0), ['c', 'a', 'b']);
  assert.deepEqual(moveItem(['a', 'b'], 5, 0), ['a', 'b']);
  assert.deepEqual(validateDashboard(newDashboard('새')), []);
});
