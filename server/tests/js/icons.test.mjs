// 아이콘 규격 (ADR-080): 모두 web/js/icons.js 의 선 아이콘 — 선 1.5, 크기 16(메뉴·표)·18(도구 줄), 색은 currentColor.
// 한 곳이라도 다른 크기·굵기·채운 그림이 섞이면 화면이 어수선해진다. 여기서 막는다.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { PATHS, icon } from '../../../web/js/icons.js';
import { eventBadge, levelBadge, severityBadge } from '../../../web/js/levels.js';

const WEB = new URL('../../../web/', import.meta.url);
const read = (path) => readFileSync(new URL(path, WEB), 'utf8').replaceAll('\r', '');
const SOURCES = readdirSync(new URL('js/', WEB), { recursive: true }).map((f) => String(f).replaceAll('\\', '/')).filter((f) => f.endsWith('.js')).map((f) => [f, read(`js/${f}`)]);
const INDEX = read('index.html');
const CSS = readdirSync(new URL('css/', WEB)).filter((f) => f.endsWith('.css')).map((f) => read(`css/${f}`)).join('\n').replace(/\/\*[\s\S]*?\*\//g, '');

test('icon(): 선 1.5 · currentColor · 채우지 않음 · 화면 읽기에서 뺌', () => {
  for (const size of [16, 18]) {
    const svg = String(icon('search', size));
    assert.match(svg, new RegExp(`^<svg class="ico" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" `));
    assert.match(svg, /aria-hidden="true"/);
  }
});

test('그림은 24칸 안에 있고 이름마다 다르다', () => {
  assert.equal(new Set(Object.values(PATHS)).size, Object.keys(PATHS).length);
  for (const [name, d] of Object.entries(PATHS)) {
    assert.match(d, /^M[\dMmLlHhVvAaCcZz .,-]+$/, name);
    assert.doesNotMatch(d, /NaN|undefined|--/, name);
    for (const [, x, y] of d.matchAll(/M(-?[\d.]+)[ ,](-?[\d.]+)/g)) assert.ok(x >= 1 && x <= 23 && y >= 1 && y <= 23, `${name}: ${x},${y}`);
  }
});

test('부르는 곳: 있는 이름만, 크기는 16·18 만', () => {
  const names = new Set(Object.keys(PATHS));
  for (const [f, src] of SOURCES.filter(([f]) => f !== 'icons.js')) {
    for (const [, args] of src.matchAll(/\bicon\(([^()]*)\)/g)) {
      for (const [, name] of args.split(',')[0].replace(/[=!]==\s*'[^']*'/g, '').matchAll(/'([^']+)'/g)) assert.ok(names.has(name), `${f}: icon('${name}')`);
      const size = args.split(',')[1]?.trim();
      assert.ok(size === undefined || size === '16' || size === '18', `${f}: icon(${args})`);
    }
  }
});

// 표에서 골라 그리는 아이콘 — icon() 은 모르는 이름이면 물음표를 그리므로, 표에 적은 이름도 확인한다
const TABLES = {
  'alertdetail.js': ['icon(mark)', /const DELIVERY = \{([\s\S]*?)\n\};/, /\['([^']+)'/g],
  'dialog.js': ["icon(TOAST_ICONS[type] ?? 'info')", /const TOAST_ICONS = \{(.*?)\};/, /: '([^']+)'/g],
  'views/readiness.js': ['icon(MARK[i.status][0])', /const MARK = \{(.*?)\};/, /\['([^']+)'/g],
  'views/reports.js': ['icon(mark)', /const DELIVERY = \{(.*?)\};/, /\['([^']+)'/g],
};
test('표에서 고르는 아이콘도 있는 이름만', () => {
  const calls = SOURCES.filter(([f]) => f !== 'icons.js').flatMap(([f, src]) => [...src.matchAll(/\bicon\([^()]*\)/g)].map(([call]) => `${f} ${call}`)
    .filter((call) => !/ icon\((?:'|[^,]*[^?]\? ')/.test(call)));
  assert.deepEqual([...new Set(calls)].sort(), Object.entries(TABLES).map(([f, [call]]) => `${f.split('#')[0]} ${call}`).sort(), '새로 표에서 고르면 TABLES 에 더한다');
  for (const [f, [, table, name]] of Object.entries(TABLES)) {
    const body = SOURCES.find(([x]) => x === f.split('#')[0])[1].match(table);
    assert.ok(body, `${f}: 표를 찾지 못함`);
    const names = [...body[1].matchAll(name)].map((m) => m[1]);
    assert.ok(names.length >= 2, f);
    for (const n of names) assert.ok(n in PATHS, `${f}: ${n}`);
  }
});

test('index.html 의 아이콘은 icons.js 와 같다', () => {
  const known = new Set(Object.keys(PATHS).flatMap((n) => [String(icon(n)), String(icon(n, 18))]));
  const found = INDEX.match(/<svg[\s\S]*?<\/svg>/g);
  assert.ok(found.length >= 6);
  for (const svg of found) assert.ok(known.has(svg), svg);
  // 18px 는 좁은 화면의 위 막대 단추 하나
  assert.equal(found.filter((svg) => svg.includes('width="18"')).length, 1);
});

test('아이콘을 따로 그리지 않는다 — <svg> 는 icons.js·charts.js·loghist.js 에만', () => {
  const drawing = SOURCES.filter(([, src]) => src.replace(/^\s*(\/\/|\*).*$/gm, '').includes('<svg')).map(([f]) => f).sort();
  assert.deepEqual(drawing, ['charts.js', 'icons.js', 'loghist.js']);
});

test('CSS 는 아이콘의 크기·굵기를 덮지 않는다', () => {
  for (const [, selector, body] of CSS.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (/\.kpi-spark svg|\.spark svg/.test(selector)) continue;   // 작은 막대그래프
    if (!/\.ico\b|\bsvg\b/.test(selector)) continue;
    assert.doesNotMatch(body, /(^|[\s;])(width|height|stroke-width|zoom|font-size)\s*:|scale\(/, selector.trim());
  }
  assert.match(CSS, /\.ico\s*\{[^}]*color:\s*var\(--icon\)/);
  assert.match(CSS, /\.ico > \*\s*\{[^}]*vector-effect:\s*non-scaling-stroke/);   // 빼면 16px 아이콘의 선이 1px 로 가늘어진다
});

test('아이콘은 누르는 것에만: 메뉴와 수준은 글자로 읽는다 (ADR-085)', () => {
  // 메뉴마다 그림이 서면 어느 것도 눈에 걸리지 않는다 — 접는 단추의 화살표만 남긴다
  for (const [a] of INDEX.matchAll(/<(?:a|button)[^>]*(?:data-nav|class="account-item")[\s\S]*?<\/(?:a|button)>/g)) assert.doesNotMatch(a, /<svg/, a.slice(0, 80));
  for (const lv of [1, 2, 3, 4, 5]) assert.doesNotMatch(String(levelBadge(lv)), /<svg/);
  for (const s of ['critical', 'error', 'warning', 'info']) assert.doesNotMatch(String(severityBadge(s)), /<svg/);
  assert.match(String(levelBadge(2)), /class="lvl error"[^>]*>오류</);   // 색을 못 보아도 글자가 남는다
  assert.match(String(eventBadge({ channel: 'Security', provider: 'Microsoft-Windows-Security-Auditing', level: 3 })), />감사 실패</);
});
