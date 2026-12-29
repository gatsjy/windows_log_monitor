// 화면의 저장형 XSS 막이: 대시보드 JSON 의 색·높이가 HTML·CSS 로 새지 않는지, web/js 가 HTML 을 html`` 로만 만드는지.
//   node --test 'server/tests/js/*.test.mjs'
// 대시보드는 '대시보드 편집' 권한만 위임받은 사람도 저장하고 관리자가 연다 — 이스케이프가 한 곳 빠지면 관리자 권한이 넘어갔다(재현).
// 저장할 때의 검사(dashboard_cases.json)와 따로 본다: 그 검사 전에 저장된 파일·손으로 고친 파일도 그대로 그려야 한다.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';

import { barList, columnChart, sparkline } from '../../../web/js/charts.js';
import { html } from '../../../web/js/util.js';

const EVIL = '"><img src=x onerror=alert(1)>';
const WEB = new URL('../../../web/', import.meta.url);

test('aria-* 의 거짓은 글자 false — 그 밖의 거짓은 빈 글', () => {
  assert.equal(String(html`<b aria-pressed="${false}" aria-selected="${true}" class="${false}">${false}${null}</b>`), '<b aria-pressed="false" aria-selected="true" class=""></b>');
});

test('숫자 카드의 작은 막대: 색에 태그를 넣어도 속성 값 안의 글자', () => {
  const svg = String(sparkline([1, 2, 3], EVIL));
  assert.ok(!svg.includes('<img'), svg);
  assert.ok(svg.includes('fill="&quot;&gt;&lt;img'), svg);
  assert.ok(String(sparkline([1, 2], 'var(--critical)')).includes('fill="var(--critical)"'));
});

/** 차트가 쓰는 만큼만 흉내 낸 요소 (jsdom 없이) — innerHTML 에 넣은 글을 그대로 본다 */
function fakeEl() {
  const bars = [];
  const child = { addEventListener() {}, setAttribute() {}, querySelector: () => child, style: {} };
  return {
    html: '', bars, firstElementChild: child, classList: { add() {} },
    set innerHTML(v) { this.html = String(v); },
    querySelectorAll(sel) {
      if (sel !== '.bl-bar') return [];
      for (const _ of this.html.matchAll(/class="bl-bar"/g)) bars.push({ style: {} });
      return bars;
    },
  };
}

test('시간대별 막대: 높이·색이 글자여도 태그가 되지 않고, 숫자 글자 높이는 그 높이로', () => {
  const real = globalThis.ResizeObserver;
  globalThis.ResizeObserver = class { constructor(cb) { this.cb = cb; } observe() { this.cb([{ contentRect: { width: 600 } }]); } disconnect() {} };
  try {
    const draw = (height, color = 'var(--s1)') => {
      const el = fakeEl();
      columnChart(el, { buckets: ['2026-01-01T00:00:00Z', '2026-01-01T01:00:00Z'], intervalSec: 3600, series: [
        { key: 'a', label: 'a', color, values: [3, 1] }, { key: 'b', label: 'b', color, values: [2, 0] }], height });
      return el.html;
    };
    for (const html of [draw(`180${EVIL}`), draw(180, EVIL)]) {
      assert.ok(!html.includes('<img'), html.slice(0, 200));
      assert.ok(html.startsWith('<svg class="chart" width="600" height="'), html.slice(0, 200));
    }
    assert.match(draw('150'), /^<svg [^>]*height="150"/);
    assert.match(draw(undefined), /^<svg [^>]*height="200"/);
    assert.match(draw(120), /<rect class="bar" x="[\d.]+" y="[\d.]+" width="[\d.]+" height="[\d.]+" fill="var\(--s1\)"\/>/);
    assert.ok(!draw(120).includes('NaN'));
  } finally {
    globalThis.ResizeObserver = real;
  }
});

test('상위 값 막대: 색은 style 글이 아니라 색 속성 하나로 (다른 CSS 를 덧붙이지 못하게)', () => {
  const el = fakeEl();
  const evil = 'red;position:fixed;inset:0';
  barList(el, [{ label: 'PC-1', value: 4, color: evil }, { label: 'PC-2', value: 2, color: 'var(--critical)' }, { label: 'PC-3', value: 1 }]);
  assert.ok(!el.html.includes('position'), el.html);
  assert.deepEqual(el.bars.map((b) => b.style), [{ backgroundColor: evil }, { backgroundColor: 'var(--critical)' }, {}]);
});

// ---------------------------------------------------------------- 소스 훑기: HTML 은 html`` 로만
/** 소스의 템플릿 글을 모두: {line, tagged: html`` 인가, text: 글(값 자리는 \0)} — 문자열·주석·정규식 안의 백틱은 건너뛴다 */
function templates(src) {
  const out = [];
  let i = 0;
  const template = (tagged) => {
    const t = { line: src.slice(0, i).split('\n').length, tagged, text: '' };
    out.push(t);
    for (i++; src[i] !== '`';) {
      if (src[i] === '\\') { t.text += src.slice(i, i + 2); i += 2; }
      else if (src.startsWith('${', i)) { i += 2; code(true); t.text += '\0'; i++; }
      else t.text += src[i++];
    }
    i++;
  };
  function code(inside) {
    let prev = '';    // '/' 가 정규식인지 나눗셈인지 — 앞 글자가 값의 끝이면 나눗셈
    let depth = 0;
    while (i < src.length) {
      const c = src[i];
      if (inside && c === '}' && depth === 0) return;
      if (src.startsWith('//', i)) { while (i < src.length && src[i] !== '\n') i++; continue; }
      if (src.startsWith('/*', i)) { i = src.indexOf('*/', i) + 2; continue; }
      if (c === "'" || c === '"') { for (i++; src[i] !== c;) i += src[i] === '\\' ? 2 : 1; i++; prev = 'x'; continue; }
      if (c === '`') { template(/\bhtml$/.test(src.slice(Math.max(0, i - 5), i))); prev = 'x'; continue; }
      if (c === '/' && (!/[\w$)\]]/.test(prev) || /\b(return|typeof|case)\s*$/.test(src.slice(Math.max(0, i - 9), i)))) {
        let set = false;
        for (i++; set || src[i] !== '/'; i++) { if (src[i] === '\\') i++; else if (src[i] === '[') set = true; else if (src[i] === ']') set = false; }
        i++; prev = 'x'; continue;
      }
      if (c === '{') depth++;
      if (c === '}') depth--;
      if (!/\s/.test(c)) prev = c;
      i++;
    }
  }
  code(false);
  return out;
}

const SOURCES = readdirSync(new URL('js/', WEB), { recursive: true }).map((f) => String(f).replaceAll('\\', '/')).filter((f) => f.endsWith('.js'))
  .map((f) => [f, readFileSync(new URL(`js/${f}`, WEB), 'utf8').replaceAll('\r', '')]);

test('훑는 도구 자체: html`` 이 아닌 템플릿·정규식·주석을 가린다', () => {
  const found = templates("const a = html`<b>${x ? `<i>${y}</i>` : ''}</b>`; // `<u>`\nconst r = /`[/`]/.test(s) / 2; s = `<p>${z}`;");
  assert.deepEqual(found.map((t) => [t.tagged, t.text, t.line]), [[true, '<b>\0</b>', 1], [false, '<i>\0</i>', 1], [false, '<p>\0', 2]]);
});

test('태그가 든 템플릿은 html`` 이어야 한다 (이스케이프가 빠진 곳이 다시 생기지 않게)', () => {
  // 고정 글만 넣는 한 곳: 토스트 틀(글은 esc·html``)
  const ALLOWED = ['dialog.js'];
  // eventxml.js 는 HTML 이 아니라 XML 글을 만든다 — 화면에는 html`` 로 감싸 글자로 넣는다(drawer.js)
  const bad = SOURCES.filter(([f]) => f !== 'eventxml.js').flatMap(([f, src]) => templates(src).filter((t) => !t.tagged && t.text.includes('\0') && /<[a-z/!]/i.test(t.text)).map((t) => [f, t.line]));
  assert.deepEqual(bad.map(([f]) => f).sort(), ALLOWED, `html\`\` 이 아닌 HTML 템플릿: ${JSON.stringify(bad)}`);
  const concat = SOURCES.filter(([, src]) => /(['"])<[^'"\n]*\1\s*\+|\+\s*(['"])<\/?[a-z]/i.test(src)).map(([f]) => f);
  assert.deepEqual(concat, [], '글자를 더해 만든 HTML');
});

test('raw() 는 이미 HTML 인 것에만 — 새로 쓰면 이 목록에 이유와 함께', () => {
  const uses = SOURCES.flatMap(([f, src]) => [...src.matchAll(/(?<!export const )\braw\(([^\n]*?)\)/g)].map((m) => `${f}: ${m[1].slice(0, 24)}`));
  assert.deepEqual(uses.sort(), [
    'charts.js: s',                               // html`` 조각을 이어 붙인 글
    'loghist.js: s',                              // html`` 조각을 이어 붙인 글 (PC 이름도 html`` 로)
    'ruleform.js: out.innerHTML',                 // html`` 로 그린 것을 다시
  ]);
});

test('인라인 스크립트·on* 속성·javascript: 가 없다 — CSP(script-src \'self\')가 막아 그 기능이 조용히 죽는다', () => {
  const index = readFileSync(new URL('index.html', WEB), 'utf8');
  assert.deepEqual([...index.matchAll(/<script\b([^>]*)>([^<]*)/g)].filter((m) => !/\bsrc="\//.test(m[1]) || m[2].trim()), []);
  for (const [f, text] of [['index.html', index], ...SOURCES.map(([f, src]) => [f, templates(src).map((t) => t.text).join('\n')])]) {
    assert.doesNotMatch(text, /<[a-z][^>]*\son[a-z]+\s*=|<script\b(?![^>]*\ssrc=)|javascript:/i, f);
  }
});
