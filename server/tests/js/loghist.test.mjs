// 검색 칸 아래 그래프(web/js/loghist.js)의 순수 함수 — DOM 없이
import assert from 'node:assert/strict';
import test from 'node:test';
import { alignSeries, lanesReady, moveCursor, scaleTop, slotRange, stackOf, unitLabel } from '../../../web/js/loghist.js';
import { columnAt, sparkline, stackColumn, tickLabel } from '../../../web/js/charts.js';

globalThis.window ??= { addEventListener() {} };   // api.js 가 마지막 조작 시각을 적으려고 불러올 때 듣기를 건다
const { tabNames } = await import('../../../web/js/serverbar.js');

const LEVELS = { 1: [1, 0, 0], 2: [2, 0, 5], 3: [0, 4, 0], 4: [90, 90, 90] };

test('기본은 심각·오류·경고 — 왼쪽 범례와 같은 이름·색이고 정보는 세지 않는다', () => {
  assert.deepEqual(stackOf(LEVELS, 3, 'err').map((s) => [s.label, s.color, s.values]),
    [['심각', 'var(--lvl-1)', [1, 0, 0]], ['오류', 'var(--lvl-2)', [2, 0, 5]], ['경고', 'var(--lvl-3)', [0, 4, 0]]]);
  assert.deepEqual(stackOf({}, 2, 'err').map((s) => s.values), [[0, 0], [0, 0], [0, 0]]);
});

test('눈금: 한두 칸만 유난히 크면 나머지에 맞추고, 아니면 가장 큰 칸에', () => {
  const calm = Array.from({ length: 120 }, (_, i) => 3 + (i % 4));
  assert.equal(scaleTop(calm), 6);
  assert.equal(scaleTop([...calm.slice(1), 323]), 9);        // 323건 한 칸 때문에 평소의 3~6건이 1px 이 되지 않게
  assert.equal(scaleTop([...calm.slice(1), 30]), 30);        // 다섯 배쯤은 그대로 그린다
  assert.equal(scaleTop([...calm.slice(20), ...Array(20).fill(300)]), 300);   // 여러 칸이면 그것이 평소다
  assert.equal(scaleTop([0, 0, 0, 500]), 500);               // 견줄 나머지가 없다
  assert.equal(scaleTop([...Array(60).fill(1), 7]), 7);      // 몇 건뿐이면 끊지 않는다
  assert.equal(scaleTop([0, 0]), 0);
});

test('전체는 있는 수준만, 무거운 수준이 바닥', () => {
  assert.deepEqual(stackOf(LEVELS, 3, 'all').map((s) => s.key), ['1', '2', '3', '4']);
});

test('따로 물은 결과는 시각으로 맞춘다 (묻는 사이 칸이 하나 밀려도 다른 시간대에 그리지 않게)', () => {
  const at = (h) => new Date(Date.UTC(2026, 0, 1, h)).toISOString();
  const r = { buckets: [at(1), at(2), at(3)], series: [{ key: 'A', values: [7, 8, 9] }] };
  assert.deepEqual(alignSeries(r, [at(0), at(1), at(2)]), { A: [0, 7, 8] });
  // 같은 시각을 다른 글로 적어도 같다
  assert.deepEqual(alignSeries(r, ['2026-01-01T10:00:00+09:00', '2026-01-01T11:00:00+09:00']), { A: [7, 8] });
});

test('첫 막대·끝 막대는 조회한 기간만큼만 — 누른 결과가 막대의 수와 같게', () => {
  const at = (m, s = 0) => new Date(Date.UTC(2026, 0, 1, 5, m, s)).toISOString();
  const buckets = [at(0), at(30), at(60)];
  const iso = (r) => [r.start.toISOString(), r.end.toISOString()];
  const asked = { since: at(20, 33), until: at(75) };
  assert.deepEqual(iso(slotRange(buckets, 1800, 0, 0, asked)), [at(20, 33), at(30)]);
  assert.deepEqual(iso(slotRange(buckets, 1800, 1, 1, asked)), [at(30), at(60)]);
  assert.deepEqual(iso(slotRange(buckets, 1800, 2, 2, asked)), [at(60), at(75)]);
  assert.deepEqual(iso(slotRange(buckets, 1800, 0, 2, asked)), [at(20, 33), at(75)]);
  // 끝을 정하지 않은 기간(최근 24시간)은 칸 끝까지
  assert.deepEqual(iso(slotRange(buckets, 1800, 2, 2, { since: at(20), until: undefined })), [at(60), at(90)]);
});

test('다시 그려도 고른 시각을 따라간다 (번호로 두면 옆 칸을 검색한다)', () => {
  const at = (h) => new Date(Date.UTC(2026, 0, 1, h)).toISOString();
  assert.deepEqual(moveCursor([1, 2], [at(1), at(2), at(3)], [at(2), at(3), at(4)]), [0, 1]);
  assert.equal(moveCursor([0, 0], [at(1), at(2)], [at(2), at(3)]), null);   // 밀려나간 칸
  assert.equal(moveCursor(null, [at(1)], [at(1)]), null);
  assert.equal(moveCursor([0, 0], null, [at(1)]), null);
});

test('PC별 값을 다 받기 전에는 나눠 그리지 않는다', () => {
  assert.equal(lanesReady(null, 'err'), false);
  assert.equal(lanesReady({ error: {} }, 'err'), false);
  assert.equal(lanesReady({ error: {}, warn: {} }, 'err'), true);
  assert.equal(lanesReady({ error: {}, warn: {} }, 'all'), false);
  assert.equal(lanesReady({ all: {} }, 'all'), true);
});

test('PC 탭: 고른 것과 이미 보인 탭은 남고, 빈 자리만 오류가 많은 PC 로', () => {
  const many = Array.from({ length: 12 }, (_, i) => `PC-${i + 1}`);
  assert.deepEqual(tabNames([], [], many), many.slice(0, 8));
  assert.deepEqual(tabNames(['PC-12'], [], many), [...many.slice(0, 7), 'PC-12']);
  // 열 대를 고른 뒤 하나를 끄면 그 탭이 남아 다시 켤 수 있다
  const ten = many.slice(0, 10);
  assert.deepEqual(tabNames(ten.slice(0, 9), ten, many), ten);
  // 여덟 탭이 보일 때 다른 PC 를 고르면 하나 늘 뿐 기존 탭을 밀어내지 않는다
  assert.deepEqual(tabNames(['PC-12'], many.slice(0, 8), many), [...many.slice(0, 8), 'PC-12']);
});

test('1분보다 좁은 칸의 눈금은 초까지', () => {
  const d = new Date(2026, 0, 1, 14, 12, 30);
  assert.equal(tickLabel(d, 10, 600), '14:12:30');
  assert.equal(tickLabel(d, 60, 3600), '14:12');
});

test('칸 단위', () => {
  assert.deepEqual([10, 60, 1800, 3600, 10800, 86400, 604800].map(unitLabel), ['10초 단위', '1분 단위', '30분 단위', '1시간 단위', '3시간 단위', '1일 단위', '7일 단위']);
});

test('누적 막대: 수백 건 위의 오류 한 건도 1px 로 남고, 조각끼리 겹치거나 떨어지지 않는다', () => {
  const parts = [{ v: 590, color: 'info' }, { v: 0, color: 'warn' }, { v: 1, color: 'error' }];
  const out = stackColumn(parts, 176, 166 / 600);
  assert.deepEqual(out.map((r) => r.color), ['info', 'error']);
  assert.equal(out[1].h, 1);
  assert.equal(out[1].y + out[1].h, out[0].y);   // 얇은 조각은 틈 없이 바로 위에
  for (const n of [1, 2, 7, 60, 599]) {
    for (const m of [1, 3, 40]) {
      const [low, high] = stackColumn([{ v: n, color: 'a' }, { v: m, color: 'b' }], 176, 166 / 640);
      for (const r of [low, high]) {
        assert.ok(Number.isInteger(r.y) && Number.isInteger(r.h) && r.h >= 1, JSON.stringify([n, m, r]));
      }
      const gap = low.y - (high.y + high.h);
      assert.ok(gap === 0 || gap === 1, `틈 ${gap}: ${n}, ${m}`);
    }
  }
});

test('막대의 자리: 정수 픽셀이고 이웃한 막대의 틈이 어디서나 2px, 넓은 칸에서는 24px 까지만', () => {
  for (const [left, width, n] of [[30, 944, 49], [24, 516, 49], [33, 333, 24]]) {
    const band = width / n;
    const bars = Array.from({ length: n }, (_, i) => columnAt(left, band, i));
    bars.forEach(([x, w], i) => {
      assert.ok(Number.isInteger(x) && Number.isInteger(w) && w >= 1);
      if (i) assert.equal(x - (bars[i - 1][0] + bars[i - 1][1]), 2);
    });
  }
  assert.equal(columnAt(0, 80, 0)[1], 24);
});

test('1px 보다 좁은 칸: 두 칸이 같은 자리에 겹치지 않는다', () => {
  for (const n of [336, 400]) {
    const xs = Array.from({ length: n }, (_, i) => columnAt(30, 290 / n, i)[0]);
    assert.equal(new Set(xs.map((x) => x.toFixed(4))).size, n);
  }
});

test('작은 막대: 자리가 좁으면 이웃한 칸을 묶는다 — 고른 건수는 고르게, 막대 수는 상한 아래로', () => {
  const bars = (html) => (String(html).match(/<rect/g) || []).length;
  assert.equal(bars(sparkline(Array(48).fill(1), 'red', 32)), 24);
  assert.equal(bars(sparkline(Array(24).fill(1), 'red')), 24);
  assert.equal(bars(sparkline([0, 0, 0, 5], 'red', 2)), 1);
  const heights = [...String(sparkline(Array(49).fill(100), 'red', 32)).matchAll(/height="([\d.]+)" fill="red"/g)].map((m) => m[1]);
  assert.equal(heights.length, 25);
  assert.equal(new Set(heights).size, 1);   // 한 칸만 남은 마지막 묶음이 반으로 보이지 않는다
  assert.equal(String(sparkline([], 'red')), '');
});
