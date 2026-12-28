// 검색 칸 아래 그래프(web/js/loghist.js)의 순수 함수 — DOM 없이
import assert from 'node:assert/strict';
import test from 'node:test';
import { alignSeries, lanesReady, moveCursor, slotRange, stackOf, unitLabel } from '../../../web/js/loghist.js';
import { tickLabel } from '../../../web/js/charts.js';

globalThis.window ??= { addEventListener() {} };   // api.js 가 마지막 조작 시각을 적으려고 불러올 때 듣기를 건다
const { tabNames } = await import('../../../web/js/serverbar.js');

const LEVELS = { 1: [1, 0, 0], 2: [2, 0, 5], 3: [0, 4, 0], 4: [90, 90, 90] };

test('기본은 심각·오류와 경고 둘 — 정보는 세지 않는다', () => {
  assert.deepEqual(stackOf(LEVELS, 3, 'err').map((s) => [s.label, s.values]), [['심각·오류', [3, 0, 5]], ['경고', [0, 4, 0]]]);
  assert.deepEqual(stackOf({}, 2, 'err').map((s) => s.values), [[0, 0], [0, 0]]);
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
