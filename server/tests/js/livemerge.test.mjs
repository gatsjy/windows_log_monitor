// 실시간 이어 붙이기: 합친 목록에 구멍이 나면 '더 보기'가 이어야 한다 — 말없이 빠지면 안 된다.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mergePage, newerFirst } from '../../../web/js/livemerge.js';

const at = (sec) => new Date(Date.UTC(2026, 0, 1) + sec * 1000).toISOString();
const ev = (id, sec = id) => ({ id, ts: at(sec) });
const desc = (from, to) => Array.from({ length: from - to + 1 }, (_, i) => ev(from - i));
const ids = (list) => list.map((e) => e.id);
const page = (items, more = false) => ({ items, next_cursor: more ? `${items.at(-1).ts}|${items.at(-1).id}` : null });

test('겹치는 것은 번호로 거르고 새것만 위에', () => {
  const r = mergePage(desc(10, 1), null, page(desc(13, 8)));
  assert.deepEqual(ids(r.items), ids(desc(13, 1)));
  assert.deepEqual(ids(r.added), [13, 12, 11]);
  assert.equal(r.cut, false);
});

test('쪽이 넘치면 그 밑은 버리고 더 보기가 잇는다', () => {
  const r = mergePage(desc(10, 1), 'old', page(desc(400, 201), true));
  assert.equal(r.cut, true);
  assert.deepEqual(ids(r.items), ids(desc(400, 201)));
  assert.equal(r.cursor, `${at(201)}|201`);
});

test('시계가 빠른 PC 의 로그가 맨 위에 있어도 빈 곳을 알아챈다', () => {
  const fast = ev(5, 9999);
  const got = [fast, ...desc(400, 202)];
  const r = mergePage([fast, ...desc(10, 6)], null, page(got, true));
  assert.equal(r.cut, true);
  assert.deepEqual(ids(r.items), ids(got));   // 빠른 로그는 한 번만
});

test('쪽 맨 아래가 아는 로그면 자르지 않는다', () => {
  const r = mergePage(desc(300, 1), null, page(desc(310, 111), true));
  assert.equal(r.cut, false);
  assert.deepEqual(ids(r.items), ids(desc(310, 1)));
});

test('늦게 도착한 로그는 발생 시각 자리에', () => {
  const late = ev(99, 5.5);
  const r = mergePage(desc(10, 1), null, page([late]));
  assert.deepEqual(ids(r.items), [10, 9, 8, 7, 6, 99, 5, 4, 3, 2, 1]);
});

test('아직 불러오지 않은 아래쪽의 로그는 더 보기에 맡긴다', () => {
  const r = mergePage(desc(10, 5), 'c', page([ev(99, 2)]));
  assert.deepEqual(r.added, []);
  assert.deepEqual(ids(r.items), ids(desc(10, 5)));
  assert.equal(r.cursor, 'c');
});

test('빈 목록에 첫 로그', () => {
  const r = mergePage([], null, page([ev(1)]));
  assert.deepEqual(ids(r.items), [1]);
});

test('같은 시각이면 번호가 큰 것이 먼저', () => {
  assert.deepEqual(ids([ev(1, 7), ev(3, 7), ev(2, 7)].sort(newerFirst)), [3, 2, 1]);
});
