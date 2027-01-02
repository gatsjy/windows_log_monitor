// 숫자 위젯의 비교 문장: 무엇과 견주는지가 글에 있고, 나빠진 것만 색을 띤다
import assert from 'node:assert/strict';
import test from 'node:test';

globalThis.window ??= { addEventListener() {} };   // api.js 가 불러올 때 입력 시각을 듣는다
const { compareText } = await import('../../../web/js/widgets/stat.js');

const text = (now, before, since = '24h') => compareText(now, before, since).text;

test('비교는 말로: 많음·적음·같음·없었음·몇 배', () => {
  assert.equal(text(360, 300), '이전 24시간보다 60건 많음');
  assert.equal(text(240, 300), '이전 24시간보다 60건 적음');
  assert.equal(text(300, 300), '이전 24시간과 같음');
  assert.equal(text(0, 0), '이전 24시간에도 없음');
  assert.equal(text(12, 0), '이전 24시간에는 없었음');
  assert.equal(text(0, 12), '이전 24시간보다 12건 적음');
  assert.equal(text(480, 100), '이전 24시간의 4.8배');
  assert.equal(text(2000, 100), '이전 24시간의 20배');
  assert.equal(text(9, 2), '이전 24시간보다 7건 많음');   // 적은 건수의 배수는 크기를 부풀린다
});

test('기간은 우리말 단위로', () => {
  assert.equal(text(2, 1, '7d'), '이전 7일보다 1건 많음');
  assert.equal(text(2, 1, '30m'), '이전 30분보다 1건 많음');
});

test('붉은 글은 나빠졌고 늘 있는 출렁임보다 클 때만', () => {
  const bad = (now, before, upIsGood) => compareText(now, before, '24h', upIsGood).bad;
  assert.equal(bad(360, 300, false), true);
  assert.equal(bad(240, 300, false), false);   // 줄어든 오류
  assert.equal(bad(240, 300, true), true);     // 줄어든 정상 작업
  assert.equal(bad(360, 300, undefined), false);
  assert.equal(bad(10_050, 10_000, false), false);
  assert.equal(bad(9, 8, false), false);
  assert.equal(bad(1, 0, false), true);        // 없던 것이 생겼다
});
