// 화면 규격 (ADR-081): 글자 크기는 --fs-* 여섯 단계, 쓰는 토큰은 모두 정의돼 있다. 한 곳에 숫자를 적기 시작하면 다시 스무 가지로 늘어난다.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';

const WEB = new URL('../../../web/', import.meta.url);
const css = readFileSync(new URL('css/app.css', WEB), 'utf8');
const js = readdirSync(new URL('js/', WEB), { recursive: true }).filter((f) => String(f).endsWith('.js'))
  .map((f) => [String(f), readFileSync(new URL(`js/${String(f).replaceAll('\\', '/')}`, WEB), 'utf8')]);

test('글자 크기는 토큰으로만 (손가락 화면·로그인 입력 칸의 16px 은 예외)', () => {
  const sizes = [...css.matchAll(/font(?:-size)?:\s*(?:\d+\s+)?([\d.]+px)/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(sizes)], ['16px']);
  for (const [file, src] of js) assert.doesNotMatch(src, /font-size:\s*[\d.]+px/, file);
});

test('쓰는 토큰은 정의돼 있다', () => {
  const defined = new Set([...css.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1]));
  for (const [, src] of js) for (const m of src.matchAll(/setProperty\('(--[\w-]+)'/g)) defined.add(m[1]);
  for (const [file, src] of [['app.css', css], ...js]) {
    for (const m of src.matchAll(/var\((--[\w-]+)\)/g)) assert.ok(defined.has(m[1]), `${file}: ${m[1]}`);
  }
});

test('표 밖에서도 스크롤 막대를 윈도 기본 모양으로 되돌리지 않는다', () => {
  assert.equal([...css.matchAll(/scrollbar-width:\s*thin/g)].length, 1);   // 지원하지 않는 브라우저용 하나
});
