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

// ---- 수준 색: 막대에서 맞붙는 심각·오류·경고 (ADR-081). 어두운 빨강과 밝은 빨강이 거의 같아 보인 적이 있어 눈이 아니라 수로 지킨다.
// 차이 = OKLab 거리 × 100. 색각 이상은 Machado(2009) 의 적·녹 색각 이상 행렬(심한 정도 1.0)로 흉내 낸다
const CVD = {
  protan: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  deutan: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]],
};
const linear = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
const mul = (m, v) => m.map((r) => r.reduce((sum, k, i) => sum + k * v[i], 0));
const oklab = (rgb) => mul([[0.2104542553, 0.793617785, -0.0040720468], [1.9779984951, -2.428592205, 0.4505937099], [0.0259040371, 0.7827717662, -0.808675766]],
  mul([[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]], rgb).map(Math.cbrt));
const distance = (a, b, kind) => {
  const [x, y] = [a, b].map((hex) => oklab(kind ? mul(CVD[kind], linear(hex)).map((c) => Math.min(1, Math.max(0, c))) : linear(hex)));
  return 100 * Math.hypot(...x.map((v, i) => v - y[i]));
};
const contrast = (a, b) => {
  const [hi, lo] = [a, b].map((hex) => mul([[0.2126, 0.7152, 0.0722]], linear(hex))[0]).sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
const token = (block, name) => block.match(new RegExp(`${name}:\\s*(#[0-9a-f]{6})`))[1];

for (const [theme, start] of [['다크', '\n:root {'], ['밝은 테마', '\n:root[data-theme="light"] {']]) {
  test(`심각·오류·경고 막대는 서로 구분된다 (${theme})`, () => {
    const from = css.indexOf(start);
    const block = css.slice(from, css.indexOf('\n}', from));
    const [critical, error, warning] = [1, 2, 3].map((n) => token(block, `--lvl-${n}`));
    for (const [name, a, b] of [['심각↔오류', critical, error], ['오류↔경고', error, warning], ['심각↔경고', critical, warning]]) {
      assert.ok(distance(a, b) >= 15, `${name}: ${distance(a, b).toFixed(1)}`);
      for (const kind of Object.keys(CVD)) assert.ok(distance(a, b, kind) >= 8, `${name} (${kind}): ${distance(a, b, kind).toFixed(1)}`);
    }
    for (const c of [critical, error]) assert.ok(contrast(c, token(block, '--surface')) >= 3, `${c} 바탕 대비`);
  });
}
