// 화면 규격 (ADR-082): 글자 크기·모서리는 tokens.css 의 토큰만, 쓰는 토큰은 모두 정의돼 있다. 한 곳에 숫자를 적기 시작하면 다시 스무 가지로 늘어난다.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';

const WEB = new URL('../../../web/', import.meta.url);
const INDEX = readFileSync(new URL('index.html', WEB), 'utf8');
// 싣는 순서대로 이어 붙인 것 — 뒤에 싣는 파일이 앞의 값을 덮는다
const SHEETS = [...INDEX.matchAll(/<link rel="stylesheet" href="\/(css\/[\w-]+\.css)">/g)].map((m) => [m[1], readFileSync(new URL(m[1], WEB), 'utf8')]);
const css = SHEETS.map(([, src]) => src).join('\n');
const js = readdirSync(new URL('js/', WEB), { recursive: true }).filter((f) => String(f).endsWith('.js'))
  .map((f) => [String(f), readFileSync(new URL(`js/${String(f).replaceAll('\\', '/')}`, WEB), 'utf8')]);

test('스타일 파일: 토큰이 먼저, css 폴더의 파일은 모두 싣는다', () => {
  assert.deepEqual(SHEETS.map(([f]) => f).slice(0, 2), ['css/tokens.css', 'css/app.css']);
  assert.deepEqual(SHEETS.map(([f]) => f.slice(4)).sort(), readdirSync(new URL('css/', WEB)).filter((f) => f.endsWith('.css')).sort());
  // 토큰은 tokens.css 에서만 정한다. 다른 파일의 :root 는 좁은 화면·손가락 화면에서 크기를 바꿀 때뿐
  for (const [f, src] of SHEETS.slice(1)) {
    for (const [, body] of src.matchAll(/:root[^{]*\{([^}]*)\}/g)) for (const [, name] of body.matchAll(/(--[\w-]+)\s*:/g)) assert.match(name, /^--(gutter|pad|edge|ctl|ctl-sm|row|bar|top-h|sub-h)$/, `${f}: ${name}`);
  }
});

test('모서리는 토큰으로만: 체크 4 · 누르는 것 6 · 칸 10 · 알약 (동그란 점·이어 붙인 칸의 안쪽만 예외)', () => {
  for (const [f, src] of SHEETS) {
    for (const [, v] of src.matchAll(/border(?:-[a-z]+)*-radius:\s*([^;}]+)/g)) {
      for (const part of v.trim().split(/\s+/)) assert.match(part, /^(var\(--radius(-sm|-xs|-pill)?\)|0|2px|50%|5px)$/, `${f}: ${v}`);   // 5px = 스크롤 막대
    }
  }
});

test('색은 토큰으로만: 스타일 파일에 새 색을 적지 않는다', () => {
  // 고름 표시(::selection)와 그림 속 data: 는 예외
  const OK = new Set(['#000']);
  for (const [f, src] of SHEETS.slice(1)) {
    const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/url\("data:[^"]*"\)/g, '').replace(/::selection[^}]*\}/g, '');
    for (const [c] of code.matchAll(/#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)/g)) assert.ok(OK.has(c), `${f}: ${c}`);
  }
});

test('글자 크기는 토큰으로만 (손가락 화면·로그인 입력 칸의 16px 은 예외)', () => {
  const sizes = [...css.matchAll(/font(?:-size)?:\s*(?:\d+\s+)?([\d.]+px)/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(sizes.filter((s) => !/^(11|12|12\.5|14|26)px$/.test(s)))], ['16px']);
  for (const [f, src] of SHEETS.slice(1)) for (const [, s] of src.matchAll(/font(?:-size)?:\s*(?:\d+\s+)?([\d.]+px)/g)) assert.equal(s, '16px', f);
  for (const [file, src] of js) assert.doesNotMatch(src, /font-size:\s*[\d.]+px/, file);
});

test('쓰는 토큰은 정의돼 있다', () => {
  const defined = new Set([...css.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1]));
  for (const [, src] of js) for (const m of src.matchAll(/setProperty\('(--[\w-]+)'/g)) defined.add(m[1]);
  for (const [file, src] of [...SHEETS, ...js]) {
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

// ---- 밝고 넉넉한 서비스 화면 (ADR-087): 파랑은 누르는 것·고른 것에만, 빨강·주황은 문제에만 — 두 뜻이 섞이면 급한 것이 묻힌다
const rule = (selector) => [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)].filter(([, sel]) => sel.split(',').some((x) => x.trim() === selector)).map(([, , body]) => body).join(';');
test('나란히 놓인 칸만 둥근 상자이고 구역은 여백으로 나눈다', () => {
  assert.match(rule('.grid > .card'), /border: 1px solid var\(--border\).*border-radius: var\(--radius\)/);
  assert.doesNotMatch(rule('.card'), /border|background|box-shadow/);
  for (const sel of ['.card', '.grid > .card']) assert.doesNotMatch(rule(sel), /box-shadow/, sel);   // 그림자는 떠 있는 것에만
});
const blocks = () => ['\n:root {', '\n:root[data-theme="light"] {'].map((start) => { const from = css.indexOf(start); return css.slice(from, css.indexOf('\n}', from)); });
const polar = (hex) => { const [, a, b] = oklab(linear(hex)); return { chroma: 100 * Math.hypot(a, b), hue: (Math.atan2(b, a) * 180 / Math.PI + 360) % 360 }; };
test('파랑은 누르는 것·고른 것, 빨강·주황은 문제: 같은 색을 나눠 쓰지 않는다', () => {
  for (const block of blocks()) {
    for (const name of ['--accent', '--link', '--select', '--focus', '--switch-on', '--data', '--pick-ink']) {
      const { chroma, hue } = polar(token(block, name));
      assert.ok(chroma > 6 && hue > 230 && hue < 270, `${name} ${chroma.toFixed(1)} ${hue.toFixed(0)}`);
    }
    for (const name of ['--lvl-1', '--lvl-2', '--lvl-3', '--critical', '--warning']) {
      const { chroma, hue } = polar(token(block, name));
      assert.ok(chroma > 10 && (hue < 95 || hue > 340), `${name} ${chroma.toFixed(1)} ${hue.toFixed(0)}`);
    }
    for (const name of ['--icon', '--muted', '--lvl-4', '--lvl-5']) assert.ok(polar(token(block, name)).chroma < 3, name);
  }
});
test('글자로 쓰는 색은 바탕과 4.5:1 이 넘는다', () => {
  for (const block of blocks()) {
    for (const name of ['--ink', '--ink-2', '--muted', '--link']) for (const on of ['--page', '--surface', '--surface-2']) assert.ok(contrast(token(block, name), token(block, on)) >= 4.5, `${name} / ${on} ${contrast(token(block, name), token(block, on)).toFixed(2)}`);
    assert.ok(contrast(token(block, '--on-accent'), token(block, '--accent')) >= 4.5, `단추 글자 ${contrast(token(block, '--on-accent'), token(block, '--accent')).toFixed(2)}`);
  }
});
test('메뉴의 수는 바탕 없는 글자다', () => {
  for (const sel of ['.nav-badge', '.sb-badge', '.tb-count']) assert.doesNotMatch(rule(sel), /background|border/, sel);
});
