// 폐쇄망: 화면이 외부 주소(CDN·웹 글꼴·아이콘 글꼴)에서 무언가를 받지 않는다. 글꼴은 이 서버의 /assets/fonts/, 아이콘은 인라인 SVG (ADR-079)
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';

const WEB = new URL('../../../web/', import.meta.url);
const FILES = readdirSync(WEB, { recursive: true }).map((f) => String(f).replaceAll('\\', '/')).filter((f) => /\.(js|css|html|svg)$/.test(f))
  .map((f) => [f, readFileSync(new URL(f, WEB), 'utf8').replaceAll('\r', '')]);
const css = FILES.filter(([f]) => f.startsWith('css/')).map(([, src]) => src).join('\n');

test('외부 주소를 적은 곳은 이름공간·안내 글뿐이다', () => {
  // 받아 오는 주소가 아닌 것만: SVG·이벤트 XML 이름공간, 입력 칸의 예시 글
  const ALLOWED = ['http://www.w3.org/2000/svg', 'http://schemas.microsoft.com/win/2004/08/events/event', 'https://hooks.slack.com/services/…'];
  const found = FILES.flatMap(([f, src]) => [...src.matchAll(/(?:https?:)?\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s"'`)<>]*/gi)]
    .filter((m) => m[0].includes(':') || /(?:src|href|url|import|from)\W*$/i.test(src.slice(Math.max(0, m.index - 12), m.index)))
    .map((m) => `${f}: ${m[0]}`));
  assert.deepEqual(found.filter((x) => !ALLOWED.some((a) => x.endsWith(`: ${a}`))), []);
});

test('CSS 의 url() 은 이 서버의 파일이거나 코드에 든 data:, @import 는 없다', () => {
  const urls = [...css.matchAll(/url\(\s*["']?([^"')]+)/g)].map((m) => m[1]);
  assert.ok(urls.length > 0);
  for (const u of urls) assert.match(u, /^(\/assets\/|data:image\/svg\+xml,)/);
  assert.doesNotMatch(css, /@import/);
});

test('글꼴: /assets/fonts/ 에서 받고, 없으면 윈도 기본 글꼴로 그린다', () => {
  const faces = [...css.matchAll(/@font-face\s*\{[^}]*\}/g)].map((m) => m[0]);
  assert.deepEqual(faces.map((f) => f.match(/url\("([^"]+)"\)/)[1]), ['/assets/fonts/PretendardVariable.woff2', '/assets/fonts/JetBrainsMono-Regular.woff2']);
  assert.match(css, /--font: "Pretendard Variable", "Segoe UI", "Malgun Gothic", sans-serif;/);
  assert.match(css, /--mono: "JetBrains Mono", Consolas, .*"Malgun Gothic", monospace;/);
  const index = FILES.find(([f]) => f === 'index.html')[1];
  for (const [, path] of index.matchAll(/rel="preload" href="\/([^"]+)"/g)) assert.ok(existsSync(new URL(path, WEB)), `${path} 파일이 없다`);
});

test('아이콘 글꼴·그림 글자 대신 인라인 SVG: 단추 글에 ✕ ✓ ⚠ 같은 글자를 쓰지 않는다', () => {
  for (const [f, src] of FILES.filter(([n]) => /\.(js|html)$/.test(n))) {
    const code = src.replace(/^\s*(?:\/\/|\*|\/\*).*$/gm, '').replace(/\s\/\/ .*$/gm, '');
    assert.doesNotMatch(code, /[✕✓✗⚠⠿▲▼●]|\p{Extended_Pictographic}(?<![©®™↔])/u, f);
  }
});
