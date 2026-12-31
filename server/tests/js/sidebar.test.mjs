// 사이드바의 '서버 로그'(IIS · SQL Server): 누르면 문장이 어떻게 바뀌고, 확인 안 한 오류 수를 몇 번 묻는지. 요소는 필요한 만큼만 흉내 낸다
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const INDEX = readFileSync(new URL('../../../web/index.html', import.meta.url), 'utf8');

// ---------------------------------------------------------------- 흉내
const stored = new Map();
const nodes = new Map();
/** innerHTML 로 그린 단추 목록만 아는 요소 */
class Node {
  handlers = [];
  children = [];
  set innerHTML(v) {
    this.html = String(v);
    this.children = [...this.html.matchAll(/<button[^>]*data-(channel|view|preset|saved)="([^"]*)"[^>]*>([\s\S]*?)<\/button>/g)].map(([, key, value, body]) => {
      const attrs = {};
      return { key, dataset: { [key]: value }, attrs, focus() { document.activeElement = this; }, badge: body.match(/sb-badge"[^>]*>([^<]*)</)?.[1] ?? '', classList: { toggle() {} }, setAttribute(k, v2) { attrs[k] = v2; } };
    });
  }
  querySelectorAll(sel) { return this.children.filter((c) => sel === 'button' || sel === `[data-${c.key}]`); }
  contains(el) { return this.children.includes(el); }
  addEventListener(type, fn) { this.handlers.push(fn); }
}
globalThis.window = { addEventListener() {} };
globalThis.location = { origin: 'http://x', hash: '' };
globalThis.localStorage = { getItem: (k) => stored.get(k) ?? null, setItem: (k, v) => stored.set(k, v) };
globalThis.document = {
  hidden: false,
  querySelector(sel) { if (!nodes.has(sel)) nodes.set(sel, new Node()); return nodes.get(sel); },
  querySelectorAll: () => [],
};
let asked = [];
globalThis.fetch = async (url) => {
  const u = new URL(url);
  if (u.pathname.startsWith('/api/stats/')) asked.push(`${u.pathname.slice(11)}?${decodeURIComponent(u.searchParams)}`);
  const body = u.pathname === '/api/stats/count' ? { current: 7 }
    : { items: u.searchParams.get('field') === 'category' ? [{ value: 'iis', n: 3 }, { value: 'mssql', n: 1200 }] : u.searchParams.get('field') === 'channel' ? [{ value: 'System', n: 2 }] : [] };
  return { ok: true, json: async () => body };
};

const { initSidebar, startSidebar, stopSidebar } = await import('../../../web/js/sidebar.js');
const { searchChanged, setSearchContext } = await import('../../../web/js/searchctx.js');
initSidebar();
let query = '';
const context = { query: () => query, broken: () => false, apply(next) { query = next; searchChanged(); } };
const buttons = (tree) => nodes.get(tree).children;
const find = (value) => [...buttons('#channel-tree'), ...buttons('#server-tree')].find((b) => (b.dataset.channel ?? b.dataset.view) === value);
const click = (value) => { const b = find(value); nodes.get(b.key === 'view' ? '#server-tree' : '#channel-tree').handlers.forEach((fn) => fn({ target: { closest: (sel) => (sel === `[data-${b.key}]` ? b : null) } })); };
const pressed = () => [...buttons('#channel-tree'), ...buttons('#server-tree')].filter((b) => b.attrs['aria-pressed'] === 'true').map((b) => b.dataset.channel ?? b.dataset.view);
const badge = (value) => find(value).badge;
const settle = () => new Promise((resolve) => { setTimeout(resolve, 20); });
const seen = () => JSON.parse(stored.get('wlm.channels.seen') ?? '{}');

/** 화면을 새로 연 것처럼: 문장 q 로 사이드바를 켜고 첫 물음이 끝날 때까지 */
async function open(q, at = {}) {
  stopSidebar();
  stored.clear();
  stored.set('wlm.channels.seen', JSON.stringify(at));
  query = q;
  setSearchContext(context);
  asked = [];
  startSidebar();
  await settle();
}
test.afterEach(() => stopSidebar());   // 1분마다 다시 묻는 타이머가 남으면 시험이 끝나지 않는다

test('누르면 그 로그만 보이고 다시 누르면 풀린다 — Windows 채널과는 서로를 대신하고 PC·단어는 남는다', async () => {
  await open('host:WEB-01 channel:System 시작');
  assert.deepEqual(buttons('#server-tree').map((b) => b.dataset.view), ['iis', 'mssql']);
  for (const [value, want] of [
    ['iis', 'host:WEB-01 시작 category:iis'], ['mssql', 'host:WEB-01 시작 category:mssql'], ['Security', 'host:WEB-01 시작 channel:Security'],
    ['iis', 'host:WEB-01 시작 category:iis'], ['iis', 'host:WEB-01 시작'], ['System', 'host:WEB-01 시작 channel:System'], ['System', 'host:WEB-01 시작'],
  ]) {
    click(value);
    assert.equal(query, want, value);
    assert.deepEqual(pressed(), /channel:|category:/.test(want) ? [value] : [], want);
  }
});

test('눌린 표시는 문장에서 읽는다: 대시보드·주소로 온 문장도', async () => {
  await open('source:iis level:오류');
  assert.deepEqual(pressed(), ['iis']);
  context.apply('category:iis,mssql');
  assert.deepEqual(pressed(), []);
  setSearchContext(null);   // 검색 화면이 아니면 눌린 것이 없다
  assert.deepEqual(pressed(), []);
});

test('확인 안 한 오류 수: 처음에는 둘을 한 번에 묻고, 연 것만 그때부터 따로 센다', async () => {
  await open('');
  assert.deepEqual(asked.filter((x) => /category/.test(x)), ['top?since=24h&level=1,2&field=category&category=iis,mssql&limit=10']);
  assert.deepEqual([badge('iis'), badge('mssql'), badge('System')], ['3', '999+', '2']);

  const at = new Date(Date.now() - 3600_000).toISOString();
  await open('host:A', { iis: at });
  assert.deepEqual(asked.filter((x) => /category/.test(x)), ['top?since=24h&level=1,2&host=A&field=category&category=iis,mssql&limit=10', `count?level=1,2&host=A&since=${at}&category=iis`]);
  assert.deepEqual([badge('iis'), badge('mssql')], ['7', '999+']);

  await open('', { iis: at, mssql: at });   // 둘 다 열어 봤으면 상위 값은 묻지 않는다
  assert.deepEqual(asked.filter((x) => /category/.test(x)).map((x) => x.slice(0, 5)), ['count', 'count']);

  await open('', { iis: '2020-01-01T00:00:00Z' });   // 하루가 넘었으면 연 적 없는 것과 같다
  assert.equal(asked.filter((x) => /category/.test(x)).length, 1);
});

test('보고 있는 로그는 확인한 것으로: 숫자를 지우고 시각을 적는다', async () => {
  await open('');
  assert.equal(seen().iis, undefined);
  click('iis');
  assert.equal(badge('iis'), '');
  assert.ok(Date.now() - Date.parse(seen().iis) < 5000);
  await open('category:mssql');
  assert.equal(badge('mssql'), '');
  assert.ok(Date.now() - Date.parse(seen().mssql) < 5000);
});

test('오류 수가 바뀌어 단추를 새로 그려도 초점은 같은 단추에 남는다', async () => {
  await open('');
  for (const value of ['iis', 'System']) {
    const before = find(value);
    before.focus();
    click(value);                         // 숫자가 지워져 다시 그린다
    assert.notEqual(find(value), before, value);
    assert.equal(document.activeElement, find(value), value);
  }
  document.activeElement = null;
});

test('index.html: 서버 로그 묶음은 Windows 로그 바로 위에 있고(보통 화면 높이에서 스크롤 없이 보이게) 접을 수 있다', () => {
  const folds = [...INDEX.matchAll(/data-fold="([^"]+)" aria-controls="([^"]+)" aria-expanded="true">([^<]+)</g)].map((m) => m.slice(1));
  assert.deepEqual(folds.slice(0, 2), [['servers', 'server-tree', '서버 로그'], ['channels', 'channel-tree', 'Windows 로그']]);
  for (const [, id] of folds) assert.ok(INDEX.includes(`<div id="${id}"></div>`), id);
});
