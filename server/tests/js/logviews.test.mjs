// 서버 로그 보기(web/js/logviews.js): 문장에서 보기·눌린 빠른 조건을 읽고, 누르면 다른 조건을 남긴 채 문장을 고친다 — DOM 없이
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  HTTPERR_REASONS, LOG_VIEWS, chooseView, columnChoices, columnLabel, columnState, dropView, isWholeView, kindOf, parseCols, parsedValues, quickOf, toggleQuick, valueNote, viewOf,
} from '../../../web/js/logviews.js';
import { compileQuery, parseTerms } from '../../../web/js/querylang.js';

globalThis.window ??= { addEventListener() {} };   // api.js 가 불러올 때 듣기를 건다
const { eventRow } = await import('../../../web/js/eventtable.js');

const REPO = new URL('../../../', import.meta.url);
const read = (path) => readFileSync(new URL(path, REPO), 'utf8').replaceAll('\r', '');
const view = (text) => viewOf(text)?.id ?? null;
const quick = (text) => quickOf(text)?.id ?? null;

test('보기 읽기: 분류나 소스가 그것 하나일 때만', () => {
  for (const [text, want] of [
    ['category:iis', 'iis'], ['Category:IIS', 'iis'], ['source:iis', 'iis'], ['category:mssql', 'mssql'], ['source:mssql', 'mssql'],
    ['host:WEB-01,WEB-02 category:iis "시간 초과" -ip:10.0.0.1 level:오류', 'iis'],
    ['category:iis source:winevtlog', 'iis'], ['category:iis source:iis,winevtlog', 'iis'], ['category:iis,security category:iis', 'iis'],
    ['-category:mssql category:iis', 'iis'],
    // 다른 분류와 함께면 어느 쪽도 아니다
    ['', null], ['category:iis,mssql', null], ['category:security', null], ['source:iis,syslog', null], ['category:security source:iis', null],
    ['-category:iis', null], ['-source:iis', null], ['channel:IIS/W3SVC1', null], ['iis', null], ['source:IIS', null],
    // 맞는 로그가 있을 수 없는 문장
    ['category:iis category:mssql', null], ['category:iis source:mssql', null], ['category:iis -category:iis', null], ['source:iis -source:iis', null], ['source:iis source:mssql', null],
    // 틀린 문장 (한글 조건 이름·분류 이름은 검색 문장이 받지 않는다)
    ['category:', null], ['분류:iis', null], ['category:웹', null], ['category:iis "', null],
    ['source:constructor', null], ['source:__proto__', null],
  ]) assert.equal(view(text), want, text);
  assert.equal(view(undefined), null);
  assert.equal(view(null), null);
});

test('눌린 빠른 조건: 문장에서 읽는다', () => {
  for (const [text, want] of [
    ['category:iis', 'all'], ['host:WEB-01 category:iis timeout', 'all'], ['category:iis channel:IIS/W3SVC1', 'all'],
    ['category:iis source:iis level:오류', '5xx'], ['source:iis level:error', '5xx'], ['source:iis level:2', '5xx'],
    ['category:iis event_id:401,403,429', 'denied'], ['category:iis event_id:429,401,403', 'denied'], ['source:iis event_id:404', '404'], ['category:iis event_id:404 channel:IIS/W3SVC2', '404'],
    ['category:iis channel:IIS/HTTPERR', 'httperr'], ['source:iis channel:IIS/HTTPERR', 'httperr'], ['category:iis source:winevtlog', 'service'],
    ['category:mssql', 'all'], ['category:mssql level:심각,오류', 'error'], ['category:mssql level:오류,심각', 'error'],
    ['category:mssql event_id:18456,18470,18486,18487,18488', 'login'], ['source:mssql', 'files'], ['category:mssql source:mssql', 'files'],
    ['category:mssql event_id:3041', 'backup'], ['source:winevtlog category:mssql event_id:3041', 'backup'],
    // 직접 고른 다른 조건이면 어느 것도 눌리지 않는다
    ['category:iis level:오류', null], ['category:iis level:경고', null], ['category:iis event_id:404,500', null], ['category:iis event_id:404 level:오류', null],
    ['category:iis source:winevtlog event_id:404', null], ['source:iis', null], ['category:iis channel:IIS/HTTPERR event_id:503', null], ['category:mssql event_id:18456', null],
    ['category:iis event_id:404 event_id:500', null],
    ['category:security event_id:404', null], ['event_id:3041', null], ['category:iis "', null],
  ]) assert.equal(quick(text), want, text);
});

test('대시보드에서 넘어온 문장은 같은 빠른 조건으로 읽힌다 (로그인 실패 번호·5xx 가 대시보드와 같다)', () => {
  const cards = (name) => JSON.parse(read(`config/dashboards/${name}.json`)).widgets;
  const sentence = (q) => Object.entries(q).map(([k, v]) => `${k}:${v}`).join(' ');
  const of = (name, title) => quick(sentence(cards(name).find((w) => w.title.startsWith(title)).query));
  assert.deepEqual([of('mssql', '로그인 실패'), of('mssql', '오류 (심각+오류)'), of('mssql', '백업 실패')], ['login', 'error', 'backup']);
  assert.equal(of('iis', '서버 오류 (5xx)'), '5xx');
  for (const v of LOG_VIEWS) assert.ok(cards(v.dashboard.replace('#/dashboard/', '')).length, v.dashboard);
});

test('빠른 조건 누르기: 그 보기의 조건만 바꾸고 PC·단어·제외는 남긴다', () => {
  for (const [text, id, want] of [
    ['category:iis', '404', 'category:iis event_id:404'],
    ['host:WEB-01 category:iis timeout -ip:10.0.0.1', '5xx', 'host:WEB-01 category:iis timeout -ip:10.0.0.1 source:iis level:오류'],
    ['category:iis source:iis level:오류 host:A', '404', 'category:iis host:A event_id:404'],
    ['category:iis event_id:404 host:A', 'all', 'category:iis host:A'],
    ['category:iis event_id:404 host:A', '404', 'category:iis host:A'],                   // 다시 누르면 전체
    ['category:iis', 'all', 'category:iis'],
    ['category:iis level:경고 event_id:500', 'denied', 'category:iis event_id:401,403,429'], // 남기면 맞는 로그가 없다
    ['source:iis host:A', '404', 'host:A category:iis event_id:404'],
    ['category:iis -event_id:404,200', '404', 'category:iis -event_id:200 event_id:404'],
    // 고른 사이트는 PC 처럼 남고, 그 소스의 채널이 아니면 뺀다
    ['category:iis channel:IIS/W3SVC1', '404', 'category:iis channel:IIS/W3SVC1 event_id:404'],
    ['category:iis channel:IIS/W3SVC1', 'service', 'category:iis source:winevtlog'],
    ['category:iis channel:IIS/W3SVC1', 'httperr', 'category:iis channel:IIS/HTTPERR'],
    ['category:iis channel:System', '5xx', 'category:iis source:iis level:오류'],
    ['category:iis channel:IIS/HTTPERR', 'all', 'category:iis'],
    ['category:iis channel:IIS/HTTPERR', '404', 'category:iis event_id:404'],
    ['category:mssql host:"DB 1"', 'login', 'category:mssql host:"DB 1" event_id:18456,18470,18486,18487,18488'],
    ['category:mssql event_id:3041', 'files', 'category:mssql source:mssql'],
    ['category:mssql channel:Application', 'error', 'category:mssql channel:Application level:심각,오류'],
    ['category:mssql channel:Application', 'files', 'category:mssql source:mssql'],
    ['category:security', '404', 'category:security'], ['category:iis "', '404', 'category:iis "'], ['category:iis', 'login', 'category:iis'],
  ]) assert.equal(toggleQuick(text, id), want, `${text} + ${id}`);
});

test('어느 보기의 어느 빠른 조건이든 누르면 그것이 눌리고 다시 누르면 전체', () => {
  for (const v of LOG_VIEWS) {
    for (const from of v.quick) for (const to of v.quick) {
      if (from === to) continue;
      const start = toggleQuick(`host:A,B category:${v.id} "시간 초과"`, from.id);
      const next = toggleQuick(start, to.id);
      assert.equal(quick(next), to.id, `${from.id} → ${to.id}: ${next}`);
      assert.deepEqual(parseTerms(next).filter((t) => ['host', 'msg'].includes(t.key)).map((t) => t.values), [['A', 'B'], ['시간 초과']]);
      assert.equal(quick(toggleQuick(next, to.id)), 'all');
    }
  }
});

test('사이드바에서 고르기: Windows 채널·다른 보기를 대신하고 PC·단어는 남는다', () => {
  for (const [text, id, want] of [
    ['', 'iis', 'category:iis'],
    ['host:WEB-01 channel:Security 암호', 'iis', 'host:WEB-01 암호 category:iis'],
    ['host:WEB-01 category:iis event_id:404', 'mssql', 'host:WEB-01 category:mssql'],
    ['category:iis channel:IIS/W3SVC1 host:A', 'mssql', 'host:A category:mssql'],
    ['source:syslog', 'iis', 'category:iis'], ['category:security,iis', 'iis', 'category:iis'], ['-category:iis', 'iis', 'category:iis'],
    // IIS 의 이벤트 ID 는 HTTP 상태라 Windows 번호를 남기면 늘 0건이다. 상태 코드와 SQL Server 오류 번호는 남는다
    ['channel:Security event_id:4625,4740', 'iis', 'category:iis'], ['event_id:500', 'iis', 'event_id:500 category:iis'], ['event_id:18456', 'mssql', 'event_id:18456 category:mssql'],
    ['event_id:4625,4740', 'mssql', 'category:mssql'], ['channel:Application event_id:1000,1002', 'mssql', 'category:mssql'], ['event_id:5123', 'mssql', 'event_id:5123 category:mssql'],
    // 한쪽 로그에만 있는 조건은 가져가지 않는다 (상세에서 + 로 넣은 요청 경로·HTTP 상태)
    ['category:iis f.iis.uri_stem:/api/save host:A', 'mssql', 'host:A category:mssql'], ['category:iis event_id:500 -f.iis.reason:URL', 'mssql', 'category:mssql'],
    ['category:mssql f.mssql.severity:17 f.EventData.X:1', 'iis', 'f.EventData.X:1 category:iis'], ['category:mssql event_id:823', 'iis', 'category:iis'],
    // 먼저 골라 둔 수준은 어느 순서로 옮겨 다녀도 남는다
    ['host:A level:심각,오류 category:mssql', 'iis', 'host:A level:심각,오류 category:iis'], ['host:A level:심각,오류 category:iis', 'mssql', 'host:A level:심각,오류 category:mssql'],
  ]) {
    assert.equal(chooseView(text, id), want, text);
    assert.equal(view(want), id);
  }
  assert.throws(() => chooseView('host:', 'iis'));   // 고치던 틀린 문장을 덮지 않는다 — 사이드바가 알린다
});

test('보기에서 나가기: 그 보기에서만 뜻이 있는 조건을 뺀다', () => {
  for (const [text, want] of [
    ['host:A category:iis', 'host:A'], ['host:A source:iis level:오류', 'host:A'], ['category:iis event_id:404 host:A x', 'host:A x'],
    ['category:iis source:winevtlog', ''], ['category:iis channel:IIS/HTTPERR host:A', 'host:A'], ['category:iis channel:IIS/W3SVC1', ''],
    ['category:mssql source:mssql -user:sa', '-user:sa'], ['category:iis,mssql host:A', 'host:A'], ['category:iis category:mssql', ''],
    ['category:mssql event_id:823', 'event_id:823'], ['category:mssql level:심각,오류 host:A', 'level:심각,오류 host:A'], ['category:iis level:경고 "a b"', 'level:경고 "a b"'],
    ['category:iis event_id:500 f.iis.method:GET -event_id:200', ''], ['category:mssql -f.mssql.process:Logon x', 'x'],
    // 보기가 아닌 것은 그대로 — 채널을 누를 때마다 부른다
    ['category:security level:경고', 'category:security level:경고'], ['source:winevtlog channel:System', 'source:winevtlog channel:System'], ['category:iis,security', 'category:iis,security'], ['', ''],
  ]) assert.equal(dropView(text), want, text);
  assert.throws(() => dropView('host:'));
});

test('로그가 하나도 없을 때 수집을 보라고 하는 것은 보기와 PC 말고 조건이 없을 때뿐', () => {
  for (const text of ['category:iis', 'host:A,B category:iis', 'source:iis', 'category:mssql source:mssql', '-host:A category:mssql']) assert.ok(isWholeView(text), text);
  for (const text of ['', 'host:A', 'category:security', 'category:iis event_id:404', 'category:iis level:오류', 'category:mssql event_id:3041', 'category:iis timeout', 'category:iis source:winevtlog',
    'category:iis channel:IIS/HTTPERR', 'category:iis f.iis.method:GET', 'category:iis "']) assert.ok(!isWholeView(text), text);
  // 한가한 서버는 몇 시간씩 적지 않는다 — 짧은 기간이 비었다고 다시 설치하라고 하지 않는다
  for (const [since, until, want] of [['24h', '', true], [undefined, undefined, true], ['7d', '', true], ['90d', '', true], ['15m', '', false], ['6h', '', false], ['7d', '2026-12-30T00:00:00Z', false],
    ['2026-12-01T00:00:00Z', '', false]]) assert.equal(isWholeView('category:mssql', since, until), want, `${since} ${until}`);
});

test('빠른 조건은 실제 로그 모양에 맞는다', () => {
  const ev = (more) => ({ host: 'WEB-01', level: 4, message: '', raw: {}, ...more });
  const LOGS = {
    ok: ev({ category: 'iis', source: 'iis', channel: 'IIS/W3SVC1', event_id: 200 }),
    e500: ev({ category: 'iis', source: 'iis', channel: 'IIS/W3SVC1', event_id: 502, level: 2 }),
    e404: ev({ category: 'iis', source: 'iis', channel: 'IIS/W3SVC1', event_id: 404 }),
    e401: ev({ category: 'iis', source: 'iis', channel: 'IIS/W3SVC1', event_id: 401, level: 3 }),
    offline: ev({ category: 'iis', source: 'iis', channel: 'IIS/HTTPERR', event_id: 503, level: 2 }),
    was: ev({ category: 'iis', source: 'winevtlog', channel: 'System', event_id: 5002, level: 2 }),
    login: ev({ category: 'mssql', source: 'winevtlog', channel: 'Application', event_id: 18456, level: 4 }),
    error: ev({ category: 'mssql', source: 'mssql', channel: 'MSSQL/ERRORLOG', event_id: 823, level: 1 }),
    backup: ev({ category: 'mssql', source: 'mssql', channel: 'MSSQL/ERRORLOG', event_id: 3041, level: 3 }),
  };
  const matched = (id, q) => { const ok = compileQuery({ query: toggleQuick(`category:${id}`, q) }); return Object.keys(LOGS).filter((k) => ok(LOGS[k])); };
  assert.deepEqual(['5xx', 'denied', '404', 'httperr', 'service'].map((q) => matched('iis', q)), [['e500', 'offline'], ['e401'], ['e404'], ['offline'], ['was']]);
  assert.deepEqual(['error', 'login', 'backup', 'files'].map((q) => matched('mssql', q)), [['error'], ['login'], ['backup'], ['error', 'backup']]);
});

test('기본 열: 고르지 않았으면 보기에 맞게 붙고, 주소에는 적지 않는다', () => {
  const c = columnState(undefined, 'category:iis');
  assert.deepEqual(c.list('category:iis'), ['ip', 'f.iis.time_taken']);
  assert.deepEqual(c.list('host:A source:iis level:오류'), ['ip', 'f.iis.time_taken']);
  assert.deepEqual(c.list('category:iis channel:IIS/HTTPERR'), ['ip', 'f.iis.reason', 'f.iis.app_pool']);   // 처리 시간이 없는 로그
  assert.deepEqual(c.list('category:iis source:winevtlog'), []);
  // 수준·번호로 더 좁혀도 같은 종류의 로그다
  for (const more of ['level:오류', 'event_id:503', 'level:심각,오류 host:A']) assert.deepEqual(c.list(`category:iis channel:IIS/HTTPERR ${more}`), ['ip', 'f.iis.reason', 'f.iis.app_pool'], more);
  assert.deepEqual([c.list('category:iis source:winevtlog level:심각,오류'), kindOf('category:iis source:winevtlog level:심각,오류').id], [[], 'service']);
  assert.deepEqual(c.list('category:iis channel:System'), []);
  assert.deepEqual([kindOf('category:iis level:경고'), kindOf('channel:System')], [null, null]);
  assert.deepEqual(c.list('category:mssql'), ['user', 'ip', 'f.mssql.severity']);
  assert.deepEqual(c.list('channel:Security'), []);
  assert.deepEqual(['category:iis', 'category:mssql', 'channel:Security', ''].map(c.param), ['', '', '', '']);
  assert.ok(c.isDefault('category:iis'));
});

test('고른 열: 주소가 앞서고, 모두 제거하면 되살아나지 않고, 보기를 나가면 보통 열로', () => {
  // 다시 열어도(주소의 cols=) 같은 열
  const reopen = (c, text) => columnState(c.param(text) || undefined, text).list(text);
  const c = columnState(undefined, 'category:iis');
  c.choose('category:iis', ['f.iis.time_taken']);
  assert.equal(c.param('category:iis event_id:404'), 'f.iis.time_taken');
  assert.deepEqual(reopen(c, 'category:iis'), ['f.iis.time_taken']);
  c.choose('category:iis', []);
  assert.deepEqual([c.list('category:iis'), c.param('category:iis')], [[], 'none']);
  assert.deepEqual(reopen(c, 'category:iis'), []);
  assert.deepEqual(c.list('category:iis channel:IIS/HTTPERR'), []);
  // 나가면 보통 열, 다른 보기는 그 보기의 기본, 돌아오면 고른 대로
  assert.deepEqual([c.list('channel:System'), c.param('channel:System'), c.list('category:mssql')], [[], '', ['user', 'ip', 'f.mssql.severity']]);
  assert.deepEqual(c.list('category:iis'), []);
  c.reset('category:iis');
  assert.deepEqual([c.list('category:iis'), c.param('category:iis')], [['ip', 'f.iis.time_taken'], '']);
  // 링크의 열이 보기의 기본보다 앞서고, 나가면 사라진다
  const link = columnState('user,f.iis.method', 'category:iis');
  assert.deepEqual([link.list('category:iis'), link.list('channel:System')], [['user', 'f.iis.method'], []]);
  assert.ok(!link.isDefault('category:iis'));
  // 보통 검색에서 고른 열은 보기로 들어가도 앞선다. 그 안에서 바꾼 것은 밖으로 나가지 않는다
  const own = columnState('user', 'host:A');
  assert.deepEqual([own.list('category:iis'), own.param('category:iis')], [['user'], 'user']);
  own.choose('category:iis', ['ip']);
  assert.deepEqual([own.list('category:iis'), own.list('host:A')], [['ip'], ['user']]);
  own.choose('host:A', []);
  assert.deepEqual([own.param('host:A'), own.list('category:mssql')], ['', ['user', 'ip', 'f.mssql.severity']]);   // 보통 검색의 '열 없음'은 기본과 같다
});

test('주소의 cols=: 모르는 열은 버리고 여섯까지', () => {
  assert.deepEqual(parseCols('user, ip,channel,f.EventData.LogonType,f..,user'), ['user', 'ip', 'f.EventData.LogonType']);
  assert.deepEqual([parseCols('none'), parseCols(''), parseCols('constructor')], [[], [], []]);
  assert.equal(parseCols('user,ip,category,source,f.a,f.b,f.c').length, 6);
  for (const v of LOG_VIEWS) for (const cols of [v.columns, ...v.quick.map((q) => q.columns ?? [])]) assert.deepEqual(parseCols(cols.join(',')), cols);
});

test('검색 화면: 문장을 바꾸면 열을 정한 뒤에 한 번만 불러온다', () => {
  const src = read('web/js/views/events.js');
  const changes = src.split(/\n\s*(?:onChange: .*)?state = (?:next|\{ \.\.\.state, query: text \});|onChange: \(next\) => \{[^\n]*?state = next;/).slice(1);
  assert.equal(changes.length, 2);
  // PC 를 많이 골라 500자를 넘으면 빠른 조건을 넣을 수 없다 — 아무 일도 없는 것처럼 보이지 않게
  assert.match(src, /try \{ next = toggleQuick\([^\n]*\} catch \(err\) \{ toast\(/);
  assert.throws(() => toggleQuick(`host:${Array.from({ length: 35 }, (_, i) => `HOSP-WEB-${100 + i}`).join(',')} category:mssql`, 'login'));
  // 옛 에이전트뿐이면 수집 PC 화면에 IIS·SQL Server 줄이 없다 — 설치 화면으로 바로 보낸다
  assert.match(src, /noLogs = \(\) => html`[\s\S]{0,300}#\/agents\/install/);
  for (const after of changes) {
    const upTo = after.slice(0, after.indexOf('load();'));
    assert.match(upTo, /syncView\(\);\s*replaceParams\('events', urlParams\(\)\);/);
  }
});

test('표의 칸: 요청자가 정하는 값의 방향 전환 문자는 코드로 보이고 태그는 글자로', () => {
  const row = String(eventRow({ id: 1, ts: '2026-12-01T00:00:00Z', host: 'A', level: 4, source: 'iis', message: '' }, 1, { extra: [{ label: 'User-Agent', value: 'a\u202eb<i>' }, { label: '사유', value: null }] }));
  assert.ok(row.includes('>a[U+202E]b&lt;i&gt;</td>') && !row.includes('\u202e') && !row.includes('<i>'));
  assert.match(row, /data-label="사유" title=""><span class="muted">–<\/span>/);
});

test('HTTPERR 사유는 목록의 열과 대시보드 순위에서도 뜻으로 보인다', () => {
  // 대시보드 위젯의 field 는 'f.' 이 없어도 된다. 모르는 사유·값 없음·다른 필드는 원래 값 그대로
  assert.deepEqual(['f.iis.reason', 'iis.reason'].map((p) => valueNote(p, 'QueueFull')), ['요청 대기열이 가득 참', '요청 대기열이 가득 참']);
  assert.deepEqual([valueNote('f.iis.reason', 'NewReason'), valueNote('f.iis.reason', null), valueNote('f.iis.reason', 'constructor'), valueNote('f.x.iis.reason', 'QueueFull'), valueNote('event_id', 'QueueFull')], ['', '', '', '', '']);
  const row = (value) => String(eventRow({ id: 1, ts: '2026-12-01T00:00:00Z', host: 'A', level: 2, source: 'iis', message: '' }, 1, { extra: [{ label: '사유', value, note: valueNote('f.iis.reason', value) }] }));
  assert.match(row('QueueFull'), /<td class="nowrap ev-extra" data-label="사유" title="요청 대기열이 가득 참 \(QueueFull\)">요청 대기열이 가득 참<\/td>/);
  assert.match(row('NewReason'), /<td class="nowrap mono ev-extra" data-label="사유" title="NewReason">NewReason<\/td>/);
  // 화면이 실제로 이 함수를 쓰는가 — 열에서 빠지면 다시 코드만 보인다
  assert.match(read('web/js/views/events.js'), /note: valueNote\(c, ev\.cols\?\.\[j\]\)/);
  assert.match(read('web/js/widgets/top.js'), /: valueNote\(field, it\.value\)/);
});

test('열 이름: 자주 보는 원본 필드는 우리말로', () => {
  const [iis, mssql] = LOG_VIEWS;
  assert.deepEqual([columnLabel('f.iis.time_taken'), columnLabel('f.mssql.severity'), columnLabel('ip'), columnLabel('ip', iis)], ['처리 시간(ms)', '심각도', 'IP', '접속 IP']);
  assert.deepEqual([columnLabel('f.EventData.LogonType'), columnLabel('f.constructor')], ['EventData.LogonType', 'constructor']);
  assert.deepEqual(columnChoices().map(([k]) => k), ['user', 'ip', 'category', 'source']);
  assert.ok(columnChoices(iis).some(([k]) => k === 'f.iis.time_taken') && !columnChoices(iis).some(([k]) => k.startsWith('f.mssql.')));
  assert.ok(columnChoices(mssql).some(([k]) => k === 'f.mssql.severity'));
  for (const v of LOG_VIEWS) for (const c of [...v.columns, ...v.quick.flatMap((q) => q.columns ?? [])]) assert.doesNotMatch(columnLabel(c, v), /^(iis|mssql)\./, c);
});

// ---------------------------------------------------------------- 상세에 먼저 보일 값
const byLabel = (ev) => Object.fromEntries(parsedValues(ev).rows.map((r) => [r.label, r]));

test('상세: IIS 접속 로그', () => {
  const ev = { source: 'iis', channel: 'IIS/W3SVC1', event_id: 500, username: 'HOSP\\kim', src_ip: '10.0.0.7', raw: { iis: {
    method: 'POST', uri_stem: '/api/save', uri_query: 'id=1', status: '500', substatus: '19', win32_status: '0', client_ip: '10.0.0.7', server_ip: '10.0.0.5', port: '443',
    time_taken: '12034', user_agent: 'Mozilla/5.0+(Windows+NT+10.0)' } } };
  const r = byLabel(ev);
  assert.deepEqual(Object.values(r).map((x) => [x.label, x.value, x.note ?? '']), [
    ['요청', 'POST /api/save?id=1', ''], ['HTTP 상태', '500', '서버 오류'], ['하위 상태', '19', ''], ['접속 IP', '10.0.0.7', ''], ['사용자', 'HOSP\\kim', ''],
    ['처리 시간', '12,034 ms', '12초'], ['서버', '10.0.0.5:443', ''], ['사이트', 'W3SVC1', ''], ['User-Agent', 'Mozilla/5.0 (Windows NT 10.0)', '']]);
  // 거르는 값은 보이는 글이 아니라 저장된 값
  assert.deepEqual(r['요청'].filter, { 'f.iis.uri_stem': '/api/save' });
  assert.deepEqual(r['HTTP 상태'].filter, { event_id: 500 });
  assert.deepEqual(r['처리 시간'].filter, { 'f.iis.time_taken': '12034' });
  assert.deepEqual(r['서버'].filter, { 'f.iis.server_ip': '10.0.0.5' });
  assert.deepEqual(r['사이트'].filter, { channel: 'IIS/W3SVC1' });
  assert.deepEqual(r['User-Agent'].filter, { 'f.iis.user_agent': 'Mozilla/5.0+(Windows+NT+10.0)' });
  assert.deepEqual(parsedValues(ev).hide, ['event_id', 'user', 'ip', 'channel']);
});

test('상세: HTTPERR 는 사유와 응용 프로그램 풀, 없는 값은 줄이 없다', () => {
  const r = byLabel({ source: 'iis', channel: 'IIS/HTTPERR', event_id: 503, src_ip: '10.0.0.9', username: null, raw: { iis: {
    status: '503', method: 'GET', uri_stem: '/', client_ip: '10.0.0.9', server_ip: '10.0.0.5', port: '80', reason: 'AppOffline', app_pool: 'DefaultAppPool', site_id: '1' } } });
  assert.deepEqual(Object.values(r).map((x) => [x.label, x.value, x.note ?? '']), [
    ['요청', 'GET /', ''], ['HTTP 상태', '503', '서비스 불가'], ['사유', 'AppOffline', '응용 프로그램 풀이 중지됨'], ['응용 프로그램 풀', 'DefaultAppPool', ''],
    ['접속 IP', '10.0.0.9', ''], ['서버', '10.0.0.5:80', ''], ['사이트 번호', '1', '']]);
  // 요청을 읽기 전에 끝난 연결
  const idle = parsedValues({ source: 'iis', channel: 'IIS/HTTPERR', event_id: null, src_ip: '10.0.0.9', raw: { iis: { reason: 'Timer_ConnectionIdle' } } });
  assert.deepEqual(idle.rows.map((x) => x.label), ['사유', '접속 IP']);
  assert.ok(!idle.hide.includes('channel'));
  assert.equal(byLabel({ source: 'iis', raw: { iis: { reason: 'constructor' } } })['사유'].note, '');
});

test('상세: ERRORLOG', () => {
  const ev = { source: 'mssql', channel: 'MSSQL/ERRORLOG', event_id: 18456, provider: 'Logon', username: 'sa', src_ip: '10.0.0.7',
    raw: { mssql: { process: 'Logon', text: '…', error: 18456, severity: 14, state: 8, login: 'failed', user: 'sa', client: '10.0.0.7' } } };
  assert.deepEqual(parsedValues(ev).rows.map((x) => [x.label, x.value, x.note ?? '']), [
    ['오류 번호', '18456', '로그인 실패'], ['심각도', '14', '사용자가 해결할 수 있는 오류'], ['상태', '8', ''], ['프로세스', 'Logon', ''], ['사용자', 'sa', ''], ['접속 IP', '10.0.0.7', '']]);
  assert.deepEqual(parsedValues(ev).hide, ['user', 'ip', 'provider', 'event_id']);
  assert.deepEqual(byLabel(ev)['오류 번호'].filter, { event_id: 18456 });
  // 'Error:' 머리줄은 이벤트 ID 가 없다 — 원본 번호로 거른다
  assert.deepEqual(byLabel({ ...ev, event_id: null })['오류 번호'].filter, { 'f.mssql.error': '18456' });
  // 번호가 없는 줄은 아래 공통 줄의 이벤트 ID 를 남긴다. IP 가 아닌 접속지도 보인다
  const local = parsedValues({ source: 'mssql', event_id: 18454, raw: { mssql: { process: 'Logon', client: '<local machine>' } } });
  assert.ok(!local.hide.includes('event_id'));
  assert.deepEqual(local.rows.map((x) => [x.label, x.value]), [['프로세스', 'Logon'], ['접속 IP', '<local machine>']]);
});

test('상세: 해석하지 못한 줄·다른 소스·엉뚱한 모양의 원본은 예전 그대로', () => {
  for (const ev of [{ source: 'iis', raw: { log: 'x' } }, { source: 'iis', raw: { iis: 'x' } }, { source: 'iis', raw: { iis: ['x'] } }, { source: 'iis', raw: { iis: { method: { a: 1 } } } }, { source: 'iis' },
    { source: 'winevtlog', event_id: 4625, raw: { iis: { status: '500' } } }, { source: 'constructor', raw: {} }, { source: 'mssql', raw: { mssql: {} } }]) assert.equal(parsedValues(ev), null, JSON.stringify(ev));
});

test('HTTPERR 사유의 설명은 서버의 메시지와 같은 말이다', () => {
  const src = read('server/app/normalizers/iis.py').match(/\nHTTPERR_REASONS = \{([\s\S]*?)\n\}/);
  assert.ok(src, 'normalizers/iis.py 의 HTTPERR_REASONS');
  assert.deepEqual(HTTPERR_REASONS, Object.fromEntries([...src[1].matchAll(/"([^"]+)": "([^"]+)"/g)].map((m) => [m[1], m[2]])));
});
