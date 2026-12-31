// 수집 PC 화면의 'IIS, SQL Server 로그' 카드와 설치 화면의 로그 위치 칸.
//   node --test server/tests/js/logsources.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { EXTRA_LOGS, EXTRA_LOG_DEFAULTS, extraLogParams, logSourcesHtml, searchHash, wrongLogKey } from '../../../web/js/logsources.js';
import { parseTerms } from '../../../web/js/querylang.js';

const NOW = Date.parse('2026-12-30T12:00:00Z');
const ago = (hours) => new Date(NOW - hours * 3600000).toISOString();
const row = (host, status, kind = 'iis', lastAt = null) => ({ host, kind, state: null, status, last_at: lastAt });
const many = (n, status, prefix = status) => Array.from({ length: n }, (_, i) => row(`${prefix}-${i}`, status));
const hosts = (out) => [...String(out).matchAll(/<a class="cell-link"[^>]*>([^<]*)<\/a>/g)].map((m) => m[1]);
const params = (hash) => new URLSearchParams(hash.slice(hash.indexOf('?') + 1));

test('PC 를 누르면 그 PC 의 그 로그만: 문장이 그대로 읽히고, 이름의 특수 문자가 조건을 바꾸지 않는다', () => {
  for (const host of ['WEB-01', 'web 01', '본관 웹&서버', 'a,b', 'x category:security', 'q"uote', "o'k", 'a#b?c=d+e%20', '!x']) {
    const q = params(searchHash(row(host, 'receiving', 'mssql', ago(1)), NOW));
    const terms = parseTerms(q.get('query')).map((t) => [t.key, Boolean(t.neg), t.values]);
    assert.deepEqual(terms, [['host', false, [host]], ['category', false, ['mssql']]], host);
  }
});

test('기간은 마지막으로 받은 로그가 들어오게 고른다', () => {
  const since = (lastAt, kind = 'iis') => params(searchHash(row('A', 'quiet', kind, lastAt), NOW)).get('since');
  assert.deepEqual([ago(1), ago(30), ago(24 * 10), ago(24 * 33), null].map((at) => since(at)), ['7d', '7d', '30d', '90d', '7d']);
  // ERRORLOG 는 첫 설치 때 처음부터 읽는다 — SQL Server 를 켠 지 몇 주 된 줄을 방금 받을 수 있다
  assert.deepEqual([ago(1), ago(24 * 10), ago(24 * 33), null].map((at) => since(at, 'mssql')), ['30d', '30d', '90d', '30d']);
});

test('짧은 목록은 서버가 준 순서대로 모두, 단추 없이', () => {
  const rows = [row('B', 'missing'), row('A', 'quiet'), row('C', 'available', 'mssql'), row('D', 'offline'), row('E', 'receiving', 'iis', ago(1))];
  const out = String(logSourcesHtml(rows));
  assert.deepEqual(hosts(out), ['B', 'A', 'C', 'D', 'E']);
  assert.ok(!out.includes('data-log-all'));
  for (const text of ['위치를 못 찾음 1건', '받은 로그 없음 1건', '수집 안 함 1건', '오프라인 1건', '수신 중 1건']) assert.ok(out.includes(text), text);
});

test('받던 로그가 끊긴 것은 \'받은 로그 없음\'이라고 하지 않는다 (옆 칸에 마지막 수신이 있다)', () => {
  assert.match(String(logSourcesHtml([row('A', 'quiet', 'iis', ago(72))])), /<span class="dot"><\/span>24시간 수신 없음</);
  assert.match(String(logSourcesHtml([row('A', 'quiet')])), /<span class="dot"><\/span>받은 로그 없음</);
});

test('긴 목록: 고칠 것은 보이고 정상은 접는다. 접은 수를 알리고 펼칠 수 있다', () => {
  const rows = [...many(2, 'missing'), ...many(1, 'quiet'), ...many(3, 'offline'), ...many(30, 'receiving')];
  const folded = String(logSourcesHtml(rows));
  assert.deepEqual(hosts(folded), ['missing-0', 'missing-1', 'quiet-0']);
  assert.match(folded, /data-log-all[^>]*aria-expanded="false">나머지 33건 보기</);
  const open = String(logSourcesHtml(rows, { all: true }));
  assert.equal(hosts(open).length, 36);
  assert.match(open, /aria-expanded="true">간단히 보기</);
});

test('모두 정상이면 표 대신 한 줄', () => {
  const out = String(logSourcesHtml(many(20, 'receiving')));
  assert.ok(!out.includes('<table') && out.includes('확인할 항목이 없습니다.') && out.includes('20건 모두 보기'));
});

test('같은 상태가 수백 줄이면 앞의 50건만 그린다 (모든 PC 에 같은 묶음을 배포한 경우)', () => {
  const out = String(logSourcesHtml([...many(400, 'missing'), ...many(5, 'receiving')]));
  assert.equal(hosts(out).length, 50);
  assert.ok(out.includes('나머지 355건 보기') && out.includes('위치를 못 찾음 400건'));
});

test('상태마다 할 일이 있고, 설치 묶음 링크는 받을 수 있는 사용자에게만', () => {
  const text = (r, opt) => String(logSourcesHtml([r], opt));
  assert.ok(text(row('A', 'missing', 'mssql')).includes('새 설치 묶음에서 SQL Server 로그 위치를 입력해 다시 설치하세요.'));
  assert.ok(text(row('A', 'available')).includes('새 설치 묶음에서 IIS 로그를 선택해 다시 설치하세요.'));
  assert.ok(text(row('A', 'quiet')).includes('IIS는 최대 1분 뒤에 기록합니다.'));
  assert.ok(!text(row('A', 'quiet', 'mssql')).includes('최대 1분'));
  assert.ok(text(row('A', 'absent')).includes('설치할 때 이 PC에 IIS가 없었습니다. 지금 사용하는 서버면 새 설치 묶음으로 다시 설치하세요.'));
  assert.ok(text(row('A', 'offline')).includes('에이전트 서비스가 실행 중인지'));
  assert.ok(!text(row('A', 'offline')).includes('로그 위치가'));   // 꺼진 PC 를 로그 설정 문제로 말하지 않는다
  assert.ok(text(row('A', 'missing'), { canDeploy: true }).includes('<a href="#/agents/install">새 설치 묶음</a>'));
  assert.ok(!text(row('A', 'missing')).includes('#/agents/install'));
});

test('PC 이름은 태그가 되지 않고, 방향을 뒤집는 문자는 눈에 보인다', () => {
  const out = String(logSourcesHtml([row('"><img src=x onerror=alert(1)>', 'missing'), row('A\u202eB', 'quiet')]));
  assert.ok(!out.includes('<img') && out.includes('>A[U+202E]B</a>'));
});

test('설치 묶음: 기본은 둘 다 수집·위치 자동, 적은 위치는 켠 로그의 것만 보낸다', () => {
  const win = { os: 'windows', ...EXTRA_LOG_DEFAULTS };
  assert.deepEqual(extraLogParams(win), { iis: 'true', mssql: 'true' });
  assert.deepEqual(extraLogParams({ ...win, iisPath: ' D:\\IISLogs, E:\\Logs ', mssqlPath: '  ' }), { iis: 'true', iis_path: 'D:\\IISLogs, E:\\Logs', mssql: 'true' });
  // 위치를 적은 뒤 끈 로그: 보내면 서버가 거절한다(고르지 않은 로그의 위치)
  assert.deepEqual(extraLogParams({ ...win, mssql: false, mssqlPath: 'D:\\MSSQL\\Log' }), { iis: 'true', mssql: 'false' });
  assert.deepEqual(extraLogParams({ ...win, os: 'linux', iisPath: 'D:\\IISLogs' }), {});
});

test('설치 묶음: 서버가 거절한 위치의 칸을 찾는다 — 이름은 서버의 것과 같다', () => {
  const server = readFileSync(new URL('../../../server/app/routers/agentpkg.py', import.meta.url), 'utf8');
  assert.deepEqual(server.match(/IIS_LABEL, MSSQL_LABEL = "([^"]+)", "([^"]+)"/).slice(1), EXTRA_LOGS.map((x) => x.label));
  assert.equal(wrongLogKey('IIS 로그 위치가 Windows 경로가 아닙니다: logs.'), 'iis');
  assert.equal(wrongLogKey('SQL Server 로그 위치는 20곳까지 입력할 수 있습니다.'), 'mssql');
  assert.equal(wrongLogKey('서버 인증서가 만료되었습니다'), undefined);
  assert.deepEqual(EXTRA_LOGS.map((x) => x.example), ['D:\\IISLogs', 'D:\\MSSQL\\Log']);
});
