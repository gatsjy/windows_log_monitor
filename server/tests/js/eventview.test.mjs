// 로그 작업 화면의 화면 쪽 규칙: XML 보기로 다시 만든 글, 이벤트 ID 칩, 보안 감사 배지 (DOM 없이)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { eventXml } from '../../../web/js/eventxml.js';
import { eventBadge } from '../../../web/js/levels.js';
import { toggleId } from '../../../web/js/querylang.js';

const RECORDS = readFileSync(new URL('../fixtures/winevtlog/agent-fb4.0.14.jsonl', import.meta.url), 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));

test('XML: 실제 에이전트 레코드에서 이벤트 뷰어와 같은 모양으로', () => {
  for (const rec of RECORDS) {
    const xml = eventXml(rec);
    assert.match(xml, /^<Event xmlns="http:\/\/schemas\.microsoft\.com\/win\/2004\/08\/events\/event">\n {2}<System>\n {4}<Provider Name="/);
    assert.ok(xml.includes(`>${rec.EventID}</EventID>`));
    assert.equal((xml.match(/<Data[ >]/g) ?? []).length, (rec.StringInserts ?? []).length);
    assert.ok(xml.endsWith('</Event>'));
  }
});

test('XML: 값에 든 태그·따옴표는 글자로, 서버가 붙인 이름을 쓴다, Windows 이벤트가 아니면 null', () => {
  const xml = eventXml({ EventID: 4625, ProviderName: 'A"B', StringInserts: ['x'], winevtlog: { EventData: { TargetUserName: '</Data><x a="1">&' } } });
  assert.ok(xml.includes('Name="A&quot;B"'));
  assert.ok(xml.includes('<Data Name="TargetUserName">&lt;/Data&gt;&lt;x a=&quot;1&quot;&gt;&amp;</Data>'));
  assert.equal(eventXml({ message: 'syslog' }), null);
  assert.equal(eventXml(null), null);
});

test('이벤트 ID 칩: 넣고, 더하고, 빼도 다른 조건은 그대로', () => {
  assert.equal(toggleId('', 4625), 'event_id:4625');
  assert.equal(toggleId('host:WEB-01 event_id:4625', 4740), 'host:WEB-01 event_id:4625,4740');
  assert.equal(toggleId('host:WEB-01 event_id:4625,4740', 4625), 'host:WEB-01 event_id:4740');
  assert.equal(toggleId('host:WEB-01 event_id:4740', 4740), 'host:WEB-01');
  assert.equal(toggleId('-event_id:4624', 4625), '-event_id:4624 event_id:4625');
  assert.equal(toggleId('event_id:4625 -event_id:4740,4767 host:DC-01', 4740), 'event_id:4625,4740 -event_id:4767 host:DC-01');
  assert.equal(toggleId('event_id:4625 event_id:4740', 4624), 'event_id:4624');
});

test('배지: 보안 감사만 감사 실패·성공, 같은 채널의 다른 공급자는 수준 그대로', () => {
  const sec = { channel: 'Security', provider: 'Microsoft-Windows-Security-Auditing' };
  assert.match(String(eventBadge({ ...sec, level: 3 })), /class="lvl audit-fail".*감사 실패/s);
  assert.match(String(eventBadge({ ...sec, level: 4 })), /class="lvl audit-ok".*감사 성공/s);
  assert.match(String(eventBadge({ channel: 'Security', provider: 'Microsoft-Windows-Eventlog', level: 3 })), /class="lvl warning"/);
  assert.match(String(eventBadge({ channel: 'System', provider: 'x', level: 1 })), /class="lvl critical"/);
});
