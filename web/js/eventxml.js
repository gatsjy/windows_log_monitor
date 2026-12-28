// Windows 이벤트 레코드 → 이벤트 뷰어의 'XML 보기'와 같은 모양의 글.
// 에이전트(Fluent Bit)는 XML 을 보내지 않는다 — 받은 값으로 다시 만든 것이라 화면에 그렇게 적는다. import·DOM 없음 (node 로 시험).
const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' };
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ESC[c]);
const has = (v) => v !== undefined && v !== null && v !== '';
const attrs = (pairs) => pairs.filter(([, v]) => has(v)).map(([k, v]) => ` ${k}="${esc(v)}"`).join('');

/** @returns {string|null} Windows 이벤트가 아니면 null */
export function eventXml(raw) {
  if (!raw || typeof raw !== 'object' || !has(raw.EventID) || !has(raw.ProviderName)) return null;
  const tag = (name, value, at = '') => (has(value) ? `    <${name}${at}>${esc(value)}</${name}>` : '');
  const system = [
    `    <Provider${attrs([['Name', raw.ProviderName], ['Guid', raw.ProviderGuid]])} />`,
    tag('EventID', raw.EventID, attrs([['Qualifiers', raw.Qualifiers || '']])),
    tag('Version', raw.Version),
    tag('Level', raw.Level),
    tag('Task', raw.Task),
    tag('Opcode', raw.Opcode),
    tag('Keywords', raw.Keywords),
    has(raw.TimeCreated) ? `    <TimeCreated${attrs([['SystemTime', raw.TimeCreated]])} />` : '',
    tag('EventRecordID', raw.EventRecordID),
    has(raw.ActivityID) || has(raw.RelatedActivityID)
      ? `    <Correlation${attrs([['ActivityID', raw.ActivityID], ['RelatedActivityID', raw.RelatedActivityID]])} />` : '',
    has(raw.ProcessID) ? `    <Execution${attrs([['ProcessID', raw.ProcessID], ['ThreadID', raw.ThreadID]])} />` : '',
    tag('Channel', raw.Channel),
    tag('Computer', raw.Computer),
    has(raw.UserID) ? `    <Security${attrs([['UserID', raw.UserID]])} />` : '',
  ].filter(Boolean);
  // 이름은 에이전트가 보냈거나(EventData) 서버가 붙인 것(raw.winevtlog.EventData, ADR-038). 없으면 이름 없이 순서대로
  const named = raw.EventData ?? raw.winevtlog?.EventData;
  const data = named && typeof named === 'object' && !Array.isArray(named)
    ? Object.entries(named).map(([k, v]) => `    <Data Name="${esc(k)}">${esc(v)}</Data>`)
    : (Array.isArray(raw.StringInserts) ? raw.StringInserts : []).map((v) => `    <Data>${esc(v)}</Data>`);
  return ['<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">', '  <System>', ...system, '  </System>',
    ...(data.length ? ['  <EventData>', ...data, '  </EventData>'] : ['  <EventData />']), '</Event>'].join('\n');
}
