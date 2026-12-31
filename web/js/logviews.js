// '서버 로그' 보기(IIS · SQL Server): 사이드바의 항목, 검색 화면의 빠른 조건과 기본 열, 상세에 먼저 보일 값.
// 지금 어느 보기인지는 따로 저장하지 않는다 — 검색 문장(category:iis 등)에서 읽고, 고르면 문장을 고친다. DOM 없음 (node 로 시험: tests/js/logviews.test.mjs)
import { HTTP_STATUS, eventDoc } from './catalog.js';
import { dropFields, dropKey, includedValues, parseTerms, setKey } from './querylang.js';

const HTTPERR = 'IIS/HTTPERR';   // HTTP.sys 가 사이트에 넘기지 않고 끝낸 요청의 채널 (normalizers/iis.py)

/**
 * 분류(category)로 고른다 — Windows 이벤트(IIS·SQL Server 서비스가 남긴 것)와 로그 파일을 함께 본다.
 * quick: 빠른 조건. set = 문장에 넣을 조건, from = 그 조건에 맞는 로그의 소스(채널이 그 소스 것이 아니면 함께 뺀다), columns = 그때의 기본 열
 */
export const LOG_VIEWS = [
  {
    id: 'iis', name: 'IIS', dashboard: '#/dashboard/iis', columns: ['ip', 'f.iis.time_taken'],
    quick: [
      { id: 'all', label: '전체', title: 'IIS 로그 전체', set: {} },
      // 상태 코드는 500~599 를 한 번에 적을 수 없다 — 서버가 5xx(와 응답도 못 한 서버 쪽 장애)를 오류 수준으로 저장한다
      { id: '5xx', code: '5xx', label: '서버 오류', title: '서버에서 처리하지 못한 요청 (상태 코드 500 이상)', from: 'iis', set: { source: ['iis'], level: [2] } },
      { id: 'denied', code: '401·403·429', label: '인증·차단', title: '인증 실패, 접근 거부, 요청 과다', from: 'iis', set: { event_id: [401, 403, 429] } },
      { id: '404', code: '404', label: '없는 페이지', title: '상태 코드 404', from: 'iis', set: { event_id: [404] } },
      { id: 'httperr', label: 'IIS 오류 로그', title: '사이트에 전달되지 못한 요청 (HTTPERR 로그)', from: 'iis', set: { channel: [HTTPERR] }, columns: ['ip', 'f.iis.reason', 'f.iis.app_pool'] },
      { id: 'service', label: 'IIS 서비스 이벤트', title: 'IIS 서비스가 남긴 Windows 이벤트', from: 'winevtlog', set: { source: ['winevtlog'] }, columns: [] },
    ],
  },
  {
    id: 'mssql', name: 'SQL Server', dashboard: '#/dashboard/mssql', columns: ['user', 'ip', 'f.mssql.severity'],
    quick: [
      { id: 'all', label: '전체', title: 'SQL Server 로그 전체', set: {} },
      { id: 'error', label: '오류', title: '심각·오류 수준', set: { level: [1, 2] } },
      // 번호는 대시보드(config/dashboards/mssql.json)와 같게. 소스는 좁히지 않는다 — 여기는 세는 곳이 아니라 읽는 곳이라 한쪽에만 남은 실패를 놓치지 않게
      { id: 'login', code: '18456', label: '로그인 실패', title: '오류 번호 18456, 18470, 18486, 18487, 18488', set: { event_id: [18456, 18470, 18486, 18487, 18488] }, columns: ['user', 'ip'] },
      { id: 'backup', code: '3041', label: '백업 실패', title: '오류 번호 3041', set: { event_id: [3041] } },
      { id: 'files', label: '로그 파일만', title: 'ERRORLOG 파일의 로그', from: 'mssql', set: { source: ['mssql'] } },
    ],
  },
];
const VIEW_IDS = LOG_VIEWS.map((v) => v.id);
const viewById = (id) => LOG_VIEWS.find((v) => v.id === id) ?? null;

const has = (terms, key, neg = false) => terms.filter((t) => t.key === key && t.neg === neg).flatMap((t) => t.values);
const sameSet = (a, b) => a.length === b.length && a.every((v) => b.includes(v));
const channelSource = (c) => (/^IIS(\/|$)/.test(c) ? 'iis' : c.startsWith('MSSQL/') ? 'mssql' : 'winevtlog');

/** 문장 → 보기. 분류나 소스가 그것 하나일 때만. 문장이 틀렸거나 서로 모순인 조건(결과가 늘 없음)이면 null */
export function viewOf(text) {
  let terms;
  try { terms = parseTerms(text ?? ''); } catch { return null; }
  const category = includedValues(terms, 'category');
  const source = includedValues(terms, 'source');
  if (!category || !source) return null;
  const key = category.length ? 'category' : 'source';
  const picked = category.length ? category : source;
  const view = picked.length === 1 ? viewById(picked[0]) : null;
  if (!view || has(terms, key, true).includes(view.id)) return null;
  return source.length && !source.some((s) => s === view.id || s === 'winevtlog') ? null : view;
}

/** 문장 → 눌린 빠른 조건. 직접 고른 다른 조건(이벤트 ID·수준)이 있으면 null — 어느 것도 눌린 것이 아니다 */
export function quickOf(text) {
  const view = viewOf(text);
  if (!view) return null;
  const terms = parseTerms(text);
  const now = Object.fromEntries(['source', 'event_id', 'level', 'channel'].map((k) => [k, includedValues(terms, k)]));
  if (Object.values(now).includes(null)) return null;
  return view.quick.find(({ set, from }) => sameSet(now.event_id, set.event_id ?? []) && sameSet(now.level, set.level ?? [])
    // 번호·채널로 고르는 조건은 소스까지 적었어도 같은 조건이다 (대시보드에서 넘어온 문장)
    && (sameSet(now.source, set.source ?? []) || ((set.event_id || set.channel) && now.source.every((s) => !from || s === from)))
    // 사이트(IIS/W3SVC1)로 좁힌 것은 PC 처럼 바깥 조건 — 그 안에서 빠른 조건을 고른다
    && (set.channel ? sameSet(now.channel, set.channel) : !now.channel.includes(HTTPERR))) ?? null;
}

/** 문장 → 로그의 종류를 정하는 빠른 조건. 수준·번호로 더 좁혀 눌린 것이 없어도 HTTPERR 는 HTTPERR 다 — 열은 이것으로 정한다 */
export function kindOf(text) {
  const view = viewOf(text);
  if (!view) return null;
  const terms = parseTerms(text);
  const only = (key, want) => want && sameSet(includedValues(terms, key) ?? [], want);
  const channels = has(terms, 'channel');
  if (view.id === 'iis' && channels.length && channels.every((c) => channelSource(c) === 'winevtlog')) return view.quick.find((q) => q.id === 'service');   // 채널 목록에서 System 을 골랐을 때
  return quickOf(text) ?? view.quick.find(({ set }) => only('channel', set.channel) || (!set.level && only('source', set.source))) ?? null;
}

/**
 * 보기와 PC 말고는 조건이 없고 하루 이상을 보는가 — 그래도 로그가 없으면 조건이 아니라 수집을 볼 때다.
 * Windows 이벤트만 보는 것은 뺀다(없는 것이 보통). 한가한 SQL Server 는 몇 시간씩 아무것도 적지 않는다(logsources.py 도 하루를 기다린다)
 */
export function isWholeView(text, since = '24h', until = '') {
  if (until || !/^(24h|[1-9]\d*d)$/.test(since || '24h') || !viewOf(text)) return false;
  const terms = parseTerms(text);
  return terms.every((t) => ['category', 'source', 'host'].includes(t.key)) && !has(terms, 'source').includes('winevtlog');
}

/** 빠른 조건을 누름: 그 보기의 이벤트 ID·수준·소스만 바꾸고 PC·기간·단어는 남긴다. 눌린 것을 다시 누르면 전체로 */
export function toggleQuick(text, id) {
  const view = viewOf(text);
  const next = view?.quick.find((q) => q.id === id);
  if (!next) return text;
  const { set, from } = quickOf(text) === next ? view.quick[0] : next;
  let out = setKey(text, 'category', view.id);
  for (const key of ['source', 'event_id', 'level']) out = setKey(out, key, set[key] ?? '');
  const channels = has(parseTerms(text), 'channel');
  if (set.channel || channels.includes(HTTPERR) || (from && channels.some((c) => channelSource(c) !== from))) out = setKey(out, 'channel', set.channel ?? '');
  return out;
}

/**
 * 보기를 나감: 그 보기에서만 뜻이 있는 조건을 뺀다 — 분류·소스·사이트 채널, 눌린 빠른 조건, 그 로그의 원본 필드(f.iis.*), IIS 의 이벤트 ID(HTTP 상태).
 * 남기면 다음에 고른 로그에서 늘 0건이다. 보기가 아닌 분류·소스·채널은 건드리지 않는다. 틀린 문장이면 예외 (setKey 와 같게)
 */
export function dropView(text) {
  let out = text;
  const set = Object.keys(quickOf(text)?.set ?? {});
  // 수준뿐인 조건(SQL Server '오류')은 남긴다: 어느 로그에서나 같은 뜻이고, 사용자가 수준 칩으로 먼저 골라 둔 것일 수 있다
  if (String(set) !== 'level') for (const key of set) out = setKey(out, key, '');
  const view = viewOf(text);
  if (view) out = dropFields(out, view.id);
  if (view?.id === 'iis') out = dropKey(out, 'event_id');
  for (const key of ['category', 'source', 'channel']) {
    const values = has(parseTerms(out), key);
    if (values.length && values.every((v) => VIEW_IDS.includes(key === 'channel' ? channelSource(v) : v))) out = setKey(out, key, '');
  }
  return out;
}

/** 보기를 고름: 다른 보기·Windows 채널·소스를 대신한다 (함께 두면 맞는 로그가 없다) */
export function chooseView(text, id) {
  let out = dropView(text);
  for (const key of ['channel', 'source']) out = setKey(out, key, '');
  // IIS 의 이벤트 ID 는 HTTP 상태다 — 4625 같은 Windows 번호를 남기면 늘 0건
  // SQL Server 도 Windows 이벤트로 아는 번호(기본 필터의 4625,4740 등)면 뺀다. 직접 적은 오류 번호는 남는다
  const foreign = id === 'iis' ? (n) => n < 100 || n > 599 : (n) => eventDoc(n) && !eventDoc(n).startsWith('SQL Server');
  if (has(parseTerms(out), 'event_id').some(foreign)) out = setKey(out, 'event_id', '');
  return setKey(out, 'category', id);
}

// ------------------------------------------------------------ 표의 열 (주소의 cols=)
export const MAX_COLS = 6;   // 서버(LIST_MAX_COLS)와 같게
export const RAW_COL = /^f\.(?=[^\s,]*[^.\s,])[^\s,]+$/;   // 점만 있는 경로('f..')는 서버가 400 — 화면에서 먼저 막는다
const COLUMN_LABELS = { user: '사용자', ip: 'IP', category: '분류', source: '소스' };
const RAW_LABELS = {
  'f.iis.time_taken': '처리 시간(ms)', 'f.iis.uri_stem': '요청 경로', 'f.iis.method': '메서드', 'f.iis.user_agent': 'User-Agent',
  'f.iis.reason': '사유', 'f.iis.app_pool': '응용 프로그램 풀',
  'f.mssql.severity': '심각도', 'f.mssql.state': '상태', 'f.mssql.process': '프로세스',
};
const own = (o, k) => (o && typeof o === 'object' && !Array.isArray(o) && Object.hasOwn(o, k) ? o[k] : undefined);

export const columnLabel = (c, view = null) => (view && c === 'ip' ? '접속 IP' : own(COLUMN_LABELS, c) ?? own(RAW_LABELS, c) ?? c.replace(/^f\./, ''));
/** 열 고르기 창의 확인란: 공통 넷에, 보기 안이면 그 로그의 자주 보는 값까지 */
export const columnChoices = (view = null) => [...Object.keys(COLUMN_LABELS), ...Object.keys(RAW_LABELS).filter((c) => view && c.startsWith(`f.${view.id}.`))]
  .map((c) => [c, columnLabel(c, view)]);

/** 주소의 cols= → 열. 채널·공급자는 기본 열이 됐다 — 예전 링크의 cols=channel 은 조용히 빠진다(같은 값이 두 번 보이지 않게) */
export function parseCols(text) {
  const ok = (c) => Object.hasOwn(COLUMN_LABELS, c) || RAW_COL.test(c);
  return [...new Set(String(text || '').split(',').map((c) => c.trim()).filter(ok))].slice(0, MAX_COLS);
}

/**
 * 더 볼 열. 사용자가 고르지 않았으면 보기의 기본 열이고 주소에는 적지 않는다(같은 문장의 링크는 같은 열을 보인다).
 * 보기 안에서 고른 열은 그 보기의 것이라 나가면 사라지고, 보통 검색에서 고른 열은 어디서나 앞선다.
 * @param {string|null|undefined} param 처음 주소의 cols=
 */
export function columnState(param, text) {
  const chosen = new Map();   // 보기 이름('' = 보통 검색) → 고른 열
  const keyOf = (t) => viewOf(t)?.id ?? '';
  const picked = (t) => chosen.get(keyOf(t)) ?? chosen.get('') ?? null;
  const state = {
    /** cols: 고른 열. 보기에서 []는 '모두 제거함' — 기본 열이 되살아나지 않는다 */
    choose(t, cols) { const key = keyOf(t); if (key || cols.length) chosen.set(key, cols); else chosen.delete(key); },
    /** 기본 열로 되돌린다 */
    reset(t) { chosen.delete(keyOf(t)); chosen.delete(''); },
    isDefault: (t) => !picked(t),
    list: (t) => picked(t) ?? kindOf(t)?.columns ?? viewOf(t)?.columns ?? [],
    /** 주소에 적을 값. 빈 값은 주소에서 빠지므로 모두 제거한 것은 none 으로 */
    param: (t) => { const cols = picked(t); return !cols ? '' : cols.length ? cols.join(',') : 'none'; },
  };
  if (param != null) state.choose(text, parseCols(param));
  return state;
}

// ------------------------------------------------------------ 상세 패널에 먼저 보일 값
// HTTP.sys 가 적는 사유 (s-reason). normalizers/iis.py HTTPERR_REASONS 와 같게 (시험이 견준다). 없는 사유는 원문만 보인다
export const HTTPERR_REASONS = {
  AppOffline: '응용 프로그램 풀이 중지됨', AppPoolTimer: '작업자 프로세스가 응답하지 못함', AppShutdown: '응용 프로그램이 종료됨',
  Disabled: '응용 프로그램이 중지됨', QueueFull: '요청 대기열이 가득 참', ConnLimit: '사이트의 연결 수 제한 초과',
  Connection_Abandoned_By_AppPool: '처리 중에 작업자 프로세스가 끝남', Connection_Abandoned_By_ReqQueue: '처리 중에 작업자 프로세스가 끝남',
  Connections_Refused: '서버 메모리 부족으로 연결을 거부함', Internal: '서버 내부 오류', 'N/A': '서버 내부 오류',
  Timer_AppPool: '대기열에서 시간 초과', Timer_ReqQueue: '대기열에서 시간 초과', Connection_Dropped_List_Full: '끊긴 연결 목록이 가득 참',
  BadRequest: '잘못된 요청', Hostname: 'Host 헤더가 잘못됨', Header: '요청 헤더가 잘못됨', URL: '주소가 잘못됨', URL_Length: '주소가 너무 긺',
  FieldLength: '헤더가 너무 긺', RequestLength: '요청이 너무 긺', EntityTooLarge: '본문이 너무 큼', LengthRequired: '본문 길이가 없음',
  Verb: '메서드가 잘못됨', Forbidden: '금지된 요청', Number: '숫자 값이 잘못됨', Precondition: '필수 조건이 없음', 'Invalid_CR/LF': '줄바꿈 문자가 잘못됨',
  'N/I': '지원하지 않는 전송 방식', 'Version_N/S': '지원하지 않는 HTTP 버전',
  Timer_ConnectionIdle: '유휴 연결 시간 초과', Timer_Connection: '연결 시간 초과', Timer_HeaderWait: '요청 헤더 대기 시간 초과',
  Timer_EntityBody: '요청 본문 대기 시간 초과', Timer_MinBytesPerSecond: '클라이언트의 수신 속도가 너무 느림', Timer_SslRenegotiation: 'TLS 재협상 시간 초과',
  Client_Reset: '클라이언트가 연결을 끊음', Connection_Dropped: '응답 전에 연결이 끊김',
};
/** 코드로만 적힌 원본 값의 뜻 — 목록의 열과 대시보드 순위에 쓴다. 뜻을 모르면 ''. path 는 앞의 'f.' 이 없어도 된다(대시보드 field) */
export const valueNote = (path, value) => (/^(f\.)?iis\.reason$/.test(path) ? own(HTTPERR_REASONS, String(value)) ?? '' : '');
const severityNote = (n) => (!Number.isFinite(n) ? '' : n >= 20 ? '치명적 오류' : n >= 17 ? '서버 자원 오류' : n >= 11 ? '사용자가 해결할 수 있는 오류' : '정보');
const number = new Intl.NumberFormat('ko-KR');

/**
 * IIS·ERRORLOG 의 해석한 값(raw.iis·raw.mssql)을 사람이 읽는 줄로. 해석하지 못한 로그와 다른 소스는 null.
 * 값은 로그에서 온 글 그대로다 — 이스케이프와 visible() 은 그리는 쪽(drawer.js)이 한다.
 * @returns {{rows: {label, value, note?, text?, filter, entity?, wrap?: boolean}[], hide: string[]}|null} hide = 아래 공통 줄에서 뺄 것(같은 값)
 */
export function parsedValues(ev) {
  const parsed = LOG_VIEWS.some((v) => v.id === ev.source) ? own(ev.raw, ev.source) : null;
  if (!parsed) return null;
  const get = (k) => { const v = own(parsed, k); return v == null || typeof v === 'object' ? '' : String(v); };
  const field = (label, k, more = {}) => ({ label, value: get(k), filter: { [`f.${ev.source}.${k}`]: get(k) }, ...more });
  const user = { label: '사용자', value: ev.username ?? '', filter: { user: ev.username } };
  const ip = { label: '접속 IP', value: ev.src_ip ?? '', filter: { ip: ev.src_ip }, entity: ['ip', ev.src_ip] };
  const { rows, hide } = ev.source === 'iis' ? iisRows(ev, get, field, user, ip) : mssqlRows(ev, get, field, user, ip);
  const filled = rows.filter((r) => r.value !== '');
  return filled.length ? { rows: filled, hide } : null;
}

function iisRows(ev, get, field, user, ip) {
  const [path, query, ms] = [get('uri_stem'), get('uri_query'), Number(get('time_taken') || NaN)];
  const site = /^IIS\/W3SVC/.test(ev.channel ?? '');
  return {
    hide: ['event_id', 'user', 'ip', ...(site ? ['channel'] : [])],
    rows: [
      // 검색은 경로로 — 쿼리까지 같은 요청은 거의 없다
      { label: '요청', value: [get('method'), path + (query && `?${query}`)].filter(Boolean).join(' '), wrap: true,
        ...(path ? { text: path, filter: { 'f.iis.uri_stem': path } } : { filter: { 'f.iis.method': get('method') } }) },
      { label: 'HTTP 상태', value: String(ev.event_id ?? ''), note: HTTP_STATUS[ev.event_id] ?? '', filter: { event_id: ev.event_id } },
      field('하위 상태', 'substatus', get('substatus') === '0' ? { value: '' } : {}),
      field('Windows 오류', 'win32_status', get('win32_status') === '0' ? { value: '' } : {}),
      field('사유', 'reason', { note: valueNote('iis.reason', get('reason')) }),
      field('응용 프로그램 풀', 'app_pool'),
      ip,
      user,
      field('처리 시간', 'time_taken', ms >= 0 ? { value: `${number.format(ms)} ms`, text: get('time_taken'), note: ms >= 1000 ? `${number.format(Math.round(ms / 100) / 10)}초` : '' } : {}),
      field('서버', 'server_ip', { value: get('server_ip') && [get('server_ip'), get('port')].filter(Boolean).join(':'), text: get('server_ip') }),
      site ? { label: '사이트', value: ev.channel.slice(4), text: ev.channel, filter: { channel: ev.channel } } : field('사이트 번호', 'site_id'),
      field('사이트 주소', 'host_header'),
      // IIS 는 띄어쓰기를 + 로 적는다
      field('User-Agent', 'user_agent', { value: get('user_agent').replaceAll('+', ' '), text: get('user_agent'), wrap: true }),
    ],
  };
}

function mssqlRows(ev, get, field, user, ip) {
  const error = get('error');
  return {
    hide: ['user', 'ip', 'provider', ...(error ? ['event_id'] : [])],
    rows: [
      field('오류 번호', 'error', { note: eventDoc(Number(error), 'mssql').replace(/^SQL Server /, ''), ...(ev.event_id != null ? { filter: { event_id: ev.event_id } } : {}) }),
      field('심각도', 'severity', { note: severityNote(Number(get('severity') || NaN)) }),
      field('상태', 'state'),
      field('프로세스', 'process'),
      user,
      ev.src_ip ? ip : field('접속 IP', 'client'),   // '<local machine>' 처럼 주소가 아닌 것
    ],
  };
}
