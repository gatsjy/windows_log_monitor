// 대시보드 폼 편집 (B-07 3단계): 위젯 폼 값 ↔ JSON, 저장 전 검사. import 는 querylang·dashvars 뿐, DOM 없음 (node 로 시험).
// 파일 형식은 바꾸지 않는다 — 폼이 모르는 키(icon_level 같은 것, 옛 조건 키 host·f.경로)는 그대로 두고, 폼 칸이 비면 그 키만 지운다.
// 그래서 손으로 쓴 JSON 을 폼으로 열었다 그대로 저장하면 같은 JSON 이다(dashform.test.mjs 가 기본 대시보드 전부로 확인).
// 검사 규칙은 서버 routers/dashboards._validate 와 같게 — 두 쪽이 케이스 표 server/tests/dashboard_cases.json 을 같이 읽는다.
import { MAX_VARS, VAR_KEYS } from './dashvars.js';
import { LIMITS, QueryError, formatValue, parseTerms } from './querylang.js';

export const WIDGET_TYPES = ['stat', 'timeseries', 'top', 'events', 'hosts', 'text', 'alerts'];
export const TYPE_LABELS = {
  stat: '숫자 카드', timeseries: '시간대별 막대', top: '상위 값', events: '최근 로그 표', hosts: 'PC 현황', text: '안내문', alerts: '최근 알림',
};
export const DEFAULT_W = { stat: 3, timeseries: 12, top: 4, events: 12, hosts: 12, text: 6, alerts: 6 };
// 종류마다 폼이 다루는 옵션. 종류를 바꾸면 다른 종류의 옵션은 지운다(남으면 뜻 없는 키가 파일에 쌓인다)
export const TYPE_OPTIONS = {
  stat: ['metric', 'up_is_good', 'color'],
  timeseries: ['group', 'buckets', 'height'],
  top: ['field', 'limit', 'color'],
  events: ['limit'],
  hosts: [],
  text: ['text'],
  alerts: ['limit'],
};
const ALL_OPTIONS = [...new Set(Object.values(TYPE_OPTIONS).flat())];
// 조건을 쓰는 위젯 — 나머지는 조건·기간 칸을 보이지 않는다 (dashboard.js takesQuery 와 같은 판단)
export const takesQuery = (w) => ['timeseries', 'top', 'events'].includes(w.type) || (w.type === 'stat' && (w.metric || 'count') === 'count');

export const METRICS = [['count', '건수'], ['agents', 'PC 수 (온라인/전체)'], ['rate', '분당 수집 건수']];
export const GROUPS = [['level', '수준'], ['channel', '채널'], ['host', 'PC'], ['source', '소스'], ['event_id', '이벤트 ID']];
export const TOP_FIELDS = [['host', 'PC'], ['user', '사용자'], ['account', '계정(표기 통일)'], ['ip', 'IP'], ['event_id', '이벤트 ID'],
  ['channel', '채널'], ['provider', '공급자'], ['category', '분류'], ['source', '소스'], ['level', '수준']];
export const COLORS = [['var(--critical)', '심각·오류(빨강)'], ['var(--warning)', '경고(주황)'], ['var(--accent)', '강조(남보라)']];   // var(--serious)는 심각과 같은 색 — 저장된 것만 그대로

// ---- 서버와 같은 규칙 (routers/dashboards.py — NUMBER_RANGES·REFRESH_MAX·RELATIVE_RE·UNIT_SEC·RELATIVE_MAX_SEC·COLOR_RE·MAX_TITLE)
export const NUMBER_RANGES = { w: [1, 12], limit: [1, 1000], buckets: [4, 400], height: [60, 2000] };
export const REFRESH_MAX = 86_400;
// 상대 기간: 검색(filters.parse_duration)과 화면(livefilter.sinceDate)이 둘 다 읽는 꼴 — 단위 s·m·h·d·w, 0 보다 크고 9999일 이하.
// JS 의 $ 는 (m 플래그가 없으면) 글 끝에서만 맞는다 — 서버는 같은 뜻으로 fullmatch
const RELATIVE_RE = /^([0-9]{1,8}) *([smhdw])$/;
const UNIT_SEC = { s: 1, m: 60, h: 3_600, d: 86_400, w: 604_800 };
export const RELATIVE_MAX_SEC = 9_999 * 86_400;
export function isRelative(value) {
  const m = typeof value === 'string' ? RELATIVE_RE.exec(value) : null;
  if (!m) return false;
  const sec = Number(m[1]) * UNIT_SEC[m[2]];
  return sec > 0 && sec <= RELATIVE_MAX_SEC;
}
// 색은 화면의 SVG 속성·CSS 에 들어가는 값이라 CSS 변수나 #16진수만 (서버는 fullmatch)
const COLOR_RE = /^(?:var\(--[A-Za-z0-9_-]+\)|#(?:[0-9A-Fa-f]{3,4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8}))$/;
export const MAX_TITLE = 200;
const VAR_NAME_RE = /^[a-z][a-z0-9_]{0,31}$/;
const isInt = (v) => Number.isInteger(v);
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** 저장할 수 없는 글자(NUL·짝 없는 서로게이트) — 서버 _check_text 와 같은 경로 이름으로 */
function checkText(value, where, out) {
  if (typeof value === 'string') {
    if (value.includes('\u0000')) out.push({ path: where, message: 'NUL 문자가 있습니다. 삭제하세요.' });
    else if (!isWellFormed(value)) out.push({ path: where, message: '저장할 수 없는 글자가 있습니다. 삭제하세요.' });
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => checkText(v, `${where}[${i}]`, out));
  } else if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      checkText(k, where, out);
      checkText(v, `${where}.${k}`, out);
    }
  }
}
const isWellFormed = (s) => (typeof s.isWellFormed === 'function' ? s.isWellFormed() : !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s));

function checkVariables(raw, out) {
  if (raw == null) return;
  if (!Array.isArray(raw) || raw.length > MAX_VARS) {
    out.push({ path: 'variables', message: `최대 ${MAX_VARS}개의 배열이어야 합니다.` });
    return;
  }
  const names = new Set();
  raw.forEach((v, i) => {
    const where = `variables[${i}]`;
    if (!isObject(v) || typeof v.name !== 'string' || !VAR_NAME_RE.test(v.name)) {
      out.push({ path: `${where}.name`, message: '영문 소문자로 시작해야 하며 영문 소문자, 숫자, _ 를 32자까지 쓸 수 있습니다.' });
      return;
    }
    if (names.has(v.name)) out.push({ path: `${where}.name`, message: `이름이 겹칩니다: ${v.name}` });
    names.add(v.name);
    const key = v.key;
    if (typeof key !== 'string' || !(VAR_KEYS.includes(key) || (key.startsWith('f.') && key.slice(2).split('.').some(Boolean)))) {
      out.push({ path: `${where}.key`, message: `${VAR_KEYS.join(', ')}, f.<원본 경로> 중 하나여야 합니다.` });
      return;
    }
    for (const opt of ['label', 'default']) {
      if (opt in v && typeof v[opt] !== 'string') out.push({ path: `${where}.${opt}`, message: '문자열이어야 합니다.' });
    }
    const dflt = typeof v.default === 'string' ? v.default.trim() : '';
    if (dflt) {
      try {
        parseTerms(`${key}:${formatValue(dflt)}`);
      } catch (err) {
        if (!(err instanceof QueryError)) throw err;
        out.push({ path: `${where}.default`, message: err.display ?? err.message });
      }
    }
  });
}

/** f.<경로> 옛 조건 키 수 — 서버 filters.field_filters 와 같이 빈 단계만 있는 키는 세지 않는다 */
const legacyFieldCount = (query) => Object.keys(query).filter((k) => k.startsWith('f.') && k.slice(2).split('.').some(Boolean)).length;

/**
 * 저장 전 검사. @returns {{path: string, message: string}[]} — 비면 저장 가능. 서버는 처음 걸린 것 하나만 422 로 돌려주지만
 * 화면은 모두 보여 준다(칸마다 표시). 처음 것의 path 는 서버 오류의 앞부분과 같다(케이스 표).
 */
export function validateDashboard(doc) {
  const out = [];
  if (!isObject(doc)) return [{ path: '', message: '대시보드는 JSON 객체여야 합니다.' }];
  checkText(doc, '대시보드', out);
  checkVariables(doc.variables, out);
  if ('time_range' in doc && !isRelative(doc.time_range)) {
    out.push({ path: 'time_range', message: '9999일 이내의 상대 기간이어야 합니다. 예: 24h, 7d, 2w' });
  }
  if ('refresh_sec' in doc && !(isInt(doc.refresh_sec) && doc.refresh_sec >= 0 && doc.refresh_sec <= REFRESH_MAX)) {
    out.push({ path: 'refresh_sec', message: `0~${REFRESH_MAX} 정수여야 합니다. 0은 자동 동기화를 끕니다.` });
  }
  if (!Array.isArray(doc.widgets)) {
    out.push({ path: 'widgets', message: '배열이어야 합니다.' });
    return out;
  }
  doc.widgets.forEach((w, i) => {
    const where = `widgets[${i}]`;
    if (!isObject(w) || !WIDGET_TYPES.includes(w.type)) {
      out.push({ path: `${where}.type`, message: `${WIDGET_TYPES.join(', ')} 중 하나여야 합니다.` });
      return;
    }
    if ('query' in w && !isObject(w.query)) {
      out.push({ path: `${where}.query`, message: '객체여야 합니다.' });
      return;
    }
    // 길이는 서버(Python len = 코드 포인트)와 같게 — JS length(UTF-16)로 재면 이모지 제목이 화면에서만 막힌다
    if ('title' in w && !(typeof w.title === 'string' && Array.from(w.title).length <= MAX_TITLE)) {
      out.push({ path: `${where}.title`, message: `${MAX_TITLE}자 이내 문자열이어야 합니다.` });
    }
    for (const [key, [low, high]] of Object.entries(NUMBER_RANGES)) {
      if (key in w && !(isInt(w[key]) && w[key] >= low && w[key] <= high)) out.push({ path: `${where}.${key}`, message: `${low}~${high} 정수여야 합니다.` });
    }
    if ('since' in w && !isRelative(w.since)) {
      out.push({ path: `${where}.since`, message: '9999일 이내의 상대 기간이어야 합니다. 예: 7d, 2w' });
    }
    if ('color' in w && !(typeof w.color === 'string' && COLOR_RE.test(w.color))) {
      out.push({ path: `${where}.color`, message: 'var(--이름) 또는 #16진수여야 합니다. 예: var(--critical), #d64545' });
    }
    const text = w.query?.query;
    if (text !== undefined && text !== null) {
      if (typeof text !== 'string') {
        out.push({ path: `${where}.query.query`, message: '문자열이어야 합니다.' });
      } else {
        try {
          parseTerms(text, { fieldBudget: LIMITS.max_fields - legacyFieldCount(w.query) });
        } catch (err) {
          if (!(err instanceof QueryError)) throw err;
          out.push({ path: `${where}.query.query`, message: err.display ?? err.message });
        }
      }
    }
  });
  return out;
}

// ---------------------------------------------------------------- 폼 값 ↔ 위젯

/** 위젯 → 폼 값 (모두 문자열, 입력 칸에 그대로). legacy = 문장이 아닌 옛 조건 키 (폼에서는 보기·빼기만) */
export function widgetToForm(w) {
  const { query: text = '', ...legacy } = isObject(w.query) ? w.query : {};
  const str = (v) => (v === undefined || v === null ? '' : String(v));
  return {
    type: w.type, title: str(w.title), w: str(w.w), since: str(w.since), query: str(text), legacy,
    metric: str(w.metric), up_is_good: w.up_is_good === true ? 'true' : w.up_is_good === false ? 'false' : '', color: str(w.color),
    group: str(w.group), buckets: str(w.buckets), height: str(w.height), field: str(w.field), limit: str(w.limit), text: str(w.text),
  };
}

// 숫자 칸: 숫자로 읽히면 숫자, 아니면 글자 그대로 — 말없이 버리지 않고 검사가 '정수여야' 로 보여 주게
const NUMERIC = new Set(['w', 'limit', 'buckets', 'height']);
const toValue = (key, value) => {
  const v = String(value).trim();
  if (NUMERIC.has(key) && /^-?\d+$/.test(v)) return Number(v);
  if (key === 'up_is_good') return v === 'true';
  return key === 'text' ? String(value) : v;   // 안내문은 앞뒤 빈 줄도 그대로
};

/**
 * 폼 값 → 위젯. original 의 키 순서·모르는 키는 그대로 두고, 폼 칸이 비면 그 키를 지운다.
 * 종류를 바꾸면 그 종류에 없는 옵션을 지운다.
 */
export function formToWidget(original, form) {
  const out = { ...(original || {}), type: form.type };   // 있던 위젯은 키 순서 그대로(파일 차이가 작게), 새 위젯은 type 이 맨 앞
  const set = (key, value) => {
    if (value === undefined || String(value).trim() === '') delete out[key];
    else out[key] = toValue(key, value);
  };
  set('title', form.title);
  set('w', form.w);
  const options = TYPE_OPTIONS[form.type] || [];
  for (const key of ALL_OPTIONS) {
    if (options.includes(key)) set(key, form[key]);
    else delete out[key];
  }
  // 조건·기간: 조건을 쓰지 않는 위젯도 손으로 쓴 값은 지우지 않는다 (폼은 칸을 숨길 뿐 — 지우면 '같은 JSON' 이 깨진다)
  set('since', form.since);
  // 옛 조건 키는 폼에서 빼기만 한다(legacy 에서 빠진 키를 지움) — 남은 키는 원래 자리·값 그대로
  const legacy = form.legacy || {};
  const query = Object.fromEntries(Object.entries(isObject(original?.query) ? original.query : {})
    .filter(([k]) => k === 'query' || Object.hasOwn(legacy, k)));
  for (const [k, v] of Object.entries(legacy)) if (!Object.hasOwn(query, k)) query[k] = v;
  const text = String(form.query ?? '').replace(/\r\n?|\n/g, ' ').trim();
  if (text) query.query = text; else delete query.query;
  if (Object.keys(query).length) out.query = query; else delete out.query;
  return out;
}

/** 새 위젯 (종류마다 쓸 만한 기본값) */
export function newWidget(type) {
  const base = { type, title: TYPE_LABELS[type] ?? type, w: DEFAULT_W[type] ?? 12 };
  if (type === 'stat') base.metric = 'count';
  if (type === 'timeseries') base.group = 'level';
  if (type === 'top') Object.assign(base, { field: 'host', limit: 8 });
  if (type === 'events') base.limit = 20;
  if (type === 'alerts') base.limit = 10;
  if (type === 'text') base.text = '안내문을 입력하세요.';
  return base;
}

/** 새 대시보드 틀 */
export const newDashboard = (title) => ({ title, time_range: '24h', refresh_sec: 60, widgets: [newWidget('timeseries')] });

/** 순서 바꾸기 (끌어 옮기기·↑↓) — 새 배열 */
export function moveItem(list, from, to) {
  const out = [...list];
  if (from < 0 || from >= out.length) return out;
  const [item] = out.splice(from, 1);
  out.splice(Math.max(0, Math.min(to, out.length)), 0, item);
  return out;
}

/** 대시보드 이름(파일 이름) — 서버 _NAME_RE 와 같게 */
export const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
