// 검색 문장 입력 칸 (B-01, ADR-033) — 이벤트 검색·실시간 화면의 필터 막대와 알림 규칙 편집기가 쓴다.
// 입력 중에는 네트워크 없이 그 자리에서 해석해 우리말 한 줄 또는 틀린 곳(⚠ n번째 글자 …)을 보여 주고,
// Enter·포커스를 잃을 때 확정(onCommit)한다. 틀린 문장은 확정하지 않는다 (이전 결과 유지).
// 해석 규칙은 querylang.js(서버 querylang.py 와 같은 알고리즘), 여기는 화면만.
// 구문 색: 글자가 투명한 입력 칸 바로 아래에 같은 글꼴의 색칠한 층을 겹친다 — 입력·선택·한글 조합·되돌리기는 브라우저의 입력 칸이 그대로 맡는다.
import { icon } from './icons.js';
import { CATEGORY_LABELS, LEVELS } from './levels.js';
import { KEYS, LEVEL_NAMES, QueryError, accountKey, cpToUtf16, formatValue, parseTerms, tokenAt } from './querylang.js';
import { html } from './util.js';

export const KEY_LABELS = {
  host: 'PC', channel: '채널', provider: '공급자', source: '소스', category: '분류', user: '사용자', account: '계정', ip: '출발지 IP',
  level: '수준', event_id: '이벤트 ID', msg: '메시지', f: '원본 필드',
};

const EXAMPLES = [
  ['event_id:4625 -user:svc_backup', '로그온 실패 중 백업 계정 제외'],
  ['account:kim', 'HOSP\\kim, kim@hosp.local, KIM을 같은 계정으로 검색'],
  ['host:WEB-01,WEB-02 level:오류,심각', 'PC 2대의 오류·심각'],
  ['"잘못된 암호" -ip:10.0.0.5', '구문 포함, IP 제외'],
  ['msg:timeout,refused', '둘 중 하나 포함'],
  ['f.EventData.LogonType:10', '원본 필드 값'],
];

const quote = (v) => `"${v}"`;

/** term 하나 → 우리말 */
function describeTerm(t) {
  const label = t.key === 'f' ? `원본 ${t.path.join('.')}` : KEY_LABELS[t.key];
  if (t.key === 'msg') {
    const words = t.values.map(quote).join(' 또는 ');
    return t.neg ? `메시지에 ${words} 없음` : `메시지에 ${words} 포함`;
  }
  const show = (v) => (t.key === 'level' ? LEVEL_NAMES[v] : t.key === 'category' ? (CATEGORY_LABELS[v] ?? v) : String(v));
  const values = t.values.map(show).join(' 또는 ');
  return t.neg ? `${label} ${values} 제외` : `${label} ${values}`;
}

/** 문장(term 목록) → '이벤트 ID 4625 · 사용자 svc_backup 제외 · …' */
export function describe(terms) {
  return terms.length ? terms.map(describeTerm).join(' · ') : '조건 없음';
}

/** 겹치지 않는 포함 조건(host:A host:B)이 있으면 그 키 */
export function contradiction(terms) {
  const seen = new Map();
  for (const t of terms) {
    if (t.neg || t.key === 'msg' || t.key === 'f') continue;
    const prev = seen.get(t.key);
    const values = t.key === 'account' ? t.values.map(accountKey) : t.values;   // account:KIM account:kim 은 겹친다
    const next = prev ? prev.filter((v) => values.includes(v)) : [...values];
    if (!next.length) return t.key;
    seen.set(t.key, next);
  }
  // 넣은 값을 모두 뺀 문장(host:A -host:A) — 상세 패널의 − 한 번으로 만들어진다
  for (const t of terms) {
    if (!t.neg || !seen.has(t.key)) continue;
    const out = t.key === 'account' ? t.values.map(accountKey) : t.values;
    if (seen.get(t.key).every((v) => out.includes(v))) return t.key;
  }
  return null;
}

/** 막지는 않는 안내 (느릴 수 있는 문장 등). [{text, fix?: {label, apply(text) → text}}] */
export function lint(terms, { since } = {}) {
  const out = [];
  const conflict = contradiction(terms);
  if (conflict) out.push({ text: `${KEY_LABELS[conflict]} 조건이 서로 겹치지 않아 결과가 없습니다.` });
  const msgs = terms.filter((t) => t.key === 'msg' && !t.neg);
  const indexed = terms.some((t) => !t.neg && t.key !== 'msg' && t.key !== 'f');
  if (msgs.length && !indexed && !msgs.some((t) => t.values.every((v) => Array.from(v).length >= 3))) {
    out.push({ text: '2글자 이하 단어는 검색이 느립니다. "다시 부팅"처럼 따옴표로 묶으세요.', fix: mergeShortWords(terms) });
  }
  if (terms.length && terms.every((t) => t.neg) && ['7d', '30d', '90d'].includes(since)) {
    out.push({ text: '제외 조건만 있으면 검색이 느립니다. PC나 이벤트 ID 조건을 추가하세요.' });
  }
  return out;
}

// 이웃한 맨 단어(값 하나짜리 메시지 포함 조건)를 구절 하나로 — 뜻이 바뀐다(붙어 있는 문구만 찾음)
function mergeShortWords(terms) {
  const runs = [];
  let run = [];
  for (const t of terms) {
    if (t.key === 'msg' && !t.neg && t.values.length === 1) run.push(t);
    else { if (run.length > 1) runs.push(run); run = []; }
  }
  if (run.length > 1) runs.push(run);
  if (!runs.length) return null;
  const target = runs[0];
  return {
    label: '하나의 구문으로 묶기',
    apply(text) {
      const cps = Array.from(text);
      const [start] = target[0].span;
      const end = target[target.length - 1].span[1];
      return cps.slice(0, start).join('') + formatValue(target.map((t) => t.values[0]).join(' '), 'word') + cps.slice(end).join('');
    },
  };
}

// 오류 위치가 든 토큰(따옴표 안의 띄어쓰기는 토큰 안으로 본다) 범위 [ts, te)
function tokenSpan(cps, at) {
  const isWs = (c) => /\s/.test(c);
  // 처음부터 읽어 오며 따옴표 안·밖을 따진다 — 토큰 경계는 따옴표 밖의 띄어쓰기
  let ts = 0;
  let inQuote = false;
  for (let i = 0; i < Math.min(at, cps.length); i += 1) {
    if (QUOTE_CHARS.includes(cps[i])) inQuote = !inQuote;
    else if (!inQuote && isWs(cps[i])) ts = i + 1;
  }
  let te = Math.max(at, ts);
  for (; te < cps.length; te += 1) {
    if (QUOTE_CHARS.includes(cps[te])) inQuote = !inQuote;
    else if (!inQuote && isWs(cps[te])) break;
  }
  return [ts, te];
}
const QUOTE_CHARS = ['"', '“', '”'];

const ENUM_KEYS = new Set(['level', 'category']);   // 정해진 값만 받는 키

/**
 * 문장을 칠할 조각으로 [{cls, text}]. 조건의 경계·키는 파서(parseTerms 의 span)가 정하고, 여기서는 그 안의 부호·쉼표·따옴표만 나눈다.
 * 틀린 문장은 틀린 토큰의 앞과 뒤를 따로 읽는다 — 한 글자 잘못 쳤다고 문장 전체의 색이 사라지지 않게.
 * cls: neg(제외) · key · op · num · enum · str · phrase(따옴표) · bad(틀린 곳) · ''(그 밖)
 */
export function highlight(text, { fieldBudget } = {}) {
  const cps = Array.from(text);
  const out = [];
  const push = (cls, a, b) => { if (b > a) out.push({ cls, text: cps.slice(a, b).join('') }); };
  const paintTerm = (t, a, b) => {
    let i = a;
    if (t.neg) { push('neg', i, i + 1); i += 1; }
    const keyed = t.key !== 'msg' || cps.slice(i, i + 4).join('').toLowerCase() === 'msg:';
    if (keyed) {
      const colon = cps.indexOf(':', i);
      push(t.neg ? 'neg' : 'key', i, colon);
      push('op', colon, colon + 1);
      i = colon + 1;
    }
    const kind = t.key === 'event_id' || t.key === 'ip' ? 'num' : ENUM_KEYS.has(t.key) ? 'enum' : keyed ? 'str' : '';
    const value = (x, y) => push(QUOTE_CHARS.includes(cps[x]) ? 'phrase' : kind, x, y);
    let from = i;
    let inQuote = false;
    for (let k = i; k < b; k += 1) {
      if (QUOTE_CHARS.includes(cps[k])) inQuote = !inQuote;
      else if (keyed && !inQuote && cps[k] === ',') { value(from, k); push('op', k, k + 1); from = k + 1; }
    }
    value(from, b);
  };
  const read = (from, to, depth) => {
    if (from >= to) return;
    const part = cps.slice(from, to);
    let terms;
    try { terms = parseTerms(part.join(''), fieldBudget === undefined ? {} : { fieldBudget }); } catch (err) {
      if (!(err instanceof QueryError)) throw err;
      if (depth > 3) { push('', from, to); return; }
      const [ts, te] = tokenSpan(part, err.start);
      const end = Math.min(part.length, Math.max(err.end, err.start + 1));
      const stop = Math.max(te, end);
      read(from, from + ts, depth + 1);
      push('', from + ts, from + err.start);
      push('bad', from + err.start, from + end);
      push('', from + end, from + stop);
      read(from + stop, to, depth + 1);
      return;
    }
    let at = from;
    for (const t of terms) {
      push('', at, from + t.span[0]);
      paintTerm(t, from + t.span[0], from + t.span[1]);
      at = from + t.span[1];
    }
    push('', at, to);
  };
  read(0, cps.length, 0);
  return out;
}

// 오류마다 빠른 고침 단추. 고친 문장이 다시 틀리면(같은 자리 또는 그 앞에서) 내놓지 않는다
export function quickFixes(err) {
  const fixes = [];
  const cps = Array.from(err.text);
  const splice = (start, end, insert) => cps.slice(0, start).join('') + insert + cps.slice(end).join('');
  const [ts, te] = tokenSpan(cps, err.start);
  const neg = cps[ts] === '-' && ts + 1 < te;
  const from = neg ? ts + 1 : ts;
  const token = cps.slice(from, te).join('');
  const suggest = err.params?.suggest;
  if (suggest && suggest !== 'f.경로' && ['unknown_key', 'bad_category'].includes(err.code)) {
    fixes.push({ label: `'${suggest}'(으)로 변경`, apply: () => splice(err.start, err.end, suggest) });
  }
  if (err.code === 'single_quote') {
    // 이 자리에서 시작하는 '…' 한 쌍만 큰따옴표 구절로 (안의 따옴표는 두 번 쓰기)
    const close = cps.indexOf("'", err.start + 1);
    if (close > err.start) {
      const inner = cps.slice(err.start + 1, close).join('');
      const quoted = `"${Array.from(inner).map((c) => (QUOTE_CHARS.includes(c) ? c + c : c)).join('')}"`;
      fixes.push({ label: '큰따옴표로 변경', apply: () => splice(err.start, close + 1, quoted) });
    }
  }
  if (['unknown_key', 'missing_key', 'wildcard', 'paren', 'reserved_word', 'single_quote', 'operator', 'time_key'].includes(err.code) && token) {
    const phrase = formatValue(token, 'word');
    fixes.push({ label: '따옴표로 묶기', apply: () => splice(from, te, phrase.startsWith('"') ? phrase : `"${phrase}"`) });
  }
  if (err.code === 'pipe' && token.includes('|')) {
    const colon = token.indexOf(':');
    const key = colon > 0 ? token.slice(0, colon).toLowerCase() : '';
    if (key && (KEYS.includes(key) || key.startsWith('f.'))) {
      // host:A|B → host:A,B (그 키 안의 '또는')
      fixes.push({ label: `${token.replaceAll('|', ',')}(으)로 변경`, apply: () => splice(from, te, token.replaceAll('|', ',')) });
    } else {
      const parts = token.split('|').filter(Boolean);
      if (parts.length > 1) fixes.push({ label: `msg:${parts.join(',')}(으)로 변경`, apply: () => splice(from, te, `msg:${parts.map((p) => formatValue(p)).join(',')}`) });
    }
  }
  if (err.code === 'space_after_colon') fixes.push({ label: '띄어쓰기 삭제', apply: () => splice(err.start + 1, err.end, '') });
  return fixes.filter((f) => {
    try { parseTerms(f.apply()); return true; } catch (next) { return next instanceof QueryError && next.start > err.start; }
  });
}

// 틀린 곳은 입력 칸 안에 칠한다. 색을 못 쓰는 고대비 모드에서만 이 줄이 보인다 (logs.css)
function marked(text, start, end) {
  const cps = Array.from(text);
  const before = cps.slice(0, start).join('');
  const bad = cps.slice(start, end).join('');
  const after = cps.slice(end).join('');
  return html`<code class="qb-src">${before}<mark class="qb-mark">${bad || '▏'}</mark>${after}</code>`;
}

function helpCard(keys) {
  return html`<div class="qb-help-body">
    <dl class="qb-syntax"><dt><code>A B</code></dt><dd>모두 포함</dd><dt><code>host:A,B</code></dt><dd>둘 중 하나</dd><dt><code>-user:svc</code></dt><dd>제외</dd>
      <dt><code>"잘못된 암호"</code></dt><dd>구문</dd><dt><code>"Error:"</code></dt><dd>콜론이 포함된 단어</dd><dt><code>"a""b"</code></dt><dd>구문 안의 따옴표</dd></dl>
    <h4>조건</h4>
    <div class="qb-keys">${Object.entries(KEY_LABELS).map(([k, l]) => html`<button type="button" data-insert="${k === 'f' ? 'f.' : `${k}:`}"><code>${k === 'f' ? 'f.경로' : k}</code><span class="muted">${l}</span></button>`)}</div>
    <h4>예시</h4>
    <div class="qb-examples">${EXAMPLES.map(([q, d]) => html`<button type="button" data-example="${q}"><code>${q}</code><span class="muted">${d}</span></button>`)}</div>
    <ul class="muted">
      <li>제외 조건은 해당 값이 없는 로그를 제외하지 않습니다.</li>
      <li>PC·사용자·IP는 대소문자를 구분하고, 메시지는 구분하지 않습니다.</li>
      <li>와일드카드(*)와 괄호는 지원하지 않습니다.</li>
      ${keys ? html`<li class="qb-shortcuts">목록 이동 <kbd>↑</kbd> <kbd>↓</kbd> <span>상세 열기</span> <kbd>Enter</kbd> <span>닫기</span> <kbd>Esc</kbd></li>` : ''}
    </ul>
  </div>`;
}

/**
 * @param {HTMLElement} el
 * @param {{value?: string, onCommit: (text: string) => void, onAnalyze?: (terms|null) => void, since?: () => string,
 *          suggestions?: () => Record<string, string[]>, fieldBudget?: () => number, placeholder?: string, label?: string,
 *          slashShortcut?: boolean, staleNote?: boolean, plain?: boolean,
 *          fetchValues?: (key: string, prefix: string) => Promise<string[]>}} opt   staleNote: 틀린 동안 '이전 결과' 안내 (검색 화면만) · plain: 우리말 풀이 없이 오류·안내만
 *   fetchValues: 서버의 실제 값 자동완성 (B-65, /api/suggest) — 입력을 멈춘 뒤 한 번, 같은 (키, 앞 글자)는 다시 묻지 않음
 */
const REMOTE_KEYS = new Set(['host', 'user', 'account', 'ip', 'channel', 'provider', 'source']);
// 입력 칸(<input>)은 줄바꿈을 말없이 지운다 → 미리 띄어쓰기로 (문장에서 줄바꿈은 띄어쓰기와 같은 뜻)
const oneLine = (text) => String(text ?? '').replace(/\r\n?|\n/g, ' ');

export function queryBox(el, opt) {
  let committed = oneLine(opt.value);
  let terms = null;
  let error = null;
  let acItems = [];
  let acIndex = -1;
  let acRange = null;
  let timer = null;
  let remoteTimer = null;
  const remoteCache = new Map();   // '키\n앞 글자' → 값들

  el.innerHTML = html`<div class="qb">
    <div class="qb-row">${icon('search')}
      <div class="qb-field"><div class="qb-paint" aria-hidden="true"><span class="qb-ink"></span></div>
        <input class="input qb-input" type="search" spellcheck="false" autocomplete="off" autocapitalize="off" enterkeyhint="search"
          role="combobox" aria-autocomplete="list" aria-expanded="false" aria-label="${opt.label ?? '검색 문장'}"
          placeholder="${opt.placeholder ?? '예: event_id:4625 -user:svc_backup level:오류,심각 "잘못된 암호"'}"></div>
      ${opt.slashShortcut ? html`<kbd class="qb-kbd" aria-hidden="true">${/mac|iphone|ipad/i.test(navigator.userAgent) ? '⌘K' : 'Ctrl K'}</kbd>` : ''}
      <button type="button" class="btn ghost sm qb-help-btn" aria-expanded="false" aria-label="검색 문장 도움말" title="검색 문장 도움말">${icon('help')}</button>
    </div>
    <ul class="qb-ac" role="listbox" hidden></ul>
    <div class="qb-line" aria-live="polite"></div>
    <div class="qb-help" hidden>${helpCard(opt.slashShortcut)}</div>
  </div>`;
  const input = el.querySelector('.qb-input');
  const line = el.querySelector('.qb-line');
  const ac = el.querySelector('.qb-ac');
  const help = el.querySelector('.qb-help');
  const helpBtn = el.querySelector('.qb-help-btn');
  const ink = el.querySelector('.qb-ink');
  input.value = committed;

  // ------------------------------------------------------------ 구문 색 (입력 칸 아래의 층)
  let composing = null;   // 한글 조합 중인 자리 [시작, 끝] (UTF-16). 글자가 투명해 브라우저의 밑줄이 보이지 않으므로 직접 긋는다
  let painted = null;
  function paint() {
    const text = input.value;
    const key = `${text}\n${composing ?? ''}`;
    if (key !== painted) {
      painted = key;
      let at = 0;
      const pieces = [];
      for (const seg of highlight(text, { fieldBudget: opt.fieldBudget?.() ?? 10 })) {
        // 조합 중인 자리에서 조각을 나눈다
        const cuts = [0, ...(composing ?? []).map((x) => x - at).filter((x) => x > 0 && x < seg.text.length), seg.text.length];
        for (let i = 0; i + 1 < cuts.length; i += 1) {
          const from = at + cuts[i];
          pieces.push({ cls: seg.cls, text: seg.text.slice(cuts[i], cuts[i + 1]), ime: Boolean(composing) && from >= composing[0] && from < composing[1] });
        }
        at += seg.text.length;
      }
      ink.innerHTML = html`${pieces.map((p) => html`<span class="${p.cls ? `q-${p.cls}` : ''}${p.ime ? ' q-ime' : ''}">${p.text}</span>`)}`;
    }
    follow();
  }
  // 긴 문장은 입력 칸이 안에서 옆으로 민다 — 색칠한 층도 같은 만큼
  function follow() { ink.style.transform = input.scrollLeft ? `translateX(${-input.scrollLeft}px)` : ''; }
  const followSoon = () => { follow(); requestAnimationFrame(follow); };

  function analyze() {
    const text = input.value;
    paint();
    try {
      terms = parseTerms(text, { fieldBudget: opt.fieldBudget?.() ?? 10 });
      error = null;
    } catch (err) {
      if (!(err instanceof QueryError)) throw err;
      terms = null;
      error = err;
    }
    render();
    opt.onAnalyze?.(terms, text);
  }

  let lastRendered = '';
  function render(stale = false) {
    input.setAttribute('aria-invalid', String(Boolean(error)));
    // 같은 내용이면 다시 그리지 않는다 — 단추를 누르는 순간 입력 칸이 포커스를 잃어(change) 다시 그리면 클릭이 사라진다
    // committed 는 '이전 결과' 안내에만 쓰이므로 그때만 비교한다 (Enter 뒤 첫 blur 에 다시 그려 클릭을 잃지 않게)
    const staleShown = Boolean(error) && opt.staleNote !== false && input.value !== committed;
    const signature = JSON.stringify([input.value, staleShown, stale, opt.since?.() ?? '', error?.code, error?.start, error?.display]);
    if (signature === lastRendered) return;
    lastRendered = signature;
    if (error) {
      const fixes = quickFixes(error);
      line.className = 'qb-line qb-error';
      line.innerHTML = html`<span class="qb-why">${icon('alert')}${error.display}</span>${marked(error.text, error.start, error.end)}${
        fixes.map((f, i) => html`<button type="button" class="btn sm" data-fix="${i}">${f.label}</button>`)}${
        opt.staleNote !== false && input.value !== committed ? html`<span class="muted">이전 검색 결과를 표시하고 있습니다.</span>` : ''}`;
      line.querySelectorAll('[data-fix]').forEach((b) => b.addEventListener('click', () => {
        set(fixes[Number(b.dataset.fix)].apply(), { commit: true });
        input.focus();
      }));
      return;
    }
    const lints = lint(terms, { since: opt.since?.() });
    line.className = `qb-line${stale ? ' qb-stale' : ''}`;
    // 검색·실시간 화면(plain)은 우리말 풀이를 두지 않는다 — 칩을 누를 때마다 줄이 생겼다 사라지면 아래 단추들이 밀려 다음 클릭이 빗나간다
    // 알릴 것이 없으면 정말 비운다(:empty) — 줄바꿈만 남아도 빈 줄이 자리를 차지해 검색 칸 아래만 간격이 넓었다
    line.innerHTML = html`${opt.plain ? '' : html`<div class="muted">${describe(terms)}</div>`}${lints.map((l, i) => html`<div class="qb-lint">${l.text}${
      l.fix ? html` <button type="button" class="btn ghost sm" data-lint="${i}">${l.fix.label}</button>` : ''}</div>`)}`;
    line.querySelectorAll('[data-lint]').forEach((b) => b.addEventListener('click', () => {
      set(lints[Number(b.dataset.lint)].fix.apply(input.value), { commit: true });
    }));
  }

  function commit() {
    closeAc();
    if (error) {
      // 틀린 곳을 선택해 바로 고칠 수 있게
      input.setSelectionRange(cpToUtf16(input.value, error.start), cpToUtf16(input.value, error.end));
      return;
    }
    if (input.value === committed) return;
    committed = input.value;
    opt.onCommit(committed);
  }

  /** 밖(드롭다운·수준 칩·상세 패널)에서 문장을 바꿈 */
  function set(text, { commit: doCommit = false } = {}) {
    input.value = oneLine(text);
    analyze();
    if (doCommit) commit();
    else if (!error) committed = text;
  }

  // ------------------------------------------------------------ 자동완성 (이미 받아 둔 목록만, 입력마다 서버를 부르지 않음)
  function caretCp() { return Array.from(input.value.slice(0, input.selectionStart ?? input.value.length)).length; }

  function candidates(tok) {
    const lower = tok.prefix.toLowerCase();
    const match = (v, extra = '') => !lower || v.toLowerCase().includes(lower) || extra.toLowerCase().includes(lower);
    if (tok.kind === 'key') {
      if (!tok.prefix) return [];
      return [...KEYS, 'f'].filter((k) => match(k, KEY_LABELS[k]))
        .map((k) => ({ insert: k === 'f' ? 'f.' : `${k}:`, label: k === 'f' ? 'f.경로' : `${k}:`, hint: KEY_LABELS[k], key: true }));
    }
    const lists = {
      level: Object.entries(LEVELS).map(([, m]) => [m.label, m.en]),
      category: Object.entries(CATEGORY_LABELS),
      ...Object.fromEntries(Object.entries(opt.suggestions?.() ?? {}).map(([k, vals]) => [k, vals.map((v) => [v, ''])])),
    };
    const chosen = new Set(tok.chosen ?? []);
    return (lists[tok.key] ?? []).filter(([v, extra]) => !chosen.has(v) && match(v, extra)).slice(0, 30)
      .map(([v, extra]) => ({ insert: formatValue(v), label: v, hint: extra }));
  }

  /** 서버의 실제 값 (B-65): 받아 둔 목록에 없는 PC·사용자·IP 표기를 입력 중에 보인다 */
  function remote(tok) {
    if (!opt.fetchValues || tok.kind === 'key' || !REMOTE_KEYS.has(tok.key)) return;
    const cacheKey = `${tok.key}\n${tok.prefix.toLowerCase()}`;
    const merge = (values) => {
      const now = tokenAt(input.value, caretCp());
      if (now.key !== tok.key || now.prefix !== tok.prefix || document.activeElement !== input) return;
      const chosen = new Set(tok.chosen ?? []);
      const have = new Set(acItems.map((it) => it.label));
      const extra = values.filter((v) => !have.has(v) && !chosen.has(v)).map((v) => ({ insert: formatValue(v), label: v, hint: '최근 값' }));
      if (!extra.length) return;
      const keep = ac.hidden ? -1 : acIndex;   // 키보드로 고르던 항목은 그대로 — 늦게 온 결과가 선택을 지워 Enter 가 문장을 확정했다(검토)
      acItems = [...acItems, ...extra].slice(0, 30);
      acRange = [now.start, caretCp()];
      renderAc();
      if (keep >= 0) moveAc(keep + 1);
    };
    if (remoteCache.has(cacheKey)) { merge(remoteCache.get(cacheKey)); return; }
    clearTimeout(remoteTimer);
    remoteTimer = setTimeout(async () => {
      try {
        const values = await opt.fetchValues(tok.key, tok.prefix);
        remoteCache.set(cacheKey, values);
        merge(values);
      } catch { /* 자동완성은 없어도 된다 (시간 상한 등) */ }
    }, 250);
  }

  function renderAc() {
    if (!acItems.length || document.activeElement !== input) { closeAc(); return; }
    acIndex = -1;
    ac.hidden = false;
    input.setAttribute('aria-expanded', 'true');
    ac.innerHTML = html`${acItems.map((it, i) => html`<li role="option" id="qb-ac-${i}" data-i="${i}"><code>${it.label}</code> <span class="muted">${it.hint}</span></li>`)}`;
  }

  function openAc() {
    const tok = tokenAt(input.value, caretCp());
    acItems = candidates(tok);
    acRange = [tok.start, caretCp()];
    remote(tok);
    renderAc();
  }

  function closeAc() {
    ac.hidden = true;
    acItems = [];
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  }

  function choose(i) {
    const it = acItems[i];
    if (!it) return;
    const cps = Array.from(input.value);
    const [s] = acRange;
    // 커서 뒤 같은 토큰의 나머지(값 입력 중이던 글자)는 바꿀 값으로 덮는다
    let e = acRange[1];
    while (e < cps.length && !/[\s,]/.test(cps[e])) e += 1;
    const next = cps.slice(0, s).join('') + it.insert + cps.slice(e).join('');
    input.value = next;
    const caret = cpToUtf16(next, s + Array.from(it.insert).length);
    input.setSelectionRange(caret, caret);
    analyze();
    if (it.key) openAc(); else closeAc();
  }

  function moveAc(delta) {
    if (!acItems.length) return;
    acIndex = (acIndex + delta + acItems.length) % acItems.length;
    ac.querySelectorAll('li').forEach((li, i) => li.classList.toggle('on', i === acIndex));
    input.setAttribute('aria-activedescendant', `qb-ac-${acIndex}`);
  }

  input.addEventListener('compositionstart', () => { const at = input.selectionStart ?? 0; composing = [at, at]; });
  input.addEventListener('compositionupdate', (e) => { if (composing) composing = [composing[0], composing[0] + (e.data ?? '').length]; });
  for (const type of ['scroll', 'keydown', 'keyup', 'pointermove', 'focus', 'blur', 'select']) input.addEventListener(type, followSoon, { passive: true });
  input.addEventListener('input', (e) => {
    paint();   // 글자가 투명하므로 색칠한 층은 입력하는 즉시 따라가야 한다 (해석·안내는 잠시 멈춘 뒤)
    clearTimeout(timer);
    timer = setTimeout(analyze, 150);
    if (!e.isComposing) openAc();
  });
  input.addEventListener('compositionend', () => { composing = null; paint(); openAc(); });
  input.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;    // 한글 조합 중 Enter 는 글자 확정
    if (!ac.hidden && acItems.length) {
      if (e.key === 'ArrowDown') { e.preventDefault(); moveAc(1); return; }
      if (e.key === 'ArrowUp') { e.preventDefault(); moveAc(-1); return; }
      if ((e.key === 'Enter' || e.key === 'Tab') && acIndex >= 0) { e.preventDefault(); choose(acIndex); return; }
      // Esc 를 여기서 끝낸다 — 상세 패널(규칙 편집기)이 Esc 로 통째로 닫히지 않게
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeAc(); return; }
    }
    if (e.key === 'Enter') { e.preventDefault(); clearTimeout(timer); analyze(); commit(); }
    if (e.key === 'Escape' && input.value !== committed) { e.preventDefault(); e.stopPropagation(); set(committed); }
  });
  input.addEventListener('change', () => { clearTimeout(timer); analyze(); if (!error) commit(); });
  input.addEventListener('blur', () => setTimeout(closeAc, 150));
  ac.addEventListener('mousedown', (e) => {
    const li = e.target.closest('li[data-i]');
    if (li) { e.preventDefault(); choose(Number(li.dataset.i)); }
  });
  helpBtn.addEventListener('click', () => {
    help.hidden = !help.hidden;
    helpBtn.setAttribute('aria-expanded', String(!help.hidden));
  });
  help.addEventListener('click', (e) => {
    const ins = e.target.closest('[data-insert]');
    const ex = e.target.closest('[data-example]');
    if (ins) {
      const v = input.value;
      const at = input.selectionStart ?? v.length;
      const pre = v.slice(0, at);
      const add = (pre && !/\s$/.test(pre) ? ' ' : '') + ins.dataset.insert;
      input.value = pre + add + v.slice(at);
      input.focus();
      input.setSelectionRange(at + add.length, at + add.length);
      analyze();
    }
    if (ex) set(ex.dataset.example, { commit: true });
  });
  // 다른 입력 칸에 있지 않을 때 '/' 를 누르면 문장 칸으로 (검색 화면의 흔한 단축키)
  const onSlash = (e) => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t instanceof HTMLElement && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))) return;
    if (!el.isConnected) return;
    e.preventDefault();
    input.focus();
  };
  if (opt.slashShortcut) document.addEventListener('keydown', onSlash);

  analyze();
  return {
    input,
    get value() { return input.value; },
    get committed() { return committed; },
    get terms() { return terms; },
    /** 고치는 중인 틀린 문장이 있다 — 밖에서 문장을 바꾸면 입력하던 글이 사라진다 */
    get broken() { return Boolean(error) && input.value !== committed; },
    set,
    /** 서버가 400 + query_error 로 거절했을 때 (파서 불일치 대비 — 보통은 화면에서 먼저 막힌다) */
    showServerError(qe, text) {
      error = new QueryError(qe.code, qe.start, qe.end, text ?? input.value, {});
      error.message = qe.message;
      error.display = `검색 문장 ${qe.start + 1}번째 글자: ${qe.message}`;
      lastRendered = '';
      render();
    },
    /** 기간이 바뀌면 린트(긴 기간 제외 경고)를 다시 */
    // 기간이 바뀌면 다시 그린다 — 서버 값 자동완성(B-65)도 그 기간의 값이어야 하므로 받아 둔 것을 버린다
    refresh() { lastRendered = ''; remoteCache.clear(); render(); },
    destroy() { document.removeEventListener('keydown', onSlash); clearTimeout(timer); },
  };
}
