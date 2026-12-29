// 알림 규칙 편집기 (오른쪽 패널). 위는 조건 양식, 아래는 늘 보이는 결과 셋 — 규칙 문장(Snort 식, 터미널 상자), 우리말 요약,
// 최근 24시간 예상 알림 횟수. 양식을 고치는 동안 문장·요약이 바로 바뀐다. 저장하면 서버가 config/alerts.yaml 의 그 규칙 블록만 바꾼다.
import * as api from './api.js';
import { GROUP_LABELS, matchText } from './alertdetail.js';
import { closeDrawer, openDrawer } from './drawer.js';
import { icon } from './icons.js';
import { CATEGORY_LABELS, LEVELS, SEVERITIES, categoryLabel, levelIcon, severityBadge } from './levels.js';
import { queryBox } from './querybox.js';
import { runTest } from './ruletest.js';
import { confirmModal, errorBox, fmtDuration, fmtNum, html, raw, ruleTag, toast, ts } from './util.js';

const UNITS = [['s', '초', 1], ['m', '분', 60], ['h', '시간', 3600], ['d', '일', 86400]];
const GROUP_BY = [['host', 'PC'], ['ip', '출발지 IP'], ['user', '사용자'], ['category', '분류'], ['event_id', '이벤트 ID'],
  ['channel', '채널'], ['none', '전체 합산']];
const TRACK = { host: 'by_host', ip: 'by_src', user: 'by_user', category: 'by_category', event_id: 'by_event', channel: 'by_channel', none: 'none' };
// 서로 다른 값 수 (ADR-041): 묶음마다 이 필드의 서로 다른 값이 N개 이상일 때만 — 패스워드 스프레이, 한 계정의 여러 PC 접속
const DISTINCT = [['user', '사용자'], ['host', 'PC'], ['ip', '출발지 IP'], ['event_id', '이벤트 ID']];
export const distinctText = (d) => (d?.field ? `서로 다른 ${GROUP_LABELS[d.field] ?? d.field.replace(/^f\./, '')} ${fmtNum(d.min)}개 이상` : '');
const SEV_ORDER = ['critical', 'error', 'warning', 'info'];
// 처음 보는 값 (B-47): 볼 값. 계정은 표기 통일(account) — 공격자가 정하는 이름(4625·IIS·sshd)이면 사용자(그대로)를 권한다
const TERM_FIELDS = [['account', '계정(표기 통일)'], ['user', '사용자(원본 표기)'], ['ip', '출발지 IP'], ['host', 'PC'], ['event_id', '이벤트 ID'],
  ['channel', '채널'], ['provider', '공급자']];
const termLabel = (k) => TERM_FIELDS.find(([x]) => x === k)?.[1] ?? k.replace(/^f\./, '원본 ');
// 하루 예상 알림이 이보다 많으면 경고 색 — 한 규칙이 30분에 한 번꼴을 넘으면 사람이 하나씩 확인하지 못한다
const NOISY_PER_DAY = 50;
// 예상 횟수를 바꾸는 값만 — 이름·설명·받는 곳을 고쳤다고 '다시 계산'을 권하지 않게
const FORECAST_KEYS = ['kind', 'match', 'group_by', 'window_sec', 'threshold', 'cooldown_sec', 'distinct', 'silent_for_sec', 'hosts', 'channels',
  'fields', 'history_sec', 'learn_sec', 'max_terms', 'burst', 'min_tactics', 'entities', 'hub_hosts'];

function splitUnit(sec) {
  const [key] = [...UNITS].reverse().find(([, , size]) => sec % size === 0 && sec >= size) || UNITS[0];
  const size = UNITS.find(([k]) => k === key)[2];
  return { n: sec / size, unit: key };
}
const unitSize = (key) => UNITS.find(([k]) => k === key)[2];
const quote = (s) => `"${String(s).replace(/"/g, '\\"')}"`;
const list = (v) => String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
// 해결 방식 (B-35 2단계): 비어 있으면 종류의 기본값 — 끊김 규칙(PC·채널)은 auto, 건수 규칙은 manual (서버 rules.py SILENT_KINDS 와 같음)
const SILENT = new Set(['agent_silent', 'stream_silent']);
const resolveOf = (r) => r.resolve || (SILENT.has(r.kind) ? 'auto' : 'manual');
// 로그 한 건으로 시험할 수 없는 종류 — 끊김(로그가 없는 것)과 상관 알림(다른 규칙의 알림을 봄, B-67 2단계)
const NO_LOG_TEST = new Set([...SILENT, 'correlation']);
const ENTITIES = [['host', 'PC'], ['account', '계정 (표기 통일)'], ['ip', 'IP']];
const defaultResolve = (r) => (SILENT.has(r.kind) ? 'auto' : 'manual');

/** 편집 중인 값 → Snort 식 한 줄 규칙 (보기 전용) */
export function signature(r) {
  const parts = [`msg:${quote(r.name || '(이름 없음)')}`];
  if (r.kind === 'stream_silent') {
    parts.push('stream:silent');
    parts.push(`hosts:${r.hosts.length ? r.hosts.join(',') : 'any'}`);
    parts.push(`channels:${r.channels.length ? quote(r.channels.join(',')) : 'any'}`);
  } else if (r.kind === 'agent_silent') {
    parts.push(`heartbeat:silent ${r.silent_for_sec}s`);
    parts.push(`hosts:${r.hosts.length ? r.hosts.join(',') : 'any'}`);
  } else if (r.kind === 'correlation') {
    parts.push(`correlation:track ${r.entities.join(',') || '?'}, tactics ${r.min_tactics}, seconds ${r.window_sec}`);
    if (r.hub_hosts.length) parts.push(`hub_hosts:${quote(r.hub_hosts.join(','))}`);
    if (r.cooldown_sec !== r.window_sec) parts.push(`cooldown:${r.cooldown_sec}`);
  } else if (r.kind === 'new_terms') {
    Object.entries(r.match).forEach(([k, v]) => { if (v) parts.push(k.startsWith('f.') ? `field:${k.slice(2)}=${quote(v)}` : `${k}:${quote(v)}`); });
    parts.push(`new_terms:track ${r.terms.join('+') || '?'}, history ${r.history_sec}s, learn ${r.learn_sec}s`);
  } else {
    Object.entries(r.match).forEach(([k, v]) => {
      if (!v) return;
      // 검색 문장은 query:"…" (Snort 의 msg: 와 겹치지 않게)
      parts.push(k.startsWith('f.') ? `field:${k.slice(2)}=${quote(v)}` : k === 'q' ? `content:${quote(v)}`
        : k === 'query' || k === 'saved' ? `${k}:${quote(v)}` : `${k}:${v}`);
    });
    parts.push(`threshold:type both, track ${TRACK[r.group_by] || `by_${r.group_by.replace(/^f\./, '')}`}, count ${r.threshold}, seconds ${r.window_sec}`);
    if (r.distinct?.field) parts.push(`distinct:${TRACK[r.distinct.field] || `by_${r.distinct.field.replace(/^f\./, '')}`} ${r.distinct.min}`);
    parts.push(`cooldown:${r.cooldown_sec}`);
  }
  if (resolveOf(r) !== defaultResolve(r)) parts.push(`resolve:${resolveOf(r)}`);
  if (r.mode === 'observe' && !SILENT.has(r.kind)) parts.push('mode:observe');
  if (r.notify.length) parts.push(`notify:${quote(r.notify.join(','))}`);
  r.tags.forEach((t) => parts.push(`reference:${t}`));
  if (r.group) parts.push(`classtype:${quote(r.group)}`);
  parts.push(`sid:${r.sid || 'auto'}`);
  return `${r.enabled ? 'alert' : '# alert'} ${r.severity} (${parts.join('; ')};)`;
}

// 규칙 문장의 낱말: 따옴표 글 | 선택지 이름(뒤에 ':'·'=') | 수(기간·IP 포함) | 기호 | 그 밖
const TOKEN = /"(?:\\.|[^"\\])*"|[A-Za-z_][\w.-]*(?=[:=])|\d[\d.]*s?(?![\w-])|[():;,=+|#]|[^\s"():;,=+|#]+|\s+|./gu;
const tokenKind = (t) => (t.startsWith('"') ? 'str' : /^[():;,=+|#]$/.test(t) ? 'op' : /^\d[\d.]*s?$/.test(t) ? 'num' : '');

/** 규칙 문장(글) → 색을 입힌 조각. 글을 잘라 html`` 로 감쌀 뿐이라 이어 붙이면 원문과 같다. 선택지마다 한 덩어리로 두어 그 사이에서 줄이 바뀐다 */
export function signatureView(text) {
  const [head, open, rest] = /^([^(]*)(\()([\s\S]*)$/.exec(text)?.slice(1) ?? [text, '', ''];
  const words = head.split(/(\s+)/);
  const parts = [html`<span class="opt">${words.map((w) => (w === '#' ? html`<i class="op">#</i>` : w === 'alert' ? html`<i class="act">alert</i>` : w.trim() ? html`<i class="sev">${w}</i>` : w))}${open ? html`<i class="op">(</i>` : ''}</span>`];
  let option = [];
  let named = false;   // 그 선택지의 이름은 처음 하나 — 값 안의 'a:b' 를 이름으로 칠하지 않는다
  for (const [t] of rest.matchAll(TOKEN)) {
    if (!option.length && !t.trim()) { parts.push(t); continue; }
    const key = !named && /^[A-Za-z_]/.test(t);
    named ||= key;
    const kind = key ? 'key' : tokenKind(t);
    option.push(kind ? html`<i class="${kind}">${t}</i>` : t);
    if (t === ';') { parts.push(html`<span class="opt">${option}</span>`); option = []; named = false; }
  }
  if (option.length) parts.push(html`<span class="opt">${option}</span>`);
  return html`${parts}`;
}

/** 다시 그려도 키보드 초점이 그 칸·단추에 남게 — data-* 하나로 같은 것을 찾는다 (사라졌으면 그대로 둔다) */
export function keepFocus(root, draw) {
  const at = document.activeElement;
  const mark = at && root.contains(at) ? [...at.attributes].find((x) => x.name.startsWith('data-') && x.name !== 'data-label') : null;
  draw();
  if (mark && !root.contains(document.activeElement)) root.querySelector(`[${mark.name}="${CSS.escape(mark.value)}"]`)?.focus({ preventScroll: true });
}

/** 편집 중인 값 → 우리말 한 문장 */
export function sentence(r) {
  const sev = SEVERITIES[r.severity]?.label ?? r.severity;
  const to = r.notify.length ? `'${r.notify.join("', '")}'에` : '(받는 곳 없음)';
  if (r.kind === 'agent_silent') {
    return `${r.hosts.length ? r.hosts.join(', ') : '모든 PC'}에서 ${fmtSec(r.silent_for_sec)} 이상 로그 수신이 없으면 ${to} [${sev}] 알림을 보냅니다.`
      + (resolveOf(r) === 'auto' ? ' 수신이 재개되면 자동으로 해결하고 해소 통지를 보냅니다.' : '');
  }
  if (r.kind === 'stream_silent') {
    return `${r.hosts.length ? r.hosts.join(', ') : '모든 PC'}에서 정기적으로 수신하던 ${r.channels.length ? r.channels.join(', ') : '채널'} 로그가 평소보다 오래 끊기면`
      + ` ${to} [${sev}] 알림을 보냅니다(PC 연결이 정상일 때만).` + (resolveOf(r) === 'auto' ? ' 수신이 재개되면 자동으로 해결하고 해소 통지를 보냅니다.' : '');
  }
  if (r.kind === 'correlation') {
    const where = r.entities.length ? r.entities.map((k) => ENTITIES.find(([e]) => e === k)?.[1].split(' ')[0] ?? k).join('·') : '(대상 개체 없음)';
    return `같은 ${where}에서 ${fmtSec(r.window_sec)} 안에 다른 규칙의 알림이 서로 다른 전술(규칙 태그의 MITRE 전술) ${fmtNum(r.min_tactics)}개 이상에서 발생하면 `
      + `${to} [${sev}] 알림을 보냅니다. 규칙 하나는 전술 하나로만 셉니다. 같은 대상은 ${fmtSec(r.cooldown_sec)} 동안 다시 알리지 않습니다.`
      + (r.hub_hosts.length ? ` 계정·IP로만 묶는 서버: ${r.hub_hosts.join(', ')}.` : '')
      + (r.mode === 'observe' ? ' 관찰 모드이므로 기록만 하고 보내지 않습니다.' : '');
  }
  if (r.kind === 'new_terms') {
    const what = r.terms.length ? r.terms.map(termLabel).join(' + ') : '(볼 값 없음)';
    return `${matchText(r.match)} 로그에서 ${what} 조합이 최근 ${fmtSec(r.history_sec)} 동안 없던 값이면 ${to} [${sev}] 알림을 보냅니다. `
      + `처음 ${fmtSec(r.learn_sec)}은 학습 기간입니다(과거 로그 포함). 새 값이 한 번에 ${fmtNum(r.burst)}개를 넘으면 한 건으로 묶습니다. `
      + `값 조합은 최대 ${fmtNum(r.max_terms)}개까지 저장합니다.` + (r.mode === 'observe' ? ' 관찰 모드이므로 기록만 하고 보내지 않습니다.' : '');
  }
  const by = r.group_by === 'none' ? '전체 합산으로' : `${GROUP_LABELS[r.group_by] ?? r.group_by.replace(/^f\./, '')}별로`;
  const distinct = r.distinct?.field ? `이고 ${distinctText(r.distinct)}` : '';
  const observe = r.mode === 'observe' ? ' 관찰 모드이므로 기록만 하고 보내지 않습니다.' : '';
  return `${matchText(r.match)} 로그가 ${by} ${fmtSec(r.window_sec)} 동안 ${fmtNum(r.threshold)}건 이상${distinct}이면 ${to} [${sev}] 알림을 보냅니다. `
    + `같은 대상은 ${fmtSec(r.cooldown_sec)} 동안 다시 알리지 않습니다.`
    + (resolveOf(r) === 'auto' ? ` ${fmtSec(r.window_sec)} 동안 기준 미만이면 자동으로 해결하고 해소 통지를 보냅니다.` : '') + observe;
}
function fmtSec(sec) {
  const { n, unit } = splitUnit(sec);
  return `${n}${UNITS.find(([k]) => k === unit)[1]}`;
}

const UNIT_LABELS = { silent_for_sec: '수신 없는 시간', history_sec: '비교 기간', learn_sec: '학습 기간', window_sec: '집계 기간', cooldown_sec: '재알림 간격' };
function unitInput(name, sec) {
  const { n, unit } = splitUnit(sec);
  return html`<span class="unit-input"><input class="input num" type="number" min="1" data-num="${name}" value="${n}" aria-label="${UNIT_LABELS[name]}">
    <select class="select" data-unit="${name}" aria-label="${UNIT_LABELS[name]} 단위">${UNITS.map(([k, l]) => html`<option value="${k}" ${k === unit ? 'selected' : ''}>${l}</option>`)}</select></span>`;
}

/** 규칙별 90일 품질 (B-44): 오탐률(분류한 것 중)·사람이 해결한 평균 시간을 한 줄로 */
export function qualityText(q) {
  if (!q) return '';
  const judged = q.tp + q.fp;
  return [`최근 90일 발생 ${fmtNum(q.n)}건`, judged ? `오탐 ${Math.round(q.fp_rate * 100)}% (분류한 ${fmtNum(judged)}건 중)` : '',
    judged + q.undetermined + q.auto ? `정탐 ${fmtNum(q.tp)}, 오탐 ${fmtNum(q.fp)}, 판단 불가 ${fmtNum(q.undetermined)}, 자동 해소 ${fmtNum(q.auto)}` : '',
    q.mttr_sec != null ? `평균 해결 ${fmtDuration(q.mttr_sec)}` : ''].filter(Boolean).join(' · ');
}

const section = (title, content) => html`<section class="fs"><h3>${title}</h3><div class="fs-body">${content}</div></section>`;

/**
 * @param {{rule?: object, config: object, onSaved: () => void, defaults?: {group?: string}}} opt
 *   rule = /api/alerts/config 의 규칙 항목 (없으면 새 규칙), config = 같은 응답 (그룹·알림 대상 목록)
 */
export async function openRuleEditor({ rule, config, onSaved, defaults = {} }) {
  const isNew = !rule;
  const r = {
    name: rule?.name ?? '', sid: rule?.sid ?? null, group: rule?.group ?? defaults.group ?? '', description: rule?.description ?? '',
    kind: rule?.kind ?? 'count', enabled: rule?.enabled ?? true, severity: rule?.severity ?? 'warning',
    match: { ...(rule?.match ?? {}) }, group_by: rule?.group_by ?? 'host',
    window_sec: rule?.window_sec ?? 300, threshold: rule?.threshold ?? 5, cooldown_sec: rule?.cooldown_sec ?? 1800,
    silent_for_sec: rule?.silent_for_sec ?? 600, hosts: [...(rule?.hosts ?? [])], channels: [...(rule?.channels ?? [])],
    notify: [...(rule?.notify ?? (config.notifiers[0] ? [config.notifiers[0].name] : []))], tags: [...(rule?.tags ?? [])],
    distinct: rule?.distinct ? { ...rule.distinct } : null,
    resolve: rule?.resolve ?? '',
    mode: rule?.mode ?? 'active',
    // 처음 보는 값 (B-47) — 'fields' 는 아래 원본 필드 조건이 쓰는 이름이라 terms 로
    terms: [...(rule?.fields?.length ? rule.fields : ['account', 'ip'])], history_sec: rule?.history_sec ?? 30 * 86400,
    learn_sec: rule?.learn_sec ?? 14 * 86400, max_terms: rule?.max_terms ?? 50000, burst: rule?.burst ?? 20,
    // 상관 알림 (B-67 2단계)
    min_tactics: rule?.min_tactics ?? 3, entities: [...(rule?.entities?.length ? rule.entities : ENTITIES.map(([k]) => k))],
    hub_hosts: [...(rule?.hub_hosts ?? [])],
  };
  // 로그 하나로 시험 (B-52): 조건을 바꾸면 폼을 다시 그리므로 입력·결과를 여기 둔다 — 바꾼 조건으로 같은 로그를 다시 시험하게
  const test = { id: '', sample: '', open: false, out: '' };
  const body = openDrawer({ title: isNew ? '새 알림 규칙' : '알림 규칙 수정',
    subtitle: isNew ? '규칙 번호(SID)를 비우면 저장 시 자동으로 지정됩니다.'
      : html`SID <span class="mono">${r.sid ?? '–'}</span> · ${r.group || '기타'}${rule.quality ? ` · ${qualityText(rule.quality)}` : ''}` });
  body.closest('.drawer').classList.add('rule-drawer');
  body.innerHTML = '<div class="skeleton"></div>';
  const [meta, fields, searches] = await Promise.all([
    api.get('/api/meta').catch(() => ({ categories: CATEGORY_LABELS })),
    api.get('/api/fields').catch(() => ({ items: [] })),
    api.get('/api/searches').catch(() => ({ items: [] })),
  ]);
  // 저장한 검색(B-64) — 고른 것이 목록에 없으면(지워졌거나 남의 비공개 검색) 이름만 남겨 둔다
  const savedNames = searches.items.map((x) => x.name);
  if (r.match.saved && !savedNames.includes(r.match.saved)) savedNames.unshift(r.match.saved);
  const categories = Object.keys(meta.categories || CATEGORY_LABELS);
  const groups = [...new Set(config.rules.map((x) => x.group).filter(Boolean))];
  const fieldPaths = [...new Set(fields.items.map((f) => f.path))].slice(0, 300);
  // 원본 필드 조건은 [경로, 값] 배열로 따로 둔다 (아직 경로를 안 적은 빈 행도 보여 줘야 하므로)
  r.fields = Object.entries(r.match).filter(([k]) => k.startsWith('f.')).map(([k, v]) => [k.slice(2), v]);
  Object.keys(r.match).filter((k) => k.startsWith('f.')).forEach((k) => delete r.match[k]);
  const fullMatch = () => ({
    ...r.match,
    ...Object.fromEntries(r.fields.filter(([k, v]) => k.trim() && String(v).trim()).map(([k, v]) => [`f.${k.trim().replace(/^f\./, '')}`, String(v).trim()])),
  });
  const view = () => ({ ...r, match: fullMatch() });

  // 틀은 한 번만 그린다 — 양식을 다시 그려도(종류·묶음 기준 변경) 아래의 결과와 저장 단추는 그대로 남는다
  function frame() {
    body.classList.add('re');
    body.innerHTML = html`
      <div class="re-form" data-form></div>
      <section class="re-out" aria-label="규칙 결과">
        <div class="term"><div class="term-head"><span>rule</span><button type="button" class="btn ghost sm" data-copy>${icon('copy')}복사</button></div>
          <div class="sig" data-sig></div></div>
        <div class="callout re-sum"><b>요약</b><span data-sentence></span></div>
        <div class="fc" data-forecast aria-live="polite"></div>
      </section>
      <div class="re-foot">
        <div data-msg></div>
        <div class="re-acts">
          ${isNew ? '' : html`<button type="button" class="btn ghost danger" data-delete>규칙 삭제</button>`}
          <button type="button" class="btn" data-cancel>취소</button>
          <button type="button" class="btn primary" data-save>${isNew ? '규칙 추가' : '저장'}</button>
        </div>
      </div>`;
    body.querySelector('[data-copy]').addEventListener('click', copySignature);
    body.querySelector('[data-cancel]').addEventListener('click', closeDrawer);
    body.querySelector('[data-save]').addEventListener('click', save);
    body.querySelector('[data-delete]')?.addEventListener('click', remove);
    drawForecast();
  }

  async function copySignature(e) {
    const btn = e.currentTarget;
    let ok = true;
    try {
      await navigator.clipboard.writeText(signature(view()));
    } catch {
      // http 로 연 화면(폐쇄망의 평문 설정)에는 clipboard 가 없다 — 문장을 골라 옛 방식으로 복사하고, 그것도 막히면 고른 채로 둔다
      getSelection().selectAllChildren(body.querySelector('[data-sig]'));
      ok = document.execCommand('copy');
      if (ok) getSelection().removeAllRanges();
    }
    btn.innerHTML = html`${icon(ok ? 'check' : 'close')}${ok ? '복사됨' : '복사 실패'}`;
    setTimeout(() => { btn.innerHTML = html`${icon('copy')}복사`; }, 1400);
  }

  const option = (attr, value, on, label) => html`<button type="button" ${attr}="${value}" class="${on ? 'on' : ''}" aria-pressed="${on}">${label}</button>`;
  const num = (key, value, min, max) => html`<input class="input num" type="number" min="${min}" max="${max}" data-k="${key}" value="${value}">`;

  function render() { keepFocus(body, draw); }

  function draw() {
    const cats = new Set(list(r.match.category));
    const lvls = new Set(list(r.match.level));
    const rest = ['source', 'channel', 'provider'].filter((k) => r.match[k]);
    const noAuto = (r.kind === 'count' && r.distinct?.field) || r.kind === 'new_terms' || r.kind === 'correlation';
    body.querySelector('[data-form]').innerHTML = html`
      ${section('기본 정보', html`
        <label class="field"><span>규칙 이름 <em>*</em></span><input class="input" data-k="name" value="${r.name}" placeholder="예: 원격 데스크톱 무차별 대입" maxlength="120"></label>
        <div class="form-row">
          <label class="field"><span>규칙 묶음</span><input class="input" data-k="group" list="rule-groups" value="${r.group}" placeholder="예: 계정·인증 공격">
            <datalist id="rule-groups">${groups.map((g) => html`<option value="${g}">`)}</datalist></label>
          <label class="field fs-sid"><span>규칙 번호 (SID)</span><input class="input mono" data-k="sid" value="${r.sid ?? ''}" placeholder="자동" inputmode="numeric"></label>
        </div>
        <label class="field"><span>설명</span><input class="input" data-k="description" value="${r.description}" placeholder="규칙 설명 (알림 메일에 포함)"></label>
        <div class="sentence-row">
          <div class="seg" role="group" data-sev aria-label="심각도">${SEV_ORDER.map((k) => html`<button type="button" data-v="${k}" class="${r.severity === k ? 'on' : ''}" aria-pressed="${r.severity === k}">${severityBadge(k)}</button>`)}</div>
          <label class="switch-row"><button type="button" class="switch ${r.enabled ? 'on' : ''}" role="switch" aria-checked="${r.enabled}" data-enabled></button>규칙 사용</label>
        </div>`)}

      ${section('감지 방식', html`<div class="seg" role="group" aria-label="감지 방식" data-kind>
        ${[['count', '로그 건수'], ['agent_silent', 'PC 수신 끊김'], ['stream_silent', '채널 수신 끊김'], ['new_terms', '처음 보는 값'], ['correlation', '여러 전술 (상관)']]
          .map(([k, l]) => html`<button type="button" data-v="${k}" class="${r.kind === k ? 'on' : ''}" aria-pressed="${r.kind === k}">${l}</button>`)}</div>`)}

      ${r.kind === 'stream_silent' ? section('대상 PC·채널', html`
        <label class="field"><span>대상 PC (쉼표로 구분, 비우면 모든 PC)</span><input class="input mono" data-hosts value="${r.hosts.join(', ')}" placeholder="예: DC-01, FILE-01"></label>
        <label class="field"><span>대상 채널 (쉼표로 구분, 비우면 모든 채널)</span><input class="input mono" data-channels value="${r.channels.join(', ')}" placeholder="예: Security, Microsoft-Windows-PowerShell/Operational"></label>
        <p class="fs-note">최근 7일 중 5일 이상 수신한 채널이 평소 간격의 10배(최소 6시간) 넘게 수신되지 않으면 알립니다.
          채널이 없는 로그는 소스 이름을 입력하세요.</p>`) : ''}

      ${r.kind === 'correlation' ? correlationSection() : ''}

      ${r.kind === 'agent_silent' ? section('끊김 기준', html`
        <label class="field"><span>대상 PC (쉼표로 구분, 비우면 모든 PC)</span><input class="input mono" data-hosts value="${r.hosts.join(', ')}" placeholder="예: WEB-01, DB-01"></label>
        <div class="sentence-row">${unitInput('silent_for_sec', r.silent_for_sec)}<span>이상 로그·하트비트 수신 없음</span></div>
        ${r.hosts.length ? '' : html`<p class="fs-note">비워 두면 퇴근 후 전원을 끄는 PC도 알림 대상이 됩니다. 서버만 지정하는 것을 권장합니다.</p>`}`) : ''}

      ${r.kind === 'count' || r.kind === 'new_terms' ? html`
      ${section('로그 조건', html`
        <div class="field"><span>분류</span><div class="chips">${categories.map((c) => html`
          <button type="button" class="chip ${cats.has(c) ? 'on' : ''}" aria-pressed="${cats.has(c)}" data-cat="${c}">${categoryLabel(c)}</button>`)}</div></div>
        <div class="field"><span>수준</span><div class="chips">${Object.entries(LEVELS).map(([lv, m]) => html`
          <button type="button" class="chip ${lvls.has(lv) ? 'on' : ''}" aria-pressed="${lvls.has(lv)}" data-lvl="${lv}">${levelIcon(Number(lv))}${m.label}</button>`)}</div></div>
        <div class="fs-grid">
          <label class="field"><span>이벤트 ID</span><input class="input mono" data-m="event_id" value="${r.match.event_id ?? ''}" placeholder="예: 4625,4771"></label>
          <label class="field"><span>PC</span><input class="input mono" data-m="host" value="${r.match.host ?? ''}" placeholder="예: WEB-01,WEB-02"></label>
          <label class="field"><span>사용자</span><input class="input mono" data-m="user" value="${r.match.user ?? ''}" placeholder="예: administrator"></label>
          <label class="field"><span>출발지 IP</span><input class="input mono" data-m="ip" value="${r.match.ip ?? ''}" placeholder="예: 203.0.113.5"></label>
        </div>
        <label class="field"><span>메시지에 포함 (<code>a|b</code>: a 또는 b)</span><input class="input mono" data-m="q" value="${r.match.q ?? ''}" placeholder="예: Failed password|Invalid user"></label>
        <div class="field"><span>검색 문장 (선택, 위 조건과 모두 만족)</span><div data-rule-query></div></div>
        <div class="field"><span>원본 필드 조건</span>
          <datalist id="field-paths">${fieldPaths.map((p) => html`<option value="${p}">`)}</datalist>
          <div class="cond-list">${r.fields.map(([k, v], i) => html`<div class="cond-row">
            <input class="input mono" data-fk="${i}" list="field-paths" value="${k}" placeholder="예: EventData.LogonType" aria-label="필드 경로">
            <span class="muted mono">=</span><input class="input mono" data-fv="${i}" value="${v}" placeholder="예: 10" aria-label="필드 값">
            <button type="button" class="btn ghost icon" data-fdel="${i}" aria-label="조건 삭제">${icon('close')}</button></div>`)}
            <button type="button" class="btn sm" data-fadd>${icon('plus')}조건 추가</button></div></div>
        <label class="field"><span>저장한 검색 (선택, 검색을 수정하면 이 규칙에도 적용)</span>
          <select class="select" data-m="saved"><option value="">없음</option>
            ${savedNames.map((n) => html`<option value="${n}" ${n === r.match.saved ? 'selected' : ''}>${n}</option>`)}</select></label>
        ${rest.length ? html`<p class="fs-note">그 밖의 조건: <span class="mono">${rest.map((k) => `${k}=${r.match[k]}`).join(', ')}</span></p>` : ''}`)}

      ${r.kind === 'new_terms' ? section('처음 보는 값', html`
        <div class="field"><span>볼 값 (1~3개 조합)</span><div class="chips">${TERM_FIELDS.map(([k, l]) => html`
          <button type="button" class="chip ${r.terms.includes(k) ? 'on' : ''}" aria-pressed="${r.terms.includes(k)}" data-term="${k}">${l}</button>`)}
          ${r.terms.filter((k) => k.startsWith('f.')).map((k) => html`<button type="button" class="chip on" aria-pressed="true" data-term="${k}">${termLabel(k)} ${icon('close')}</button>`)}</div>
          <div class="sentence-row"><input class="input mono fs-path" data-term-path list="field-paths" placeholder="예: EventData.ServiceName" aria-label="원본 필드 경로">
            <button type="button" class="btn" data-term-add>${icon('plus')}원본 필드</button></div></div>
        ${r.terms.includes('account') && /\b(4625|4771|18456)\b/.test(`${r.match.event_id ?? ''} ${r.match.query ?? ''}`) ? html`<p class="callout warn">로그온 실패 이벤트에는 '사용자(원본 표기)'를 권장합니다. 계정 이름은 공격자가 임의로 입력할 수 있습니다.</p>` : ''}
        <div class="sentence-row"><span>최근</span>${unitInput('history_sec', r.history_sec)}<span>동안 없던 값이면 알림</span></div>
        <div class="sentence-row"><span>학습 기간</span>${unitInput('learn_sec', r.learn_sec)}<span>(과거 로그 포함, 학습 중에는 알리지 않음)</span></div>
        <div class="sentence-row"><span>새 값이 한 번에</span>${num('burst', r.burst, 1, 100)}<span>개를 넘으면 한 건으로 묶음</span></div>
        <div class="sentence-row"><span>값 조합 상한</span>${num('max_terms', r.max_terms, 100, 500000)}<span>개</span></div>`) : section('발생 기준', html`
        <div class="sentence-row">${unitInput('window_sec', r.window_sec)}<span>동안</span>
          ${num('threshold', r.threshold, 1, '')}<span>건 이상이면 알림</span></div>
        <div class="sentence-row"><select class="select" data-k="group_by" aria-label="묶음 기준">${GROUP_BY.map(([k, l]) => html`<option value="${k}" ${r.group_by === k ? 'selected' : ''}>${l}</option>`)}
          ${GROUP_BY.some(([k]) => k === r.group_by) ? '' : html`<option value="${r.group_by}" selected>${r.group_by}</option>`}</select>
          <span>${r.group_by === 'none' ? '(모든 로그 합산)' : '별로 집계하고 알림'}</span></div>
        <div class="sentence-row"><span>서로 다른 값 수</span>
          <select class="select" data-dfield aria-label="서로 다른 값 수"><option value="">사용 안 함</option>${DISTINCT.filter(([k]) => k !== r.group_by).map(([k, l]) => html`<option value="${k}" ${r.distinct?.field === k ? 'selected' : ''}>${l}</option>`)}</select>
          ${r.distinct?.field ? html`<input class="input num" type="number" min="2" data-dmin value="${r.distinct.min}" aria-label="서로 다른 값의 최소 개수"><span>개 이상일 때만</span>`
            : html`<span class="muted small">예: 한 출발지 IP에서 서로 다른 사용자 10개 (패스워드 스프레이)</span>`}</div>
        <div class="sentence-row"><span>같은 대상은</span>${unitInput('cooldown_sec', r.cooldown_sec)}<span>동안 다시 알리지 않음</span></div>`)}` : ''}

      ${section('해결 방식', html`
        <select class="select" data-resolve aria-label="해결 방식">
          <option value="manual" ${resolveOf(r) === 'manual' ? 'selected' : ''}>담당자가 확인 후 해결</option>
          <option value="auto" ${resolveOf(r) === 'auto' ? 'selected' : ''} ${noAuto ? 'disabled' : ''}>${SILENT.has(r.kind) ? '수신이 재개되면' : '조건이 해소되면'} 자동으로 해결하고 해소 통지</option>
        </select>
        <p class="fs-note">${SILENT.has(r.kind) ? '해소 통지는 알림을 받은 곳에만 보냅니다.'
          : r.distinct?.field ? '서로 다른 값 수를 기준으로 하는 규칙은 자동 해결을 사용할 수 없습니다.'
          : r.kind === 'correlation' ? '상관 알림은 자동 해결을 사용할 수 없습니다. 묶인 알림은 각각 따로 처리하세요.'
          : '자동 해결은 건수가 오르내리는 운영 규칙에만 권장합니다. 보안 규칙과 단발성 이벤트(서비스 종료 등)는 담당자가 확인해야 합니다.'}</p>`)}

      ${section('받는 곳', html`
        ${SILENT.has(r.kind) ? '' : html`<select class="select" data-mode aria-label="알림 보내기">
          <option value="active" ${r.mode !== 'observe' ? 'selected' : ''}>바로 보냄</option>
          <option value="observe" ${r.mode === 'observe' ? 'selected' : ''}>관찰: 기록만 하고 보내지 않음</option>
        </select>
        <p class="fs-note">새 규칙은 관찰로 며칠간 오탐을 확인한 뒤 규칙 목록의 '관찰 끝내기'로 전환하는 것을 권장합니다. 사용 중인 규칙을 관찰로 바꾸면 다른 관리자에게 알립니다.</p>`}
        ${config.notifiers.length ? html`<div class="fs-checks">${config.notifiers.map((n) => html`
          <label class="check-row"><input type="checkbox" data-notify="${n.name}" ${r.notify.includes(n.name) ? 'checked' : ''}>${n.name}
            <span class="muted small">${n.type === 'email' ? '메일' : n.type}</span></label>`)}</div>`
          : html`<p class="fs-note">알림 대상이 없습니다. 환경설정에서 수신 그룹이나 외부 연동을 추가하세요.</p>`}`)}

      ${section('태그', html`
        <label class="field"><span>쉼표로 구분</span><input class="input" data-tags value="${r.tags.join(', ')}" placeholder="예: MITRE T1110, ISMS 2.11.3"></label>
        <div class="fs-tags"><span data-tag-view>${r.tags.map(ruleTag)}</span>${rule?.tactics?.length ? html`<span class="muted small" title="상관 알림 집계에 사용하는 전술입니다.">전술: ${rule.tactics.join(' · ')}</span>` : ''}</div>`)}

      ${NO_LOG_TEST.has(r.kind) ? '' : section('로그 하나로 시험', html`
        <p class="fs-note">로그 한 건이 조건에 맞는지 조건별로 표시합니다. 건수·기간은 확인하지 않습니다.</p>
        <div class="sentence-row"><input class="input mono fs-path" data-test-id inputmode="numeric" placeholder="이벤트 번호" aria-label="이벤트 번호" value="${test.id}">
          <button type="button" class="btn" data-test-run>시험</button></div>
        <details ${test.open ? 'open' : ''}><summary>원본 JSON 붙여넣기 (이벤트 상세의 원본 JSON 탭에서 복사)</summary>
          <textarea class="input mono" data-test-sample rows="6" aria-label="원본 JSON" placeholder='{"log_source": "winevtlog", "EventID": 4625, "Channel": "Security", ...}'>${test.sample}</textarea></details>
        <div data-test-out>${test.out}</div>`)}`;
    bind();
    mountQuery();
    refresh();
  }

  // 상관 알림 (B-67 2단계): 볼 개체·기간·전술 기준, 그리고 지금 규칙들이 덮는 전술(규칙 태그에서 — 태그가 없으면 세지 않는다)
  function correlationSection() {
    const fed = config.rules.filter((x) => x.enabled && (x.kind === 'count' || x.kind === 'new_terms'));
    const withTactics = fed.filter((x) => x.tactics?.length);
    const unknown = fed.filter((x) => x.unknown_tactic_tags?.length);
    return section('상관 조건', html`
      <p class="fs-note">다른 규칙의 알림을 PC·계정·IP별로 묶어, 태그의 MITRE 전술 수가 기준 이상이면 알립니다.
        규칙 하나는 전술 하나로만 세며, 관찰 모드·무음 중 알림과 SYSTEM 등 기본 계정은 제외합니다.</p>
      <div class="field"><span>대상 개체</span><div class="chips">${ENTITIES.map(([k, l]) => html`
        <button type="button" class="chip ${r.entities.includes(k) ? 'on' : ''}" aria-pressed="${r.entities.includes(k)}" data-entity="${k}">${l}</button>`)}</div></div>
      <div class="sentence-row">${unitInput('window_sec', r.window_sec)}<span>안에 서로 다른 전술</span>
        ${num('min_tactics', r.min_tactics, 2, 8)}<span>개 이상이면 알림</span></div>
      <div class="sentence-row"><span>같은 대상은</span>${unitInput('cooldown_sec', r.cooldown_sec)}<span>동안 다시 알리지 않음 (위 기간 이상)</span></div>
      <label class="field"><span>계정·IP로만 묶는 서버 (쉼표로 구분, 도메인 컨트롤러 권장)</span>
        <input class="input mono" data-hub-hosts value="${r.hub_hosts.join(', ')}" placeholder="예: DC-*, AD01"></label>
      <details><summary>전술 태그가 있는 규칙 ${fmtNum(withTactics.length)}개 / 사용 중 ${fmtNum(fed.length)}개</summary>
        <ul class="fs-list">${withTactics.map((x) => html`<li>${x.name}: ${x.tactics.join(' · ')}</li>`)}</ul></details>
      ${unknown.length ? html`<p class="callout warn">전술을 알 수 없어 집계하지 않는 MITRE 태그: ${unknown.map((x) => `${x.name} (${x.unknown_tactic_tags.join(', ')})`).join(', ')}</p>` : ''}`);
  }

  // 검색 문장 칸: 틀린 동안에는 저장·미리보기를 막는다 (서버도 ConfigError 로 거절하지만 위치를 먼저 보여 준다)
  let queryValid = true;
  let saving = false;   // 저장 요청 중에는 문장을 고쳐도 단추를 다시 켜지 않는다
  function mountQuery() {
    const el = body.querySelector('[data-rule-query]');
    if (!el) {   // 문장을 쓰지 않는 규칙(수신 끊김) — 앞에서 적던 틀린 문장이 저장을 막지 않게
      queryValid = true;
      body.querySelectorAll('[data-save], [data-preview]').forEach((b) => { b.disabled = saving && b.hasAttribute('data-save'); b.title = ''; });
      return;
    }
    queryBox(el, {
      value: r.match.query ?? '',
      label: '규칙 검색 문장',
      staleNote: false,
      placeholder: '예: -user:svc_backup "잘못된 암호"',
      fieldBudget: () => 10 - r.fields.filter(([k, v]) => k.trim() && String(v).trim()).length,
      onCommit: () => {},
      onAnalyze: (terms, text) => {
        queryValid = Boolean(terms);
        setMatch('query', (text ?? '').trim());
        body.querySelectorAll('[data-save], [data-preview]').forEach((b) => {
          b.disabled = !queryValid || (saving && b.hasAttribute('data-save'));
          b.title = queryValid ? '' : '검색 문장의 오류를 수정하세요.';
        });
        if (body.querySelector('[data-sig]')) refresh();
      },
    });
  }

  function refresh() {
    const text = signature(view());
    const sig = body.querySelector('[data-sig]');
    if (sig.textContent !== text) sig.innerHTML = signatureView(text);
    body.querySelector('[data-sentence]').textContent = sentence(view());
    // 계산한 뒤 조건을 바꾸면 지난 숫자를 흐리게 — 옛 결과가 지금 조건의 것으로 읽히지 않게
    body.querySelector('[data-forecast]').classList.toggle('stale', Boolean(forecast.key) && forecast.key !== forecastKey());
  }

  function setMatch(key, value) {
    if (value) r.match[key] = value; else delete r.match[key];
  }

  function bind() {
    body.querySelectorAll('[data-k]').forEach((el) => el.addEventListener('input', () => {
      const k = el.dataset.k;
      r[k] = k === 'min_tactics' ? Math.min(8, Math.max(2, Number(el.value) || 3))
        : ['threshold', 'burst', 'max_terms'].includes(k) ? Math.max(1, Number(el.value) || 1)
        : k === 'sid' ? (el.value.trim() ? Number(el.value) : null) : el.value;
      if (k === 'group_by') render(); else refresh();
    }));
    body.querySelector('[data-dfield]')?.addEventListener('change', (e) => {
      r.distinct = e.target.value ? { field: e.target.value, min: r.distinct?.min ?? 10 } : null;
      if (r.distinct && r.resolve === 'auto') r.resolve = '';   // 서로 다른 값 수 규칙은 자동 해결할 수 없다
      render();
    });
    body.querySelector('[data-resolve]').addEventListener('change', (e) => { r.resolve = e.target.value; refresh(); });
    body.querySelector('[data-mode]')?.addEventListener('change', (e) => { r.mode = e.target.value; refresh(); });
    body.querySelector('[data-test-id]')?.addEventListener('input', (e) => { test.id = e.target.value; });
    body.querySelector('[data-test-sample]')?.addEventListener('input', (e) => { test.sample = e.target.value; });
    body.querySelector('[data-test-sample]')?.closest('details').addEventListener('toggle', (e) => { test.open = e.target.open; });
    body.querySelector('[data-test-run]')?.addEventListener('click', async () => {
      const out = body.querySelector('[data-test-out]');
      const text = body.querySelector('[data-test-sample]').value.trim();
      const id = Number(body.querySelector('[data-test-id]').value.trim());
      let sample = null;
      if (text) {
        try { sample = JSON.parse(text); } catch { out.innerHTML = errorBox(new Error('JSON 형식이 아닙니다. 원본을 다시 붙여 넣으세요.')); return; }
      } else if (!Number.isInteger(id) || id <= 0) {
        out.innerHTML = errorBox(new Error('이벤트 번호를 입력하거나 원본을 붙여 넣으세요.'));
        return;
      }
      await runTest(out, sample ? { rule: payload(), sample } : { rule: payload(), event_id: id });
      test.out = raw(out.innerHTML);
    });
    body.querySelector('[data-dmin]')?.addEventListener('input', (e) => {
      r.distinct.min = Math.max(2, Number(e.target.value) || 2);
      refresh();
    });
    body.querySelectorAll('[data-num], [data-unit]').forEach((el) => el.addEventListener('input', () => {
      const name = el.dataset.num || el.dataset.unit;
      const n = Math.max(1, Number(body.querySelector(`[data-num="${name}"]`).value) || 1);
      r[name] = n * unitSize(body.querySelector(`[data-unit="${name}"]`).value);
      refresh();
    }));
    body.querySelectorAll('[data-m]').forEach((el) => el.addEventListener('input', () => { setMatch(el.dataset.m, el.value.trim()); refresh(); }));
    body.querySelectorAll('[data-sev] button').forEach((b) => b.addEventListener('click', () => {
      r.severity = b.dataset.v;
      body.querySelectorAll('[data-sev] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
      refresh();
    }));
    body.querySelectorAll('[data-kind] button').forEach((b) => b.addEventListener('click', () => {
      r.kind = b.dataset.v;
      if ((r.kind === 'new_terms' || r.kind === 'correlation') && r.resolve === 'auto') r.resolve = '';   // 사람이 해결
      if (r.kind === 'correlation' && r.window_sec < 600) {   // 상관 알림 기간은 10분~하루 — 건수 규칙의 5분 기본값을 1시간으로
        r.window_sec = 3600;
        r.cooldown_sec = Math.max(r.cooldown_sec, 3600);
      }
      render();
      Object.assign(forecast, { state: 'idle', data: null, error: null, seq: forecast.seq + 1 });   // 세는 것이 달라졌다 — 앞 방식의 결과와 안내를 남기지 않는다
      drawForecast();
    }));
    body.querySelectorAll('[data-term]').forEach((b) => b.addEventListener('click', () => {
      const k = b.dataset.term;
      r.terms = r.terms.includes(k) ? r.terms.filter((x) => x !== k) : r.terms.length < 3 ? [...r.terms, k] : r.terms;
      render();
    }));
    body.querySelectorAll('[data-entity]').forEach((b) => b.addEventListener('click', () => {
      const k = b.dataset.entity;
      r.entities = r.entities.includes(k) ? r.entities.filter((x) => x !== k) : ENTITIES.map(([e]) => e).filter((e) => e === k || r.entities.includes(e));
      render();
    }));
    body.querySelector('[data-term-add]')?.addEventListener('click', () => {
      const path = body.querySelector('[data-term-path]').value.trim().replace(/^f\./, '');
      if (path && r.terms.length < 3 && !r.terms.includes(`f.${path}`)) { r.terms = [...r.terms, `f.${path}`]; render(); }
    });
    body.querySelector('[data-enabled]').addEventListener('click', (e) => {
      r.enabled = !r.enabled;
      e.currentTarget.classList.toggle('on', r.enabled);
      e.currentTarget.setAttribute('aria-checked', String(r.enabled));
      refresh();
    });
    const toggleList = (attr, key) => body.querySelectorAll(`[${attr}]`).forEach((b) => b.addEventListener('click', () => {
      const set = new Set(list(r.match[key]));
      const v = b.getAttribute(attr);
      set.has(v) ? set.delete(v) : set.add(v);
      b.classList.toggle('on', set.has(v));
      b.setAttribute('aria-pressed', String(set.has(v)));
      setMatch(key, [...set].sort().join(','));
      refresh();
    }));
    toggleList('data-cat', 'category');
    toggleList('data-lvl', 'level');
    // 원본 필드 조건
    body.querySelectorAll('[data-fk]').forEach((el) => el.addEventListener('input', () => { r.fields[el.dataset.fk][0] = el.value; refresh(); }));
    body.querySelectorAll('[data-fv]').forEach((el) => el.addEventListener('input', () => { r.fields[el.dataset.fv][1] = el.value; refresh(); }));
    body.querySelectorAll('[data-fdel]').forEach((b) => b.addEventListener('click', () => { r.fields.splice(Number(b.dataset.fdel), 1); render(); }));
    body.querySelector('[data-fadd]')?.addEventListener('click', () => {
      r.fields.push(['', '']);
      render();
      body.querySelector(`[data-fk="${r.fields.length - 1}"]`)?.focus();
    });
    body.querySelector('[data-hosts]')?.addEventListener('input', (e) => { r.hosts = list(e.target.value); refresh(); });
    body.querySelector('[data-hub-hosts]')?.addEventListener('input', (e) => { r.hub_hosts = list(e.target.value); refresh(); });
    body.querySelector('[data-channels]')?.addEventListener('input', (e) => { r.channels = list(e.target.value); refresh(); });
    body.querySelector('[data-tags]').addEventListener('input', (e) => {
      r.tags = list(e.target.value);
      body.querySelector('[data-tag-view]').innerHTML = html`${r.tags.map(ruleTag)}`;
      refresh();
    });
    body.querySelectorAll('[data-notify]').forEach((c) => c.addEventListener('change', () => {
      r.notify = [...body.querySelectorAll('[data-notify]:checked')].map((x) => x.dataset.notify);
      refresh();
    }));
  }

  function payload() {
    const { fields, terms, ...rest } = view();
    return r.kind === 'new_terms' ? { ...rest, fields: terms } : rest;
  }

  // ---- 최근 24시간 예상 알림 횟수. 고칠 때마다 저절로 계산하지 않는다 — 하루 치 로그를 훑는 쿼리이고, 계정·IP 로 묶으면 접속기록이 남는다
  const forecast = { state: 'idle', key: '', data: null, error: null, seq: 0 };
  const forecastKey = () => { const now = payload(); return JSON.stringify(FORECAST_KEYS.map((k) => now[k])); };

  /** 미리보기 응답 → 배너 {n, unit, title, text, tone, table}. tone: '' | 'warn'(너무 많음) | 'zero'(맞는 것이 없음) */
  function forecastOf(p) {
    if (p.kind === 'agent_silent' || p.kind === 'stream_silent') {
      const pc = p.kind === 'agent_silent';
      return { n: p.silent.length, unit: pc ? '대' : '개', title: pc ? '현재 수신이 끊긴 PC' : '현재 수신이 끊긴 채널',
        text: p.silent.length ? html`<span class="mono">${(pc ? p.silent.map((s) => s.host) : p.silent.slice(0, 20).map((s) => `${s.host} ${s.channel}`)).join(', ')}</span>${!pc && p.silent.length > 20 ? ` 외 ${fmtNum(p.silent.length - 20)}` : ''}`
          : pc ? '모든 대상 PC에서 수신 중입니다.' : '모든 대상 채널에서 수신 중입니다.' };
    }
    if (p.kind === 'new_terms') {
      const full = p.total > p.max_terms * 0.8;
      return { n: p.new, unit: '개', title: `최근 ${p.hours}시간에 처음 발생한 조합`, tone: p.new > p.burst || full ? 'warn' : '',
        text: [`이전 ${p.lookback_days}일 포함 조합 ${fmtNum(p.total)}개 (상한 ${fmtNum(p.max_terms)}).`,
          p.new > p.burst ? `새 조합이 하루 ${fmtNum(p.new)}개로 많습니다(묶음 기준 ${fmtNum(p.burst)}개). 조건을 좁히거나 볼 값을 줄이세요.` : '',
          full ? '조합 수가 상한에 가깝습니다. 상한을 넘으면 새 값을 저장하지 못하고 규칙 오류가 발생합니다.' : '',
          `이전 ${p.lookback_days}일을 학습한 것으로 가정한 근사치이며, 실제 학습 기간은 ${fmtSec(r.learn_sec)}입니다.`].filter(Boolean).join(' '),
        table: p.items.length ? html`<thead><tr>${p.fields.map((k) => html`<th>${termLabel(k)}</th>`)}<th>처음 본 시각</th><th class="r">건수</th></tr></thead>
          <tbody>${p.items.map((i) => html`<tr>${i.values.map((v) => html`<td class="mono">${v}</td>`)}<td class="nowrap">${ts(i.first, { seconds: false })}</td><td class="r mono">${fmtNum(i.n)}</td></tr>`)}</tbody>` : null };
    }
    if (p.kind === 'correlation') {
      const unknown = p.rules.filter((x) => x.unknown.length);
      const noisy = p.total > NOISY_PER_DAY;
      return { n: p.total, unit: '회', title: `최근 ${p.hours}시간 예상 알림`, tone: noisy ? 'warn' : p.total ? '' : 'zero',
        text: [p.total ? '' : '기준에 해당하는 개체가 없습니다.', noisy ? '알림이 많습니다. 기간을 줄이거나 전술 기준을 높이세요.' : '',
          `집계한 알림 ${fmtNum(p.alerts)}건${p.truncated ? '(일부)' : ''}, 전술 태그가 있는 사용 중 규칙 ${fmtNum(p.rules.filter((x) => x.tactics.length).length)}개. 관찰 모드·무음 중 알림은 제외한 근사치입니다.`,
          unknown.length ? `전술을 알 수 없어 집계하지 않는 MITRE 태그: ${unknown.map((x) => `${x.name} (${x.unknown.join(', ')})`).join(', ')}` : ''].filter(Boolean).join(' '),
        table: p.items.length ? html`<thead><tr><th>개체</th><th>전술</th><th class="r">알림</th><th>처음 ~ 마지막</th></tr></thead>
          <tbody>${p.items.map((i) => html`<tr><td class="mono">${i.key}</td><td>${i.tactics.join(' → ')}</td><td class="r mono">${fmtNum(i.alerts)}</td>
            <td class="nowrap">${ts(i.first, { seconds: false })} ~ ${ts(i.last, { seconds: false, date: false })}</td></tr>`)}</tbody>` : null };
    }
    const noisy = p.fires > NOISY_PER_DAY;
    return { n: p.fires, unit: '회', title: '최근 24시간 예상 알림', tone: noisy ? 'warn' : p.matched ? '' : 'zero',
      text: p.matched === 0 ? '최근 24시간에 조건에 맞는 로그가 없습니다. 필드 이름과 값을 확인하세요.'
        : [`조건에 맞는 로그 ${fmtNum(p.matched)}건, 대상 ${fmtNum(p.targets)}개.`, p.fires ? '' : '발생 기준에는 미치지 않습니다.',
          noisy ? '알림이 많습니다. 기준 건수를 높이거나 기간·조건을 좁히세요.' : ''].filter(Boolean).join(' '),
      table: p.groups.length ? html`<thead><tr><th>${GROUP_BY.find(([k]) => k === r.group_by)?.[1] ?? r.group_by}</th><th class="r">예상 알림</th><th class="r">${p.distinct ? '구간 최대 서로 다른 값 수' : '구간 최대 건수'}</th></tr></thead>
        <tbody>${p.groups.map((g) => html`<tr><td class="mono">${g.key || '(전체)'}</td><td class="r mono">${fmtNum(g.fires)}</td><td class="r mono">${fmtNum(g.max)}</td></tr>`)}</tbody>` : null };
  }

  function drawForecast() {
    const box = body.querySelector('[data-forecast]');
    const { state, data, error } = forecast;
    const f = state === 'done' ? forecastOf(data) : null;
    box.className = `fc ${f ? f.tone ?? '' : state === 'error' ? 'idle bad' : 'idle'}`;
    const live = SILENT.has(r.kind);   // 끊김 규칙은 지난 24시간이 아니라 지금 끊긴 것을 센다
    box.innerHTML = html`
      ${f ? html`<div class="fc-n mono">${fmtNum(f.n)}<small>${f.unit}</small></div>` : ''}
      <div class="fc-text"><b>${f?.title ?? (live ? '현재 수신 끊김' : '최근 24시간 예상 알림')}${f?.tone ? html` <span class="tag ${f.tone === 'warn' ? 'warn' : 'dashed'}">${f.tone === 'warn' ? '과다' : '일치 없음'}</span>` : ''}</b>
        <span class="fc-stale">조건이 바뀌었습니다. 다시 계산하세요.</span>
        <span class="fc-why">${f ? f.text : state === 'loading' ? '계산 중입니다.' : state === 'error' ? error.message
          : live ? '지금 이 규칙에 해당하는 대상을 확인합니다.' : `최근 24시간 ${r.kind === 'correlation' ? '알림' : '로그'}에 이 조건을 적용해 예상 횟수를 계산합니다.`}</span></div>
      <button type="button" class="btn" data-preview ${state === 'loading' || !queryValid ? 'disabled' : ''}>${icon(state === 'idle' ? 'play' : 'reset')}${state === 'idle' ? '계산' : '다시 계산'}</button>
      ${f?.table ? html`<details><summary>${p24(data)}</summary><div class="table-wrap"><table class="table no-stack">${f.table}</table></div></details>` : ''}`;
    box.querySelector('[data-preview]').addEventListener('click', preview);
  }
  const p24 = (p) => (p.kind === 'count' || !p.kind ? `대상별 상위 ${fmtNum(p.groups.length)}개` : p.kind === 'new_terms' ? `새 조합 ${fmtNum(p.items.length)}개 보기` : `개체 ${fmtNum(p.items.length)}개 보기`);

  async function preview() {
    const seq = ++forecast.seq;
    const key = forecastKey();
    Object.assign(forecast, { state: 'loading', key });
    drawForecast();
    let next;
    try {
      next = { state: 'done', data: await api.send('POST', '/api/alerts/rules/preview', { rule: payload() }) };
    } catch (err) {
      next = { state: 'error', error: err };
    }
    if (seq !== forecast.seq) return;
    const again = document.activeElement?.closest?.('[data-forecast]') || document.activeElement === document.body;
    Object.assign(forecast, next);
    drawForecast();
    refresh();   // 기다리는 동안 조건을 고쳤으면 흐리게
    if (again) body.querySelector('[data-preview]')?.focus({ preventScroll: true });
  }

  async function save() {
    const msg = body.querySelector('[data-msg]');
    const btn = body.querySelector('[data-save]');
    if (!queryValid) return;
    saving = true;
    btn.disabled = true;
    try {
      const res = await api.send('PUT', '/api/alerts/rules', { original: isNew ? null : rule.name, rule: payload() });
      msg.innerHTML = html`<div class="callout good">${icon('check')} 저장했습니다. SID <span class="mono">${res.sid}</span></div>`;
      setTimeout(() => { closeDrawer(); onSaved?.(); }, 600);
    } catch (err) {
      msg.innerHTML = errorBox(err);
      saving = false;
      btn.disabled = !queryValid;
    }
  }

  async function remove() {
    const ok = await confirmModal({
      title: '규칙 삭제',
      message: `'${rule.name}' 규칙을 삭제하시겠습니까?\n삭제하면 되돌릴 수 없습니다. 중지만 하려면 '규칙 사용'을 끄세요.`,
      danger: true,
      confirmText: '삭제',
    });
    if (!ok) return;
    try {
      await api.send('DELETE', `/api/alerts/rules/${encodeURIComponent(rule.name)}`);
      closeDrawer();
      onSaved?.();
      toast(`'${rule.name}' 규칙을 삭제했습니다.`, { type: 'success' });
    } catch (err) {
      body.querySelector('[data-msg]').innerHTML = errorBox(err);
      toast(err.message, { type: 'error' });
    }
  }

  frame();
  render();
}
