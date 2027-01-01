// 알림 공용 표시: 처리 상태·전송 상태, 조건 요약 문구, 알림 상세 패널.
// 패널은 판단하는 순서로: 무슨 일이 어디서 몇 건(머리) → 지금 할 일(단계·단추) → 근거(값·로그·관련 알림·조사 절차) → 고칠 수 없는 처리 기록.
import * as api from './api.js';
import { can } from './auth.js';
import { closeDrawer, openDrawer, openEvent } from './drawer.js';
import { EVENT_HEAD, bindRows, eventRow } from './eventtable.js';
import { categoryLabel, levelLabel, severityBadge, sourceLabel } from './levels.js';
import { describe } from './querybox.js';
import { foldParams, formatTerm, parseTerms } from './querylang.js';
import { ENTITY_LABELS, entityHash, errorBox, fmtDuration, fmtNum, fmtRelative, fmtTime, html, mono, qs, ruleTag, stepper, toast, ts, visible } from './util.js';

// [상세에 쓰는 이름, 목록에서 받는 곳 뒤에 붙이는 말] — 전송된 것은 목록에서 받는 곳 이름만 (정상은 말하지 않는다)
const DELIVERY = {
  sent: ['전송됨', ''],
  pending: ['전송 대기', '대기'],   // 전송기가 곧 보낸다 (ADR-045). 잡고 보내는 중이면 claimed_at
  failed: ['실패, 재시도 예정', '실패, 재시도 예정'],
  gave_up: ['실패, 재시도 중단', '전송 실패'],
  skipped: ['건너뜀', '건너뜀'],   // 사유(받을 최소 수준 미달, 무음)는 last_error 에
};

// 처리 상태 (server: alerts.status) — 확인은 알림을 볼 수 있으면 누구나, 해결·다시 열기·무음은 alerts.handle
export const ALERT_STATUS = { open: '처리 안 됨', acked: '확인함', resolved: '해결됨' };
const NOTE_ACTIONS = { note: '메모', ack: '확인', resolve: '해결', reopen: '다시 열기', auto_resolve: '자동 해결', escalate: '다시 알림', ack_timeout: '확인 시간 초과' };
// 에스컬레이션 (B-43): 전송 행의 action 'escalate:<초>:<acked|resolved>'
const isEscalation = (d) => (d.action || '').startsWith('escalate:') || (d.action || '').startsWith('acktimeout:');
// 종료 분류 (B-44) — 해결할 때 필수. auto 는 엔진의 자동 해소 (server: alerts/message.RESOLUTION_LABELS)
export const RESOLUTIONS = {
  tp_malicious: ['정탐: 의심 행위', '정탐'], tp_expected: ['정탐: 예상된 관리 작업', '정탐(예상)'],
  fp_rule: ['오탐: 규칙 문제', '오탐'], fp_data: ['오탐: 데이터 문제', '오탐(데이터)'], undetermined: ['판단 불가', '판단 불가'],
  auto: ['자동 해소', '자동'],
};
/** 해결 양식의 종료 분류 칸 (고르기 전에는 비어 있음 — 기본값으로 대충 닫지 않게) */
export function resolutionSelect(attr = 'data-resolution') {
  return html`<select class="select" ${attr === 'data-resolution' ? html`data-resolution` : html`data-bulk-resolution`} aria-label="종료 분류">
    <option value="">종료 분류 선택</option>
    ${Object.entries(RESOLUTIONS).filter(([k]) => k !== 'auto').map(([k, [label]]) => html`<option value="${k}">${label}</option>`)}</select>`;
}
export const SILENCE_DURATIONS = [[3600, '1시간'], [4 * 3600, '4시간'], [86400, '1일'], [3 * 86400, '3일']];

/** 처리 상태: 모양 표시(채움 = 처리 안 됨, 반 = 확인함, 빈 칸 = 해결됨)와 글자. 배지가 아니라 글이다 */
export function statusMark(a) {
  const auto = a.status === 'resolved' && a.auto_resolved;   // 조건이 풀려 엔진이 해결 (B-35 2단계)
  const who = auto ? '조건 해소' : a.status === 'resolved' ? a.resolved_by : a.status === 'acked' ? a.acked_by : '';
  const kind = RESOLUTIONS[a.resolution]?.[0];
  const tip = who ? `${who} · ${fmtTime(a.status === 'resolved' ? a.resolved_at : a.acked_at)}${kind ? ` · ${kind}` : ''}` : '';
  return html`<span class="ast ${a.status}" title="${tip}">${ALERT_STATUS[a.status] ?? a.status}</span>`;
}

/** 종료 분류의 짧은 이름: '정탐(예상)' · '자동' */
export const resolutionText = (a) => (a.status !== 'resolved' ? '' : a.auto_resolved ? RESOLUTIONS.auto[1] : RESOLUTIONS[a.resolution]?.[1] ?? '');

const observedTag = () => html`<span class="tag dashed" title="관찰 모드 규칙: 기록만 하고 보내지 않음">관찰</span>`;

/** 보내지 않은 까닭: 무음·관찰 (점선) */
export const alertFlags = (a) => html`${a.silence_id ? html` <span class="tag dashed" title="무음 #${a.silence_id}: 알림을 보내지 않음">무음</span>` : ''}${a.observed ? html` ${observedTag()}` : ''}`;

/** 상태 + 종료 분류 + 무음·관찰을 한 번에 (대시보드 위젯·개체 페이지·관련 알림) */
export function statusChip(a) {
  const kind = resolutionText(a);
  return html`${statusMark(a)}${kind ? html` <span class="muted">${kind}</span>` : ''}${alertFlags(a)}`;
}

/** 무음 범위 문구: "로그온 실패 · PC-01" / "모든 규칙 · 모든 대상" */
export function silenceScope(s) {
  return `${s.rule ?? '모든 규칙'} · ${s.group_key == null ? '모든 대상' : s.group_key || '(대상 없음)'}`;
}

/** 같은 규칙·대상의 앞 알림과의 관계, 이 알림 뒤 이어진 이벤트, 지연 수신 (B-35) — 문장 목록. 서버 message.py 의 문구와 같은 뜻 */
function lifecycle(alert, p) {
  const lines = [];
  if (p.recurred) lines.push(`해결된 알림(#${p.previous_id}) 이후 다시 발생했습니다.`);
  else if (p.previous_id) lines.push(`지난 알림(#${p.previous_id}, ${fmtTime(p.previous_fired_at)}) 이후 이 대상의 이벤트 ${fmtNum(p.since_previous || 0)}건`);
  const f = alert.followup;
  if (f?.n) lines.push(`이 알림 이후 같은 조건의 이벤트 ${fmtNum(f.n)}건 추가 수신 · 마지막 ${fmtRelative(f.last_at)}`);
  if (p.kind === 'count' && p.first_event_at && p.window_sec) {
    const lag = (new Date(p.fired_at) - new Date(p.first_event_at)) / 1000;
    if (lag > Math.max(2 * p.window_sec, p.window_sec + 3600)) {
      lines.push(`지연 수신된 로그 포함 · 발생 시각 ${fmtTime(p.first_event_at)} ~ ${fmtTime(p.last_event_at)}. 에이전트를 새로 설치했거나 전송이 밀린 PC의 지난 로그일 수 있습니다. 아니면 PC 시계를 확인하세요.`);
    }
  }
  return lines;
}

/** 전송 한 건의 상태: [이름, 목록에 쓰는 짧은 말, 덧붙일 말(다음 시도·묶음)] */
function deliveryState(d) {
  const [label, short] = d.claimed_at ? ['전송 중', '전송 중'] : DELIVERY[d.status] ?? [d.status, d.status];
  const held = d.status === 'pending' && !d.claimed_at && d.next_attempt_at && new Date(d.next_attempt_at) > Date.now();
  const next = d.status === 'failed' && d.next_attempt_at ? ` · 다음 시도 ${fmtTime(d.next_attempt_at, { date: false })}`
    : held ? ` · ${fmtTime(d.next_attempt_at, { date: false })}에 묶어 전송 예정` : d.batch_size > 1 ? ` · ${d.batch_size}건 묶음` : '';
  return [label, short, next];
}

/** 목록의 전송 칸: 받는 곳 이름. 전송됐으면 흐린 이름뿐이고, 실패·대기만 말을 붙인다 */
export function deliveryChips(deliveries = []) {
  if (!deliveries.length) return html`<span class="muted">보낸 곳 없음</span>`;
  return html`${deliveries.map((d) => {
    const [label, short, next] = deliveryState(d);
    const what = d.action === 'resolve' ? '해소 통지 ' : isEscalation(d) ? '다시 알림(에스컬레이션) ' : '';   // 해소 통지 (B-35 2단계)
    return html`<span class="dlv ${d.status}" title="${d.notifier}: ${what}${label}${next}${d.last_error ? `: ${d.last_error}` : ''}"><span class="dlv-to">${d.notifier}${d.action === 'resolve' ? ' 해소 통지' : isEscalation(d) ? ' 다시 알림' : ''}</span> ${short ? html`<span class="dlv-st">${short}</span>` : html`<span class="sr-only">${label}</span>`}</span>`;
  })}`;
}

/** 상세의 전송 결과: 받는 곳마다 한 줄, 실패한 까닭은 아래 줄에 */
function deliveryList(deliveries) {
  if (!deliveries.length) return html`<span class="muted">보낸 기록 없음. 받는 곳이 없거나 무음·관찰 중에 발생한 알림입니다.</span>`;
  return html`<ul class="dlv-list">${deliveries.map((d) => {
    const [label, , next] = deliveryState(d);
    const after = () => fmtDuration(Number(d.action.split(':')[1]));
    const what = d.action === 'resolve' ? '해소 통지' : !isEscalation(d) ? ''
      : d.action.startsWith('acktimeout:') ? `다시 알림(확인한 뒤 ${after()} 미해결)` : `다시 알림(${after()} ${d.action.endsWith(':acked') ? '미확인' : '미해결'})`;
    return html`<li><b>${d.notifier}</b> <span class="dlv ${d.status}">${label}${next}</span> ${d.sent_at ? ts(d.sent_at) : ''}
      <span class="muted">${[what, d.attempts > 1 ? `시도 ${fmtNum(d.attempts)}회` : ''].filter(Boolean).join(' · ')}</span>
      ${d.last_error ? html`<span class="dlv-why">${d.last_error}</span>` : ''}</li>`;
  })}</ul>`;
}

export const GROUP_LABELS = {
  host: 'PC', channel: '채널', provider: '공급자', source: '소스', event_id: '이벤트 ID', level: '수준',
  category: '분류', user: '사용자', account: '계정', ip: '출발지 IP', none: '',
};

export function matchText(match = {}) {
  const parts = Object.entries(match).map(([k, v]) => {
    if (k === 'level') return `수준 ${v.split(',').map((x) => levelLabel(Number(x))).join('·')}`;
    if (k === 'event_id') return `이벤트 ${v}`;
    if (k === 'channel') return `채널 ${v}`;
    if (k === 'host') return `PC ${v}`;
    if (k === 'source') return v.split(',').map(sourceLabel).join('·');
    if (k === 'category') return v.split(',').map(categoryLabel).join('·');
    if (k === 'user') return `사용자 ${v}`;
    if (k === 'ip') return `IP ${v}`;
    if (k === 'provider') return `공급자 ${v}`;
    if (k === 'q') return `"${v}" 포함`;
    if (k === 'saved') return `저장한 검색 '${v}'`;
    if (k === 'query') {
      try { return describe(parseTerms(v)); } catch { return `검색 문장: ${v}`; }
    }
    return `${k.replace(/^f\./, '')} = ${v}`;
  });
  return parts.join(', ') || '모든 이벤트';
}

/** 검색 문장의 조건 하나를 키·값 색으로 (검색 칸·원본 JSON 과 같은 --syn-* 색) */
function termView(t) {
  const text = formatTerm(t);
  const body = t.neg ? text.slice(1) : text;
  const key = t.key === 'msg' && t.values.length === 1 ? '' : t.key === 'f' ? `f.${t.path.join('.')}` : t.key;
  const value = key ? body.slice(key.length + 1) : body;
  const view = html`${t.neg ? html`<i class="neg">-</i>` : ''}${key ? html`<i class="key">${key}</i><i class="op">:</i>` : ''}<i class="${/^[\d.,]+$/.test(value) ? 'num' : 'str'}">${value}</i>`;
  return text.length <= 20 ? html`<span class="nowrap">${view}</span>` : view;   // 'level:' 과 '오류' 가 두 줄로 갈리지 않게
}

/** 검색 문장 → 고정폭·구문 색. 읽지 못하는 문장은 글 그대로 */
export function queryView(text) {
  let terms = null;
  try { terms = parseTerms(text); } catch { /* 옛 규칙의 틀린 문장도 글로는 보인다 */ }
  return html`<code class="q-view">${terms ? terms.map((t, i) => html`${i ? ' ' : ''}${termView(t)}`) : text}</code>`;
}

/** 규칙 조건 → 검색 칸에 그대로 쓸 수 있는 문장. 문장으로 옮길 수 없는 조건만 우리말로 덧붙인다. 전체 뜻은 부르는 쪽의 title(matchText) */
export function conditionView(match = {}) {
  const { saved, ...conditions } = match;
  const { query, rest } = foldParams(conditions);
  const left = { ...(saved ? { saved } : {}), ...rest };
  if (!query) return html`${matchText(left)}`;
  return html`${queryView(query)}${Object.keys(left).length ? html` <span>${matchText(left)}</span>` : ''}`;
}

// 상관 알림 (B-67 2단계): 볼 개체 → 'PC·계정·IP'
const ENTITY_WORDS = { host: 'PC', account: '계정', ip: 'IP' };
export const entityText = (kinds = []) => kinds.map((k) => ENTITY_WORDS[k] ?? k).join('·');

const termName = (k) => GROUP_LABELS[k] ?? k.replace(/^f\./, '');

/** 처음 보는 값 알림(B-47)의 한 줄 — 하나면 그 값, 몰려왔으면 몇 개 */
function termsText(t) {
  const days = t.history_days ? `최근 ${fmtNum(t.history_days)}일 동안` : '이전에';
  if (t.items) return `${days} 없던 ${(t.fields ?? []).map(termName).join(' + ')} ${fmtNum(t.count)}개가 한꺼번에 발생해 한 건으로 묶었습니다. 서브넷·계정 일괄 변경 여부를 확인하세요.`;
  const again = t.prev_last_seen ? ` (이전 발생 ${fmtTime(t.prev_last_seen)})` : '';
  return `${days} 없던 ${(t.fields ?? []).map(termName).join(' + ')} 조합이 발생했습니다${again}.`;
}

/** 상관 알림 (B-67 2단계): 전술 흐름(전술 → 그 전술로 센 규칙)과 묶은 알림 목록 — 누르면 그 알림 상세 */
function correlationBlock(c) {
  const steps = c.tactics ?? [];
  const items = c.alerts ?? [];
  return html`<ol class="tactic-steps">${steps.map((t) => html`<li><b>${t.name}</b><span>${t.rule}</span></li>`)}</ol>
    ${items.length ? html`<ul class="rel-list" data-chain>${items.map((a) => relatedRow(a, (a.tactics ?? []).join(' · ')))}</ul>` : ''}
    ${(c.count ?? items.length) > items.length ? html`<p class="ad-note">외 ${fmtNum(c.count - items.length)}건. 전체 목록은 개체 페이지에서 확인하세요.</p>` : ''}`;
}

function termsBlock(t) {
  const fields = t.fields ?? [];
  if (t.items) {
    return html`<div class="table-wrap"><table class="table no-stack"><thead><tr>${fields.map((k) => html`<th>${termName(k)}</th>`)}<th>처음 본 시각</th></tr></thead>
      <tbody>${t.items.map((i) => html`<tr>${i.values.map((v) => html`<td class="mono">${v}</td>`)}<td class="nowrap">${i.first_ts ? ts(i.first_ts) : '–'}</td></tr>`)}</tbody></table></div>
      ${t.count > t.items.length ? html`<p class="ad-note">외 ${fmtNum(t.count - t.items.length)}개. 전체 목록은 이벤트 검색에서 확인하세요.</p>` : ''}`;
  }
  return html`<dl class="kv">${fields.map((k, i) => html`<dt>${termName(k)}</dt><dd><b class="mono">${t.values?.[i] ?? ''}</b></dd>`)}
    ${t.first_ts ? html`<dt>처음 본 시각</dt><dd>${ts(t.first_ts)}</dd>` : ''}${t.host ? html`<dt>PC</dt><dd class="mono">${t.host}</dd>` : ''}</dl>`;
}

/** 서버가 만든 링크(http://주소/#/events?...)를 현재 화면 기준 해시로 */
// 알림의 개체 (B-67): 서버 종류(account) → 개체 페이지 종류(user)
const ENTITY_KIND = { host: 'host', account: 'user', ip: 'ip' };

/** 개체 링크 — 누르면 개체 페이지. entities = {host: [...], account: [...], ip: [...]} */
function entityLinks(entities = {}) {
  return html`${Object.entries(ENTITY_KIND).flatMap(([k, page]) => (entities[k] || []).map((v) => html`<a class="entity"
    href="${entityHash(page, v)}" title="${ENTITY_LABELS[page]} ${v} 알림·로그 보기">${ENTITY_LABELS[page]} <b class="mono">${v}</b></a> `))}`;
}

/** 알림 짧은 표 (개체 페이지, B-67) — 행을 누르면 그 알림 상세(bindAlertRows) */
export function alertRows(items) {
  return html`<div class="table-wrap"><table class="table"><thead><tr><th>심각도</th><th>발생 시각</th><th>처리 상태</th><th>규칙</th><th>대상</th></tr></thead>
    <tbody>${items.map((a) => html`<tr class="clickable" data-alert="${a.id}">
      <td class="nowrap">${severityBadge(a.severity)}</td><td class="nowrap">${ts(a.fired_at)}</td><td class="nowrap">${statusChip(a)}</td>
      <td class="nowrap"><button type="button" class="row-open">${a.rule}</button></td>
      <td class="fill ${mono(a.group_key)}" title="${a.group_key}">${visible(a.group_key) || '–'}${a.terms_host ? html` <span class="muted">· PC ${a.terms_host}</span>` : ''}</td></tr>`)}</tbody></table></div>`;
}

/** alertRows·관련 알림 목록의 행을 누르면 그 알림 상세 (칩 링크는 그대로 개체 페이지로) */
export function bindAlertRows(el, onChange) {
  el.addEventListener('click', (ev) => {
    if (ev.target.closest('a')) return;
    const row = ev.target.closest('[data-alert]');
    if (row) openAlert(Number(row.dataset.alert), { onChange });
  });
}

// 겹친 개체: 종류마다 두 개까지는 값, 넘으면 '계정 7개'(값은 title) — 좁은 패널에서 값이 줄줄이 늘어서지 않게
function sharedSummary(a) {
  return html`${Object.entries(ENTITY_KIND).map(([k, page]) => {
    const values = a[`shared_${k}`] || [];
    if (values.length <= 2) return entityLinks({ [k]: values });
    return html`<span title="${values.join(', ')}">${ENTITY_LABELS[page]} ${fmtNum(values.length)}개</span> `;
  })}`;
}

const RELATED_SHOWN = 5;
const sameSpan = (a) => new Date(a.first_event_at).toDateString() === new Date(a.last_event_at).toDateString();   // 같은 날이면 끝 시각에는 날짜를 되풀이하지 않는다
const sameDay = (at) => new Date(at).toDateString() === new Date().toDateString();

/** 다른 알림 한 줄: 심각도 | 규칙·대상 | 이어진 까닭(겹친 개체·전술) | 시각 | 처리 상태. 대상이 겹친 개체와 같으면 한 번만 쓴다 */
function relatedRow(a, why) {
  const shared = [...(a.shared_host ?? []), ...(a.shared_account ?? []), ...(a.shared_ip ?? [])];
  return html`<li data-alert="${a.id}" title="알림 상세 보기">${severityBadge(a.severity)}
    <span class="rel-what"><button type="button" class="row-open">${a.rule}</button>${a.group_key && !shared.includes(a.group_key) ? html` <span class="mono">${visible(a.group_key)}</span>` : ''}</span>
    <span class="rel-why">${why}</span>
    <time class="ts" title="${fmtTime(a.fired_at)}">${sameDay(a.fired_at) ? fmtTime(a.fired_at, { date: false }) : fmtTime(a.fired_at, { seconds: false })}</time>
    <span class="rel-end">${a.status ? statusMark(a) : ''}${alertFlags(a)}</span>
  </li>`;
}

const relatedList = (items) => html`<ul class="rel-list">${items.map((a) => relatedRow(a, sharedSummary(a)))}</ul>`;

/** 관련 알림 (B-67): 앞뒤 1시간 안에 같은 PC·계정·IP 가 걸린 다른 알림 — 규칙마다 흩어진 한 흐름을 한 곳에서 */
async function relatedSection(box, alert, onChange) {
  let res;
  try {
    res = await api.get(`/api/alerts/${alert.id}/related`);
  } catch (err) {
    box.innerHTML = errorBox(err);
    return;
  }
  const e = res.entities;
  if (!e.host.length && !e.account.length && !e.ip.length) {
    box.innerHTML = html`<p class="ad-note">이 알림에는 PC·계정·IP 값이 없습니다.</p>`;
    return;
  }
  // 몇 건만 펼쳐 둔다 — 장애 때는 스무 건씩 걸려 조사 순서와 처리 기록이 화면 두 장 아래로 밀렸다
  const rest = res.items.length > RELATED_SHOWN + 1 ? res.items.slice(RELATED_SHOWN) : [];
  box.innerHTML = res.items.length ? html`${relatedList(rest.length ? res.items.slice(0, RELATED_SHOWN) : res.items)}
    ${rest.length ? html`<button type="button" class="btn ghost sm rel-more" data-more>나머지 ${fmtNum(rest.length)}건 보기</button>` : ''}
    ${res.truncated ? html`<p class="ad-note">관련도가 높은 ${fmtNum(res.items.length)}건만 표시합니다. 전체 목록은 개체 페이지에서 확인하세요.</p>` : ''}`
    : html`<p class="ad-note">앞뒤 ${fmtDuration(res.window_sec)} 안에 PC·계정·IP가 같은 다른 알림이 없습니다.</p>`;
  box.querySelector('[data-more]')?.addEventListener('click', (ev) => {
    ev.currentTarget.remove();
    const list = box.querySelector('.rel-list');
    const shown = list.children.length;
    list.outerHTML = relatedList(res.items);
    box.querySelectorAll('.row-open')[shown]?.focus();
  });
  bindAlertRows(box, onChange);
}

export function linkHash(link) {
  const i = (link || '').indexOf('#');
  return i >= 0 ? link.slice(i) : '';
}

/**
 * 알림 상세 패널. 처리(확인·해결·다시 열기), 메모, 무음을 여기서 한다.
 * onChange: 처리 상태가 바뀌면 부르는 함수 (목록 새로고침용)
 */
export async function openAlert(id, { onChange } = {}) {
  const body = openDrawer({ title: '알림 상세' });
  body.classList.add('ad');
  body.innerHTML = '<div class="skeleton"></div>';
  const reload = async () => {
    try {
      render(await api.get(`/api/alerts/${id}`));
    } catch (err) {
      body.innerHTML = errorBox(err);
    }
  };

  // 늘 예상되는 대상(백업 계정·업체 IP)이면 규칙 예외로 (B-46) — 묶음 기준 값으로 조건을 미리 채워 예외 탭을 연다
  function exceptionLink(alert, p) {
    if (!can('alerts.manage') || p.kind !== 'count' || !p.group_by || p.group_by === 'none' || !alert.group_key) return '';
    if (p.group_by === 'account') return '';   // account: 예외는 받지 않는다(다른 표기로 비켜 감, B-54) — 표기를 user: 로 직접 쓴다
    const term = p.group_by.startsWith('f.')
      ? formatTerm({ key: 'f', path: p.group_by.slice(2).split('.'), values: [alert.group_key], neg: false })
      : formatTerm({ key: p.group_by, values: [alert.group_key], neg: false, path: [] });
    const href = `#/alerts/exceptions?rule=${encodeURIComponent(alert.rule)}&term=${encodeURIComponent(term)}`;
    return html`<a class="btn ghost" href="${href}" title="이 규칙에서 이 대상을 제외합니다">예외 추가…</a>`;
  }

  /** 처리 단계: 처리 안 됨 → 확인 → 해결, 칸마다 누가·언제 */
  function steps(alert) {
    const by = (who, at) => html`<span class="mono">${who}</span> ${fmtTime(at, { seconds: false })}`;
    const back = alert.notes.filter((n) => n.action === 'reopen' || n.action === 'ack_timeout').at(-1);   // 다시 열린 알림은 언제 누가 되돌렸는지
    const kind = alert.resolution && !alert.auto_resolved ? RESOLUTIONS[alert.resolution]?.[1] : '';
    return stepper([
      { label: ALERT_STATUS.open, note: alert.status === 'open' && back ? html`${NOTE_ACTIONS[back.action]} · ${by(back.author, back.at)}` : html`발생 ${fmtTime(alert.fired_at, { seconds: false })}` },
      { label: '확인', note: alert.acked_by ? by(alert.acked_by, alert.acked_at) : alert.status === 'resolved' ? '확인 단계 없음' : '아직 확인한 사람 없음' },
      { label: kind ? `해결 · ${kind}` : '해결', note: alert.status !== 'resolved' ? '–' : alert.auto_resolved ? html`조건 해소 ${fmtTime(alert.resolved_at, { seconds: false })}` : by(alert.resolved_by, alert.resolved_at) },
    ], { open: 0, acked: 1, resolved: 2 }[alert.status] ?? 0, alert.status === 'resolved' ? 'good' : '');
  }

  /** 처리 기록(원장): 시각 → 행위 → 사람 → 내용. 서버가 수정·삭제를 막는다(alert_notes 트리거) */
  function ledger(alert) {
    return html`<li><time class="ts">${fmtTime(alert.fired_at)}</time><span class="tl-act fired">발생</span><span class="tl-who muted">알림 엔진</span></li>
      ${alert.notes.map((n) => html`<li><time class="ts">${fmtTime(n.at)}</time><span class="tl-act ${n.action}">${NOTE_ACTIONS[n.action] ?? n.action}</span>
        <span class="tl-who"><span class="mono">${n.author}</span>${n.action === 'resolve' && RESOLUTIONS[n.resolution] ? html` <span class="tag">${RESOLUTIONS[n.resolution][0]}</span>` : ''}</span>
        ${n.text ? html`<div class="tl-text">${n.text}</div>` : ''}</li>`)}`;
  }

  // 메모를 남기면 원장만 다시 그린다 — 통째로 그리면 펼친 플레이북과 다른 칸에 적던 답이 사라졌다
  async function refreshLedger(id) {
    onChange?.();
    try {
      const alert = await api.get(`/api/alerts/${id}`);
      const log = body.querySelector('[data-log]');
      if (log) log.innerHTML = ledger(alert);
    } catch (err) {   // 저장은 이미 끝났다 — 저장 실패로 보이면 다시 눌러 고칠 수 없는 기록이 두 번 남는다(검토에서 재현)
      toast(`기록은 저장했습니다. 처리 기록을 새로 불러오지 못했습니다: ${err.message}`, { type: 'warning', duration: 8000 });
    }
  }

  /** 머리의 둘째 줄: 대상 다음에 올 '얼마나'(what)와 기준(note), 본문 첫 줄에 둘 설명(text) */
  function headline(alert, p) {
    const over = fmtDuration(p.window_sec ?? 0);
    if (p.kind === 'agent_silent') return { what: `${over} 이상 로그·하트비트 수신 없음` };
    if (p.kind === 'stream_silent') {
      return { what: `${over} 넘게 로그 수신 없음`, note: p.stream?.per_day ? `평소 하루 ${fmtNum(p.stream.per_day)}건` : '',
        text: 'PC 연결은 정상입니다. 감사 정책과 에이전트 설정을 확인하세요.' };
    }
    if (p.kind === 'new_terms') return { what: p.terms?.items ? `처음 보는 값 ${fmtNum(p.terms.count)}개` : '처음 보는 값', text: termsText(p.terms ?? {}) };
    if (p.kind === 'correlation') {
      return { what: `${over} 동안 서로 다른 전술 ${fmtNum(p.correlation?.tactics?.length ?? 0)}개`, note: `기준 ${fmtNum(p.threshold)}개`,
        text: '묶인 알림을 하나의 사고로 조사하세요.' };
    }
    if (p.distinct_field) {
      return { what: `${over} 동안 서로 다른 ${termName(p.distinct_field)} ${fmtNum(p.distinct_count)}개`, note: `기준 ${fmtNum(p.distinct_min)}개, 이벤트 ${fmtNum(alert.event_count)}건` };
    }
    return { what: `${over} 동안 ${fmtNum(alert.event_count)}건`, note: `기준 ${fmtNum(p.threshold)}건` };
  }

  /** 본문의 구역 하나: 패널 양 끝에 닿는 선 | 제목·곁말 … 오른쪽 단추 */
  const block = (title, note, content, end = '') => html`<section class="ad-sec">
    <div class="ad-sec-head"><h3>${title}</h3>${note ? html`<span class="muted">${note}</span>` : ''}${end}</div>${content}</section>`;

  function render(alert) {
    const p = alert.payload || {};
    const samples = p.samples || [];
    const hash = linkHash(p.link);
    const handler = can('alerts.handle');
    const related = alert.related_unresolved || 0; // 같은 규칙·대상의 해결 안 된 다른 알림 수
    // 설정 변경 알림(ADR-043): 설명 첫 줄이 요약, 나머지 줄이 변경 목록. 무음으로 막을 수 없어 무음 단추가 없다
    const config = p.kind === 'config';
    // 내장 알림(설정 변경·알림 기능 문제, ADR-043·045): 설명 첫 줄이 요약, 나머지가 내용. 알림 기능 문제는 무음으로 막을 수 있다
    const builtin = config || p.kind === 'system';
    const silent = p.kind === 'agent_silent' || p.kind === 'stream_silent';
    const [configSummary, ...configLines] = builtin ? (p.description || '').split('\n').filter((l) => l.trim()) : [];
    const entities = !!(alert.entity_hosts?.length || alert.entity_accounts?.length || alert.entity_ips?.length);
    const head = builtin ? { what: configSummary } : headline(alert, p);
    const life = lifecycle(alert, p);
    const open = alert.status === 'open';
    const link = p.kind === 'system' ? html`<a class="btn sm" data-link href="#/alerts/targets">알림 상태·알림 대상 보기</a>`
      : config ? (can('audit.view') ? html`<a class="btn sm" data-link href="#/audit?action=alerts.config.">감사 로그에서 설정 변경 보기</a>` : '')
      : hash ? html`<a class="btn sm" data-link href="${hash}">${silent ? '수집 PC 화면 열기' : '이 알림의 이벤트 검색'}</a>` : '';

    body.closest('.drawer').querySelector('.drawer-title').innerHTML = html`<h2>${severityBadge(alert.severity)} ${alert.rule}</h2>
      <p class="ad-what">${alert.group_key ? html`<b class="mono">${visible(alert.group_key)}</b> ` : ''}<span>${head.what}</span>${head.note ? html` <span class="muted">(${head.note})</span>` : ''}</p>
      <div class="ad-meta"><span class="mono">#${alert.id}</span><span>${fmtTime(alert.fired_at)} 발생, ${fmtRelative(alert.fired_at)}</span>${alertFlags(alert)}${(p.tags ?? []).map(ruleTag)}</div>`;

    body.innerHTML = html`
      <section class="ad-sec ad-handle" aria-label="처리">
        ${steps(alert)}
        <div class="ad-acts">
          ${open ? html`<button type="button" class="btn primary" data-act="ack" title="확인한 사람과 시각을 기록합니다">확인</button>` : ''}
          ${handler && alert.status !== 'resolved' ? html`<button type="button" class="btn ${open ? '' : 'primary'}" data-form="resolve" aria-expanded="false">해결…</button>` : ''}
          ${handler && !open ? html`<button type="button" class="btn" data-form="reopen" aria-expanded="false" title="'처리 안 됨'으로 되돌립니다">다시 열기…</button>` : ''}
          <span class="ad-tune">
            ${handler && !config ? html`<button type="button" class="btn ghost" data-form="silence" aria-expanded="false" title="지정한 기간 동안 알림을 보내지 않습니다">무음…</button>` : ''}
            ${exceptionLink(alert, p)}
          </span>
        </div>
        <div data-formbox></div>
        <div data-act-msg></div>
      </section>
      ${alert.silence ? html`<p class="ad-silenced">무음 #${alert.silence.id} 적용 중에 발생해 보내지 않았습니다.
        ${alert.silence.hidden ? '다른 대상의 무음,' : html`${alert.silence.reason} (<span class="mono">${alert.silence.created_by}</span>),`} ${fmtTime(alert.silence.starts_at, { seconds: false })} ~ ${fmtTime(alert.silence.ends_at, { seconds: false })}</p>` : ''}

      <section class="ad-sec" aria-label="내용">
        ${head.text ? html`<p class="ad-lead">${head.text}</p>` : ''}
        ${configLines.length ? html`<ul class="ad-changes">${configLines.map((l) => html`<li>${l.replace(/^\s*- /, '')}</li>`)}</ul>` : ''}
        ${p.kind === 'new_terms' ? termsBlock(p.terms ?? {}) : ''}
        <dl class="kv">
          ${p.distinct_values?.length ? html`<dt>${termName(p.distinct_field)}</dt><dd class="mono">${p.distinct_values.join(', ')}${p.distinct_count > p.distinct_values.length ? ` 외 ${fmtNum(p.distinct_count - p.distinct_values.length)}` : ''}</dd>` : ''}
          ${entities ? html`<dt>개체</dt><dd class="entities">${entityLinks({ host: alert.entity_hosts, account: alert.entity_accounts, ip: alert.entity_ips })}</dd>` : ''}
          ${alert.first_event_at && !silent ? html`<dt>이벤트 시각</dt><dd>${ts(alert.first_event_at)}${alert.last_event_at !== alert.first_event_at ? html` ~ ${ts(alert.last_event_at, { date: !sameSpan(alert) })}` : ''}</dd>` : ''}
          ${silent ? html`<dt>마지막 수신</dt><dd>${ts(alert.last_event_at)}</dd>` : ''}
          ${life.length ? html`<dt>경과</dt><dd class="ad-life">${life.map((l) => html`<div>${l}</div>`)}</dd>` : ''}
          ${!builtin && p.description ? html`<dt>규칙 설명</dt><dd>${p.description}</dd>` : ''}
          ${p.routes?.length ? html`<dt>받는 곳 경로</dt><dd>${p.routes.join(' → ')}</dd>` : ''}
          <dt>전송</dt><dd>${deliveryList(alert.deliveries)}</dd>
        </dl>
        ${!samples.length && p.kind !== 'correlation' ? link : ''}
      </section>

      ${samples.length ? block('근거 로그', `최근 ${samples.length}건`, html`<div class="table-wrap"><table class="table ev-table"><thead>${EVENT_HEAD}</thead>
          <tbody data-samples>${samples.map((s, i) => eventRow(s, i))}</tbody></table></div>`, link) : ''}
      ${p.kind === 'correlation' ? block('묶은 알림', '전술 순서와 근거 규칙', correlationBlock(p.correlation ?? {}), link) : ''}
      ${!builtin ? block('관련 알림', '앞뒤 1시간, 같은 PC·계정·IP', html`<div data-related><div class="skeleton"></div></div>`) : ''}
      ${!builtin && p.kind === 'count' ? block('조사 절차', '이 규칙의 확인 항목', html`<div data-pb tabindex="-1"></div>`,
        html`<button type="button" class="btn sm" data-pb-open>열기</button>`) : ''}
      ${block('처리 기록', '수정하거나 삭제할 수 없는 기록', html`<ol class="timeline ledger" data-log>${ledger(alert)}</ol>
        <div class="note-form">
          <textarea class="input" rows="2" maxlength="2000" data-note placeholder="조사·조치 내용" aria-label="메모"></textarea>
          <button type="button" class="btn" data-addnote>메모 남기기</button>
        </div>
        <div data-note-msg></div>`)}`;

    const chain = body.querySelector('[data-chain]');
    if (chain) bindAlertRows(chain, onChange);   // 묶은 알림을 열면 이 패널은 그 알림으로 바뀐다
    const relBox = body.querySelector('[data-related]');
    if (relBox) relatedSection(relBox, alert, onChange);   // 관련 알림을 열면 이 패널은 그 알림으로 바뀐다 — 목록만 새로
    body.querySelector('[data-pb-open]')?.addEventListener('click', (e) => {
      e.target.hidden = true;
      const pb = body.querySelector('[data-pb]');
      pb.focus({ preventScroll: true });   // 사라진 단추에 있던 초점을 펼친 내용으로
      playbookSection(pb, alert, () => refreshLedger(alert.id));
    });
    const tbody = body.querySelector('[data-samples]');
    if (tbody) bindRows(tbody, (k) => samples[Number(k)]?.id && { id: samples[Number(k)].id });
    body.querySelector('[data-link]')?.addEventListener('click', closeDrawer);
    const msg = body.querySelector('[data-act-msg]');
    const formbox = body.querySelector('[data-formbox]');

    async function act(action, ids, note = '', withRelated = false, resolution = null) {
      await api.send('POST', '/api/alerts/handle', { ids, action, note, with_related: withRelated, resolution });
      onChange?.();
      await reload();
    }

    body.querySelector('[data-act="ack"]')?.addEventListener('click', async (e) => {
      e.target.disabled = true;
      try { await act('ack', [alert.id]); } catch (err) { e.target.disabled = false; msg.innerHTML = errorBox(err); }
    });

    body.querySelectorAll('[data-form]').forEach((b) => b.addEventListener('click', () => {
      const kind = b.dataset.form;
      const again = formbox.dataset.kind === kind;
      closeForm(formbox);
      if (again) return;
      formbox.dataset.kind = kind;
      b.setAttribute('aria-expanded', 'true');
      if (kind === 'silence') silenceForm(formbox, alert, () => onChange?.()); // 이미 발생한 알림은 그대로라 다시 그리지 않는다
      else handleForm(formbox, kind, related, async (note, withRelated, resolution) => act(kind, [alert.id], note, withRelated, resolution));
    }));

    body.querySelector('[data-addnote]').addEventListener('click', async (e) => {
      const box = body.querySelector('[data-note]');
      const text = box.value.trim();
      if (!text) { box.focus(); return; }
      e.target.disabled = true;
      const noteMsg = body.querySelector('[data-note-msg]');
      noteMsg.innerHTML = '';
      try {
        await api.send('POST', `/api/alerts/${alert.id}/notes`, { text });
        box.value = '';
        await refreshLedger(alert.id);
      } catch (err) {
        noteMsg.innerHTML = errorBox(err);
      }
      e.target.disabled = false;
    });
  }

  await reload();
}

/** 처리 상자 안의 양식을 닫고 펼침 표시를 되돌린다 */
function closeForm(box) {
  box.innerHTML = '';
  box.dataset.kind = '';
  box.parentElement?.querySelectorAll('[data-form][aria-expanded="true"]').forEach((b) => b.setAttribute('aria-expanded', 'false'));
}

/** 조사 플레이북 (B-66): 질문마다 알림 값으로 채운 검색의 건수·상위 값·최근 로그, 답을 처리 기록 메모로 */
async function playbookSection(box, alert, noted) {
  box.innerHTML = '<div class="skeleton"></div>';
  let pb;
  try {
    pb = await api.get(`/api/alerts/${alert.id}/playbook`);
  } catch (err) {
    box.innerHTML = errorBox(err);
    return;
  }
  if (!pb.available) {
    box.innerHTML = html`<p class="ad-note">이 규칙의 플레이북이 없습니다. 추가하려면 <code>config/playbooks/&lt;규칙 번호&gt;.yaml</code> 파일을 만드세요.</p>`;
    return;
  }
  if (pb.error) { box.innerHTML = errorBox(new Error(pb.error)); return; }
  const link = (s) => `#/events?${qs({ since: s.since, until: s.until, query: s.query })}`;
  box.innerHTML = html`<ol class="pb-steps">${pb.steps.map((s, i) => html`<li>
      <b>${s.question}</b>
      ${s.why ? html`<div class="muted">${s.why}</div>` : ''}
      ${s.missing ? html`<div class="muted">이 알림에 ${s.missing.join('·')} 값이 없어 건너뜁니다.</div>`
        : s.error ? html`<div class="tag-bad">${s.error}</div>` : html`
        <div class="pb-run"><b class="pb-n">${fmtNum(s.count)}건</b>${queryView(s.query)}
          <a href="${link(s)}" data-pb-link>이벤트 검색에서 보기</a></div>
        ${s.top.length ? html`<div class="pb-top">${s.top.map((t) => html`<span><span class="mono">${t.value ?? '(없음)'}</span> ${fmtNum(t.n)}건</span>`)}</div>` : ''}
        ${s.events.length ? html`<ul class="pb-events">${s.events.map((e) => html`<li data-pb-ev="${e.id}" tabindex="0" title="로그 상세 보기">
          <time class="ts">${fmtTime(e.ts)}</time><span class="mono">${[e.host, e.username, e.src_ip].filter(Boolean).join(' · ')}</span><span class="pb-msg">${e.message}</span></li>`)}</ul>` : ''}`}
      <div class="pb-answer"><input class="input" data-pb-answer="${i}" maxlength="500" placeholder="조사 결과 (예: 내부 PC 1대, 백업 계정)" aria-label="조사 결과: ${s.question}">
        <button class="btn sm" type="button" data-pb-note="${i}">메모로 남기기</button></div>
    </li>`)}</ol>
    ${pb.false_positive ? html`<div class="pb-fp"><b>오탐 판단 기준</b>
${pb.false_positive}</div>` : ''}`;
  box.querySelectorAll('[data-pb-link]').forEach((a) => a.addEventListener('click', closeDrawer));
  box.querySelectorAll('[data-pb-ev]').forEach((li) => li.addEventListener('click', () => openEvent(Number(li.dataset.pbEv))));
  box.querySelectorAll('[data-pb-note]').forEach((b) => b.addEventListener('click', async () => {
    const i = Number(b.dataset.pbNote);
    const input = box.querySelector(`[data-pb-answer="${i}"]`);
    const answer = input.value.trim();
    if (!answer) { input.focus(); return; }
    b.disabled = true;
    try {
      await api.send('POST', `/api/alerts/${alert.id}/notes`, { text: `[조사] ${pb.steps[i].question} 답: ${answer}` });
      input.value = '';
      toast('조사 결과를 처리 기록에 남겼습니다.', { type: 'success' });
      await noted();
    } catch (err) {
      box.insertAdjacentHTML('beforeend', String(errorBox(err)));
    }
    b.disabled = false;
  }));
}

/** 해결 / 다시 열기 양식: 조치 내용(선택) + (해결) 같은 규칙·대상의 해결 안 된 다른 알림도 함께 */
function handleForm(box, kind, related, submit) {
  const resolve = kind === 'resolve';
  box.innerHTML = html`<div class="inline-form">
    ${resolve ? html`<label class="field"><span>종료 분류 <small class="muted">(필수)</small></span>${resolutionSelect()}</label>` : ''}
    <label class="field"><span>${resolve ? '조치 내용' : '다시 여는 사유'} <small class="muted">(선택, 처리 기록에 남음)</small></span>
      <textarea class="input" rows="2" maxlength="2000" data-text placeholder="${resolve ? '예: 계정 잠금 해제, 사용자 비밀번호 초기화' : '예: 같은 증상 재발'}"></textarea></label>
    ${resolve && related ? html`<label class="check-row"><input type="checkbox" data-related checked>
      같은 규칙·대상의 미해결 알림 ${fmtNum(related)}건도 함께 해결</label>` : ''}
    <div class="toolbar"><button class="btn ${resolve ? 'primary' : ''}" data-ok>${resolve ? '해결로 표시' : '다시 열기'}</button>
      <button class="btn ghost" data-cancel>취소</button></div>
    <div data-err></div></div>`;
  (box.querySelector('[data-resolution]') || box.querySelector('[data-text]')).focus();
  box.querySelector('[data-cancel]').addEventListener('click', () => { closeForm(box); });
  box.querySelector('[data-ok]').addEventListener('click', async (e) => {
    const resolution = box.querySelector('[data-resolution]')?.value || null;
    if (resolve && !resolution) {
      box.querySelector('[data-err]').innerHTML = errorBox(new Error('종료 분류를 선택하세요.'));
      box.querySelector('[data-resolution]').focus();
      return;
    }
    e.target.disabled = true;
    try {
      await submit(box.querySelector('[data-text]').value.trim(), !!box.querySelector('[data-related]')?.checked, resolution);
    } catch (err) {
      e.target.disabled = false;
      box.querySelector('[data-err]').innerHTML = errorBox(err);
    }
  });
}

/** 무음 양식 (알림 상세에서): 이 규칙·이 대상 / 이 규칙 전체, 기간, 사유 */
function silenceForm(box, alert, done) {
  const hasKey = alert.group_key !== '';
  // 처음 보는 값(B-47)은 대상 이름이 값 조합 — 그 PC 의 점검이면 PC 로 거는 것을 먼저(PC 범위 사용자는 PC 로만 걸 수 있다)
  const pc = alert.terms_host || '';
  box.innerHTML = html`<div class="inline-form">
    <p class="ad-note">무음 중 발생한 알림은 이력에만 남고 보내지 않습니다. 무음이 끝난 뒤 새 로그가 들어오면 다시 알립니다.</p>
    <div class="field"><span>범위</span><div class="seg" role="group" aria-label="범위" data-scope>
      ${pc ? html`<button type="button" data-v="pc" class="on">이 규칙 · PC <span class="mono">${pc}</span></button>` : ''}
      ${hasKey ? html`<button type="button" data-v="one" class="${pc ? '' : 'on'}">이 규칙 · <span class="mono">${alert.group_key}</span></button>` : ''}
      <button type="button" data-v="rule" class="${hasKey || pc ? '' : 'on'}">이 규칙 전체</button></div></div>
    <div class="field"><span>기간 (지금부터)</span><div class="seg" role="group" aria-label="기간" data-dur>${SILENCE_DURATIONS.map(([sec, label], i) => html`
      <button type="button" data-v="${sec}" class="${i === 0 ? 'on' : ''}">${label}</button>`)}</div></div>
    <label class="field"><span>사유 <em>*</em></span><input class="input" data-reason maxlength="500" placeholder="예: 정기 패치 작업 (변경 요청 CR-1234)"></label>
    <div class="toolbar"><button class="btn primary" data-ok>무음 걸기</button><button class="btn ghost" data-cancel>취소</button></div>
    <div data-err></div></div>`;
  box.querySelectorAll('.seg').forEach((seg) => seg.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
    seg.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  })));
  box.querySelector('[data-reason]').focus();
  box.querySelector('[data-cancel]').addEventListener('click', () => { closeForm(box); });
  box.querySelector('[data-ok]').addEventListener('click', async (e) => {
    const reason = box.querySelector('[data-reason]').value.trim();
    if (!reason) { box.querySelector('[data-reason]').focus(); return; }
    const scope = box.querySelector('[data-scope] .on').dataset.v;
    e.target.disabled = true;
    try {
      await api.send('POST', '/api/alerts/silences', {
        rule: alert.rule, group_key: scope === 'pc' ? pc : scope === 'one' ? alert.group_key : null, reason,
        ...(scope === 'pc' ? { target: 'pc' } : {}),
        duration_sec: Number(box.querySelector('[data-dur] .on').dataset.v),
      });
      closeForm(box);
      box.innerHTML = html`<div class="callout">무음을 걸었습니다. 알림 화면의 '무음' 탭에서 해제할 수 있습니다.</div>`;
      done();
    } catch (err) {
      e.target.disabled = false;
      box.querySelector('[data-err]').innerHTML = errorBox(err);
    }
  });
}
