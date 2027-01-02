// IIS·SQL Server 로그: 설치 묶음에서 고르는 칸의 값과, 수집 PC 화면의 'IIS, SQL Server 로그' 카드. DOM 없음 (node 로 시험: tests/js/logsources.test.mjs)
import { formatTerm } from './querylang.js';
import { fmtNum, fmtRelative, fmtTime, html, qs, visible } from './util.js';

// ---- 설치 묶음 (views/agents.js 의 설치 화면)
// label 은 서버 오류 문구의 첫머리와 같다 (agentpkg.py IIS_LABEL·MSSQL_LABEL) — 틀린 칸을 찾는 데 쓴다
export const EXTRA_LOGS = [
  { key: 'iis', label: 'IIS 로그', where: '웹 서버', example: 'D:\\IISLogs' },
  { key: 'mssql', label: 'SQL Server 로그', where: 'DB 서버', example: 'D:\\MSSQL\\Log' },
];
// 기본으로 켠다: 끄고 설치하면 IIS·SQL Server 로그가 왜 없는지 나중에야 안다. 없는 PC 는 건너뛰고 설치된다
export const EXTRA_LOG_DEFAULTS = { iis: true, mssql: true, iisPath: '', mssqlPath: '' };

/** /api/agents/package 에 보낼 추가 수집. 리눅스 묶음에는 없는 선택이고(보내면 감사 로그에 고른 것으로 남는다), 끈 로그의 위치는 적혀 있어도 보내지 않는다 */
export function extraLogParams(opt) {
  if (opt.os !== 'windows') return {};
  return Object.fromEntries(EXTRA_LOGS.flatMap(({ key }) => {
    const path = opt[`${key}Path`].trim();
    return [[key, String(opt[key])], ...(opt[key] && path ? [[`${key}_path`, path]] : [])];
  }));
}

/** 서버가 거절한 문구가 말하는 칸 ('iis'·'mssql'), 로그 위치 이야기가 아니면 undefined */
export const wrongLogKey = (detail) => EXTRA_LOGS.find((x) => String(detail).startsWith(`${x.label} 위치`))?.key;

// ---- 수집 PC 화면의 카드: 그 로그가 들어오는지, 아니면 무엇을 해야 하는지. 판단과 순서(고칠 것부터)는 서버가 한다 (server/app/logsources.py)
const KINDS = { iis: 'IIS', mssql: 'SQL Server' };
// [글자의 색, 글자] — 고칠 것만 색을 띠고, 고르지 않았거나 정상인 것은 흐린 글자
const STATUS = {
  missing: ['tag-bad', '위치를 못 찾음'],
  quiet: ['tag-warn', '받은 로그 없음'],
  available: ['', '수집 안 함'],
  absent: ['', '24시간 수신 없음'],
  offline: ['', '오프라인'],
  receiving: ['muted', '수신 중'],
};
const TODO = ['missing', 'quiet', 'available'];
const FOLD_OVER = 8;    // 이보다 길면 급하지 않은 것(수신 중·오프라인·설치 때 없던 것)은 접는다
const TODO_MAX = 50;    // 설치 묶음 하나를 모든 PC 에 배포하면 같은 상태가 수백 줄이 될 수 있다. 받던 것이 끊긴 PC 를 서버가 앞에 둔다

/** 그 PC 의 그 로그만 찾는 주소. 기간은 마지막으로 받은 로그가 들어오게 — 끊긴 지 사흘 된 PC 를 24시간으로 열면 0건이다.
 * 받은 때와 발생한 때는 다르다: 첫 설치는 IIS 의 7일 전 줄부터, ERRORLOG 는 처음부터 읽으므로 방금 받았어도 넉넉히 연다 */
export function searchHash(row, now = Date.now()) {
  const days = row.last_at ? (now - Date.parse(row.last_at)) / 86400000 : 1;
  const since = days >= 30 ? '90d' : days >= 7 || row.kind === 'mssql' ? '30d' : '7d';
  return `#/events?${qs({ since, query: `${formatTerm({ key: 'host', values: [row.host] })} category:${row.kind}` })}`;
}

function advice(row, bundle) {
  const kind = KINDS[row.kind];
  switch (row.status) {
    case 'missing': return html`${bundle}에서 ${kind} 로그 위치를 입력해 다시 설치하세요.`;
    case 'available': return html`수집하려면 ${bundle}에서 ${kind} 로그를 선택해 다시 설치하세요.`;
    case 'quiet': return row.kind === 'iis' ? '로그 위치가 맞는지, 웹 요청이 있는지 확인하세요. IIS는 최대 1분 뒤에 기록합니다.'
      : '로그 위치가 맞는지, SQL Server가 실행 중인지 확인하세요.';
    case 'absent': return html`설치할 때 이 PC에 ${kind}가 없었습니다. 지금 사용하는 서버면 ${bundle}으로 다시 설치하세요.`;
    case 'offline': return 'PC가 켜져 있는지, 에이전트 서비스가 실행 중인지 확인하세요.';
    default: return '';
  }
}

/**
 * @param {{host: string, kind: string, status: string, last_at: string|null}[]} rows 서버가 준 순서 그대로
 * @param {{all?: boolean, canDeploy?: boolean}} opt all = 접지 않고 모두, canDeploy = 설치 묶음 화면을 열 수 있는 사용자
 */
export function logSourcesHtml(rows, { all = false, canDeploy = false } = {}) {
  const long = rows.length > FOLD_OVER;
  const shown = !long || all ? rows : rows.filter((r) => TODO.includes(r.status)).slice(0, TODO_MAX);
  const bundle = canDeploy ? html`<a href="#/agents/install">새 설치 묶음</a>` : '새 설치 묶음';
  const counts = Object.keys(STATUS).map((s) => [STATUS[s][1], rows.filter((r) => r.status === s).length]).filter(([, n]) => n);
  const todo = shown.some((r) => r.status !== 'receiving');   // 모두 수신 중이면 빈 조치 열을 두지 않는다
  const note = !shown.length ? '확인할 항목이 없습니다.'
    : shown.some((r) => TODO.includes(r.status)) ? '다시 설치할 때는 제거하지 않고 새 묶음의 install.cmd만 실행하세요.' : '';
  const more = long && (all || shown.length < rows.length) ? html`<button type="button" class="btn sm" data-log-all data-key="log-all" aria-expanded="${all}">${
    all ? '간단히 보기' : shown.length ? `나머지 ${fmtNum(rows.length - shown.length)}건 보기` : `${fmtNum(rows.length)}건 모두 보기`}</button>` : '';
  return html`<div class="card-head"><h2 class="card-title">IIS, SQL Server 로그</h2>
      <span class="card-unit">${counts.map(([label, n]) => `${label} ${fmtNum(n)}건`).join(', ')}</span></div>
    ${shown.length ? html`<div class="table-wrap"><table class="table packed log-src"><thead><tr><th>PC</th><th>종류</th><th>상태</th><th>마지막 수신</th>${todo ? html`<th>조치</th>` : ''}</tr></thead>
      <tbody>${shown.map((r) => html`<tr class="clickable" data-log-href="${searchHash(r)}">
        <td class="nowrap pk-name"><a class="cell-link" href="${searchHash(r)}" data-key="log ${r.kind} ${r.host}" title="${visible(r.host)} ${KINDS[r.kind]} 로그 검색">${visible(r.host)}</a></td>
        <td class="nowrap">${KINDS[r.kind]}</td>
        <td class="nowrap pk-status"><span class="${STATUS[r.status][0]}">${r.status === 'quiet' && r.last_at ? '24시간 수신 없음' : STATUS[r.status][1]}</span></td>
        <td class="nowrap ink-2" title="${fmtTime(r.last_at)}">${fmtRelative(r.last_at)}</td>${todo ? html`
        <td class="ink-2 run">${advice(r, bundle)}</td>` : ''}</tr>`)}</tbody></table></div>` : ''}
    ${note || more ? html`<div class="table-note log-note${shown.length ? '' : ' first'}"><span>${note}</span>${more}</div>` : ''}`;
}
