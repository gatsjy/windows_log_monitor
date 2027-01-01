// 심사 대응 (B-73): 규칙 태그 'ISMS x.y.z' 항목별 탐지·처리 현황과 기간 증적 묶음(zip + MANIFEST SHA-256).
// 판정·집계는 서버(app/compliance.py). 점검 보고서와 같은 권한(reports.view, 조회 범위 없는 사용자).
import * as api from '../api.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { setPage } from '../pagebar.js';
import { errorBox, fmtDuration, fmtNum, html, ruleTag } from '../util.js';

const PERIODS = [['30d', '30일'], ['90d', '90일'], ['180d', '180일'], ['365d', '1년']];
// ISMS-P 인증기준의 항목 이름 — 번호만으로는 심사자가 아닌 사람이 읽지 못한다. 없는 번호는 번호만 보인다
const ITEM_NAMES = {
  '2.5.1': '사용자 계정 관리', '2.5.2': '사용자 식별', '2.5.3': '사용자 인증', '2.5.4': '비밀번호 관리', '2.5.5': '특수 계정 및 접근권한 관리', '2.5.6': '접근권한 검토',
  '2.6.1': '네트워크 접근', '2.6.2': '정보시스템 접근', '2.6.3': '응용프로그램 접근', '2.6.4': '데이터베이스 접근', '2.6.5': '무선 네트워크 접근', '2.6.6': '원격접근 통제', '2.6.7': '인터넷 접속 통제',
  '2.7.1': '암호정책 적용', '2.7.2': '암호키 관리', '2.9.1': '변경관리', '2.9.2': '성능 및 장애관리', '2.9.3': '백업 및 복구관리', '2.9.4': '로그 및 접속기록 관리', '2.9.5': '로그 및 접속기록 점검', '2.9.6': '시간 동기화',
  '2.10.1': '보안시스템 운영', '2.10.3': '공개서버 보안', '2.10.8': '패치관리', '2.10.9': '악성코드 통제',
  '2.11.1': '사고 예방 및 대응체계 구축', '2.11.2': '취약점 점검 및 조치', '2.11.3': '이상행위 분석 및 모니터링', '2.11.4': '사고 대응 훈련 및 개선', '2.11.5': '사고 대응 및 복구',
};

const quiet = (r) => !r.enabled || r.mode === 'observe';
/** 켜지지 않은 규칙은 줄을 긋지 않고 상태를 글로 — 색이나 취소선만으로는 '왜 빠졌는지' 알 수 없다 */
const ruleName = (r) => html`<span class="${quiet(r) ? 'muted' : ''}">${r.name}${r.enabled ? (r.mode === 'observe' ? ' (관찰)' : '') : ' (꺼짐)'}</span>`;

const number = (n, cls = '') => html`<td class="r num ${n ? cls : 'muted'}">${fmtNum(n)}</td>`;

/** 표 위의 한 줄: 심사 전에 손댈 것. 없으면 말하지 않는다 */
function todo(items) {
  const rules = new Map(items.flatMap((i) => i.rules).map((r) => [r.name, r]));   // 규칙 하나가 여러 항목에 걸린다
  const off = [...rules.values()].filter(quiet).length;
  const noData = new Set(items.flatMap((i) => i.no_data)).size;
  const open = items.filter((i) => i.unresolved).length;
  const parts = [open && html`미해결 알림이 있는 항목 <b>${fmtNum(open)}개</b>`, noData && html`데이터가 없는 규칙 <b class="warn">${fmtNum(noData)}개</b>`, off && html`알림을 보내지 않는 규칙 <b>${fmtNum(off)}개</b>`].filter(Boolean);
  return parts.length ? html`<p class="isms-todo">${parts.map((p) => html`<span>${p}</span>`)}</p>` : '';
}

export async function mount(root) {
  let since = '90d';
  let turn = 0;
  root.innerHTML = html`
    <h1 class="page-title">심사 대응</h1>
    <div class="toolbar filter-row">
      <div class="grow" data-todo></div>
      <div class="seg" data-period role="group" aria-label="집계 기간">${PERIODS.map(([v, l]) => html`<button type="button" data-v="${v}" class="${v === since ? 'on' : ''}" aria-pressed="${v === since}">${l}</button>`)}</div>
      <button type="button" class="btn sm primary" data-bundle>${icon('download')}증적 묶음 내려받기</button>
    </div>
    <div data-table><div class="skeleton"></div></div>
    <p class="table-note">ISMS 태그가 있는 탐지 규칙과 그 알림의 처리 현황입니다. 증적 묶음에는 규칙 정의, 처리 기록, 파일 해시가 들어갑니다.</p>`;

  async function load() {
    const my = ++turn;
    const box = root.querySelector('[data-table]');
    box.innerHTML = '<div class="skeleton"></div>';
    try {
      const data = await api.get('/api/compliance/isms', { since });
      if (my !== turn || !root.isConnected) return;
      setPage({ count: data.items.length ? `${fmtNum(data.items.length)}개 항목` : '' });
      root.querySelector('[data-todo]').innerHTML = todo(data.items);
      box.innerHTML = data.items.length ? html`<div class="table-wrap"><table class="table isms-table">
        <thead><tr><th>ISMS-P 항목</th><th>번호</th><th class="r">미해결</th><th class="r">해결</th><th class="r">해결 시간(중앙값)</th><th class="r">정탐</th><th class="r">오탐</th><th>탐지 규칙</th></tr></thead>
        <tbody>${data.items.map((i) => html`<tr>
          <td class="isms-item"><b>${ITEM_NAMES[i.item] ?? `ISMS ${i.item}`}</b></td><td>${ruleTag(`ISMS ${i.item}`)}</td>
          ${number(i.unresolved, 'strong')}${number(i.resolved)}
          <td class="r num ${i.median_resolve_sec == null ? 'muted' : ''}">${i.median_resolve_sec == null ? '–' : fmtDuration(i.median_resolve_sec)}</td>
          ${number(i.true_positive)}${number(i.false_positive)}
          <td class="rule-names">${i.rules.length ? [...i.rules].sort((x, y) => quiet(x) - quiet(y)).map(ruleName) : html`<span class="muted">현재 규칙 없음</span>`}
            ${i.no_data.length ? html`<div class="no-data">데이터 없음: ${i.no_data.join(', ')}</div>` : ''}</td></tr>`)}</tbody></table></div>`
        : html`<div class="empty">ISMS 태그가 있는 규칙이나 알림이 없습니다. 규칙의 태그에 ISMS 항목을 입력하세요. 예: ISMS 2.11.3</div>`;
    } catch (err) {
      if (my === turn && root.isConnected) box.innerHTML = errorBox(err);
    }
  }

  root.querySelectorAll('[data-period] button').forEach((b) => b.addEventListener('click', () => {
    since = b.dataset.v;
    root.querySelectorAll('[data-period] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    load();
  }));
  root.querySelector('[data-bundle]').addEventListener('click', () => exportCsv('/api/compliance/isms/bundle', { since },
    { what: '증적 묶음', format: null, title: '심사 증적 묶음 내려받기' }));
  load();
}
