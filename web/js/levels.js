// 로그 수준(level) / PC 상태 표시. 색만으로 구분하지 않도록 항상 아이콘 + 글자를 함께 쓴다.
import { icon } from './icons.js';
import { html } from './util.js';

export const LEVELS = {
  1: { key: 'critical', label: '심각', en: 'Critical' },
  2: { key: 'error', label: '오류', en: 'Error' },
  3: { key: 'warning', label: '경고', en: 'Warning' },
  4: { key: 'info', label: '정보', en: 'Information' },
  5: { key: 'verbose', label: '상세', en: 'Verbose' },
};

export const levelColor = (level) => `var(--lvl-${LEVELS[level] ? level : 4})`;
export const levelLabel = (level) => LEVELS[level]?.label ?? String(level);

// 모양이 수준마다 달라서 색약/흑백 인쇄에서도 구분된다.
const ICONS = { 1: 'critical', 2: 'error', 3: 'alert', 4: 'info', 5: 'verbose' };

// 색은 currentColor — 배지 안에서는 배지 글자색, 홀로 쓰면 .lvl-icon 이 수준 색을 준다
export function levelIcon(level) {
  const lv = ICONS[level] ? level : 4;
  return icon(ICONS[lv], 16, `lvl-icon i${lv}`);
}

export function levelBadge(level) {
  const m = LEVELS[level] ?? LEVELS[4];
  return html`<span class="lvl ${m.key}" title="${m.en}">${levelIcon(level)}<span>${levelLabel(level)}</span></span>`;
}

// 보안 감사 로그는 Windows 수준이 모두 0 이라 서버가 감사 실패 = 경고, 성공 = 정보로 바꿔 둔다(ADR-008).
// 목록에서는 원래 뜻(감사 실패·성공)으로 보인다. 같은 Security 채널이라도 다른 공급자(로그 가득 참 등)는 진짜 수준이다
const AUDIT_PROVIDER = 'Microsoft-Windows-Security-Auditing';
const AUDIT = {
  3: { key: 'audit-fail', label: '감사 실패', en: 'Audit Failure', icon: 'shieldX' },
  4: { key: 'audit-ok', label: '감사 성공', en: 'Audit Success', icon: 'shieldCheck' },
};
/** 로그 한 줄의 배지: 보안 감사면 감사 실패·성공, 아니면 수준 */
export function eventBadge(ev) {
  const a = ev.channel === 'Security' && ev.provider === AUDIT_PROVIDER ? AUDIT[ev.level] : null;
  return a ? html`<span class="lvl ${a.key}" title="${a.en}">${icon(a.icon)}<span>${a.label}</span></span>` : levelBadge(ev.level);
}

export const STATUS = {
  online: '온라인',
  stale: '지연',
  offline: '오프라인',
};

export function statusBadge(status) {
  return html`<span class="status pc ${status}"><span class="dot"></span>${STATUS[status] ?? status}</span>`;
}

export const SOURCE_LABELS = {
  winevtlog: 'Windows 이벤트',
  iis: 'IIS 접속 로그',
  mssql: 'SQL Server ERRORLOG',
  syslog: 'syslog',
  journald: 'journald',
  file: '파일',
};

// 로그 분류 (server/app/normalizers/categories.py 와 같은 값)
export const CATEGORY_LABELS = {
  security: '보안',
  system: '시스템',
  application: '응용 프로그램',
  powershell: 'PowerShell',
  defender: '백신 (Defender)',
  rdp: '원격 데스크톱',
  sysmon: 'Sysmon',
  windows: '기타 Windows',
  iis: '웹 서버 (IIS)',
  mssql: 'DB (MSSQL)',
  linux: 'Linux',
  syslog: 'syslog 장비',
  file: '파일 로그',
};
export const categoryLabel = (c) => CATEGORY_LABELS[c] ?? c ?? '–';
export const sourceLabel = (s) => SOURCE_LABELS[s] ?? s;

// 알림 심각도 → 로그 수준 아이콘을 그대로 쓴다
export const SEVERITIES = {
  critical: { level: 1, label: '심각' },
  error: { level: 2, label: '오류' },
  warning: { level: 3, label: '경고' },
  info: { level: 4, label: '정보' },
};

export function severityBadge(severity) {
  const s = SEVERITIES[severity] ?? SEVERITIES.info;
  return html`<span class="lvl ${LEVELS[s.level].key}">${levelIcon(s.level)}<span>${s.label}</span></span>`;
}
