// 로그 수준(level) / PC 상태 표시. 수준은 글자로 읽는다 — 그림을 붙이면 표의 줄마다 아이콘이 서서 정작 오류가 묻힌다(ADR-085). 색은 글자를 거들 뿐이다.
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

export function levelBadge(level) {
  const m = LEVELS[level] ?? LEVELS[4];
  return html`<span class="lvl ${m.key}" title="${m.en}">${levelLabel(level)}</span>`;
}

// 보안 감사 로그는 Windows 수준이 모두 0 이라 서버가 감사 실패 = 경고, 성공 = 정보로 바꿔 둔다(ADR-008).
// 목록에서는 원래 뜻(감사 실패·성공)으로 보인다. 같은 Security 채널이라도 다른 공급자(로그 가득 참 등)는 진짜 수준이다
const AUDIT_PROVIDER = 'Microsoft-Windows-Security-Auditing';
const AUDIT = {
  3: { key: 'audit-fail', label: '감사 실패', en: 'Audit Failure' },
  4: { key: 'audit-ok', label: '감사 성공', en: 'Audit Success' },
};
/** 로그 한 줄의 수준: 보안 감사면 감사 실패·성공, 아니면 수준 */
export function eventBadge(ev) {
  const a = ev.channel === 'Security' && ev.provider === AUDIT_PROVIDER ? AUDIT[ev.level] : null;
  return a ? html`<span class="lvl ${a.key}" title="${a.en}">${a.label}</span>` : levelBadge(ev.level);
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
  iis: 'IIS 로그',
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

// 알림 심각도 → 로그 수준의 모양을 그대로 쓴다
export const SEVERITIES = {
  critical: { level: 1, label: '심각' },
  error: { level: 2, label: '오류' },
  warning: { level: 3, label: '경고' },
  info: { level: 4, label: '정보' },
};

export function severityBadge(severity) {
  const s = SEVERITIES[severity] ?? SEVERITIES.info;
  return html`<span class="lvl ${LEVELS[s.level].key}">${s.label}</span>`;
}
