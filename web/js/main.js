// 앱 진입점: 로그인 확인 → 해시 라우터(#/화면/하위?파라미터), 사이드바 상태·사용자 표시, 테마 전환.
// 새 화면 추가 = views/ 에 mount(root, params, sub) 를 export 하는 파일 + 아래 VIEWS 등록 + index.html 메뉴.
// 관리자 전용 화면은 ADMIN_VIEWS 에도 넣고, 메뉴 링크에 data-admin 을 붙인다 (서버도 따로 막는다).
import * as api from './api.js';
import * as auth from './auth.js';
import { closeDrawer } from './drawer.js';
import { categoryLabel } from './levels.js';
import { enhance } from './responsive.js';
import { fmtNum, html, store, toast } from './util.js';
import * as agents from './views/agents.js';
import * as alerts from './views/alerts.js';
import * as audit from './views/audit.js';
import * as dashboard from './views/dashboard.js';
import * as entity from './views/entity.js';
import * as events from './views/events.js';
import * as fields from './views/fields.js';
import * as live from './views/live.js';
import * as readiness from './views/readiness.js';
import * as compliance from './views/compliance.js';
import * as reports from './views/reports.js';
import * as settingsView from './views/settings.js';
import * as users from './views/users.js';

const VIEWS = { dashboard, live, events, alerts, agents, fields, users, audit, reports, compliance, readiness, entity, settings: settingsView };
// 메뉴에 없는 화면의 상단 바 제목 (개체 페이지는 알림·로그 상세의 링크로만 연다, B-67)
// 메뉴에서 뺀 화면(메일·설정·준비도의 링크로만 연다)도 상단 제목은 보이게
const VIEW_TITLES = { entity: '개체', reports: '점검 보고서', compliance: '심사 대응', readiness: '운영 준비도' };
// 화면별 필요한 권한 ('admin' = 관리자만). 서버도 같은 권한으로 API 를 막는다
const VIEW_PERMS = { users: 'admin', readiness: 'admin', audit: 'audit.view', reports: 'reports.view', compliance: 'reports.view', settings: 'settings.manage' };
const allowedView = (name) => !VIEW_PERMS[name] || (VIEW_PERMS[name] === 'admin' ? auth.isAdmin() : auth.can(VIEW_PERMS[name]));
const root = document.getElementById('view');
let unmount = null;
let seq = 0;
let running = false;
let statusTimer = null;

function parseHash() {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [name, ...rest] = path.split('/');
  // 권한이 없는 화면(예: 메일의 #/reports/12 링크)이면 대시보드로. 하위 주소·파라미터는 그 화면 것이라 버린다
  // (남기면 대시보드가 '12' 라는 대시보드를 찾는다)
  if (!(VIEWS[name] && allowedView(name))) return { name: 'dashboard', sub: '', params: {}, denied: VIEWS[name] ? name : null };
  return { name, sub: rest.join('/'), params: Object.fromEntries(new URLSearchParams(query)) };
}

function teardownView() {
  seq++;
  closeDrawer();
  try { unmount?.(); } catch { /* 무시 */ }
  unmount = null;
}

async function route() {
  if (!running) return;
  teardownView();
  const my = seq;
  const { name, sub, params, denied } = parseHash();
  if (denied) toast('이 화면을 볼 권한이 없습니다 — 관리자에게 요청하세요.', { type: 'error' });
  // 대시보드 하나를 바로 여는 메뉴(오류 모니터링 = dashboard/errors)는 하위 주소까지 맞춰 그 메뉴만 강조한다 — 화면 이름만 보면
  // '대시보드'와 둘 다 켜졌다. 하위 주소는 사용자가 정하는 글이라 선택자에 넣지 않고 값으로 비교한다
  const links = [...document.querySelectorAll('[data-nav]')];
  const navKey = sub && links.some((a) => a.dataset.nav === `${name}/${sub}`) ? `${name}/${sub}` : name;
  links.forEach((a) => a.classList.toggle('active', a.dataset.nav === navKey));
  const current = links.find((a) => a.dataset.nav === navKey)?.querySelector('span');
  document.getElementById('topbar-page').textContent = current ? current.textContent : VIEW_TITLES[name] ?? '';
  setNavOpen(false);
  // 화면마다 새 그릇 — 첫 불러오기가 늦게 끝난 앞 화면(정리 함수를 아직 돌려주지 않음)이 새 화면을 덮어 그렸다(검토에서 재현).
  // 이제 앞 화면은 떼어 낸 제 그릇에만 그린다
  const host = document.createElement('div');
  root.replaceChildren(host);
  window.scrollTo(0, 0);
  try {
    const cleanup = await VIEWS[name].mount(host, params, sub);
    if (my !== seq) cleanup?.(); else unmount = cleanup || null;
  } catch (err) {
    if (my === seq) host.innerHTML = html`<div class="error-box">화면을 불러오지 못했습니다: ${err.message}</div>`;
  }
}

// ------------------------------------------------------------ 상태 표시
async function refreshStatus() {
  const el = document.getElementById('ingest-status');
  try {
    const s = await api.get('/api/stats/summary');
    const flowing = s.ingest_per_min > 0;
    // 조회 범위가 있으면 전체 수집 속도는 오지 않는다(B-27) — 범위 안 PC 수만
    el.innerHTML = s.scoped ? html`
      <div class="row"><span class="pulse ${s.agents.online ? '' : 'off'}"></span>볼 수 있는 PC</div>
      <div class="row muted">PC ${s.agents.online}/${s.agents.total} 온라인</div>` : html`
      <div class="row"><span class="pulse ${flowing ? '' : 'off'}"></span>${flowing ? '수집 중' : '대기 중'}
        <span class="muted num">${fmtNum(Math.round(s.ingest_per_min))}건/분</span></div>
      <div class="row muted">PC ${s.agents.online}/${s.agents.total} 온라인</div>`;
    const badge = document.getElementById('alert-badge');
    // 확인하지 않은 알림 수 (누가 '확인'하면 줄어든다). 메뉴는 그 목록(처리 안 됨)으로 연다
    badge.hidden = !s.alerts_open;
    badge.textContent = s.alerts_open > 99 ? '99+' : String(s.alerts_open);
  } catch (err) {
    if (err.status !== 401 && err.status !== 403) {
      el.innerHTML = html`<div class="row"><span class="pulse bad"></span>서버 연결 끊김</div>`;
    }
  }
}

function renderUser(me) {
  // 로그아웃은 이름 옆 아이콘 하나로, 나머지 두 동작은 한 줄에 — 좁은 사이드바에서 버튼 셋이 두 줄로 흩어져 어수선했다
  document.getElementById('user-box').innerHTML = html`
    <div class="user-row">
      <div class="user-name" title="마지막 로그인 ${me.last_login_ip || ''}">
        <span class="avatar">${(me.display_name || me.username).slice(0, 1).toUpperCase()}</span>
        <span><b>${me.display_name || me.username}</b><small>${me.username} · ${me.role_label}${me.groups?.length ? ` · ${me.groups.join(', ')}` : ''}</small></span>
      </div>
      <button class="icon-btn sm" type="button" data-logout aria-label="로그아웃" title="로그아웃"><svg viewBox="0 0 24 24"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H4"/></svg></button>
    </div>
    ${me.scope ? html`<div class="scope-note" title="사용자 그룹으로 정해진 조회 범위">볼 수 있는 범위: ${me.scope.map((s) => [
      s.categories.map(categoryLabel).join('·'), s.hosts.join('·')].filter(Boolean).join(' / ')).join(' + ')}</div>` : ''}
    <div class="user-actions">
      <button class="btn ghost sm" type="button" data-pw>비밀번호 변경</button>
      <button class="btn ghost sm" type="button" data-mfa title="${me.mfa?.enabled ? '사용 중' : '사용 안 함'}">2단계 인증<span class="mfa-dot ${me.mfa?.enabled ? 'on' : ''}" aria-label="${me.mfa?.enabled ? '사용 중' : '사용 안 함'}"></span></button>
    </div>`;
  document.querySelector('#user-box [data-pw]').addEventListener('click', () => auth.showPasswordChange());
  document.querySelector('#user-box [data-mfa]').addEventListener('click', () => auth.showMfaPanel());
  document.querySelector('#user-box [data-logout]').addEventListener('click', () => auth.logout());
  document.querySelectorAll('[data-admin]').forEach((el) => { el.hidden = !auth.isAdmin(); });
  document.querySelectorAll('[data-perm]').forEach((el) => { el.hidden = !auth.can(el.dataset.perm); });
  // 버전·API 문서는 로그인한 뒤에만 안다(로그인 화면에는 버전을 내보내지 않는다). 옛 서버의 답에는 server 가 없다
  document.getElementById('api-docs-link').hidden = me.server?.api_docs !== true;
  const version = document.getElementById('app-version');
  version.hidden = !me.server?.version;
  version.textContent = `v${me.server?.version ?? ''}`;
  const section = document.querySelector('[data-nav-section]');
  section.hidden = ![...document.querySelectorAll('.nav [data-admin], .nav [data-perm]')].some((el) => !el.hidden);
}

// ------------------------------------------------- 좁은 화면 메뉴 (왼쪽 패널)
const navToggle = document.getElementById('nav-toggle');
function setNavOpen(open) {
  document.body.classList.toggle('nav-open', open);
  navToggle.setAttribute('aria-expanded', String(open));
  if (open) document.querySelector('.sidebar .nav a.active, .sidebar .nav a')?.focus({ preventScroll: true });
}
navToggle.addEventListener('click', () => setNavOpen(!document.body.classList.contains('nav-open')));
document.querySelectorAll('[data-nav-close]').forEach((el) => el.addEventListener('click', () => setNavOpen(false)));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && document.body.classList.contains('nav-open')) { setNavOpen(false); navToggle.focus(); }
});
// 넓은 화면으로 돌아가면 열린 상태를 정리
matchMedia('(min-width: 1000px)').addEventListener('change', (e) => { if (e.matches) setNavOpen(false); });

// ----------------------------------------------------------------- 테마
function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  const dark = theme ? theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  const btn = document.getElementById('theme-toggle');
  btn.querySelector('span').textContent = dark ? '라이트 모드' : '다크 모드';
  btn.querySelector('svg').innerHTML = dark
    ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'
    : '<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/>';
}

document.getElementById('theme-toggle').addEventListener('click', () => {
  const current = document.documentElement.dataset.theme
    || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  const next = current === 'dark' ? 'light' : 'dark';
  store.set('wlm.theme', next);
  applyTheme(next);
});

applyTheme(store.get('wlm.theme'));
enhance(root);
enhance(document.getElementById('drawer-root'));
window.addEventListener('hashchange', route);

auth.init({
  onReady(me) {
    running = true;
    renderUser(me);
    route();
    refreshStatus();
    clearInterval(statusTimer);
    statusTimer = setInterval(() => { if (!document.hidden) refreshStatus(); }, 15000);
  },
  onSignedOut() {
    running = false;
    clearInterval(statusTimer);
    teardownView(); // 실시간 연결·타이머 정리
    root.innerHTML = '';
  },
});
