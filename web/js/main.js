// 앱 진입점: 로그인 확인 → 해시 라우터(#/화면/하위?파라미터), 헤더의 상태·알림 수·테마, 계정 메뉴.
// 새 화면 추가 = views/ 에 mount(root, params, sub) 를 export 하는 파일 + 아래 VIEWS 등록 + index.html 메뉴.
// 관리자 전용 화면은 ADMIN_VIEWS 에도 넣고, 메뉴 링크에 data-admin 을 붙인다 (서버도 따로 막는다).
import * as api from './api.js';
import * as auth from './auth.js';
import { closeDrawer } from './drawer.js';
import { categoryLabel } from './levels.js';
import { initPagebar, resetPage, setIngest, setPage } from './pagebar.js';
import { enhance } from './responsive.js';
import { searchContext } from './searchctx.js';
import { initSidebar, startSidebar, stopSidebar } from './sidebar.js';
import { fmtNum, html, navigate, store, toast } from './util.js';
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
// 메뉴에 없는 화면의 헤더 제목 (개체 페이지는 알림·로그 상세의 링크로만 연다, B-67)
const VIEW_TITLES = { entity: ['관제', '개체'] };
// 화면별 필요한 권한 ('admin' = 관리자만). 서버도 같은 권한으로 API 를 막는다
const VIEW_PERMS = { users: 'admin', readiness: 'admin', audit: 'audit.view', reports: 'reports.view', compliance: 'reports.view', settings: 'settings.manage' };
const allowedView = (name) => !VIEW_PERMS[name] || (VIEW_PERMS[name] === 'admin' ? auth.isAdmin() : auth.can(VIEW_PERMS[name]));
const HOME = 'events';   // 처음 여는 화면 = 로그 작업 화면
const root = document.getElementById('view');
const accountToggle = document.getElementById('account-toggle');
let unmount = null;
let seq = 0;
let running = false;
let statusTimer = null;

function parseHash() {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [name, ...rest] = path.split('/');
  // 권한이 없는 화면(예: 메일의 #/reports/12 링크)이면 첫 화면으로. 하위 주소·파라미터는 그 화면 것이라 버린다
  if (!(VIEWS[name] && allowedView(name))) return { name: HOME, sub: '', params: {}, denied: VIEWS[name] ? name : null };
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
  if (denied) toast('이 화면을 볼 권한이 없습니다. 관리자에게 요청하세요.', { type: 'error' });
  // 대시보드 하나를 바로 여는 메뉴(오류 모니터링 = dashboard/errors)는 하위 주소까지 맞춰 그 메뉴만 강조한다 — 화면 이름만 보면
  // '대시보드'와 둘 다 켜졌다. 하위 주소는 사용자가 정하는 글이라 선택자에 넣지 않고 값으로 비교한다
  const links = [...document.querySelectorAll('[data-nav]')];
  const navKey = sub && links.some((a) => a.dataset.nav === `${name}/${sub}`) ? `${name}/${sub}` : name;
  links.forEach((a) => {
    a.classList.toggle('active', a.dataset.nav === navKey);
    if (a.dataset.nav === navKey) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  const current = links.find((a) => a.dataset.nav === navKey);
  const [group, title] = current ? [current.closest('nav').querySelector('.sb-label').textContent, current.querySelector('span').textContent] : VIEW_TITLES[name] ?? ['', ''];
  resetPage();
  setPage({ group, title });   // 화면이 더 자세한 이름(대시보드 제목 등)·건수를 이어서 준다
  setNavOpen(false);
  setAccountOpen(false);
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
  const show = (content) => document.querySelectorAll('[data-ingest]').forEach((el) => { el.innerHTML = content; });
  try {
    const s = await api.get('/api/stats/summary');
    const flowing = s.ingest_per_min > 0;
    // 조회 범위가 있으면 전체 수집 속도는 오지 않는다(B-27) — 범위 안 PC 수만
    const pcs = html`PC ${s.agents.online}/${s.agents.total}`;
    setIngest(s.scoped ? { kind: s.agents.online ? '' : 'off', label: `PC ${s.agents.online}/${s.agents.total}`, hint: '조회 범위의 온라인 PC / 전체' }
      : { kind: flowing ? '' : 'off', label: flowing ? '수집 중' : '수집 대기', rate: `${fmtNum(Math.round(s.ingest_per_min))}건/분`, hint: '최근 1분 수집 건수' });
    show(s.scoped
      ? html`<div class="row" title="조회 범위의 온라인 PC / 전체"><span class="pulse ${s.agents.online ? '' : 'off'}"></span>${pcs}</div>`
      : html`<div class="row" title="최근 1분 수집 건수, 온라인 PC / 전체"><span class="pulse ${flowing ? '' : 'off'}"></span>${flowing ? '수집 중' : '대기 중'}
        <span class="num">${fmtNum(Math.round(s.ingest_per_min))}건/분</span><span class="ingest-pcs num">${pcs}</span></div>`);
    // 확인하지 않은 알림 수 (누가 '확인'하면 줄어든다). 메뉴와 헤더의 종은 그 목록(처리 안 됨)으로 연다
    for (const id of ['alert-badge', 'topbar-alert-count']) {
      const badge = document.getElementById(id);
      badge.hidden = !s.alerts_open;
      badge.textContent = s.alerts_open > 99 ? '99+' : String(s.alerts_open);
    }
    document.getElementById('topbar-alerts').setAttribute('aria-label', s.alerts_open ? `미확인 알림 ${s.alerts_open}건` : '미확인 알림 없음');
  } catch (err) {
    if (err.status !== 401 && err.status !== 403) {
      show(html`<div class="row"><span class="pulse bad"></span>서버 연결 끊김</div>`);
      setIngest({ kind: 'bad', label: '서버 연결 끊김' });
    }
  }
}

function renderUser(me) {
  const name = me.display_name || me.username;
  // 조회 범위가 있는 사람은 메뉴를 열지 않아도 안다 — 안 보이는 로그가 '없는 로그'로 읽히지 않게
  accountToggle.firstElementChild.textContent = me.scope ? `${name} (범위 제한)` : name;
  document.getElementById('user-box').innerHTML = html`
    <div class="account-id" title="마지막 로그인 IP: ${me.last_login_ip || '없음'}">
      <b>${name}</b><small>${me.username}, ${me.role_label}${me.groups?.length ? ` (${me.groups.join(', ')})` : ''}</small>
      ${me.scope ? html`<div class="scope-note" title="사용자 그룹에 설정된 범위">조회 범위: ${me.scope.map((s) => [
        s.categories.map(categoryLabel).join('·'), s.hosts.join('·')].filter(Boolean).join(' / ')).join(' + ')}</div>` : ''}
    </div>`;
  document.querySelector('#mfa-open small').textContent = me.mfa?.enabled ? '사용 중' : '사용 안 함';
  document.querySelectorAll('[data-admin]').forEach((el) => { el.hidden = !auth.isAdmin(); });
  document.querySelectorAll('[data-perm]').forEach((el) => { el.hidden = !auth.can(el.dataset.perm); });
  // 버전·API 문서는 로그인한 뒤에만 안다(로그인 화면에는 버전을 내보내지 않는다). 옛 서버의 답에는 server 가 없다
  document.getElementById('api-docs-link').hidden = me.server?.api_docs !== true;
  const version = document.getElementById('app-version');
  version.hidden = !me.server?.version;
  version.textContent = `v${me.server?.version ?? ''}`;
  document.querySelectorAll('[data-nav-section]').forEach((nav) => { nav.hidden = ![...nav.querySelectorAll('[data-nav]')].some((el) => !el.hidden); });
}

// ------------------------------------------------- 계정 메뉴 (사이드바 아래 이름을 누르면 위로 펼침)
function setAccountOpen(open) {
  document.getElementById('account').classList.toggle('open', open);
  accountToggle.setAttribute('aria-expanded', String(open));
}
accountToggle.addEventListener('click', () => setAccountOpen(accountToggle.getAttribute('aria-expanded') !== 'true'));
document.addEventListener('click', (e) => { if (!e.target.closest('#account')) setAccountOpen(false); });
document.getElementById('account').addEventListener('focusout', (e) => {
  if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget)) setAccountOpen(false);
});
const accountAction = (id, run) => document.getElementById(id).addEventListener('click', () => { setAccountOpen(false); setNavOpen(false); run(); });
accountAction('password-change', () => auth.showPasswordChange());
accountAction('mfa-open', () => auth.showMfaPanel());
accountAction('logout', () => auth.logout());

// ------------------------------------------------- 좁은 화면: 사이드바를 왼쪽에서 밀어 연다
const navToggle = document.getElementById('nav-toggle');
const sidebar = document.getElementById('sidebar');
function setNavOpen(open) {
  document.body.classList.toggle('nav-open', open);
  navToggle.setAttribute('aria-expanded', String(open));
  navToggle.setAttribute('aria-label', open ? '메뉴 닫기' : '메뉴 열기');
  // 메뉴가 덮은 화면으로 탭 이동하지 않게
  root.inert = open;
  if (open) sidebar.querySelector('.nav a.active, .nav a')?.focus({ preventScroll: true });
}
navToggle.addEventListener('click', () => setNavOpen(!document.body.classList.contains('nav-open')));
// 지금 화면의 메뉴를 다시 누르면 주소가 그대로라 route() 가 돌지 않는다 — 여기서 닫는다
// (채널·저장한 필터도 같다: 검색 화면에 머문 채 문장만 바뀐다)
sidebar.addEventListener('click', (e) => { if (e.target.closest('a, .sb-item')) setNavOpen(false); });
document.getElementById('nav-scrim').addEventListener('click', () => setNavOpen(false));
// 단추가 없는 목록 줄(최근 로그·알림·앞뒤 로그): 초점을 두고 Enter 를 누르면 누른 것과 같다
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || e.defaultPrevented || !e.target.matches?.('tr[tabindex="0"], li[tabindex="0"]')) return;
  e.preventDefault();
  e.target.click();
});

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (document.body.classList.contains('nav-open')) { setNavOpen(false); navToggle.focus(); }
  if (accountToggle.getAttribute('aria-expanded') === 'true') { setAccountOpen(false); accountToggle.focus(); }
});
// 넓은 화면으로 돌아가면 열린 상태를 정리
matchMedia('(min-width: 1000px)').addEventListener('change', (e) => { if (e.matches) setNavOpen(false); });

// ----------------------------------------------------------------- 테마
const isLight = () => document.documentElement.dataset.theme === 'light';
function applyTheme(theme) {
  if (theme === 'light') document.documentElement.dataset.theme = 'light';
  else delete document.documentElement.dataset.theme;   // 기본 = 다크
  const next = isLight() ? '어두운 화면으로' : '밝은 화면으로';
  const btn = document.getElementById('theme-toggle');
  btn.title = next;
  btn.setAttribute('aria-label', next);
  document.querySelector('meta[name="theme-color"]').content = isLight() ? '#fafafa' : '#08090a';
}

document.getElementById('theme-toggle').addEventListener('click', () => {
  const next = isLight() ? 'dark' : 'light';
  store.set('wlm.theme', next);
  applyTheme(next);
});

applyTheme(store.get('wlm.theme'));
// ----------------------------------------------------- Ctrl+K (맥은 ⌘K): 어느 화면에서든 검색 칸으로
function focusSearch(tries = 40) {
  const input = document.querySelector('#view .qb-input');
  if (input) { input.focus(); input.select(); return; }
  if (tries > 0) setTimeout(() => focusSearch(tries - 1), 50);   // 화면을 여는 중 — 검색 칸은 PC·채널 목록을 받은 뒤에 생긴다
}
function quickSearch() {
  if (!running || document.querySelector('.drawer-overlay, .modal-overlay')) return;
  setNavOpen(false);
  // 검색 화면인지로 본다 — 검색 칸은 늦게 생기므로 칸이 있는지로 보면 여는 중인 링크의 조건을 버린다
  if (!searchContext()) navigate('events');
  focusSearch();
}
document.addEventListener('keydown', (e) => {
  if (!running || e.key.toLowerCase() !== 'k' || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
  if (document.querySelector('.drawer-overlay, .modal-overlay')) return;
  e.preventDefault();
  quickSearch();
});
document.getElementById('quick-search').addEventListener('click', quickSearch);
if (/mac|iphone|ipad/i.test(navigator.userAgent)) document.querySelector('#quick-search kbd').textContent = '⌘K';

initPagebar();
initSidebar();
enhance(root);
enhance(document.getElementById('drawer-root'));
window.addEventListener('hashchange', route);

auth.init({
  onReady(me) {
    running = true;
    renderUser(me);
    route();
    startSidebar();
    refreshStatus();
    clearInterval(statusTimer);
    statusTimer = setInterval(() => { if (!document.hidden) refreshStatus(); }, 15000);
  },
  onSignedOut() {
    running = false;
    clearInterval(statusTimer);
    stopSidebar();
    teardownView(); // 실시간 연결·타이머 정리
    root.innerHTML = '';
  },
});
