// 로그인 화면, 비밀번호 변경, 현재 사용자 상태.
// main.js 가 init({ onReady, onSignedOut }) 으로 시작한다.
import * as api from './api.js';
import { errorBox, html } from './util.js';

let me = null;
let hooks = { onReady: () => {}, onSignedOut: () => {} };
let appRunning = false;
let screen = null; // 'login' | 'password' | 'mfa' | 'mfa_setup' | null — 같은 화면을 여러 번 다시 그리지 않도록

export const currentUser = () => me;
export const isAdmin = () => me?.role === 'admin';
/** 기능 권한 (서버 auth/groups.py PERMISSIONS). 관리자는 전부 */
export const can = (permission) => isAdmin() || (me?.permissions || []).includes(permission);

const POLICY = ['영문 대·소문자, 숫자, 특수문자 중 3종 이상이면 8자 이상, 2종이면 10자 이상', '아이디와 4번 이상 이어진 같은 문자는 사용할 수 없음',
  'password1!, qwer1234!처럼 흔한 비밀번호는 사용할 수 없음'];

function root() {
  return document.getElementById('auth-root');
}

function hide() {
  screen = null;
  passed = [];
  root().innerHTML = '';
  document.body.classList.remove('auth-open');
  if (opener?.isConnected) (opener.getClientRects().length ? opener : document.getElementById('account-toggle')).focus({ preventScroll: true });
  opener = null;
}
let opener = null;   // 앱 안에서 연 화면(비밀번호 변경·2단계 인증)을 닫으면 초점을 돌려줄 단추

let passed = [];   // 앱이 열릴 때까지 이번에 마친 단계 (비밀번호 확인 → 인증 코드 …). 로그인 화면으로 돌아오면 비운다

// 왼쪽 그림의 흐르는 줄: [색, 너비…]. 로그 목록을 본뜬 장식이라 글자를 넣지 않고 화면 읽기에서도 뺀다
const LINES = [['', 46, 120, 260], ['', 60, 90, 340], ['var(--lvl-3)', 46, 150, 210], ['', 52, 110, 300], ['', 46, 70, 380], ['var(--lvl-2)', 60, 130, 290],
  ['', 46, 100, 240], ['', 52, 160, 320], ['var(--select)', 46, 90, 360], ['', 60, 120, 200], ['var(--lvl-2)', 46, 80, 330], ['', 52, 140, 270],
  ['', 46, 110, 350], ['var(--lvl-3)', 60, 90, 230], ['', 46, 130, 310], ['var(--select)', 52, 100, 280], ['', 46, 150, 340], ['', 60, 80, 250]];

/** 왼쪽 = 그림과 큰 제목(좁은 화면에서는 없음), 오른쪽 = 단계 · 화면 이름과 양식 · 접속한 서버와 연결 방식 · 안내.
 *  @param {{title: string, now?: string, next?: string[], foot?: unknown}} page now·next = 지금 단계와 남은 단계 (하나뿐이면 보이지 않는다), foot = 양식 쪽 맨 아래 */
function shell({ title, now = title, next = [], foot = who() }, content) {
  const tls = location.protocol === 'https:';
  if (!document.body.classList.contains('auth-open') && document.activeElement?.closest('.app')) opener = document.activeElement;
  document.body.classList.add('auth-open');
  const steps = [...passed, now, ...next];
  root().innerHTML = html`<div class="auth-screen">
    <div class="auth-hero">
      <div class="auth-lines" aria-hidden="true">${LINES.map(([color, ...widths]) => html`<i style="${color ? `--c:${color}` : ''}">${widths.map((w) => html`<b style="--w:${w}"></b>`)}</i>`)}</div>
      <div class="wordmark">Log Monitor</div>
      <div><p class="auth-lead">서버·PC 로그 통합 모니터링</p>
        <p class="auth-lead-sub">Windows 이벤트, IIS, SQL Server, Linux, 네트워크 장비 로그의 수집·검색·알림</p></div>
    </div>
    <div class="auth-pane">
    <header class="auth-rail">
      <div class="wordmark">Log Monitor</div>
      <div class="auth-host"><span class="mono">${location.host}</span>
        <span class="auth-link ${tls ? '' : 'plain'}"><span class="tag ${tls ? 'tls' : 'plain'}">${tls ? 'TLS' : '평문'}</span>${tls ? '암호화된 연결' : '암호화되지 않은 연결'}</span></div>
      ${steps.length > 1 ? html`<ol class="auth-path" aria-label="로그인 단계">${steps.map((label, i) => html`<li ${i === passed.length ? html`class="now" aria-current="step"` : ''}>${label}</li>`)}</ol>` : ''}
    </header>
    <main class="auth-main"><h1 class="auth-title">${title}</h1><div class="auth-body">${content}</div></main>
    ${foot ? html`<footer class="auth-foot">${foot}</footer>` : ''}</div></div>`;
  root().querySelector('[autofocus]')?.focus();   // autofocus 속성은 문서마다 처음 한 번만 듣는다
}

const who = () => (me ? html`${me.display_name ? html`<b>${me.display_name}</b> ` : ''}<span class="mono">${me.username}</span>` : '');
const say = (text) => (text ? html`<p class="auth-text" role="status">${text}</p>` : '');

function stopApp() {
  if (appRunning) {
    appRunning = false;
    hooks.onSignedOut();
  }
}

function startApp() {
  hide();
  if (!appRunning) {
    appRunning = true;
    hooks.onReady(me);
  }
}

function proceed() {
  if (me.mfa_pending) showMfaCode();
  else if (me.must_change_password || me.password_expired) showPasswordChange({ forced: true });
  else if (me.mfa_setup_required) showMfaSetup({ forced: true });
  else startApp();
}

/** 비밀번호 다음 — 인증 앱의 6자리 코드 또는 복구 코드 (B-74) */
export function showMfaCode(message = '') {
  if (screen === 'mfa') return;
  screen = 'mfa';
  stopApp();
  shell({ title: '인증 코드' }, html`
    ${say(message)}
    <form class="auth-form">
      <label>인증 앱의 6자리 코드<input class="input mono auth-code" name="code" inputmode="numeric" autocomplete="one-time-code"
        maxlength="20" required autofocus placeholder="123456"></label>
      <div data-error role="alert"></div>
      <div class="auth-actions"><button class="btn primary" type="submit">확인</button><button class="btn ghost" type="button" data-cancel>로그아웃</button></div>
    </form>
    <section class="auth-side"><h2>휴대폰이 없을 때</h2>
      <ul><li>복구 코드(예: <span class="mono">abcd-efgh-jk</span>)를 대신 입력하고, 로그인 후 '2단계 인증 > 휴대폰 바꾸기'에서 다시 등록</li>
        <li>복구 코드도 없으면 관리자에게 '2단계 초기화' 요청</li></ul></section>`);
  const form = root().querySelector('form');
  form.querySelector('[data-cancel]').addEventListener('click', () => logout());
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const button = form.querySelector('button[type=submit]');
    button.disabled = true;
    try {
      me = await api.send('POST', '/api/auth/mfa/verify', { code: form.code.value });
      passed.push('인증 코드');
      screen = null;
      proceed();
    } catch (err) {
      if (err.status === 401 || err.status === 423) { screen = null; showLogin(err.message); return; }
      form.querySelector('[data-error]').innerHTML = errorBox(err);
      form.code.value = '';
      form.code.focus();
    } finally {
      button.disabled = false;
    }
  });
}

/** 2단계 인증 등록 — forced = 필수라 등록해야 계속할 수 있음 (닫기 없음, 로그아웃만) */
export async function showMfaSetup({ forced = false } = {}) {
  if (screen === 'mfa_setup') return;
  screen = 'mfa_setup';
  if (forced) stopApp();
  let setup;
  try {
    setup = await api.send('POST', '/api/auth/mfa/setup');
  } catch (err) {
    shell({ title: '2단계 인증 등록' }, html`<div class="auth-form">${errorBox(err)}
      <div class="auth-actions"><button class="btn" type="button" data-cancel>${forced ? '로그아웃' : '닫기'}</button></div></div>`);
    root().querySelector('[data-cancel]').addEventListener('click', () => (forced ? logout() : hide()));
    return;
  }
  const grouped = setup.secret.match(/.{1,4}/g).join(' ');
  shell({ title: '2단계 인증 등록', next: ['복구 코드 보관'] }, html`
    ${say(forced ? '관리 권한이 있는 계정은 2단계 인증을 등록해야 합니다.' : '')}
    <ol class="auth-steps">
      <li><b>인증 앱 열기</b><p>휴대폰의 Google Authenticator, Microsoft Authenticator 등을 사용합니다.</p></li>
      <li><b>설정 키 입력</b><p>'설정 키 입력'(키 직접 입력)에서 계정 이름에 <span class="mono">${me?.username ?? ''}</span>, 키에 아래 값을 입력합니다. 키 유형은 시간 기준입니다.</p>
        <div class="auth-secret mono" data-secret>${grouped}</div>
        <details><summary>등록 주소 (otpauth)</summary><code>${setup.uri}</code></details></li>
      <li><b>코드 확인</b>
        <form class="auth-form">
          <label>앱에 표시된 6자리 코드<input class="input mono auth-code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="10" required autofocus></label>
          <div data-error role="alert"></div>
          <div class="auth-actions"><button class="btn primary" type="submit">등록</button><button class="btn ghost" type="button" data-cancel>${forced ? '로그아웃' : '취소'}</button></div>
        </form></li>
    </ol>`);
  const form = root().querySelector('form');
  form.querySelector('[data-cancel]').addEventListener('click', () => (forced ? logout() : hide()));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api.send('POST', '/api/auth/mfa/enroll', { code: form.code.value });
      me = await api.get('/api/auth/me');
      passed.push('2단계 인증 등록');
      showRecoveryCodes(res.recovery_codes, forced);
    } catch (err) {
      form.querySelector('[data-error]').innerHTML = errorBox(err);
    }
  });
}

/** 복구 코드 — 이 화면에서만 보인다 (서버는 원문을 저장하지 않는다) */
function showRecoveryCodes(codes, forced) {
  screen = 'mfa_codes';
  shell({ title: '복구 코드', now: '복구 코드 보관' }, html`
    <p class="auth-text">휴대폰을 분실했을 때 인증 코드 대신 사용하며, 코드마다 한 번만 쓸 수 있습니다.</p>
    <div class="auth-codes mono">${codes.map((c) => html`<span>${c}</span>`)}</div>
    <div class="callout warn">이 화면을 닫으면 다시 볼 수 없습니다. 안전한 곳에 보관하세요.</div>
    <div class="auth-actions"><button class="btn primary" type="button" data-done>확인</button><button class="btn" type="button" data-copy>복사</button></div>`);
  root().querySelector('[data-copy]').addEventListener('click', async (e) => {
    try { await navigator.clipboard.writeText(codes.join('\n')); e.target.textContent = '복사됨'; } catch { /* 클립보드 권한 없음 */ }
  });
  root().querySelector('[data-done]').addEventListener('click', () => {
    passed = [];
    screen = null;
    if (forced) proceed(); else hide();
  });
}

/** 내 2단계 인증 — 상태, 복구 코드 새로 받기, (필수가 아니면) 끄기 */
export async function showMfaPanel() {
  const status = await api.get('/api/auth/mfa').catch(() => null);
  if (!status) return;
  if (!status.enabled) { showMfaSetup(); return; }
  screen = 'mfa_panel';
  const act = (name, label, text, cls = '') => html`<li><button class="btn ${cls}" type="submit" data-act="${name}">${label}</button><span>${text}</span></li>`;
  shell({ title: '2단계 인증' }, html`
    <p class="auth-text">사용 중${status.required ? ' (필수 계정)' : ''}. 남은 복구 코드 <b>${status.recovery_left}개</b></p>
    <form class="auth-form">
      <label>인증 앱의 6자리 코드<input class="input mono auth-code" name="code" autocomplete="one-time-code" maxlength="20" required autofocus></label>
      <div data-error role="alert"></div>
      <ul class="auth-acts">
        ${act('recovery', '복구 코드 새로 받기', '이전 복구 코드는 사용할 수 없게 됩니다.')}
        ${act('reenroll', '휴대폰 바꾸기', '기존 등록을 삭제하고 새 휴대폰에 등록합니다. 위 칸에 복구 코드를 입력해도 됩니다.')}
        ${status.required ? '' : act('disable', '2단계 인증 끄기', '비밀번호만으로 로그인합니다.', 'danger')}
      </ul>
      <div class="auth-actions"><button class="btn ghost" type="button" data-cancel>닫기</button></div>
    </form>`);
  const form = root().querySelector('form');
  form.querySelector('[data-cancel]').addEventListener('click', () => hide());
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const act = e.submitter?.dataset.act || 'recovery';
    try {
      if (act === 'disable') {
        await api.send('POST', '/api/auth/mfa/disable', { code: form.code.value });
        me = await api.get('/api/auth/me');
        hide();
      } else if (act === 'reenroll') {
        await api.send('POST', '/api/auth/mfa/reenroll', { code: form.code.value });
        me = await api.get('/api/auth/me');
        screen = null;
        showMfaSetup({ forced: Boolean(me.mfa?.required) });
      } else {
        const res = await api.send('POST', '/api/auth/mfa/recovery', { code: form.code.value });
        showRecoveryCodes(res.recovery_codes, false);
      }
    } catch (err) {
      form.querySelector('[data-error]').innerHTML = errorBox(err);
    }
  });
}

export async function showLogin(message = '') {
  if (screen === 'login') return;
  screen = 'login';
  stopApp();
  me = null;
  passed = [];
  const info = await api.get('/api/auth/info').catch(() => ({ notice: '' }));
  shell({ title: '로그인', foot: info.notice }, html`
    ${say(message)}
    <form class="auth-form" autocomplete="on">
      <label>아이디<input class="input" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus></label>
      <label>비밀번호<input class="input" name="password" type="password" autocomplete="current-password" required></label>
      <div data-error role="alert"></div>
      <div class="auth-actions"><button class="btn primary" type="submit">로그인</button></div>
    </form>`);
  const form = root().querySelector('form');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const button = form.querySelector('button');
    button.disabled = true;
    try {
      me = await api.send('POST', '/api/auth/login', {
        username: form.username.value, password: form.password.value,
      });
      passed = ['비밀번호 확인'];
      screen = null;
      proceed();   // 2단계 인증을 쓰면 me.mfa_pending — 인증 코드 화면으로
    } catch (err) {
      form.querySelector('[data-error]').innerHTML = errorBox(err);
      form.password.value = '';
      form.password.focus();
    } finally {
      button.disabled = false;
    }
  });
}

/** forced = 첫 로그인/만료로 반드시 바꿔야 하는 경우 (닫기 없음, 로그아웃만 가능) */
export function showPasswordChange({ forced = false } = {}) {
  if (screen === 'password') return;
  screen = 'password';
  if (forced) stopApp();
  const reason = me?.must_change_password ? '임시 비밀번호로 로그인했습니다. 새 비밀번호로 변경하세요.'
    : me?.password_expired ? `비밀번호 변경 주기 ${me.password_max_age_days}일이 지났습니다. 새 비밀번호로 변경하세요.` : '';
  shell({ title: '비밀번호 변경', next: forced && me?.mfa_setup_required ? ['2단계 인증 등록', '복구 코드 보관'] : [] }, html`
    ${say(reason)}
    <form class="auth-form">
      <label>현재 비밀번호<input class="input" name="current" type="password" autocomplete="current-password" required autofocus></label>
      <label>새 비밀번호<input class="input" name="next" type="password" autocomplete="new-password" aria-describedby="password-policy" required></label>
      <label>새 비밀번호 확인<input class="input" name="confirm" type="password" autocomplete="new-password" required></label>
      <div data-error role="alert"></div>
      <div class="auth-actions"><button class="btn primary" type="submit">변경</button><button class="btn ghost" type="button" data-cancel>${forced ? '로그아웃' : '취소'}</button></div>
    </form>
    <section class="auth-side" id="password-policy"><h2>비밀번호 규칙</h2><ul>${POLICY.map((t) => html`<li>${t}</li>`)}</ul></section>`);
  const form = root().querySelector('form');
  form.querySelector('[data-cancel]').addEventListener('click', () => (forced ? logout() : hide()));
  form.confirm.addEventListener('input', () => form.confirm.removeAttribute('aria-invalid'));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errorEl = form.querySelector('[data-error]');
    if (form.next.value !== form.confirm.value) {
      errorEl.innerHTML = errorBox(new Error('새 비밀번호와 확인 값이 다릅니다. 다시 입력하세요.'));
      form.confirm.setAttribute('aria-invalid', 'true');
      form.confirm.focus();
      form.confirm.select();
      return;
    }
    try {
      await api.send('POST', '/api/auth/password', { current_password: form.current.value, new_password: form.next.value });
      me = await api.get('/api/auth/me');
      if (forced) { passed.push('비밀번호 변경'); screen = null; proceed(); } else hide();
    } catch (err) {
      // 현재 비밀번호를 여러 번 틀려 계정이 잠겼다 — 서버가 세션을 끊었으므로 이유와 함께 로그인 화면으로
      if (err.status === 423) { screen = null; showLogin(err.message); return; }
      errorEl.innerHTML = errorBox(err);
    }
  });
}

export async function logout() {
  try { await api.send('POST', '/api/auth/logout'); } catch { /* 이미 만료된 세션 */ }
  screen = null;
  await showLogin('로그아웃되었습니다.');
}

export async function init(callbacks) {
  hooks = callbacks;
  try {
    me = await api.get('/api/auth/me');
    proceed();
  } catch {
    await showLogin();
  }
  // 앱을 쓰는 중에 세션이 만료되거나(401) 비밀번호 변경이 필요해지면(403) 해당 화면으로
  window.addEventListener('wlm:auth', (e) => {
    if (e.detail.reason === 'password') showPasswordChange({ forced: true });
    else if (e.detail.reason === 'mfa') showMfaCode();
    else if (e.detail.reason === 'mfa_setup') showMfaSetup({ forced: true });
    else showLogin(appRunning ? '세션이 만료되었습니다. 다시 로그인하세요.' : '');
  });
}
