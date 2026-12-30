// 사용자 관리 (관리자 전용): 계정 추가, 역할·활성 변경, 비밀번호 초기화, 잠금 해제.
// 탭 '사용자 그룹'(#/users/groups): DB팀·보안팀처럼 묶어 기능 권한과 볼 수 있는 범위(분류·PC)를 준다.
// 탭 '권한 검토'(#/users/reviews, B-72 2단계): 분기마다 계정별 유지·회수·조정 → 점검자 서명 → 다른 관리자 승인 (ISMS 2.5.6).
import * as api from '../api.js';
import { currentUser } from '../auth.js';
import { closeDrawer, openDrawer } from '../drawer.js';
import { exportCsv } from '../exportcsv.js';
import { icon } from '../icons.js';
import { approvalForm, approvalSteps, confirmDrafts, lockNote, records, redraw, runOnce, tags, trackDrafts } from '../ledger.js';
import { categoryLabel } from '../levels.js';
import { setPage } from '../pagebar.js';
import { confirmModal, errorBox, fmtNum, fmtRelative, fmtTime, html, keepPlace, promptModal, toast, ts } from '../util.js';

/** 탭과 그 줄 오른쪽 끝의 단추 */
const TABS = (on, action) => html`<div class="tabbar"><div class="tabs" role="tablist">
  <a role="tab" href="#/users" class="${on === '' ? 'on' : ''}" aria-selected="${on === ''}">사용자</a>
  <a role="tab" href="#/users/groups" class="${on === 'groups' ? 'on' : ''}" aria-selected="${on === 'groups'}">사용자 그룹</a>
  <a role="tab" href="#/users/reviews" class="${on === 'reviews' ? 'on' : ''}" aria-selected="${on === 'reviews'}">권한 검토</a></div>
  <div class="toolbar">${action}</div></div>`;

const none = (text = '–') => html`<span class="muted">${text}</span>`;

function statusOf(u) {
  if (!u.is_active) return html`<span class="status offline" title="${u.disabled_reason === 'dormant' ? '장기간 로그인하지 않아 자동으로 비활성화되었습니다.' : ''}"><span class="dot"></span>${u.disabled_reason === 'dormant' ? '비활성 (장기 미사용)' : '비활성'}</span>`;
  if (u.locked) return html`<span class="status stale"><span class="dot"></span>잠김</span>`;
  if (u.must_change_password) return html`<span class="status stale"><span class="dot"></span>임시 비밀번호</span>`;
  if (u.password_expired) return html`<span class="status stale"><span class="dot"></span>비밀번호 만료</span>`;
  return html`<span class="status online"><span class="dot"></span>정상</span>`;
}

function showTempPassword(body, username, password, title) {
  body.innerHTML = html`
    <div class="callout good">${title}</div>
    <p><b class="mono">${username}</b> 계정의 임시 비밀번호입니다. 사용자에게 안전한 방법으로 전달하세요.</p>
    <div class="temp-password">${password}</div>
    <div class="toolbar"><button type="button" class="btn" data-copy>복사</button><button type="button" class="btn primary" data-done>확인</button></div>
    <p class="form-note">이 창을 닫으면 다시 볼 수 없습니다. 첫 로그인 때 비밀번호를 변경해야 합니다.</p>`;
  body.querySelector('[data-copy]').addEventListener('click', async (e) => {
    try { await navigator.clipboard.writeText(password); e.target.textContent = '복사됨'; } catch { e.target.textContent = '복사 실패'; }
  });
  body.querySelector('[data-done]').addEventListener('click', closeDrawer);
}

export async function mount(root, params, sub) {
  if (sub === 'groups') return mountGroups(root);
  if (sub === 'reviews') return mountReviews(root);
  let data = { items: [], roles: {} };

  root.innerHTML = html`
    <h1 class="page-title">사용자</h1>
    ${TABS('', html`<button type="button" class="btn sm primary" data-add>사용자 추가</button>`)}
    <section class="card"><div data-table><div class="skeleton"></div></div>
      <p class="table-note">관리자는 모든 기능을, 조회자는 조회와 소속 그룹의 권한만 사용할 수 있습니다.</p></section>
    <section class="card"><div class="card-head"><h2 class="card-title">적용 중인 보안 정책</h2></div>
      <dl class="kv policy" data-policy></dl></section>`;

  async function load() {
    try {
      data = await api.get('/api/users');
    } catch (err) {
      root.querySelector('[data-table]').innerHTML = errorBox(err);
      return;
    }
    if (!root.isConnected) return;
    setPage({ count: `${fmtNum(data.items.length)}명` });
    const me = currentUser();
    root.querySelector('[data-table]').innerHTML = html`<div class="table-wrap"><table class="table">
      <thead><tr><th>아이디</th><th>이름</th><th>역할</th><th>그룹</th><th>상태</th><th>2단계 인증</th><th>마지막 로그인</th><th>접속 IP</th><th>비밀번호 변경</th>
        <th class="r">접속 중</th><th><span class="sr-only">작업</span></th></tr></thead>
      <tbody>${data.items.map((u) => html`<tr class="${u.is_active ? '' : 'row-done'}">
        <td class="nowrap mono run"><b>${u.username}</b>${u.id === me.id ? html` <span class="tag">나</span>` : ''}</td>
        <td class="nowrap">${u.display_name || '–'}</td>
        <td class="nowrap">${u.role === 'admin' ? html`<b>${u.role_label}</b>` : u.role_label}</td>
        <td>${u.groups.length ? tags(u.groups) : none()}</td>
        <td class="nowrap run">${statusOf(u)}${u.failed_count ? html` <span class="muted">(실패 ${u.failed_count}회)</span>` : ''}</td>
        <td class="nowrap">${u.mfa_enabled ? html`<span class="done">${icon('check')}사용</span>` : none('사용 안 함')}</td>
        <td class="nowrap" title="${u.last_login_at ? fmtTime(u.last_login_at) : ''}">${u.last_login_at ? fmtRelative(u.last_login_at) : none('없음')}</td>
        <td class="nowrap mono ink-2">${u.last_login_ip || none()}</td>
        <td class="nowrap">${ts(u.password_changed_at, { seconds: false })}</td>
        <td class="r num ${u.sessions ? '' : 'muted'}">${fmtNum(u.sessions)}</td>
        <td class="nowrap r run row-acts">
          ${u.locked ? html`<button type="button" class="btn sm" data-unlock="${u.id}">잠금 해제</button>` : ''}
          ${u.mfa_enabled ? html`<button type="button" class="btn ghost sm" data-mfa-reset="${u.id}" data-name="${u.username}">2단계 초기화</button>` : ''}
          <button type="button" class="btn ghost sm" data-reset="${u.id}" data-name="${u.username}">비밀번호 초기화</button>
          <button type="button" class="btn ghost sm" data-edit="${u.id}">수정</button>
        </td>
      </tr>`)}</tbody></table></div>`;

    root.querySelectorAll('[data-edit]').forEach((b) => b.addEventListener('click', () =>
      openEditor(data.items.find((u) => u.id === Number(b.dataset.edit)))));
    root.querySelectorAll('[data-unlock]').forEach((b) => b.addEventListener('click', async () => {
      try {
        await api.send('POST', `/api/users/${b.dataset.unlock}/unlock`);
        toast('계정 잠금을 해제했습니다.', { type: 'success' });
        load();
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    }));
    root.querySelectorAll('[data-mfa-reset]').forEach((b) => b.addEventListener('click', async () => {
      const ok = await confirmModal({
        title: '2단계 인증 초기화',
        message: `${b.dataset.name} 계정의 2단계 인증을 초기화하시겠습니까?\n인증 앱을 분실한 경우에만 사용하세요.\n접속 중인 세션이 종료되고, 다음 로그인 때 다시 등록해야 합니다.\n다른 관리자에게 '관리 작업 알림'을 보냅니다.`,
        danger: true,
        confirmText: '초기화',
      });
      if (!ok) return;
      try {
        await api.send('POST', `/api/users/${b.dataset.mfaReset}/mfa/reset`);
        toast('2단계 인증을 초기화했습니다.', { type: 'success' });
        load();
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    }));
    root.querySelectorAll('[data-reset]').forEach((b) => b.addEventListener('click', async () => {
      const okReset = await confirmModal({
        title: '비밀번호 초기화',
        message: `${b.dataset.name} 계정의 비밀번호를 초기화하시겠습니까?\n접속 중인 세션이 모두 종료되고 임시 비밀번호가 발급됩니다.`,
        danger: true,
        confirmText: '초기화',
      });
      if (!okReset) return;
      try {
        const res = await api.send('POST', `/api/users/${b.dataset.reset}/reset-password`);
        showTempPassword(openDrawer({ title: '비밀번호 초기화' }), res.username, res.temp_password, '비밀번호를 초기화했습니다.');
        load();
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    }));
  }

  async function renderPolicy() {
    const me = currentUser();
    root.querySelector('[data-policy]').innerHTML = html`
      <dt>비밀번호</dt><dd>영문 대·소문자, 숫자, 특수문자 중 3종 이상이면 8자 이상, 2종이면 10자 이상. 아이디 포함과 흔한 비밀번호(password1!, qwer1234! 등)는 금지합니다.</dd>
      <dt>변경 주기</dt><dd>${me.password_max_age_days ? html`${me.password_max_age_days}일` : '사용 안 함'} <span class="muted">임시 비밀번호는 첫 로그인 때 변경합니다.</span></dd>
      <dt>계정 잠금</dt><dd>로그인 연속 실패 기본 5회 / 10분 <span class="muted">인증 코드 실패를 포함합니다.</span></dd>
      <dt>자동 로그아웃</dt><dd>${me.session_idle_min}분 미사용</dd>
      <dt>2단계 인증</dt><dd>기본값은 관리자와 관리 권한 그룹 필수 (<code>WLM_MFA_REQUIRED</code>) <span class="muted">휴대폰을 분실하면 '2단계 초기화'를 누르거나 서버에서 <code>python -m app.cli reset-mfa</code>를 실행하세요.</span></dd>
      <dt>감사 대상</dt><dd>로그인, 계정 변경, 로그 조회 <a class="quiet-link" href="#/audit">감사 로그</a></dd>
      <dt>설정 값</dt><dd class="muted">서버 <code>.env</code>의 <code>WLM_LOGIN_MAX_FAILURES</code>, <code>WLM_LOGIN_LOCKOUT_MIN</code>, <code>WLM_SESSION_IDLE_MIN</code>, <code>WLM_PASSWORD_MAX_AGE_DAYS</code></dd>`;
  }

  function openEditor(user) {
    const isNew = !user;
    const me = currentUser();
    const body = openDrawer({ title: isNew ? '사용자 추가' : `사용자 수정: ${user.username}` });
    body.innerHTML = html`
      <form class="form-grid" data-form>
        ${isNew ? html`<label>아이디<input class="input mono" name="username" required maxlength="64" pattern="[A-Za-z0-9._\\-]+" placeholder="영문, 숫자, . _ -"></label>` : ''}
        <label>이름<input class="input" name="display_name" maxlength="100" value="${user?.display_name ?? ''}"></label>
        <label>역할<select class="select" name="role" ${!isNew && user.id === me.id ? 'disabled' : ''}>
          ${Object.entries(data.roles).map(([v, l]) => html`<option value="${v}" ${(user?.role ?? 'viewer') === v ? 'selected' : ''}>${l}</option>`)}
        </select></label>
        ${isNew ? '' : html`<label class="check-row">
          <input type="checkbox" name="is_active" ${user.is_active ? 'checked' : ''} ${user.id === me.id ? 'disabled' : ''}>활성 <span class="muted">해제하면 로그인할 수 없고 접속 중인 세션이 종료됩니다.</span></label>`}
        <div data-error></div>
        <div class="form-actions"><span class="grow"></span><button class="btn primary" type="submit">${isNew ? '사용자 추가' : '저장'}</button></div>
      </form>`;
    const form = body.querySelector('[data-form]');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        if (isNew) {
          const res = await api.send('POST', '/api/users', {
            username: form.username.value, display_name: form.display_name.value, role: form.role.value,
          });
          showTempPassword(body, res.user.username, res.temp_password, '사용자를 추가했습니다.');
        } else {
          const changes = { display_name: form.display_name.value };
          if (!form.role.disabled) changes.role = form.role.value;
          if (!form.is_active.disabled) changes.is_active = form.is_active.checked;
          await api.send('PATCH', `/api/users/${user.id}`, changes);
          closeDrawer();
          toast(`'${user.username}' 계정을 수정했습니다.`, { type: 'success' });
        }
        keepPlace(root, load);
      } catch (err) {
        form.querySelector('[data-error]').innerHTML = errorBox(err);
      }
    });
  }

  root.querySelector('[data-add]').addEventListener('click', () => openEditor(null));
  renderPolicy();
  await load();
}


// ------------------------------------------------------------- 사용자 그룹
function scopeTags(g) {
  if (!g.scope_categories.length && !g.scope_hosts.length) return none('전체');
  return html`<span class="tags">${g.scope_categories.map((c) => html`<span class="tag">${categoryLabel(c)}</span>`)}${g.scope_hosts.map((h) => html`<span class="tag mono" title="${h}">${h}</span>`)}</span>`;
}

async function mountGroups(root) {
  let data = { items: [], permissions: {}, categories: {} };
  let users = [];

  root.innerHTML = html`
    <h1 class="page-title">사용자 그룹</h1>
    ${TABS('groups', html`<button type="button" class="btn sm primary" data-add>그룹 추가</button>`)}
    <section class="card"><div data-list><div class="skeleton"></div></div></section>
    <section class="card"><div class="card-head"><h2 class="card-title">적용 기준</h2></div>
      <dl class="kv policy">
        <dt>관리자</dt><dd>그룹과 관계없이 모든 기능과 로그를 사용할 수 있습니다. 사용자 관리는 관리자만 할 수 있습니다.</dd>
        <dt>기능 권한</dt><dd>조회자의 권한은 소속 그룹 권한의 합집합입니다.</dd>
        <dt>조회 범위</dt><dd>소속 그룹 범위의 합집합입니다. 소속 그룹이 없거나 조회 범위를 비운 그룹에 속하면 전체를 조회합니다.</dd>
        <dt>적용 화면</dt><dd>검색, 대시보드, 실시간, 수집 PC, 알림 이력에 적용됩니다. 변경은 감사 로그에 남습니다.</dd>
      </dl></section>`;

  async function load() {
    try {
      [data, { items: users }] = await Promise.all([api.get('/api/user-groups'), api.get('/api/users')]);
    } catch (err) {
      root.querySelector('[data-list]').innerHTML = errorBox(err);
      return;
    }
    if (!root.isConnected) return;
    setPage({ count: `${fmtNum(data.items.length)}개 그룹` });
    const name = (id) => users.find((u) => u.id === id)?.display_name || users.find((u) => u.id === id)?.username || `#${id}`;
    const el = root.querySelector('[data-list]');
    if (!data.items.length) {
      el.innerHTML = html`<div class="empty">사용자 그룹이 없습니다. '그룹 추가'로 등록하세요.</div>`;
      return;
    }
    el.innerHTML = html`<div class="table-wrap"><table class="table">
      <thead><tr><th>그룹</th><th>기능 권한</th><th>조회 범위</th><th class="r">인원</th><th>구성원</th></tr></thead>
      <tbody>${data.items.map((g) => html`<tr class="clickable" data-id="${g.id}">
        <td><button type="button" class="row-open">${g.name}</button>${g.description ? html`<div class="muted small">${g.description}</div>` : ''}</td>
        <td>${g.permissions.length ? tags(g.permissions.map((p) => (data.permissions[p] || p).split(' (')[0])) : none('조회만')}</td>
        <td>${scopeTags(g)}</td>
        <td class="r num">${fmtNum(g.member_ids.length)}</td>
        <td>${g.member_ids.length ? g.member_ids.map(name).join(', ') : none('없음')}</td>
      </tr>`)}</tbody></table></div>`;
    // 이름은 단추라 키보드로도 연다 — 누른 것은 줄까지 올라와 한 번만 처리된다
    el.querySelectorAll('[data-id]').forEach((tr) => tr.addEventListener('click', () => openGroup(data.items.find((g) => g.id === Number(tr.dataset.id)))));
  }

  function openGroup(group) {
    const isNew = !group;
    const g = {
      name: group?.name ?? '', description: group?.description ?? '', permissions: new Set(group?.permissions ?? []),
      cats: new Set(group?.scope_categories ?? []), hosts: (group?.scope_hosts ?? []).join(', '), members: new Set(group?.member_ids ?? []),
    };
    const body = openDrawer({ title: isNew ? '사용자 그룹 추가' : `사용자 그룹 수정: ${group.name}` });
    body.innerHTML = html`
      <section class="form-section form-grid">
        <h3>그룹</h3>
        <label>이름<input class="input" data-name value="${g.name}" maxlength="64" required placeholder="예: DB팀, 보안팀, 의료정보과"></label>
        <label>설명<input class="input" data-desc value="${g.description}" maxlength="200"></label>
      </section>
      <section class="form-section">
        <h3>기능 권한 <span class="muted">선택하지 않으면 조회만 할 수 있습니다.</span></h3>
        <div class="check-list tall full">${Object.entries(data.permissions).map(([k, label]) => {
          const [, head, more = ''] = /^(.*?)(?: \((.*)\))?$/.exec(label);
          return html`<label><input type="checkbox" data-perm="${k}" ${g.permissions.has(k) ? 'checked' : ''}>${head}${more ? html` <span class="muted small">${more}</span>` : ''}</label>`;
        })}</div>
      </section>
      <section class="form-section form-grid">
        <h3>조회 범위 <span class="muted">둘 다 비우면 전체를 조회합니다. 둘 다 지정하면 분류와 PC가 모두 일치하는 로그만 조회합니다.</span></h3>
        <div class="form-line"><span>분류</span><div class="chips">${Object.keys(data.categories).map((c) => html`
          <button type="button" class="chip ${g.cats.has(c) ? 'on' : ''}" aria-pressed="${g.cats.has(c)}" data-cat="${c}">${categoryLabel(c)}</button>`)}</div></div>
        <label>PC 이름<input class="input mono" data-hosts value="${g.hosts}" placeholder="예: MED-*, DB-01 (쉼표로 구분, * 사용 가능)"></label>
      </section>
      <section class="form-section">
        <h3>구성원</h3>
        <div class="check-list tall">${users.map((u) => html`
          <label><input type="checkbox" data-member="${u.id}" ${g.members.has(u.id) ? 'checked' : ''}><span class="mono">${u.username}</span> ${u.display_name || ''}
            <span class="muted small">${u.role_label}${u.is_active ? '' : ', 비활성'}</span></label>`)}</div>
      </section>
      <div data-msg></div>
      <div class="form-actions">
        ${isNew ? '' : html`<button type="button" class="btn ghost danger" data-delete>그룹 삭제</button>`}
        <span class="grow"></span>
        <button type="button" class="btn" data-cancel>취소</button>
        <button type="button" class="btn primary" data-save>${isNew ? '그룹 추가' : '저장'}</button>
      </div>`;
    body.querySelectorAll('[data-cat]').forEach((b) => b.addEventListener('click', () => {
      const c = b.dataset.cat;
      g.cats.has(c) ? g.cats.delete(c) : g.cats.add(c);
      b.classList.toggle('on', g.cats.has(c));
      b.setAttribute('aria-pressed', String(g.cats.has(c)));
    }));
    body.querySelector('[data-cancel]').addEventListener('click', closeDrawer);
    body.querySelector('[data-save]').addEventListener('click', async () => {
      const payload = {
        name: body.querySelector('[data-name]').value.trim(),
        description: body.querySelector('[data-desc]').value.trim(),
        permissions: [...body.querySelectorAll('[data-perm]:checked')].map((x) => x.dataset.perm),
        scope_categories: [...g.cats],
        scope_hosts: body.querySelector('[data-hosts]').value.split(',').map((x) => x.trim()).filter(Boolean),
        member_ids: [...body.querySelectorAll('[data-member]:checked')].map((x) => Number(x.dataset.member)),
      };
      try {
        await api.send(isNew ? 'POST' : 'PUT', isNew ? '/api/user-groups' : `/api/user-groups/${group.id}`, payload);
        closeDrawer();
        toast(`'${payload.name}' 그룹을 저장했습니다.`, { type: 'success' });
        keepPlace(root, load);
      } catch (err) {
        body.querySelector('[data-msg]').innerHTML = errorBox(err);
      }
    });
    body.querySelector('[data-delete]')?.addEventListener('click', async () => {
      const okDel = await confirmModal({
        title: '사용자 그룹 삭제',
        message: `'${group.name}' 그룹을 삭제하시겠습니까?\n구성원에게 이 그룹의 권한과 조회 범위가 적용되지 않습니다.${
          group.scope_categories.length || group.scope_hosts.length ? '\n다른 그룹이 없는 구성원은 전체 로그를 조회할 수 있게 됩니다.' : ''}`,
        danger: true,
        confirmText: '삭제',
      });
      if (!okDel) return;
      try {
        await api.send('DELETE', `/api/user-groups/${group.id}`);
        closeDrawer();
        toast('사용자 그룹을 삭제했습니다.', { type: 'success' });
        keepPlace(root, load);
      } catch (err) {
        body.querySelector('[data-msg]').innerHTML = errorBox(err);
      }
    });
  }

  root.querySelector('[data-add]').addEventListener('click', () => openGroup(null));
  await load();
}


// ------------------------------------------------------------------ 권한 검토 (B-72 2단계, ISMS 2.5.6, ADR-058)
const REVIEW_STATUS = { open: ['stale', '진행 중'], signed: ['stale', '승인 대기'], approved: ['online', '승인됨'] };
const DECISIONS = [['keep', '유지'], ['revoke', '회수'], ['change', '조정']];
const DECISION_LABEL = Object.fromEntries(DECISIONS);
const DECISION_TAG = { keep: '', revoke: 'bad', change: 'warn' };
const ENTRY_LABEL = { decision: '결정', sign: '서명', approve: '승인', reject: '반려' };

function reviewStatus(status) {
  const [cls, label] = REVIEW_STATUS[status] ?? ['offline', status];
  return html`<span class="status ${cls}"><span class="dot"></span>${label}</span>`;
}

function defaultTitle(now = new Date()) {
  return `${now.getFullYear()}년 ${Math.floor(now.getMonth() / 3) + 1}분기 권한 검토`;
}

async function mountReviews(root) {
  let disposed = false;
  root.innerHTML = html`
    <h1 class="page-title">권한 검토</h1>
    ${TABS('reviews', html`<button type="button" class="btn sm primary" data-start>새 권한 검토 시작</button>`)}
    <section class="card"><div data-list><div class="skeleton"></div></div>
      <div class="card-foot" data-foot>${lockNote('결정, 서명, 승인, 반려 기록은 수정하거나 삭제할 수 없습니다. 결과는 CSV로 내려받아 심사 증적으로 제출할 수 있습니다 (ISMS 2.5.6).')}</div></section>
    <section class="card"><div class="card-head"><h2 class="card-title">진행 방법</h2></div>
      <dl class="kv policy">
        <dt>대상</dt><dd>시작 시점의 모든 계정입니다. 역할, 그룹, 권한, 조회 범위, 마지막 사용을 함께 저장합니다.</dd>
        <dt>결정</dt><dd>활성 계정마다 유지, 회수, 조정 중 하나를 선택합니다. 회수와 조정은 사유가 필수입니다.</dd>
        <dt>회수</dt><dd>계정이 자동으로 비활성화되지 않습니다. 검토 화면이나 사용자 탭에서 비활성화하세요.</dd>
        <dt>결재</dt><dd>모두 결정하면 점검자가 서명하고 다른 관리자가 승인하거나 반려합니다. 반려는 사유가 필수이며, 반려된 검토는 다시 수정할 수 있습니다.</dd>
      </dl></section>`;

  async function load() {
    let data;
    try {
      data = await api.get('/api/access-reviews');
    } catch (err) {
      root.querySelector('[data-list]').innerHTML = errorBox(err);
      return;
    }
    if (disposed || !root.isConnected) return;
    setPage({ count: data.items.length ? `${fmtNum(data.items.length)}건` : '' });
    root.querySelector('[data-cycle]')?.remove();
    if (data.days) {
      root.querySelector('[data-foot]').insertAdjacentHTML('beforeend', html`<p class="form-note" data-cycle>검토 주기 ${data.days}일(<code>WLM_ACCESS_REVIEW_DAYS</code>). 마지막 승인 후 이 기간이 지나면 운영 준비도와 점검 보고서에 표시됩니다.</p>`);
    }
    root.querySelector('[data-list]').innerHTML = data.items.length ? html`<div class="table-wrap"><table class="table">
        <thead><tr><th>검토</th><th>상태</th><th class="r">결정</th><th class="r">회수</th><th>시작</th><th>시작 시각</th><th>서명</th><th>승인</th><th>승인 시각</th></tr></thead>
        <tbody>${data.items.map((r) => html`<tr class="clickable" data-review="${r.id}">
          <td class="nowrap"><button type="button" class="row-open">${r.title}</button></td>
          <td class="nowrap">${reviewStatus(r.status)}</td>
          <td class="r num">${fmtNum(r.decided)} / ${fmtNum(r.active)}</td>
          <td class="r num ${r.revokes ? '' : 'muted'}">${fmtNum(r.revokes || 0)}</td>
          <td class="nowrap mono">${r.started_by}</td>
          <td class="nowrap">${ts(r.started_at, { seconds: false })}</td>
          <td class="nowrap mono">${r.signed_by || none()}</td>
          <td class="nowrap mono">${r.approved_by || none()}</td>
          <td class="nowrap">${r.approved_by ? ts(r.approved_at, { seconds: false }) : none()}</td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">권한 검토가 없습니다. '새 권한 검토 시작'을 누르세요.</div>`;
    root.querySelectorAll('[data-review]').forEach((tr) => tr.addEventListener('click', () => openReview(Number(tr.dataset.review))));
  }

  root.querySelector('[data-start]').addEventListener('click', async () => {
    const title = await promptModal({ title: '새 권한 검토', message: '검토 이름을 입력하세요. 현재 계정과 권한을 기준으로 시작합니다.',
      defaultValue: defaultTitle(), confirmText: '시작' });
    if (title == null) return;
    try {
      const res = await api.send('POST', '/api/access-reviews', { title: title.trim() });
      toast('권한 검토를 시작했습니다.', { type: 'success' });
      await load();
      openReview(res.id);
    } catch (err) {
      toast(err.message, { type: 'error' });
    }
  });

  let names = {};     // 권한 코드 → 이름 (사용자 그룹 화면과 같은 것). 못 받으면 코드 그대로
  let panel = null;   // 열려 있는 검토의 패널 본문
  async function post(id, body) {
    const into = panel;   // 기다리는 사이 다른 검토를 열었으면 그 패널에 그리지 않게 지금 것을 잡아 둔다
    await api.send('POST', `/api/access-reviews/${id}/entries`, body);
    await load();
    await openReview(id, into, body.user_id ?? null);
  }

  function account(u, editable) {
    const d = u.decision;
    const notes = [!u.is_active && `검토 시작 시 비활성${u.disabled_reason === 'dormant' ? ' (장기 미사용)' : ''}`, u.now_active === null && '삭제된 계정', u.scoped && '조회 범위 제한', u.mfa && '2단계 인증 사용'].filter(Boolean);
    const form = u.is_active && editable;
    return html`<li class="check-item">
      <div class="check-head"><b class="mono">${u.username}</b>${u.display_name ? html`<span>${u.display_name}</span>` : ''}<span class="tag">${u.role_label}</span>
        ${notes.length ? html`<span class="muted small">${notes.join(', ')}</span>` : ''}
        ${d ? html`<span class="tag ${DECISION_TAG[d.decision]}">${DECISION_LABEL[d.decision]}</span>` : u.is_active ? html`<span class="tag dashed">미결정</span>` : ''}</div>
      <dl class="check-facts"><dt>그룹</dt><dd>${u.groups.length ? tags(u.groups) : none('없음')}</dd>
        <dt>권한</dt><dd>${u.permissions.length ? tags(u.permissions.map((p) => (names[p] ?? p).split(' (')[0])) : none('조회만')}</dd>
        <dt>마지막 사용</dt><dd title="${u.last_used ? fmtTime(u.last_used) : ''}">${u.last_used ? fmtRelative(u.last_used) : none('없음')}</dd></dl>
      ${form ? html`<div class="check-form">
          <select class="select" data-decision="${u.id}" data-field="${u.id}/decision" aria-label="${u.username} 결정">
            <option value="">결정 선택</option>${DECISIONS.map(([v, l]) => html`<option value="${v}" ${d?.decision === v ? 'selected' : ''}>${l}</option>`)}</select>
          <input class="input" data-note="${u.id}" data-field="${u.id}/note" maxlength="1000" placeholder="사유 (회수·조정은 필수)" value="${d?.note || ''}" aria-label="${u.username} 사유">
          <button type="button" class="btn" data-save="${u.id}">저장</button></div>`
        : d?.note ? html`<p class="check-note">${d.note}</p>` : ''}
      ${d ? html`<p class="check-by"><span class="mono">${d.author}</span> ${ts(d.at, { seconds: false })}
        ${d.decision === 'revoke' && u.now_active ? html`<button type="button" class="btn sm danger" data-disable="${u.id}" data-name="${u.username}">계정 비활성화</button>` : ''}</p>` : ''}</li>`;
  }

  /** into = 이미 열린 패널 본문(저장한 뒤) — 패널을 새로 열지 않고 본문만 다시 그려 같은 줄 근처를 계속 본다 */
  async function openReview(id, into = null, saved = null) {
    let r;
    try {
      [r, names] = await Promise.all([api.get(`/api/access-reviews/${id}`),
        Object.keys(names).length ? names : api.get('/api/user-groups').then((g) => g.permissions).catch(() => ({}))]);
    } catch (err) {
      toast(err.message, { type: 'error' });
      return;
    }
    if (disposed || !root.isConnected || (into && !into.isConnected)) return;   // 그 사이 패널을 닫았으면 다시 열지 않는다
    const open = r.status === 'open';
    const content = html`<div class="doc-view">
      ${approvalSteps(r, '계정별 결정', `활성 계정 ${fmtNum(r.active)}개 중 ${fmtNum(r.decided)}개`)}
      ${r.rejected && open ? html`<div class="callout warn">반려됨 (<span class="mono">${r.rejected.author}</span>): ${r.rejected.note}</div>` : ''}
      ${r.follow_up.length ? html`<div class="error-box">회수로 결정했으나 활성 상태인 계정: ${r.follow_up.join(', ')}. 아래에서 비활성화하세요.</div>` : ''}
      <ol class="check-items">${r.users.map((u) => account(u, open))}</ol>
      ${r.status === 'approved' ? '' : html`<h3 class="section-title">결재</h3>
        ${approvalForm(r, { mine: r.signed?.author === currentUser().username,
          missing: `결정하지 않은 계정 ${r.missing.length}개: ${r.missing.slice(0, 5).join(', ')}${r.missing.length > 5 ? ' …' : ''}`,
          selfNote: '본인이 서명한 검토입니다. 다른 관리자가 승인하거나 반려해야 합니다.', max: 1000 })}`}
      <h3 class="section-title">기록</h3>
      ${records(r.entries, ENTRY_LABEL, (e) => (e.username ? html`<span><span class="mono">${e.username}</span> ${DECISION_LABEL[e.decision]}</span>` : ''))}</div>`;
    const body = into ?? openDrawer({ title: r.title, subtitle: html`<span class="mono">${r.started_by}</span> 시작 · <span class="mono">${fmtTime(r.started_at, { seconds: false })}</span>`,
      actions: html`<button type="button" class="btn sm" data-csv>${icon('download')}CSV 내려받기</button>` });
    redraw(body, content, saved);
    if (!into) {
      panel = body;
      trackDrafts(body);
      document.querySelector('.drawer [data-csv]')?.addEventListener('click', () =>
        exportCsv(`/api/access-reviews/${id}/csv`, {}, { what: '권한 검토 결과', format: '' }));
    }

    const run = (fn) => runOnce(body, fn);
    const decide = (kind, what, note) => run(async () => { if (await confirmDrafts(body, what)) await post(id, { kind, note: body.querySelector(note).value }); });
    body.querySelectorAll('[data-save]').forEach((b) => b.addEventListener('click', () => run(async () => {
      const userId = Number(b.dataset.save);
      const decision = body.querySelector(`[data-decision="${userId}"]`).value;
      if (!decision) { toast('유지·회수·조정 중 하나를 선택하세요.', { type: 'error' }); return; }
      await post(id, { kind: 'decision', user_id: userId, decision, note: body.querySelector(`[data-note="${userId}"]`).value });
    })));
    body.querySelector('[data-sign]')?.addEventListener('click', () => decide('sign', '서명', '[data-sign-note]'));
    body.querySelector('[data-approve]')?.addEventListener('click', () => decide('approve', '승인', '[data-approve-note]'));
    body.querySelector('[data-reject]')?.addEventListener('click', () => decide('reject', '반려', '[data-approve-note]'));
    body.querySelectorAll('[data-disable]').forEach((b) => b.addEventListener('click', () => run(async () => {
      const ok = await confirmModal({ title: '계정 비활성화', message: `${b.dataset.name} 계정을 비활성화하시겠습니까?\n접속 중인 세션이 종료되고 로그인할 수 없습니다.`, danger: true, confirmText: '비활성화' });
      if (!ok) return;
      await api.send('PATCH', `/api/users/${b.dataset.disable}`, { is_active: false });
      toast(`${b.dataset.name} 계정을 비활성화했습니다.`, { type: 'success' });
      await load();
      await openReview(id, body);
    })));
  }

  await load();
  return () => { disposed = true; };
}
