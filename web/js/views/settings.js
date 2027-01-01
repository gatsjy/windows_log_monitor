// 환경설정 (관리자 전용): 알림 수신자 · 수신 그룹 · 외부 연동(웹훅/Oracle) · 메일 서버 · 점검 보고서 · 로그 보관 · 보안 연결.
// 하위 주소: #/settings/contacts | groups | channels | smtp | reports | retention | tls
// 비밀값(비밀번호·웹훅 주소·헤더)은 서버가 돌려주지 않는다 → 입력란이 비어 있으면 '기존 값 유지'.
// 단 보내는 곳(주소·계정)이 바뀌면 저장된 비밀값을 쓰지 않는다(서버가 422) → 입력하는 동안 미리 알린다 (askSecretAgain).
import * as api from '../api.js';
import { closeDrawer, openDrawer } from '../drawer.js';
import { jsonView } from '../jsonview.js';
import { bindCopy, hash, names, section, signature, state } from '../ledger.js';
import { setPage } from '../pagebar.js';
import { confirmModal, errorBox, fmtNum, fmtRelative, fmtTime, html, keepPlace, navigate, promptModal, toast, ts } from '../util.js';

const TABS = [
  ['contacts', '수신자'], ['groups', '수신 그룹'], ['channels', '외부 연동 (웹훅·Oracle)'], ['smtp', '메일 서버'],
  ['reports', '보고서 일정'], ['retention', '백업·로그 보관'], ['tls', '보안 연결'],
];
/** 이 화면의 문제: 탭 바로 아래의 띠 하나 (알림 화면과 같은 모양). @param {[string, boolean][]} [list] [글, 급한가] */
const alarm = (list) => (list?.length ? html`<div class="alarm ${list.some(([, bad]) => bad) ? 'down' : ''}" role="status"><b>확인 필요</b><ul>${list.map(([t, bad]) => html`<li class="${bad ? 'bad' : ''}">${t}</li>`)}</ul></div>` : '');
const SECRET_HINT = '저장됨. 변경할 때만 입력';
const MIN_SEVERITY = [['info', '모든 알림 (정보 이상)'], ['warning', '경고 이상'], ['error', '오류 이상'], ['critical', '심각만']];
const MIN_LABEL = Object.fromEntries(MIN_SEVERITY);

function minSeveritySelect(value = 'info') {
  return html`<label>받을 최소 수준<select class="select" name="min_severity">
    ${MIN_SEVERITY.map(([k, l]) => html`<option value="${k}" ${value === k ? 'selected' : ''}>${l}</option>`)}</select></label>`;
}

/** 보내는 곳이 바뀌었으면(moved) 비밀값 칸을 꼭 채우게 하고 이유를 보인다. 칸 바로 뒤에 안내를 끼운다 */
function askSecretAgain(form, field, moved, hint) {
  const kept = field.placeholder;
  const note = document.createElement('div');
  note.className = 'error-box';
  note.setAttribute('role', 'status');
  note.textContent = hint;
  note.hidden = true;
  (field.closest('.form-row') ?? field.closest('label')).after(note);
  const check = () => {
    const need = moved();
    field.required = need;
    field.placeholder = need ? '다시 입력하세요' : kept;
    note.hidden = !need || !!field.value.trim();
  };
  form.addEventListener('input', check);
  return check;   // 단추로 바뀌는 값(Oracle 접속 방식)은 input 이벤트가 없어 직접 부른다
}

function ok(text) {
  return html`<div class="callout good">${text}</div>`;
}

const none = (text = '–') => html`<span class="muted">${text}</span>`;

// 쓰는 곳: 알림 규칙(이름 목록) + 점검 보고서의 받는 곳. 쓰는 중이면 이름을 바꾸거나 지울 수 없다 (서버가 막는다)
function usedBy(list, report) {
  const parts = [list?.length ? `규칙 ${list.length}개` : '', report ? '점검 보고서' : ''].filter(Boolean);
  return parts.length ? html`<span title="${(list ?? []).join(', ')}">${parts.join(', ')}</span>` : none('미사용');
}

function usedNote(t) {
  const parts = [t?.used_by?.length ? `규칙 ${t.used_by.join(', ')}` : '', t?.report_target ? '점검 보고서' : ''].filter(Boolean);
  return parts.length ? html`<p class="form-note">사용 중: ${parts.join(' · ')}. 이름을 변경하거나 삭제하려면 해당 설정에서 먼저 제외하세요.</p>` : '';
}

/** 수정 패널 맨 아래의 단추 줄 — 삭제는 왼쪽 끝에 떼어 둔다 */
const formActions = (deletable, extra = '') => html`<div class="form-actions">
  ${deletable ? html`<button class="btn ghost danger" type="button" data-delete>삭제</button>` : ''}<span class="grow"></span>
  ${extra}<button class="btn primary" type="submit">저장</button></div>`;

const checkRow = (name, checked, label) => html`<label class="check-row"><input type="checkbox" name="${name}" ${checked ? 'checked' : ''}>${label}</label>`;

async function run(button, out, fn) {
  button.disabled = true;
  out.innerHTML = '<p class="form-note">처리 중…</p>';
  try {
    await fn();
  } catch (err) {
    out.innerHTML = errorBox(err);
  } finally {
    button.disabled = false;
  }
}

export async function mount(root, params, sub) {
  const tab = TABS.some(([k]) => k === sub) ? sub : 'contacts';
  let meta = {};

  root.innerHTML = html`
    <h1 class="page-title">환경설정</h1>
    <div class="tabbar"><div class="tabs" role="tablist" data-tabs>${TABS.map(([k, l]) =>
      html`<button type="button" role="tab" class="${k === tab ? 'on' : ''}" aria-selected="${k === tab}" data-tab="${k}">${l}</button>`)}</div>
      <div class="toolbar" data-tools></div></div>
    <div data-warn></div>
    <div data-body><div class="skeleton"></div></div>`;
  root.querySelectorAll('[data-tab]').forEach((b) => b.addEventListener('click', () => navigate(`settings/${b.dataset.tab}`)));
  // 휴대폰에서는 탭 줄이 옆으로 넘친다. 고른 탭이 가려져 있으면 보이는 데까지 민다
  const bar = root.querySelector('[data-tabs]');
  const on = bar.querySelector('.on');
  bar.scrollLeft = Math.max(0, on.offsetLeft - bar.offsetLeft - (bar.clientWidth - on.offsetWidth) / 2);
  const body = root.querySelector('[data-body]');

  try {
    meta = await api.get('/api/settings/meta');
  } catch (err) {
    body.innerHTML = errorBox(err);
    return;
  }
  if (!meta.secret_key_set) {
    root.querySelector('[data-warn]').innerHTML = html`<div class="error-box">
      <code>WLM_SECRET_KEY</code>가 없어 비밀번호와 웹훅 주소를 저장할 수 없습니다. <code>.env</code>에 설정한 뒤 서버를 다시 시작하세요.</div>`;
  }

  const renderers = { contacts, groups, channels, smtp, reports: reportSettings, retention, tls: tlsSettings };
  await renderers[tab](body, meta);
}

/** 탭 줄 오른쪽 끝의 단추 (탭마다 다르다). 저장한 뒤 다시 그려도 같은 자리에 하나만 있다 */
function tools(body, content) {
  const el = body.parentElement.querySelector('[data-tools]');
  el.innerHTML = content;
  return el;
}

/** 제목 옆 건수. 응답이 화면을 떠난 뒤에 왔으면 다른 화면의 제목을 건드리지 않는다 */
const count = (body, text) => { if (body.isConnected) setPage({ count: text }); };

// ================================================================ 수신자

async function contacts(body) {
  const [{ items }, { items: groupList }] = await Promise.all([
    api.get('/api/settings/contacts'), api.get('/api/settings/groups'),
  ]);
  count(body, `수신자 ${fmtNum(items.length)}명`);
  body.innerHTML = html`
    ${items.length ? html`<div class="table-wrap fit"><table class="table">
        <thead><tr><th>이름</th><th>부서</th><th>이메일</th><th>전화</th><th>수신 그룹</th></tr></thead>
        <tbody>${items.map((c) => html`<tr class="clickable ${c.is_active ? '' : 'row-done'}" data-edit="${c.id}">
          <td class="nowrap run"><button type="button" class="row-open">${c.name}</button>${c.is_active ? '' : ' (알림 받지 않음)'}</td>
          <td class="nowrap">${c.department || none()}</td>
          <td class="nowrap mono">${c.email || state('이메일 없음', 'warn')}</td>
          <td class="nowrap mono">${c.phone || none()}</td>
          <td>${c.groups.length ? names(c.groups) : none('없음')}</td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">등록된 수신자가 없습니다.</div>`}
    <p class="table-note">수신자는 로그인 계정과 별개입니다. 수신 그룹에 속한 수신자만 메일을 받습니다.</p>`;

  const edit = (c) => {
    const drawer = openDrawer({ title: c ? `수신자 수정: ${c.name}` : '수신자 추가' });
    const inGroup = new Set(c?.group_ids ?? []);
    drawer.innerHTML = html`<form class="form-grid" data-form>
      <label>이름<input class="input" name="name" required maxlength="100" value="${c?.name ?? ''}"></label>
      <label>이메일<input class="input mono" name="email" type="email" maxlength="254" value="${c?.email ?? ''}" placeholder="kim@example.com"></label>
      <label>전화 (참고용)<input class="input mono" name="phone" maxlength="40" value="${c?.phone ?? ''}"></label>
      <label>부서<input class="input" name="department" maxlength="100" value="${c?.department ?? ''}"></label>
      <label>메모<input class="input" name="memo" maxlength="500" value="${c?.memo ?? ''}"></label>
      ${checkRow('is_active', c?.is_active ?? true, '알림 받음')}
      <div class="form-line"><span>수신 그룹</span><div class="check-list">${groupList.length ? groupList.map((g) => html`<label><input type="checkbox" name="group" value="${g.id}" ${inGroup.has(g.id) ? 'checked' : ''}> ${g.name}</label>`) : none('없음')}</div></div>
      <div data-error></div>
      ${formActions(c)}
    </form>`;
    const form = drawer.querySelector('form');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const data = {
        name: form.name.value, email: form.email.value || null, phone: form.phone.value || null,
        department: form.department.value, memo: form.memo.value, is_active: form.is_active.checked,
        group_ids: [...form.querySelectorAll('[name=group]:checked')].map((i) => Number(i.value)),
      };
      try {
        await (c ? api.send('PUT', `/api/settings/contacts/${c.id}`, data) : api.send('POST', '/api/settings/contacts', data));
        closeDrawer();
        toast(`'${data.name}' 수신자를 저장했습니다.`, { type: 'success' });
        keepPlace(body.parentElement, () => contacts(body));
      } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
    });
    form.querySelector('[data-delete]')?.addEventListener('click', async () => {
      const ok = await confirmModal({
        title: '수신자 삭제',
        message: `'${c.name}' 수신자를 삭제하시겠습니까?\n수신 그룹에서도 제외됩니다.`,
        danger: true,
        confirmText: '삭제',
      });
      if (!ok) return;
      try {
        await api.send('DELETE', `/api/settings/contacts/${c.id}`);
        closeDrawer();
        keepPlace(body.parentElement, () => contacts(body));
        toast(`'${c.name}' 수신자를 삭제했습니다.`, { type: 'success' });
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    });
  };
  tools(body, html`<button type="button" class="btn sm primary" data-add>수신자 추가</button>`).querySelector('[data-add]').addEventListener('click', () => edit(null));
  body.querySelectorAll('[data-edit]').forEach((tr) => tr.addEventListener('click', () => edit(items.find((c) => c.id === Number(tr.dataset.edit)))));
}

// ============================================================== 수신 그룹

async function groups(body) {
  const [{ items }, { items: people }] = await Promise.all([api.get('/api/settings/groups'), api.get('/api/settings/contacts')]);
  const byId = Object.fromEntries(people.map((p) => [p.id, p]));
  count(body, `수신 그룹 ${fmtNum(items.length)}개`);
  body.innerHTML = html`
    ${items.length ? html`<div class="table-wrap fit"><table class="table">
        <thead><tr><th>그룹</th><th>구성원</th><th class="r">메일 받는 인원</th><th>받을 최소 수준</th><th>사용</th></tr></thead>
        <tbody>${items.map((g) => html`<tr class="clickable" data-edit="${g.id}">
          <td><button type="button" class="row-open">${g.name}</button>${g.description ? html`<div class="muted small">${g.description}</div>` : ''}</td>
          <td><span class="wrap">${g.member_ids.length ? names(g.member_ids.map((id) => byId[id]?.name ?? id)) : none('없음')}</span></td>
          <td class="r num">${g.deliverable ? `${fmtNum(g.deliverable)}명` : state('없음', 'bad')}</td>
          <td class="nowrap">${MIN_LABEL[g.min_severity]}</td>
          <td class="nowrap">${usedBy(g.used_by, g.report_target)}</td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">등록된 수신 그룹이 없습니다.</div>`}
    <p class="table-note"><a href="#/alerts/rules">탐지 규칙</a>의 <code>notify</code>에 그룹 이름을 지정합니다. 예: <code>notify: [운영팀, 보안팀]</code>.
        메일 받는 인원은 '알림 받음'이고 이메일이 있는 구성원 수입니다.</p>`;

  const edit = (g) => {
    const drawer = openDrawer({ title: g ? `수신 그룹 수정: ${g.name}` : '수신 그룹 추가' });
    const members = new Set(g?.member_ids ?? []);
    drawer.innerHTML = html`<form class="form-grid">
      <label>그룹 이름 <small>규칙의 notify 값</small><input class="input" name="name" required maxlength="64" value="${g?.name ?? ''}"></label>
      ${usedNote(g)}
      <label>설명<input class="input" name="description" maxlength="200" value="${g?.description ?? ''}"></label>
      ${minSeveritySelect(g?.min_severity)}
      <div class="form-line top"><span>구성원</span><div class="pick-list">
        <input class="input" data-filter placeholder="이름·부서·이메일 검색" aria-label="구성원 검색">
        <div class="check-list tall">${people.length ? people.map((p) => html`<label data-person="${`${p.name} ${p.department} ${p.email ?? ''}`.toLowerCase()}">
          <input type="checkbox" name="member" value="${p.id}" ${members.has(p.id) ? 'checked' : ''}>
          ${p.name} <span class="muted">${p.department}</span> <span class="muted mono">${p.email ?? '(이메일 없음)'}</span>${p.is_active ? '' : html` <span class="muted">알림 받지 않음</span>`}</label>`)
          : none('등록된 수신자가 없습니다. \'수신자\' 탭에서 등록하세요.')}</div></div></div>
      <div data-error></div>
      ${formActions(g)}
    </form>`;
    const form = drawer.querySelector('form');
    form.querySelector('[data-filter]').addEventListener('input', (e) => {
      const q = e.target.value.trim().toLowerCase();
      form.querySelectorAll('[data-person]').forEach((l) => { l.hidden = q && !l.dataset.person.includes(q); });
    });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const data = { name: form.name.value, description: form.description.value, min_severity: form.min_severity.value,
        member_ids: [...form.querySelectorAll('[name=member]:checked')].map((i) => Number(i.value)) };
      try {
        await (g ? api.send('PUT', `/api/settings/groups/${g.id}`, data) : api.send('POST', '/api/settings/groups', data));
        closeDrawer();
        toast(`'${data.name}' 그룹을 저장했습니다.`, { type: 'success' });
        keepPlace(body.parentElement, () => groups(body));
      } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
    });
    form.querySelector('[data-delete]')?.addEventListener('click', async () => {
      const ok = await confirmModal({
        title: '수신 그룹 삭제',
        message: `'${g.name}' 그룹을 삭제하시겠습니까?\n수신자는 삭제되지 않습니다.`,
        danger: true,
        confirmText: '삭제',
      });
      if (!ok) return;
      try {
        await api.send('DELETE', `/api/settings/groups/${g.id}`);
        closeDrawer();
        keepPlace(body.parentElement, () => groups(body));
        toast(`'${g.name}' 그룹을 삭제했습니다.`, { type: 'success' });
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    });
  };
  tools(body, html`<button type="button" class="btn sm primary" data-add>그룹 추가</button>`).querySelector('[data-add]').addEventListener('click', () => edit(null));
  body.querySelectorAll('[data-edit]').forEach((tr) => tr.addEventListener('click', () => edit(items.find((g) => g.id === Number(tr.dataset.edit)))));
}

// ============================================================== 외부 연동

async function channels(body, meta) {
  const [{ items }, tns] = await Promise.all([api.get('/api/settings/channels'), api.get('/api/settings/oracle/tnsnames')]);
  count(body, `외부 연동 ${fmtNum(items.length)}개`);
  body.innerHTML = html`
    ${items.length ? html`<div class="table-wrap fit"><table class="table">
        <thead><tr><th>이름</th><th>종류</th><th>대상</th><th>받을 최소 수준</th><th>사용</th><th>변경</th></tr></thead>
        <tbody>${items.map((c) => html`<tr class="clickable ${c.is_active ? '' : 'row-done'}" data-edit="${c.id}">
          <td><button type="button" class="row-open">${c.name}</button>${c.is_active ? '' : ' (사용 안 함)'}
            ${c.description ? html`<div class="muted small">${c.description}</div>` : ''}</td>
          <td class="nowrap">${c.type === 'oracle' ? `Oracle, ${meta.oracle_modes[c.config.mode] ?? ''}` : '웹훅'}</td>
          <td class="break"><span class="wrap ${c.error ? '' : 'mono'}">${c.error ? state(c.error, 'bad') : c.target}</span></td>
          <td class="nowrap">${MIN_LABEL[c.min_severity]}</td>
          <td class="nowrap">${usedBy(c.used_by, c.report_target)}</td>
          <td class="nowrap run" title="${fmtTime(c.updated_at)}">${fmtRelative(c.updated_at)} <span class="mono muted">${c.updated_by || ''}</span></td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">등록된 외부 연동이 없습니다.</div>`}
    ${section('Oracle tnsnames.ora', '접속 방식 \'TNS 이름\'에 사용합니다. Oracle 클라이언트의 tnsnames.ora 내용을 붙여 넣으세요.', html`<div class="form-stack">
        <textarea class="input editor tns-editor" data-tns aria-label="tnsnames.ora 내용" spellcheck="false" placeholder="ERP_PROD =\n  (DESCRIPTION =\n    (ADDRESS = (PROTOCOL = TCP)(HOST = db.corp.local)(PORT = 1521))\n    (CONNECT_DATA = (SID = ORCL)))">${tns.text}</textarea>
        <div class="toolbar"><button type="button" class="btn" data-save-tns>저장</button>
          <span class="form-note">등록된 별칭: ${tns.aliases.length ? names(tns.aliases, 'mono') : '없음'}. 저장 위치: <span class="mono">${tns.path}</span></span></div>
        <div data-tns-msg></div></div>`)}`;

  const reload = () => keepPlace(body.parentElement, () => channels(body, meta));
  const saveTns = async (dropPasswords) => {
    const text = body.querySelector('[data-tns]').value;
    try {
      const res = await api.send('PUT', '/api/settings/oracle/tnsnames', { text, drop_passwords: dropPasswords });
      if (res.passwords_dropped.length) {
        toast(`저장했습니다. 다음 연동의 비밀번호를 다시 입력하세요: ${res.passwords_dropped.join(', ')}`, { type: 'warning' });
        reload();   // 목록에 '비밀번호가 없음'이 보이게
        return;
      }
      body.querySelector('[data-tns-msg]').innerHTML = ok(`저장했습니다. 별칭: ${res.aliases.join(', ') || '없음'}`);
    } catch (err) {
      // 연동이 쓰는 별칭이 다른 곳을 가리키게 됨 — 저장된 비밀번호를 지우고 저장할지 묻는다
      if (dropPasswords || err.reason !== 'drop_passwords') throw err;
      if (!await confirmModal({ title: '저장된 비밀번호 삭제', message: err.message, danger: true,
        confirmText: '비밀번호 삭제 후 저장', cancelText: '취소' })) throw err;
      await saveTns(true);
    }
  };
  body.querySelector('[data-save-tns]').addEventListener('click', (e) => run(e.target, body.querySelector('[data-tns-msg]'), () => saveTns(false)));
  tools(body, html`<button type="button" class="btn sm" data-add="webhook">웹훅 추가</button><button type="button" class="btn sm" data-add="oracle">Oracle DB 추가</button>`)
    .querySelectorAll('[data-add]').forEach((b) => b.addEventListener('click', () =>
    (b.dataset.add === 'oracle' ? editOracle(null, meta, tns.aliases, reload) : editWebhook(null, meta, reload))));
  body.querySelectorAll('[data-edit]').forEach((tr) => tr.addEventListener('click', () => {
    const c = items.find((x) => x.id === Number(tr.dataset.edit));
    if (c.type === 'oracle') editOracle(c, meta, tns.aliases, reload); else editWebhook(c, meta, reload);
  }));
}

function commonFields(c) {
  return html`
    <label>이름 <small>규칙의 notify 값</small><input class="input" name="name" required maxlength="64" value="${c?.name ?? ''}"></label>
    <label>설명<input class="input" name="description" maxlength="200" value="${c?.description ?? ''}"></label>
    ${minSeveritySelect(c?.min_severity)}
    ${checkRow('is_active', c?.is_active ?? true, '사용')}`;
}

async function saveChannel(c, data) {
  if (c) {
    await api.send('PUT', `/api/settings/channels/${c.id}`, data);
    return c.id;
  }
  return (await api.send('POST', '/api/settings/channels', data)).id;
}

async function deleteChannel(c, done) {
  const ok = await confirmModal({
    title: '연동 삭제',
    message: `'${c.name}' 연동을 삭제하시겠습니까?`,
    danger: true,
    confirmText: '삭제',
  });
  if (!ok) return;
  try {
    await api.send('DELETE', `/api/settings/channels/${c.id}`);
    closeDrawer();
    done();
    toast(`'${c.name}' 연동을 삭제했습니다.`, { type: 'success' });
  } catch (err) {
    toast(err.message, { type: 'error' });
  }
}

// 형식별 설치 안내 — 받는 쪽 설정을 잘못하면 '전송 성공'인데 메시지가 안 보이는 경우가 있다 (ADR-030)
const FORMAT_NOTES = {
  slack: 'Slack 앱 \'Incoming Webhooks\'에서 만든 주소(hooks.slack.com/services/…)를 입력하세요. 주소마다 채널 하나로 전송됩니다.',
  teams: 'Teams 워크플로 템플릿 \'웹후크 요청이 수신되면 채널에 게시\'로 만든 주소를 입력하고, 트리거 권한은 \'누구나\'로, 인증 헤더는 비워 두세요. 전송 성공(202)은 접수만 뜻하므로 게시 여부는 워크플로 실행 기록에서 확인하세요.',
  dooray: '두레이 대화방 설정 > 서비스 연동 > Incoming 의 \'연동 URL 복사\' 주소를 입력하세요. 주소마다 1초에 1건까지 전송합니다.',
  jandi: '잔디 토픽 > 잔디 커넥트 > Incoming Webhook 의 주소(wh.jandi.com/…)를 입력하세요. Accept 헤더는 자동으로 추가됩니다.',
};

/** 주소의 호스트로 메신저 형식을 짐작한다 (예: hooks.slack.com → slack). 모르면 null */
function guessFormat(url, formats) {
  let host;
  try { host = new URL(url).hostname.toLowerCase(); } catch { return null; }
  return formats.find((f) => f.hosts.some((h) => host === h || host.endsWith(`.${h}`)))?.key ?? null;
}

function editWebhook(c, meta, done) {
  const formats = meta.webhook_formats ?? [{ key: 'json', label: 'json', hosts: [] }];
  const current = c?.config.format ?? 'json';
  const drawer = openDrawer({ title: c ? `웹훅 수정: ${c.name}` : '웹훅 추가', subtitle: 'Slack·Teams·두레이·잔디·사내 시스템으로 HTTP POST 전송' });
  drawer.innerHTML = html`<form class="form-grid">
    <section class="form-section form-grid">${commonFields(c)}</section>
    <section class="form-section form-grid"><h3>전송</h3>
      <label>웹훅 주소<input class="input mono" name="url" ${c ? '' : 'required'} placeholder="${c ? `${c.target}  (${SECRET_HINT})` : 'https://hooks.slack.com/services/…'}"></label>
      <div class="error-box" data-url-warning hidden></div>
      <label>보내는 형식<select class="select" name="format">
        ${formats.map((f) => html`<option value="${f.key}" ${f.key === current ? 'selected' : ''}>${f.label}</option>`)}
      </select></label>
      <p class="form-note" data-format-hint></p>
      <div class="hint-box" data-format-note hidden></div>
      <div class="form-line"><span>본문</span><div class="toolbar"><button class="btn sm" type="button" data-preview>예시 미리보기</button>
        <span class="form-note">전송하지 않고 본문만 표시합니다.</span></div></div>
      <div data-preview-box></div>
      <label class="top">추가 헤더 <small>한 줄에 하나</small>
        <textarea class="input mono" name="headers" rows="3" placeholder="${c?.has_headers ? '저장됨. 변경할 때만 입력, 모두 삭제하려면 - 입력' : '예: Authorization: Bearer 토큰'}"></textarea></label>
      <label>시간 제한(초)<input class="input mono short" name="timeout" type="number" min="1" max="60" value="${c?.config.timeout_sec ?? 10}"></label>
    </section>
    <div data-error></div>
    ${formActions(c, c ? html`<button class="btn" type="button" data-test>테스트 발송</button>` : '')}
  </form>`;
  const form = drawer.querySelector('form');
  const out = form.querySelector('[data-error]');
  const hint = form.querySelector('[data-format-hint]');
  const previewBox = form.querySelector('[data-preview-box]');
  // 주소를 붙여 넣으면 맞는 형식을 권한다. 사용자가 형식을 직접 고른 뒤에는 바꾸지 않는다
  let pickedByUser = !!c;
  let beforeAuto = null; // 자동으로 바꾸기 전 형식 — 주소가 더는 맞지 않으면 되돌린다
  const showFormatNote = () => {
    // 형식별 안내 (Teams 는 202 '접수' 만 확인되고, 워크플로 템플릿에 따라 인증 헤더를 넣으면 안 된다)
    const note = FORMAT_NOTES[form.format.value] ?? '';
    form.querySelector('[data-format-note]').textContent = note;
    form.querySelector('[data-format-note]').hidden = !note;
  };
  // 형식이 바뀌면(직접이든 자동이든) 이전 형식의 안내·미리보기를 지운다
  const onFormatChanged = () => { previewBox.innerHTML = ''; hint.textContent = ''; showFormatNote(); };
  form.format.addEventListener('change', () => { pickedByUser = true; beforeAuto = null; onFormatChanged(); });
  showFormatNote();
  const warnBox = form.querySelector('[data-url-warning]');
  const showUrlWarning = (url) => {
    const warning = (meta.webhook_url_warnings ?? []).find((w) => url.includes(w.match));
    warnBox.textContent = warning?.text ?? '';
    warnBox.hidden = !warning;
  };
  // 서버(호스트·포트)가 바뀌면 저장된 추가 헤더(인증 토큰)는 새 서버로 가지 않는다
  const origin = (url) => { try { return new URL(url).origin; } catch { return null; } };
  if (c?.has_headers) {
    askSecretAgain(form, form.headers, () => !!form.url.value.trim() && origin(form.url.value.trim()) !== origin(c.target),
      '웹훅 주소의 서버가 변경되었습니다. 추가 헤더를 다시 입력하고, 필요 없으면 - 를 입력하세요.');
  }
  // 저장된 연동은 주소를 돌려받지 않지만 호스트(target)로 종료된 주소(Office 365 커넥터 등)는 알 수 있다
  if (c?.target) showUrlWarning(c.target);
  form.url.addEventListener('input', () => {
    const url = form.url.value.trim();
    showUrlWarning(url || c?.target || '');
    const guess = guessFormat(url, formats);
    if (!pickedByUser && beforeAuto !== null && guess !== form.format.value) {
      form.format.value = beforeAuto; // 주소를 바꿔 더는 그 메신저가 아니면 자동으로 고른 형식을 되돌린다
      beforeAuto = null;
      onFormatChanged();
    }
    if (!guess || guess === form.format.value) return;
    const label = formats.find((f) => f.key === guess).label.split(/\s*[\u2014:(]/)[0];
    if (pickedByUser) {
      hint.textContent = `${label} 주소입니다. 보내는 형식을 확인하세요.`;
      return;
    }
    if (beforeAuto === null) beforeAuto = form.format.value;
    form.format.value = guess;
    onFormatChanged();
    hint.textContent = `주소에 맞춰 ${label} 형식을 선택했습니다.`;
  });
  form.querySelector('[data-preview]').addEventListener('click', (e) => run(e.target, previewBox, async () => {
    const res = await api.send('POST', '/api/settings/webhook-preview', { format: form.format.value });
    const extra = Object.entries(res.headers).filter(([k]) => !['Content-Type', 'User-Agent'].includes(k));
    previewBox.innerHTML = html`${extra.length ? html`<p class="form-note">함께 보내는 헤더: <span class="mono">${
      extra.map(([k, v]) => `${k}: ${v}`).join(', ')}</span></p>` : ''}<div class="preview-json" data-json></div>`;
    jsonView(previewBox.querySelector('[data-json]'), res.body);
  }));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const raw = form.headers.value.trim();
    let headers;
    if (raw === '-') headers = {};
    else if (raw) headers = Object.fromEntries(raw.split('\n').filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim(), l.slice(l.indexOf(':') + 1).trim()]));
    try {
      await saveChannel(c, { name: form.name.value, type: 'webhook', description: form.description.value,
        is_active: form.is_active.checked, min_severity: form.min_severity.value, url: form.url.value || null, headers,
        config: { format: form.format.value, timeout_sec: Number(form.timeout.value) } });
      closeDrawer();
      toast(`'${form.name.value}' 연동을 저장했습니다.`, { type: 'success' });
      done();
    } catch (err) { out.innerHTML = errorBox(err); }
  });
  form.querySelector('[data-test]')?.addEventListener('click', (e) => run(e.target, out, async () => {
    await api.send('POST', `/api/settings/channels/${c.id}/test`);
    out.innerHTML = ok('전송했습니다. 저장된 설정을 사용했습니다.');
  }));
  form.querySelector('[data-delete]')?.addEventListener('click', () => deleteChannel(c, done));
}

function editOracle(c, meta, aliases, done) {
  const cfg = c?.config ?? { mode: 'tns', port: 1521, sql: meta.oracle_default_sql };
  const drawer = openDrawer({ title: c ? `Oracle DB 수정: ${c.name}` : 'Oracle DB 추가', subtitle: '알림 발생 시 SQL 실행' });
  const binds = (list) => list.map((b) => html`<code>:${b}</code> `);
  drawer.innerHTML = html`<form class="form-grid" data-oracle>
    <section class="form-section form-grid">${commonFields(c)}</section>
    <section class="form-section form-grid"><h3>접속</h3>
      <div class="form-line"><span>접속 방식</span><div class="seg" data-modes role="group" aria-label="접속 방식">${Object.entries(meta.oracle_modes).map(([k, l]) =>
        html`<button type="button" data-mode="${k}">${l}</button>`)}</div></div>
      <div class="form-grid" data-mode-fields="tns">
        <label>TNS 이름 <small>tnsnames.ora 별칭</small><input class="input mono" name="tns_alias" list="tns-aliases" value="${cfg.tns_alias ?? ''}" placeholder="ERP_PROD"></label>
        <datalist id="tns-aliases">${aliases.map((a) => html`<option value="${a}">`)}</datalist>
        <p class="form-note">${aliases.length ? html`등록된 별칭: <span class="mono">${aliases.join(', ')}</span>` : '등록된 별칭이 없습니다. tnsnames.ora를 먼저 저장하세요.'}</p>
      </div>
      <div class="form-grid" data-mode-fields="sid service">
        <label>호스트<input class="input mono" name="host" value="${cfg.host ?? ''}" placeholder="db.corp.local"></label>
        <label>포트<input class="input mono short" name="port" type="number" value="${cfg.port ?? 1521}"></label></div>
      <div class="form-grid" data-mode-fields="sid"><label>SID<input class="input mono" name="sid" value="${cfg.sid ?? ''}" placeholder="ORCL"></label></div>
      <div class="form-grid" data-mode-fields="service"><label>서비스 이름<input class="input mono" name="service_name" value="${cfg.service_name ?? ''}" placeholder="ORCLPDB1"></label></div>
      <div class="form-grid" data-mode-fields="dsn"><label class="top">접속 문자열<textarea class="input mono" name="dsn" rows="3" placeholder="db.corp.local:1521/ORCLPDB1  또는  (DESCRIPTION=...)">${cfg.dsn ?? ''}</textarea></label></div>
      <label>계정<input class="input mono" name="user" value="${cfg.user ?? ''}" autocomplete="off"></label>
      <label>비밀번호<input class="input" name="password" type="password" autocomplete="new-password" placeholder="${c?.has_secret ? SECRET_HINT : ''}"></label>
      <div class="form-line"><span></span><div class="toolbar"><button class="btn sm" type="button" data-probe>연결 시험</button><span class="form-note">입력한 값으로 접속만 확인합니다. 저장되지 않습니다.</span></div></div>
      <div data-probe-out></div>
    </section>
    <section class="form-section"><h3>알림 SQL</h3>
      <textarea class="input editor mono sql-editor" name="sql" aria-label="알림 SQL" spellcheck="false">${cfg.sql ?? meta.oracle_default_sql}</textarea>
      <p class="form-note">바인드 변수: ${binds(meta.oracle_binds)}<br>시각은 UTC TIMESTAMP입니다. 프로시저 호출: <code>BEGIN 프로시저(:rule_name, :host); END;</code> 기본 테이블 DDL: docs/oracle_alerts.sql</p>
    </section>
    <section class="form-section"><h3>생존 신호 SQL <span class="muted">선택, 1분마다 실행</span></h3>
      <textarea class="input editor mono beat-editor" name="heartbeat_sql" aria-label="생존 신호 SQL" spellcheck="false"
        placeholder="MERGE INTO LOGMON_HEARTBEAT h USING dual ON (h.ID = 1) WHEN MATCHED THEN UPDATE SET h.AT = :at, h.STATUS = :status">${cfg.heartbeat_sql ?? ''}</textarea>
      <p class="form-note">DB 감시에서 이 행의 갱신 중단을 확인해 서버 장애를 감지합니다.
        바인드 변수: ${binds(meta.oracle_heartbeat_binds || [])}<br>status 값: ok, warn, down. 테이블 예시: docs/oracle_alerts.sql</p>
    </section>
    ${c ? html`<section class="form-section"><h3>조회 쿼리 실행 <span class="muted">SELECT 전용, 최대 200행, 감사 로그에 기록</span></h3>
      <textarea class="input editor mono beat-editor" data-query aria-label="조회 쿼리" spellcheck="false">SELECT * FROM LOGMON_ALERTS ORDER BY FIRED_AT DESC FETCH FIRST 20 ROWS ONLY</textarea>
      <div class="toolbar"><button class="btn sm" type="button" data-run>실행</button><span class="form-note mono" data-query-meta></span></div>
      <div data-query-out></div></section>` : ''}
    <div data-error></div>
    ${formActions(c, c ? html`<button class="btn" type="button" data-dry>SQL 시험 실행 (롤백)</button>
      <button class="btn" type="button" data-commit>테스트 알림 실제 저장</button>` : '')}
  </form>`;

  const form = drawer.querySelector('[data-oracle]');
  let mode = cfg.mode || 'tns';
  const showMode = () => {
    form.querySelectorAll('[data-mode]').forEach((b) => { b.classList.toggle('on', b.dataset.mode === mode); b.setAttribute('aria-pressed', String(b.dataset.mode === mode)); });
    form.querySelectorAll('[data-mode-fields]').forEach((el) => { el.hidden = !el.dataset.modeFields.split(' ').includes(mode); });
  };
  let checkSecret = () => {};
  form.querySelectorAll('[data-mode]').forEach((b) => b.addEventListener('click', () => { mode = b.dataset.mode; showMode(); checkSecret(); }));
  showMode();

  const config = () => ({
    mode, user: form.user.value, tns_alias: form.tns_alias.value, host: form.host.value, port: Number(form.port.value) || 1521,
    sid: form.sid.value, service_name: form.service_name.value, dsn: form.dsn.value, sql: form.sql.value,
    heartbeat_sql: form.heartbeat_sql.value,
  });
  const out = form.querySelector('[data-error]');
  // 접속처·계정이 저장된 것과 달라지면 저장된 비밀번호를 쓰지 않는다 (서버 oracle.OracleConn.destination 과 같은 칸)
  const destination = (x) => JSON.stringify([x.mode, x.user, ...{ tns: ['tns_alias'], sid: ['host', 'port', 'sid'],
    service: ['host', 'port', 'service_name'], dsn: ['dsn'] }[x.mode].map((k) => x[k])].map((v) => String(v ?? '').trim()));
  if (c?.has_secret) {
    checkSecret = askSecretAgain(form, form.password, () => destination(config()) !== destination(cfg),
      '접속 방식·주소·계정이 변경되었습니다. 비밀번호를 다시 입력하세요.');
  }

  form.querySelector('[data-probe]').addEventListener('click', (e) => {
    const probeOut = form.querySelector('[data-probe-out]');
    run(e.target, probeOut, async () => {
      const r = await api.send('POST', '/api/settings/oracle/test-connection', {
        config: config(), password: form.password.value || null, channel_id: c?.id ?? null });
      probeOut.innerHTML = ok(`접속했습니다. DB ${r.db_name} · 서비스 ${r.service_name} · 스키마 ${r.schema} · 버전 ${r.version}`);
    });
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await saveChannel(c, { name: form.name.value, type: 'oracle', description: form.description.value,
        is_active: form.is_active.checked, min_severity: form.min_severity.value, password: form.password.value || null, config: config() });
      closeDrawer();
      toast(`'${form.name.value}' 연동을 저장했습니다.`, { type: 'success' });
      done();
    } catch (err) { out.innerHTML = errorBox(err); }
  });
  form.querySelector('[data-dry]')?.addEventListener('click', (e) => run(e.target, out, async () => {
    const r = await api.send('POST', `/api/settings/channels/${c.id}/oracle/dry-run`, { commit: false });
    out.innerHTML = ok(`저장된 SQL을 실행하고 롤백했습니다. ${r.rowcount}행 · 바인드 변수: ${r.binds.join(', ')}`);
  }));
  form.querySelector('[data-commit]')?.addEventListener('click', async (e) => {
    const okCommit = await confirmModal({
      title: 'Oracle 테스트 알림 저장',
      message: 'Oracle에 테스트 알림 1건을 저장하시겠습니까?',
      confirmText: '저장',
    });
    if (!okCommit) return;
    run(e.target, out, async () => {
      await api.send('POST', `/api/settings/channels/${c.id}/oracle/dry-run`, { commit: true });
      out.innerHTML = ok('테스트 알림을 저장했습니다. 규칙 이름: 테스트 알림, 대상: TEST-PC');
      toast('테스트 알림을 Oracle에 저장했습니다.', { type: 'success' });
    });
  });
  form.querySelector('[data-delete]')?.addEventListener('click', () => deleteChannel(c, done));

  drawer.querySelector('[data-run]')?.addEventListener('click', (e) => {
    const qOut = drawer.querySelector('[data-query-out]');
    run(e.target, qOut, async () => {
      const r = await api.send('POST', `/api/settings/channels/${c.id}/oracle/query`, { sql: drawer.querySelector('[data-query]').value, max_rows: 200 });
      drawer.querySelector('[data-query-meta]').textContent = `${fmtNum(r.rows.length)}행${r.truncated ? ' (200행까지 표시)' : ''} · ${r.elapsed_ms}ms`;
      qOut.innerHTML = r.columns.length ? html`<div class="table-wrap query-result"><table class="table">
        <thead><tr>${r.columns.map((col) => html`<th>${col}</th>`)}</tr></thead>
        <tbody>${r.rows.map((row) => html`<tr>${row.map((v) => html`<td class="mono">${v === null ? html`<span class="muted">NULL</span>` : String(v).slice(0, 300)}</td>`)}</tr>`)}</tbody>
      </table></div>` : '<div class="empty">조회 결과가 없습니다.</div>';
    });
  });
}

// ============================================================== 메일 서버

/** 점검 보고서 일정·받는 곳 (ADR-032). 받는 곳이 없어도 보고서는 만들어 저장한다 */
async function reportSettings(body) {
  const s = await api.get('/api/settings/report');
  const c = s.config;
  const days = ['월', '화', '수', '목', '금', '토', '일'];
  const gone = c.targets.filter((t) => !s.targets.includes(t));   // 설정에는 있는데 그룹·웹훅이 없어진 이름
  tools(body, html`<a class="btn ghost sm" href="#/reports">보고서 이력</a>`);
  body.innerHTML = section('정기 작성', `정한 시각에 보고서를 만들어 저장하고 받는 곳에 보냅니다. 시각은 표시 시간대(${s.tz}) 기준입니다.`, html`
      <form class="form-grid card-form">
        <div class="form-line"><span>일간 보고서</span><div class="toolbar">
          <label class="check-row"><input type="checkbox" name="daily" ${c.daily.enabled ? 'checked' : ''}>매일</label>
          <input class="input mono" type="time" name="daily_time" value="${c.daily.time}" aria-label="일간 보고서 시각">
          <span class="form-note">전날을 집계합니다.</span></div></div>
        <div class="form-line"><span>주간 보고서</span><div class="toolbar">
          <label class="check-row"><input type="checkbox" name="weekly" ${c.weekly.enabled ? 'checked' : ''}>매주</label>
          <select class="select" name="weekday" aria-label="주간 보고서 요일">${days.map((d, i) => html`<option value="${i + 1}" ${c.weekly.weekday === i + 1 ? 'selected' : ''}>${d}요일</option>`)}</select>
          <input class="input mono" type="time" name="weekly_time" value="${c.weekly.time}" aria-label="주간 보고서 시각">
          <span class="form-note">지난주 월~일을 집계합니다.</span></div></div>
        <div class="form-line top"><span>받는 곳</span><div class="form-stack">
          ${s.targets.length ? html`<div class="check-list">${s.targets.map((t) => html`
            <label><input type="checkbox" data-target="${t}" ${c.targets.includes(t) ? 'checked' : ''}>${t}</label>`)}</div>
            <p class="form-note">수신 그룹에는 전체 내용을 메일로, 웹훅에는 요약과 링크를 보냅니다. 받는 곳이 없어도 보고서는 저장됩니다.</p>`
            : html`<p class="form-note">등록된 수신 그룹이나 웹훅이 없습니다. '수신 그룹' 또는 '외부 연동' 탭에서 먼저 추가하세요. 받는 곳이 없어도 보고서는 저장됩니다.</p>`}
          ${gone.length ? html`<div class="error-box">등록되지 않은 받는 곳에는 전송되지 않습니다: ${gone.join(', ')}. 저장하면 목록에서 제외됩니다.</div>` : ''}</div></div>
        <div data-error></div>
        <div class="form-line"><span></span><div class="toolbar"><button class="btn primary" type="submit">저장</button></div></div>
      </form>`);
  const form = body.querySelector('form');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api.send('PUT', '/api/settings/report', {
        daily: { enabled: form.daily.checked, time: form.daily_time.value },
        weekly: { enabled: form.weekly.checked, weekday: Number(form.weekday.value), time: form.weekly_time.value },
        targets: [...form.querySelectorAll('[data-target]:checked')].map((x) => x.dataset.target),
      });
      toast('점검 보고서 설정을 저장했습니다.', { type: 'success' });
      keepPlace(body, () => reportSettings(body));
    } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
  });
}

async function smtp(body) {
  const s = await api.get('/api/settings/smtp');
  const v = s.value || {};
  const secure = { starttls: 'STARTTLS', ssl: 'SSL/TLS' };
  const now = s.effective;
  body.innerHTML = html`
    ${section('적용 중', '', html`<dl class="kv">
        <dt>메일 서버</dt><dd>${now.host ? html`<span class="mono">${now.host}:${now.port}</span> ${now.security === 'none' ? html`<span class="tag plain">평문</span>` : html`<span class="tag tls">${secure[now.security] ?? now.security}</span>`}` : '없음'}</dd>
        <dt>설정 위치</dt><dd>${s.source === 'db' ? '환경설정 화면. 호스트를 비우고 저장하면 서버 .env 설정이 적용됩니다.' : html`서버 <code>.env</code> (<code>WLM_SMTP_*</code>). 호스트를 입력하고 저장하면 이 화면의 설정이 우선 적용됩니다.`}</dd>
        ${s.updated_at ? html`<dt>마지막 변경</dt><dd>${signature(s.updated_by, s.updated_at)}</dd>` : ''}</dl>`)}
    ${section('메일 서버 설정', '알림과 점검 보고서를 이 서버로 보냅니다.', html`<form class="form-grid card-form">
        <label>SMTP 호스트<input class="input mono" name="host" value="${v.host ?? ''}" placeholder="${s.env.host || 'smtp.corp.local'}"></label>
        <label>포트<input class="input mono short" name="port" type="number" value="${v.port ?? 587}"></label>
        <label>보안 연결<select class="select" name="security">
          ${[['starttls', 'STARTTLS (기본 587)'], ['ssl', 'SSL/TLS (기본 465)'], ['none', '없음 (사내 릴레이, 기본 25)']].map(([k, l]) =>
            html`<option value="${k}" ${(v.security ?? 'starttls') === k ? 'selected' : ''}>${l}</option>`)}
        </select></label>
        <label>계정 <small>인증 없으면 비움</small><input class="input mono" name="user" value="${v.user ?? ''}" autocomplete="off"></label>
        <label>비밀번호<input class="input" name="password" type="password" autocomplete="new-password" placeholder="${s.has_password ? SECRET_HINT : ''}"></label>
        ${s.has_password ? checkRow('clear', false, '저장된 비밀번호 삭제') : ''}
        <label>보내는 사람<input class="input mono" name="sender" value="${v.sender ?? ''}" placeholder="${s.env.sender}"></label>
        <div data-error></div>
        <div class="form-line"><span></span><div class="toolbar"><button class="btn primary" type="submit">저장</button></div></div>
      </form>`)}
    ${section('테스트 메일', '적용 중인 설정으로 한 통을 보냅니다.', html`<div class="form-grid card-form">
        <div class="form-line"><span>받는 주소</span><div class="toolbar"><input class="input mono grow" data-to type="email" aria-label="테스트 메일 받는 주소"><button type="button" class="btn" data-test>보내기</button></div></div>
        <div data-test-out></div></div>`)}`;
  const form = body.querySelector('form');
  if (s.has_password) {
    // 서버 targets._smtp_moved 와 같은 판단. 호스트를 비우거나(.env 로) 계정을 비우면(인증 없음) 비밀번호가 나가지 않아 묻지 않는다
    askSecretAgain(form, form.password, () => !form.clear.checked && !!form.host.value.trim() && !!form.user.value.trim() && (
      form.host.value.trim() !== (v.host ?? '') || (Number(form.port.value) || 587) !== (v.port ?? 587) || form.user.value.trim() !== (v.user ?? '')
      || (form.security.value === 'none' && v.security !== 'none')),
    '메일 서버의 주소·포트·계정이 변경되었거나 보안 연결이 해제되었습니다. 비밀번호를 다시 입력하세요.');
  }
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api.send('PUT', '/api/settings/smtp', {
        host: form.host.value, port: Number(form.port.value) || 587, security: form.security.value, user: form.user.value,
        sender: form.sender.value, password: form.password.value || null, clear_password: form.clear?.checked ?? false });
      toast('메일 서버 설정을 저장했습니다.', { type: 'success' });
      keepPlace(body, () => smtp(body));
    } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
  });
  body.querySelector('[data-test]').addEventListener('click', (e) => {
    const out = body.querySelector('[data-test-out]');
    run(e.target, out, async () => {
      await api.send('POST', '/api/settings/smtp/test', { to: body.querySelector('[data-to]').value });
      out.innerHTML = ok('전송했습니다. 받은 편지함을 확인하세요.');
    });
  });
}

// ============================================================== 로그 보관

const mb = (bytes) => `${(bytes / 1024 / 1024).toLocaleString('ko-KR', { maximumFractionDigits: 1 })} MB`;
const day = (iso) => fmtTime(iso, { seconds: false }).slice(0, 10);

// 문제가 없을 때의 문구. 복구 시험을 아직 안 했거나 마지막 시험이 실패(8일 넘게 지나 경고에서 빠짐)면 '정상'이라고 하지 않는다
function verifyNote(b) {
  const v = b.last_verify;
  if (v?.ok) return '백업과 복구 시험이 정상입니다.';
  const how = b.schedule.verify_day ? `복구 시험은 매주 ${b.schedule.verify_day}요일에 자동 실행됩니다.` : '자동 복구 시험이 꺼져 있으므로 시험 서버에서 직접 확인하세요.';
  return v ? `백업은 정상이지만 마지막 복구 시험(8일 넘게 경과)이 실패했습니다. ${how}` : `백업은 정상이며 복구 시험 기록은 없습니다. ${how}`;
}

const NO_RECORD = state('기록 없음', 'warn');

/** 작업마다 한 줄: 일정 · 마지막 결과와 시각 · 내용 (backup 서비스가 남긴 감사로그 기준, ADR-031) */
function backupJobs(b) {
  const sch = b.schedule;
  const last = b.last_backup;
  const v = b.last_verify;
  const re = b.last_restore;
  const r = b.replica;
  const copied = r?.enabled ? r.last : null;
  const counts = (c) => (c ? Object.entries(c).map(([k, n]) => `${k} ${fmtNum(n)}`).join(', ') : '');
  const when = (x, good, label = '실패') => (!x ? NO_RECORD : html`${good ? '' : html`${state(label, 'bad')} `}${ts(x.at, { seconds: false })} <span class="muted">${fmtRelative(x.at)}</span>`);
  const line = (name, plan, at, detail) => html`<tr><td class="nowrap"><b>${name}</b></td><td class="nowrap">${plan}</td><td class="nowrap run">${at}</td><td class="break run">${detail}</td></tr>`;
  return html`${b.problems.length ? '' : html`<p class="form-note">${verifyNote(b)}</p>`}
    <div class="table-wrap"><table class="table">
      <thead><tr><th>작업</th><th>일정</th><th>마지막 실행</th><th>내용</th></tr></thead>
      <tbody>
        ${line('백업', html`매일 ${sch.time} <span class="muted">최근 ${fmtNum(sch.keep)}개 보관</span>`, when(last, true), last ? html`<span class="mono">backups/${last.file}</span>
          <span class="muted">${mb(last.bytes)}, ${fmtNum(last.seconds)}초</span> ${hash(last.sha256, 12)}` : none())}
        ${line('복구 시험', sch.verify_day ? `매주 ${sch.verify_day}요일` : none('꺼짐'), when(v, v?.ok),
          v ? html`<span class="mono">${v.file}</span> <span class="muted">${v.ok ? counts(v.counts) : v.reason ?? ''}</span>` : none('최근 백업을 임시 DB에 복원해 봅니다.'))}
        ${line('외부 저장소 복제', r?.enabled ? '매일 백업 후' : none('꺼짐'), r?.enabled ? when(copied, copied?.ok) : none(),
          !r?.enabled ? html`백업과 보관 파일이 이 서버 디스크에만 있습니다. NAS 등을 마운트하고 <code>WLM_REPLICA=on</code>, <code>WLM_REPLICA_DIR</code>을 설정하세요(docs/AIRGAP.md).`
            : copied ? html`<span class="muted">신규 ${fmtNum(copied.copied ?? 0)}개, 만료 삭제 ${fmtNum(copied.deleted ?? 0)}개, 복제본 ${fmtNum(copied.files ?? 0)}개${copied.error ? `. ${copied.error}` : ''}</span>` : none())}
        ${re ? line('복원', none('수동'), when(re, true), html`<span class="mono">${re.file}</span>${re.safety_dump ? html` <span class="muted">복원 전 DB: <span class="mono">backups/${re.safety_dump}</span></span>` : ''}`) : ''}
      </tbody></table></div>
    <details class="more"><summary>수동 실행 명령</summary>
      <dl class="kv"><dt>백업</dt><dd><code>docker compose exec backup backup.sh backup</code></dd>
        <dt>복구 시험</dt><dd><code>docker compose exec backup backup.sh verify</code></dd>
        <dt>복제</dt><dd><code>docker compose exec backup backup.sh replicate</code></dd></dl>
      <p class="form-note">암호화 키가 있는 <code>.env</code>는 백업과 따로 보관하세요.</p></details>`;
}

/** 로그가 지나가는 길: 검색되는 기간과 압축 파일로 남는 기간을 길이로 — 90일과 1년의 차이가 숫자보다 먼저 보인다 */
function lifeBar(p) {
  // 서버의 정리 기준과 같게 (partitions.py): DB 기간이 0 이거나 전체 보관기간보다 길면 전체 보관기간까지만 둔다
  const longest = Math.max(p.max_keep_days ?? 0, p.retention_days);
  const db = Math.min(p.db_retention_days || longest, longest);
  const file = p.archiving ? longest - db : 0;
  const tiers = longest > p.retention_days;
  return html`<ol class="life">
    <li class="db" style="flex-grow:${Number(db)}"><b>DB ${fmtNum(db)}일</b><small>화면에서 바로 검색</small></li>
    ${file > 0 ? html`<li class="file" style="flex-grow:${Number(file)}"><b>보관 파일 ${tiers ? `최대 ${fmtNum(longest)}일` : `${fmtNum(longest)}일`}까지</b><small>${
      tiers ? `기본 ${fmtNum(p.retention_days)}일, 보관 등급에 따라 연장. ` : ''}압축 파일(.jsonl.gz)과 SHA-256. 복원하면 검색 가능</small></li>` : ''}
    <li class="end"><b>${fmtNum(longest)}일 뒤 삭제</b><small>${file > 0 ? '' : '보관 파일 없이 DB에서 삭제. '}감사 로그에 기록</small></li></ol>`;
}

/** 기록 종류별 보관기간과 법정 최소 (ADR-040) */
function retentionKinds(p) {
  if (!p.audit_retention_days) return '';   // 옛 서버
  const L = p.legal;
  const rows = [
    ['로그 (접속기록)', p.retention_days, L.log_days, 'WLM_RETENTION_DAYS', `1년 이상. 민감정보(진료정보) 처리 시스템은 ${L.sensitive_log_days / 365}년 이상`],
    ['알림 이력·처리 기록', p.alert_retention_days, null, 'WLM_ALERT_RETENTION_DAYS', '미설정 시 로그와 동일'],
    ['감사 로그', p.audit_retention_days, L.audit_days, 'WLM_AUDIT_RETENTION_DAYS', '권한 부여·변경·말소 기록 3년 이상'],
    ['점검 보고서', p.report_retention_days, L.log_days, 'WLM_REPORT_RETENTION_DAYS', '점검 증적'],
  ];
  return html`<div class="table-wrap"><table class="table">
      <thead><tr><th>기록</th><th class="r">보관</th><th class="r">법정 최소</th><th>기준</th><th>설정</th></tr></thead>
      <tbody>${rows.map(([label, days, min, env, note]) => html`<tr>
        <td class="nowrap">${label}</td>
        <td class="r num nowrap run">${min && days < min ? html`${state('미달', 'bad')} ` : ''}${fmtNum(days)}일</td>
        <td class="r num nowrap ${min ? '' : 'muted'}">${min ? `${fmtNum(min)}일` : '–'}</td>
        <td>${note}</td>
        <td><code>${env}</code></td></tr>`)}</tbody></table></div>
    ${!L.sensitive && p.retention_days < L.sensitive_log_days ? html`<p class="form-note">민감정보(진료정보) 처리 시스템의 접속기록은
      <code>WLM_SENSITIVE_ACCESS_LOG=on</code>과 <code>WLM_RETENTION_DAYS</code> ${fmtNum(L.sensitive_log_days)} 이상으로 설정하거나,
      해당 로그만 보관 등급으로 ${fmtNum(L.sensitive_log_days)}일 이상 보관하세요(개인정보의 안전성 확보조치 기준 제8조).</p>` : ''}`;
}

/** 이벤트 보관 등급 (B-70): config/retention.yaml — 화면은 조회만 */
function retentionTiers(p) {
  if (!('tiers' in p)) return '';   // 옛 서버
  return html`<h3>보관 등급</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>등급</th><th>검색 문장</th><th class="r">보관</th></tr></thead>
      <tbody>${p.tiers.map((t) => html`<tr>
        <td class="nowrap run">${t.name} <span class="muted mono">${t.id}</span></td>
        <td class="break"><code>${t.query}</code></td>
        <td class="r num nowrap">${fmtNum(t.keep_days)}일</td></tr>`)}
        <tr><td class="nowrap">기본</td><td class="muted">${p.tiers.length ? '등급에 해당하지 않는 로그' : '모든 로그 (설정된 등급 없음)'}</td><td class="r num nowrap">${fmtNum(p.retention_days)}일</td></tr>
      </tbody></table></div>
    <p class="form-note">여러 등급에 해당하는 로그는 가장 긴 기간을 적용합니다. 기간을 늘리면 기존 보관 파일에도 적용되고, 줄이면 새로 만드는 파일부터 적용됩니다. 설정 파일: <span class="mono">${p.tier_file}</span></p>`;
}

/** 쌓인 로그: DB 의 달과 보관 파일을 한 표에, 최근 달부터. 어디에 있든 '그 달의 로그'다 */
function stored(s) {
  const rows = s.partitions.reduce((n, x) => n + x.rows_estimate, 0);
  const bytes = (list) => mb(list.reduce((n, x) => n + x.bytes, 0));
  // 아직 오지 않은 달의 빈 파티션은 '쌓인 로그'가 아니다 — 표 아래 한 줄로
  const ahead = s.partitions.filter((x) => !x.rows_estimate && new Date(x.from) > new Date());
  const month = (from, to) => html`<td class="nowrap" title="${day(from)} ~ ${day(to)}">${from.slice(0, 7)}</td>`;
  const months = [
    ...s.partitions.filter((x) => !ahead.includes(x)).map((x) => ({ from: x.from, to: x.to, db: x })),
    ...s.archives.map((a, i) => ({ from: a.from, to: a.to, file: a, restore: s.archives.findIndex((b) => b.partition === a.partition) === i })),
  ].sort((x, y) => new Date(y.from) - new Date(x.from) || Boolean(y.db) - Boolean(x.db));
  return html`<p class="stored"><span>DB <b>약 ${fmtNum(rows)}건</b> ${bytes(s.partitions)}</span><span>보관 파일 ${s.archives.length ? html`<b>${fmtNum(s.archives.length)}개</b> ${bytes(s.archives)}` : html`<b>없음</b> DB 보관기간이 지난 달부터 자동 생성`}</span></p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>달</th><th>위치</th><th class="r">건수</th><th class="r">크기</th><th>유지 기한</th><th>파티션·파일</th><th><span class="sr-only">복원</span></th></tr></thead>
      <tbody>${months.map(({ from, to, db: x, file: a, restore }) => (x ? html`<tr>
          ${month(from, to)}<td class="nowrap">DB</td>
          <td class="r num nowrap">${x.rows_estimate ? `약 ${fmtNum(x.rows_estimate)}` : '0'}</td><td class="r num nowrap">${mb(x.bytes)}</td>
          <td class="nowrap">${x.hold_until ? html`<span title="복원한 파티션">${day(x.hold_until)} (복원본)</span>` : none()}</td>
          <td class="nowrap mono">${x.name}</td><td></td></tr>` : html`<tr>
          ${month(from, to)}<td class="nowrap run">보관 파일${a.tier ? ` (${a.tier_name || a.tier})` : ''}</td>
          <td class="r num nowrap">${fmtNum(a.rows)}</td><td class="r num nowrap">${mb(a.bytes)}</td>
          <td class="nowrap" title="${fmtNum(a.keep_days)}일">${a.expires_at ? day(a.expires_at) : none()}</td>
          <td class="break run" title="생성 ${fmtTime(a.created_at)}"><span class="mono">${a.file}</span> ${a.exists ? hash(a.sha256, 12) : state('파일 없음', 'bad')}</td>
          <td class="nowrap r run row-acts">${restore ? html`<button type="button" class="btn ghost sm" data-restore="${a.partition}" title="같은 달의 등급별 보관 파일도 함께 복원합니다.">복원</button>` : ''}</td></tr>`))}</tbody></table></div>
    <p class="form-note">${ahead.length ? html`다음 달 파티션은 미리 만들어 둡니다: <span class="mono">${ahead.map((x) => x.name).sort().join(', ')}</span>. ` : ''}보관 파일 위치(백업 대상): <span class="mono">${s.policy.archive_dir}</span></p>`;
}

/** 감사로그 위·변조 증명 (B-71): 해시 체인의 마지막 검증, 체인 머리, DB 밖 앵커 */
function integrityFacts(g) {
  const v = g.last_verify;
  const d = v?.detail || {};
  return html`<dl class="kv">
      <dt>마지막 검증</dt><dd>${v ? html`${d.ok ? '이상 없음' : state('위·변조 의심', 'bad')} ${ts(v.at, { seconds: false })}` : html`${NO_RECORD} 매일 자동 실행됩니다.`}</dd>
      ${v ? html`<dt>검증 범위</dt><dd>감사 로그 ${fmtNum(d.rows ?? 0)}행, 앵커 ${fmtNum(d.anchors_checked ?? 0)}개 대조${d.anchors_expired ? `, 보관기간이 지난 앵커 ${fmtNum(d.anchors_expired)}개` : ''}${d.events_hours ? `, 수집 로그 다이제스트 ${fmtNum(d.events_hours)}시간` : ''}</dd>` : ''}
      ${d.superseded?.length ? html`<dt>DB 복원</dt><dd>DB 복원으로 무효가 된 앵커 ${fmtNum(d.superseded.length)}개를 대조에서 제외했습니다. 복원 기록: 감사 로그 <span class="mono">#${d.superseded[0].restore_id}</span></dd>` : ''}
      <dt>체인 머리</dt><dd>${g.head ? html`<span class="mono">#${g.head.last_id}</span> ${hash(g.head.last_hash, 24)}` : none('없음')}</dd>
      <dt>앵커</dt><dd>${fmtNum(g.anchors)}개${g.last_anchor ? html`, 마지막 ${ts(g.last_anchor.at, { seconds: false })}` : ''}${g.replica ? '' : '. 외부 저장소 복제가 꺼져 있어 이 서버 디스크에만 있습니다.'}</dd>
    </dl>
    <p class="form-note">마지막 번호와 해시(앵커)는 보관 폴더의 <code>integrity-*.json</code>과 점검 보고서 메일에도 기록합니다.
      서버 명령: <code>python -m app.cli verify-chain</code>, 복제본 앵커 대조: <code class="nowrap">--anchors 폴더</code></p>`;
}

/** 이 화면의 문제를 한 곳에. 구역 안에서는 되풀이하지 않는다 → [글, 오류인지] */
function retentionProblems(s, g) {
  const p = s.policy;
  const d = g?.last_verify?.detail;
  return [
    ...s.backup.problems.map((t) => [t, true]),
    ...(g?.notices || []).map((n) => [n.text, n.level === 'bad']),
    ...(d && !d.ok ? (d.problems || []).slice(1).map((t) => [t, true]) : []),
    ...(p.warnings || []).filter((t) => !p.tier_error || !t.includes(p.tier_error)).map((t) => [t, true]),
    ...(p.tier_error ? [[`보관 등급 설정 오류로 보관 파일 생성과 삭제가 중지되었습니다. 로그는 DB에 유지됩니다. 오류: ${p.tier_error}`, true]] : []),
    ...(p.tiers?.length ? p.tier_notes.map((t) => [t, false]) : []),
  ];
}

// ================================================================ 보안 연결 (B-31 1단계, 읽기 전용)
// 바꾸는 것은 .env·인증서 파일·cli — 여기서는 지금 상태와 평문으로 보내는 PC 를 보인다
async function tlsSettings(body) {
  const t = await api.get('/api/settings/tls');
  const tag = (tls) => (tls ? html`<span class="tag tls">TLS</span>` : html`<span class="tag plain">평문</span>`);
  const path = (name, tls, port, open, closed) => html`<tr class="${open ? '' : 'row-done'}"><td class="nowrap">${name}</td><td>${tag(tls)}</td><td class="mono nowrap">${port}</td><td class="nowrap">${open ? '열림' : closed}</td></tr>`;
  body.innerHTML = html`
    ${alarm(t.problems?.map((p) => [p.text, p.level === 'error']))}
    ${section('전송 구간', t.enabled ? '' : html`TLS가 꺼져 있습니다. 설정 방법: docs/AIRGAP.md §7.5 (<code>WLM_TLS=on</code>)`, html`<div class="table-wrap"><table class="table">
        <thead><tr><th>구간</th><th>전송</th><th>포트·프로토콜</th><th>상태</th></tr></thead>
        <tbody>${path('화면·API', t.enabled, t.listeners.web, true)}
          ${path('에이전트 수집 (암호화)', true, t.listeners.ingest_tls_port, t.enabled, '꺼짐')}
          ${path('에이전트 수집 (평문)', false, t.listeners.ingest_port, t.listeners.ingest_plain, '차단됨')}</tbody></table></div>`)}
    ${t.enabled ? section('서버 인증서', '에이전트와 브라우저가 이 서버를 확인하는 인증서입니다.', html`<dl class="kv" data-cert>
        <dt>만료</dt><dd>${t.not_after ? html`${ts(t.not_after, { seconds: false })} ${state(t.days_left < 0 ? '만료됨' : `${fmtNum(t.days_left)}일 남음`, t.days_left <= 30 ? 'bad' : 'quiet')}` : none()}</dd>
        <dt>에이전트 확인</dt><dd>${t.ca_ok ? '가능' : state('불가', 'bad')}. 에이전트가 CA와 이름으로 이 서버를 확인할 수 있는지 판단합니다.</dd>
        <dt>DNS 이름</dt><dd>${t.dns_names.length ? names(t.dns_names, 'mono') : none('없음')}</dd>
        ${t.ip_names.length ? html`<dt>IP 주소</dt><dd>${names(t.ip_names, 'mono')}</dd>` : ''}
        <dt>서버 지문</dt><dd>${hash(t.cert_sha256, 64)}</dd>
        <dt>CA 지문</dt><dd>${hash(t.ca_sha256, 64)}</dd>
        <dt>HSTS</dt><dd class="${t.hsts_max_age == null ? '' : 'mono'}">${t.hsts_max_age == null ? '보내지 않음' : `max-age=${t.hsts_max_age}`}</dd>
      </dl>`, t.ca_download ? html`<button type="button" class="btn sm" data-ca title="사내 PC와 브라우저에 신뢰할 CA로 배포할 때 사용합니다.">CA 인증서 내려받기</button>` : '') : ''}
    ${section('평문으로 보내는 PC', `최근 7일에 로그를 보낸 ${fmtNum(t.pcs)}대 중 ${fmtNum(t.plain_pcs.length)}대입니다.${t.enabled && t.plain_pcs.length ? ' TLS 설치 묶음으로 다시 설치한 뒤 평문 수집을 차단하세요(docs/AIRGAP.md §7.5).' : ''}`,
    t.plain_pcs.length ? html`<p>${names(t.plain_pcs.slice(0, 200), 'mono')}</p>` : html`<p class="form-note">평문으로 보내는 PC가 없습니다.</p>`)}`;
  const cert = body.querySelector('[data-cert]');
  if (cert) bindCopy(cert);
  body.querySelector('[data-ca]')?.addEventListener('click', async (e) => {
    const ok = await confirmModal({ title: 'CA 인증서 내려받기', message: 'CA 인증서를 내려받으시겠습니까?\n개인키는 포함되지 않으며, 내려받은 기록은 감사 로그에 남습니다.', confirmText: '내려받기' });
    if (!ok) return;
    e.target.disabled = true;
    try {
      const res = await fetch('/api/settings/tls/ca.crt', { headers: { 'X-WLM-CSRF': '1' } });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
      const link = Object.assign(document.createElement('a'), { href: URL.createObjectURL(await res.blob()), download: 'logmon-ca.crt' });
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    } catch (err) {
      toast(err.message, { type: 'error' });
    } finally {
      e.target.disabled = false;
    }
  });
}

async function retention(body) {
  const [s, chain] = await Promise.all([api.get('/api/settings/retention'), api.get('/api/settings/integrity').catch(() => null)]);
  const p = s.policy;
  const problems = retentionProblems(s, chain);
  body.innerHTML = html`<div data-retention>
    ${alarm(problems)}
    ${section('쌓인 로그', '최근 달은 DB에, 지난 달은 압축한 보관 파일에 있습니다.', html`<div data-archive-msg></div>${stored(s)}`,
    html`<button type="button" class="btn sm" data-verify>보관 파일 무결성 확인</button>`)}
    ${section('보관 기간', html`1시간마다 월 단위로 옮기고 지웁니다. 기간은 서버 <code>.env</code>의 <code>WLM_DB_RETENTION_DAYS</code>, <code>WLM_RETENTION_DAYS</code>로 설정합니다.`,
    html`<div data-msg></div>${lifeBar(p)}${retentionKinds(p)}${retentionTiers(p)}`, html`<button type="button" class="btn sm" data-rotate>지금 실행</button>`)}
    ${section('백업', `DB를 매일 백업하고 복구되는지 시험합니다. 시각은 ${s.backup.schedule.tz} 기준입니다.`, backupJobs(s.backup))}
    ${chain ? section('위·변조 검증', '감사 로그를 SHA-256 해시 체인으로 연결하고 매일 검증합니다.', integrityFacts(chain), html`<button class="btn sm" type="button" data-chain-verify>지금 검증</button>`) : ''}</div>`;
  bindCopy(body.firstElementChild);
  const msg = body.querySelector('[data-msg]');
  const fileMsg = body.querySelector('[data-archive-msg]');
  // 결과를 반영해 다시 그린 뒤에도 초점은 누른 단추에 (키보드로 이어서 쓸 수 있게)
  const again = async (selector) => { await retention(body); body.querySelector(selector)?.focus({ preventScroll: true }); };
  body.querySelector('[data-chain-verify]')?.addEventListener('click', async (e) => {
    e.target.disabled = true;
    try {
      await api.send('POST', '/api/settings/integrity/verify');
      await again('[data-chain-verify]');   // 결과는 이 구역에 (감사로그 integrity.verify)
      toast('감사 로그 검증을 마쳤습니다. 결과는 이 화면에 표시됩니다.');
    } catch (err) {
      e.target.disabled = false;
      toast(err.message, { type: 'error' });
    }
  });
  body.querySelector('[data-rotate]').addEventListener('click', (e) => run(e.target, msg, async () => {
    await api.send('POST', '/api/settings/retention/rotate');
    await again('[data-rotate]');
    toast('로그 로테이션을 실행했습니다.', { type: 'success' });
  }));
  body.querySelector('[data-verify]').addEventListener('click', (e) => run(e.target, fileMsg, async () => {
    const { items } = await api.send('POST', '/api/settings/retention/verify');
    const bad = items.filter((i) => !i.ok);
    fileMsg.innerHTML = bad.length ? errorBox(new Error(`보관 파일 ${bad.length}개에 문제가 있습니다: ${bad.map((b) => `${b.file} (${b.problem})`).join(', ')}`))
      : ok(`보관 파일 ${items.length}개가 모두 정상입니다(SHA-256 일치).`);
  }));
  body.querySelectorAll('[data-restore]').forEach((b) => b.addEventListener('click', async () => {
    const days = await promptModal({
      title: '보관 파일 복원',
      message: `${b.dataset.restore} 로그를 DB로 불러옵니다. DB에 유지할 기간을 입력하세요.`,
      defaultValue: '14',
      placeholder: '유지 기간(일)',
      confirmText: '복원',
    });
    if (!days) return;
    run(b, fileMsg, async () => {
      const r = await api.send('POST', '/api/settings/retention/restore', { partition: b.dataset.restore, hold_days: Number(days) });
      await retention(body);
      toast(`${fmtNum(r.rows)}건을 불러왔습니다. 이벤트 검색에서 해당 기간을 조회하세요.`, { type: 'success', duration: 4500 });
    });
  }));
}
