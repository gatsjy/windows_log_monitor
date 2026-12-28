// 환경설정 (관리자 전용): 알림 수신자 · 수신 그룹 · 외부 연동(웹훅/Oracle) · 메일 서버.
// 하위 주소: #/settings/contacts | groups | channels | smtp
// 비밀값(비밀번호·웹훅 주소·헤더)은 서버가 돌려주지 않는다 → 입력란이 비어 있으면 '기존 값 유지'.
// 단 보내는 곳(주소·계정)이 바뀌면 저장된 비밀값을 쓰지 않는다(서버가 422) → 입력하는 동안 미리 알린다 (askSecretAgain).
import * as api from '../api.js';
import { closeDrawer, openDrawer } from '../drawer.js';
import { jsonView } from '../jsonview.js';
import { confirmModal, errorBox, fmtNum, fmtRelative, fmtTime, html, navigate, promptModal, toast } from '../util.js';

const TABS = [
  ['contacts', '수신자'], ['groups', '수신 그룹'], ['channels', '외부 연동 (웹훅·Oracle)'], ['smtp', '메일 서버'],
  ['reports', '점검 보고서'], ['retention', '로그 보관'], ['tls', '보안 연결'],
];
const SECRET_HINT = '저장되어 있음 — 바꿀 때만 입력';
const MIN_SEVERITY = [['info', '모든 알림 (정보 이상)'], ['warning', '경고 이상'], ['error', '오류 이상'], ['critical', '심각만']];
const MIN_LABEL = Object.fromEntries(MIN_SEVERITY);

function minSeveritySelect(value = 'info') {
  return html`<label>받을 최소 알림 수준<select class="select" name="min_severity">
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
    field.placeholder = need ? '다시 입력해야 합니다' : kept;
    note.hidden = !need || !!field.value.trim();
  };
  form.addEventListener('input', check);
  return check;   // 단추로 바뀌는 값(Oracle 접속 방식)은 input 이벤트가 없어 직접 부른다
}

function ok(text) {
  return html`<div class="hint-box">✓ ${text}</div>`;
}

// 쓰는 곳: 알림 규칙(이름 목록) + 점검 보고서의 받는 곳. 쓰는 중이면 이름을 바꾸거나 지울 수 없다 (서버가 막는다)
function usedBy(list, report) {
  const parts = [list?.length ? `규칙 ${list.length}개` : '', report ? '점검 보고서' : ''].filter(Boolean);
  return parts.length ? html`<span class="muted" title="${(list ?? []).join(', ')}">${parts.join(' · ')}에서 사용</span>` : html`<span class="muted">미사용</span>`;
}

function usedNote(t) {
  const parts = [t?.used_by?.length ? `규칙 ${t.used_by.join(', ')}` : '', t?.report_target ? '점검 보고서(받는 곳)' : ''].filter(Boolean);
  return parts.length ? html`<p class="muted" style="margin:0;font-size:12.5px">${parts.join(' · ')} 에서 사용 중이라 이름을 바꾸거나 지우려면 그 설정을 먼저 고치세요.</p>` : '';
}

async function run(button, out, fn) {
  button.disabled = true;
  out.innerHTML = '<div class="muted" style="font-size:12.5px">처리 중…</div>';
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
    <div class="page-head">
      <div><h1 class="page-title">환경설정</h1>
        <p class="page-sub">알림을 받을 사람·그룹, 사내 메신저·Oracle DB 연동, 메일 서버를 설정합니다. 모든 변경은 감사 로그에 남습니다.</p></div>
    </div>
    <div class="seg" style="margin-bottom:14px" data-tabs>${TABS.map(([k, l]) =>
      html`<button class="${k === tab ? 'on' : ''}" data-tab="${k}">${l}</button>`)}</div>
    <div data-warn></div>
    <div data-body><div class="skeleton"></div></div>`;
  root.querySelectorAll('[data-tab]').forEach((b) => b.addEventListener('click', () => navigate(`settings/${b.dataset.tab}`)));
  const body = root.querySelector('[data-body]');

  try {
    meta = await api.get('/api/settings/meta');
  } catch (err) {
    body.innerHTML = errorBox(err);
    return;
  }
  if (!meta.secret_key_set) {
    root.querySelector('[data-warn]').innerHTML = html`<div class="error-box" style="margin-bottom:14px">
      서버에 <code>WLM_SECRET_KEY</code> 가 없어 비밀번호(메일 서버·Oracle)와 웹훅 주소를 저장할 수 없습니다. <code>.env</code> 에 설정 후 서버를 다시 시작하세요.</div>`;
  }

  const renderers = { contacts, groups, channels, smtp, reports: reportSettings, retention, tls: tlsSettings };
  await renderers[tab](body, meta);
}

// ================================================================ 수신자

async function contacts(body) {
  const [{ items }, { items: groupList }] = await Promise.all([
    api.get('/api/settings/contacts'), api.get('/api/settings/groups'),
  ]);
  body.innerHTML = html`
    <section class="card">
      <div class="card-head"><h2 class="card-title">알림 받는 사람 ${fmtNum(items.length)}명</h2>
        <button class="btn primary sm" data-add>수신자 추가</button></div>
      <div class="card-body flush">${items.length ? html`<div class="table-wrap"><table class="table">
        <thead><tr><th>이름</th><th>부서</th><th>이메일</th><th>전화</th><th>수신 그룹</th><th>상태</th><th></th></tr></thead>
        <tbody>${items.map((c) => html`<tr class="${c.is_active ? '' : 'muted'}">
          <td class="nowrap"><b>${c.name}</b></td>
          <td class="nowrap">${c.department || '–'}</td>
          <td class="nowrap mono" style="font-size:12.5px">${c.email || html`<span class="tag-bad">없음</span>`}</td>
          <td class="nowrap">${c.phone || '–'}</td>
          <td>${c.groups.length ? c.groups.map((g) => html`<span class="dlv">${g}</span>`) : html`<span class="muted">없음</span>`}</td>
          <td class="nowrap">${c.is_active ? '받음' : '받지 않음'}</td>
          <td class="nowrap r"><button class="btn sm" data-edit="${c.id}">수정</button></td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">아직 수신자가 없습니다. '수신자 추가'로 알림 받을 사람을 등록하세요.</div>`}</div>
    </section>
    <p class="muted" style="font-size:12.5px">수신자는 로그인 계정과 별개입니다. 알림 규칙은 <b>수신 그룹</b> 단위로 보내므로, 수신자를 그룹에 넣어야 메일을 받습니다.</p>`;

  const edit = (c) => {
    const drawer = openDrawer({ title: c ? `수신자 수정 — ${c.name}` : '수신자 추가' });
    const inGroup = new Set(c?.group_ids ?? []);
    drawer.innerHTML = html`<form class="auth-form" data-form>
      <label>이름<input class="input" name="name" required maxlength="100" value="${c?.name ?? ''}"></label>
      <label>이메일<input class="input" name="email" type="email" maxlength="254" value="${c?.email ?? ''}" placeholder="kim@example.com"></label>
      <label>전화 (참고용)<input class="input" name="phone" maxlength="40" value="${c?.phone ?? ''}"></label>
      <label>부서<input class="input" name="department" maxlength="100" value="${c?.department ?? ''}"></label>
      <label>메모<input class="input" name="memo" maxlength="500" value="${c?.memo ?? ''}"></label>
      <label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" name="is_active" ${c?.is_active ?? true ? 'checked' : ''}> 알림 받음</label>
      <div class="section-title" style="margin:4px 0 0">수신 그룹</div>
      <div class="check-list">${groupList.map((g) => html`<label><input type="checkbox" name="group" value="${g.id}" ${inGroup.has(g.id) ? 'checked' : ''}> ${g.name}</label>`)}</div>
      <div data-error></div>
      <div class="toolbar"><button class="btn primary" type="submit">저장</button>
        ${c ? html`<button class="btn ghost tag-bad" type="button" data-delete>삭제</button>` : ''}</div>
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
        contacts(body);
      } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
    });
    form.querySelector('[data-delete]')?.addEventListener('click', async () => {
      const ok = await confirmModal({
        title: '수신자 삭제',
        message: `'${c.name}' 수신자를 삭제할까요? (그룹에서도 빠집니다)`,
        danger: true,
        confirmText: '삭제',
      });
      if (!ok) return;
      try {
        await api.send('DELETE', `/api/settings/contacts/${c.id}`);
        closeDrawer();
        contacts(body);
        toast(`'${c.name}' 수신자가 삭제되었습니다.`, { type: 'success' });
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    });
  };
  body.querySelector('[data-add]').addEventListener('click', () => edit(null));
  body.querySelectorAll('[data-edit]').forEach((b) => b.addEventListener('click', () => edit(items.find((c) => c.id === Number(b.dataset.edit)))));
}

// ============================================================== 수신 그룹

async function groups(body) {
  const [{ items }, { items: people }] = await Promise.all([api.get('/api/settings/groups'), api.get('/api/settings/contacts')]);
  const byId = Object.fromEntries(people.map((p) => [p.id, p]));
  body.innerHTML = html`
    <section class="card">
      <div class="card-head"><h2 class="card-title">수신 그룹 ${fmtNum(items.length)}개</h2>
        <button class="btn primary sm" data-add>그룹 추가</button></div>
      <div class="card-body flush"><div class="table-wrap"><table class="table">
        <thead><tr><th>그룹 (규칙에 쓰는 이름)</th><th>구성원</th><th class="r">메일 받는 인원</th><th>받는 수준</th><th>사용</th><th></th></tr></thead>
        <tbody>${items.map((g) => html`<tr>
          <td class="nowrap"><b>${g.name}</b>${g.description ? html`<div class="muted" style="font-size:12px">${g.description}</div>` : ''}</td>
          <td>${g.member_ids.length ? g.member_ids.map((id) => html`<span class="dlv">${byId[id]?.name ?? id}</span>`) : html`<span class="muted">없음</span>`}</td>
          <td class="r num ${g.deliverable ? '' : 'tag-bad'}">${fmtNum(g.deliverable)}</td>
          <td class="nowrap">${MIN_LABEL[g.min_severity]}</td>
          <td class="nowrap">${usedBy(g.used_by, g.report_target)}</td>
          <td class="nowrap r"><button class="btn sm" data-edit="${g.id}">수정</button></td>
        </tr>`)}</tbody></table></div></div>
    </section>
    <p class="muted" style="font-size:12.5px">알림 규칙(<a href="#/alerts">알림 › 규칙 편집</a>)의 <code>notify</code> 에 그룹 이름을 씁니다. 예) <code>notify: [운영팀, 보안팀]</code>.
      메일 받는 인원 = 그룹 구성원 중 '알림 받음'이고 이메일이 있는 사람.</p>`;

  const edit = (g) => {
    const drawer = openDrawer({ title: g ? `수신 그룹 수정 — ${g.name}` : '수신 그룹 추가' });
    const members = new Set(g?.member_ids ?? []);
    drawer.innerHTML = html`<form class="auth-form">
      <label>그룹 이름 (규칙의 notify 에 쓰는 이름)<input class="input" name="name" required maxlength="64" value="${g?.name ?? ''}"></label>
      ${usedNote(g)}
      <label>설명<input class="input" name="description" maxlength="200" value="${g?.description ?? ''}"></label>
      ${minSeveritySelect(g?.min_severity)}
      <div class="section-title" style="margin:4px 0 0">구성원</div>
      <input class="input" data-filter placeholder="이름·부서로 찾기">
      <div class="check-list tall">${people.length ? people.map((p) => html`<label data-person="${`${p.name} ${p.department} ${p.email ?? ''}`.toLowerCase()}">
        <input type="checkbox" name="member" value="${p.id}" ${members.has(p.id) ? 'checked' : ''}>
        ${p.name} <span class="muted">${p.department} ${p.email ?? '(이메일 없음)'}</span>${p.is_active ? '' : html` <span class="type-tag">받지 않음</span>`}</label>`)
        : html`<span class="muted">먼저 '수신자' 탭에서 사람을 등록하세요</span>`}</div>
      <div data-error></div>
      <div class="toolbar"><button class="btn primary" type="submit">저장</button>
        ${g ? html`<button class="btn ghost tag-bad" type="button" data-delete>삭제</button>` : ''}</div>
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
        groups(body);
      } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
    });
    form.querySelector('[data-delete]')?.addEventListener('click', async () => {
      const ok = await confirmModal({
        title: '수신 그룹 삭제',
        message: `그룹 '${g.name}' 을(를) 삭제할까요? (수신자는 지워지지 않습니다)`,
        danger: true,
        confirmText: '삭제',
      });
      if (!ok) return;
      try {
        await api.send('DELETE', `/api/settings/groups/${g.id}`);
        closeDrawer();
        groups(body);
        toast(`'${g.name}' 그룹이 삭제되었습니다.`, { type: 'success' });
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    });
  };
  body.querySelector('[data-add]').addEventListener('click', () => edit(null));
  body.querySelectorAll('[data-edit]').forEach((b) => b.addEventListener('click', () => edit(items.find((g) => g.id === Number(b.dataset.edit)))));
}

// ============================================================== 외부 연동

async function channels(body, meta) {
  const [{ items }, tns] = await Promise.all([api.get('/api/settings/channels'), api.get('/api/settings/oracle/tnsnames')]);
  body.innerHTML = html`
    <section class="card" style="margin-bottom:14px">
      <div class="card-head"><h2 class="card-title">외부 연동 ${fmtNum(items.length)}개</h2>
        <div class="toolbar"><button class="btn sm" data-add="webhook">웹훅 추가</button><button class="btn primary sm" data-add="oracle">Oracle DB 추가</button></div></div>
      <div class="card-body flush">${items.length ? html`<div class="table-wrap"><table class="table">
        <thead><tr><th>이름 (규칙에 쓰는 이름)</th><th>종류</th><th>대상</th><th>받는 수준</th><th>사용</th><th>변경</th><th></th></tr></thead>
        <tbody>${items.map((c) => html`<tr class="${c.is_active ? '' : 'muted'}">
          <td class="nowrap"><b>${c.name}</b>${c.is_active ? '' : html` <span class="type-tag">사용 안 함</span>`}
            ${c.description ? html`<div class="muted" style="font-size:12px">${c.description}</div>` : ''}</td>
          <td class="nowrap">${c.type === 'oracle' ? `Oracle · ${meta.oracle_modes[c.config.mode] ?? ''}` : '웹훅'}</td>
          <td class="mono" style="font-size:12px;overflow-wrap:anywhere">${c.error ? html`<span class="tag-bad">${c.error}</span>` : c.target}</td>
          <td class="nowrap">${MIN_LABEL[c.min_severity]}</td>
          <td class="nowrap">${usedBy(c.used_by, c.report_target)}</td>
          <td class="nowrap muted" title="${fmtTime(c.updated_at)}">${fmtRelative(c.updated_at)} · ${c.updated_by || ''}</td>
          <td class="nowrap r"><button class="btn sm" data-edit="${c.id}">${c.type === 'oracle' ? '설정·쿼리' : '수정'}</button></td>
        </tr>`)}</tbody></table></div>` : html`<div class="empty">웹훅(사내 메신저) 또는 Oracle DB 연동을 추가하세요.</div>`}</div>
    </section>
    <section class="card">
      <div class="card-head"><h2 class="card-title">Oracle tnsnames.ora</h2><span class="muted mono" style="font-size:12px">${tns.path}</span></div>
      <div class="card-body">
        <p class="muted" style="margin:0 0 8px;font-size:12.5px">접속 방식 'TNS 이름'에서 쓰는 파일입니다. 기존 Oracle 클라이언트의 tnsnames.ora 내용을 붙여 넣으세요.
          별칭: ${tns.aliases.length ? tns.aliases.join(', ') : '없음'}</p>
        <textarea class="input editor" style="min-height:180px" data-tns spellcheck="false" placeholder="ERP_PROD =\n  (DESCRIPTION =\n    (ADDRESS = (PROTOCOL = TCP)(HOST = db.corp.local)(PORT = 1521))\n    (CONNECT_DATA = (SID = ORCL)))">${tns.text}</textarea>
        <div class="toolbar" style="margin-top:8px"><button class="btn" data-save-tns>저장</button><span data-tns-msg></span></div>
      </div>
    </section>`;

  const reload = () => channels(body, meta);
  const saveTns = async (dropPasswords) => {
    const text = body.querySelector('[data-tns]').value;
    try {
      const res = await api.send('PUT', '/api/settings/oracle/tnsnames', { text, drop_passwords: dropPasswords });
      if (res.passwords_dropped.length) {
        toast(`저장했습니다. 연동 ${res.passwords_dropped.join(', ')} 의 비밀번호를 다시 입력하세요.`, { type: 'warning' });
        reload();   // 목록에 '비밀번호가 없음'이 보이게
        return;
      }
      body.querySelector('[data-tns-msg]').innerHTML = ok(`저장됨 — 별칭 ${res.aliases.join(', ') || '없음'}`);
    } catch (err) {
      // 연동이 쓰는 별칭이 다른 곳을 가리키게 됨 — 저장된 비밀번호를 지우고 저장할지 묻는다
      if (dropPasswords || err.reason !== 'drop_passwords') throw err;
      if (!await confirmModal({ title: '접속처가 바뀌는 연동이 있습니다', message: err.message, danger: true,
        confirmText: '비밀번호를 지우고 저장', cancelText: '그만두기' })) throw err;
      await saveTns(true);
    }
  };
  body.querySelector('[data-save-tns]').addEventListener('click', (e) => run(e.target, body.querySelector('[data-tns-msg]'), () => saveTns(false)));
  body.querySelectorAll('[data-add]').forEach((b) => b.addEventListener('click', () =>
    (b.dataset.add === 'oracle' ? editOracle(null, meta, tns.aliases, reload) : editWebhook(null, meta, reload))));
  body.querySelectorAll('[data-edit]').forEach((b) => b.addEventListener('click', () => {
    const c = items.find((x) => x.id === Number(b.dataset.edit));
    if (c.type === 'oracle') editOracle(c, meta, tns.aliases, reload); else editWebhook(c, meta, reload);
  }));
}

function commonFields(c) {
  return html`
    <label>이름 (규칙의 notify 에 쓰는 이름)<input class="input" name="name" required maxlength="64" value="${c?.name ?? ''}"></label>
    <label>설명<input class="input" name="description" maxlength="200" value="${c?.description ?? ''}"></label>
    <label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" name="is_active" ${c?.is_active ?? true ? 'checked' : ''}> 사용</label>
    ${minSeveritySelect(c?.min_severity)}`;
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
    message: `'${c.name}' 연동을 삭제할까요?`,
    danger: true,
    confirmText: '삭제',
  });
  if (!ok) return;
  try {
    await api.send('DELETE', `/api/settings/channels/${c.id}`);
    closeDrawer();
    done();
    toast(`'${c.name}' 연동이 삭제되었습니다.`, { type: 'success' });
  } catch (err) {
    toast(err.message, { type: 'error' });
  }
}

// 형식별 설치 안내 — 받는 쪽 설정을 잘못하면 '전송 성공'인데 메시지가 안 보이는 경우가 있다 (ADR-030)
const FORMAT_NOTES = {
  slack: 'Slack 앱 디렉터리의 \'Incoming Webhooks\' 로 만든 주소(hooks.slack.com/services/…)를 넣습니다. 채널은 주소마다 하나로 정해집니다.',
  teams: 'Teams 채널의 워크플로에서 \'웹후크 요청이 수신되면 채널에 게시\' 템플릿으로 만든 주소를 넣습니다. 트리거할 수 있는 사람은 \'누구나\'로 두고, 인증 헤더는 넣지 마세요. 전송 성공(202)은 \'접수\'까지만이라 실제 게시는 워크플로 실행 기록에서 확인합니다.',
  dooray: '두레이 대화방 설정 > 서비스 연동 > Incoming 에서 \'연동 URL 복사\'로 받은 주소를 넣습니다. 한 주소로 1초에 1건까지만 받아서 알림이 몰리면 차례로 보냅니다.',
  jandi: '잔디 토픽의 잔디 커넥트 > Incoming Webhook 에서 받은 주소(wh.jandi.com/…)를 넣습니다. 필요한 Accept 헤더는 자동으로 붙습니다.',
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
  const drawer = openDrawer({ title: c ? `웹훅 — ${c.name}` : '웹훅 추가', subtitle: 'Slack·Teams·두레이·잔디·사내 시스템으로 HTTP POST' });
  drawer.innerHTML = html`<form class="auth-form">
    ${commonFields(c)}
    <label>웹훅 주소<input class="input mono" name="url" ${c ? '' : 'required'} placeholder="${c ? `${c.target}  (${SECRET_HINT})` : 'https://hooks.slack.com/services/…'}"></label>
    <label>보내는 형식<select class="select" name="format">
      ${formats.map((f) => html`<option value="${f.key}" ${f.key === current ? 'selected' : ''}>${f.label}</option>`)}
    </select></label>
    <div class="error-box" data-url-warning hidden></div>
    <div class="muted" data-format-hint style="font-size:12.5px;margin-top:-6px"></div>
    <div class="hint-box" data-format-note hidden></div>
    <div class="toolbar"><button class="btn sm" type="button" data-preview>예시 미리보기</button>
      <span class="muted" style="font-size:12.5px">보낼 본문을 보여 줍니다 (보내지 않음)</span></div>
    <div data-preview-box></div>
    <label>추가 헤더 (한 줄에 하나, 예: Authorization: Bearer 토큰)
      <textarea class="input mono" name="headers" rows="3" placeholder="${c?.has_headers ? '저장된 헤더 유지 — 바꿀 때만 입력 (모두 지우려면 - 한 글자)' : ''}"></textarea></label>
    <label>시간 제한(초)<input class="input" name="timeout" type="number" min="1" max="60" value="${c?.config.timeout_sec ?? 10}"></label>
    <div data-error></div>
    <div class="toolbar"><button class="btn primary" type="submit">저장</button>
      ${c ? html`<button class="btn" type="button" data-test>테스트 발송</button><button class="btn ghost tag-bad" type="button" data-delete>삭제</button>` : ''}</div>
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
      '웹훅 주소의 서버가 바뀌어 저장된 추가 헤더(인증 토큰 등)를 쓰지 않습니다. 추가 헤더를 다시 입력하세요 — 필요 없으면 - 한 글자를 넣습니다.');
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
    const label = formats.find((f) => f.key === guess).label.split(' —')[0];
    if (pickedByUser) {
      hint.textContent = `이 주소는 ${label} 형식으로 보이는데, 지금은 다른 형식이 선택되어 있습니다.`;
      return;
    }
    if (beforeAuto === null) beforeAuto = form.format.value;
    form.format.value = guess;
    onFormatChanged();
    hint.textContent = `주소를 보고 ${label} 형식을 골랐습니다.`;
  });
  form.querySelector('[data-preview]').addEventListener('click', (e) => run(e.target, previewBox, async () => {
    const res = await api.send('POST', '/api/settings/webhook-preview', { format: form.format.value });
    const extra = Object.entries(res.headers).filter(([k]) => !['Content-Type', 'User-Agent'].includes(k));
    previewBox.innerHTML = html`${extra.length ? html`<div class="muted" style="font-size:12.5px;margin-bottom:6px">함께 보내는 헤더: ${
      extra.map(([k, v]) => `${k}: ${v}`).join(', ')}</div>` : ''}<div data-json style="max-height:340px;overflow:auto"></div>`;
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
      done();
    } catch (err) { out.innerHTML = errorBox(err); }
  });
  form.querySelector('[data-test]')?.addEventListener('click', (e) => run(e.target, out, async () => {
    await api.send('POST', `/api/settings/channels/${c.id}/test`);
    out.innerHTML = ok('전송 성공 — 받는 쪽에서 확인하세요 (저장된 설정 기준)');
  }));
  form.querySelector('[data-delete]')?.addEventListener('click', () => deleteChannel(c, done));
}

function editOracle(c, meta, aliases, done) {
  const cfg = c?.config ?? { mode: 'tns', port: 1521, sql: meta.oracle_default_sql };
  const drawer = openDrawer({ title: c ? `Oracle — ${c.name}` : 'Oracle DB 추가', subtitle: '알림이 생기면 사내 Oracle 에 SQL 실행' });
  drawer.innerHTML = html`<form class="auth-form" data-oracle>
    ${commonFields(c)}
    <div class="section-title" style="margin:6px 0 0">접속</div>
    <div class="seg" data-modes>${Object.entries(meta.oracle_modes).map(([k, l]) =>
      html`<button type="button" data-mode="${k}" class="${cfg.mode === k ? 'on' : ''}">${l}</button>`)}</div>
    <div data-mode-fields="tns">
      <label>TNS 이름 (tnsnames.ora 별칭)<input class="input" name="tns_alias" list="tns-aliases" value="${cfg.tns_alias ?? ''}" placeholder="ERP_PROD"></label>
      <datalist id="tns-aliases">${aliases.map((a) => html`<option value="${a}">`)}</datalist>
      <p class="muted" style="margin:4px 0 0;font-size:12px">${aliases.length ? `등록된 별칭: ${aliases.join(', ')}` : '아래 tnsnames.ora 카드에 파일 내용을 먼저 저장하세요'}</p>
    </div>
    <div data-mode-fields="sid service"><div class="form-row">
      <label style="flex:2">호스트<input class="input" name="host" value="${cfg.host ?? ''}" placeholder="db.corp.local"></label>
      <label style="flex:1">포트<input class="input" name="port" type="number" value="${cfg.port ?? 1521}"></label></div></div>
    <div data-mode-fields="sid"><label>SID<input class="input" name="sid" value="${cfg.sid ?? ''}" placeholder="ORCL"></label></div>
    <div data-mode-fields="service"><label>서비스 이름<input class="input" name="service_name" value="${cfg.service_name ?? ''}" placeholder="ORCLPDB1"></label></div>
    <div data-mode-fields="dsn"><label>접속 문자열<textarea class="input mono" name="dsn" rows="3" placeholder="db.corp.local:1521/ORCLPDB1  또는  (DESCRIPTION=...)">${cfg.dsn ?? ''}</textarea></label></div>
    <div class="form-row">
      <label style="flex:1">계정<input class="input" name="user" value="${cfg.user ?? ''}" autocomplete="off"></label>
      <label style="flex:1">비밀번호<input class="input" name="password" type="password" autocomplete="new-password" placeholder="${c?.has_secret ? SECRET_HINT : ''}"></label>
    </div>
    <div class="toolbar"><button class="btn" type="button" data-probe>연결 시험</button><span class="muted" style="font-size:12px">저장 전에 입력한 값으로 접속해 봅니다</span></div>
    <div data-probe-out></div>

    <div class="section-title" style="margin:10px 0 0">알림이 생길 때 실행할 SQL</div>
    <textarea class="input editor mono" name="sql" style="min-height:150px" spellcheck="false">${cfg.sql ?? meta.oracle_default_sql}</textarea>
    <p class="muted" style="margin:0;font-size:12px">바인드 변수: ${meta.oracle_binds.map((b) => html`<code>:${b}</code> `)}
      · 시각은 UTC TIMESTAMP · 프로시저는 <code>BEGIN 프로시저(:rule_name, :host); END;</code> · 기본 테이블 DDL: docs/oracle_alerts.sql</p>

    <div class="section-title" style="margin:10px 0 0">생존 신호 SQL <span class="muted" style="font-weight:400">(선택 · 1분마다 실행)</span></div>
    <textarea class="input editor mono" name="heartbeat_sql" style="min-height:70px" spellcheck="false"
      placeholder="MERGE INTO LOGMON_HEARTBEAT h USING dual ON (h.ID = 1) WHEN MATCHED THEN UPDATE SET h.AT = :at, h.STATUS = :status">${cfg.heartbeat_sql ?? ''}</textarea>
    <p class="muted" style="margin:0;font-size:12px">서버 전체가 멈추면 이 행이 갱신되지 않아 병원 DB 감시가 알아챕니다.
      바인드 변수: ${(meta.oracle_heartbeat_binds || []).map((b) => html`<code>:${b}</code> `)} (status = ok·warn·down) · 표 예시: docs/oracle_alerts.sql</p>
    <div data-error></div>
    <div class="toolbar"><button class="btn primary" type="submit">저장</button>
      ${c ? html`<button class="btn" type="button" data-dry>SQL 시험 실행 (되돌림)</button>
        <button class="btn" type="button" data-commit>테스트 알림 실제 저장</button>
        <button class="btn ghost tag-bad" type="button" data-delete>삭제</button>` : ''}</div>
  </form>
  ${c ? html`<div class="section-title">조회 쿼리 실행 (SELECT 전용 · 읽기 전용 트랜잭션 · 최대 500행 · 실행 기록은 감사 로그에)</div>
    <textarea class="input editor mono" data-query style="min-height:90px" spellcheck="false">SELECT * FROM LOGMON_ALERTS ORDER BY FIRED_AT DESC FETCH FIRST 20 ROWS ONLY</textarea>
    <div class="toolbar" style="margin:8px 0"><button class="btn" data-run>실행</button><span class="muted" data-query-meta style="font-size:12.5px"></span></div>
    <div data-query-out></div>` : ''}`;

  const form = drawer.querySelector('[data-oracle]');
  let mode = cfg.mode || 'tns';
  const showMode = () => {
    form.querySelectorAll('[data-mode]').forEach((b) => b.classList.toggle('on', b.dataset.mode === mode));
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
      '접속 정보(접속 방식·주소·계정)가 바뀌어 저장된 비밀번호를 쓰지 않습니다. 비밀번호를 다시 입력하세요.');
  }

  form.querySelector('[data-probe]').addEventListener('click', (e) => {
    const probeOut = form.querySelector('[data-probe-out]');
    run(e.target, probeOut, async () => {
      const r = await api.send('POST', '/api/settings/oracle/test-connection', {
        config: config(), password: form.password.value || null, channel_id: c?.id ?? null });
      probeOut.innerHTML = ok(`접속 성공 — DB ${r.db_name} · 서비스 ${r.service_name} · 스키마 ${r.schema} · 버전 ${r.version}`);
    });
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await saveChannel(c, { name: form.name.value, type: 'oracle', description: form.description.value,
        is_active: form.is_active.checked, min_severity: form.min_severity.value, password: form.password.value || null, config: config() });
      closeDrawer();
      done();
    } catch (err) { out.innerHTML = errorBox(err); }
  });
  form.querySelector('[data-dry]')?.addEventListener('click', (e) => run(e.target, out, async () => {
    const r = await api.send('POST', `/api/settings/channels/${c.id}/oracle/dry-run`, { commit: false });
    out.innerHTML = ok(`실행 성공 (${r.rowcount}행) — 되돌렸으므로 DB 에는 남지 않습니다. 사용한 바인드: ${r.binds.join(', ')}. 저장된 SQL 기준`);
  }));
  form.querySelector('[data-commit]')?.addEventListener('click', async (e) => {
    const okCommit = await confirmModal({
      title: 'Oracle 테스트 알림 저장',
      message: '테스트 알림 한 건을 실제로 Oracle 에 저장합니다. 계속할까요?',
      confirmText: '저장',
    });
    if (!okCommit) return;
    run(e.target, out, async () => {
      await api.send('POST', `/api/settings/channels/${c.id}/oracle/dry-run`, { commit: true });
      out.innerHTML = ok('테스트 알림을 저장했습니다 (규칙 이름 "테스트 알림", 대상 TEST-PC)');
      toast('테스트 알림을 Oracle에 저장했습니다.', { type: 'success' });
    });
  });
  form.querySelector('[data-delete]')?.addEventListener('click', () => deleteChannel(c, done));

  drawer.querySelector('[data-run]')?.addEventListener('click', (e) => {
    const qOut = drawer.querySelector('[data-query-out]');
    run(e.target, qOut, async () => {
      const r = await api.send('POST', `/api/settings/channels/${c.id}/oracle/query`, { sql: drawer.querySelector('[data-query]').value, max_rows: 200 });
      drawer.querySelector('[data-query-meta]').textContent = `${fmtNum(r.rows.length)}행${r.truncated ? ' (더 있음, 200행까지 표시)' : ''} · ${r.elapsed_ms}ms`;
      qOut.innerHTML = r.columns.length ? html`<div class="table-wrap query-result"><table class="table">
        <thead><tr>${r.columns.map((col) => html`<th>${col}</th>`)}</tr></thead>
        <tbody>${r.rows.map((row) => html`<tr>${row.map((v) => html`<td class="mono" style="font-size:12px">${v === null ? html`<span class="muted">NULL</span>` : String(v).slice(0, 300)}</td>`)}</tr>`)}</tbody>
      </table></div>` : '<div class="empty">결과 없음</div>';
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
  body.innerHTML = html`
    <section class="card"><div class="card-body">
      <div class="hint-box" style="margin-bottom:14px">정해진 시각에 <b>일간(어제 하루)</b>·<b>주간(지난주 월~일)</b> 점검 보고서를 만들어 저장하고, 고른 곳으로 보냅니다.
        받는 곳이 없어도 보고서는 저장됩니다(점검 증적). 수신 그룹은 메일(전체 내용), 웹훅은 요약과 링크를 받습니다. 시각은 ${s.tz} 기준입니다.
        <a href="#/reports">보고서 이력 보기 →</a></div>
      <form class="auth-form" style="max-width:560px">
        <div class="form-row">
          <label style="flex-direction:row;align-items:center;gap:8px;flex:1"><input type="checkbox" name="daily" ${c.daily.enabled ? 'checked' : ''}> 일간 보고서</label>
          <label style="flex:1">매일<input class="input" type="time" name="daily_time" value="${c.daily.time}"></label>
        </div>
        <div class="form-row">
          <label style="flex-direction:row;align-items:center;gap:8px;flex:1"><input type="checkbox" name="weekly" ${c.weekly.enabled ? 'checked' : ''}> 주간 보고서</label>
          <label style="flex:1">요일<select class="select" name="weekday">${days.map((d, i) => html`<option value="${i + 1}" ${c.weekly.weekday === i + 1 ? 'selected' : ''}>${d}요일</option>`)}</select></label>
          <label style="flex:1">시각<input class="input" type="time" name="weekly_time" value="${c.weekly.time}"></label>
        </div>
        <div class="field"><span>받는 곳 (수신 그룹·웹훅)</span>
          ${s.targets.length ? html`<div class="check-list">${s.targets.map((t) => html`
            <label><input type="checkbox" data-target="${t}" ${c.targets.includes(t) ? 'checked' : ''}>${t}</label>`)}</div>`
            : html`<span class="muted">수신 그룹이나 웹훅이 없습니다 — 다른 탭에서 먼저 만드세요.</span>`}
          ${gone.length ? html`<div class="error-box" style="margin-top:6px">받는 곳 ${gone.join(', ')} 이(가) 없어져 보고서를 보내지 못합니다. 저장하면 목록에서 빠집니다.</div>` : ''}</div>
        <div data-error></div>
        <div class="toolbar"><button class="btn primary" type="submit">저장</button></div>
      </form>
    </div></section>`;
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
      reportSettings(body);
    } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
  });
}

async function smtp(body) {
  const s = await api.get('/api/settings/smtp');
  const v = s.value || {};
  body.innerHTML = html`
    <section class="card"><div class="card-body">
      <div class="hint-box" style="margin-bottom:14px">현재 적용 중: <b>${s.source === 'db' ? '이 화면의 설정' : '서버 .env (WLM_SMTP_*)'}</b>
        — ${s.effective.host ? `${s.effective.host}:${s.effective.port} (${s.effective.security})` : '메일 서버 없음'}
        <br><span class="muted">${s.source === 'env' ? '아래에 호스트를 입력해 저장하면 화면 설정이 우선합니다.' : '호스트를 비우고 저장하면 다시 서버 .env 를 씁니다.'}</span></div>
      <form class="auth-form" style="max-width:560px">
        <div class="form-row">
          <label style="flex:2">SMTP 호스트<input class="input" name="host" value="${v.host ?? ''}" placeholder="${s.env.host || 'smtp.corp.local'}"></label>
          <label style="flex:1">포트<input class="input" name="port" type="number" value="${v.port ?? 587}"></label>
        </div>
        <label>보안 연결<select class="select" name="security">
          ${[['starttls', 'STARTTLS (보통 587)'], ['ssl', 'SSL/TLS (보통 465)'], ['none', '없음 (사내 릴레이, 25)']].map(([k, l]) =>
            html`<option value="${k}" ${(v.security ?? 'starttls') === k ? 'selected' : ''}>${l}</option>`)}
        </select></label>
        <div class="form-row">
          <label style="flex:1">계정 (인증 없으면 비움)<input class="input" name="user" value="${v.user ?? ''}" autocomplete="off"></label>
          <label style="flex:1">비밀번호<input class="input" name="password" type="password" autocomplete="new-password" placeholder="${s.has_password ? SECRET_HINT : ''}"></label>
        </div>
        ${s.has_password ? html`<label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" name="clear"> 저장된 비밀번호 지우기</label>` : ''}
        <label>보내는 사람<input class="input" name="sender" value="${v.sender ?? ''}" placeholder="${s.env.sender}"></label>
        <div data-error></div>
        <div class="toolbar"><button class="btn primary" type="submit">저장</button>
          ${s.updated_at ? html`<span class="muted" style="font-size:12.5px">마지막 변경 ${fmtTime(s.updated_at)} · ${s.updated_by}</span>` : ''}</div>
      </form>
      <div class="section-title">테스트 메일</div>
      <div class="toolbar"><input class="input" data-to type="email" placeholder="받을 주소" style="width:260px"><button class="btn" data-test>보내기</button></div>
      <div data-test-out style="margin-top:8px"></div>
    </div></section>`;
  const form = body.querySelector('form');
  if (s.has_password) {
    // 서버 targets._smtp_moved 와 같은 판단. 호스트를 비우거나(.env 로) 계정을 비우면(인증 없음) 비밀번호가 나가지 않아 묻지 않는다
    askSecretAgain(form, form.password, () => !form.clear.checked && !!form.host.value.trim() && !!form.user.value.trim() && (
      form.host.value.trim() !== (v.host ?? '') || (Number(form.port.value) || 587) !== (v.port ?? 587) || form.user.value.trim() !== (v.user ?? '')
      || (form.security.value === 'none' && v.security !== 'none')),
    '메일 서버의 주소·포트·계정이 바뀌었거나 보안 연결을 꺼서 저장된 비밀번호를 쓰지 않습니다. 비밀번호를 다시 입력하세요.');
  }
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api.send('PUT', '/api/settings/smtp', {
        host: form.host.value, port: Number(form.port.value) || 587, security: form.security.value, user: form.user.value,
        sender: form.sender.value, password: form.password.value || null, clear_password: form.clear?.checked ?? false });
      smtp(body);
    } catch (err) { form.querySelector('[data-error]').innerHTML = errorBox(err); }
  });
  body.querySelector('[data-test]').addEventListener('click', (e) => {
    const out = body.querySelector('[data-test-out]');
    run(e.target, out, async () => {
      await api.send('POST', '/api/settings/smtp/test', { to: body.querySelector('[data-to]').value });
      out.innerHTML = ok('보냈습니다 — 받은 편지함(개발 환경은 http://localhost:8025)을 확인하세요');
    });
  });
}

// ============================================================== 로그 보관

const mb = (bytes) => `${(bytes / 1024 / 1024).toLocaleString('ko-KR', { maximumFractionDigits: 1 })} MB`;
const day = (iso) => fmtTime(iso, { seconds: false }).slice(0, 10);

/** DB 백업 카드 (backup 서비스가 남긴 감사로그 기준, ADR-031) */
// 문제가 없을 때의 문구. 복구 시험을 아직 안 했거나 마지막 시험이 실패(8일 넘게 지나 경고에서 빠짐)면 '정상'이라고 하지 않는다
function verifyNote(b) {
  const v = b.last_verify;
  if (v?.ok) return '✓ 백업과 복구 시험이 정상입니다.';
  const how = b.schedule.verify_day ? `매주 ${b.schedule.verify_day}요일에 자동으로 합니다.` : '자동 복구 시험이 꺼져 있으니 시험 서버에서 직접 확인하세요.';
  return v ? `✓ 백업은 정상입니다. 마지막 복구 시험(8일 넘게 지남)은 실패였습니다 — ${how}` : `✓ 백업은 정상입니다. 복구 시험 기록은 아직 없습니다 — ${how}`;
}

/** 외부 저장소 복제 한 줄 (B-17) — 켜지 않았으면 켜는 방법 */
function replicaLine(r) {
  if (!r?.enabled) {
    return html`<span class="tag-bad">꺼짐</span> <span class="muted">백업·보관 파일이 이 서버 디스크에만 있습니다 — 서버 장애·랜섬웨어 때 함께 잃습니다.
      NAS 등을 마운트하고 <code>WLM_REPLICA=on</code>, <code>WLM_REPLICA_DIR</code> 를 정하세요 (docs/AIRGAP.md)</span>`;
  }
  const last = r.last;
  if (!last) return html`<span class="muted">아직 기록 없음 (매일 백업 뒤에 복제합니다)</span>`;
  return html`${fmtTime(last.at)} — ${last.ok ? html`<span class="tag-good">정상</span>` : html`<span class="tag-bad">실패</span>`}
    <span class="muted">(새로 ${fmtNum(last.copied ?? 0)}개 · 만료 삭제 ${fmtNum(last.deleted ?? 0)}개 · 복제본 ${fmtNum(last.files ?? 0)}개${last.error ? ` · ${last.error}` : ''})</span>`;
}

function backupCard(b) {
  const sch = b.schedule;
  const last = b.last_backup;
  const v = b.last_verify;
  const counts = (c) => (c ? Object.entries(c).map(([k, n]) => `${k} ${fmtNum(n)}`).join(' · ') : '');
  return html`<section class="card" style="margin-bottom:14px"><div class="card-body">
    <div class="section-title" style="margin-top:0">DB 백업 · 복구 시험</div>
    <p class="muted" style="font-size:12.5px;margin:0 0 10px">매일 ${sch.time} (${sch.tz}) 에 백업하고 최근 ${sch.keep}개를 남깁니다.
      ${sch.verify_day ? `매주 ${sch.verify_day}요일에는 임시 DB 에 실제로 복원해 확인합니다.` : '자동 복구 시험은 꺼져 있습니다.'}</p>
    ${b.problems.length ? b.problems.map((t) => html`<div class="error-box" style="margin-bottom:8px">${t}</div>`)
      : html`<div class="hint-box" style="margin-bottom:10px">${verifyNote(b)}</div>`}
    <dl class="kv" style="margin-bottom:10px">
      <dt>마지막 백업</dt><dd style="flex-wrap:wrap">${last ? html`${fmtTime(last.at)} <span class="muted">(${fmtRelative(last.at)} · ${mb(last.bytes)} · ${fmtNum(last.seconds)}초)</span>` : '없음'}</dd>
      ${last ? html`<dt>파일</dt><dd class="mono" style="font-size:12.5px" title="SHA-256 ${last.sha256}">backups/${last.file}</dd>` : ''}
      <dt>복구 시험</dt><dd style="flex-wrap:wrap">${v ? html`${fmtTime(v.at)} — ${v.ok ? html`<span class="tag-good">성공</span> <span class="muted">(${v.file} · ${counts(v.counts)})</span>`
        : html`<span class="tag-bad">실패</span> <span class="muted">${v.file} · ${v.reason ?? ''}</span>`}` : '아직 없음'}</dd>
      ${b.last_restore ? html`<dt>복원</dt><dd style="flex-wrap:wrap">${fmtTime(b.last_restore.at)} — ${b.last_restore.file} 로 되돌림
        ${b.last_restore.safety_dump ? html`<span class="muted">(복원 전 DB: backups/${b.last_restore.safety_dump})</span>` : ''}</dd>` : ''}
      <dt>외부 저장소 복제</dt><dd style="flex-wrap:wrap">${replicaLine(b.replica)}</dd>
    </dl>
    <p class="muted" style="font-size:12.5px;margin:0">지금 백업 <code>docker compose exec backup backup.sh backup</code> ·
      복구 시험 <code>docker compose exec backup backup.sh verify</code> · 복제 <code>docker compose exec backup backup.sh replicate</code> ·
      기록은 감사 로그(DB 백업·백업 복구 시험·외부 저장소 복제)에 남습니다. <code>.env</code>(암호화 키)는 백업과 따로 보관하세요.</p>
  </div></section>`;
}

/** 기록 종류별 보관기간과 법정 최소 (ADR-040) — 짧게 설정했으면 빨간 줄 */
function retentionKinds(p) {
  if (!p.audit_retention_days) return '';   // 옛 서버 (보관 등급 설정 오류는 경고 목록에도 있지만 아래 '로그 보관 등급' 에 한 번만 보인다)
  const L = p.legal;
  const rows = [
    ['로그 (접속기록)', p.retention_days, L.log_days, 'WLM_RETENTION_DAYS', `1년 이상 · 진료정보(민감정보) 처리 시스템은 ${L.sensitive_log_days / 365}년`],
    ['알림 이력·처리 기록', p.alert_retention_days, null, 'WLM_ALERT_RETENTION_DAYS', '정하지 않으면 로그와 같음'],
    ['감사로그 (이 시스템의 접속·권한 변경)', p.audit_retention_days, L.audit_days, 'WLM_AUDIT_RETENTION_DAYS', '권한 부여·변경·말소 기록 3년 이상'],
    ['점검 보고서', p.report_retention_days, L.log_days, 'WLM_REPORT_RETENTION_DAYS', '점검 증적'],
  ];
  return html`
    <div class="section-title">기록 종류별 보관기간</div>
    ${p.warnings.filter((t) => !p.tier_error || !t.includes(p.tier_error)).map((t) => html`<div class="error-box" style="margin-bottom:8px">${t}</div>`)}
    <div class="table-wrap"><table class="table">
      <thead><tr><th>기록</th><th class="r">보관</th><th class="r">법정 최소</th><th>설정</th><th>기준</th></tr></thead>
      <tbody>${rows.map(([label, days, min, env, note]) => html`<tr>
        <td>${label}</td>
        <td class="r num">${fmtNum(days)}일${min && days < min ? html` <span class="tag-bad">미달</span>` : ''}</td>
        <td class="r num">${min ? `${fmtNum(min)}일` : '–'}</td>
        <td><code>${env}</code></td>
        <td class="muted">${note}</td></tr>`)}</tbody></table></div>
    ${!L.sensitive && p.retention_days < L.sensitive_log_days ? html`<p class="muted" style="font-size:12.5px;margin:8px 0 0">진료정보 등 민감정보를 처리하는
      시스템의 접속기록이면 <code>WLM_SENSITIVE_ACCESS_LOG=on</code> 으로 표시하고 <code>WLM_RETENTION_DAYS</code> 를 ${fmtNum(L.sensitive_log_days)} 이상으로 두거나,
      그 시스템의 로그만 보관 등급으로 길게 두세요 (개인정보의 안전성 확보조치 기준 제8조).</p>` : ''}
    ${retentionTiers(p)}`;
}

/** 이벤트 보관 등급 (B-70): config/retention.yaml — 화면은 조회만 */
function retentionTiers(p) {
  if (!('tiers' in p)) return '';   // 옛 서버
  return html`
    <div class="section-title">로그 보관 등급</div>
    ${p.tier_error ? html`<div class="error-box" style="margin-bottom:8px">설정 오류 — 고칠 때까지 보관 파일 만들기·삭제를 멈춥니다(로그는 DB 에 그대로): ${p.tier_error}</div>` : ''}
    ${p.tiers.length ? html`<div class="table-wrap"><table class="table">
      <thead><tr><th>등급</th><th>고르는 검색 문장</th><th class="r">보관</th></tr></thead>
      <tbody>${p.tiers.map((t) => html`<tr>
        <td>${t.name} <span class="muted mono" style="font-size:11.5px">${t.id}</span></td>
        <td><code>${t.query}</code></td>
        <td class="r num">${fmtNum(t.keep_days)}일</td></tr>`)}
        <tr><td class="muted">기본 (어느 등급에도 맞지 않는 로그)</td><td class="muted">–</td><td class="r num">${fmtNum(p.retention_days)}일</td></tr>
      </tbody></table></div>
      ${p.tier_notes.map((t) => html`<div class="warn-box" style="margin-top:8px">${t}</div>`)}`
    : html`<p class="muted" style="font-size:12.5px;margin:0">등급 없음 — 모든 로그를 ${fmtNum(p.retention_days)}일 둡니다.</p>`}
    <p class="muted" style="font-size:12.5px;margin:8px 0 0">고른 로그의 보관 파일 기간만 따로 정합니다 — 한 로그가 여러 등급에 맞으면 긴 쪽.
      설정 파일: <code>${p.tier_file}</code> (보관 파일을 만들 때 나눕니다. 기간을 늘리면 이미 만든 파일도 늘고, 줄여도 만들 때 기간보다 일찍 지우지 않습니다)</p>`;
}

/** 감사로그 위·변조 증명 (B-71): 해시 체인의 마지막 검증, 체인 머리, DB 밖 앵커 */
function integrityCard(g) {
  if (!g) return '';
  const v = g.last_verify;
  const d = v?.detail || {};
  const tone = { bad: 'error-box', warn: 'warn-box' };
  return html`<section class="card" style="margin-bottom:14px"><div class="card-body">
    <div class="section-title" style="margin-top:0">감사로그 위·변조 증명</div>
    <p class="muted" style="font-size:12.5px;margin:0 0 10px">감사로그 행마다 앞 행의 해시를 넣은 SHA-256 을 남깁니다(해시 체인). 행을 고치거나 지우면 이어짐이 끊기고,
      매일 마지막 번호·해시를 DB 밖(보관 폴더 <code>integrity-*.json</code> → 외부 저장소 복제, 점검 보고서 메일)에 남겨 끝을 지우거나 통째로 다시 쓴 것도 드러납니다.</p>
    ${(g.notices || []).map((n) => html`<div class="${tone[n.level] || 'warn-box'}" style="margin-bottom:8px">${n.text}</div>`)}
    ${v && !d.ok ? (d.problems || []).slice(1).map((t) => html`<div class="error-box" style="margin-bottom:8px">${t}</div>`) : ''}
    <dl class="kv" style="margin-bottom:10px">
      <dt>마지막 검증</dt><dd style="flex-wrap:wrap">${v ? html`${fmtTime(v.at)} — ${d.ok ? html`<span class="tag-good">정상</span>` : html`<span class="tag-bad">위·변조 의심</span>`}
        <span class="muted">(감사로그 ${fmtNum(d.rows ?? 0)}행 · 앵커 ${fmtNum(d.anchors_checked ?? 0)}개 대조${d.anchors_expired ? ` · 보관기간 지난 앵커 ${fmtNum(d.anchors_expired)}개` : ''}${d.events_hours ? ` · 수집 로그 ${fmtNum(d.events_hours)}시간 다이제스트` : ''})</span>` : '아직 없음 (매일 자동)'}</dd>
      ${d.superseded?.length ? html`<dt>DB 복원</dt><dd style="flex-wrap:wrap"><span class="muted">백업으로 되돌리기 전에 남긴 앵커 ${fmtNum(d.superseded.length)}개는 버려진 갈래라 대조하지 않았습니다
        (복원 기록 #${d.superseded[0].restore_id} — 감사로그 '백업으로 DB 복원')</span></dd>` : ''}
      <dt>체인 머리</dt><dd class="mono" style="font-size:12.5px;overflow-wrap:anywhere">${g.head ? `#${g.head.last_id} · ${g.head.last_hash}` : '없음'}</dd>
      <dt>앵커</dt><dd style="flex-wrap:wrap">${fmtNum(g.anchors)}개 ${g.last_anchor ? html`<span class="muted">(마지막 ${fmtTime(g.last_anchor.at)})</span>` : ''}
        ${g.replica ? '' : html`<span class="muted"> — 외부 저장소 복제가 꺼져 있어 앵커도 이 서버 디스크에만 있습니다</span>`}</dd>
    </dl>
    <div class="toolbar"><button class="btn sm" type="button" data-chain-verify>지금 검증</button>
      <span class="muted" style="font-size:12.5px">서버에서는 <code>python -m app.cli verify-chain</code> (복제본 앵커로도: <code>--anchors 폴더</code>)</span></div>
  </div></section>`;
}

// ================================================================ 보안 연결 (B-31 1단계, 읽기 전용)
// 바꾸는 것은 .env·인증서 파일·cli — 여기서는 지금 상태와 평문으로 보내는 PC 를 보인다
async function tlsSettings(body) {
  const t = await api.get('/api/settings/tls');
  const row = (label, value) => html`<dt>${label}</dt><dd>${value ?? '–'}</dd>`;
  body.innerHTML = html`<section class="card" style="margin-bottom:14px"><div class="card-body">
      <div class="section-title" style="margin-top:0">전송 구간 암호화 (TLS)</div>
      ${t.enabled ? '' : html`<p class="hint-box">TLS 가 꺼져 있습니다 — 화면은 http, 에이전트는 평문(6976)으로 보냅니다. 켜는 방법: docs/AIRGAP.md §7.5 (<code>WLM_TLS=on</code>).</p>`}
      ${t.problems?.length ? html`${t.problems.map((p) => html`<div class="${p.level === 'error' ? 'error-box' : 'hint-box'}" style="margin-bottom:8px">${p.text}</div>`)}` : ''}
      <dl class="kv">
        ${row('화면', t.listeners.web)}
        ${row('수집 포트', html`${t.enabled ? `TLS ${t.listeners.ingest_tls_port}` : ''}${t.listeners.ingest_plain ? `${t.enabled ? ' · ' : ''}평문 ${t.listeners.ingest_port}` : ' (평문 닫힘)'}`)}
        ${t.enabled ? html`${row('인증서 이름', [...t.dns_names, ...t.ip_names].join(', '))}
          ${row('만료', t.not_after ? html`${fmtTime(t.not_after, { seconds: false })} <span class="${t.days_left <= 30 ? 'tag-bad' : 'muted'}">(${t.days_left}일 남음)</span>` : '–')}
          ${row('CA 지문 (SHA-256)', html`<code style="overflow-wrap:anywhere">${t.ca_sha256 || '–'}</code>`)}
          ${row('에이전트가 이 CA·이름으로 서버를 믿는가', t.ca_ok ? '예' : html`<span class="tag-bad">아니오</span>`)}
          ${row('HSTS', t.hsts_max_age == null ? '보내지 않음' : `max-age=${t.hsts_max_age}`)}` : ''}
      </dl>
      ${t.ca_download ? html`<div class="toolbar" style="margin-top:10px"><button class="btn" data-ca>CA 인증서 내려받기</button>
        <span class="muted" style="font-size:12.5px">브라우저·사내 PC 에 이 CA 를 신뢰하게 배포할 때 (감사로그에 남음)</span></div>` : ''}
    </div></section>
    <section class="card"><div class="card-body">
      <div class="section-title" style="margin-top:0">평문으로 보내는 PC <span class="muted">최근 7일 · 전체 ${fmtNum(t.pcs)}대</span></div>
      ${t.plain_pcs.length ? html`<p class="${t.enabled ? 'tag-bad' : 'muted'}" style="margin:0 0 6px">${fmtNum(t.plain_pcs.length)}대${t.enabled
        ? ' — 새 설치 묶음(TLS)으로 다시 설치한 뒤 평문 수집을 닫습니다(AIRGAP.md §7.5)' : ''}</p>
        <div class="chips">${t.plain_pcs.slice(0, 200).map((h) => html`<span class="chip">${h}</span>`)}</div>`
        : html`<p class="muted" style="margin:0">없습니다.</p>`}
    </div></section>`;
  body.querySelector('[data-ca]')?.addEventListener('click', async (e) => {
    const ok = await confirmModal({ title: 'CA 인증서 내려받기', message: '이 서버의 CA 인증서(공개 인증서만)를 내려받습니다. 감사로그에 남습니다.', confirmText: '내려받기' });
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
  body.innerHTML = html`
    ${backupCard(s.backup)}
    ${integrityCard(chain)}
    <section class="card" style="margin-bottom:14px"><div class="card-body">
      <div class="section-title" style="margin-top:0">로그 로테이션 정책</div>
      <div class="rotation">
        <div><b>DB</b><span>최근 ${p.db_retention_days}일</span><small>화면에서 바로 검색</small></div>
        <span class="arrow">→</span>
        <div><b>보관 파일</b><span>${p.archiving ? `~ ${p.retention_days}일${p.max_keep_days > p.retention_days ? ` (등급 최대 ${p.max_keep_days}일)` : ''}` : '사용 안 함'}</span><small>압축(.jsonl.gz) + SHA-256</small></div>
        <span class="arrow">→</span>
        <div><b>삭제</b><span>${p.retention_days}일 후${p.max_keep_days > p.retention_days ? ' (등급은 등급 기간)' : ''}</span><small>삭제 기록은 감사 로그</small></div>
      </div>
      <p class="muted" style="font-size:12.5px;margin:10px 0 0">월 단위로 1시간마다 자동 실행됩니다. 기간은 서버 <code>.env</code> 의
        <code>WLM_DB_RETENTION_DAYS</code>, <code>WLM_RETENTION_DAYS</code> 로 정합니다. 보관 파일 위치: <code>${p.archive_dir}</code> (백업 대상)</p>
      ${retentionKinds(p)}
      <div class="toolbar" style="margin-top:10px"><button class="btn" data-rotate>지금 실행</button>
        <button class="btn" data-verify>보관 파일 무결성 확인</button><span data-msg></span></div>
    </div></section>
    <div class="grid">
      <section class="card" style="grid-column: span 6"><div class="card-head"><h2 class="card-title">DB 에 있는 로그 (월 파티션)</h2></div>
        <div class="card-body flush"><div class="table-wrap"><table class="table">
          <thead><tr><th>파티션</th><th>기간</th><th class="r">건수(추정)</th><th class="r">크기</th><th></th></tr></thead>
          <tbody>${s.partitions.map((x) => html`<tr>
            <td class="nowrap mono" style="font-size:12.5px">${x.name}</td>
            <td class="nowrap">${day(x.from)} ~</td>
            <td class="r num">${fmtNum(x.rows_estimate)}</td>
            <td class="r num">${mb(x.bytes)}</td>
            <td class="nowrap">${x.hold_until ? html`<span class="type-tag" title="복원한 파티션">${day(x.hold_until)}까지 보존</span>` : ''}</td>
          </tr>`)}</tbody></table></div></div></section>
      <section class="card" style="grid-column: span 6"><div class="card-head"><h2 class="card-title">보관 파일</h2></div>
        <div class="card-body flush">${s.archives.length ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>파일</th><th>등급</th><th class="r">건수</th><th class="r">크기</th><th>만료</th><th>SHA-256</th><th></th></tr></thead>
          <tbody>${s.archives.map((a, i) => html`<tr>
            <td class="nowrap mono" style="font-size:12.5px" title="${day(a.from)} ~ ${day(a.to)} · 생성 ${fmtTime(a.created_at)}">${a.file}${a.exists ? '' : html` <span class="tag-bad">파일 없음</span>`}</td>
            <td class="nowrap">${a.tier ? html`${a.tier_name || a.tier}` : html`<span class="muted">기본</span>`}</td>
            <td class="r num">${fmtNum(a.rows)}</td>
            <td class="r num">${mb(a.bytes)}</td>
            <td class="nowrap num" title="${fmtNum(a.keep_days)}일">${a.expires_at ? day(a.expires_at) : '–'}</td>
            <td class="mono muted" style="font-size:11.5px" title="${a.sha256}">${a.sha256.slice(0, 12)}…</td>
            <td class="nowrap r">${s.archives.findIndex((b) => b.partition === a.partition) === i
              ? html`<button class="btn sm" data-restore="${a.partition}" title="그 달의 보관 파일(등급 파일 포함)을 모두">다시 불러오기</button>` : ''}</td>
          </tr>`)}</tbody></table></div>` : html`<div class="empty">아직 보관 파일이 없습니다 (DB 보관기간이 지난 달이 생기면 자동으로 만들어집니다)</div>`}</div></section>
    </div>`;
  const msg = body.querySelector('[data-msg]');
  body.querySelector('[data-chain-verify]')?.addEventListener('click', async (e) => {
    e.target.disabled = true;
    try {
      await api.send('POST', '/api/settings/integrity/verify');
      retention(body);   // 결과는 위 카드에 (감사로그 integrity.verify)
    } catch (err) {
      e.target.disabled = false;
      e.target.insertAdjacentHTML('afterend', errorBox(err));
    }
  });
  body.querySelector('[data-rotate]').addEventListener('click', (e) => run(e.target, msg, async () => {
    await api.send('POST', '/api/settings/retention/rotate');
    retention(body);
  }));
  body.querySelector('[data-verify]').addEventListener('click', (e) => run(e.target, msg, async () => {
    const { items } = await api.send('POST', '/api/settings/retention/verify');
    const bad = items.filter((i) => !i.ok);
    msg.innerHTML = bad.length ? errorBox(new Error(`문제 ${bad.length}건: ${bad.map((b) => `${b.file} (${b.problem})`).join(', ')}`))
      : ok(`보관 파일 ${items.length}개 모두 정상 (SHA-256 일치)`);
  }));
  body.querySelectorAll('[data-restore]').forEach((b) => b.addEventListener('click', async () => {
    const days = await promptModal({
      title: '로그 보관 데이터 복원',
      message: `${b.dataset.restore} 를 DB 로 다시 불러옵니다. 며칠 동안 검색할 수 있게 둘까요?`,
      defaultValue: '14',
      placeholder: '보관 유지 일수 (일)',
      confirmText: '복원',
    });
    if (!days) return;
    run(b, msg, async () => {
      const r = await api.send('POST', '/api/settings/retention/restore', { partition: b.dataset.restore, hold_days: Number(days) });
      retention(body);
      toast(`${fmtNum(r.rows)}건을 불러왔습니다. 이벤트 검색에서 해당 기간을 조회하세요.`, { type: 'success', duration: 4500 });
    });
  }));
}
