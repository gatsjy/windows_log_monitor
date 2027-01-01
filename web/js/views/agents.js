// 수집 PC: 로그를 보내는 모든 PC/서버/장비의 수신 상태 (#/agents) 와 에이전트 설치 묶음 내려받기 (#/agents/install).
import * as api from '../api.js';
import { can, isAdmin } from '../auth.js';
import { openDrawer } from '../drawer.js';
import { icon } from '../icons.js';
import { STATUS, sourceLabel } from '../levels.js';
import { EXTRA_LOGS, EXTRA_LOG_DEFAULTS, extraLogParams, logSourcesHtml, wrongLogKey } from '../logsources.js';
import { setPage } from '../pagebar.js';
import { confirmModal, errorBox, fmtCompact, fmtDuration, fmtNum, fmtRelative, fmtTime, html, navigate, replaceParams, toast, ts } from '../util.js';

// 수집 거절 장부의 상태 (B-40) — 사유는 서버가 준 문구 그대로
const REJECT_LABELS = { 400: '형식 오류', 401: 'API 키', 413: '크기 초과', 499: '연결 끊김', 500: '서버 오류', 503: '서버 설정' };

// 마지막 하트비트의 전송 방식. syslog 장비처럼 하트비트가 없으면 '–'.
// 서버가 TLS 를 쓰지 않으면 모든 PC 가 평문이다 — 줄마다 황색이 늘어서면 정작 늦은 PC 가 묻히므로 고리만 황색으로 둔다(.usual).
// TLS 를 켠 서버의 평문은 그 PC 만 다시 설치하면 되는 예외라 또렷하게
function transportLabel(value, serverTls) {
  if (value === 'tls') return html`<span class="tag tls" title="TLS 암호화 전송">TLS 1.2+</span>`;
  if (value === 'web') {
    return html`<span class="tag bad" title="0.4 이전 설치 묶음입니다. TLS를 켜기 전에 새 설치 묶음으로 다시 설치하세요.">평문(화면 포트)</span>`;
  }
  if (value === 'plain') {
    return html`<span class="tag plain ${serverTls ? '' : 'usual'}" title="${serverTls ? '새 설치 묶음(TLS)으로 다시 설치하세요.' : '서버에서 TLS를 사용하지 않습니다.'}">평문</span>`;
  }
  return html`<span class="muted">–</span>`;
}

// 목록의 탭: 이 화면에서 먼저 답할 것 — 안 들어오는 PC 가 있나, 평문으로 보내는 PC 가 있나
const isPlain = (a) => ['plain', 'web'].includes(a.last_transport);
const VIEWS = [
  { key: 'all', label: '전체', has: () => true, none: '' },
  { key: 'offline', label: '오프라인', has: (a) => a.status === 'offline', tone: 'tag-bad', none: '오프라인 PC가 없습니다.' },
  { key: 'stale', label: '지연', has: (a) => a.status === 'stale', tone: 'tag-warn', none: '수신이 지연된 PC가 없습니다.' },
  { key: 'plain', label: '평문 전송', has: isPlain, none: '평문으로 보내는 PC가 없습니다.' },
  { key: 'tls', label: 'TLS 1.2+ 전송', has: (a) => a.last_transport === 'tls', none: 'TLS로 보내는 PC가 없습니다.' },
];
const STATUS_RANK = { offline: 0, stale: 1, online: 2 };
const CLOCK_RANK = { bad: 0, warn: 1 };
/** 문제 있는 PC 부터: 끊김 → 지연 → 시계 어긋남 → 이름 */
const byTrouble = (a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || (CLOCK_RANK[a.clock_level] ?? 2) - (CLOCK_RANK[b.clock_level] ?? 2)
  || a.host.localeCompare(b.host, 'ko', { numeric: true });
/** 가장 많은 설정 버전 — 나머지와 다른 PC 만 또렷하게 보이려고 */
function usualVersion(items) {
  const n = new Map();
  items.forEach((a) => { const v = a.meta?.config_version; if (v) n.set(v, (n.get(v) ?? 0) + 1); });
  return [...n].sort((a, b) => b[1] - a[1])[0]?.[0];
}
const HEARTBEAT_LAG = 10 * 60_000;   // 로그는 오는데 하트비트만 이만큼 늦으면 알린다

export async function mount(root, params, sub) {
  // 모르는 하위 주소는 목록으로
  return sub === 'install' ? mountInstall(root) : mountList(root, params);
}

// 폐쇄망 PC 배포용: 서버 주소·수집 포트·API 키가 채워진 설치 묶음(zip)을 내려받는다 (agents.deploy)
async function mountInstall(root) {
  root.innerHTML = html`<h1 class="page-title">에이전트 설치</h1><div data-guide><div class="skeleton"></div></div>`;
  const el = root.querySelector('[data-guide]');
  if (!can('agents.deploy')) {
    el.innerHTML = html`<p class="hint-box">에이전트 설치 묶음을 내려받을 권한이 없습니다. 관리자에게 요청하세요.</p>`;
    return;
  }
  let info;
  try {
    info = await api.get('/api/agents/package/info');
  } catch (err) {
    el.innerHTML = errorBox(err);
    return;
  }
  const opt = { os: 'windows', server: info.server && info.server !== 'localhost' ? info.server : '', port: info.port, ...EXTRA_LOG_DEFAULTS };
  const tls = info.tls?.enabled ? info.tls : null;
  // 에이전트가 서버 인증서를 확인할 DNS 이름: 서버 주소가 인증서 이름이면 그것, 아니면(IP 등) 첫 이름 — 서버도 같은 규칙
  // 와일드카드(*.corp.local)뿐이면 그 아래 이름을 직접 적는다 — 서버 주소가 맞으면 그것으로 채운다
  const wildMatch = (host) => tls?.wildcards.some((w) => host.endsWith(w.slice(1)) && !host.slice(0, -w.length + 1).includes('.'));
  const pickName = () => {
    const host = opt.server.toLowerCase();
    if (tls?.server_names.includes(host) || wildMatch(host)) return host;
    return tls?.server_names[0] || '';
  };
  opt.name = pickName();
  const isIp = (v) => /^[0-9.]+$|:/.test(v);
  const fileName = () => `log-monitor-agent-${opt.os}-${opt.server || '<서버>'}.zip`;   // 서버가 붙이는 이름과 같게 (agentpkg.py)

  const tlsHtml = () => (tls
    ? html`<div class="pkg-note" data-tls><span class="tag tls">TLS 1.2+</span> 포트 <span class="mono">${tls.port}</span>,
          서버 인증서 만료 <span class="mono">${tls.not_after ? fmtTime(tls.not_after, { seconds: false }) : '–'}</span>${tls.days_left != null ? ` (${fmtNum(tls.days_left)}일 남음)` : ''},
          CA 지문 <span class="mono">${(tls.ca_sha256 || '').slice(0, 16)}</span>
          ${tls.problems.length ? html`<ul class="ref-list">${tls.problems.map((p) => html`<li class="${p.level === 'error' ? 'tag-bad' : ''}">${p.text}</li>`)}</ul>` : ''}</div>
        <label class="field"><span>인증서 이름 (서버 확인용)</span>
          ${tls.server_names.length
            ? html`<select class="select mono" data-name>${tls.server_names.map((n) => html`<option value="${n}" ${n === opt.name ? 'selected' : ''}>${n}</option>`)}</select>`
            : html`<input class="input mono" data-name value="${opt.name}" placeholder="${tls.wildcards[0] ? `예: logmon.${tls.wildcards[0].slice(2)} (${tls.wildcards[0]})` : 'DNS 이름'}">`}</label>
        <p class="muted small pkg-hint${isIp(opt.server) ? '' : ' off'}" data-ip-hint>인증서 이름은 DNS에 등록하지 않아도 됩니다.</p>`
    : html`<p class="pkg-note" data-plain-note><span class="tag plain">평문</span> 로그와 수집 API 키가 암호화되지 않습니다(ISMS 2.7.1).
        TLS 설정 방법은 docs/AIRGAP.md §7.5를 참고하세요.</p>`);

  const formHtml = (win) => html`<section class="pkg-form" aria-label="설치 묶음 설정">
      <div class="form-row">
        <label class="field"><span>서버 주소 (PC에서 접속할 이름·IP)</span><input class="input mono" data-server value="${opt.server}" placeholder="예: logmon.corp.local, 10.0.0.10" spellcheck="false"></label>
        <label class="field pkg-port"><span>수집 포트</span><input class="input mono" data-port type="number" value="${opt.port}"></label>
      </div>
      ${tlsHtml()}
      ${win ? html`<div class="field"><span>추가 수집과 로그 위치</span><div class="pkg-extra">
        ${EXTRA_LOGS.map(({ key, label, where, example }) => html`<label class="check-row"><input type="checkbox" data-log="${key}" ${opt[key] ? 'checked' : ''}>${label} (${where})</label>
          <input class="input mono" data-log-path="${key}" value="${opt[`${key}Path`]}" ${opt[key] ? '' : 'disabled'}
            aria-label="${label} 위치" placeholder="비우면 자동으로 찾습니다. 예: ${example}" spellcheck="false" autocomplete="off">`)}</div>
        <p class="muted small">IIS나 SQL Server가 없는 PC에서는 건너뛰고 설치합니다. 나중에 추가하면 이 묶음을 다시 설치하세요. 위치가 여러 곳이면 쉼표로 구분하세요.</p></div>` : ''}
      <div class="pkg-get"><button type="button" class="btn primary" data-download>${icon('download', 18)}설치 묶음 내려받기</button>
        <span class="muted"><span class="mono" data-file>${fileName()}</span><br>내려받기는 감사 로그에 남습니다.</span></div>
      <div data-msg></div>
    </section>`;

  const infoHtml = (win, files) => html`<section class="card">
      <div class="card-head"><h2 class="card-title">설치 순서</h2></div>
      <ol class="pkg-steps">${win ? html`
        <li>zip을 PC의 사용자 폴더(바탕 화면, 다운로드)에 풉니다. 다른 사용자가 수정할 수 있는 폴더에는 두지 마세요.</li>
        <li><code>install.cmd</code>를 더블클릭하고 관리자 권한 창에서 '예'를 누릅니다. 여러 대는 GPO·SCCM으로 <code>install.cmd /quiet</code>를 배포하세요.</li>` : html`
        <li>zip을 서버에 복사해 풉니다.</li>
        <li>폴더에서 <code>sudo bash ./install-configured.sh</code>를 실행합니다.</li>`}
        ${win ? html`<li>이미 설치한 PC는 제거하지 않고 새 묶음의 <code>install.cmd</code>만 다시 실행합니다. 설정이 새 묶음의 것으로 바뀝니다.</li>` : ''}
        <li>30초 안에 <a href="#/agents">수집 PC</a> 목록에 표시되는지 확인합니다. 방화벽에서 PC → 서버 TCP <b class="mono" data-port-text>${opt.port}</b> 포트를 허용해야 합니다.</li>
        <li>배포가 끝나면 zip과 폴더를 삭제합니다. 수집 API 키가 들어 있습니다.</li>
      </ol></section>
    <section class="card">
      <div class="card-head"><h2 class="card-title">묶음 구성</h2></div>
      <dl class="pkg-files">${win ? html`
        <dt>install.cmd</dt><dd>설치 (관리자 권한 필요)</dd>
        <dt>uninstall.cmd</dt><dd>제거. 설치한 PC의 설정 &gt; 앱에서도 가능</dd>
        <dt>settings.json</dt><dd>서버 주소, 수집 포트, 로그 위치, <b>수집 API 키</b></dd>` : html`
        <dt>install-configured.sh</dt><dd>설치. 서버 주소, 수집 포트, <b>수집 API 키</b> 포함</dd>
        <dt>uninstall.sh</dt><dd>제거. 설치한 서버에서는 <code>sudo /etc/wlm-agent/uninstall.sh</code></dd>`}
        ${tls ? html`<dt>ca.crt</dt><dd>서버 인증서 확인용 CA</dd>` : ''}
        <dt>${win ? 'fluent-bit/' : 'packages/'}</dt><dd>${files.length ? html`Fluent Bit 설치 파일 <span class="mono">${files.join(', ')}</span>`
          : html`<span class="tag-bad">Fluent Bit 설치 파일 없음</span>. 서버의 <code>agent-installers/</code>에 넣으세요(docs/AIRGAP.md).`}</dd>
        <dt>설치방법.txt</dt><dd>설치·제거 안내</dd>
      </dl></section>
    <details class="card pkg-manual"><summary class="card-head"><span class="card-title">네트워크 장비 syslog, 수동 설치</span>${icon('chevron')}</summary>
      <dl class="pkg-files">
        <dt>네트워크 장비</dt><dd>서버에서 <code>docker compose --profile syslog up -d</code>를 실행한 뒤 장비의 syslog 대상을 <code>${opt.server || '<서버IP>'}:514</code>(UDP/TCP)로 지정하세요.</dd>
        <dt>Windows</dt><dd><code>install.ps1 -ServerHost ${opt.server || '<서버IP>'} -ServerPort ${opt.port} -ApiKey &lt;키&gt;${tls ? html` -CaFile ca.crt -TlsServerName ${opt.name}` : ''}</code></dd>
        <dt>Linux</dt><dd><code>sudo ${tls ? html`TLS_CA_FILE=ca.crt TLS_SERVER_NAME=${opt.name} ` : ''}./install.sh ${opt.server || '<서버IP>'} ${opt.port} &lt;키&gt;</code></dd>
      </dl></details>`;

  const drawInfo = () => {
    const box = el.querySelector('[data-info]');
    const opened = box.querySelector('details')?.open;
    box.innerHTML = html`${infoHtml(opt.os === 'windows', info.installers[opt.os] || [])}`;
    box.querySelector('details').open = Boolean(opened);
  };
  const draw = () => {
    el.innerHTML = html`<div class="tabs" role="group" aria-label="설치할 대상" data-os>${[['windows', 'Windows PC·서버'], ['linux', 'Linux 서버']].map(([v, label]) => html`
        <button type="button" data-v="${v}" class="${v === opt.os ? 'on' : ''}" aria-pressed="${v === opt.os}">${label}</button>`)}</div>
      <div class="pkg">${formHtml(opt.os === 'windows')}<div class="pkg-info" data-info></div></div>`;
    drawInfo();
    const $ = (sel) => el.querySelector(sel);
    el.querySelectorAll('[data-os] button').forEach((b) => b.addEventListener('click', () => {
      opt.os = b.dataset.v;
      draw();
      $(`[data-os] [data-v="${opt.os}"]`).focus();
    }));
    $('[data-server]').addEventListener('input', (e) => { opt.server = e.target.value.trim(); $('[data-file]').textContent = fileName(); });
    // 주소를 다 쓰고 나면 그 주소에 맞는 인증서 이름으로. 양식을 다시 그리지 않는다 — 칸을 벗어나는 클릭(내려받기)이
    // 다시 그리기에 먹혀 사라지지 않게 그 자리에서 바꾼다 (오른쪽 안내만 새로 그린다)
    $('[data-server]').addEventListener('change', () => {
      if (tls) {
        opt.name = pickName();
        $('[data-name]').value = opt.name;
        // 자리는 늘 차지하고 보이기만 바꾼다 (줄이 생기고 없어지면 단추가 움직여 클릭이 빗나간다)
        $('[data-ip-hint]').classList.toggle('off', !isIp(opt.server));
      }
      drawInfo();
    });
    $('[data-name]')?.addEventListener('change', (e) => { opt.name = e.target.value.trim(); drawInfo(); });
    $('[data-port]').addEventListener('input', (e) => { opt.port = Number(e.target.value) || info.port; $('[data-port-text]').textContent = opt.port; });
    $('[data-port]').addEventListener('change', drawInfo);
    // 끄면 위치 칸을 없애지 않고 못 쓰게만 한다 — 줄이 없어지면 아래 단추가 움직이고, 다시 켰을 때 적은 것이 남아 있어야 한다
    el.querySelectorAll('[data-log]').forEach((box) => box.addEventListener('change', () => {
      opt[box.dataset.log] = box.checked;
      $(`[data-log-path="${box.dataset.log}"]`).disabled = !box.checked;
    }));
    el.querySelectorAll('[data-log-path]').forEach((input) => input.addEventListener('input', () => {
      opt[`${input.dataset.logPath}Path`] = input.value;
      input.removeAttribute('aria-invalid');
    }));
    $('[data-download]').addEventListener('click', async (e) => {
      const msg = $('[data-msg]');
      if (!opt.server) {
        msg.innerHTML = html`<div class="error-box">서버 주소를 입력하세요.</div>`;
        $('[data-server]').focus();
        return;
      }
      const q = new URLSearchParams({ os: opt.os, server: opt.server, port: String(opt.port), ...extraLogParams(opt) });
      if (tls && opt.name) q.set('name', opt.name);
      // 주소로 이동하지 않고 받아서 저장한다 — 서버가 묶음을 거절하면(인증서 만료·없는 이름 등) 화면을 떠나지 않고 이유를 보인다
      const button = e.currentTarget;
      button.disabled = true;
      try {
        const res = await fetch(`/api/agents/package?${q}`);
        if (!res.ok) {
          let detail = `${res.status} ${res.statusText}`;
          try {
            const body = await res.json();
            detail = Array.isArray(body.detail) ? body.detail.map((d) => d.msg).join(', ') : body.detail || detail;
          } catch { /* 본문이 JSON 이 아님 */ }
          msg.innerHTML = html`<div class="error-box" role="alert">${detail}</div>`;
          const wrong = wrongLogKey(detail);   // 로그 위치가 틀렸으면 그 칸으로
          const field = wrong ? $(`[data-log-path="${wrong}"]`) : null;   // 받는 동안 Linux 로 바꿨으면 그 칸이 없다
          field?.setAttribute('aria-invalid', 'true');
          field?.focus();
          return;
        }
        const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '')?.[1] || 'log-monitor-agent.zip';
        const link = Object.assign(document.createElement('a'), { href: URL.createObjectURL(await res.blob()), download: name });
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 60000);
        msg.innerHTML = html`<div class="callout good" role="status"><span class="mono">${name}</span> 파일을 내려받았습니다. API 키가 들어 있으므로 배포 후 삭제하세요.</div>`;
      } catch (err) {
        msg.innerHTML = errorBox(err);
      } finally {
        button.disabled = false;
      }
    });
  };
  draw();
}

async function mountList(root, params) {
  let since = params.since || '24h';
  let timer;
  // 15초마다 표를 다시 그리므로 선택은 표 밖에 기억한다 (새로고침 때 체크가 풀리지 않게)
  const selected = new Set();
  let silentOpen = false;   // 끊긴 채널 목록을 펼쳤는지 — 같은 이유로 표 밖에
  let logRows = [];         // IIS·SQL Server 로그 상태 (마지막으로 받은 것)
  let logAll = false;       // 정상인 것까지 펼쳤는지

  let view = VIEWS.some((v) => v.key === params.view) ? params.view : 'all';
  let data = null;          // 마지막으로 받은 목록 — 탭을 바꿀 때는 다시 묻지 않는다

  root.innerHTML = html`<h1 class="page-title">수집 PC</h1>
    <div class="dash-bar">
      <div class="tabs" role="group" aria-label="표시할 PC" data-view></div>
      <div class="toolbar dash-tools" data-tools>
        <div class="seg" role="group" data-seg aria-label="집계 기간">${[['24h', '24시간'], ['7d', '7일'], ['30d', '30일']].map(([v, l]) =>
          html`<button type="button" data-v="${v}" class="${v === since ? 'on' : ''}" aria-pressed="${v === since}">${l}</button>`)}</div>
        ${can('agents.deploy') ? html`<a class="btn" href="#/agents/install">${icon('download')}에이전트 설치</a>` : ''}
      </div>
      <div class="toolbar dash-tools" data-bulk hidden><span data-bulk-count role="status"></span>
        <button type="button" class="btn ghost" data-bulk-clear>선택 해제</button>
        <button type="button" class="btn danger" data-bulk-del>선택한 PC 삭제</button></div>
    </div>
    <div data-notices></div>
    <section class="card" aria-label="수집 PC 목록"><div data-table><div class="skeleton"></div></div></section>
    <section class="card" data-log-sources hidden></section>
    <section class="card" data-problems hidden></section>
    <section class="card" data-assets hidden></section>`;

  const keepUrl = () => replaceParams('agents', { since, view: view === 'all' ? '' : view });
  root.querySelectorAll('[data-seg] button').forEach((b) => b.addEventListener('click', () => {
    since = b.dataset.v;
    root.querySelectorAll('[data-seg] button').forEach((x) => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', String(x === b)); });
    keepUrl();
    load();
  }));
  root.querySelector('[data-view]').addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b || b.dataset.v === view) return;
    view = b.dataset.v;
    selected.clear();   // 보이지 않는 PC 가 고른 채로 남아 함께 지워지지 않게
    keepUrl();
    drawViews(true);
    drawTable();
  });
  root.querySelector('[data-bulk-clear]').addEventListener('click', () => { selected.clear(); drawTable(); root.querySelector('[data-check-all]')?.focus({ preventScroll: true }); });   // 누른 단추는 막대와 함께 사라진다
  root.querySelector('[data-bulk-del]').addEventListener('click', () => removeHosts([...selected].sort()));

  loadAssets();

  // IIS·SQL Server 로그가 들어오는지 (없으면 칸을 숨긴다). 표와 같은 규칙: 누르던 것은 바꾸지 않고, 초점과 옆으로 민 자리는 그대로
  const logBox = root.querySelector('[data-log-sources]');
  function drawLogSources() {
    if (logBox.matches(':active')) return;   // 15초 뒤에 다시
    const next = logRows.length ? String(logSourcesHtml(logRows, { all: logAll, canDeploy: can('agents.deploy') })) : '';
    if (next === logBox._drawn) return;      // 그대로면 두어 고른 글(조치 문구 복사 등)이 풀리지 않게
    logBox._drawn = next;
    logBox.hidden = !next;
    const scrolled = logBox.querySelector('.table-wrap')?.scrollLeft ?? 0;
    const focused = logBox.contains(document.activeElement) ? document.activeElement.dataset.key : undefined;
    logBox.innerHTML = next;
    const wrap = logBox.querySelector('.table-wrap');
    if (wrap) wrap.scrollLeft = scrolled;
    if (focused !== undefined) [...logBox.querySelectorAll('[data-key]')].find((x) => x.dataset.key === focused)?.focus({ preventScroll: true });
  }
  logBox.addEventListener('click', (e) => {
    if (e.target.closest('[data-log-all]')) {
      logAll = !logAll;
      drawLogSources();
      return;
    }
    const row = e.target.closest('[data-log-href]');
    if (!row || e.target.closest('a') || String(getSelection())) return;   // 글을 끌어 고른 것은 누른 것이 아니다
    location.hash = row.dataset.logHref;
  });

  // 수집 거절·격리 (관리자, B-40): 없으면 칸을 숨긴다. 서버는 30초마다 장부를 쓰므로 조금 늦게 보일 수 있다
  async function loadProblems() {
    const box = root.querySelector('[data-problems]');
    if (!box || !isAdmin()) return;
    let data;
    try {
      data = await api.get('/api/agents/problems', { since });
    } catch (err) {
      box.hidden = false;
      box.innerHTML = errorBox(err);
      return;
    }
    if (box.matches(':active')) return;   // 누르던 단추를 바꾸지 않게 — 15초 뒤에 다시
    const { rejections, quarantine } = data;
    box.hidden = !rejections.length && !quarantine.length;
    if (box.hidden) return;
    box.innerHTML = html`<div class="card-head"><h2 class="card-title">수집 거절·격리</h2>
        <span class="card-unit">거절 ${fmtNum(rejections.reduce((n, r) => n + r.count, 0))}회, 격리 ${fmtNum(quarantine.length)}건</span></div>
      ${rejections.length ? html`<p class="table-lead"><b>거절한 수집 요청</b> 401 API 키로 거절된 PC는 새 설치 묶음으로 다시 설치하세요.</p>
      <div class="table-wrap"><table class="table"><thead><tr><th>보낸 곳 IP</th><th>거절</th><th class="r">횟수</th><th>처음</th><th>마지막</th><th>사유</th></tr></thead>
        <tbody>${rejections.map((r) => html`<tr><td class="nowrap mono">${r.client_ip}</td>
          <td class="nowrap"><span class="tag mono${r.status >= 500 ? ' bad' : ''}">${r.status}</span> ${REJECT_LABELS[r.status] ?? ''}</td>
          <td class="r num">${fmtNum(r.count)}</td>
          <td class="nowrap">${ts(r.first_at, { seconds: false })}</td>
          <td class="nowrap muted" title="${fmtTime(r.last_at)}">${fmtRelative(r.last_at)}</td><td class="ink-2">${r.reason}</td></tr>`)}</tbody></table></div>` : ''}
      ${quarantine.length ? html`<p class="table-lead"><b>격리한 레코드</b> 값 오류로 저장하지 못했습니다. 원본은 로그 보관기간 동안 보관하며, 열람하면 접속기록에 남습니다.</p>
      <div class="table-wrap"><table class="table"><thead><tr><th>받은 시각</th><th>PC</th><th>소스</th><th>보낸 곳 IP</th><th class="r">크기</th><th>사유</th><th></th></tr></thead>
        <tbody>${quarantine.map((q) => html`<tr><td class="nowrap">${ts(q.received_at)}</td><td class="nowrap"><b>${q.host}</b></td>
          <td class="nowrap ink-2">${sourceLabel(q.source)}</td><td class="nowrap mono ink-2">${q.client_ip || '–'}</td>
          <td class="r num muted nowrap">${fmtNum(q.size)}자</td><td class="ink-2">${q.error}</td>
          <td class="r"><button type="button" class="btn sm" data-quarantine="${q.id}">원본 보기</button></td></tr>`)}</tbody></table></div>` : ''}`;
    box.querySelectorAll('[data-quarantine]').forEach((b) => b.addEventListener('click', () => showQuarantine(b.dataset.quarantine)));
  }

  // 수집 대상 대조 (B-55): 보내야 할 시스템 목록과 실제로 보내는 PC. 이 표에는 한 번이라도 보낸 PC 만 나오므로,
  // 설치되지 않은 서버는 목록을 붙여 넣어야 보인다. 관리자만 (서버도 require_admin)
  async function loadAssets() {
    const box = root.querySelector('[data-assets]');
    if (!box || !isAdmin()) return;
    box.hidden = false;
    let cov;
    try {
      cov = await api.get('/api/agents/assets');
    } catch (err) {
      box.innerHTML = errorBox(err);
      return;
    }
    const statusText = { never: '한 번도 없음', silent: '7일 넘게 끊김' };
    const summary = cov.total ? html`목록 ${fmtNum(cov.total)}대 중 수집 중 <b>${fmtNum(cov.collecting)}대</b> (${cov.percent}%), 로그가 오지 않음 <b class="${cov.missing_total ? 'tag-bad' : ''}">${fmtNum(cov.missing_total)}대</b>${
      cov.critical_missing ? html` (중요 ${fmtNum(cov.critical_missing)}대)` : ''}${cov.unexpected ? html`, 목록에 없는 수집 PC ${fmtNum(cov.unexpected)}대` : ''}`
      : '수집해야 할 시스템 목록을 등록하면 로그를 보내지 않는 시스템을 찾습니다. 결과는 점검 보고서와 운영 준비도에도 표시됩니다.';
    // 편집 칸은 누를 때만 펼친다
    box.innerHTML = html`<div class="card-head"><h2 class="card-title">수집 대상 대조</h2><p class="card-note">${summary}</p>
        <div class="toolbar"><button class="btn sm" type="button" data-asset-edit aria-expanded="false">${cov.total ? '목록 바꾸기' : '목록 등록'}</button>
          ${cov.total ? html`<button class="btn sm ghost danger" type="button" data-asset-clear>목록 삭제</button>` : ''}</div></div>
      <form class="asset-form" data-asset-editor hidden>
        <textarea class="input mono" data-asset-text rows="6" aria-label="수집 대상 목록" spellcheck="false" placeholder="DC-01,중요&#10;DB-01,중요&#10;WEB-01&#10;PC-0012"></textarea>
        <div class="asset-help"><p>한 줄에 하나씩 입력하거나(예: <code>DB-01,중요</code>) CSV를 붙여 넣으세요. 저장하면 기존 목록을 대체합니다.</p>
          <p>CSV 열: <code>Name</code>(또는 DNSHostName·호스트) 필수, <code>등급</code>(중요/일반)·<code>Description</code> 선택</p>
          <p>AD 내보내기: <code>Get-ADComputer -Filter * -Properties Description | Select Name,Description | Export-Csv -Encoding UTF8 assets.csv</code></p></div>
        <div class="toolbar"><button class="btn primary sm" type="submit">목록 저장</button>
          <button class="btn sm" type="button" data-asset-cancel>취소</button><span data-asset-msg class="tag-bad small" role="alert"></span></div></form>
      ${cov.missing.length ? html`<div class="table-wrap"><table class="table"><thead><tr><th>시스템</th><th>등급</th><th>상태</th><th>마지막 수신</th><th>비고</th></tr></thead>
          <tbody>${cov.missing.map((m) => html`<tr><td class="nowrap"><b>${m.name}</b></td>
            <td class="nowrap">${m.grade === 'critical' ? html`<b>중요</b>` : html`<span class="muted">일반</span>`}</td>
            <td class="nowrap tag-bad">${statusText[m.status]}</td>
            <td class="nowrap muted">${m.last_seen ? fmtRelative(m.last_seen) : '–'}</td><td class="fill ink-2" title="${m.note}">${m.note}</td></tr>`)}</tbody></table></div>
          ${cov.missing_total > cov.missing.length ? html`<p class="table-note">처음 ${fmtNum(cov.missing.length)}대만 표시합니다.</p>` : ''}`
        : cov.total ? html`<p class="table-note first">목록의 모든 시스템이 최근 7일 안에 로그를 보냈습니다.</p>` : ''}`;
    const form = box.querySelector('[data-asset-editor]');
    const opener = box.querySelector('[data-asset-edit]');
    const expand = (on) => { form.hidden = !on; opener.setAttribute('aria-expanded', String(on)); };
    opener.addEventListener('click', () => {
      if (!form.hidden) { expand(false); return; }
      box.querySelector('[data-asset-text]').value = cov.items.map((i) => `${i.name}${i.grade === 'critical' ? ',중요' : ''}${i.note ? `,${i.note.replace(/,/g, ' ')}` : ''}`).join('\n');
      expand(true);
      box.querySelector('[data-asset-text]').focus();
    });
    box.querySelector('[data-asset-cancel]').addEventListener('click', () => { expand(false); opener.focus(); });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const msg = box.querySelector('[data-asset-msg]');
      try {
        const res = await api.put('/api/agents/assets', { text: box.querySelector('[data-asset-text]').value });
        toast(`수집 대상 ${fmtNum(res.total)}대를 저장했습니다.${res.problems.length ? ` 건너뛴 줄 ${res.problems.length}개` : ''}`);
        loadAssets();
      } catch (err) {
        msg.textContent = err.message;
      }
    });
    box.querySelector('[data-asset-clear]')?.addEventListener('click', async () => {
      const ok = await confirmModal({ title: '수집 대상 목록 삭제', message: '수집 대상 목록을 삭제하시겠습니까?\n삭제하면 에이전트가 설치되지 않은 시스템을 확인할 수 없습니다.',
        danger: true, confirmText: '삭제' });
      if (!ok) return;
      try {
        await api.send('DELETE', '/api/agents/assets');
        loadAssets();
      } catch (err) {
        toast(err.message, { type: 'error' });
      }
    });
  }

  async function showQuarantine(id) {
    const body = openDrawer({ title: `격리 레코드 #${id}` });
    body.innerHTML = '<div class="skeleton"></div>';
    try {
      const q = await api.get(`/api/agents/quarantine/${id}`);
      // 서버는 어떤 글자든 저장되게 ASCII 로 이스케이프해 둔다 — 읽기 좋게 풀어서 (잘린 것은 그대로)
      let record = q.record;
      try { record = JSON.stringify(JSON.parse(q.record), null, 2); } catch { /* 64KB 에서 잘린 원본 */ }
      body.innerHTML = html`<dl class="kv"><dt>받은 시각</dt><dd>${fmtTime(q.received_at)}</dd><dt>PC</dt><dd>${q.host}</dd>
        <dt>보낸 곳 IP</dt><dd class="mono">${q.client_ip || '–'}</dd><dt>사유</dt><dd>${q.error}</dd></dl>
        <pre class="message-box">${record}</pre>`;
    } catch (err) {
      body.innerHTML = errorBox(err);
    }
  }

  /** 서버 clock.describe 와 같은 문구 — 양수 = PC 시계가 늦음 (B-57) */
  function clockText(ms) {
    const sec = Math.round(Math.abs(ms) / 1000);
    const amount = sec >= 3600 ? `${Math.floor(sec / 3600)}시간 ${Math.floor((sec % 3600) / 60)}분`
      : sec >= 60 ? `${Math.floor(sec / 60)}분 ${sec % 60}초` : `${sec}초`;
    return `PC 시계가 ${amount} ${ms > 0 ? '늦음' : '빠름'}`;
  }

  async function load() {
    loadProblems();
    let next;
    try {
      next = await api.get('/api/agents', { since });
    } catch (err) {
      const box = root.querySelector('[data-table]');
      if (box) box.innerHTML = errorBox(err); // 화면을 떠난 뒤 끝난 요청이면 무시
      return;
    }
    if (!root.isConnected) return;   // 화면을 떠난 뒤 끝난 요청이 다음 화면의 헤더를 바꾸지 않게
    data = next;
    data.items.sort(byTrouble);
    // 표에 보이지 않게 된 PC(다른 관리자가 지움, 다시 온라인이 되어 이 보기에서 빠짐)는 선택에서도 뺀다 — 안 보이는 PC 를 함께 지우지 않게
    const present = new Set(data.items.filter(VIEWS.find((v) => v.key === view)?.has ?? (() => true)).map((a) => a.host));
    [...selected].forEach((h) => { if (!present.has(h)) selected.delete(h); });
    setPage({ count: `${fmtNum(data.items.length)}대` });
    logRows = data.log_sources ?? [];
    drawViews();
    drawNotices();
    drawLogSources();
    drawTable();
  }

  function drawViews(force = false) {
    const box = root.querySelector('[data-view]');
    if (!data || (!force && box.matches(':active'))) return;
    const at = box.contains(document.activeElement) ? document.activeElement.dataset.v : undefined;
    box.innerHTML = html`${VIEWS.map((v) => ({ ...v, n: data.items.filter(v.has).length }))
      .filter((v) => v.key !== 'tls' || v.n || data.transport?.tls)   // TLS 를 쓰지 않는 서버에는 뜻이 없다
      .map((v) => html`<button type="button" data-v="${v.key}" class="${v.key === view ? 'on' : ''}" aria-pressed="${v.key === view}">${v.label}
        <span class="tab-count ${v.n ? v.tone ?? '' : ''}">${fmtNum(v.n)}</span></button>`)}`;
    if (at) box.querySelector(`[data-v="${at}"]`)?.focus({ preventScroll: true });
  }

  /** 목록 위의 알림: 한 줄에 하나, 무엇이 몇 대인지와 할 일. 없으면 아무것도 없다 */
  function drawNotices() {
    const box = root.querySelector('[data-notices]');
    const { items, transport, silent_streams: silent = [], clock } = data;
    // TLS 를 켠 서버에서 아직 평문으로 보내는 PC — 평문 수집을 닫기 전에 0 이 되어야 한다 (ADR-036)
    const plain = transport?.tls ? items.filter(isPlain).length : 0;
    // 화면 포트로 보내는 옛 묶음(0.4 이전)은 TLS 를 켜는 순간 끊긴다 — 켜기 전에 알린다
    const web = transport?.tls ? 0 : items.filter((a) => a.last_transport === 'web').length;
    const next = String(html`${clock?.server_suspect ? html`<p class="notice bad" data-clock><b>서버 시계 확인</b> ${clock.server_suspect.text}.</p>`
      : clock?.off.length ? html`<p class="notice ${clock.bad ? 'bad' : ''}" data-clock><b>시계 오차가 1분을 넘는 PC ${fmtNum(clock.off.length)}대</b>
          5분을 넘으면 도메인 로그온이 실패합니다. 시간 동기화(w32time·chrony)를 확인하세요. 대상: ${clock.off.slice(0, 5).map((o) => `${o.host} ${o.text}`).join(', ')}${clock.off.length > 5 ? ' …' : ''}</p>` : ''}
      ${silent.length ? html`<details class="notice" data-silent-streams ${silentOpen ? 'open' : ''}>
          <summary><b>수신이 끊긴 채널 ${fmtNum(silent.length)}개</b> 감사 정책(GPO)과 에이전트 설정이 변경되었는지 확인하세요.${icon('chevron')}</summary>
          <ul>${silent.slice(0, 10).map((st) => html`<li>
            <a href="#/events?since=7d&host=${encodeURIComponent(st.host)}${st.channel ? `&channel=${encodeURIComponent(st.channel)}` : ''}">${st.host}, ${st.channel || sourceLabel(st.source)}</a>
            <span class="muted">마지막 수신 ${fmtRelative(st.last_at)}, 평소 하루 ${fmtNum(Math.round(st.n7 / Math.max(st.days, 1)))}건</span></li>`)}
          ${silent.length > 10 ? html`<li class="muted">외 ${fmtNum(silent.length - 10)}개</li>` : ''}</ul></details>` : ''}
      ${plain ? html`<p class="notice" data-plain><b>평문으로 보내는 PC ${fmtNum(plain)}대</b>
          새 설치 묶음(TLS)으로 다시 설치하세요. 모두 전환한 뒤 평문 수집을 닫으세요(docs/AIRGAP.md §7.5).</p>` : ''}
      ${web ? html`<p class="notice" data-web><b>화면 포트(8080)로 보내는 PC ${fmtNum(web)}대</b>
          0.4 이전 설치 묶음입니다. TLS를 켜기 전에 새 설치 묶음으로 다시 설치하세요.</p>` : ''}
      ${items.length && !transport?.tls ? html`<p class="notice"><span class="tag plain">평문</span> 서버에서 TLS를 사용하지 않아 모든 PC의 로그와 수집 API 키가 암호화되지 않습니다. 설정 방법은 docs/AIRGAP.md §7.5를 참고하세요.</p>` : ''}`);
    if (next === box._drawn || box.matches(':active')) return;   // 15초마다 그대로면 두어, 펼친 목록의 초점과 고른 글이 풀리지 않게
    box._drawn = next;
    box.innerHTML = next;
    box.querySelector('[data-silent-streams]')?.addEventListener('toggle', (e) => { silentOpen = e.target.open; });
  }

  function syncBulk() {
    const n = selected.size;
    root.querySelector('[data-bulk]').hidden = !n;
    root.querySelector('[data-tools]').hidden = Boolean(n);
    root.querySelector('[data-bulk-count]').textContent = n ? `${fmtNum(n)}대 선택됨` : '';
    const all = root.querySelector('[data-check-all]');
    if (!all) return;
    const checks = [...root.querySelectorAll('[data-check]')];
    all.checked = n > 0 && checks.every((c) => c.checked);
    all.indeterminate = n > 0 && !all.checked;
  }

  function drawTable() {
    const table = root.querySelector('[data-table]');
    if (!data || (table._drawn && table.matches(':active'))) return;   // 누르던 단추·체크 상자를 바꾸지 않게 — 15초 뒤에 다시
    table._drawn = true;
    const { thresholds, transport } = data;
    const shown = VIEWS.find((v) => v.key === view);
    const items = data.items.filter(shown.has);
    if (!items.length) {
      table.innerHTML = html`<div class="empty">${data.items.length ? shown.none
        : html`로그를 보낸 PC가 없습니다.${can('agents.deploy') ? html` <a href="#/agents/install">에이전트를 설치</a>하세요.` : ''}`}</div>`;
      syncBulk();
      return;
    }
    const admin = isAdmin();
    const usual = usualVersion(data.items);
    // 표를 다시 그려도 옆으로 민 자리와 초점은 그대로
    const scrolled = table.querySelector('.table-wrap')?.scrollLeft ?? 0;
    const focused = table.contains(document.activeElement) ? document.activeElement.dataset.key : undefined;
    const clockTag = (a) => (CLOCK_RANK[a.clock_level] === undefined ? '' : html` <span class="tag ${a.clock_level}" title="PC 시각과 서버 수신 시각의 차이 (최근 15~30분 최솟값)">${clockText(a.clock_offset_ms)}</span>`);
    const beatTag = (a) => (a.last_heartbeat_at && Date.parse(a.last_seen) - Date.parse(a.last_heartbeat_at) > HEARTBEAT_LAG
      ? html` <span class="tag warn" title="${fmtTime(a.last_heartbeat_at)}">하트비트 ${fmtRelative(a.last_heartbeat_at)}</span>` : '');
    // 왼쪽은 판단할 것(상태·마지막 수신·전송·오류), 오른쪽은 늘 같은 값 — 좁은 화면에서는 오른쪽부터 밀려난다
    table.innerHTML = html`<div class="table-wrap"><table class="table packed agents">
      <thead><tr>${admin ? html`<th class="pick"><input type="checkbox" data-check-all data-key="check-all" aria-label="전체 선택"></th>` : ''}<th>PC</th><th>상태</th><th>마지막 수신</th><th>전송</th>
        <th class="r">오류</th><th class="r">경고</th><th class="r">이벤트</th><th>소스</th><th>보낸 곳 IP</th><th>설정 버전</th><th class="r pk-extra">누적</th><th class="pk-extra">최초 등록</th>
        ${admin ? html`<th><span class="sr-only">관리</span></th>` : ''}</tr></thead>
      <tbody>${items.map((a) => {
        const late = a.status !== 'online';
        const version = a.meta?.config_version;
        return html`<tr class="clickable ${late ? 'late' : ''}" data-host="${a.host}">
        ${admin ? html`<td class="pick" data-check-cell><input type="checkbox" data-check="${a.host}" data-key="check ${a.host}" aria-label="${a.host} 선택" ${selected.has(a.host) ? 'checked' : ''}></td>` : ''}
        <td class="nowrap pk-name"><button type="button" class="cell-link" data-open data-key="${a.host}" title="${a.host} 이벤트 검색">${a.host}</button></td>
        <td class="nowrap pk-status"><span class="pc-state ${a.status}">${STATUS[a.status] ?? a.status}</span></td>
        <td class="nowrap pc-seen" title="수신 ${fmtTime(a.last_seen)}, 하트비트 ${fmtTime(a.last_heartbeat_at)}">${fmtRelative(a.last_seen)}${clockTag(a)}${beatTag(a)}</td>
        <td class="nowrap pk-bare ${a.last_transport ? '' : 'pk-none'}">${transportLabel(a.last_transport, transport?.tls)}</td>
        <td class="r num">${a.errors ? html`<b>${fmtNum(a.errors)}</b>` : html`<span class="muted">0</span>`}</td>
        <td class="r num ${a.warnings ? 'ink-2' : 'muted'}">${fmtNum(a.warnings)}</td>
        <td class="r num ink-2">${fmtCompact(a.events)}</td>
        <td class="fill muted" title="${a.sources.map(sourceLabel).join(', ')}">${a.sources.map(sourceLabel).join(', ') || '–'}</td>
        <td class="nowrap mono muted">${a.last_ip || '–'}</td>
        <td class="nowrap mono ${version && version !== usual ? '' : 'muted'}" title="${version && version !== usual ? `다른 PC는 대부분 ${usual}입니다.` : ''}">${version ?? '–'}</td>
        <td class="r num muted pk-extra">${fmtCompact(a.events_total)}</td>
        <td class="nowrap mono muted pk-extra" title="${fmtTime(a.first_seen)}">${fmtTime(a.first_seen).slice(0, 10)}</td>
        ${admin ? html`<td class="r nowrap pk-del"><button type="button" class="btn sm icon danger" data-del="${a.host}" data-key="삭제 ${a.host}" title="PC 삭제" aria-label="${a.host} 삭제">${icon('trash')}</button></td>` : ''}
      </tr>`;
      })}</tbody></table></div>
      <p class="table-note">지연은 ${fmtDuration(thresholds.online_sec)}, 오프라인은 ${fmtDuration(thresholds.stale_sec)} 넘게 로그도 하트비트도 받지 못한 PC입니다.</p>`;
    table.querySelector('.table-wrap').scrollLeft = scrolled;
    if (focused !== undefined) [...table.querySelectorAll('[data-key]')].find((x) => x.dataset.key === focused)?.focus({ preventScroll: true });
    table.querySelectorAll('[data-host]').forEach((tr) => tr.addEventListener('click', (e) => {
      if (e.target.closest('[data-del], [data-check-cell]')) return;
      navigate('events', { since, host: tr.dataset.host });
    }));
    syncBulk();
    if (!admin) return;
    const pick = (c) => { if (c.checked) selected.add(c.dataset.check); else selected.delete(c.dataset.check); };
    const checks = [...table.querySelectorAll('[data-check]')];
    checks.forEach((c) => c.addEventListener('change', () => { pick(c); syncBulk(); }));
    table.querySelector('[data-check-all]').addEventListener('change', (e) => {
      checks.forEach((c) => { c.checked = e.target.checked; pick(c); });
      syncBulk();
    });
    table.querySelectorAll('[data-del]').forEach((btn) => btn.addEventListener('click', () => removeHosts([btn.dataset.del])));
  }

  // 삭제 확인 → 일괄 API 한 번. 아직 보내고 있는(온라인) PC 는 곧 다시 등록되니 미리 알린다
  async function removeHosts(hosts) {
    if (!hosts.length) return;
    const online = data.items.filter((a) => a.status === 'online' && hosts.includes(a.host));
    const lines = hosts.slice(0, 10).map((h) => `· ${h}`);
    if (hosts.length > 10) lines.push(`외 ${fmtNum(hosts.length - 10)}대`);
    const ok = await confirmModal({
      title: hosts.length > 1 ? `PC ${fmtNum(hosts.length)}대 삭제` : 'PC 삭제',
      message: [
        '다음 PC를 수집 목록에서 삭제하시겠습니까?', ...lines, '',
        '기존 로그는 남습니다. PC가 로그를 다시 보내면 자동 등록됩니다.',
        ...(online.length ? ['', `주의: ${fmtNum(online.length)}대는 온라인 상태라 30초 안에 다시 등록됩니다. 먼저 해당 PC에서 에이전트를 제거하세요.`,
          '· Windows: 설정 > 앱 > \'knuh 윈도우 모니터링\' > 제거 (여러 대: 설치 묶음의 uninstall.cmd /quiet)',
          '· Linux: sudo /etc/wlm-agent/uninstall.sh',
          // 0.9.1 이하 묶음은 설정 > 앱 항목·/etc/wlm-agent/uninstall.sh 를 만들지 않았다 — 서버를 올린 직후의 PC 는 다 이쪽
          '· 0.9.1 이하로 설치한 PC: 새 설치 묶음의 uninstall.cmd (Linux: sudo bash ./uninstall.sh)'] : []),
      ].join('\n'),
      danger: true,
      confirmText: '삭제',
    });
    if (!ok) return;
    try {
      const res = await api.send('POST', '/api/agents/delete', { hosts });
      res.deleted.forEach((h) => selected.delete(h));
      res.missing.forEach((h) => selected.delete(h));
      await load();
      toast(`${fmtNum(res.deleted.length)}대를 수집 목록에서 삭제했습니다.`
        + (res.missing.length ? ` 이미 없는 PC ${fmtNum(res.missing.length)}대` : ''), { type: 'success' });
    } catch (err) {
      toast(err.message, { type: 'error' });
    }
  }

  await load();
  timer = setInterval(() => { if (!document.hidden) load(); }, 15000);
  return () => clearInterval(timer);
}
