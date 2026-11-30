// 대시보드 화면. config/dashboards/<이름>.json 을 읽어 위젯을 12칸 격자에 배치한다.
//
// 실시간 동작 방식:
//   1) 처음과 refresh_sec(기본 60초)마다 위젯별로 API 를 조회해 정확한 값으로 맞춘다 (전체 동기화).
//   2) 그 사이에는 /api/live (SSE) 로 들어오는 새 이벤트를 1초 단위로 모아서
//      각 위젯의 live(body, cfg, ctx, events) 로 넘긴다 → 숫자/막대/표가 제자리에서 갱신된다.
//   DB 를 몇 초마다 다시 조회하지 않으므로 화면을 여러 개 띄워도 부하가 거의 없다.
import * as api from '../api.js';
import { can } from '../auth.js';
import { applyVars, varValues } from '../dashvars.js';
import { openDashboardEditor } from '../dasheditor.js';
import { levelIcon } from '../levels.js';
import { matchesQuery } from '../livefilter.js';
import { WIDGETS } from '../widgets/index.js';
import { TIME_RANGES, errorBox, fmtNum, html, navigate, replaceParams, store } from '../util.js';

const FLUSH_MS = 1000; // 실시간 이벤트를 모아서 화면에 반영하는 주기

function iconFor(cfg) {
  const level = cfg.icon_level ?? Math.min(...String(cfg.query?.level || '').split(',').filter(Boolean).map(Number));
  return Number.isFinite(level) && level <= 3 ? levelIcon(level) : '';
}

export async function mount(root, params, sub) {
  const name = sub || 'overview';
  let doc;
  let disposed = false;   // 다른 화면으로 간 뒤 늦게 끝난 위젯 조회가 같은 #view 의 새 대시보드 카드에 그리지 않게
  let timer;
  let since = params.since;
  let source = null;
  let liveOn = store.get('wlm.dashboard.live', true);
  let pending = [];
  let flushTimer = null;
  let vars = {};          // 대시보드 변수 값 (B-07 2단계) — 주소 var-<name> 또는 default
  let varErrors = [];
  const arrivals = []; // [수신 시각 ms, 건수] — 분당 속도

  async function load() {
    const [list, dashboard] = await Promise.all([api.get('/api/dashboards'), api.getWithEtag(`/api/dashboards/${name}`)]);
    doc = dashboard.data;
    since ||= doc.time_range || '24h';
    vars = varValues(doc.variables, { ...params, ...Object.fromEntries(Object.entries(vars).map(([k, v]) => [`var-${k}`, v])) });
    render(list.items);
  }

  // 변수는 위젯 조회·실시간 매처·검색으로 넘기기 모두 같은 문장으로 (applyVars — 문장 편집이라 서버와 같은 뜻)
  const withVars = (q, opts) => applyVars(q, doc?.variables, vars, opts).query;
  // 검색 조건을 쓰는 위젯만 — PC 현황·알림·안내문·PC 수·초당 건수는 조건이 없다. 그런 위젯에 변수를 붙이면 실시간 갱신이 변수의 PC 로만
  // 걸러져 다른 카드가 멈췄다(검토에서 재현)
  const takesQuery = (cfg) => ['timeseries', 'top', 'events'].includes(cfg.type) || (cfg.type === 'stat' && (cfg.metric || 'count') === 'count');
  const urlParams = () => ({ since, ...Object.fromEntries(Object.entries(vars).filter(([, v]) => v).map(([k, v]) => [`var-${k}`, v])) });
  const ctx = {
    query: (cfg) => (takesQuery(cfg) ? withVars : (q) => q)({ since: cfg.since || since, ...(cfg.query || {}) }),
    // clicked = 카드·막대에서 누른 값 — 같은 키의 변수만 그 값에 자리를 내준다 (위젯 조건 q 에는 변수가 그대로 붙는다)
    drill: (q, clicked = {}) => navigate('events', withVars({ since, ...q, ...clicked }, { yieldKeys: Object.keys(clicked) })),
    /** 위젯이 실시간으로 맞출 수 없는 변화(새 구간, 새 PC 등)를 만나면 그 위젯만 다시 조회 */
    resync: (body) => renderOne(Number(body.dataset.w)),
    ratePerMin: () => {
      const cutoff = Date.now() - 60_000;
      return arrivals.filter(([t]) => t >= cutoff).reduce((a, [, n]) => a + n, 0);
    },
  };

  // ------------------------------------------------------------ 실시간
  function setLiveBadge(state) {
    const el = root.querySelector('[data-live]');
    if (!el) return;
    const text = !liveOn ? '실시간 꺼짐'
      : state === 'error' ? '재연결 중…'
        : state === 'connecting' ? '연결 중…'
          : `실시간 · ${fmtNum(ctx.ratePerMin())}건/분`;
    const dot = !liveOn || state === 'connecting' ? 'off' : state === 'error' ? 'bad' : '';
    el.innerHTML = html`<span class="pulse ${dot}"></span>${text}`;
    el.title = liveOn ? '클릭하면 실시간 갱신을 멈춥니다' : '클릭하면 실시간 갱신을 켭니다';
  }

  function connectLive() {
    source?.close();
    source = null;
    if (!liveOn) { setLiveBadge('off'); return; }
    setLiveBadge('connecting');
    source = new EventSource('/api/live');
    source.onopen = () => setLiveBadge('ok');
    source.onerror = () => setLiveBadge('error');
    source.addEventListener('events', (e) => {
      const batch = JSON.parse(e.data);
      arrivals.push([Date.now(), batch.length]);
      pending = pending.concat(batch);
      flushTimer ??= setTimeout(flush, FLUSH_MS);
    });
  }

  function flush() {
    flushTimer = null;
    const batch = pending;
    pending = [];
    const cutoff = Date.now() - 60_000;
    while (arrivals.length && arrivals[0][0] < cutoff) arrivals.shift();
    setLiveBadge('ok');
    if (document.hidden) return; // 안 보이는 동안은 건너뛰고, 다시 보일 때 동기화가 맞춘다
    (doc.widgets || []).forEach((cfg, i) => {
      const widget = WIDGETS[cfg.type];
      const body = root.querySelector(`[data-w="${i}"]`);
      if (!widget?.live || !body || body._syncing) return;
      const q = ctx.query(cfg);
      try {
        widget.live(body, cfg, ctx, batch.filter((ev) => matchesQuery(q, ev)));
      } catch (err) {
        console.warn('위젯 실시간 갱신 실패', cfg, err);
      }
    });
  }

  function render(dashboards) {
    const refresh = doc.refresh_sec ?? 60;
    root.innerHTML = html`
      <div class="page-head">
        <div>
          <h1 class="page-title">${doc.title || name}</h1>
          ${doc.description ? html`<p class="page-sub">${doc.description}</p>` : ''}
        </div>
        <div class="toolbar">
          <select class="select" data-dash aria-label="대시보드">
            ${dashboards.map((d) => html`<option value="${d.name}" ${d.name === name ? 'selected' : ''}>${d.title}</option>`)}
          </select>
          <select class="select" data-since aria-label="기간">
            ${TIME_RANGES.map(([v, label]) => html`<option value="${v}" ${v === since ? 'selected' : ''}>${label}</option>`)}
          </select>
          <button class="live-badge" data-live type="button"></button>
          <button class="btn" data-refresh title="${refresh ? `${refresh}초마다 전체 동기화 (그 사이는 실시간 갱신)` : ''}">
            <svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.6-6.4M21 4v5h-5"/></svg>새로고침</button>
          ${can('dashboards.edit') ? html`<button class="btn" data-edit><svg viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16z"/></svg>편집</button>` : ''}
        </div>
      </div>
      ${(doc.variables || []).length ? html`<div class="toolbar dash-vars" style="margin:-6px 0 14px;flex-wrap:wrap;gap:8px">
        ${doc.variables.map((v) => html`<label class="field-inline"><span class="muted">${v.label || v.name}</span>
          <input class="input" data-var="${v.name}" list="var-list-${v.name}" value="${vars[v.name] || ''}" placeholder="전체" style="width:170px"
            aria-label="${v.label || v.name}"><datalist id="var-list-${v.name}"></datalist></label>`)}
        <span data-var-error class="tag-bad" style="font-size:12.5px"></span></div>` : ''}
      <div class="grid">${(doc.widgets || []).map((w, i) => html`
        <section class="card" style="grid-column: span ${Math.min(12, Math.max(1, w.w || 12))}">
          ${w.title ? html`<div class="card-head"><h2 class="card-title">${iconFor(w)}${w.title}</h2></div>` : ''}
          <div class="card-body ${WIDGETS[w.type]?.flush ? 'flush' : ''}" data-w="${i}"><div class="skeleton" style="height:${w.type === 'stat' ? 70 : 140}px"></div></div>
        </section>`)}
      </div>`;

    root.querySelector('[data-dash]').addEventListener('change', (e) => navigate(`dashboard/${e.target.value}`));
    root.querySelector('[data-since]').addEventListener('change', (e) => {
      since = e.target.value;
      replaceParams(`dashboard/${name}`, urlParams());
      renderWidgets();
    });
    root.querySelectorAll('[data-var]').forEach((input) => {
      const v = doc.variables.find((x) => x.name === input.dataset.var);
      // 제안: 서버가 제안하는 키(PC·사용자·IP·채널·공급자·소스)는 지금 기간의 실제 값 (B-65 /api/suggest)
      if (['host', 'user', 'ip', 'channel', 'provider', 'source'].includes(v.key)) {
        input.addEventListener('focus', async () => {
          const list = root.querySelector(`#var-list-${CSS.escape(v.name)}`);
          if (list.dataset.loaded) return;
          list.dataset.loaded = '1';
          try {
            const res = await api.get('/api/suggest', { key: v.key, prefix: '', since, limit: 50 });
            list.innerHTML = html`${(res.items || []).map((x) => html`<option value="${x.value}"></option>`)}`;
          } catch { delete list.dataset.loaded; }
        });
      }
      input.addEventListener('change', () => {
        vars = { ...vars, [v.name]: input.value.trim() };
        replaceParams(`dashboard/${name}`, urlParams());
        showVarErrors();
        renderWidgets();
      });
    });
    showVarErrors();
    root.querySelector('[data-refresh]').addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const svg = btn.querySelector('svg');
      svg?.classList.add('spin');
      try {
        await renderWidgets();
      } finally {
        setTimeout(() => svg?.classList.remove('spin'), 450);
      }
    });
    root.querySelector('[data-edit]')?.addEventListener('click', openEditor);
    root.querySelector('[data-live]').addEventListener('click', () => {
      liveOn = !liveOn;
      store.set('wlm.dashboard.live', liveOn);
      connectLive();
      if (liveOn) renderWidgets(); // 꺼져 있던 동안의 변화를 맞춘다
    });

    renderWidgets();
    connectLive();
    clearInterval(timer);
    if (refresh > 0) timer = setInterval(() => { if (!document.hidden) renderWidgets(); }, refresh * 1000);
  }

  async function renderOne(i) {
    if (disposed) return;
    const cfg = doc.widgets?.[i];
    const body = root.querySelector(`[data-w="${i}"]`);
    if (!cfg || !body) return;
    // 불러오는 중에 변수·기간을 바꾸면 끝난 뒤 한 번 더 — 그대로 두면 앞의 PC 결과가 새 PC 이름 아래 남았다(검토에서 재현)
    if (body._syncing) { body._again = true; return; }
    const widget = WIDGETS[cfg.type];
    if (!widget) {
      body.innerHTML = errorBox(new Error(`알 수 없는 위젯 type: ${cfg.type}`));
      return;
    }
    body._syncing = true;
    try {
      await widget.render(body, cfg, ctx);
    } catch (err) {
      body._live = null;
      body.innerHTML = errorBox(err);
    } finally {
      body._syncing = false;
      if (body._again && !disposed) {
        body._again = false;
        renderOne(i);
      }
    }
  }

  function renderWidgets() {
    (doc.widgets || []).forEach((_, i) => renderOne(i));
  }

  function showVarErrors() {
    varErrors = applyVars({}, doc.variables, vars).errors;
    const el = root.querySelector('[data-var-error]');
    if (el) el.textContent = varErrors.join(' · ');
  }

  // 폼·JSON 편집 패널 (B-07 3단계) — 저장하면 지금 파일로 다시 그린다
  const openEditor = () => openDashboardEditor({ name, onSaved: () => { if (!disposed) load(); } });

  root.innerHTML = '<div class="skeleton" style="height:40px;margin-bottom:16px"></div><div class="skeleton" style="height:320px"></div>';
  try {
    await load();
  } catch (err) {
    root.innerHTML = errorBox(err);
  }
  return () => {
    disposed = true;
    clearInterval(timer);
    clearTimeout(flushTimer);
    source?.close();
  };
}
