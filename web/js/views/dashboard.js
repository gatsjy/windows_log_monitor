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
import { icon } from '../icons.js';
import { levelIcon } from '../levels.js';
import { matchesQuery } from '../livefilter.js';
import { setLive, setPage } from '../pagebar.js';
import { WIDGETS } from '../widgets/index.js';
import { rateMeter } from '../eventtable.js';
import { TIME_RANGES, errorBox, html, navigate, replaceParams, store } from '../util.js';

const FLUSH_MS = 1000; // 실시간 이벤트를 모아서 화면에 반영하는 주기
const RATE_MS = 5000;  // 헤더의 분당 속도를 다시 세는 주기 — 로그가 끊기면 0 으로 내려가게

function iconFor(cfg) {
  // 범위의 시작 수준: '경고 이상'은 경고, '심각+오류'는 오류. 가장 센 것을 고르면 모두 심각으로 보인다
  const level = cfg.icon_level ?? Math.max(...String(cfg.query?.level || '').split(',').filter(Boolean).map(Number));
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
  let rateTimer = null;
  let link = 'connecting';   // 실시간 연결: connecting | ok | error
  let vars = {};          // 대시보드 변수 값 (B-07 2단계) — 주소 var-<name> 또는 default
  let varErrors = [];
  const rate = rateMeter();
  const arrivals = []; // [수신 시각 ms, 건수] — 분당 속도

  async function load() {
    const [list, dashboard] = await Promise.all([api.get('/api/dashboards'), api.getWithEtag(`/api/dashboards/${name}`)]);
    if (gone()) return;
    doc = dashboard.data;
    since ||= doc.time_range || '24h';
    vars = varValues(doc.variables, { ...params, ...Object.fromEntries(Object.entries(vars).map(([k, v]) => [`var-${k}`, v])) });
    render(list.items);
  }

  // 다른 화면으로 갔는지. 첫 불러오기가 끝나기 전에 떠나면 정리 함수(disposed)보다 그릇이 먼저 떨어진다 (main.js route)
  const gone = () => disposed || !root.isConnected;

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
    /** 카드 머리의 오른쪽(범례·단위·증감·바로 가기)에 그린다. 제목 없는 카드는 머리가 없어 null */
    side: (body, content) => {
      const el = body.parentElement.querySelector('[data-side]');
      if (el) el.innerHTML = html`${content}`;
      return el;
    },
    /** 위젯이 실시간으로 맞출 수 없는 변화(새 구간, 새 PC 등)를 만나면 그 위젯만 다시 조회 */
    resync: (body) => renderOne(Number(body.dataset.w)),
    ratePerMin: () => {
      const cutoff = Date.now() - 60_000;
      return arrivals.filter(([t]) => t >= cutoff).reduce((a, [, n]) => a + n, 0);
    },
  };

  // ------------------------------------------------------------ 실시간
  /** 헤더에 연결 상태와 일시정지 단추를 보인다 (pagebar.js) */
  function showLive(state = link) {
    link = state;
    if (gone()) return;   // 늦게 온 연결 신호가 다음 화면의 헤더를 바꾸지 않게
    const base = { paused: !liveOn, toggle: toggleLive };
    if (!liveOn) setLive({ ...base, kind: 'off', label: '실시간 꺼짐', hint: '새 로그가 위젯에 바로 반영되지 않습니다.' });
    else if (state === 'error') setLive({ ...base, kind: 'bad', label: '재연결 중' });
    else if (state === 'connecting') setLive({ ...base, kind: 'off', label: '연결 중' });
    else setLive({ ...base, kind: 'on', label: '실시간', rate: rate.text(), hint: '새 로그를 위젯에 바로 반영합니다.' });
  }

  function toggleLive() {
    liveOn = !liveOn;
    store.set('wlm.dashboard.live', liveOn);
    connectLive();
    if (liveOn) renderWidgets(); // 꺼져 있던 동안의 변화를 맞춘다
  }

  function connectLive() {
    source?.close();
    source = null;
    showLive('connecting');
    if (!liveOn) return;
    source = new EventSource('/api/live');
    rate.start();
    source.onopen = () => showLive('ok');
    source.onerror = () => showLive('error');
    source.addEventListener('events', (e) => {
      const batch = JSON.parse(e.data);
      arrivals.push([Date.now(), batch.length]);
      rate.add(batch.length);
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
    showLive('ok');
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
    setPage({ title: doc.title || name });
    root.innerHTML = html`
      <div class="page-head dash-bar">
        <div class="toolbar">
          <h1 class="page-title">${doc.title || name}</h1>
          <select class="select" data-dash aria-label="대시보드">
            ${dashboards.map((d) => html`<option value="${d.name}" ${d.name === name ? 'selected' : ''}>${d.title}</option>`)}
          </select>
          ${(doc.variables || []).map((v) => html`<label class="dash-var"><span>${v.label || v.name}</span>
            <input class="input" data-var="${v.name}" list="var-list-${v.name}" value="${vars[v.name] || ''}" placeholder="전체"
              aria-label="${v.label || v.name}"><datalist id="var-list-${v.name}"></datalist></label>`)}
          <span data-var-error class="tag-bad small" role="status"></span>
          ${doc.description ? html`<p class="page-sub" title="${doc.description}">${doc.description}</p>` : ''}
        </div>
        <div class="toolbar">
          <select class="select" data-since aria-label="기간">
            ${TIME_RANGES.map(([v, label]) => html`<option value="${v}" ${v === since ? 'selected' : ''}>${label}</option>`)}
          </select>
          <button type="button" class="btn" data-refresh title="${refresh ? `${refresh}초마다 자동으로 새로고침합니다.` : ''}">${icon('reset')}새로고침</button>
          ${can('dashboards.edit') ? html`<button type="button" class="btn" data-edit>${icon('settings')}편집</button>` : ''}
        </div>
      </div>
      <div class="grid">${(doc.widgets || []).map((w, i) => html`
        <section class="card ${w.type === 'stat' ? 'stat-card' : ''}" style="grid-column: span ${Math.min(12, Math.max(1, Number(w.w) || 12))}">
          ${w.title ? html`<div class="card-head"><h2 class="card-title" title="${w.title}">${iconFor(w)}<span>${w.title}</span></h2><div class="card-side" data-side></div></div>` : ''}
          <div class="card-body ${WIDGETS[w.type]?.flush ? 'flush' : ''}" data-w="${i}"><div class="skeleton ${w.type === 'stat' ? 'short' : ''}"></div></div>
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
    root.querySelector('[data-refresh]').addEventListener('click', (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;   // 눌린 것이 보이게 잠깐
      renderWidgets();
      setTimeout(() => { btn.disabled = false; }, 450);
    });
    root.querySelector('[data-edit]')?.addEventListener('click', openEditor);

    renderWidgets();
    connectLive();
    clearInterval(rateTimer);
    rateTimer = setInterval(() => { if (link === 'ok') showLive(); }, RATE_MS);
    clearInterval(timer);
    if (refresh > 0) timer = setInterval(() => { if (!document.hidden) renderWidgets(); }, refresh * 1000);
  }

  async function renderOne(i) {
    if (gone()) return;
    const cfg = doc.widgets?.[i];
    const body = root.querySelector(`[data-w="${i}"]`);
    if (!cfg || !body) return;
    // 불러오는 중에 변수·기간을 바꾸면 끝난 뒤 한 번 더 — 그대로 두면 앞의 PC 결과가 새 PC 이름 아래 남았다(검토에서 재현)
    if (body._syncing) { body._again = true; return; }
    const widget = WIDGETS[cfg.type];
    if (!widget) {
      body.innerHTML = errorBox(new Error(`알 수 없는 위젯 종류입니다: ${cfg.type}`));
      return;
    }
    body._syncing = true;
    try {
      await widget.render(body, cfg, ctx);
    } catch (err) {
      body._live = null;
      ctx.side(body, '');
      body.innerHTML = errorBox(err);
    } finally {
      body._syncing = false;
      if (body._again && !gone()) {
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
    if (el) el.textContent = varErrors.join(' ');
  }

  // 폼·JSON 편집 패널 (B-07 3단계) — 저장하면 지금 파일로 다시 그린다
  const openEditor = () => openDashboardEditor({ name, onSaved: () => { if (!disposed) load(); } });

  root.innerHTML = '<div class="skeleton"></div>';
  try {
    await load();
  } catch (err) {
    root.innerHTML = errorBox(err);
  }
  return () => {
    disposed = true;
    clearInterval(timer);
    clearInterval(rateTimer);
    clearTimeout(flushTimer);
    source?.close();
  };
}
