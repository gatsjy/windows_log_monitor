// 화면 위의 PC 줄: 전체 | PC 탭 … | PC 선택. 탭은 켜고 끄는 단추라 여러 대를 함께 고를 수 있다 (이벤트 검색·실시간 화면).
// 고른 것은 검색 문장(host:A,B)에서 읽고, 누르면 문장을 고친다. 탭에는 지금 기간·조건의 심각·오류 수를 붙여 PC 끼리 견준다.
import { icon } from './icons.js';
import { chooseHosts, hostList, hostScope, hostTrouble, loadHosts, onHosts, openHostPicker, pickedLabel } from './hostpicker.js';
import { onSearchChange } from './searchctx.js';
import { fmtCompact, fmtNum, html, wheelX } from './util.js';

const MAX_TABS = 8;
const byName = new Intl.Collator('ko', { numeric: true }).compare;

/** 보일 탭: 고른 PC·이미 보인 탭은 모두, 남는 자리(여덟까지)는 오류가 많은 PC 로 */
export function tabNames(now, shown, byErrors) {
  const keep = new Set([...now, ...shown]);
  return [...new Set([...keep, ...byErrors])].slice(0, Math.max(MAX_TABS, keep.size)).sort(byName);
}

/** @returns {{setCounts(map: Record<string, number>|null, complete?: boolean), destroy()}} */
export function serverBar(el) {
  let tabs = [];         // 보이는 탭의 이름. 한 번 보인 탭은 화면을 떠날 때까지 남긴다 — 끈 탭이 바로 사라지면 다시 켤 수 없다
  let counts = null;
  let complete = true;   // 아니면 목록에 없는 PC 는 0 이 아니라 모름
  let last = '';
  let lastStrip = '';

  function layout(now) {
    const errors = [...hostList()].sort((a, b) => (b.errors ?? 0) - (a.errors ?? 0) || byName(a.host, b.host)).map((h) => h.host);
    tabs = tabNames(now, tabs, errors);
  }

  const errorsOf = (h) => (counts && Object.hasOwn(counts, h) ? counts[h] : null) ?? (counts && complete ? 0 : null);
  function render() {
    if (el.querySelector('[aria-expanded="true"]')) return;   // 고르기 창이 열린 동안은 그 창의 기준 단추를 갈아 끼우지 않는다
    const { picked: now, excluded } = hostScope();
    const on = new Set(now ?? []);
    const cut = new Set(excluded);
    layout([...on, ...cut]);
    const total = hostList().length;
    const signature = JSON.stringify([tabs, [...on], excluded, now === null, total, tabs.map((h) => String(hostTrouble(h))), counts && tabs.map(errorsOf)]);
    if (signature === last) return;   // 같은 내용이면 그대로 — 누르려던 탭을 갈아 끼우지 않게
    last = signature;
    const scrolled = el.querySelector('.srv-tabs')?.scrollLeft ?? 0;   // 오른쪽 탭을 누를 때마다 줄이 처음으로 돌아가지 않게
    const focused = el.contains(document.activeElement) ? document.activeElement.dataset : null;
    el.innerHTML = html`<div class="srv-tabs" role="group" aria-label="조회할 PC">
        <button type="button" class="srv-tab" data-all aria-pressed="${!on.size && !cut.size && now !== null}">전체<span class="num muted">${cut.size ? `제외 ${cut.size}` : total ? `${fmtNum(total)}대` : ''}</span></button>
        ${tabs.map((h) => { const n = errorsOf(h); return html`<button type="button" class="srv-tab" data-host="${h}" aria-pressed="${on.has(h)}"
          title="${h}${n == null ? '' : `, 심각·오류 ${fmtNum(n)}건`}"><span class="srv-name">${h}</span>${hostTrouble(h)}${cut.has(h) ? html`<span class="muted">제외</span>` : n ? html`<span class="srv-err num">${fmtCompact(n)}</span>` : ''}</button>`; })}
      </div>
      <button type="button" class="btn ghost sm" data-pick title="PC 여러 대 선택" aria-haspopup="dialog" aria-expanded="false"><span class="srv-now">${pickedLabel(now, excluded)}</span><span class="lbl">PC 선택</span>${icon('chevron')}<span class="srv-more num" data-more hidden></span></button>`;
    const row = el.querySelector('.srv-tabs');
    row.scrollLeft = scrolled;
    row.addEventListener('scroll', more, { passive: true });
    wheelX(row);
    const strip = JSON.stringify([tabs, [...on]]);   // PC 목록이 늦게 와 탭이 늘 때도 고른 탭이 줄 밖으로 밀려난다
    if (lastStrip !== strip) { lastStrip = strip; reveal(); }
    more();
    if (focused) {
      const same = 'pick' in focused ? el.querySelector('[data-pick]') : 'all' in focused ? el.querySelector('[data-all]')
        : focused.host ? el.querySelector(`[data-host="${CSS.escape(focused.host)}"]`) : null;
      same?.focus({ preventScroll: true });
    }
  }

  /** 줄 밖으로 밀린 탭의 수를 고르기 단추에 적는다 — 막대가 없는 줄이라 더 있는 줄 모른다 */
  function more() {
    const row = el.querySelector('.srv-tabs');
    const box = row.getBoundingClientRect();
    if (!box.width) return;
    const out = [...row.querySelectorAll('[data-host]')].filter((b) => { const r = b.getBoundingClientRect(); return r.left < box.left - 2 || r.right > box.right + 2; }).length;
    const mark = el.querySelector('[data-more]');
    mark.hidden = !out;
    mark.textContent = `+${out}`;
    mark.title = `이 줄에 보이지 않는 PC ${out}대`;
  }

  /** 고른 탭이 하나도 안 보이면 첫 탭이 보이게 줄만 민다 (링크로 들어오거나 고르기 창에서 골랐을 때) */
  function reveal() {
    const row = el.querySelector('.srv-tabs');
    const picked = [...row.querySelectorAll('[data-host][aria-pressed="true"]')];
    const box = row.getBoundingClientRect();
    const seen = (b) => { const r = b.getBoundingClientRect(); return r.left >= box.left && r.right <= box.right; };
    if (picked.length && !picked.some(seen)) row.scrollLeft += picked[0].getBoundingClientRect().left - box.left;
  }

  el.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const { picked, excluded } = hostScope();
    const now = picked ?? [];
    if ('pick' in b.dataset) { openHostPicker(b, { align: 'end', onClosed: render }); return; }   // 창이 열린 동안 미룬 그리기
    if ('all' in b.dataset) {
      if (!now.length && !excluded.length && picked !== null) return;
      if (tabs.length > MAX_TABS) tabs = [];   // 많이 골랐던 탭은 여기서 비운다
      chooseHosts([]);
      return;
    }
    const h = b.dataset.host;
    if (h) chooseHosts(now.includes(h) ? now.filter((x) => x !== h) : [...now, h]);
  });
  const watch = new ResizeObserver(() => { if (el.querySelector('.srv-tabs')) more(); });
  watch.observe(el);
  const off = [onHosts(render), onSearchChange(render), () => watch.disconnect()];
  render();
  loadHosts().catch(() => {});
  return {
    /** PC → 심각·오류 수. null = 아직 모름 */
    setCounts(next, all = true) { counts = next; complete = all; render(); },
    destroy() { off.forEach((fn) => fn()); },
  };
}
