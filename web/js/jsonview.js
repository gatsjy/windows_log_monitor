// 원본 JSON 을 접고 펴는 나무로 보기. 값을 누르면 onPick(path, value, 단추) — 상세 패널은 여기서 검색 메뉴를 연다.
// onAct 를 주면 줄마다 + (포함)·− (제외) 단추가 붙는다: 마우스를 올리거나 키보드 초점이 오면 보인다.
import { icon } from './icons.js';
import { html, visible } from './util.js';

const FOLD_ITEMS = 12;   // 이보다 긴 배열은 접어 둔다 (윈도의 StringInserts 는 EventData 와 같은 값을 이름 없이 되풀이한다)

const isBranch = (v) => typeof v === 'object' && v !== null && Object.keys(v).length > 0;

function leaf(value, path, opt) {
  if (typeof value === 'object' && value !== null) return html`<span class="j-punct">${Array.isArray(value) ? '[]' : '{}'}</span>`;
  const text = typeof value === 'string' ? visible(JSON.stringify(value)) : String(value);
  const cls = value === null ? 'j-null' : typeof value === 'string' ? 'j-str' : typeof value === 'number' ? 'j-num' : 'j-bool';
  // 누를 곳이 없는 보기(예: 웹훅 미리보기)에서는 단추로 만들지 않는다
  if (!opt.pick) return html`<span class="j-val ${cls}">${text}</span>`;
  const raw = typeof value === 'string' ? value : JSON.stringify(value);
  const at = path.join('.');
  return html`<button type="button" class="j-val ${cls}" data-path="${at}" data-value="${raw}" title="이 값으로 검색">${text}</button>${
    opt.act ? html`<span class="j-act">${opt.canAct('narrow', at, raw) ? html`<button type="button" class="btn ghost icon" data-j-act="narrow" aria-label="${at} 포함" title="포함">${icon('plus')}</button>` : ''}${
      opt.canAct('exclude', at, raw) ? html`<button type="button" class="btn ghost icon" data-j-act="exclude" aria-label="${at} 제외" title="제외">${icon('minus')}</button>` : ''}</span>` : ''}`;
}

function branch(value, path, opt) {
  return html`${Object.entries(value).map(([k, v]) => {
    const at = [...path, k];
    if (!isBranch(v)) return html`<div class="j-line"><span class="j-key">${visible(k)}</span><span class="j-punct">: </span>${leaf(v, at, opt)}</div>`;
    const n = Object.keys(v).length;
    return html`<details class="j-node" ${Array.isArray(v) && n > FOLD_ITEMS ? '' : 'open'}><summary class="j-line">${icon('chevron')}<span class="j-key">${visible(k)}</span><span class="j-punct">${
      Array.isArray(v) ? `[${n}]` : `{${n}}`}</span></summary><div class="j-nest">${branch(v, at, opt)}</div></details>`;
  })}`;
}

/**
 * @param {HTMLElement} el
 * @param {any} value
 * @param {(path: string, value: string, anchor: HTMLElement) => void} [onPick]
 * @param {{onAct?: (kind: 'narrow'|'exclude', path: string, value: string) => void, canAct?: (kind: string, path: string, value: string) => boolean}} [opt]
 */
export function jsonView(el, value, onPick, { onAct = null, canAct = () => true } = {}) {
  const opt = { pick: Boolean(onPick), act: Boolean(onAct), canAct };
  el.classList.add('json');
  el.innerHTML = html`${isBranch(value) ? branch(value, [], opt) : html`<div class="j-line">${leaf(value, [], opt)}</div>`}`;
  if (!onPick) return;
  el.addEventListener('click', (ev) => {
    const act = ev.target.closest('[data-j-act]');
    const val = act ? act.closest('.j-line').querySelector('.j-val') : ev.target.closest('.j-val');
    if (!val?.dataset.path) return;
    if (act) onAct(act.dataset.jAct, val.dataset.path, val.dataset.value); else onPick(val.dataset.path, val.dataset.value, val);
  });
}
