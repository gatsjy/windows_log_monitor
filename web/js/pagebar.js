// 상단 헤더와 화면을 잇는 곳: 화면 제목·건수(setPage), 실시간 연결 상태와 일시정지(setLive), 수집 상태(setIngest).
// 화면은 헤더의 모양을 모른 채 값만 준다. 화면을 옮기면 main.js 가 resetPage() 로 되돌리므로 화면은 지우지 않아도 된다.
import { icon } from './icons.js';

const $ = (id) => document.getElementById(id);
let ingest = { kind: 'off', label: '연결 중' };
let live = null;

const put = (el, text) => { if (el.textContent !== text) el.textContent = text; };

/** @param {{group?: string, title?: string, count?: string}} page 준 것만 바꾼다. count = 제목 옆의 작은 수('1,204건') */
export function setPage({ group, title, count }) {
  if (group !== undefined) put($('crumb-group'), group);
  if (title !== undefined) { put($('crumb-title'), title); $('crumb-title').title = title; document.title = title ? `${title} | Log Monitor` : 'Log Monitor'; }
  if (count !== undefined) { put($('crumb-count'), count ?? ''); readCount(count); }
}

/** 헤더의 글은 화면 읽기에서 뺐다(본문의 숨은 h1 과 겹친다) — 건수는 그 h1 에 함께 적는다 */
function readCount(count) {
  const h1 = document.querySelector('#view h1');
  if (!h1) return;
  const n = h1.querySelector('.h1-count') ?? h1.appendChild(Object.assign(document.createElement('span'), { className: 'h1-count' }));
  put(n, count ? ` ${count}` : '');
}

// 끊김과 복구만 화면 읽기에 알린다 — 건수까지 읽으면 몇 초마다 말한다
let said = '';
function say(kind) {
  if (kind === 'bad' && said !== 'bad') { said = 'bad'; $('live-status').textContent = '실시간 연결이 끊겼습니다.'; }
  else if (kind === 'on' && said === 'bad') { said = ''; $('live-status').textContent = '실시간 연결이 복구되었습니다.'; }
  else if (!kind) said = '';
}

// 단추를 갈아 끼우지 않고 속성만 바꾼다 — 몇 초마다 다시 그리면 누르던 단추가 사라진다
function paint() {
  const now = live ?? ingest;
  say(live?.kind);
  const box = $('topbar-live');
  box.classList.toggle('plain', !now.toggle);
  box.title = now.hint ?? '';
  box.querySelector('.pulse').className = `pulse ${now.kind}`;
  put(box.querySelector('.tb-state'), now.label);
  put(box.querySelector('.tb-rate'), now.rate ?? '');
  const btn = $('live-toggle');
  btn.hidden = !now.toggle;
  if (!now.toggle) return;
  const paused = Boolean(now.paused);
  if (btn.dataset.paused !== String(paused)) {
    btn.dataset.paused = String(paused);
    btn.querySelector('.ico').outerHTML = icon(paused ? 'play' : 'pause');
  }
  put(btn.querySelector('.lbl'), now.action ?? (paused ? '재개' : '일시정지'));
  btn.setAttribute('aria-label', `실시간 ${btn.querySelector('.lbl').textContent}`);   // 보이는 글('재개 (대기 5건)')을 그대로 담는다
  btn.disabled = Boolean(now.disabled);
}

/**
 * 화면이 쥔 실시간 연결의 상태. null 이면 수집 상태로 돌아간다.
 * @param {{kind: 'on'|''|'off'|'bad', label: string, rate?: string, hint?: string, paused?: boolean, disabled?: boolean, action?: string, toggle?: () => void}|null} next
 *   kind: on = 받는 중(초록 펄스), '' = 연결됨, off = 멈춤, bad = 끊김
 */
export function setLive(next) { live = next; paint(); }

/** 수집 상태 (main.js 가 15초마다) */
export function setIngest(next) { ingest = next; if (!live) paint(); }

export function resetPage() {
  live = null;
  setPage({ group: '', title: '', count: '' });
  paint();
}

export function initPagebar() {
  $('live-toggle').addEventListener('click', () => live?.toggle?.());
  paint();
}
