// 지금 열려 있는 검색(이벤트 검색·실시간 화면)과 그 바깥(왼쪽 사이드바·상세 패널)을 잇는 곳.
// 화면은 { query(): 지금 확정된 문장, apply(text): 문장을 바꿔 바로 검색, broken(): 입력 칸에 고치던 틀린 문장이 있나 } 를 걸고, 문장이 바뀌면 searchChanged() 를 부른다.
// 사이드바는 화면 코드를 모른 채 문장만 읽고 고친다 — 조건의 정본은 늘 검색 문장 하나 (B-01).
import { navigate } from './util.js';

let ctx = null;
const listeners = new Set();

export const searchContext = () => ctx;

export function setSearchContext(next) {
  ctx = next;
  searchChanged();
}

export function searchChanged() {
  listeners.forEach((fn) => fn(ctx));
}

export function onSearchChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

// 저장한 검색이 바뀌었다 (저장·이름 바꾸기·삭제) — 어느 화면에서 바꿨든 사이드바의 목록이 따라간다
const savedListeners = new Set();
export function onSavedChange(fn) { savedListeners.add(fn); }
export function savedChanged() { savedListeners.forEach((fn) => fn()); }

/** 검색 화면이 열려 있으면 그 문장을, 아니면 이벤트 검색을 새로 열어 문장을 고친다 */
export function editSearch(edit) {
  if (ctx) ctx.apply(edit(ctx.query()));
  else navigate('events', { query: edit('') });
}
