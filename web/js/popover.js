// 단추 아래에 뜨는 작은 창 하나 (PC 고르기·기간 직접 지정·내보내기). 바깥을 누르거나 Esc 로 닫힌다.
// 화면 끝에 닿으면 안쪽으로 당기고, 아래 자리가 모자라면 위로 연다.
let current = null;

/** why: 'outside'(바깥을 누름) · 'same'(같은 단추를 다시) · 'escape' · 그 밖(코드가 닫음)은 없음 */
export function closePopover(why) {
  const close = current;
  current = null;
  close?.(why);
}

/**
 * @param {HTMLElement} anchor  누른 단추 (같은 단추를 다시 누르면 닫는다)
 * @param {import('./util.js').SafeHTML} content  html`` 결과
 * @param {{align?: 'start'|'end', label?: string, width?: number, onClose?: (why?: string) => void}} opt
 * @returns {HTMLElement|null} 창 요소 (닫았으면 null)
 */
export function openPopover(anchor, content, { align = 'start', label = '', width = 0, onClose = null } = {}) {
  const same = current?.anchor === anchor;
  closePopover(same ? 'same' : 'outside');
  if (same) return null;
  const el = document.createElement('div');
  el.className = 'pop';
  el.setAttribute('role', 'dialog');
  if (label) el.setAttribute('aria-label', label);
  if (width) el.style.width = `${width}px`;
  el.innerHTML = content;
  document.body.append(el);

  const place = () => {
    const a = anchor.getBoundingClientRect();
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    const left = align === 'end' ? a.right - w : a.left;
    const below = a.bottom + 6 + h <= window.innerHeight || a.top - 6 - h < 0;
    el.style.left = `${Math.max(8, Math.min(left, window.innerWidth - w - 8))}px`;
    el.style.top = `${below ? a.bottom + 6 : a.top - 6 - h}px`;
  };
  place();
  anchor.setAttribute('aria-expanded', 'true');

  const onDown = (e) => { if (!el.contains(e.target) && !anchor.contains(e.target)) closePopover('outside'); };
  // 상세 패널·메뉴보다 먼저 받아 Esc 한 번에 이 창만 닫는다
  const onKey = (e) => {
    if (e.key !== 'Escape') return;
    e.preventDefault();
    e.stopPropagation();
    anchor.focus();   // 닫으면서 단추를 다시 그릴 수 있다 — 초점을 먼저 옮겨 두면 새 단추가 이어받는다
    closePopover('escape');
  };
  document.addEventListener('pointerdown', onDown, true);
  document.addEventListener('keydown', onKey, true);
  const onMove = () => closePopover();
  window.addEventListener('resize', onMove);
  window.addEventListener('hashchange', onMove);
  // 단추가 든 상자(상세 패널)가 스크롤되면 닫는다 — 창만 제자리에 남아 다른 줄의 메뉴로 보였다. 페이지 스크롤은 휴대폰 자판이 뜰 때도 나므로 보지 않는다
  const onScroll = (e) => { if (e.target instanceof Element && e.target.contains(anchor)) closePopover(); };
  document.addEventListener('scroll', onScroll, true);
  current = (why) => {
    document.removeEventListener('pointerdown', onDown, true);
    document.removeEventListener('keydown', onKey, true);
    window.removeEventListener('resize', onMove);
    window.removeEventListener('hashchange', onMove);
    document.removeEventListener('scroll', onScroll, true);
    anchor.setAttribute('aria-expanded', 'false');
    el.remove();
    onClose?.(why);
  };
  current.anchor = anchor;
  return el;
}
