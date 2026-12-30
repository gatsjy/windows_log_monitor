// 확인·안내·입력 창과 토스트 (브라우저 기본 alert·confirm·prompt 대신)
import { icon } from './icons.js';
import { SafeHTML, esc, html, isolate, lockScroll } from './util.js';

let toastContainer = null;

function ensureToastContainer() {
  if (!toastContainer || !toastContainer.isConnected) {
    toastContainer = document.createElement('div');
    toastContainer.className = 'toast-container';
    toastContainer.setAttribute('aria-live', 'polite');
    document.body.appendChild(toastContainer);
  }
  return toastContainer;
}

const TOAST_ICONS = { success: 'check', error: 'alert', warning: 'alert', info: 'info' };

/**
 * 토스트 메시지를 화면에 띄웁니다.
 * @param {string} message - 안내 문구. 글자로만 넣는다(로그에서 온 PC·규칙 이름이 HTML 로 실행되지 않게 — 검토에서 재현한 XSS).
 *   굵게 등 HTML 이 필요하면 html`` 로 만든 SafeHTML 을 넘긴다
 * @param {{type?: 'info'|'success'|'error'|'warning', duration?: number, action?: {label: string, onClick: () => void}}} options
 *   action: 토스트 안의 단추 하나 (예: [되돌리기]) — 누르면 실행하고 토스트를 닫는다
 */
export function toast(message, { type = 'info', duration = 3200, action = null } = {}) {
  const container = ensureToastContainer();
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.innerHTML = `
    <div class="toast-icon">${icon(TOAST_ICONS[type] ?? 'info')}</div>
    <div class="toast-msg">${message instanceof SafeHTML ? message : esc(String(message ?? ''))}</div>
    ${action ? html`<button type="button" class="btn sm toast-action">${action.label}</button>` : ''}
    <button type="button" class="toast-close" aria-label="닫기">${icon('close')}</button>
  `;

  const remove = () => {
    if (el.classList.contains('toast-out')) return;
    el.classList.add('toast-out');
    el.addEventListener('animationend', () => el.remove(), { once: true });
    setTimeout(() => el.remove(), 400);   // 움직임을 끈 PC 에서는 끝났다는 신호가 오지 않을 수 있다
  };

  el.querySelector('.toast-close').addEventListener('click', remove);
  el.querySelector('.toast-action')?.addEventListener('click', () => { action.onClick(); remove(); });

  container.appendChild(el);

  if (duration > 0) {
    setTimeout(remove, duration);
  }
  return el;
}

/** 가운데 창 하나. Esc·바깥 누르기 = cancel, Enter = confirm. 닫으면 초점을 연 곳으로 돌려준다 */
function modal({ title, message, field = '', confirmText, cancelText = '', danger = false, focus, result, cancelled }) {
  return new Promise((resolve) => {
    const unlock = lockScroll();
    const opener = document.activeElement;
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = html`
      <div class="modal-card" role="dialog" aria-modal="true" aria-label="${title}">
        <div class="modal-head">
          <div class="modal-title">${danger ? html`<span class="modal-danger-badge">${icon('alert')}</span>` : ''}${title}</div>
          <button type="button" class="modal-close" data-cancel aria-label="닫기">${icon('close')}</button>
        </div>
        <div class="modal-body"><p class="modal-text">${message}</p>${field}</div>
        <div class="modal-foot">
          ${cancelText ? html`<button type="button" class="btn" data-cancel>${cancelText}</button>` : ''}
          <button type="button" class="btn ${danger ? 'danger primary' : 'primary'}" data-confirm>${confirmText}</button>
        </div>
      </div>`.s;
    document.body.appendChild(overlay);
    const release = isolate(overlay);

    let done = false;
    const close = (value) => {
      if (done) return;
      done = true;
      unlock();
      release();
      document.removeEventListener('keydown', onKeyDown, true);
      overlay.classList.add('closing');
      overlay.addEventListener('animationend', () => overlay.remove(), { once: true });
      setTimeout(() => overlay.remove(), 400);   // 움직임을 끈 PC 에서는 끝났다는 신호가 오지 않을 수 있다
      if (opener?.isConnected) opener.focus({ preventScroll: true });
      resolve(value);
    };
    const confirm = () => close(result(overlay));
    const cancel = () => close(cancelled);

    // 뒤에 열린 패널보다 먼저 받는다 — Esc 한 번에 패널까지 닫혀 적던 것이 사라졌다
    const onKeyDown = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cancel(); }
      // 단추 위의 Enter 는 그 단추의 것 — '취소'에 초점을 둔 삭제 확인에서 Enter 가 삭제로 처리됐다
      else if (e.key === 'Enter' && !e.isComposing && !e.target.closest?.('button') && !(danger && !overlay.contains(e.target))) { e.preventDefault(); confirm(); }
    };
    overlay.querySelectorAll('[data-cancel]').forEach((b) => b.addEventListener('click', cancel));
    overlay.querySelector('[data-confirm]').addEventListener('click', confirm);
    let downOnOverlay = false;   // 글을 끌어 고르다 바깥에서 놓은 것은 누른 것이 아니다
    overlay.addEventListener('mousedown', (e) => { downOnOverlay = e.target === overlay; });
    overlay.addEventListener('click', (e) => { if (downOnOverlay && e.target === overlay) cancel(); });
    document.addEventListener('keydown', onKeyDown, true);

    const first = overlay.querySelector(focus);
    first.focus();
    first.select?.();
  });
}

/**
 * 확인 창 (confirm 대신). 위험한 일(danger)은 '취소'에 초점을 두고 시작한다
 * @param {string|{title?: string, message: string, confirmText?: string, cancelText?: string, danger?: boolean}} opt
 * @returns {Promise<boolean>}
 */
export function confirmModal(opt) {
  const { title = '확인', message, confirmText = '확인', cancelText = '취소', danger = false } = typeof opt === 'string' ? { message: opt } : opt;
  return modal({ title, message, confirmText, cancelText, danger, focus: danger ? '.modal-foot [data-cancel]' : '[data-confirm]', result: () => true, cancelled: false });
}

/**
 * 안내 창 (alert 대신)
 * @param {string|{title?: string, message: string, confirmText?: string}} opt
 * @returns {Promise<void>}
 */
export function alertModal(opt) {
  const { title = '알림', message, confirmText = '확인' } = typeof opt === 'string' ? { message: opt } : opt;
  return modal({ title, message, confirmText, focus: '[data-confirm]', result: () => undefined, cancelled: undefined });
}

/**
 * 입력 창 (prompt 대신)
 * @param {string|{title?: string, message: string, defaultValue?: string, placeholder?: string, confirmText?: string, cancelText?: string}} opt
 * @returns {Promise<string|null>}
 */
export function promptModal(opt) {
  const { title = '입력', message, defaultValue = '', placeholder = '', confirmText = '확인', cancelText = '취소' } = typeof opt === 'string' ? { message: opt } : opt;
  return modal({ title, message, confirmText, cancelText, focus: '[data-input]', result: (el) => el.querySelector('[data-input]').value, cancelled: null,
    field: html`<input type="text" class="input" data-input value="${defaultValue}" placeholder="${placeholder}" aria-label="${title}">` });
}
