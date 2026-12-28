// 모던 다이얼로그 & 토스트 알림 컴포넌트
// 브라우저 기본 alert(), confirm() 대신 부드럽고 일관된 UI 제공
import { icon } from './icons.js';
import { SafeHTML, esc, html, lockScroll } from './util.js';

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

/**
 * 모던 확인창 (confirm 대체)
 * @param {string|{title?: string, message: string, confirmText?: string, cancelText?: string, danger?: boolean}} opt
 * @returns {Promise<boolean>}
 */
export function confirmModal(opt) {
  const options = typeof opt === 'string' ? { message: opt } : opt;
  const {
    title = '확인',
    message,
    confirmText = '확인',
    cancelText = '취소',
    danger = false,
  } = options;

  return new Promise((resolve) => {
    const unlock = lockScroll();

    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = html`
      <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="modal-title">
        <div class="modal-head">
          <div class="modal-title" id="modal-title">${danger ? html`<span class="modal-danger-badge">${icon('alert')}</span>` : ''}${title}</div>
          <button type="button" class="modal-close" data-cancel aria-label="닫기">${icon('close')}</button>
        </div>
        <div class="modal-body">
          <p class="modal-text">${message}</p>
        </div>
        <div class="modal-foot">
          <button type="button" class="btn" data-cancel>${cancelText}</button>
          <button type="button" class="btn ${danger ? 'danger primary' : 'primary'}" data-confirm>${confirmText}</button>
        </div>
      </div>
    `.s;

    const close = (result) => {
      unlock();
      document.removeEventListener('keydown', onKeyDown);
      overlay.classList.add('closing');
      overlay.addEventListener('animationend', () => overlay.remove(), { once: true });
      resolve(result);
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape') close(false);
      else if (e.key === 'Enter') close(true);
    };

    overlay.querySelectorAll('[data-cancel]').forEach((b) => b.addEventListener('click', () => close(false)));
    overlay.querySelector('[data-confirm]').addEventListener('click', () => close(true));

    let isMouseDownOnOverlay = false;
    overlay.addEventListener('mousedown', (e) => {
      isMouseDownOnOverlay = e.target === overlay;
    });
    overlay.addEventListener('click', (e) => {
      if (isMouseDownOnOverlay && e.target === overlay) close(false);
    });

    document.addEventListener('keydown', onKeyDown);
    document.body.appendChild(overlay);

    const btnToFocus = danger ? overlay.querySelector('[data-cancel]') : overlay.querySelector('[data-confirm]');
    setTimeout(() => btnToFocus?.focus(), 50);
  });
}

/**
 * 모던 알림창 (alert 대체)
 * @param {string|{title?: string, message: string, confirmText?: string}} opt
 * @returns {Promise<void>}
 */
export function alertModal(opt) {
  const options = typeof opt === 'string' ? { message: opt } : opt;
  const { title = '알림', message, confirmText = '확인' } = options;

  return new Promise((resolve) => {
    const unlock = lockScroll();

    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = html`
      <div class="modal-card" role="dialog" aria-modal="true">
        <div class="modal-head">
          <div class="modal-title">${title}</div>
          <button type="button" class="modal-close" data-confirm aria-label="닫기">${icon('close')}</button>
        </div>
        <div class="modal-body">
          <p class="modal-text">${message}</p>
        </div>
        <div class="modal-foot">
          <button type="button" class="btn primary" data-confirm>${confirmText}</button>
        </div>
      </div>
    `.s;

    const close = () => {
      unlock();
      document.removeEventListener('keydown', onKeyDown);
      overlay.classList.add('closing');
      overlay.addEventListener('animationend', () => overlay.remove(), { once: true });
      resolve();
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape' || e.key === 'Enter') close();
    };

    overlay.querySelectorAll('[data-confirm]').forEach((b) => b.addEventListener('click', close));

    let isMouseDownOnOverlay = false;
    overlay.addEventListener('mousedown', (e) => {
      isMouseDownOnOverlay = e.target === overlay;
    });
    overlay.addEventListener('click', (e) => {
      if (isMouseDownOnOverlay && e.target === overlay) close();
    });

    document.addEventListener('keydown', onKeyDown);
    document.body.appendChild(overlay);
    setTimeout(() => overlay.querySelector('[data-confirm]')?.focus(), 50);
  });
}

/**
 * 모던 입력창 (prompt 대체)
 * @param {string|{title?: string, message: string, defaultValue?: string, placeholder?: string, confirmText?: string, cancelText?: string}} opt
 * @returns {Promise<string|null>}
 */
export function promptModal(opt) {
  const options = typeof opt === 'string' ? { message: opt } : opt;
  const {
    title = '입력',
    message,
    defaultValue = '',
    placeholder = '',
    confirmText = '확인',
    cancelText = '취소',
  } = options;

  return new Promise((resolve) => {
    const unlock = lockScroll();

    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = html`
      <div class="modal-card" role="dialog" aria-modal="true">
        <div class="modal-head">
          <div class="modal-title">${title}</div>
          <button type="button" class="modal-close" data-cancel aria-label="닫기">${icon('close')}</button>
        </div>
        <div class="modal-body">
          <p class="modal-text">${message}</p>
          <div style="margin-top: 14px;">
            <input type="text" class="input" data-input value="${defaultValue}" placeholder="${placeholder}" style="width: 100%; box-sizing: border-box;">
          </div>
        </div>
        <div class="modal-foot">
          <button type="button" class="btn" data-cancel>${cancelText}</button>
          <button type="button" class="btn primary" data-confirm>${confirmText}</button>
        </div>
      </div>
    `.s;

    const input = overlay.querySelector('[data-input]');

    const close = (result) => {
      unlock();
      document.removeEventListener('keydown', onKeyDown);
      overlay.classList.add('closing');
      overlay.addEventListener('animationend', () => overlay.remove(), { once: true });
      resolve(result);
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape') close(null);
      else if (e.key === 'Enter') close(input.value);
    };

    overlay.querySelectorAll('[data-cancel]').forEach((b) => b.addEventListener('click', () => close(null)));
    overlay.querySelector('[data-confirm]').addEventListener('click', () => close(input.value));

    let isMouseDownOnOverlay = false;
    overlay.addEventListener('mousedown', (e) => {
      isMouseDownOnOverlay = e.target === overlay;
    });
    overlay.addEventListener('click', (e) => {
      if (isMouseDownOnOverlay && e.target === overlay) close(null);
    });

    document.addEventListener('keydown', onKeyDown);
    document.body.appendChild(overlay);
    setTimeout(() => {
      input.focus();
      input.select();
    }, 50);
  });
}

