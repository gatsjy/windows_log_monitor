// 감사·운영 화면이 함께 쓰는 조각: 해시 표시와 복사, 서명·승인 단계, 고칠 수 없는 기록, 규정 번호.
// 점검 보고서·접속기록 점검·권한 검토·보관·보안 연결이 같은 모양으로 보이게 여기 한 곳에서 그린다.
import { icon } from './icons.js';
import { confirmModal, fmtTime, html, ruleTag, stepper, toast, ts } from './util.js';

/** 해시·지문: 앞부분만 보이고 전체는 title 과 복사 단추로 (bindCopy 를 함께 부른다) */
export const hash = (value, shown = 16, label = 'SHA-256') => (value ? html`<span class="hash"><code title="${label} ${value}">${value.length > shown ? `${value.slice(0, shown)}…` : value}</code><button
  type="button" class="btn ghost sm icon" data-copy="${value}" aria-label="${label} 복사" title="복사">${icon('copy')}</button></span>` : html`<span class="muted">–</span>`);

/** root 안의 [data-copy] 단추. http 로 연 화면은 브라우저가 클립보드를 막는다 — 그때는 전체 값을 펼쳐 골라 둔다 */
export function bindCopy(root) {
  root.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-copy]');
    if (!btn || !root.contains(btn)) return;
    try {
      await navigator.clipboard.writeText(btn.dataset.copy);
      btn.innerHTML = icon('check');
      setTimeout(() => { btn.innerHTML = icon('copy'); }, 1400);
    } catch {
      const code = btn.closest('.hash')?.querySelector('code');
      if (!code) return;
      code.textContent = btn.dataset.copy;
      getSelection().selectAllChildren(code);
      toast('브라우저가 복사를 허용하지 않았습니다. 선택된 값을 직접 복사하세요.', { type: 'warning' });
    }
  });
}

/** 근거 글 '제8조②, ISMS 2.9.4' → 글과 항목 배지 */
export const references = (text) => String(text ?? '').split(/,\s*/).filter(Boolean)
  .map((part) => (/^ISMS\s+\S+$/.test(part) ? ruleTag(part) : html`<span class="ref">${part}</span>`));

/** 고칠 수 없다는 사실 한 줄 */
export const lockNote = (text) => html`<p class="lock-note">${icon('lock')}<span>${text}</span></p>`;

const signedNote = (e) => html`<span class="mono">${e.author} · ${fmtTime(e.at, { seconds: false })}</span>`;

/** 결재 단계: 입력 → 서명 → 승인. r = 권한 검토·접속기록 점검의 상태(서버가 기록을 차례로 읽어 정한 것) */
export function approvalSteps(r, first, progress) {
  const now = r.status === 'open' ? (r.missing.length ? 0 : 1) : 2;
  return stepper([
    { label: first, note: progress },
    { label: '점검자 서명', note: r.signed ? signedNote(r.signed) : '대기' },
    { label: '승인', note: r.approved ? signedNote(r.approved) : '대기' },
  ], now, r.status === 'approved' ? 'good' : '');
}

/** 결재 입력: 진행 중이면 서명, 승인 대기면 승인·반려(서명한 본인은 못 한다 — 서버도 막는다), 승인됐으면 없음 */
export function approvalForm(r, { mine, missing, selfNote, max }) {
  if (r.status === 'open') {
    return html`<div class="sign-form">
      <input class="input" data-sign-note data-field="sign/note" maxlength="${max}" placeholder="점검 의견 (선택)" aria-label="점검 의견">
      <button type="button" class="btn primary" data-sign ${r.missing.length ? 'disabled' : ''}>점검 완료 서명</button></div>
      ${r.missing.length ? html`<p class="form-note">${missing}</p>` : ''}`;
  }
  if (r.status !== 'signed') return '';
  return mine ? html`<p class="form-note">${selfNote}</p>` : html`<div class="sign-form">
    <input class="input" data-approve-note data-field="approve/note" maxlength="${max}" placeholder="의견 (반려는 필수)" aria-label="승인·반려 의견">
    <button type="button" class="btn primary" data-approve>승인</button><button type="button" class="btn" data-reject>반려</button></div>`;
}

/** 기록 원장 (새것부터). what(e) = 무엇을 어떻게 했는지 (없으면 '') */
export const records = (entries, labels, what) => (!entries.length ? html`<p class="form-note">기록이 없습니다.</p>` : html`<ol class="timeline">${entries.slice().reverse().map((e) => html`<li>${ts(e.at)}
  <span class="tl-act ${e.kind}">${labels[e.kind] ?? e.kind}</span><span class="mono">${e.author}</span>${what(e)}
  ${e.note ? html`<div class="tl-text">${e.note}</div>` : ''}</li>`)}</ol>`);

/** 한 줄을 저장한 뒤 패널 본문만 다시 그린다: 다른 줄에 적다 만 값·스크롤 자리는 두고, 초점은 방금 누른 [저장] 으로.
 *  입력 칸에는 data-field="<줄 열쇠>/<칸>" 을 단다. saved = 방금 저장한 줄의 열쇠(서버의 값으로 바뀐다) */
export function redraw(body, content, saved = null) {
  const drafts = [...body.querySelectorAll('[data-field][data-dirty]')].filter((el) => saved === null || !el.dataset.field.startsWith(`${saved}/`)).map((el) => [el.dataset.field, el.value]);
  const { scrollTop } = body;
  body.innerHTML = content;
  const fields = new Map([...body.querySelectorAll('[data-field]')].map((el) => [el.dataset.field, el]));
  for (const [field, value] of drafts) {
    const el = fields.get(field);
    if (el) { el.value = value; el.dataset.dirty = '1'; }
  }
  body.scrollTop = scrollTop;
  if (saved !== null) [...body.querySelectorAll('[data-save]')].find((b) => b.dataset.save === String(saved))?.focus({ preventScroll: true });
}

/** 결재·저장 단추 하나를 실행한다. 끝나기 전에 또 누르면 무시 — 추가만 되는 기록이라 두 번 누르면 두 줄이 남는다 */
export async function runOnce(body, fn) {
  if (body.getAttribute('aria-busy') === 'true') return;
  body.setAttribute('aria-busy', 'true');
  try { await fn(); } catch (err) { toast(err.message, { type: 'error' }); } finally { body.removeAttribute('aria-busy'); }
}

/** 서명·승인 전에: 줄에 적고 저장하지 않은 글이 있으면 버려도 되는지 묻는다 */
export async function confirmDrafts(body, what) {
  const left = [...body.querySelectorAll('[data-field][data-dirty]')].filter((el) => !/^(sign|approve)\//.test(el.dataset.field));
  const rows = new Set(left.map((el) => el.dataset.field.split('/')[0])).size;
  if (!rows) return true;
  const ok = await confirmModal({ title: '저장하지 않은 입력', message: `저장하지 않은 항목이 ${rows}개 있습니다.\n${what}하면 입력한 내용이 사라집니다. 계속하시겠습니까?`, confirmText: what, danger: true });
  if (!ok) left[0].focus();
  return ok;
}

/** 고친 칸을 표시해 둔다 (redraw 가 본다) */
export const trackDrafts = (body) => body.addEventListener('input', (e) => { if (e.target.dataset.field) e.target.dataset.dirty = '1'; });

/** 이름 여러 개를 태그로. PC 이름은 보낸 쪽이 정하는 글이라 아주 길 수 있다 — 넘치면 줄이고 전체는 title 로 */
export const tags = (list, cls = '') => html`<span class="tags">${list.map((x) => html`<span class="tag ${cls}" title="${x}">${x}</span>`)}</span>`;
