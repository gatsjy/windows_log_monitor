// 테마를 화면을 그리기 전에 정한다(깜빡임 방지). 기본은 다크, 밝은 화면은 계정 메뉴에서 고른 사람만. 모듈이 아니라 바로 실행되는
// 스크립트여야 한다 — index.html 안에 인라인으로 두지 않는 것은 CSP(script-src 'self')가 인라인 스크립트를 막기 때문이다.
try { if (JSON.parse(localStorage.getItem('wlm.theme')) === 'light') document.documentElement.dataset.theme = 'light'; } catch { /* 저장소를 막은 브라우저 */ }
