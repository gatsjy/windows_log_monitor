// 테마를 화면을 그리기 전에 정한다(깜빡임 방지). 처음에는 밝은 화면, 어두운 화면은 헤더에서 고른 사람만. 모듈이 아니라 바로 실행되는
// 스크립트여야 한다 — index.html 안에 인라인으로 두지 않는 것은 CSP(script-src 'self')가 인라인 스크립트를 막기 때문이다.
let theme = 'light';
try { theme = JSON.parse(localStorage.getItem('wlm.theme')) ?? theme; } catch { /* 저장소를 막은 브라우저 */ }
if (theme !== 'dark') document.documentElement.dataset.theme = 'light';
