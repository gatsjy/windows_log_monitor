// 화면의 아이콘 전부 — 여기 든 인라인 SVG 다. 폐쇄망에서 쓰므로 아이콘 글꼴·외부 주소를 쓰지 않는다(ADR-079).
// 규격은 하나: 24칸 격자, 선 1.5px·둥근 끝, 색은 currentColor(기본 --icon, app.css .ico).
// 누르는 것에만 붙인다 — 메뉴·제목·로그 수준은 글자로 읽는다(ADR-085).
// 크기는 둘뿐: 표·글 안 16px(기본), 도구 줄 18px. 다른 크기를 CSS 로 덮지 않는다 — icons.test.mjs 가 막는다.
// index.html 의 헤더·사이드바 아이콘은 첫 그림이 깜빡이지 않게 글로 적혀 있다: 여기를 고치면 거기도 같게(같은 시험이 견준다).
import { html } from './util.js';

const box = (x, y, w, h, r) => `M${x + r} ${y}h${w - 2 * r}a${r} ${r} 0 0 1 ${r} ${r}v${h - 2 * r}a${r} ${r} 0 0 1-${r} ${r}h-${w - 2 * r}a${r} ${r} 0 0 1-${r}-${r}v-${h - 2 * r}a${r} ${r} 0 0 1 ${r}-${r}z`;
const ring = (x, y, r) => `M${x} ${y - r}a${r} ${r} 0 1 0 0 ${2 * r} ${r} ${r} 0 0 0 0-${2 * r}z`;
const TRIANGLE = 'M10.3 4.4L2.7 17.7a2 2 0 0 0 1.7 3h15.2a2 2 0 0 0 1.7-3L13.7 4.4a2 2 0 0 0-3.4 0z';

export const PATHS = {
  // 헤더·단추
  search: `${ring(11, 11, 7)}M20.5 20.5l-4.5-4.5`,
  activity: 'M3 12h4l3-8 4 16 3-8h4',
  dashboard: box(3, 3, 7, 9, 1.5) + box(14, 3, 7, 5, 1.5) + box(14, 12, 7, 9, 1.5) + box(3, 16, 7, 5, 1.5),
  alert: `${TRIANGLE}M12 9.5v4M12 17v.1`,
  bell: 'M6 9a6 6 0 0 1 12 0c0 5.4 1.4 7.2 2.5 8h-17C4.6 16.2 6 14.4 6 9zM10 20.4a2.2 2.2 0 0 0 4 0',
  settings: `M4 7h9M17 7h3M4 17h3M11 17h9${ring(15, 7, 2)}${ring(9, 17, 2)}`,
  menu: 'M4 7h16M4 12h16M4 17h16',
  // 도구
  pause: 'M9 5v14M15 5v14',
  play: 'M7 5.2v13.6a1 1 0 0 0 1.5.9l10.9-6.8a1 1 0 0 0 0-1.7L8.5 4.4a1 1 0 0 0-1.5.8z',
  download: 'M12 4v11M7.5 10.5L12 15l4.5-4.5M4 16.5V18a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1.5',
  columns: `${box(3, 4, 18, 16, 2)}M9 4v16M15 4v16`,
  chartAdd: 'M4 4v14a2 2 0 0 0 2 2h7M8.5 15v-4M12.5 15V7M16.5 11v-1M19 14v6M16 17h6',
  bookmark: 'M6 4.5A1.5 1.5 0 0 1 7.5 3h9A1.5 1.5 0 0 1 18 4.5V21l-6-4.3L6 21z',
  link: 'M10 13.5a4 4 0 0 0 5.8.4l3-3a4 4 0 0 0-5.7-5.7L11.6 6.7M14 10.5a4 4 0 0 0-5.8-.4l-3 3a4 4 0 0 0 5.7 5.7l1.5-1.5',
  reset: 'M4 12a8 8 0 1 0 2.5-5.8L4 8.5M4 4v4.5h4.5',
  back: 'M9 14L4 9l5-5M4 9h10.5a5.5 5.5 0 0 1 0 11H11',
  copy: `${box(8, 8, 12, 12, 2)}M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2`,
  trash: 'M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M6.5 7l.8 11.6A1.5 1.5 0 0 0 8.8 20h6.4a1.5 1.5 0 0 0 1.5-1.4L17.5 7M10 11v5M14 11v5',
  theme: `${ring(12, 12, 9)}M12 3v18M12 8h7.5M12 12.5h9M12 17h7`,
  // 글 안·표
  close: 'M6 6l12 12M18 6L6 18',
  check: 'M5 12.5l4.5 4.5L19 7.5',
  help: `${ring(12, 12, 9)}M9.7 9.5a2.4 2.4 0 1 1 3.4 2.2c-.7.4-1.1.8-1.1 1.7M12 16.4v.1`,
  plus: 'M12 6v12M6 12h12',
  minus: 'M6 12h12',
  clock: `${ring(12, 12, 9)}M12 7.5V12l3 2`,
  up: 'M12 19V5M6 11l6-6 6 6',
  down: 'M12 5v14M6 13l6 6 6-6',
  right: 'M5 12h14M13 6l6 6-6 6',
  chevron: 'M6 9.5l6 6 6-6',
  chevronUp: 'M6 14.5l6-6 6 6',
  grip: 'M9 6v.1M15 6v.1M9 12v.1M15 12v.1M9 18v.1M15 18v.1',
};

/** 이름 → SVG. size 는 16(기본) 또는 18(도구 줄). 뜻은 옆의 글자나 단추의 aria-label 이 전한다 — 아이콘은 화면 읽기에서 뺀다 */
export const icon = (name, size = 16, cls = '') => html`<svg class="ico${cls ? ` ${cls}` : ''}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${PATHS[name] ?? PATHS.help}"/></svg>`;
