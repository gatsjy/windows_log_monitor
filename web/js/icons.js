// 화면의 아이콘 전부 — 여기 든 인라인 SVG 다. 폐쇄망에서 쓰므로 아이콘 글꼴·외부 주소를 쓰지 않는다(ADR-079).
// 규격은 하나: 24칸 격자, 선 1.5px·둥근 끝, 색은 currentColor(기본 --icon #64748B, app.css .ico).
// 크기는 둘뿐: 메뉴·표·글 안 16px(기본), 도구 줄 18px. 다른 크기를 CSS 로 덮지 않는다 — icons.test.mjs 가 막는다.
// index.html 의 메뉴 아이콘은 첫 그림이 깜빡이지 않게 글로 적혀 있다: 여기를 고치면 거기도 같게(같은 시험이 견준다).
import { html } from './util.js';

const box = (x, y, w, h, r) => `M${x + r} ${y}h${w - 2 * r}a${r} ${r} 0 0 1 ${r} ${r}v${h - 2 * r}a${r} ${r} 0 0 1-${r} ${r}h-${w - 2 * r}a${r} ${r} 0 0 1-${r}-${r}v-${h - 2 * r}a${r} ${r} 0 0 1 ${r}-${r}z`;
const ring = (x, y, r) => `M${x} ${y - r}a${r} ${r} 0 1 0 0 ${2 * r} ${r} ${r} 0 0 0 0-${2 * r}z`;
const SHIELD = 'M12 3l8 3v6c0 4.5-3.4 8.1-8 9-4.6-.9-8-4.5-8-9V6z';
const TRIANGLE = 'M10.3 4.4L2.7 17.7a2 2 0 0 0 1.7 3h15.2a2 2 0 0 0 1.7-3L13.7 4.4a2 2 0 0 0-3.4 0z';

export const PATHS = {
  // 메뉴
  search: `${ring(11, 11, 7)}M20.5 20.5l-4.5-4.5`,
  activity: 'M3 12h4l3-8 4 16 3-8h4',
  dashboard: box(3, 3, 7, 9, 1.5) + box(14, 3, 7, 5, 1.5) + box(14, 12, 7, 9, 1.5) + box(3, 16, 7, 5, 1.5),
  alert: `${TRIANGLE}M12 9.5v4M12 17v.1`,
  bell: 'M6 9a6 6 0 0 1 12 0c0 5.4 1.4 7.2 2.5 8h-17C4.6 16.2 6 14.4 6 9zM10 20.4a2.2 2.2 0 0 0 4 0',
  monitor: `${box(3, 4, 18, 12, 2)}M8 20h8M12 16v4`,
  fields: 'M4 6h16M4 12h10M4 18h6',
  users: `${ring(9, 8, 3.5)}M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6 6 0 0 1 3.5 6`,
  settings: `M4 7h9M17 7h3M4 17h3M11 17h9${ring(15, 7, 2)}${ring(9, 17, 2)}`,
  menu: 'M4 7h16M4 12h16M4 17h16',
  rules: 'M8.5 7L3.5 12l5 5M15.5 7l5 5-5 5M13.7 4.5l-3.4 15',
  report: 'M7 3h7.5L19 7.5V19.5a1.5 1.5 0 0 1-1.5 1.5h-10.5a1.5 1.5 0 0 1-1.5-1.5v-15a1.5 1.5 0 0 1 1.5-1.5zM14.5 3v4.5H19M9 12h7M9 16h5',
  archive: `${box(3, 4, 18, 4.5, 1)}M5 8.5v10a1.5 1.5 0 0 0 1.5 1.5h11a1.5 1.5 0 0 0 1.5-1.5v-10M10 12.5h4`,
  checklist: 'M4 6.5l1.5 1.5L8.5 5M4 16.5l1.5 1.5 3-3M12 7h8M12 17h8',
  gauge: 'M4.9 18.5a9 9 0 1 1 14.2 0M12 13.5l4-4.5M12 13.5v.1',
  // Windows 로그 채널
  app: `${box(3, 4, 18, 16, 2)}M3 9h18M6.5 6.5v.1M9.5 6.5v.1`,
  cpu: `${box(6, 6, 12, 12, 2)}${box(10, 10, 4, 4, 0.5)}M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3`,
  shield: SHIELD,
  package: 'M12 3l8 4.5v9L12 21l-8-4.5v-9zM4.3 7.7L12 12l7.7-4.3M12 12v8.8',
  inbox: 'M4 13v5a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-5M4 13h4.5l1.5 2.5h4l1.5-2.5H20M12 3.5V10M9 7.5l3 3 3-3',
  // 수준·감사
  critical: 'M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3zM12 8v4.5M12 16v.1',
  error: `${ring(12, 12, 9)}M9 9l6 6M15 9l-6 6`,
  info: `${ring(12, 12, 9)}M12 16v-4.5M12 8.2v.1`,
  verbose: `${ring(12, 12, 9)}M8.5 12h7`,
  shieldCheck: `${SHIELD}M8.5 12l2.5 2.5 4.5-5`,
  shieldX: `${SHIELD}M9.6 9.6l4.8 4.8M14.4 9.6l-4.8 4.8`,
  // 도구
  server: `${box(3, 4, 18, 7, 2)}${box(3, 13, 18, 7, 2)}M7 7.5v.1M7 16.5v.1M11 7.5h6M11 16.5h6`,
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
  key: `${ring(8, 15, 4.5)}M11.2 11.8L20 3M16 7l3 3`,
  phone: `${box(7, 2.5, 10, 19, 2)}M11 18h2`,
  theme: `${ring(12, 12, 9)}M12 3v18M12 8h7.5M12 12.5h9M12 17h7`,
  logout: 'M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4M15 8l4 4-4 4M19 12H9.5',
  book: 'M5 5.5A2.5 2.5 0 0 1 7.5 3H19v18H7.5A2.5 2.5 0 0 1 5 18.5zM5 18.5A2.5 2.5 0 0 1 7.5 16H19',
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
  send: 'M7 17L17 7M9 7h8v8',
  bellOff: 'M7.3 5.3A6 6 0 0 1 18 9c0 3 .4 4.9 1 6.2M16 17H3.5C4.6 16.2 6 14.4 6 9M10 20.4a2.2 2.2 0 0 0 4 0M4 4l16 16',
  lock: `${box(5, 10.5, 14, 10, 2)}M8 10.5V8a4 4 0 0 1 8 0v2.5M12 14.5v2`,
  unlock: `${box(5, 10.5, 14, 10, 2)}M8 10.5V8a4 4 0 0 1 7.7-1.5M12 14.5v2`,
  grip: 'M9 6v.1M15 6v.1M9 12v.1M15 12v.1M9 18v.1M15 18v.1',
};

/** 이름 → SVG. size 는 16(기본) 또는 18(도구 줄). 뜻은 옆의 글자나 단추의 aria-label 이 전한다 — 아이콘은 화면 읽기에서 뺀다 */
export const icon = (name, size = 16, cls = '') => html`<svg class="ico${cls ? ` ${cls}` : ''}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${PATHS[name] ?? PATHS.help}"/></svg>`;
