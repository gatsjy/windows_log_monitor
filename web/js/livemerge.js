// 검색 화면의 실시간 이어 붙이기 — 받은 쪽(page)을 이미 보이는 목록에 합친다. import·DOM 없음 (node 로 시험: tests/js/livemerge.test.mjs)

/** 늦은 것이 먼저, 같은 시각이면 번호가 큰 것이 먼저 (서버 목록과 같은 순서) */
export const newerFirst = (a, b) => Date.parse(b.ts) - Date.parse(a.ts) || Number(b.id) - Number(a.id);

/**
 * @param {object[]} items 보이는 목록 (newerFirst 순서)
 * @param {string|null} cursor 그 아래를 잇는 자리 (null = 끝까지 받았다)
 * @param {{items: object[], next_cursor: string|null}} page 방금 받은 것 중 늦은 것부터 한 쪽
 * @returns {{items: object[], cursor: string|null, added: object[], cut: boolean}} cut = 아래쪽을 버렸으니 표를 통째로 다시 그릴 것
 */
export function mergePage(items, cursor, page) {
  const known = new Set(items.map((ev) => String(ev.id)));
  const fresh = page.items.filter((ev) => !known.has(String(ev.id)));
  const last = page.items.at(-1);
  // 쪽이 꽉 찼는데 맨 아래까지 처음 보는 로그면 그 밑에 못 받은 것이 있다. 이어 붙이면 구멍이 숨으므로 거기서 자르고 '더 보기'가 잇게 한다.
  // 맨 아래 한 건으로 본다 — 모두 새것인지로 보면 시계가 빠른 PC 의 로그 한 건이 늘 맨 위에 남아 구멍을 놓친다
  if (page.next_cursor && last && !known.has(String(last.id))) {
    const above = items.filter((ev) => newerFirst(ev, last) < 0);
    return { items: [...above, ...fresh].sort(newerFirst), cursor: page.next_cursor, added: fresh, cut: true };
  }
  // 아직 불러오지 않은 아래쪽에 들어갈 것은 '더 보기'에서 온다
  const oldest = items.at(-1);
  const added = cursor && oldest ? fresh.filter((ev) => newerFirst(ev, oldest) < 0) : fresh;
  return { items: added.length ? [...items, ...added].sort(newerFirst) : items, cursor, added, cut: false };
}
