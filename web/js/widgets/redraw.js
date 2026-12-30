// 실시간 위젯의 다시 그리기: 1초마다 통째로 그리면 누르던 줄이 바뀌어 클릭이 사라지고, 키보드로 고르던 자리도 처음으로 돌아간다.
/**
 * 누르고 있는 동안은 그리지 않고(값은 위젯이 이미 셌으므로 다음 갱신에서 맞는다), 그린 뒤에는 초점을 같은 줄로 돌린다.
 * 줄의 단추에 data-key 를 달아 둔다.
 * @param {HTMLElement} body
 * @param {() => void} draw
 */
export function redraw(body, draw) {
  if (body._drawn && body.matches(':active')) return;
  const at = body.contains(document.activeElement) ? document.activeElement.dataset.key : undefined;
  draw();
  body._drawn = true;
  if (at !== undefined) [...body.querySelectorAll('[data-key]')].find((el) => el.dataset.key === at)?.focus({ preventScroll: true });
}
