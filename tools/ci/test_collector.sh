#!/usr/bin/env bash
# CI(B-84): syslog 수신기를 compose 정의 그대로(이미지·읽기 전용·권한·메모리 상한) 띄워, 보낸 줄이 정확히 한 번씩 api 로 가는지 본다.
#   bash tools/ci/test_collector.sh
#   IDLE=75 CONNS=400 bash tools/ci/test_collector.sh       조용한 연결을 끊지 않는지까지 (수신기 판이나 net.* 를 바꿀 때)
#   PYTHON_IMAGE=<python 이 있는 이미지>                    받지 않고 가진 이미지로
#   COLLECTOR_IMAGE=fluent/fluent-bit:<판>                  다른 판과 비교
# --dry-run 은 모르는 net.* 키를 통과시키고 실제로는 뜨지 않으므로(ADR-075) 이 시험이 기동까지 본다. 필요: docker compose
set -euo pipefail

cd "$(dirname "$0")"
export PYTHON_IMAGE=${PYTHON_IMAGE:-python:3.13-slim}
PROJECT=${PROJECT:-wlm-ci-collector-$$}
FILES=(-f collector-test.yml)
OVERRIDE=
if [ -n "${COLLECTOR_IMAGE:-}" ]; then
  OVERRIDE=.collector-image-$$.yml
  printf 'services:\n  collector:\n    image: %s\n' "$COLLECTOR_IMAGE" > "$OVERRIDE"
  FILES+=(-f "$OVERRIDE")
fi
compose() { docker compose -p "$PROJECT" "${FILES[@]}" "$@"; }
done_() {
  rc=$?
  [ "$rc" = 0 ] || compose logs --no-color --tail 30 collector >&2 || true
  compose down -v -t 3 >/dev/null 2>&1 || true
  [ -z "$OVERRIDE" ] || rm -f "$OVERRIDE"
}
trap done_ EXIT
probe() { MSYS_NO_PATHCONV=1 compose exec -T api python /probe.py run "$@"; }

compose up -d --quiet-pull 2>&1 | tail -n 3
sleep 3
[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$(compose ps -aq collector)")" = "true 0" ] || { echo "FAIL: 수신기가 뜨지 않습니다" >&2; exit 1; }

echo "== 한 줄·여러 줄·빈 줄, TCP·UDP"
probe lines
echo "== 연결 ${CONNS:-150}개씩 열어 둔 채"
probe conns "${CONNS:-150}" "${IDLE:-1}"
echo "== 서버 장애 중에 받은 줄: 수신기가 다시 떠도 남는다"
probe down
compose restart -t 10 collector 2>&1 | tail -n 1
probe up
echo "syslog 수신기 시험 통과"
