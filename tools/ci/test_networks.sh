#!/usr/bin/env bash
# CI(B-84): 운영 compose 의 망 나누기 — syslog 수신기가 있는 망에서 DB 에 닿지 않고, DB 는 밖으로 나가지 못한다.
#   bash tools/ci/test_networks.sh
# 정의(누가 어느 망에 있나)를 보고, DB 를 실제로 띄워 두 망에서 붙어 본다. 자기 프로젝트 이름으로 띄우고 지운다(볼륨까지).
# 필요: docker compose, docker-compose.yml 에 적힌 postgres 이미지
set -euo pipefail

cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
PROJECT=${PROJECT:-wlm-ci-net-$$}
IMAGE=$(sed -n 's/^    image: \(postgres:[^ ]*\).*/\1/p' docker-compose.yml | head -n 1)
compose() { docker compose -p "$PROJECT" -f docker-compose.yml "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
trap 'compose down -v -t 3 >/dev/null 2>&1 || true' EXIT

echo "== 정의: 두 망에 다 있는 것은 api 뿐"
# 서비스마다 '이름:망,망' 한 줄 (compose 가 푼 YAML 에서 — jq 가 없는 PC 에서도 돈다)
nets=$(compose --profile syslog config | awk '
  /^[a-z]/ { top = $1 }
  top == "services:" && /^  [^ ]/ { svc = $1; sub(":", "", svc); in_nets = 0; list[svc] = list[svc] }
  top == "services:" && /^    [^ ]/ { in_nets = ($1 == "networks:") }
  top == "services:" && in_nets && /^      [^ ]/ { n = $1; sub(":.*", "", n); list[svc] = list[svc] (list[svc] == "" ? "" : ",") n }
  END { for (s in list) print s ":" list[s] }' | LC_ALL=C sort | tr '\n' ' ')
[ "$nets" = "api:db,default backup:db collector:default db:db " ] || fail "망 배치가 다릅니다: $nets"

echo "== 실제로: DB 를 띄워 두 망에서 붙어 본다"
compose up -d --quiet-pull db 2>&1 | tail -n 1
id=$(compose ps -q db)
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Status}}' "$id")" = running ] || { compose logs --tail 20 db >&2; fail "DB 가 멈췄습니다"; }
  compose exec -T db pg_isready -q -h 127.0.0.1 && break
  sleep 1
done
ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_db\").IPAddress}}" "$id")
[ -n "$ip" ] || fail "DB 의 주소를 읽지 못했습니다"
# default 망은 수신기·api 를 띄울 때 생긴다 — 여기서는 DB 만 띄우므로 compose 가 만들었을 이름으로 직접 만든다
docker network inspect "${PROJECT}_default" >/dev/null 2>&1 || docker network create --label "com.docker.compose.project=$PROJECT" --label com.docker.compose.network=default "${PROJECT}_default" >/dev/null
from() { docker run --rm --network "${PROJECT}_$1" --entrypoint pg_isready "$IMAGE" -t 3 -h "$2" >/dev/null 2>&1; }
from db db || fail "api·backup 의 망에서 DB 에 닿지 않습니다"
if from default db; then fail "수신기의 망에서 이름으로 DB 에 닿습니다"; fi
if from default "$ip"; then fail "수신기의 망에서 주소($ip)로 DB 에 닿습니다"; fi
if compose exec -T db ip route | grep -q '^default'; then fail "DB 컨테이너에 밖으로 나가는 길이 있습니다"; fi

echo "망 나누기 시험 통과"
