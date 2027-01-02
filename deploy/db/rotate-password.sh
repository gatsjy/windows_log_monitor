#!/usr/bin/env bash
# DB 계정(앱, 백업)의 비밀번호를 새 무작위 값으로 바꾼다 — 주요정보통신기반시설 DBMS 항목 D-01, D-03(사용기간), D-05(재사용 안 함)
#
#   설치 폴더에서:  sudo ./deploy/db/rotate-password.sh
#
# 화면이 1분쯤 열리지 않는다. 그동안의 로그는 에이전트와 syslog 수신기가 모아 두었다가 보낸다.
# install.sh --upgrade 도 비밀번호를 바꾸므로, 1년 안에 업그레이드한 서버에서는 따로 할 일이 없다. 사용기간(.env 의 WLM_DB_PASSWORD_DAYS,
# 기본 365일)이 가까워지면 운영 준비도와 점검 보고서가 알린다. 이미 지나 앱이 DB 에 들어가지 못할 때도 이것으로 고친다.
# 비밀번호를 SQL(ALTER ROLE … PASSWORD)로 직접 바꾸지 않는다 — .env 와 어긋나고, 비밀번호가 화면·DB 로그에 남는다.
set -euo pipefail

TARGET=$(cd "$(dirname "$0")/../.." && pwd)
compose() { (cd "$TARGET" && docker compose -f docker-compose.yml "$@"); }
die() { printf '\n[중단] %s\n' "$*" >&2; exit 1; }
# shellcheck source=lib.sh
. "$TARGET/deploy/db/lib.sh"

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
  *) echo "알 수 없는 옵션: $1 (--help 참고)" >&2; exit 2 ;;
esac
{ [ -f "$TARGET/.env" ] && [ -n "$(env_get WLM_API_IMAGE)" ]; } || die "설치 폴더(install.sh 의 --target, 예: /opt/log-monitor)에서 실행하세요: $TARGET"
[ -w "$TARGET/.env" ] || die ".env 를 고칠 수 없습니다. root 로 실행하세요 (sudo)"
docker info >/dev/null 2>&1 || die "Docker 데몬에 접속할 수 없습니다 (sudo 로 실행했는지, systemctl status docker 확인)"

STOPPED=0
on_exit() {   # 실패하거나 끊겨도(Ctrl+C·ssh 끊김) .env 와 DB 의 비밀번호를 맞추고 api·backup 을 다시 띄운다
  [ "$STOPPED$PW_PENDING" != 00 ] || return 0
  trap '' HUP INT TERM
  db_passwords_settle
  [ "$STOPPED" = 1 ] || return 0
  if compose up -d --no-build --pull never api backup >/dev/null 2>&1; then echo "  api·backup 을 다시 띄웠습니다" >&2 || true
  else echo "  api·backup 이 멈춰 있습니다. 고친 뒤: cd $TARGET && sudo docker compose -f docker-compose.yml up -d" >&2 || true; fi
}
trap on_exit EXIT
trap 'exit 130' INT

echo "==> DB 비밀번호 바꾸기 ($TARGET)"
STOPPED=1
compose stop api backup || die "api·backup 을 멈추지 못했습니다"
db_passwords_new || die "무작위 비밀번호를 만들지 못했습니다 (openssl 또는 /dev/urandom 확인)"
db_up || die "DB 가 준비되지 않았습니다 (위 로그)"
db_harden || die "비밀번호를 바꾸지 못했습니다 (위 이유)"
PW_PENDING=0
compose up -d --no-build --pull never api backup || die "api·backup 을 띄우지 못했습니다 (위 오류)"
STOPPED=0
printf '  상태 확인 '
for _ in $(seq 1 90); do
  if compose exec -T api python -m app.healthcheck >/dev/null 2>&1; then OK=1; break; fi
  printf '.'; sleep 2
done
echo
[ "${OK:-0}" = 1 ] || die "비밀번호는 바꿨지만 화면이 열리지 않습니다: (cd $TARGET && docker compose -f docker-compose.yml logs api)"
echo "==> 완료. 새 비밀번호는 $TARGET/.env 에 있습니다. 따로 보관하는 .env 사본이 있으면 바꿔 두세요"
