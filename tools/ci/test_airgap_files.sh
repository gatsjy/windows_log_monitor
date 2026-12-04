#!/usr/bin/env bash
# 서버 설치가 묶음에서 옮긴 파일을 다루는 함수(deploy/airgap/files.sh) 시험 — 실제 Docker 불필요.
#   bash tools/ci/test_airgap_files.sh        권한만
#   sudo bash tools/ci/test_airgap_files.sh   소유자(root)까지 — CI 는 이것
# 실제 설치(일반 계정이 umask 027 로 푼 묶음에서 api 가 코드를 읽는지)는 Rocky Linux 9 systemd 컨테이너 리허설(docs/AIRGAP.md §13).
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
mode_is() { [ "$(stat -c %a "$1")" = "$2" ] || fail "$1: mode $(stat -c %a "$1"), want $2"; }
owner_is() { [ "$(stat -c %u:%g "$1")" = "$2" ] || fail "$1: owner $(stat -c %u:%g "$1"), want $2"; }
ROOT=0; [ "$(id -u)" = 0 ] && ROOT=1

# shellcheck source=../../deploy/airgap/files.sh
. "$REPO/deploy/airgap/files.sh"

echo "== same_content (cmp 가 있을 때·없을 때)"
printf 'a\nb\n' > "$WORK/x"; printf 'a\nb\n' > "$WORK/y"; printf 'a\nc\n' > "$WORK/z"
same_content "$WORK/x" "$WORK/y" || fail "same files must match"
! same_content "$WORK/x" "$WORK/z" || fail "different files must differ"
# cmp(diffutils)가 없는 서버 (Rocky 최소 이미지) — 없으면 고치지 않은 설정까지 모두 *.new 가 됐다
mkdir "$WORK/nocmp"
ln -s "$(command -v sha256sum)" "$WORK/nocmp/sha256sum"
rc=0
# shellcheck disable=SC2123   # PATH 를 일부러 좁힌다
( PATH="$WORK/nocmp"; hash -r
  if command -v cmp >/dev/null 2>&1; then exit 3; fi
  same_content "$WORK/x" "$WORK/y" || exit 1
  if same_content "$WORK/x" "$WORK/z"; then exit 2; fi ) || rc=$?
[ "$rc" = 0 ] || fail "same_content without cmp (rc=$rc: 1 same→differ, 2 differ→same, 3 cmp still visible)"

echo "== normalize_program_files (root: $ROOT)"
# 묶음 — make-bundle.sh 가 만든 모양을 줄여서
B="$WORK/bundle"
mkdir -p "$B/server/app" "$B/web/js" "$B/deploy/backup" "$B/config" "$B/images" "$B/agent-installers" "$B/linked"
printf 'print(1)\n' > "$B/server/app/main.py"
printf 'x\n' > "$B/web/js/app.js"
printf '#!/bin/sh\n' > "$B/deploy/backup/backup.sh"
printf 'k: v\n' > "$B/config/alerts.yaml"
printf 'services: {}\n' > "$B/docker-compose.yml"
printf 'X=change-me\n' > "$B/.env.example"
: > "$B/images/images.tar.gz"; : > "$B/SHA256SUMS"; : > "$B/agent-installers/fluent-bit.zip"

# 설치 폴더 — 일반 계정이 umask 077 로 푼 묶음을 그대로 옮긴 것처럼(install.sh 5단계의 tar 는 권한·소유자를 옮긴다)
T="$WORK/target"
mkdir -p "$T"
cp -r "$B/." "$T/"
rm -rf "$T/linked"
find "$T" -type d -exec chmod 700 {} +
find "$T" -type f -exec chmod 600 {} +
chmod 700 "$T/deploy/backup/backup.sh"
chmod 666 "$T/web/js/app.js"                       # 누구나 쓸 수 있던 것도 소유자만 쓰게
# 설치 폴더에만 있거나 따로 다루는 것 — 건드리면 안 된다
printf 'S=1\n' > "$T/.env"; chmod 600 "$T/.env"
printf 'S=1\n' > "$T/.env.bak"; chmod 600 "$T/.env.bak"   # 운영자가 둔 사본 (묶음에 없는 이름)
for d in archive backups replica tls tls-ca; do mkdir -p "$T/$d"; chmod 700 "$T/$d"; done
mkdir -p "$WORK/outside"; chmod 700 "$WORK/outside"
ln -s "$WORK/outside" "$T/linked"                  # 묶음에 있는 이름이 설치 폴더에서는 심볼릭 링크 — 따라가지 않는다
if [ "$ROOT" = 1 ]; then chown -R 1234:1234 "$T"; chown 1234:1234 "$WORK/outside"; fi

normalize_program_files "$B" "$T" || fail "normalize_program_files failed"

mode_is "$T/server" 755; mode_is "$T/server/app" 755; mode_is "$T/server/app/main.py" 644
mode_is "$T/web/js/app.js" 644
mode_is "$T/deploy/backup/backup.sh" 755           # 실행 비트는 남기고 모두에게
mode_is "$T/docker-compose.yml" 644; mode_is "$T/.env.example" 644
mode_is "$T/agent-installers/fluent-bit.zip" 644
mode_is "$T/.env" 600; mode_is "$T/.env.bak" 600
mode_is "$T/config" 700; mode_is "$T/config/alerts.yaml" 600
for d in archive backups replica tls tls-ca images; do mode_is "$T/$d" 700; done
mode_is "$T/SHA256SUMS" 600
mode_is "$WORK/outside" 700
if [ "$ROOT" = 1 ]; then
  owner_is "$T/server/app/main.py" 0:0; owner_is "$T/server/app" 0:0; owner_is "$T/docker-compose.yml" 0:0
  owner_is "$T/deploy/backup/backup.sh" 0:0
  owner_is "$T/.env" 1234:1234; owner_is "$T/.env.bak" 1234:1234; owner_is "$T/config/alerts.yaml" 1234:1234
  owner_is "$T/archive" 1234:1234; owner_is "$WORK/outside" 1234:1234
fi

# 묶음 폴더가 곧 설치 폴더 (tar 복사를 건너뛰는 경우) — 비밀·데이터는 그대로
I="$WORK/inplace"
mkdir -p "$I"
cp -r "$B/." "$I/"
printf 'S=1\n' > "$I/.env"
find "$I" -type d -exec chmod 700 {} +
find "$I" -type f -exec chmod 600 {} +
normalize_program_files "$I" "$I" || fail "normalize in place failed"
mode_is "$I/server/app/main.py" 644; mode_is "$I/.env" 600; mode_is "$I/config/alerts.yaml" 600; mode_is "$I/images/images.tar.gz" 600

echo "설치 파일 다루기 시험 통과"
