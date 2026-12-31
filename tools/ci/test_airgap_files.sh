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

echo "== same_content (줄 끝만 다르면 같음, cmp 가 없어도)"
printf 'a\nb\n' > "$WORK/x"; printf 'a\nb\n' > "$WORK/y"; printf 'a\nc\n' > "$WORK/z"
same_content "$WORK/x" "$WORK/y" || fail "same files must match"
! same_content "$WORK/x" "$WORK/z" || fail "different files must differ"
printf 'a\r\nb\r\n' > "$WORK/crlf"
same_content "$WORK/x" "$WORK/crlf" || fail "CRLF of a bundle made on Windows is not a difference"
# cmp(diffutils)가 없는 서버 (Rocky 최소 이미지) — 없으면 고치지 않은 설정까지 모두 *.new 가 됐다
mkdir "$WORK/nocmp"
ln -s "$(command -v sha256sum)" "$WORK/nocmp/sha256sum"
ln -s "$(command -v tr)" "$WORK/nocmp/tr"
rc=0
# shellcheck disable=SC2123   # PATH 를 일부러 좁힌다
( PATH="$WORK/nocmp"; hash -r
  if command -v cmp >/dev/null 2>&1; then exit 3; fi
  same_content "$WORK/x" "$WORK/y" || exit 1
  if same_content "$WORK/x" "$WORK/z"; then exit 2; fi ) || rc=$?
[ "$rc" = 0 ] || fail "same_content without cmp (rc=$rc: 1 same→differ, 2 differ→same, 3 cmp still visible)"

echo "== is_old_default (고친 적 없는 대시보드만 새 기본으로)"
LIST="$REPO/deploy/airgap/dashboard-defaults.sha256"
# 지금 기본도 목록에 있어야 다음 버전이 알아본다 — 대시보드를 바꾸면 그 해시를 더한다:
#   printf '%s  dashboards/<이름>.json\n' "$(tr -d '\r' < config/dashboards/<이름>.json | sha256sum | cut -d' ' -f1)" >> deploy/airgap/dashboard-defaults.sha256
n=0
for f in "$REPO"/config/dashboards/*.json; do
  n=$((n + 1))
  is_old_default "$f" "dashboards/${f##*/}" "$LIST" || fail "dashboards/${f##*/}: add its hash to deploy/airgap/dashboard-defaults.sha256 (the command is in this test)"
done
[ "$n" -gt 0 ] || fail "no default dashboards found"
if grep -vqE '^[0-9a-f]{64}  dashboards/[a-z0-9_-]+\.json$' "$LIST"; then fail "dashboard-defaults.sha256: only '<sha256>  dashboards/<name>.json' lines"; fi
D="$WORK/iis.json"; L="$WORK/list"
printf '{"title": "old"}\n' > "$D"
printf '%s  dashboards/iis.json\r\n' "$(sha256sum < "$D" | cut -d' ' -f1)" > "$L"     # 목록이 CRLF 여도
is_old_default "$D" dashboards/iis.json "$L" || fail "an old default must be recognised"
printf '{"title": "old"}\r\n' > "$D"
is_old_default "$D" dashboards/iis.json "$L" || fail "CRLF of the installed file is not an edit"
! is_old_default "$D" dashboards/mssql.json "$L" || fail "the default of another dashboard is not this one's"
printf '{"title": "mine"}\n' > "$D"
! is_old_default "$D" dashboards/iis.json "$L" || fail "an edited dashboard must be kept"
! is_old_default "$D" dashboards/iis.json "$WORK/none" 2>/dev/null || fail "without the list nothing is replaced"
! is_old_default "$WORK/none" dashboards/iis.json "$L" 2>/dev/null || fail "an unreadable file must be kept"

echo "== normalize_program_files (root: $ROOT)"
# 묶음 — make-bundle.sh 가 만든 모양을 줄여서
B="$WORK/bundle"
mkdir -p "$B/server/app" "$B/web/js" "$B/deploy/backup" "$B/deploy/db" "$B/collector" "$B/config" "$B/images" "$B/agent-installers" "$B/linked"
printf 'print(1)\n' > "$B/server/app/main.py"
printf 'x\n' > "$B/web/js/app.js"
printf '#!/bin/sh\n' > "$B/deploy/backup/backup.sh"
printf '#!/bin/sh\n' > "$B/deploy/db/harden.sh"
printf 'service: {}\n' > "$B/collector/collector.yaml"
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
mode_is "$T/deploy/db" 755; mode_is "$T/deploy/db/harden.sh" 644
mode_is "$T/collector" 755; mode_is "$T/collector/collector.yaml" 644   # 수신기 컨테이너(권한을 다 뺀 계정)가 읽는다
mode_is "$T/agent-installers/fluent-bit.zip" 644
mode_is "$T/.env" 600; mode_is "$T/.env.bak" 600
mode_is "$T/config" 700; mode_is "$T/config/alerts.yaml" 600
for d in archive backups replica tls tls-ca images; do mode_is "$T/$d" 700; done
mode_is "$T/SHA256SUMS" 600
mode_is "$WORK/outside" 700
mode_is "$T" 755                                   # 설치 폴더 자체 — 묶음을 푼 계정의 700 이 옮겨 와 다른 관리자가 들어가지 못했다
if [ "$ROOT" = 1 ]; then
  owner_is "$T" 0:0                                # 그 계정이 docker-compose.yml(root 가 실행)을 바꿔 끼울 수 있었다
  owner_is "$T/server/app/main.py" 0:0; owner_is "$T/server/app" 0:0; owner_is "$T/docker-compose.yml" 0:0
  owner_is "$T/deploy/backup/backup.sh" 0:0
  owner_is "$T/.env" 1234:1234; owner_is "$T/.env.bak" 1234:1234; owner_is "$T/config/alerts.yaml" 1234:1234
  owner_is "$T/archive" 1234:1234; owner_is "$WORK/outside" 1234:1234
fi

# 설치 폴더가 다른 디스크로 가는 링크 — 링크가 아니라 그 폴더를 맞춘다. 누구나 쓸 수 있던 폴더는 닫는다
mv "$T" "$WORK/real"; ln -s "$WORK/real" "$T"; chmod 777 "$WORK/real"
[ "$ROOT" = 0 ] || chown 1234:1234 "$WORK/real"
normalize_program_files "$B" "$T" || fail "normalize_program_files (linked target) failed"
mode_is "$WORK/real" 755; [ "$ROOT" = 0 ] || owner_is "$WORK/real" 0:0
[ -L "$T" ] || fail "the link to the install folder must stay"

# 묶음 폴더가 곧 설치 폴더 (tar 복사를 건너뛰는 경우) — 비밀·데이터는 그대로
I="$WORK/inplace"
mkdir -p "$I"
cp -r "$B/." "$I/"
printf 'S=1\n' > "$I/.env"
find "$I" -type d -exec chmod 700 {} +
find "$I" -type f -exec chmod 600 {} +
normalize_program_files "$I" "$I" || fail "normalize in place failed"
mode_is "$I/server/app/main.py" 644; mode_is "$I/.env" 600; mode_is "$I/config/alerts.yaml" 600; mode_is "$I/images/images.tar.gz" 600

echo "== restrict_data_dirs: 보관 파일·백업은 소유자만"
for um in 022 077; do                                # 새 설치 — 서버의 umask 가 무엇이든
  D="$WORK/data$um"
  (umask "$um" && mkdir -p "$D/config" "$D/archive" "$D/backups" "$D/replica")
  restrict_data_dirs "$D" || fail "restrict_data_dirs (umask $um)"
  for d in archive backups replica; do mode_is "$D/$d" 700; done
done
D="$WORK/data022"
chmod 755 "$D/archive"                               # 예전 설치의 업그레이드: 보관 파일이 이미 있고 폴더가 0755
printf 'log\n' > "$D/archive/events_2026_11.jsonl.gz"; chmod 644 "$D/archive/events_2026_11.jsonl.gz"
restrict_data_dirs "$D" || fail "restrict_data_dirs (existing archive)"
mode_is "$D/archive" 700
mode_is "$D/archive/events_2026_11.jsonl.gz" 644     # 파일은 그대로 — 폴더에서 막는다
if [ "$ROOT" = 1 ] && command -v setpriv >/dev/null 2>&1; then
  chmod 755 "$WORK" "$D"; chown -R 10001:10001 "$D/archive"
  as() { local u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@"; }
  ! as 65534 cat "$D/archive/events_2026_11.jsonl.gz" >/dev/null 2>&1 || fail "another account must not read archive files"
  as 10001 sh -c 'cat "$1/archive/events_2026_11.jsonl.gz" >/dev/null && echo x > "$1/archive/new"' _ "$D" || fail "api (uid 10001) must read and write archive/"
  # root 가 아닌 계정이 업그레이드할 때: 남의(10001) 폴더라 못 바꿔도, 이미 700 이면 할 일이 없다
  # (files.sh 는 복사해 읽힌다 — 저장소가 다른 계정에 닫힌 홈 폴더에 있을 수 있다, GitHub 러너가 그렇다)
  install -m 644 "$REPO/deploy/airgap/files.sh" "$WORK/files.sh"
  chown 1234 "$D/backups" "$D/replica"
  as 1234 bash -c '. "$1/files.sh"; restrict_data_dirs "$2"' _ "$WORK" "$D" || fail "already 700 must not be reported"
  chmod 755 "$D/archive"
  ! as 1234 bash -c '. "$1/files.sh" || exit 0; restrict_data_dirs "$2"' _ "$WORK" "$D" || fail "a folder that stays open must be reported"
fi

echo "== config_links: 심볼릭 링크를 찾는다"
C="$WORK/cl"
mkdir -p "$C"
[ -z "$(config_links "$C")" ] || fail "no config folder: nothing to report"
mkdir -p "$C/config/dashboards"; printf '{}\n' > "$C/config/dashboards/a.json"
[ -z "$(config_links "$C")" ] || fail "plain files and folders must pass: $(config_links "$C")"
ln -s "$WORK/x" "$C/config/dashboards/a.json.new"
grep -q 'dashboards/a.json.new$' <<<"$(config_links "$C")" || fail "a link to a file must be found"
rm "$C/config/dashboards/a.json.new"; ln -s /no/such/file "$C/config/dangling"
grep -q 'config/dangling$' <<<"$(config_links "$C")" || fail "a dangling link must be found"
rm "$C/config/dangling"; ln -s "$WORK" "$C/config/dir"
[ "$(config_links "$C")" = "$C/config/dir" ] || fail "a link to a folder must be found and not followed"
rm "$C/config/dir"
if mkfifo "$C/config/pipe" 2>/dev/null; then        # 파이프를 읽으면 설치가 끝없이 기다린다
  grep -q 'config/pipe$' <<<"$(config_links "$C")" || fail "a pipe must be found"
  rm "$C/config/pipe"
fi
mv "$C/config" "$WORK/moved-config"; ln -s "$WORK/moved-config" "$C/config"   # 운영자가 config 자체를 다른 디스크로 옮긴 설치는 된다
[ -z "$(config_links "$C")" ] || fail "config itself being a link must pass"

echo "설치 파일 다루기 시험 통과"
