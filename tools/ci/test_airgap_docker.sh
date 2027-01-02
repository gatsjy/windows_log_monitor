#!/usr/bin/env bash
# 서버 설치의 Docker 오프라인 설치(deploy/airgap/docker-offline.sh, install.sh --install-docker)와 사전 점검(preflight.sh) 시험,
# install.sh 를 끝까지(기동 순서·실패했을 때·비밀값·수신기·config 의 링크), make-bundle.sh 가 넣는 파일.
#   bash tools/ci/test_airgap_docker.sh
# 실제 Docker 를 쓰지 않는다: 설치는 임시 루트(ROOT 접두)에 파일을 놓는 데까지, install.sh·make-bundle.sh 는 docker 를 흉내 내어.
# systemd 로 dockerd 를 실제로 띄우는 것은 systemd 컨테이너 리허설(docs/AIRGAP.md §13).
set -euo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# shellcheck source=../../deploy/airgap/docker-offline.sh
. "$REPO/deploy/airgap/docker-offline.sh"

echo "== 버전 비교"
for pair in "2.24 2.24" "2.24.0 2.24" "2.24.1 2.24" "v2.33.0 2.24" "5.7.2 2.24" "20.10.24 20.10" "29.9.3 20.10"; do
  read -r a b <<<"$pair"; version_ge "$a" "$b" || fail "version_ge $a >= $b must be true"
done
for pair in "2.23.9 2.24" "2.3 2.24" "1.29.2 2.24" "19.03.15 20.10"; do   # 2.3 < 2.24 (글자 비교가 아니라 숫자)
  read -r a b <<<"$pair"; ! version_ge "$a" "$b" || fail "version_ge $a >= $b must be false"
done
! version_ge "" 2.24 || fail "empty version must be false"

echo "== 묶음의 설치 파일 고르기"
A=$(docker_arch)
B="$WORK/bundle/docker-installers"
mkdir -p "$B"
touch "$B/docker-29.9.3-$A.tgz" "$B/docker-29.10.1-$A.tgz" "$B/docker-compose-5.7.2-linux-$A" "$B/docker-compose-5.8.1-linux-$A" "$B/docker-30.0.0-other.tgz"
[ "$(basename "$(docker_bundle_tgz "$B" "$A")")" = "docker-29.10.1-$A.tgz" ] || fail "must pick the newest docker for $A"
[ "$(basename "$(docker_bundle_compose "$B" "$A")")" = "docker-compose-5.8.1-linux-$A" ] || fail "must pick the newest compose for $A"
[ -z "$(docker_bundle_tgz "$B" nosuch)" ] || fail "other CPU must give empty"
rm -f "$B"/*

# 가짜 정적 묶음: docker/ 안의 실행 파일 몇 개 + compose + 고정 해시
mkdir -p "$WORK/tgz/docker"
for f in dockerd docker containerd runc containerd-shim-runc-v2 docker-init docker-proxy ctr; do printf '#!/bin/sh\necho %s\n' "$f" > "$WORK/tgz/docker/$f"; done
tar -czf "$B/docker-1.2.3-$A.tgz" -C "$WORK/tgz" docker
printf '#!/bin/sh\necho compose\n' > "$B/docker-compose-2.30.0-linux-$A"
(cd "$B" && sha256sum "docker-1.2.3-$A.tgz" > "docker-1.2.3-$A.tgz.sha256" && sha256sum "docker-compose-2.30.0-linux-$A" > "docker-compose-2.30.0-linux-$A.sha256")

echo "== 설치 (임시 루트)"
R="$WORK/root"
msg=$(docker_offline_install "$B" /appl/docker "$R") || fail "install into temp root: $msg"
for f in dockerd docker containerd runc; do
  [ -x "$R/usr/bin/$f" ] || fail "/usr/bin/$f not installed"
  [ "$(stat -c %a "$R/usr/bin/$f")" = 755 ] || fail "/usr/bin/$f must be 755"
done
[ -x "$R/usr/local/lib/docker/cli-plugins/docker-compose" ] || fail "compose plugin not installed"
grep -q '"data-root": "/appl/docker"' "$R/etc/docker/daemon.json" || fail "daemon.json data-root: $(cat "$R/etc/docker/daemon.json")"
[ "$(stat -c %a "$R/appl/docker")" = 711 ] || fail "data root must be 711"
grep -qx 'ExecStart=/usr/bin/dockerd' "$R/etc/systemd/system/docker.service" || fail "docker.service ExecStart"
grep -qx 'WantedBy=multi-user.target' "$R/etc/systemd/system/docker.service" || fail "docker.service must start at boot"
grep -qx 'Delegate=yes' "$R/etc/systemd/system/docker.service" || fail "docker.service Delegate"
R2="$WORK/root2"
docker_offline_install "$B" "" "$R2" >/dev/null || fail "install without data root"
[ ! -e "$R2/etc/docker/daemon.json" ] || fail "no data root must not write daemon.json"

echo "== 설치를 거부하는 경우 (아무것도 바꾸지 않고)"
must_refuse() {  # 이름 기대문구 데이터루트 루트
  local name=$1 want=$2 dr=$3 root=$4 out
  if out=$(docker_offline_install "$B" "$dr" "$root"); then fail "$name: must refuse"; fi
  grep -q -- "$want" <<<"$out" || fail "$name: wrong message: $out"
}
must_refuse "daemon.json 있음" "이미 있습니다" /appl/docker "$R"                        # 위 설치가 만든 daemon.json
R3="$WORK/root3"; mkdir -p "$R3/etc/systemd/system"; touch "$R3/etc/systemd/system/docker.service"
must_refuse "docker.service 있음" "docker.service 가 이미" "" "$R3"
[ ! -e "$R3/usr/bin/dockerd" ] || fail "refused install must not copy binaries"
must_refuse "상대 경로" "절대 경로" appl/docker "$WORK/root4"
must_refuse "허용하지 않는 글자" "만 쓸 수 있습니다" '/appl/do cker' "$WORK/root4"
cp "$B/docker-1.2.3-$A.tgz.sha256" "$WORK/saved.sha256"
echo "0000000000000000000000000000000000000000000000000000000000000000  docker-1.2.3-$A.tgz" > "$B/docker-1.2.3-$A.tgz.sha256"
must_refuse "해시 다름" "해시가 맞지 않습니다" "" "$WORK/root5"
[ ! -e "$WORK/root5/usr/bin/dockerd" ] || fail "bad hash must not copy binaries"
cp "$WORK/saved.sha256" "$B/docker-1.2.3-$A.tgz.sha256"
mv "$B/docker-1.2.3-$A.tgz.sha256" "$WORK/moved.sha256"
must_refuse "해시 파일 없음" "해시 파일(.sha256)이 없습니다" "" "$WORK/root5"
mv "$WORK/moved.sha256" "$B/docker-1.2.3-$A.tgz.sha256"
mv "$B" "$B.off"; must_refuse "묶음에 설치 파일 없음" "설치 파일이 없습니다" "" "$WORK/root6"; mv "$B.off" "$B"
# 윈도 PC(autocrlf)에서 만든 묶음: 해시 파일이 CRLF 여도 통과 (sha256sum -c 그대로면 '파일 없음'으로 실패했다)
sed -i 's/$/\r/' "$B/docker-1.2.3-$A.tgz.sha256" "$B/docker-compose-2.30.0-linux-$A.sha256"
grep -q $'\r$' "$B/docker-1.2.3-$A.tgz.sha256" || fail "test setup: CRLF not written"
msg=$(docker_offline_precheck "$B" "" "$WORK/root8") || fail "CRLF hash files must pass: $msg"
cp "$WORK/saved.sha256" "$B/docker-1.2.3-$A.tgz.sha256"
(cd "$B" && sha256sum "docker-compose-2.30.0-linux-$A" > "docker-compose-2.30.0-linux-$A.sha256")
# 사전 점검(preflight.sh)이 쓰는 점검 함수 — 설치와 같은 판단, 파일을 하나도 만들지 않는다
docker_offline_precheck "$B" /appl/docker "$WORK/root7" >/dev/null || fail "precheck must pass on a clean root"
[ ! -e "$WORK/root7" ] || fail "precheck must not create anything"
out=$(docker_offline_precheck "$B" "" "$R3") && fail "precheck must refuse an existing docker.service"
grep -q "docker.service 가 이미" <<<"$out" || fail "precheck message: $out"
# Docker 데이터 위치가 네트워크 파일 시스템(NAS 의 /appl 등) — overlay2 가 동작하지 않아 설치 전에 거부, 로컬 디스크는 통과
mkdir -p "$WORK/fsbin"
# shellcheck disable=SC2016   # 흉내 스크립트 안의 변수
printf '#!/bin/sh
echo "${FAKE_FSTYPE:-xfs}"
' > "$WORK/fsbin/findmnt"
chmod +x "$WORK/fsbin/findmnt"
out=$(FAKE_FSTYPE=nfs4 PATH="$WORK/fsbin:$PATH" docker_offline_precheck "$B" /appl/docker "$WORK/root8") && fail "precheck must refuse a data-root on NFS"
grep -q "네트워크 파일 시스템(nfs4)" <<<"$out" || fail "precheck NFS message: $out"
FAKE_FSTYPE=xfs PATH="$WORK/fsbin:$PATH" docker_offline_precheck "$B" /appl/docker "$WORK/root8" >/dev/null || fail "precheck must pass a data-root on local xfs"
[ ! -e "$WORK/root8" ] || fail "precheck must not create anything (fs check)"

echo "== install.sh 첫 단계 (docker 흉내)"
mkdir -p "$WORK/bin" "$WORK/state"
cat > "$WORK/bin/docker" <<'FAKE'
#!/usr/bin/env bash
case "$1 $2" in
  "--version ") if [ -n "${FAKE_PODMAN:-}" ]; then echo "podman version 4.9.4-rhel"; else echo "Docker version 27.5.1, build 9f9e405"; fi ;;
  "compose version") if [ "${3:-}" = --short ]; then echo "${FAKE_COMPOSE:-2.33.0}"; else echo "Docker Compose version v${FAKE_COMPOSE:-2.33.0}"; fi ;;
  "compose -f") printf 'name: log-monitor\nvolumes:\n  pgdata:\n    name: log-monitor_pgdata\n' ;;
  "info "*|"info")
    [ -z "${FAKE_DOWN:-}" ] || exit 1
    case "${3:-}" in *DockerRootDir*) echo "${FAKE_ROOT:-/var/lib/docker}" ;; *Driver*) echo "${FAKE_DRIVER:-overlay2}" ;; esac
    exit 0 ;;
  "version --format") echo "27.5.1" ;;
  "volume inspect") exit 1 ;;
  *) echo "fake docker: $*" >&2; exit 1 ;;
esac
FAKE
chmod +x "$WORK/bin/docker"
cat > "$WORK/bin/systemctl" <<'FAKE'
#!/usr/bin/env bash
[ "$1" = is-active ] || exit 1
case " ${FAKE_ACTIVE:-} " in *" ${*: -1} "*) exit 0 ;; esac
exit 3
FAKE
chmod +x "$WORK/bin/systemctl"
BU="$WORK/ib"
mkdir -p "$BU/deploy/airgap" "$BU/deploy/db" "$BU/images"
cp "$REPO/deploy/db/lib.sh" "$BU/deploy/db/"
cp "$REPO/deploy/airgap/install.sh" "$REPO/deploy/airgap/pgdata.sh" "$REPO/deploy/airgap/docker-offline.sh" "$REPO/deploy/airgap/files.sh" "$REPO/deploy/airgap/preflight.sh" "$BU/deploy/airgap/"
cp "$REPO/docker-compose.yml" "$BU/"
case "$A" in x86_64) plat=amd64 ;; aarch64) plat=arm64 ;; *) plat=$A ;; esac
printf 'version=0.0.0-ci\nplatform=linux/%s\napi_image=log-monitor-api:ci\n' "$plat" > "$BU/VERSION"
run_install() { PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/install.sh" --target "$WORK/target" --public-url http://logmon.ci.local:8080 "$@" 2>&1; }
expect_stop() {  # 이름 기대문구 [env]... -- 옵션...
  local name=$1 want=$2 out; shift 2
  if out=$(run_install "$@"); then fail "$name: install.sh must stop"; fi
  grep -q -- "$want" <<<"$out" || { echo "$out" >&2; fail "$name: wrong message (want '$want')"; }
  [ ! -e "$WORK/target/.env" ] || fail "$name: .env written"
  ! grep -q "이미지 불러오기" <<<"$out" || fail "$name: images loaded"
}
expect_stop "data-root 만" "--install-docker 와 함께" --docker-data-root /appl/docker
expect_stop "Docker 있는데 data-root" "이미 설치되어 있습니다(데이터 위치 /var/lib/docker)" --install-docker --docker-data-root /appl/docker
# 지난번 같은 명령으로 설치한 Docker(데이터 위치가 같음) — Docker 시작에서 멈춘 설치(fapolicyd 등)를 고친 뒤 같은 명령으로 다시
for root in /appl/docker /appl/docker/; do
  out=$(FAKE_ROOT=$root run_install --install-docker --docker-data-root /appl/docker || true)
  grep -q "Docker 가 이미 있어 설치를 건너뜁니다" <<<"$out" || { echo "$out" >&2; fail "same data-root ($root) must be accepted on a re-run"; }
done
export FAKE_DOWN=1
expect_stop "Docker 데몬 꺼짐 + data-root" "Docker 데몬에 접속할 수 없습니다" --install-docker --docker-data-root /appl/docker
unset FAKE_DOWN
export FAKE_COMPOSE=2.21.0
expect_stop "옛 Compose" "2.24 이상이 필요합니다" --install-docker
export FAKE_COMPOSE=2.33.0
out=$(run_install --install-docker || true)
grep -q "Docker 가 이미 있어 설치를 건너뜁니다" <<<"$out" || { echo "$out" >&2; fail "existing docker must be skipped"; }
! grep -q "2.24 이상" <<<"$out" || fail "compose 2.33 must pass the version check"
unset FAKE_COMPOSE
# RHEL 의 podman-docker: docker 명령이 있어 보여도 Docker 가 아니다 — 건너뛰지 말고 이유를 바로
export FAKE_PODMAN=1
expect_stop "podman-docker + --install-docker" "podman 입니다" --install-docker
out=$(run_install --install-docker || true)
! grep -q "건너뜁니다" <<<"$out" || { echo "$out" >&2; fail "podman-docker must stop before 'skip docker install'"; }
expect_stop "podman-docker" "podman 입니다"
out=$(PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" 2>&1 || true)
grep -q "\[실패\] docker 명령이 podman 입니다" <<<"$out" || { echo "$out" >&2; fail "preflight must flag podman-docker"; }
unset FAKE_PODMAN
# Docker 가 있는데 --docker-data-root: install.sh 가 멈추는 경우라 사전 점검도 [실패]
out=$(PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" --docker-data-root /appl/docker 2>&1 || true)
grep -q "\[실패\] --docker-data-root 는" <<<"$out" || { echo "$out" >&2; fail "preflight must fail --docker-data-root with existing docker"; }
grep -q "\[통과\] Docker Compose 2.33.0" <<<"$out" || { echo "$out" >&2; fail "preflight must pass compose 2.33"; }
out=$(FAKE_ROOT=/appl/docker FAKE_DRIVER=vfs FAKE_ACTIVE=fapolicyd PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" --docker-data-root /appl/docker 2>&1 || true)
grep -q "\[통과\] Docker 데이터 위치 /appl/docker (--docker-data-root 와 같음" <<<"$out" || { echo "$out" >&2; fail "preflight must accept the same data-root"; }
! grep -q "\[실패\] --docker-data-root" <<<"$out" || { echo "$out" >&2; fail "preflight must not fail the same data-root"; }
grep -q "\[확인\] Docker 저장 드라이버가 vfs" <<<"$out" || { echo "$out" >&2; fail "preflight must warn about the vfs driver"; }
grep -q "\[통과\] fapolicyd 켜짐 (Docker 는 이미 설치됨)" <<<"$out" || { echo "$out" >&2; fail "preflight must show fapolicyd"; }
# Docker 가 없는 서버(묶음에서 설치할 곳): Docker 데이터의 xfs 가 ftype=0 이면·DB 를 네트워크 파일 시스템에 두면·fapolicyd 가 켜져 있으면 [확인].
# 이 PC(CI 러너)의 docker 를 숨기려고 표준 폴더의 명령을 docker 만 빼고 링크한다
mkdir -p "$WORK/nodocker" "$WORK/ndbin"
for f in /usr/local/sbin/* /usr/local/bin/* /usr/sbin/* /usr/bin/* /sbin/* /bin/*; do
  [ -e "$f" ] || continue
  case "${f##*/}" in docker|dockerd|podman|findmnt|xfs_info|systemctl) continue ;; esac
  [ -e "$WORK/nodocker/${f##*/}" ] || ln -s "$f" "$WORK/nodocker/${f##*/}" 2>/dev/null || true
done
cp "$WORK/fsbin/findmnt" "$WORK/bin/systemctl" "$WORK/ndbin/"
# shellcheck disable=SC2016   # 흉내 스크립트 안의 변수
printf '#!/bin/sh
echo "naming   =version 2              bsize=4096   ascii-ci=0, ftype=${FAKE_FTYPE:-1}"
' > "$WORK/ndbin/xfs_info"
chmod +x "$WORK/ndbin/xfs_info"
nd_preflight() { PATH="$WORK/ndbin:$WORK/nodocker" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" --docker-data-root /appl/docker --pgdata "$WORK/nd-pgdata" 2>&1 || true; }
out=$(FAKE_FSTYPE=xfs FAKE_FTYPE=0 FAKE_ACTIVE=fapolicyd nd_preflight)
grep -q "Docker 가 없습니다\|묶음에 Docker 설치 파일이 없습니다" <<<"$out" || { echo "$out" >&2; fail "test PATH must hide docker"; }
grep -q "\[확인\] Docker 데이터 /appl/docker 의 xfs 가 ftype=0" <<<"$out" || { echo "$out" >&2; fail "preflight must warn about xfs ftype=0"; }
grep -q "\[확인\] fapolicyd 켜짐 — 묶음의 Docker" <<<"$out" || { echo "$out" >&2; fail "preflight must warn about fapolicyd before --install-docker"; }
out=$(FAKE_FSTYPE=nfs4 nd_preflight)
grep -q "\[확인\] DB 데이터 $WORK/nd-pgdata 가 네트워크 파일 시스템(nfs4)" <<<"$out" || { echo "$out" >&2; fail "preflight must warn about pgdata on NFS"; }
out=$(FAKE_FSTYPE=xfs FAKE_FTYPE=1 nd_preflight)
! grep -q "ftype=0\|fapolicyd\|네트워크 파일 시스템" <<<"$out" || { echo "$out" >&2; fail "preflight must not warn on local xfs (ftype=1) without fapolicyd"; }
! grep -q "unbound variable\|syntax error\|command not found" <<<"$out" || { echo "$out" >&2; fail "preflight script error (no docker)"; }

echo "== 사전 점검이 오류 없이 끝까지 (이 환경 그대로)"
set +e
out=$(bash "$REPO/deploy/airgap/preflight.sh" --target "$WORK/pf-target" --pgdata "$WORK/pf-pgdata" --syslog 2>&1); rc=$?
set -e
grep -q "요약: 실패 [0-9]* · 확인 [0-9]*" <<<"$out" || { echo "$out" >&2; fail "preflight must print a summary"; }
! grep -q "unbound variable\|syntax error\|command not found" <<<"$out" || { echo "$out" >&2; fail "preflight script error"; }
[ "$rc" = 0 ] || [ "$rc" = 1 ] || fail "preflight exit code $rc"
if command -v ss >/dev/null 2>&1; then   # 이름에 공백이 있는 항목이 쪼개지지 않는다 ('웹 화면' 이 '웹'·'화면' 두 줄이 됐었다)
  grep -q "(웹 화면)" <<<"$out" || { echo "$out" >&2; fail "preflight port label must stay whole"; }
  grep -q "1514/tcp (syslog(RFC5424))" <<<"$out" || { echo "$out" >&2; fail "preflight must check syslog ports with --syslog"; }
fi
out=$(bash "$REPO/deploy/airgap/preflight.sh" --bogus 2>&1 || true)
grep -q "알 수 없는 옵션" <<<"$out" || fail "preflight must reject unknown options"
rc=0; out=$(timeout 10 bash "$REPO/deploy/airgap/preflight.sh" --tls-name 2>&1) || rc=$?   # 값 없는 옵션이 끝에 와도 끝없이 돌지 않는다
[ "$rc" = 2 ] && grep -q "값이 필요합니다" <<<"$out" || fail "preflight must stop on an option without value (rc=$rc): $out"

echo "== install.sh 를 끝까지 (docker 흉내 — 부른 순서를 \$ST/calls 에 적는다)"
ST="$WORK/st"
F="$WORK/full"          # 흉내 명령
FB="$WORK/fullbundle"   # 묶음
FT="$WORK/ft"           # 설치 폴더
mkdir -p "$F"
cat > "$F/docker" <<'FAKE'
#!/usr/bin/env bash
S=${FAKE_ST:?}
echo "$*" >> "$S/calls"
take() { head -1 "$S/$1"; [ "$(wc -l < "$S/$1")" -le 1 ] || sed -i 1d "$S/$1"; }   # 부를 때마다 다음 줄, 마지막 줄은 되풀이
case "$1 ${2:-}" in
  "--version ") echo "Docker version 27.5.1, build 9f9e405"; exit ;;
  "compose version") if [ "${3:-}" = --short ]; then echo "2.33.0"; else echo "Docker Compose version v2.33.0"; fi; exit ;;
  "info "*) exit ;;
  "version --format") echo "27.5.1"; exit ;;
  "volume inspect") exit 1 ;;
  "network inspect") [ ! -e "$S/no-networks" ] || exit 1; printf '172.18.0.0/16\n172.19.0.0/16\n'; exit ;;
  "load ") cat > /dev/null; exit ;;
  "inspect -f") case "$3" in *Health*) take health ;; *) take restarts ;; esac; exit ;;
  # make-bundle.sh
  "buildx version"|"buildx build"|"pull --quiet") exit ;;
  "save --platform") echo images; exit ;;
  "run --rm") case "$*" in *dpkg-query*) printf 'openssl\t3.5.10-1~deb13u1\n' ;; *) echo "fastapi==0.1" ;; esac; exit ;;
  "image inspect")
    img=${*: -1}
    case "$*" in
      *RepoDigests*) case "$img" in log-monitor-api*) ;; *) echo "digest $img ${img%%:*}@sha256:0123" ;; esac ;;
      *Env*) case "$img" in postgres*) printf 'PATH=/bin\nPG_VERSION=17.12\n\n' ;; */fluent-bit*) printf 'FLUENT_BIT_VERSION=5.2.2\n\n' ;; *) printf 'PYTHON_VERSION=3.13.9\n\n' ;; esac ;;
      *) echo "sha256:id" ;;
    esac; exit ;;
  "compose -f") shift 3 ;;
  *) echo "fake docker: $*" >&2; exit 1 ;;
esac
# 묶음의 compose 파일은 이미지 이름이 없으면 멈춘다(make-bundle.sh) — .env 도 값도 없이 부른 곳을 적어 둔다
[ -f .env ] || [ -n "${WLM_API_IMAGE:-}" ] || echo "$*" >> "$S/no-image"
syslog=0; if [ "$1" = --profile ]; then syslog=1; shift 2; fi
case "$*" in
  "config --images") printf 'postgres:17.12-alpine3.25\nlog-monitor-api:latest\nfluent/fluent-bit:5.2.2\n' ;;
  config) printf 'name: log-monitor\nvolumes:\n  pgdata:\n    name: log-monitor_pgdata\n' ;;
  "ps --status running --services") echo db ;;
  ps*collector)   # $S/collector: '<상태> <ID>' — 수신기 컨테이너 (없으면 빈 파일)
    [ "$syslog" = 1 ] || { echo "no such service: collector" >&2; exit 1; }
    read -r state id < "$S/collector" || exit 0
    case "$*" in *--status*) case "$*" in *"--status $state"*) echo "$id" ;; esac ;; *) echo "$id" ;; esac ;;
  ps*db) echo db-id ;;
  ps*api) echo api-id ;;
  ps) echo "NAME STATUS" ;;
  "stop api backup") [ ! -f "$S/on-stop" ] || . "$S/on-stop" ;;
  "up -d "*collector) [ ! -f "$S/recreate" ] || echo "running c-new" > "$S/collector"; exit "${FAKE_COLLECTOR_RC:-0}" ;;
  "up -d --no-build --pull never db") [ ! -f "$S/on-up-db" ] || . "$S/on-up-db" ;;
  "up -d "*) exit "${FAKE_UP_RC:-0}" ;;
  "restart collector") ;;
  # DB 의 비밀번호는 $S/db-app·db-bak. harden.sh 는 .env 의 것을 DB 에 넣는다. FAKE_HARDEN_RC: 1 = 아무것도 못 하고 실패, 2 = 비밀번호까지 바꾸고 실패
  "exec -T db sh -s -- open"|"exec -T db sh -s --")
    cat > "$S/harden"
    case "$*" in *open) rc=${FAKE_HARDEN_RC:-0} ;; *) rc=${FAKE_LOCK_RC:-0}; [ ! -f "$S/on-lock" ] || . "$S/on-lock" ;; esac
    [ "$rc" = 1 ] || { sed -n 's/^POSTGRES_PASSWORD=//p' .env > "$S/db-app"; sed -n 's/^WLM_DB_BACKUP_PASSWORD=//p' .env > "$S/db-bak"; }
    [ "$rc" = 0 ] || echo "DB 권한 설정 실패: 시험" >&2
    exit "$rc" ;;
  "exec -T db sh -s -- summary") cat > "$S/check"; echo "  양호 16, 취약 ${FAKE_CHECK_RC:-0}"; exit "${FAKE_CHECK_RC:-0}" ;;
  "exec -T db sh -c "*PGPASSWORD*" sh "*)   # db_accepts: 비밀번호는 표준 입력으로만 온다
    read -r given; f=db-app; case "$*" in *_backup) f=db-bak ;; esac
    [ -n "$given" ] && [ "$given" = "$(cat "$S/$f" 2>/dev/null)" ]; exit ;;
  "logs --no-log-prefix --tail 10 db") echo "FATAL: from docker logs" ;;
  "run --rm --no-deps -T --entrypoint sh db -c "*) echo "FATAL: from the log file" ;;
  "exec -T db sh -c "*pg_dump*) echo dump; exit "${FAKE_DUMP_RC:-0}" ;;
  "exec -T db sh -c "*last_login_at*) echo "${FAKE_LOGINS:-1}" ;;
  "exec -T db sh -c "*) cat > /dev/null ;;
  "exec -T api python -m app.healthcheck") [ ! -f "$S/on-health" ] || . "$S/on-health"; exit "${FAKE_API_RC:-0}" ;;
  "logs api") echo "INFO 첫 관리자 임시 비밀번호 TempPw1 (첫 로그인 때 변경)" ;;
  *) echo "fake docker compose: $*" >&2; exit 1 ;;
esac
FAKE
# 기다리는 시간은 건너뛰고, sed 가 받은 인자(비밀값이 보이면 안 된다)와 .env 를 고칠 때의 권한을 적는다
printf '#!/bin/sh\nexit 0\n' > "$F/sleep"
cat > "$F/sed" <<FAKE
#!/usr/bin/env bash
echo "\$*" >> "\$FAKE_ST/sed-args"
case "\$*" in *-i*.env) stat -c %a "\${*: -1}" >> "\$FAKE_ST/env-modes" ;; esac
exec "$(command -v sed)" "\$@"
FAKE
chmod +x "$F/docker" "$F/sleep" "$F/sed"

mkdir -p "$FB/images" "$FB/server/app" "$FB/collector" "$FB/config/dashboards"
cp -r "$REPO/deploy" "$FB/"
cp "$REPO/docker-compose.yml" "$REPO/.env.example" "$FB/"
sed -i 's/\r$//' "$FB/.env.example" "$FB/docker-compose.yml"   # 윈도 체크아웃(autocrlf) — CI 와 같은 모양으로
sed -i 's/^WLM_API_IMAGE=.*/WLM_API_IMAGE=/' "$FB/.env.example"   # 묶음의 예시 파일처럼 (make-bundle.sh)
printf 'service: {}\n' > "$FB/collector/collector.yaml"
printf 'print(1)\n' > "$FB/server/app/main.py"
printf '{"new": 1}\n' > "$FB/config/dashboards/overview.json"
printf 'rules: []\n' > "$FB/config/alerts.yaml"
gzip -c < /dev/null > "$FB/images/images.tar.gz"
printf 'postgres:17.12-alpine3.25 sha256:x\n' > "$FB/images/IMAGES.txt"
cp "$BU/VERSION" "$FB/VERSION"

fresh_state() { rm -rf "$ST" "$FT"; mkdir -p "$ST"; echo healthy > "$ST/health"; echo 0 > "$ST/restarts"; : > "$ST/collector"; : > "$ST/calls"; echo dbsecret > "$ST/db-app"; }
installed() {   # 0.9.1 로 설치해 둔 서버처럼 (archive/ 는 0755)
  fresh_state
  mkdir -p "$FT/config/dashboards" "$FT/archive" "$FT/backups" "$FT/replica"
  cp "$FB/docker-compose.yml" "$FT/"
  printf 'POSTGRES_PASSWORD=dbsecret\nWLM_INGEST_API_KEYS=key1\nWLM_COLLECTOR_API_KEY=key1\nWLM_SECRET_KEY=aabb\nWLM_API_IMAGE=log-monitor-api:0.9.1\nWLM_DB_MEM_LIMIT=1g\nWLM_PUBLIC_URL=http://logmon.ci.local:8080\n' > "$FT/.env"
  chmod 600 "$FT/.env"; chmod 755 "$FT/archive"
  printf '{"mine": 1}\n' > "$FT/config/dashboards/overview.json"
}
full() { FAKE_ST="$ST" PATH="$F:$PATH" bash "$FB/deploy/airgap/install.sh" --target "$FT" "$@" 2>&1; }
must() {
  local name=$1; shift
  out=$(full "$@") || { echo "$out" >&2; cat "$ST/calls" >&2; fail "$name: install.sh failed"; }
  [ ! -e "$ST/no-image" ] || { cat "$ST/no-image" >&2; fail "$name: compose without .env and without WLM_API_IMAGE"; }
}
says() { grep -qF -- "$2" <<<"$out" || { echo "$out" >&2; fail "$1: must say '$2'"; }; }
silent() { ! grep -qF -- "$2" <<<"$out" || { echo "$out" >&2; fail "$1: must not say '$2'"; }; }
called() { grep -qxF -- "compose -f docker-compose.yml $2" "$ST/calls" || { cat "$ST/calls" >&2; fail "$1: not called: $2"; }; }
not_called() { ! grep -qF -- "$2" "$ST/calls" || { cat "$ST/calls" >&2; fail "$1: must not be called: $2"; }; }
in_order() {   # 이름 명령... — 처음 부른 차례대로 (--profile syslog 는 있어도 없어도)
  local name=$1 last=0 n c; shift
  for c in "$@"; do
    n=$(grep -nxF -e "compose -f docker-compose.yml $c" -e "compose -f docker-compose.yml --profile syslog $c" "$ST/calls" | head -1 | cut -d: -f1 || true)
    [ -n "$n" ] && [ "$n" -gt "$last" ] || { cat "$ST/calls" >&2; fail "$name: '$c' missing or out of order"; }
    last=$n
  done
}
STOP="stop api backup"
UP_DB="up -d --no-build --pull never db"
OPEN="exec -T db sh -s -- open"
UP_API="up -d --no-build --pull never api"
LOCK="exec -T db sh -s --"
CHECK="exec -T db sh -s -- summary"
UP_AGAIN="up -d --no-build --pull never api backup"   # 끊겼을 때 다시 띄우기 — start 면 망이 바뀐 DB 를 찾지 못한다
UP_ALL="up -d --no-build --pull never --remove-orphans"
HEALTH="exec -T api python -m app.healthcheck"
UP_COL="up -d --no-build --pull never --no-deps collector"
env_is() { [ "$(sed -n "s/^$2=//p" "$FT/.env")" = "$3" ] || fail "$1: $2 in .env must be '$3'"; }
new_db_passwords() {   # 이름 — .env 와 DB 에 같은 새 무작위 값, 두 계정이 서로 다르게
  local a b
  a=$(sed -n 's/^POSTGRES_PASSWORD=//p' "$FT/.env"); b=$(sed -n 's/^WLM_DB_BACKUP_PASSWORD=//p' "$FT/.env")
  [[ $a =~ ^[0-9a-f]{48}$ && $b =~ ^[0-9a-f]{48}$ && $a != "$b" ]] || fail "$1: .env must have two new random database passwords"
  [ "$a" = "$(cat "$ST/db-app")" ] && [ "$b" = "$(cat "$ST/db-bak")" ] || fail "$1: .env and the database must agree"
  ! grep -qF -e "$a" -e "$b" "$ST/sed-args" "$ST/calls" || fail "$1: a database password is visible on a command line"
}

echo "  새 설치: DB → 열기 → api → 잠그기 → 나머지 → 점검, .env·archive 권한"
fresh_state
printf 'starting\nunhealthy\nhealthy\n' > "$ST/health"    # 복구가 길면 상태 확인이 '비정상'이 됐다가 살아난다 — 포기하지 않는다
(umask 022; must "new install" --public-url 'http://logmon.ci.local:8080/?a=1&b=2|3'
 says "new install" "Docker 내부 대역: 172.18.0.0/16 172.19.0.0/16 — ")
out=$(full --public-url http://x 2>&1) && fail "a second new install must stop"
says "second install" "이미 설치되어 있습니다"
in_order "new install" "$STOP" "$UP_DB" "$OPEN" "$UP_API" "$HEALTH" "$LOCK" "$UP_ALL" "$CHECK"
for f in harden check; do [ "$(sha256sum < "$ST/$f")" = "$(sha256sum < "$REPO/deploy/db/$f.sh")" ] || fail "$f.sh must reach the db container unchanged"; done
new_db_passwords "new install"
not_called "new install without --syslog" "up -d --no-build --pull never --no-deps collector"
[ "$(stat -c %a "$FT/.env")" = 600 ] || fail ".env must be 600"
grep -qx 'WLM_API_IMAGE=log-monitor-api:ci' "$FT/.env" || fail "the image must be written to .env: $(grep '^WLM_API_IMAGE' "$FT/.env")"
{ [ -s "$ST/env-modes" ] && ! grep -vqx '[67]00' "$ST/env-modes"; } || fail ".env was open to others while secrets were written: $(sort -u "$ST/env-modes" | tr '\n' ' ')"
for d in archive backups replica; do [ "$(stat -c %a "$FT/$d")" = 700 ] || fail "$d/ must be 700"; done
grep -qxF 'WLM_PUBLIC_URL=http://logmon.ci.local:8080/?a=1&b=2|3' "$FT/.env" || fail "WLM_PUBLIC_URL: $(grep '^WLM_PUBLIC_URL' "$FT/.env")"
for k in POSTGRES_PASSWORD WLM_DB_BACKUP_PASSWORD WLM_INGEST_API_KEYS WLM_COLLECTOR_API_KEY WLM_SECRET_KEY; do
  v=$(grep "^$k=" "$FT/.env" | cut -d= -f2)
  [[ $v =~ ^[0-9a-f]{48,64}$ ]] || fail "$k must be a random value"
  ! grep -qF "$v" "$ST/sed-args" || fail "$k is visible on a command line (sed argument)"
done

echo "  새 설치, --public-url 없이: 이 서버의 IP 로 8080 에 평문으로 — 물어보거나 멈추지 않는다"
cat > "$F/ip" <<'FAKE'
#!/bin/sh
case "$*" in *route*) printf "$FAKE_ROUTE" ;; *) printf "$FAKE_ADDR" ;; esac
FAKE
chmod +x "$F/ip"
A_DOCKER='3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n4: br-0a1b2c3d4e5f    inet 172.18.0.1/16 scope global br-0a1b2c3d4e5f\n'
A_TWO='2: eth0    inet 10.0.0.10/24 brd 10.0.0.255 scope global eth0\n5: eth1    inet 192.0.2.7/24 scope global eth1\n'
address() {   # 이름 기대주소 옵션... — 사전 점검이 말한 주소와 설치가 적은 주소가 같아야 한다
  local name=$1 want=$2; shift 2
  fresh_state; must "$name" "$@"
  grep -qxF "WLM_PUBLIC_URL=$want" "$FT/.env" || fail "$name: $(grep '^WLM_PUBLIC_URL' "$FT/.env")"
  ! grep -q '^WLM_TLS=on' "$FT/.env" || fail "$name: TLS must stay off"
  says "$name" "웹 화면: $want "; says "$name" "에이전트 수집 포트: 6976/tcp "
  rm -f "$FT/.env"; out=$(FAKE_ST="$ST" PATH="$F:$WORK/bin:$PATH" bash "$FB/deploy/airgap/preflight.sh" --target "$FT" "$@" 2>&1 || true); says "$name, preflight" "$want"
  silent "$name, preflight" "6977"
}
export FAKE_ROUTE='default via 192.0.2.1 dev eth1 proto static\n' FAKE_ADDR="$A_DOCKER$A_TWO"
address "address: the card of the default route" http://192.0.2.7:8080
address "address: own port" http://192.0.2.7:9090 --port 9090
address "address given without http://" http://logmon.ci.local:8080 --public-url logmon.ci.local:8080
address "address given with HTTP://" http://logmon.ci.local:8080 --public-url HTTP://logmon.ci.local:8080
export FAKE_ROUTE='default via 10.1.0.1 dev br-fe\n' FAKE_ADDR="${A_DOCKER}6: eth1    inet 192.0.2.7/24 scope global eth1\n7: br-fe    inet 10.1.0.10/24 scope global br-fe\n"
address "address: a bridge made by the operator" http://10.1.0.10:8080
export FAKE_ADDR="$A_DOCKER$A_TWO"
out=$(FAKE_ST="$ST" PATH="$F:$WORK/bin:$PATH" bash "$FB/deploy/airgap/preflight.sh" --target "$FT" --public-url HTTPS://logmon.ci.local:8080 2>&1 || true)
says "preflight, HTTPS:// is https" "https://logmon.ci.local:8080"; says "preflight, HTTPS:// is https" "6977"
export FAKE_ROUTE=''
address "address: no default route, skip docker bridges" http://10.0.0.10:8080
export FAKE_ADDR="$A_DOCKER"
address "address: none found" http://localhost:8080
fresh_state; must "no address" ; says "no address" "접속 주소가 localhost 로"
# 처음 설치가 .env 를 만든 뒤 끊겨 --upgrade 로 이어서 했을 때도(아직 아무도 로그인하지 않음)
FAKE_LOGINS=0 must "no address, continued" --upgrade; says "no address, continued" "접속 주소가 localhost 로"
fresh_state; if out=$(full --tls-name logmon.ci.local); then fail "TLS options without an https address must stop"; fi
says "TLS without https" "https://… 로 주세요"; [ ! -e "$FT/.env" ] || fail "TLS without https: .env written"
out=$(FAKE_ST="$ST" PATH="$F:$WORK/bin:$PATH" bash "$FB/deploy/airgap/preflight.sh" --target "$FT" --tls-name logmon.ci.local 2>&1 || true)
says "preflight, TLS without https" "[실패] TLS 로 설치하려면"
out=$(FAKE_ST="$ST" PATH="$F:$WORK/bin:$PATH" bash "$FB/deploy/airgap/preflight.sh" --target "$FT" --pgdata "$WORK/pf-new" 2>&1 || true)
says "preflight --pgdata" "[통과] --pgdata: create"; [ ! -e "$ST/no-image" ] || { cat "$ST/no-image" >&2; fail "preflight: compose without WLM_API_IMAGE"; }
rm -f "$F/ip"

echo "  예시 비밀값: DB 비밀번호는 새로 만들고, 나머지는 이름만 알리고 바꾸지 않는다"
installed; must "upgrade, good secrets" --upgrade
silent "good secrets" "예시 값입니다"
installed
printf 'POSTGRES_PASSWORD=\nWLM_INGEST_API_KEYS=key1,dev-ingest-key\nWLM_SECRET_KEY="change-me-generate-with-openssl-rand-hex-32"\nWLM_API_IMAGE=x\nWLM_DB_MEM_LIMIT=1g\n' > "$FT/.env"   # WLM_COLLECTOR_API_KEY 는 줄이 없음
must "upgrade, example secrets" --upgrade
says "example secrets" "예시 값입니다: WLM_COLLECTOR_API_KEY WLM_INGEST_API_KEYS WLM_SECRET_KEY"
silent "example secrets" "dev-ingest-key"; silent "example secrets" "change-me"
new_db_passwords "example secrets"
env_is "example secrets" WLM_INGEST_API_KEYS "key1,dev-ingest-key"; env_is "example secrets" WLM_SECRET_KEY '"change-me-generate-with-openssl-rand-hex-32"'

echo "  업그레이드: archive/ 0755 → 700, 새 기본 설정은 .new, 되돌릴 백업"
installed; printf 'old\n' > "$FT/config/other"; ln "$FT/config/other" "$FT/config/dashboards/overview.json.new"
must "upgrade" --upgrade
in_order "upgrade" "$STOP" "$UP_DB" "$OPEN" "$UP_API" "$HEALTH" "$LOCK" "$UP_ALL" "$CHECK"
new_db_passwords "upgrade"; env_is "upgrade" WLM_SECRET_KEY aabb; env_is "upgrade" WLM_INGEST_API_KEYS key1
says "upgrade" "DB 비밀번호를 새로 만들어"
{ [ -s "$ST/env-modes" ] && ! grep -vqx '[67]00' "$ST/env-modes"; } || fail "upgrade: .env was open to others while the database passwords were written"
[ "$(stat -c %a "$FT/archive")" = 700 ] || fail "upgrade must close archive/"
grep -q mine "$FT/config/dashboards/overview.json" || fail "an edited dashboard must stay"
grep -q new "$FT/config/dashboards/overview.json.new" || fail "the new default must replace the old .new"
grep -q old "$FT/config/other" || fail "the old .new must be replaced, not written into (it may be a hard link)"
[ -f "$FT/config/alerts.yaml" ] || fail "a missing default must be copied"
ls "$FT"/backups/before-*.dump.sha256 >/dev/null || fail "no dump before the upgrade"
not_called "no collector" "--no-deps collector"; not_called "no collector" "restart collector"

echo "  권한 나누기가 실패해도 설치는 계속하고, .env 는 DB 가 받는 비밀번호로"
installed; sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD='dbsecret'   # 손으로 적은 줄/" "$FT/.env"
FAKE_HARDEN_RC=1 must "harden fails" --upgrade
says "harden fails" "DB 권한 설정 실패: 시험"; says "harden fails" "[확인 필요] DB 계정 권한을 나누지 못했습니다"; says "harden fails" "완료 — 버전"
called "harden fails" "$UP_ALL"
[ "$(grep -cxF -- "compose -f docker-compose.yml $LOCK" "$ST/calls")" = 0 ] || fail "harden fails: nothing to lock"
env_is "harden fails" POSTGRES_PASSWORD "'dbsecret'   # 손으로 적은 줄"; env_is "harden fails" WLM_DB_BACKUP_PASSWORD ""   # 백업은 앱 계정으로
installed; FAKE_HARDEN_RC=2 must "harden fails after the passwords" --upgrade
new_db_passwords "harden fails after the passwords"
installed; FAKE_LOCK_RC=1 must "lock fails" --upgrade
says "lock fails" "[확인 필요] DB 를 잠그지 못했습니다"; says "lock fails" "exec -T db sh -s < deploy/db/harden.sh"; called "lock fails" "$UP_ALL"
installed; FAKE_CHECK_RC=1 must "check finds something" --upgrade
says "check finds something" "[확인 필요] 취약으로 나온 항목은"; says "check finds something" "완료 — 버전"

echo "  api·backup 을 멈춘 뒤 끊기면(ssh 끊김·종료·Ctrl+C) 다시 띄워 두고 끝난다"
for sig in HUP TERM INT; do
  # 0 = 설치 스크립트의 프로세스 그룹 전체 (단말이 닫힐 때처럼). 진짜 docker 는 Ctrl+C 를 받으면 신호로 죽지 않고 '실패'로 끝난다
  installed; if [ $sig = INT ]; then echo "trap '' INT; kill -INT 0; exit 1"; else echo "kill -$sig 0"; fi > "$ST/on-up-db"
  if out=$(FAKE_ST="$ST" PATH="$F:$PATH" setsid -w bash "$FB/deploy/airgap/install.sh" --target "$FT" --upgrade 2>&1); then fail "$sig must stop install.sh"; fi
  in_order "$sig" "$STOP" "$UP_DB" "$UP_AGAIN"
  env_is "$sig" POSTGRES_PASSWORD dbsecret; env_is "$sig" WLM_DB_BACKUP_PASSWORD ""   # DB 는 아직 예전 비밀번호만 안다
  [ "$(tail -n 2 "$ST/calls" | head -n 1)" = "compose -f docker-compose.yml $STOP" ] || fail "$sig: the stop must be finished before the start"
  not_called "$sig" "$UP_ALL"
  says "$sig" "api·backup 을 다시 띄웠습니다"
done
# api 를 새로 띄운 뒤(마이그레이션이 돌고 있을 수 있다)에는 api 를 멈추지 않고 backup 만 마저
installed; echo "kill -TERM 0" > "$ST/on-lock"
if out=$(FAKE_ST="$ST" PATH="$F:$PATH" setsid -w bash "$FB/deploy/airgap/install.sh" --target "$FT" --upgrade 2>&1); then fail "TERM must stop install.sh"; fi
[ "$(tail -n 1 "$ST/calls")" = "compose -f docker-compose.yml $UP_AGAIN" ] && [ "$(grep -cxF -- "compose -f docker-compose.yml $STOP" "$ST/calls")" = 1 ] || { cat "$ST/calls" >&2; fail "interrupted while locking: api must not be stopped again"; }
new_db_passwords "interrupted while locking"
# 화면이 열리기를 기다리다 끊으면(가장 흔한 자리) — 출력을 버리는 상태 확인 도중이라도 지금 상태를 말한다
for sig in HUP TERM INT; do
  installed; if [ $sig = INT ]; then echo "trap '' INT; kill -INT 0; exit 1"; else echo "kill -$sig 0"; fi > "$ST/on-health"
  if out=$(FAKE_ST="$ST" PATH="$F:$PATH" setsid -w bash "$FB/deploy/airgap/install.sh" --target "$FT" --upgrade 2>&1); then fail "$sig must stop install.sh"; fi
  [ "$(tail -n 1 "$ST/calls")" = "compose -f docker-compose.yml $UP_AGAIN" ] || { cat "$ST/calls" >&2; fail "$sig while waiting: backup must be started"; }
  says "$sig while waiting" "api·backup 을 다시 띄웠습니다"
done
installed; export FAKE_UP_RC=1                             # 포트가 겹치는 등 — 이유를 알리고, 고장 난 것을 다시 띄우지 않는다
if out=$(full --upgrade); then fail "must stop when api cannot start"; fi
unset FAKE_UP_RC
says "api cannot start" "api 를 띄우지 못했습니다"; not_called "api cannot start" "$UP_AGAIN"
installed; export FAKE_API_RC=1                            # 떴지만 준비되지 않는다 — 백업은 돌게 두고, 다시 실행하라고 알린다
if out=$(full --upgrade); then fail "must stop when api is not ready"; fi
unset FAKE_API_RC
says "api not ready" "기동하지 않았습니다"; says "api not ready" "install.sh --upgrade 로 다시 실행하세요"; called "api not ready" "up -d --no-build --pull never backup"
[ "$(grep -cxF -- "compose -f docker-compose.yml $LOCK" "$ST/calls")" = 0 ] || fail "api not ready: a migration may still run, do not lock"
installed; export FAKE_DUMP_RC=1                           # 디스크가 찼다 — 쓰다 만 덤프를 남기지 않고, 아무것도 멈추기 전에 끝난다
if out=$(full --upgrade); then fail "must stop when the dump fails"; fi
unset FAKE_DUMP_RC
says "dump fails" "DB 백업 실패"; not_called "dump fails" "$STOP"
[ -z "$(ls -A "$FT/backups")" ] || fail "a partial dump was left behind"

echo "  첫 비밀번호: 끊긴 첫 설치를 --upgrade 로 이어 하면 보이고, 쓰던 서버에서는 보이지 않는다"
installed; must "server in use" --upgrade; silent "server in use" "TempPw1"
installed; export FAKE_LOGINS=0; must "nobody logged in" --upgrade; unset FAKE_LOGINS; says "nobody logged in" "TempPw1"

echo "  DB 가 뜨지 않으면 오래 기다리지 않고 멈춘다"
installed; echo starting > "$ST/health"; printf '0\n1\n2\n5\n' > "$ST/restarts"
if out=$(full --upgrade); then fail "must stop when the db keeps restarting"; fi
says "db down" "DB 가 준비되지 않았습니다"; says "db down" "FATAL: from docker logs"; says "db down" "FATAL: from the log file"
env_is "db down" POSTGRES_PASSWORD dbsecret; env_is "db down" WLM_DB_BACKUP_PASSWORD ""
not_called "db down" "$UP_ALL"; not_called "db down" "sh -s"; not_called "db down" "$UP_AGAIN"
[ "$(grep -c 'Health' "$ST/calls")" -lt 10 ] || fail "a restarting db must not be waited for 10 minutes"

echo "  syslog 수신기"
installed; echo "running c-old" > "$ST/collector"          # 떠 있는데 --syslog 를 빠뜨림, 정의는 그대로
must "running collector" --upgrade
says "running collector" "syslog 수신기가 떠 있어 함께 올립니다"
in_order "running collector" "$STOP" "$OPEN" "$UP_API" "$HEALTH" "$LOCK" "$UP_ALL" "$UP_COL" "restart collector"
not_called "running collector" "--profile syslog $UP_ALL"    # 수신기를 api 보다 먼저 바꾸면 모아 둔 syslog 를 버린다
installed; echo "restarting c-old" > "$ST/collector"; : > "$ST/recreate"   # 다시 뜨기를 되풀이하던 것, 정의가 바뀌어 새로 만들어짐
must "restarting collector" --upgrade
in_order "restarting collector" "$HEALTH" "$UP_COL"
not_called "recreated collector" "restart collector"
installed; echo "exited c-old" > "$ST/collector"           # 운영자가 멈춰 둔 것
must "stopped collector" --upgrade
silent "stopped collector" "수신기가 떠 있어"; not_called "stopped collector" "--no-deps collector"
fresh_state; must "new install --syslog" --public-url http://logmon.ci.local:8080 --syslog
in_order "new install --syslog" "$UP_API" "$HEALTH" "$UP_ALL" "$UP_COL"
called "new install --syslog" "--profile syslog $UP_COL"
fresh_state; export FAKE_COLLECTOR_RC=1                    # 514 를 다른 프로그램이 씀 — 첫 관리자 비밀번호는 보여야 한다
must "collector cannot start" --public-url http://logmon.ci.local:8080 --syslog
unset FAKE_COLLECTOR_RC
says "collector cannot start" "[확인 필요] syslog 수신기를 띄우지 못했습니다"; says "collector cannot start" "TempPw1"

echo "  config/ 의 심볼릭 링크: 따라가 쓰지 않고 멈춘다"
victim="$WORK/victim"
installed; echo keep > "$victim"; ln -s "$victim" "$FT/config/dashboards/overview.json.new"
if out=$(full --upgrade); then fail "must stop on a link in config/"; fi
says "link in config" "심볼릭 링크"; says "link in config" "config/dashboards/overview.json.new"
not_called "link in config" "load"; not_called "link in config" "stop"
[ "$(cat "$victim")" = keep ] || fail "install.sh wrote through a link in config/"
out=$(PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$FT" --upgrade 2>&1 || true)
says "preflight, link in config" "[실패] config/ 에 심볼릭 링크"
# 점검한 뒤에(이미지를 불러오고 덤프를 뜨는 동안) 심은 링크 — api 를 멈춘 다음 한 번 더 본다
installed; echo keep > "$victim"
printf 'ln -s "%s" "%s/config/alerts.yaml.new"; echo x > "%s/config/alerts.yaml"\n' "$victim" "$FT" "$FT" > "$ST/on-stop"
if out=$(full --upgrade); then fail "must stop on a link planted during the upgrade"; fi
says "late link" "api 는 멈춰 있습니다"
[ "$(cat "$victim")" = keep ] || fail "install.sh wrote through a link planted during the upgrade"
not_called "late link" "$UP_DB"

if [ "$(id -u)" = 0 ]; then
  echo "  소유자: config/ 가 다른 디스크로 가는 링크여도 그 안을, archive/ 안에 심은 링크가 가리키는 호스트 파일은 그대로"
  installed; echo keep > "$victim"; ln -s "$victim" "$FT/archive/x"
  mv "$FT/config" "$WORK/cfg"; ln -s "$WORK/cfg" "$FT/config"
  must "linked config" --upgrade
  [ "$(stat -c %u "$WORK/cfg/alerts.yaml")" = 10001 ] || fail "files added to a linked config/ must belong to the api user"
  [ "$(stat -c %u "$victim")" = 0 ] || fail "install.sh changed the owner of a host file behind a link in archive/"
fi

echo "  .env 에 쓰기: 어떤 글자든 그대로"
(
  # shellcheck source=../../deploy/db/lib.sh
  . "$REPO/deploy/db/lib.sh"
  TARGET="$WORK/envset"; mkdir -p "$TARGET"
  # shellcheck disable=SC2016
  for v in 'a|b&c\d/e' '$HOME `id` "q" '\''s'\''' '\1\n&&||' '한글 #x' ''; do
    printf 'A=1\nKEY=old\nKEY2=keep\n' > "$TARGET/.env"
    env_set KEY "$v"; env_set NEWKEY "$v"
    printf 'A=1\nKEY=%s\nKEY2=keep\nNEWKEY=%s\n' "$v" "$v" > "$TARGET/want"
    [ "$(cat "$TARGET/.env")" = "$(cat "$TARGET/want")" ] || fail "env_set '$v': $(cat "$TARGET/.env")"
    [ "$(env_raw KEY)" = "$v" ] || fail "env_raw '$v'"
  done
  # 계정 이름이 든 비밀번호는 DB 가 거부한다 — 이름이 16진 글자여도 넣지 않는다
  printf 'POSTGRES_USER="a"   # 이름\n' > "$TARGET/.env"
  for _ in 1 2 3 4 5; do v=$(new_password); [[ $v =~ ^[0-9b-f]{48}$ ]] || fail "new_password must not contain the account name"; done
)

echo "== rotate-password.sh (docker 흉내)"
installed; must "before rotate" --upgrade
OLD_PW=$(cat "$ST/db-app"); : > "$ST/calls"; : > "$ST/sed-args"
rotate() { FAKE_ST="$ST" PATH="$F:$PATH" bash "$FT/deploy/db/rotate-password.sh" "$@" 2>&1; }
out=$(rotate) || { echo "$out" >&2; cat "$ST/calls" >&2; fail "rotate-password.sh failed"; }
in_order "rotate" "$STOP" "$UP_DB" "$LOCK" "$UP_AGAIN" "$HEALTH"; new_db_passwords "rotate"
[ "$OLD_PW" != "$(cat "$ST/db-app")" ] || fail "rotate: the password must change"
[ "$(stat -c %a "$FT/.env")" = 600 ] || fail "rotate: .env must stay 600"
says "rotate" "완료"; silent "rotate" "$(cat "$ST/db-app")"
OLD_PW=$(cat "$ST/db-app"); OLD_BAK=$(cat "$ST/db-bak"); : > "$ST/calls"
if out=$(FAKE_LOCK_RC=1 rotate); then fail "rotate must fail when harden.sh fails"; fi
env_is "rotate fails" POSTGRES_PASSWORD "$OLD_PW"; env_is "rotate fails" WLM_DB_BACKUP_PASSWORD "$OLD_BAK"
says "rotate fails" "비밀번호를 바꾸지 못했습니다"; says "rotate fails" "api·backup 을 다시 띄웠습니다"; called "rotate fails" "$UP_AGAIN"
if out=$(FAKE_ST="$ST" PATH="$F:$PATH" bash "$FB/deploy/db/rotate-password.sh" 2>&1); then fail "rotate must refuse the bundle folder"; fi
says "rotate in the bundle folder" "설치 폴더"

echo "== 사전 점검: firewalld·ufw 는 Docker 포트를 막지 못한다"
printf '#!/bin/sh\necho "8080/tcp 6977/tcp"\n' > "$WORK/bin/firewall-cmd"; chmod +x "$WORK/bin/firewall-cmd"
out=$(FAKE_ACTIVE=firewalld PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" 2>&1 || true)
says "firewalld, no address option = plain" "열리지 않은 포트: 6976/tcp"
out=$(FAKE_ACTIVE=firewalld PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" --public-url https://logmon.ci.local:8080 2>&1 || true)
says "firewalld" "[통과] firewalld: 필요한 포트가 열려 있음"; says "firewalld" "[확인] firewalld 규칙은 Docker 가 게시한 포트"; says "firewalld" "DOCKER-USER"
out=$(PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$WORK/target" 2>&1 || true)
silent "no OS firewall" "DOCKER-USER"
# 업그레이드는 주소 옵션 없이 돌린다 — 설치된 .env 의 포트를 본다 (평문 서버에 6977 을 열라고 했다)
upgrade_ports() { out=$(FAKE_ACTIVE=firewalld PATH="$WORK/bin:$PATH" bash "$BU/deploy/airgap/preflight.sh" --target "$FT" --upgrade 2>&1 || true); }
installed; upgrade_ports                                   # 평문, 포트 줄이 없는 .env = 기본값
says "upgrade, plain" "열리지 않은 포트: 6976/tcp"; silent "upgrade, plain" "6977"
installed; printf 'WLM_TLS=off   # 평문\r\nWLM_PORT=8088      # 화면\r\nWLM_INGEST_PORT=7976\r\n' >> "$FT/.env"; upgrade_ports
says "upgrade, own ports" "열리지 않은 포트: 8088/tcp 7976/tcp ("; silent "upgrade, own ports" "6977"
installed; printf 'WLM_TLS=on\n' >> "$FT/.env"; upgrade_ports
says "upgrade, TLS" "[통과] firewalld: 필요한 포트가 열려 있음 (8080/tcp 6977/tcp)"
installed; printf 'WLM_TLS=on\nWLM_INGEST_TLS_PORT=7977\n' >> "$FT/.env"; upgrade_ports
says "upgrade, own TLS port" "열리지 않은 포트: 7977/tcp ("
# DB 를 다른 디스크에 둔 서버: --pgdata 없이 돌려도 기록한 폴더를 잰다 (Docker 디스크에 DB 몫 10GB 까지 요구해 [실패]가 났다)
installed; upgrade_ports; says "upgrade, DB on the Docker disk" "Docker 데이터(이미지 + DB)"
installed; printf 'WLM_PGDATA_DIR=%s\n' "$WORK/pgdata-rec" >> "$FT/.env"; upgrade_ports
says "upgrade, recorded pgdata" "DB 데이터 (--pgdata) $WORK/pgdata-rec"; silent "upgrade, recorded pgdata" "이미지 + DB"

echo "== make-bundle.sh (docker 흉내): 들어가는 파일과 판 기록"
: > "$ST/calls"
out=$(FAKE_ST="$ST" PATH="$F:$PATH" bash "$REPO/deploy/airgap/make-bundle.sh" --out "$WORK/dist" --no-agent-download --no-docker 2>&1) || { echo "$out" >&2; fail "make-bundle.sh failed"; }
grep -q -- '^buildx build --pull --no-cache ' "$ST/calls" || fail "the api image must be built from a fresh base without cache"
grep -q '^pull .* python:' "$ST/calls" || fail "the base image must be pulled (its digest is recorded)"
mkdir "$WORK/ub"; tar -xzf "$WORK"/dist/log-monitor-*.tar.gz -C "$WORK/ub" --strip-components=1
for f in deploy/db/harden.sh deploy/db/check.sh deploy/db/lib.sh deploy/db/rotate-password.sh deploy/backup/backup.sh deploy/airgap/files.sh deploy/airgap/install.sh collector/collector.yaml docker-compose.yml .env.example VERSION; do
  [ -s "$WORK/ub/$f" ] || fail "bundle: $f is missing"
done
[ ! -e "$WORK/ub/.env" ] || fail "bundle must not contain .env"
grep -qx 'WLM_API_IMAGE=' <(sed 's/\r$//' "$WORK/ub/.env.example") || fail "bundle: WLM_API_IMAGE in .env.example must be empty (install.sh fills it)"
[ "$(diff <(sed 's/\r$//' "$REPO/.env.example") <(sed 's/\r$//' "$WORK/ub/.env.example") | grep -c '^[<>]')" = 2 ] || fail "bundle: only WLM_API_IMAGE of .env.example may differ"
# 묶음의 compose 파일은 이미지 이름이 없으면 멈춘다 — 그 줄 말고는 저장소의 파일과 같다
diff <(sed 's/\r$//' "$REPO/docker-compose.yml") <(sed 's/\r$//' "$WORK/ub/docker-compose.yml") > "$WORK/compose.diff" && fail "bundle: docker-compose.yml has no guard"
[ "$(grep -c '^[<>]' "$WORK/compose.diff")" = 2 ] && grep -q '^> *image: ${WLM_API_IMAGE:?' "$WORK/compose.diff" || { cat "$WORK/compose.diff" >&2; fail "bundle: only the image line of docker-compose.yml may differ"; }
# 진짜 compose 로: 데몬이 없어도 되는 명령만. 묶음 폴더에서는 up 이 데몬에 닿기 전에 멈추고, .env 가 있는 폴더에서는 그대로 읽힌다
if docker compose version >/dev/null 2>&1; then
  real() { (cd "$WORK/ub" && env -u WLM_API_IMAGE DOCKER_HOST=tcp://127.0.0.1:9 docker compose -f docker-compose.yml "$@" 2>&1); }
  for e in "without .env" "with .env copied from .env.example"; do
    for c in "up -d --no-build --pull never" "down" "config --images"; do
      # shellcheck disable=SC2086
      if out=$(real $c); then fail "bundle folder $e: 'docker compose $c' must stop"; fi
      grep -q "설치 폴더(install.sh 의 --target" <<<"$out" || { echo "$out" >&2; fail "bundle folder $e: 'docker compose $c' must say where to run it"; }
    done
    cp "$WORK/ub/.env.example" "$WORK/ub/.env"
  done
  printf 'WLM_API_IMAGE=log-monitor-api:9.9.9\n' > "$WORK/ub/.env"
  out=$(real --profile syslog config --images) || { echo "$out" >&2; fail "installed folder: compose must read the file"; }
  grep -qx 'log-monitor-api:9.9.9' <<<"$out" || { echo "$out" >&2; fail "installed folder: wrong image"; }
  rm "$WORK/ub/.env"
  # install.sh·preflight.sh 가 묶음 폴더에서 볼륨 이름을 읽는 길
  [ "$( (cd "$WORK/ub" && WLM_API_IMAGE=x docker compose -f docker-compose.yml config) | (. "$REPO/deploy/airgap/pgdata.sh"; pgdata_name_from_config))" = log-monitor_pgdata ] || fail "volume name from the bundle's compose file"
elif [ -n "${CI:-}" ]; then fail "docker compose is needed on CI"
else echo "  (docker compose 가 없어 묶음 폴더에서 멈추는지는 건너뜀)"; fi
I="$WORK/ub/images/IMAGES.txt"
for l in "postgres:17.12-alpine3.25 sha256:id" "PG_VERSION=17.12" "FLUENT_BIT_VERSION=5.2.2" "PYTHON_VERSION=3.13.9" "digest postgres:17.12-alpine3.25 postgres@sha256:0123"; do
  grep -qxF -- "$l" "$I" || { cat "$I" >&2; fail "IMAGES.txt: no line '$l'"; }
done
grep -q '^digest python:[^ ]* python@sha256:' "$I" || { cat "$I" >&2; fail "IMAGES.txt: base image digest missing"; }
grep -q '^openssl' "$WORK/ub/images/OS-PACKAGES.txt" || fail "OS-PACKAGES.txt missing"
(cd "$WORK/ub" && sha256sum --quiet -c SHA256SUMS) || fail "bundle checksums"

echo "Docker 오프라인 설치·사전 점검 시험 통과"
