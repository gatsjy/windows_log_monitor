#!/usr/bin/env bash
# 서버 설치의 Docker 오프라인 설치(deploy/airgap/docker-offline.sh, install.sh --install-docker)와 사전 점검(preflight.sh) 시험.
#   bash tools/ci/test_airgap_docker.sh
# 실제 Docker 를 쓰지 않는다: 설치는 임시 루트(ROOT 접두)에 파일을 놓는 데까지, install.sh 는 docker 를 흉내 내 첫 단계 판단만.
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
mkdir -p "$BU/deploy/airgap" "$BU/images"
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

echo "Docker 오프라인 설치·사전 점검 시험 통과"
