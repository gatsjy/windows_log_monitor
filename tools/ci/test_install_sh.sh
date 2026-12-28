#!/usr/bin/env bash
# CI(B-06): agent/linux/install.sh 를 실제로 돌려 본다 (컨테이너 안, root, systemctl·Fluent Bit 은 흉내).
#   docker run --rm -v "$PWD:/repo:ro" -v /tmp/agent-render:/render:ro rockylinux/rockylinux:9 bash /repo/tools/ci/test_install_sh.sh
# 지우기의 '실행 중인 Fluent Bit' 경우 일부(가둔 서비스·컨테이너·바인드 마운트)는 마운트 네임스페이스를 만들어야 한다:
#   --cap-add SYS_ADMIN --security-opt apparmor=unconfined (docker 기본 AppArmor 가 mount 를 막는다). 없으면 건너뛰고,
#   REQUIRE_NS=1 이면 건너뛰지 않고 실패한다(CI)
# /render 는 tools/ci/render_agent_configs.py 의 출력 — 설치 스크립트가 만든 설정이 그 재구현과 바이트까지 같아야 한다.
# openssl 이 있는 이미지(Rocky)와 없는 이미지(Debian slim) 둘 다에서 돈다. 패키지는 Rocky 는 rpm 흉내, Debian 은 진짜 dpkg.
set -euo pipefail

REPO=${REPO:-/repo}
RENDER=${RENDER:-/render}
FIX="$REPO/tools/ci/fixtures/ci-ca.crt"
WORK=$(mktemp -d)
fail() { echo "FAIL: $*" >&2; exit 1; }
same() { [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }   # cmp 가 없는 이미지도 있다 (Rocky 최소 이미지)

# 흉내: Fluent Bit 실행 파일, systemctl (서비스 등록은 확인하지 않는다)
mkdir -p /opt/fluent-bit/bin /etc/systemd/system
printf '#!/bin/sh\nexit 0\n' > /opt/fluent-bit/bin/fluent-bit
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl
chmod +x /opt/fluent-bit/bin/fluent-bit /usr/local/bin/systemctl
cp -r "$REPO/agent/linux" "$WORK/pkg"
cd "$WORK/pkg"
SHA=$(python3 "$REPO/tools/ci/render_agent_configs.py" --ca-sha256 "$FIX" 2>/dev/null || true)
if [ -z "$SHA" ]; then   # 이미지에 python3 가 없으면 같은 방법(첫 블록 base64 → sha256)으로
  SHA=$(sed -n '/BEGIN CERT/,/END CERT/p' "$FIX" | sed '1d;$d' | tr -d '\r\n' | base64 -d | sha256sum | cut -d' ' -f1)
fi
run() { env AGENT_HOST=ci-agent "$@" ./install.sh logmon.ci.local ${PORT_ARG[@]+"${PORT_ARG[@]}"} ci-test-key; }
reset() { rm -rf /etc/wlm-agent; }
HAS_OPENSSL=0
command -v openssl >/dev/null 2>&1 && HAS_OPENSSL=1
echo "== install.sh 실행 시험 (openssl: $HAS_OPENSSL)"

# 1) 평문: 렌더 스크립트의 linux.yaml 과 같다
reset; PORT_ARG=(6976)
run >/dev/null || fail "plain install"
same /etc/wlm-agent/fluent-bit.yaml "$RENDER/linux.yaml" || fail "plain config differs from linux.yaml"
[ ! -e /etc/wlm-agent/ca.crt ] || fail "plain install must not install a CA"

# 2) TLS (포트를 비우면 TLS 기본 6977, 지문 일치): linux-tls.yaml 과 같다
reset; PORT_ARG=("")
run TLS_CA_FILE="$FIX" TLS_SERVER_NAME=logmon.ci.internal TLS_CA_SHA256="$SHA" >/dev/null || fail "tls install"
same /etc/wlm-agent/fluent-bit.yaml "$RENDER/linux-tls.yaml" || fail "tls config differs from linux-tls.yaml"
same /etc/wlm-agent/ca.crt <(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$FIX" | tr -d '\r') \
  || fail "installed CA differs from the fixture certificate"
[ "$(stat -c %a /etc/wlm-agent/fluent-bit.yaml)" = 600 ] || fail "config must be 600 (API key)"
[ "$(stat -c %a /etc/wlm-agent/ca.crt)" = 644 ] || fail "CA must be 644"
# 같은 파일(설치된 CA)로 다시 실행해도 된다
run TLS_CA_FILE=/etc/wlm-agent/ca.crt TLS_SERVER_NAME=logmon.ci.internal >/dev/null || fail "re-run with the installed CA"

# 3) CA 파일에 개인키·CRLF 가 섞여도 PC 에는 인증서만
reset; PORT_ARG=(""); { cat "$FIX"; printf -- '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n'; } | sed 's/$/\r/' > "$WORK/mixed.crt"
run TLS_CA_FILE="$WORK/mixed.crt" TLS_SERVER_NAME=logmon.ci.internal TLS_CA_SHA256="$SHA" >/dev/null || fail "mixed CA file"
! grep -q "PRIVATE KEY" /etc/wlm-agent/ca.crt || fail "private key copied to the PC"
! grep -q $'\r' /etc/wlm-agent/ca.crt || fail "CR left in the CA"

# 4) 실패해야 하는 경우 — 설정을 쓰지 않고 멈춘다
must_fail() {  # 이름 기대문구 env...
  local name=$1 want=$2; shift 2
  reset
  local out
  if out=$(run "$@" 2>&1); then fail "$name: must fail"; fi
  grep -q -- "$want" <<<"$out" || { echo "$out" >&2; fail "$name: wrong message (want '$want')"; }
  [ ! -e /etc/wlm-agent/fluent-bit.yaml ] || fail "$name: config written"
}
must_fail "다른 CA 지문" "서버가 묶어 준 것과 다릅니다" TLS_CA_FILE="$FIX" TLS_SERVER_NAME=logmon.ci.internal TLS_CA_SHA256="$(printf '0%.0s' {1..64})"
must_fail "PEM 아님" "PEM" TLS_CA_FILE=/etc/hostname TLS_SERVER_NAME=logmon.ci.internal
printf -- '-----BEGIN CERTIFICATE-----\n@@@@ not base64 @@@@\n-----END CERTIFICATE-----\n' > "$WORK/broken.crt"
must_fail "깨진 base64" "깨졌습니다" TLS_CA_FILE="$WORK/broken.crt" TLS_SERVER_NAME=logmon.ci.internal
reset
if out=$(env AGENT_HOST=ci-agent TLS_CA_FILE="$FIX" ./install.sh 10.0.0.10 "" ci-test-key 2>&1); then fail "IP host without TLS_SERVER_NAME must fail"; fi
grep -q "TLS_SERVER_NAME" <<<"$out" || fail "IP host: wrong message"
for bad in 'a|b.corp' 'a&b.corp' 'a\b.corp' 'x.corp; rm' '10.0.0.1' '*.corp.local' $'x.corp\n  tls: off'; do
  must_fail "이름 '$bad'" "DNS 이름이 아닙니다" TLS_CA_FILE="$FIX" TLS_SERVER_NAME="$bad"
done
if [ "$HAS_OPENSSL" = 1 ]; then
  # CA 가 아닌 인증서(server.crt 를 잘못 줌)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/leaf.key" -out "$WORK/leaf.crt" \
    -subj /CN=leaf -days 30 -addext basicConstraints=critical,CA:FALSE >/dev/null 2>&1
  must_fail "CA 아님" "CA 인증서가 아닙니다" TLS_CA_FILE="$WORK/leaf.crt" TLS_SERVER_NAME=logmon.ci.internal
else
  reset; PORT_ARG=("")
  out=$(run TLS_CA_FILE="$FIX" TLS_SERVER_NAME=logmon.ci.internal TLS_CA_SHA256="$SHA" 2>&1) || fail "tls install without openssl"
  grep -q "openssl 이 없어" <<<"$out" || fail "missing openssl must be reported"
fi

# 4b) Fluent Bit 패키지 (설치 묶음의 packages/ — install-configured.sh 가 FLUENT_BIT_PACKAGES 로 넘긴다):
#     이 서버의 패키지 관리자·아키텍처에 맞는 것 하나, 여럿이면 배포판 표시로 고르고, 설치했으면 지우기용 표시를 남긴다.
#     Debian 은 진짜 .deb(dpkg-deb 로 만든 대역)를 진짜 dpkg 로 설치·삭제하고, Rocky 는 rpmbuild 가 없어 rpm 을 흉내 낸다.
OS_VERSION_ID=$(. /etc/os-release; echo "${VERSION_ID:-}")
OS_CODENAME=$(. /etc/os-release; echo "${VERSION_CODENAME:-}")
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' dpkg 2>/dev/null | grep -q 'ok installed'; then
  PKG_KIND=deb; ARCH=$(dpkg --print-architecture)
  case "$ARCH" in amd64) OTHER_ARCH=arm64 ;; *) OTHER_ARCH=amd64 ;; esac
  TAG=${OS_CODENAME:?no VERSION_CODENAME}; OTHER_TAG=oldstable
  name_for() { echo "fluent-bit_4.0.14${2:+_$2}_$1.deb"; }   # 아키텍처 [배포판]
  d="$WORK/debroot"; mkdir -p "$d/DEBIAN" "$d/opt/fluent-bit/bin"
  # 실행 파일은 진짜 프로그램(bash 사본) — 지우기 시험이 '그 Fluent Bit 을 실행 중인 프로세스'를 띄운다 (스크립트면
  # /proc/PID/exe 가 sh 이고, Rocky 의 coreutils 는 한 파일이 이름으로 동작을 골라 이름을 바꾸면 바로 끝난다)
  cp "$(command -v bash)" "$d/opt/fluent-bit/bin/fluent-bit"; chmod 755 "$d/opt/fluent-bit/bin/fluent-bit"
  # (Provides: 다른 패키지가 그 이름에 의존하는 경우 — 지우기 시험)
  printf 'Package: fluent-bit\nVersion: 4.0.14\nArchitecture: %s\nProvides: wlm-ci-fb-virt\nMaintainer: CI <ci@example.invalid>\nDescription: CI stand-in for the Fluent Bit package\n' \
    "$ARCH" > "$d/DEBIAN/control"
  # 제거 스크립트: /run/wlm-ci-prerm-fails 가 있으면 지우기를 거절한다 (지우기 시험 — 패키지 관리자가 말한 까닭을 보여 주는지)
  printf '#!/bin/sh\nif [ "$1" = remove ] && [ -e /run/wlm-ci-prerm-fails ]; then echo "wlm-ci: removal refused" >&2; exit 1; fi\nexit 0\n' > "$d/DEBIAN/prerm"
  chmod 755 "$d/DEBIAN/prerm"
  dpkg-deb --build --root-owner-group "$d" "$WORK/real.deb" >/dev/null
  # 같은 패키지의 새 판: 그 자리에서 올리면 실행 중인 파일이 새 파일로 바뀐다 (지우기 시험)
  sed -i 's/^Version: 4.0.14$/Version: 4.0.15/' "$d/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$d" "$WORK/newer.deb" >/dev/null
  sed -i 's/^Version: 4.0.15$/Version: 4.0.14/' "$d/DEBIAN/control"
  # 이 서버에 없는 의존 패키지가 있는 것: dpkg -i 가 풀어 놓기만 하고 실패한다
  sed -i 's/^Description:/Depends: wlm-ci-missing-dependency\nDescription:/' "$d/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$d" "$WORK/needs-dep.deb" >/dev/null
  # 이 Fluent Bit 에 의존하는 다른 패키지 (지우기 시험)
  dd="$WORK/dependent"; mkdir -p "$dd/DEBIAN"
  printf 'Package: wlm-ci-needs-fb\nVersion: 1.0\nArchitecture: all\nDepends: fluent-bit\nMaintainer: CI <ci@example.invalid>\nDescription: CI package that depends on fluent-bit\n' > "$dd/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$dd" "$WORK/dependent.deb" >/dev/null
  # 대안으로 의존하는 것('wlm-ci-missing | fluent-bit' — dpkg 는 대안 묶음 전체를 적어 fluent-bit 이 뒤에 온다)
  sed -i -e 's/^Package: wlm-ci-needs-fb$/Package: wlm-ci-alt-fb/' -e 's/^Depends: fluent-bit$/Depends: wlm-ci-missing | fluent-bit/' "$dd/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$dd" "$WORK/alt-dependent.deb" >/dev/null
  # 미리 의존하는 것(Pre-Depends — dpkg 의 제거 확인은 이것도 ' X depends on fluent-bit' 로 적는다, Debian 12 실측)
  sed -i -e 's/^Package: wlm-ci-alt-fb$/Package: wlm-ci-pre-fb/' -e 's/^Depends: wlm-ci-missing | fluent-bit$/Pre-Depends: fluent-bit/' "$dd/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$dd" "$WORK/pre-dependent.deb" >/dev/null
  # 이 Fluent Bit 이 Provides 하는 이름에 의존하는 것(줄에 fluent-bit 글자가 없다)
  sed -i -e 's/^Package: wlm-ci-pre-fb$/Package: wlm-ci-virt-fb/' -e 's/^Pre-Depends: fluent-bit$/Depends: wlm-ci-fb-virt/' "$dd/DEBIAN/control"
  dpkg-deb --build --root-owner-group "$dd" "$WORK/virt-dependent.deb" >/dev/null
  pkg_depend() { dpkg -i "$WORK/${1:-dependent}.deb" >/dev/null || fail "dpkg -i of the dependent package"; }
  pkg_undepend() {
    local p
    for p in wlm-ci-needs-fb wlm-ci-alt-fb wlm-ci-pre-fb wlm-ci-virt-fb; do
      if dpkg-query -W "$p" >/dev/null 2>&1; then dpkg --purge "$p" >/dev/null 2>&1 || fail "dpkg --purge $p"; fi
    done
  }
  real_pkg() { cp "$WORK/real.deb" "$1"; }
  pkg_installed() { dpkg-query -W -f='${Status}' fluent-bit 2>/dev/null | grep -q 'ok installed'; }
  pkg_reset() { if dpkg-query -W fluent-bit >/dev/null 2>&1; then dpkg --purge fluent-bit >/dev/null 2>&1 || fail "dpkg --purge"; fi; }
  pkg_add_unmarked() { rm -f /opt/fluent-bit/bin/fluent-bit; dpkg -i "$WORK/real.deb" >/dev/null || fail "dpkg -i"; }
  installed_from() { pkg_installed; }   # 진짜 dpkg: 맞지 않는 파일(가짜 내용)을 골랐으면 설치가 실패한다
  : > /tmp/pkg.log
else
  PKG_KIND=rpm; ARCH=$(uname -m)
  case "$ARCH" in x86_64) OTHER_ARCH=aarch64 ;; *) OTHER_ARCH=x86_64 ;; esac
  TAG="el${OS_VERSION_ID%%.*}"; OTHER_TAG="el$(( ${OS_VERSION_ID%%.*} - 1 ))"
  name_for() { echo "fluent-bit-4.0.14-1${2:+.$2}.$1.rpm"; }
  # 흉내: -Uvh 는 패키지를 '설치'(표시·실행 파일), -q/-e fluent-bit 은 그 표시로. 부른 명령은 /tmp/pkg.log 에.
  # -e --test 는 /run/fake-pkg/needed-by 에 적힌 패키지가 의존한다고 답하고, /run/wlm-ci-prerm-fails 가 있으면 -e 가 거절한다
  cat > /usr/local/bin/rpm <<'EOF'
#!/bin/sh
echo "rpm $*" >> /tmp/pkg.log
case "$1" in
  -Uvh) mkdir -p /run/fake-pkg /opt/fluent-bit/bin && : > /run/fake-pkg/fluent-bit
        cp "$(command -v bash)" /opt/fluent-bit/bin/fluent-bit && chmod +x /opt/fluent-bit/bin/fluent-bit ;;
  -q) [ "$2" = fluent-bit ] && [ -e /run/fake-pkg/fluent-bit ] ;;
  -e) if [ "$2" = --test ]; then
        [ "$3" = fluent-bit ] || exit 1
        if [ -s /run/fake-pkg/needed-by ]; then
          { echo "error: Failed dependencies:"; printf '\tfluent-bit is needed by (installed) %s\n' "$(cat /run/fake-pkg/needed-by)"; } >&2
          exit 1
        fi
        exit 0
      fi
      [ "$2" = fluent-bit ] || exit 1
      if [ -e /run/wlm-ci-prerm-fails ]; then echo "error: %preun(fluent-bit-4.0.14-1) scriptlet failed: wlm-ci: removal refused" >&2; exit 1; fi
      rm -f /run/fake-pkg/fluent-bit /opt/fluent-bit/bin/fluent-bit ;;
  *) exit 1 ;;
esac
EOF
  chmod +x /usr/local/bin/rpm
  pkg_depend() { echo "wlm-ci-needs-fb-1.0-1.$TAG.noarch" > /run/fake-pkg/needed-by; }
  pkg_undepend() { rm -f /run/fake-pkg/needed-by; }
  real_pkg() { echo rpm > "$1"; }
  pkg_installed() { [ -e /run/fake-pkg/fluent-bit ]; }
  pkg_reset() { rm -f /run/fake-pkg/fluent-bit; }
  pkg_add_unmarked() { : > /run/fake-pkg/fluent-bit; }
  installed_from() { pkg_installed && grep -q -- "-Uvh .*/$1\$" /tmp/pkg.log; }
  : > /tmp/pkg.log
fi
# 패키지 종류 판단을 되돌린 변형('rpm 명령이 있으면 rpm', 'dpkg-query 가 있으면 deb')을 잡는 대역: deb 계열에는 설치하지
# 못하는 rpm 명령을, rpm 계열에는 dpkg 를 모르는 dpkg-query·dpkg 를 둔다 (CI 이미지는 둘 중 하나만 가짐). 지우기 시험 전에 치운다.
if [ "$PKG_KIND" = deb ]; then
  printf '#!/bin/sh\necho "rpm $*" >> /tmp/pkg.log\nexit 1\n' > /usr/local/bin/rpm
  chmod +x /usr/local/bin/rpm
else
  printf '#!/bin/sh\necho "dpkg-query: no packages found matching $*" >&2\nexit 1\n' > /usr/local/bin/dpkg-query
  printf '#!/bin/sh\necho "dpkg $*" >> /tmp/pkg.log\nexit 1\n' > /usr/local/bin/dpkg
  chmod +x /usr/local/bin/dpkg-query /usr/local/bin/dpkg
fi
fb_stub() { mkdir -p /opt/fluent-bit/bin; [ -x /opt/fluent-bit/bin/fluent-bit ] || { printf '#!/bin/sh\nexit 0\n' > /opt/fluent-bit/bin/fluent-bit; chmod +x /opt/fluent-bit/bin/fluent-bit; }; }
decoy() { echo "not a package" > "$1"; }
pkgdir() {  # 새 폴더 이름: 그 안에 파일을 만든다
  rm -rf "$WORK/$1"; mkdir -p "$WORK/$1"; echo "$WORK/$1"
}
mkdir -p /run/fake-pkg
echo "== 패키지 고르기 ($PKG_KIND, $ARCH, $TAG)"
pkg_case() {  # 이름 폴더 [기대 파일]: Fluent Bit 없이 설치 → 그 파일로 설치되고 표시가 남는다 (기대 파일이 없으면 실패해야 함 + 기대문구)
  local name=$1 dir=$2 want=${3:-} msg=${4:-} out
  reset; pkg_reset; rm -f /opt/fluent-bit/bin/fluent-bit; : > /tmp/pkg.log; PORT_ARG=(6976)
  if [ -n "$want" ]; then
    out=$(run FLUENT_BIT_PACKAGES="$dir" 2>&1) || { echo "$out" >&2; fail "$name: install"; }
    installed_from "$want" || { echo "$out" >&2; cat /tmp/pkg.log >&2; fail "$name: not installed from $want"; }
    [ "$(cat /etc/wlm-agent/fluent-bit-package 2>/dev/null)" = fluent-bit ] || fail "$name: bundle mark missing"
  else
    if out=$(run FLUENT_BIT_PACKAGES="$dir" 2>&1); then fail "$name: must fail"; fi
    grep -q -- "$msg" <<<"$out" || { echo "$out" >&2; fail "$name: wrong message (want '$msg')"; }
    ! pkg_installed || fail "$name: package installed"
    [ ! -e /etc/wlm-agent/fluent-bit.yaml ] && [ ! -e /etc/wlm-agent/fluent-bit-package ] || fail "$name: config or mark written"
  fi
}
# 다른 종류·다른 아키텍처가 이름순으로 앞에 있어도 맞는 것 (예전: 첫 .rpm 을 그대로 설치 → Debian 에서 127)
p=$(pkgdir mixed)
if [ "$PKG_KIND" = deb ]; then decoy "$p/fluent-bit-4.0.14-1.x86_64.rpm"; else decoy "$p/fluent-bit_4.0.14_amd64.deb"; fi
decoy "$p/$(name_for "$OTHER_ARCH")"; real_pkg "$p/$(name_for "$ARCH")"
pkg_case "mixed bundle" "$p" "$(name_for "$ARCH")"
# 같은 종류·아키텍처가 여럿이면 배포판 표시가 이 서버와 같은 것
p=$(pkgdir tagged); decoy "$p/$(name_for "$ARCH" "$OTHER_TAG")"; real_pkg "$p/$(name_for "$ARCH" "$TAG")"
pkg_case "distribution tag" "$p" "$(name_for "$ARCH" "$TAG")"
# 맞는 것이 없거나, 여럿인데 표시로 가를 수 없으면 아무것도 설치하지 않고 멈춘다
p=$(pkgdir none); decoy "$p/$(name_for "$OTHER_ARCH")"
pkg_case "no match" "$p" "" "맞는 Fluent Bit 패키지가 없습니다"
p=$(pkgdir many); decoy "$p/$(name_for "$ARCH")"; decoy "$p/$(name_for "$ARCH" other)"
pkg_case "ambiguous" "$p" "" "여럿입니다"
# 설정 값이 틀리면 패키지를 설치하기 전에 멈춘다
p=$(pkgdir mixed2); real_pkg "$p/$(name_for "$ARCH")"
reset; pkg_reset; rm -f /opt/fluent-bit/bin/fluent-bit; PORT_ARG=(6976)
if out=$(run FLUENT_BIT_PACKAGES="$p" TLS_CA_FILE="$FIX" TLS_SERVER_NAME='bad name' 2>&1); then fail "bad TLS name with packages: must fail"; fi
grep -q "DNS 이름이 아닙니다" <<<"$out" || { echo "$out" >&2; fail "bad TLS name with packages: wrong message"; }
! pkg_installed && [ ! -e /etc/wlm-agent/fluent-bit-package ] || fail "bad TLS name: package installed before the settings were checked"
# 패키지 폴더가 비었으면 예전처럼 'Fluent Bit 이 없습니다'
p=$(pkgdir empty)
pkg_case "empty folder" "$p" "" "Fluent Bit 이 없습니다"
# Fluent Bit 이 이미 있으면 패키지를 건드리지 않고 표시도 남기지 않는다
reset; pkg_reset; fb_stub; : > /tmp/pkg.log; PORT_ARG=(6976)
p=$(pkgdir present); real_pkg "$p/$(name_for "$ARCH")"
run FLUENT_BIT_PACKAGES="$p" >/dev/null || fail "existing Fluent Bit with packages"
! pkg_installed && [ ! -s /tmp/pkg.log ] && [ ! -e /etc/wlm-agent/fluent-bit-package ] || fail "existing Fluent Bit: package touched or marked"
# 이름이 fluent-bit 인 것만 고른다: 같은 폴더의 의존 패키지(이 서버의 배포판 표시가 붙음)나 debuginfo 가 골라지면 안 된다
p=$(pkgdir deps); real_pkg "$p/$(name_for "$ARCH")"
if [ "$PKG_KIND" = deb ]; then decoy "$p/libyaml-0-2_0.2.5-1_${TAG}_$ARCH.deb"; else decoy "$p/libyaml-0.2.5-7.$TAG.$ARCH.rpm"; fi
pkg_case "dependency package next to it" "$p" "$(name_for "$ARCH")"
p=$(pkgdir debug); real_pkg "$p/$(name_for "$ARCH")"
if [ "$PKG_KIND" = deb ]; then decoy "$p/fluent-bit-dbgsym_4.0.14_$ARCH.deb"; else decoy "$p/fluent-bit-debuginfo-4.0.14-1.$ARCH.rpm"; fi
pkg_case "debug package next to it" "$p" "$(name_for "$ARCH")"
# 패키지로 설치돼 있는데 실행 파일만 없으면 덮어 설치하지 않는다 (표시를 남길 수 없고, 실패해 되돌리면 그 패키지까지 지움)
p=$(pkgdir had); real_pkg "$p/$(name_for "$ARCH")"
reset; pkg_reset; pkg_add_unmarked; rm -f /opt/fluent-bit/bin/fluent-bit; : > /tmp/pkg.log; PORT_ARG=(6976)
if out=$(run FLUENT_BIT_PACKAGES="$p" 2>&1); then fail "installed package without its executable: must fail"; fi
grep -q "설치돼 있지만" <<<"$out" || { echo "$out" >&2; fail "installed package without its executable: wrong message"; }
pkg_installed && ! grep -q -- "-Uvh" /tmp/pkg.log && [ ! -e /etc/wlm-agent/fluent-bit-package ] || fail "installed package without its executable: touched or marked"
pkg_reset
# 다른 FLUENT_BIT 을 정했으면 패키지(/opt/fluent-bit 에 설치됨)를 쓰지 않는다
p=$(pkgdir custom); real_pkg "$p/$(name_for "$ARCH")"
reset; pkg_reset; rm -f /opt/fluent-bit/bin/fluent-bit; : > /tmp/pkg.log; PORT_ARG=(6976)
if out=$(run FLUENT_BIT=/usr/local/lib/fb/fluent-bit FLUENT_BIT_PACKAGES="$p" 2>&1); then fail "custom FLUENT_BIT with packages: must fail"; fi
grep -q "Fluent Bit 이 없습니다: /usr/local/lib/fb/fluent-bit" <<<"$out" || { echo "$out" >&2; fail "custom FLUENT_BIT with packages: wrong message"; }
! pkg_installed && [ ! -e /etc/wlm-agent/fluent-bit-package ] || fail "custom FLUENT_BIT with packages: package installed"
# Fluent Bit 이 PATH 의 다른 곳에 있으면 패키지를 설치하지 않고 그것을 쓰라고 알린다
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/fluent-bit; chmod +x /usr/local/bin/fluent-bit
p=$(pkgdir onpath); real_pkg "$p/$(name_for "$ARCH")"
pkg_case "Fluent Bit elsewhere on PATH" "$p" "" "FLUENT_BIT=/usr/local/bin/fluent-bit"
rm -f /usr/local/bin/fluent-bit
if [ "$PKG_KIND" = deb ]; then
  # 의존 패키지가 없으면 dpkg -i 가 풀어 놓기만 하고 실패한다 — 풀어 놓은 것을 지우고 멈춘다 (예전: 다시 실행하면 '완료')
  p=$(pkgdir needsdep); cp "$WORK/needs-dep.deb" "$p/$(name_for "$ARCH")"
  pkg_case "missing dependency" "$p" "" "빠진 의존 패키지"
  st=$(dpkg-query -W -f='${Status}' fluent-bit 2>/dev/null || true)
  case "$st" in *unpacked* | *half*) fail "missing dependency: half-installed package left ($st)" ;; esac
  [ ! -e /opt/fluent-bit/bin/fluent-bit ] || fail "missing dependency: unpacked files left"
  # 앞서 반쯤 설치된 fluent-bit 은 실행 파일이 있어도 쓰지 않고 멈춘다
  reset; pkg_reset; dpkg --unpack "$WORK/needs-dep.deb" >/dev/null 2>&1 || fail "dpkg --unpack"
  [ -x /opt/fluent-bit/bin/fluent-bit ] || fail "dpkg --unpack left no executable"
  PORT_ARG=(6976)
  if out=$(run 2>&1); then fail "half-installed package: must fail"; fi
  grep -q "반쯤 설치된" <<<"$out" || { echo "$out" >&2; fail "half-installed package: wrong message"; }
  [ ! -e /etc/wlm-agent/fluent-bit.yaml ] || fail "half-installed package: config written"
  pkg_reset
fi
# 판단 대역 치우기 (Rocky 의 rpm 흉내는 지우기 시험이 쓴다)
if [ "$PKG_KIND" = deb ]; then rm -f /usr/local/bin/rpm; else rm -f /usr/local/bin/dpkg-query /usr/local/bin/dpkg; fi
PKGS_OK=$(pkgdir ok); real_pkg "$PKGS_OK/$(name_for "$ARCH")"
echo "install.sh 시험 통과"

# 5) 지우기 (B-28): install.sh 가 둔 /etc/wlm-agent/uninstall.sh 가 서비스·설정·버퍼를 지우고,
#    Fluent Bit 패키지는 설치 묶음이 설치했다는 표시가 있고 아무도 쓰지 않을 때만 지운다 (Debian 은 진짜 dpkg 로)
echo "== uninstall.sh 시험 ($PKG_KIND)"
cat > /usr/local/bin/systemctl <<'EOF'
#!/bin/sh
# 흉내: 부른 명령을 적고, is-active·is-enabled 는 /run/fake-systemd/<이름> 이 있을 때만 '켜짐'
echo "$*" >> /tmp/systemctl.log
case "$1" in
  is-active|is-enabled) for last in "$@"; do :; done; [ -e "/run/fake-systemd/$last" ] ;;
esac
EOF
chmod +x /usr/local/bin/systemctl
mkdir -p /run/fake-systemd
U=/etc/wlm-agent/uninstall.sh
fresh() {  # 평문 설치 + 버퍼 조각 하나. 인자 pkg: 설치 묶음처럼 packages/ 에서 Fluent Bit 패키지를 설치 (표시는 install.sh 가)
  reset; pkg_undepend; rm -f /run/wlm-ci-prerm-fails; pkg_reset
  rm -rf /var/lib/wlm-agent /run/fake-systemd/* /etc/systemd/system/other-fb.service \
    /etc/systemd/system/other-fb.service.d /etc/systemd/system/fluent-bit.service.d /run/systemd/system/other-fb.service \
    /usr/local/lib/systemd/system/other-fb.service /usr/lib/systemd/system/other-fb.service /etc/systemd/user/fluent-bit.service \
    /etc/systemd/system/wlm-agent.service.d /run/systemd/system/wlm-agent.service.d \
    /etc/systemd/system.control/wlm-agent.service.d /run/systemd/system.control/wlm-agent.service.d
  : > /tmp/systemctl.log
  PORT_ARG=(6976)
  local out
  if [ "${1:-}" = pkg ]; then
    rm -f /opt/fluent-bit/bin/fluent-bit
    out=$(run FLUENT_BIT_PACKAGES="$PKGS_OK") || fail "install with the bundle's package before uninstall"
    pkg_installed && [ -f /etc/wlm-agent/fluent-bit-package ] || fail "bundle package not installed or not marked"
  else
    fb_stub
    out=$(run) || fail "install before uninstall"
  fi
  grep -q "지우기: sudo /etc/wlm-agent/uninstall.sh" <<<"$out" || fail "install must print how to uninstall"
  mkdir -p /var/lib/wlm-agent/buffer/tail.0 && : > /var/lib/wlm-agent/buffer/tail.0/1-1.flb
}
gone() {  # 이름 [keep]: 서비스(덧붙인 설정 조각까지)·설정이 지워졌는지, keep 이면 읽은 위치·버퍼는 남았는지
  [ ! -e /etc/systemd/system/wlm-agent.service ] || fail "$1: unit left"
  local d
  for d in /etc/systemd/system /run/systemd/system /etc/systemd/system.control /run/systemd/system.control; do
    [ ! -e "$d/wlm-agent.service.d" ] || fail "$1: drop-in left in $d"
  done
  [ ! -e /etc/wlm-agent ] || fail "$1: /etc/wlm-agent left"
  if [ "${2:-}" = keep ]; then
    [ -e /var/lib/wlm-agent/buffer/tail.0/1-1.flb ] || fail "$1: data removed"
  else
    [ ! -e /var/lib/wlm-agent ] || fail "$1: /var/lib/wlm-agent left"
  fi
  grep -q '^disable --now wlm-agent' /tmp/systemctl.log || fail "$1: service not disabled"
}

fresh
[ "$(stat -c %a "$U")" = 700 ] || fail "uninstall.sh must be installed 700 (root only)"
# 터미널이 아니면 --yes 없이는 아무것도 지우지 않는다
if "$U" </dev/null >/dev/null 2>&1; then fail "no tty without --yes must stop"; fi
[ -f /etc/wlm-agent/fluent-bit.yaml ] || fail "no tty without --yes removed files"
out=$("$U" --yes) || fail "uninstall --yes"
gone "--yes"
grep -q "수집 PC" <<<"$out" || fail "must remind to delete the PC on the server"

fresh
"$U" --yes --keep-data >/dev/null || fail "uninstall --keep-data"
gone "--keep-data" keep

# 설치 묶음이 설치한 Fluent Bit 패키지는 함께 지운다
fresh pkg
out=$("$U" --yes) || fail "uninstall with the bundle's package"
gone "package"
! pkg_installed && [ ! -e /opt/fluent-bit/bin/fluent-bit ] || fail "package installed by the bundle not removed"
# 다른 서비스가 쓰거나, 패키지 자체 서비스가 켜져 있거나, 표시가 없거나, --keep-fluent-bit 면 남긴다
keeps() {  # 이름 기대문구 [uninstall 인자...]
  local name=$1 want=$2; shift 2
  out=$("$U" --yes "$@") || fail "$name: uninstall"
  grep -q -- "$want" <<<"$out" || { echo "$out" >&2; fail "$name: wrong message (want '$want')"; }
  pkg_installed || fail "$name: package removed"
  gone "$name"
}
fresh pkg; printf '[Service]\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/other.yaml\n' > /etc/systemd/system/other-fb.service
keeps "other unit" "다른 서비스가 씁니다"
# 덮어쓰기 조각(ExecStart 를 바꾸는 곳)과 켜져 있는 동안만 있는 유닛(/run)도 — 패키지 자체 유닛의 조각은 '다른 서비스'가 아니다
fresh pkg; mkdir -p /etc/systemd/system/other-fb.service.d
printf '[Service]\nExecStart=\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/other.yaml\n' > /etc/systemd/system/other-fb.service.d/override.conf
keeps "other unit's drop-in" "다른 서비스가 씁니다"
fresh pkg; mkdir -p /run/systemd/system
printf '[Service]\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/other.yaml\n' > /run/systemd/system/other-fb.service
keeps "runtime unit" "다른 서비스가 씁니다"
fresh pkg; mkdir -p /usr/local/lib/systemd/system
printf '[Service]\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/other.yaml\n' > /usr/local/lib/systemd/system/other-fb.service
keeps "unit in /usr/local" "다른 서비스가 씁니다"
# /usr 를 합친 배포판(/lib → usr/lib)에서도 같은 유닛을 한 번만 말한다
fresh pkg; mkdir -p /usr/lib/systemd/system
printf '[Service]\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/other.yaml\n' > /usr/lib/systemd/system/other-fb.service
keeps "unit in /usr/lib" "다른 서비스가 씁니다"
[ "$(grep -o 'other-fb\.service' <<<"$out" | wc -l)" = 1 ] || { echo "$out" >&2; fail "a unit in /usr/lib must be named once"; }
# 사용자 유닛(systemd --user)은 이름이 fluent-bit.service 여도 패키지의 시스템 서비스가 아니다
fresh pkg; mkdir -p /etc/systemd/user
printf '[Service]\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/other.yaml\n' > /etc/systemd/user/fluent-bit.service
keeps "user unit" "다른 서비스가 씁니다"
fresh pkg; mkdir -p /etc/systemd/system/fluent-bit.service.d
printf '[Service]\nExecStart=\nExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/fb.yaml\n' > /etc/systemd/system/fluent-bit.service.d/override.conf
out=$("$U" --yes) || fail "uninstall with a drop-in of the package's own unit"
gone "drop-in of fluent-bit.service"
! pkg_installed || { echo "$out" >&2; fail "a drop-in of the package's own unit kept the package"; }
fresh pkg; : > /run/fake-systemd/fluent-bit
keeps "fluent-bit.service on" "fluent-bit 서비스가 켜져"
fresh; pkg_add_unmarked
keeps "no bundle mark" "설치했다는 표시가 없습니다"
fresh pkg
keeps "--keep-fluent-bit" "keep-fluent-bit" --keep-fluent-bit
# 다른 패키지가 이 Fluent Bit 에 의존하면 패키지 관리자가 지우기를 거절한다 — 미리 보고 남긴다(매번 실패로 끝나지 않게)
fresh pkg; pkg_depend
keeps "a package depends on it" "다른 패키지가 이 Fluent Bit 에 의존합니다: wlm-ci-needs-fb"
pkg_undepend
if [ "$PKG_KIND" = deb ]; then
  # 대안으로 의존해도('wlm-ci-missing | fluent-bit') — 예전에는 'depends on fluent-bit' 줄만 찾아 놓치고, 지우다 거절당해
  # 실행할 때마다 1 로 끝났다
  fresh pkg; pkg_depend alt-dependent
  keeps "a package depends on it as an alternative" "다른 패키지가 이 Fluent Bit 에 의존합니다: wlm-ci-alt-fb"
  pkg_undepend
  # Pre-Depends 와 Provides 이름에 의존하는 것도 (dpkg 가 적는 줄의 패키지 이름만 보므로)
  fresh pkg; pkg_depend pre-dependent
  keeps "a package pre-depends on it" "다른 패키지가 이 Fluent Bit 에 의존합니다: wlm-ci-pre-fb"
  pkg_undepend
  fresh pkg; pkg_depend virt-dependent
  keeps "a package depends on a name it provides" "다른 패키지가 이 Fluent Bit 에 의존합니다: wlm-ci-virt-fb"
  pkg_undepend
fi
# 패키지 관리자가 지우기를 거절하면(제거 스크립트 실패 등) 그 까닭과 --keep-fluent-bit 를 보여 주고, 표시(설정 폴더)를 남겨
# 다시 실행하면 이어서 지운다
fresh pkg; : > /run/wlm-ci-prerm-fails
if out=$("$U" --yes 2>&1); then fail "a package removal that fails must fail"; fi
grep -q "wlm-ci: removal refused" <<<"$out" && grep -q -- "--keep-fluent-bit" <<<"$out" || { echo "$out" >&2; fail "failed package removal: the reason or the way out not shown"; }
pkg_installed && [ -f /etc/wlm-agent/fluent-bit-package ] || fail "failed package removal: package or its mark removed"
rm -f /run/wlm-ci-prerm-fails
"$U" --yes >/dev/null || fail "re-run after the package removal was let through"
gone "re-run after a failed package removal"
! pkg_installed || fail "re-run: package not removed"
if [ "$PKG_KIND" = deb ]; then
  # 보류(hold) 표시가 있어도 지운다 — 예전에는 상태 글 'install ok installed' 만 찾아, 표시만 지우고 패키지는 말없이 남겼다
  fresh pkg; echo "fluent-bit hold" | dpkg --set-selections
  [ "$(dpkg-query -W -f='${Status}' fluent-bit)" = "hold ok installed" ] || fail "could not put the package on hold"
  out=$("$U" --yes) || fail "uninstall with the package on hold"
  grep -q "보류(hold)" <<<"$out" || { echo "$out" >&2; fail "held package: hold not shown"; }
  gone "package on hold"
  ! pkg_installed || { echo "$out" >&2; fail "a package on hold was not removed"; }
fi
# 관리자가 덧붙인 설정 조각(systemctl edit — /etc, 켜져 있는 동안만 — /run)도 서비스와 함께 지운다
fresh; mkdir -p /etc/systemd/system/wlm-agent.service.d /run/systemd/system/wlm-agent.service.d
printf '[Service]\nEnvironment=X=1\n' > /etc/systemd/system/wlm-agent.service.d/override.conf
printf '[Service]\nCPUQuota=10%%\n' > /run/systemd/system/wlm-agent.service.d/50-runtime.conf
"$U" --yes >/dev/null || fail "uninstall with drop-ins"
gone "drop-ins"
# 유닛 파일은 지워지고 조각만 남았어도(앞선 실행이 지우다 멈춤) 서비스가 있는 것으로 보고 지운다
fresh; mkdir -p /etc/systemd/system/wlm-agent.service.d; : > /etc/systemd/system/wlm-agent.service.d/override.conf
rm -f /etc/systemd/system/wlm-agent.service
out=$("$U" --yes) || fail "uninstall with only a drop-in left"
grep -q "지움: 서비스 wlm-agent" <<<"$out" || { echo "$out" >&2; fail "only a drop-in left: service not removed"; }
gone "only a drop-in left"
# systemctl set-property 의 자원 제한(system.control — /etc, --runtime 이면 /run)도, 그것만 남았어도
fresh; mkdir -p /etc/systemd/system.control/wlm-agent.service.d /run/systemd/system.control/wlm-agent.service.d
printf '[Service]\nMemoryMax=200M\n' > /etc/systemd/system.control/wlm-agent.service.d/50-MemoryMax.conf
printf '[Service]\nCPUQuota=20%%\n' > /run/systemd/system.control/wlm-agent.service.d/50-CPUQuota.conf
rm -f /etc/systemd/system/wlm-agent.service
out=$("$U" --yes) || fail "uninstall with only set-property drop-ins left"
grep -q "지움: 서비스 wlm-agent" <<<"$out" || { echo "$out" >&2; fail "only set-property drop-ins left: service not removed"; }
gone "set-property drop-ins"
# 이 Fluent Bit(실행 파일)을 실행 중인 프로세스가 있으면 패키지를 남긴다 — 이름만 같은 다른 프로그램(컨테이너 안의 fluent-bit
# 등)은 상관없다. 패키지의 실행 파일은 bash 사본이라 그것을 띄우면 /proc/PID/exe 가 그 파일이다.
spin() {  # [감싸는 명령...] 실행 파일: 그것으로 도는 프로세스를 띄워 PID 를 SPIN 에 (exec 가 끝날 때까지 기다린다)
  local exe=${!#}
  "$@" -c 'while :; do sleep 1; done' & SPIN=$!
  local i
  for i in $(seq 50); do if [ "/proc/$SPIN/exe" -ef "$exe" ]; then return 0; fi; sleep 0.1; done
  fail "could not start $exe"
}
upgrade_fb() {  # [밖에서 본 실행 파일 경로]: 패키지를 그 자리에서 올린다 — SPIN 의 실행 파일이 지워진 옛 파일('… (deleted)', 다른 inode)이 된다
  local want=${1:-/opt/fluent-bit/bin/fluent-bit}
  if [ "$PKG_KIND" = deb ]; then
    dpkg -i "$WORK/newer.deb" >/dev/null || fail "dpkg -i of the newer package"
  else
    cp "$(command -v bash)" /opt/fluent-bit/bin/.fluent-bit.new && mv -f /opt/fluent-bit/bin/.fluent-bit.new /opt/fluent-bit/bin/fluent-bit
  fi
  [ "$(readlink "/proc/$SPIN/exe")" = "$want (deleted)" ] || fail "upgrade in place did not replace the running file ($(readlink "/proc/$SPIN/exe"))"
}
jail() {  # 루트 [바인드할 경로]: bash 와 그 라이브러리만 있는 루트를 만들고, 경로가 있으면 이 서버의 /opt/fluent-bit 를 그 아래에 바인드
  local root=$1 lib
  mkdir -p "$root"
  for lib in $(ldd "$(command -v bash)" | grep -o "/[^ ]*"); do mkdir -p "$root$(dirname "$lib")"; cp "$lib" "$root$lib"; done
  mkfifo "$root/wait"
  if [ -n "${2:-}" ]; then mkdir -p "$root$2"; mount --bind /opt/fluent-bit "$root$2"; fi
}
fresh pkg; spin /opt/fluent-bit/bin/fluent-bit
keeps "running Fluent Bit" "실행 중인 프로세스"
kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
# 패키지를 그 자리에서 올린 뒤에도: 돌던 프로세스의 실행 파일은 지워진 옛 파일('… (deleted)', 다른 inode)이다.
# Debian 은 진짜 dpkg -i, Rocky 는 rpm 처럼 새 파일을 만들어 이름을 바꾼다 (실행 중인 파일에 cp 는 'Text file busy')
fresh pkg; spin /opt/fluent-bit/bin/fluent-bit
upgrade_fb
keeps "running Fluent Bit, package upgraded in place" "실행 중인 프로세스"
kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
# 마운트 네임스페이스가 다른 프로세스: systemd 가 가둔 서비스(PrivateTmp·ProtectSystem — 같은 / )면 남기고, 컨테이너(자기 / 안의
# 같은 경로, 다른 파일)면 상관없다. 네임스페이스를 만들 권한(CAP_SYS_ADMIN)이 있을 때만 — CI 는 --cap-add SYS_ADMIN 으로 돌리고
# REQUIRE_NS=1 이라, 만들지 못하면 건너뛰지 않고 실패한다
if unshare -m true 2>/dev/null; then
  fresh pkg; spin unshare -m /opt/fluent-bit/bin/fluent-bit
  if [ "/proc/$SPIN/ns/mnt" -ef "/proc/$$/ns/mnt" ]; then fail "unshare -m did not make a mount namespace"; fi
  upgrade_fb
  keeps "sandboxed service running the old Fluent Bit" "실행 중인 프로세스"
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
  # 컨테이너 흉내: 자기 네임스페이스에만 있는 tmpfs 를 / 위로 옮기고 chroot(initramfs 의 switch_root 처럼 — docker 기본 seccomp 가
  # pivot_root 를 막는다) 그 안의 /opt/fluent-bit/bin/fluent-bit(bash 사본)로 돌다가 그 파일이 지워진다. 밖에서 보면 실행 파일 이름은
  # '/opt/fluent-bit/bin/fluent-bit (deleted)' 로 같고 / 만 다르다
  mkdir -p "$WORK/ctr"
  fresh pkg
  unshare -m bash -c '
    set -e
    root=$1
    mount -t tmpfs none "$root"
    mkdir -p "$root/opt/fluent-bit/bin"
    cp "$(command -v bash)" "$root/opt/fluent-bit/bin/fluent-bit"
    for lib in $(ldd "$(command -v bash)" | grep -o "/[^ ]*"); do mkdir -p "$root$(dirname "$lib")"; cp "$lib" "$root$lib"; done
    mkfifo "$root/wait"
    cd "$root"
    mount --move . /
    exec chroot . /opt/fluent-bit/bin/fluent-bit -c "read -r x < /wait"
  ' _ "$WORK/ctr" & SPIN=$!
  for i in $(seq 50); do [ "$(readlink "/proc/$SPIN/exe")" = /opt/fluent-bit/bin/fluent-bit ] && break; sleep 0.1; done
  rm -f "/proc/$SPIN/root/opt/fluent-bit/bin/fluent-bit"
  [ "$(readlink "/proc/$SPIN/exe")" = "/opt/fluent-bit/bin/fluent-bit (deleted)" ] || fail "container emulation: the running file is not '/opt/fluent-bit/bin/fluent-bit (deleted)'"
  out=$("$U" --yes) || fail "uninstall with a container running its own deleted fluent-bit"
  gone "container with its own fluent-bit"
  ! pkg_installed || { echo "$out" >&2; fail "a container's own fluent-bit kept the package"; }
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
  # 이 서버의 /opt/fluent-bit 를 다른 경로(/fb)에 바인드한 컨테이너(docker -v /opt/fluent-bit:/fb 처럼, 자기 네임스페이스·자기 /)가
  # 올리기 전의 Fluent Bit 을 돌린다 — 링크 글은 '/fb/bin/fluent-bit (deleted)', 그 프로세스의 / 아래에서 찾으면 이 폴더다
  fresh pkg
  unshare -m bash -c '
    set -e
    root=$1
    mount -t tmpfs none "$root"
    for lib in $(ldd "$(command -v bash)" | grep -o "/[^ ]*"); do mkdir -p "$root$(dirname "$lib")"; cp "$lib" "$root$lib"; done
    mkdir -p "$root/fb"
    mount --bind /opt/fluent-bit "$root/fb"
    mkfifo "$root/wait"
    cd "$root"
    mount --move . /
    exec chroot . /fb/bin/fluent-bit -c "read -r x < /wait"
  ' _ "$WORK/ctr" & SPIN=$!
  for i in $(seq 50); do [ "$(readlink "/proc/$SPIN/exe")" = /fb/bin/fluent-bit ] && break; sleep 0.1; done
  [ "/proc/$SPIN/exe" -ef /opt/fluent-bit/bin/fluent-bit ] || fail "bind mount emulation: not running this server's fluent-bit"
  upgrade_fb /fb/bin/fluent-bit
  keeps "container running this Fluent Bit from a bind mount" "실행 중인 프로세스"
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
  # 이 서버의 Fluent Bit 파일 하나만 같은 경로에 바인드한 컨테이너(docker -v /opt/fluent-bit/bin/fluent-bit:/opt/fluent-bit/bin/fluent-bit
  # 처럼): 올린 뒤 링크 글은 '/opt/fluent-bit/bin/fluent-bit (deleted)' 이고 그 폴더는 컨테이너의 것이지만, 그 경로는 바인드가 잡고
  # 있는 옛 파일 — 지금 실행 중인 그 파일이다
  fresh pkg
  unshare -m bash -c '
    set -e
    root=$1
    mount -t tmpfs none "$root"
    for lib in $(ldd "$(command -v bash)" | grep -o "/[^ ]*"); do mkdir -p "$root$(dirname "$lib")"; cp "$lib" "$root$lib"; done
    mkdir -p "$root/opt/fluent-bit/bin"; : > "$root/opt/fluent-bit/bin/fluent-bit"
    mount --bind /opt/fluent-bit/bin/fluent-bit "$root/opt/fluent-bit/bin/fluent-bit"
    mkfifo "$root/wait"
    cd "$root"
    mount --move . /
    exec chroot . /opt/fluent-bit/bin/fluent-bit -c "read -r x < /wait"
  ' _ "$WORK/ctr" & SPIN=$!
  for i in $(seq 50); do [ "$(readlink "/proc/$SPIN/exe")" = /opt/fluent-bit/bin/fluent-bit ] && break; sleep 0.1; done
  [ "/proc/$SPIN/exe" -ef /opt/fluent-bit/bin/fluent-bit ] || fail "file bind emulation: not running this server's fluent-bit"
  upgrade_fb
  keeps "container running this Fluent Bit from a file bind" "실행 중인 프로세스"
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
  # 이 네임스페이스의 chroot(바인드 마운트로 이 서버의 /opt/fluent-bit 를 넣은 감옥) — 링크 글은 이 셸의 / 에서 본 경로다
  fresh pkg
  jail "$WORK/jail" /opt/fluent-bit
  chroot "$WORK/jail" /opt/fluent-bit/bin/fluent-bit -c "read -r x < /wait" & SPIN=$!
  for i in $(seq 50); do [ "/proc/$SPIN/exe" -ef /opt/fluent-bit/bin/fluent-bit ] && break; sleep 0.1; done
  upgrade_fb "$WORK/jail/opt/fluent-bit/bin/fluent-bit"
  keeps "chroot running this Fluent Bit from a bind mount" "실행 중인 프로세스"
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
  umount "$WORK/jail/opt/fluent-bit"
  # 이 네임스페이스의 chroot 에 파일 하나만 바인드 — 링크 글은 이 셸의 / 에서 본 감옥 안 경로이고, 그 경로는 아직 옛 파일이다
  fresh pkg
  jail "$WORK/jail3"
  mkdir -p "$WORK/jail3/opt/fluent-bit/bin"; : > "$WORK/jail3/opt/fluent-bit/bin/fluent-bit"
  mount --bind /opt/fluent-bit/bin/fluent-bit "$WORK/jail3/opt/fluent-bit/bin/fluent-bit"
  chroot "$WORK/jail3" /opt/fluent-bit/bin/fluent-bit -c "read -r x < /wait" & SPIN=$!
  for i in $(seq 50); do [ "/proc/$SPIN/exe" -ef /opt/fluent-bit/bin/fluent-bit ] && break; sleep 0.1; done
  upgrade_fb "$WORK/jail3/opt/fluent-bit/bin/fluent-bit"
  keeps "chroot running this Fluent Bit from a file bind" "실행 중인 프로세스"
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
  umount "$WORK/jail3/opt/fluent-bit/bin/fluent-bit"
  # 이 네임스페이스의 chroot 가 자기 /opt/fluent-bit/bin/fluent-bit(다른 파일)를 돌리다 지워졌다 — 이 서버의 패키지와 상관없다
  fresh pkg
  jail "$WORK/jail2"
  mkdir -p "$WORK/jail2/opt/fluent-bit/bin"; cp "$(command -v bash)" "$WORK/jail2/opt/fluent-bit/bin/fluent-bit"
  chroot "$WORK/jail2" /opt/fluent-bit/bin/fluent-bit -c "read -r x < /wait" & SPIN=$!
  for i in $(seq 50); do [ "/proc/$SPIN/exe" -ef "$WORK/jail2/opt/fluent-bit/bin/fluent-bit" ] && break; sleep 0.1; done
  rm -f "$WORK/jail2/opt/fluent-bit/bin/fluent-bit"
  [ "$(readlink "/proc/$SPIN/exe")" = "$WORK/jail2/opt/fluent-bit/bin/fluent-bit (deleted)" ] || fail "chroot emulation: the running file is not deleted"
  out=$("$U" --yes) || fail "uninstall with a chroot running its own deleted fluent-bit"
  gone "chroot with its own fluent-bit"
  ! pkg_installed || { echo "$out" >&2; fail "a chroot's own fluent-bit kept the package"; }
  kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
elif [ "${REQUIRE_NS:-0}" = 1 ]; then
  fail "REQUIRE_NS=1 but no mount namespace (docker run --cap-add SYS_ADMIN --security-opt apparmor=unconfined)"
else
  echo "(건너뜀: 마운트 네임스페이스를 만들 권한이 없음 — 가둔 서비스·컨테이너·바인드 마운트 경우)"
fi
mkdir -p "$WORK/other-fb"; cp "$(command -v bash)" "$WORK/other-fb/fluent-bit"
fresh pkg; spin "$WORK/other-fb/fluent-bit"
out=$("$U" --yes) || fail "uninstall with another program named fluent-bit"
gone "another program named fluent-bit"
! pkg_installed || { echo "$out" >&2; fail "another program named fluent-bit kept the package"; }
kill "$SPIN"; wait "$SPIN" 2>/dev/null || true
# 이름이 fluent-bit 가 아닌 프로그램은 실행 파일을 stat 하지 않는다 — 모두 stat 하면 응답 없는 NFS·FUSE 위의 프로그램 하나 때문에
# 제거가 멈춘다. 그래서 이 Fluent Bit 을 다른 이름의 하드 링크로 돌리는 것은 보지 않고 지운다(알고 받아들인 한계)
fresh pkg; ln /opt/fluent-bit/bin/fluent-bit "$WORK/renamed-fb"; spin "$WORK/renamed-fb"
out=$("$U" --yes) || fail "uninstall with this Fluent Bit running under another name"
gone "hard link with another name"
! pkg_installed || { echo "$out" >&2; fail "a program not named fluent-bit was looked at"; }
kill "$SPIN"; wait "$SPIN" 2>/dev/null || true; rm -f "$WORK/renamed-fb"

# 서비스가 멈추지 않으면 유닛·설정(Fluent Bit 표시 포함)·패키지를 남기고 실패 — 멈춘 뒤 다시 실행하면 이어서 지운다
fresh pkg; : > /run/fake-systemd/wlm-agent
if "$U" --yes >/dev/null 2>&1; then fail "a service that does not stop must fail"; fi
[ -f /etc/wlm-agent/fluent-bit.yaml ] && [ -f /etc/systemd/system/wlm-agent.service ] || fail "files removed although the service still runs"
pkg_installed && [ -f /etc/wlm-agent/fluent-bit-package ] || fail "package or its mark removed although the service still runs"
rm -f /run/fake-systemd/wlm-agent
"$U" --yes >/dev/null || fail "re-run after the service stopped"
gone "re-run"
! pkg_installed || fail "re-run: package installed by the bundle not removed"
# 유닛 파일은 없는데 서비스가 아직 돌면(앞선 실행이 지우다 멈춤) 서비스가 있는 것으로 보고 멈춰 본다
fresh; : > /run/fake-systemd/wlm-agent; rm -f /etc/systemd/system/wlm-agent.service
if out=$("$U" --yes 2>&1); then fail "a running service without its unit must fail"; fi
grep -q "멈추지 않았습니다" <<<"$out" || { echo "$out" >&2; fail "running service without its unit: wrong message"; }
[ -f /etc/wlm-agent/fluent-bit.yaml ] || fail "running service without its unit: config removed"
rm -f /run/fake-systemd/wlm-agent
"$U" --yes >/dev/null || fail "re-run after the service without its unit stopped"
gone "re-run without unit"

# 도움말은 머리 주석 전부(종료 코드까지)이고 그 밖은 없다
out=$(bash "$WORK/pkg/uninstall.sh" --help) || fail "--help"
grep -q "종료 코드" <<<"$out" && ! grep -q "pipefail" <<<"$out" || { echo "$out" >&2; fail "--help must print the whole header comment, nothing else"; }
# 설치된 것이 없으면 0, 모르는 옵션은 2, root 가 아니면 1
out=$(bash "$WORK/pkg/uninstall.sh" --yes) || fail "nothing installed must exit 0"
grep -q "지울 것이 없습니다" <<<"$out" || fail "nothing installed: wrong message"
rc=0; bash "$WORK/pkg/uninstall.sh" --bogus >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "unknown option must exit 2 (got $rc)"
if command -v setpriv >/dev/null 2>&1; then
  install -m 755 "$WORK/pkg/uninstall.sh" /tmp/wlm-uninstall.sh
  rc=0; out=$(setpriv --reuid=65534 --regid=65534 --clear-groups bash /tmp/wlm-uninstall.sh --yes 2>&1) || rc=$?
  [ "$rc" = 1 ] && grep -q "root 권한" <<<"$out" || fail "non-root must stop (rc $rc)"
fi
echo "uninstall.sh 시험 통과"
