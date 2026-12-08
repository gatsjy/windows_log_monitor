# shellcheck shell=bash
# Docker Engine·Compose 를 반입 묶음에서 설치 (서버에 Docker 가 없을 때) — install.sh --install-docker 와 preflight.sh 가 source 한다.
# docs/AIRGAP.md §4. 정적 바이너리라 OS 종류와 무관(x86_64·aarch64, systemd 필요). Docker(Moby)·containerd·runc·Compose 는 Apache 2.0.
# 이미 Docker 가 있는 서버는 건드리지 않는다 — 데이터 위치·버전·OS 패키지와 엉킬 수 있다(ADR-071).
# 시험: tools/ci/test_airgap_docker.sh (파일 고르기·버전 비교·설치 파일 배치를 임시 루트에), 실제 설치는 systemd 컨테이너 리허설(AIRGAP.md §13).

# install.sh·preflight.sh 가 쓴다
# shellcheck disable=SC2034
COMPOSE_MIN=2.24   # docker-compose.yml 의 env_file.required — Compose 2.24 부터 (그 전 버전은 compose 파일을 읽지 못한다)
# shellcheck disable=SC2034
DOCKER_MIN=20.10

# A >= B (점으로 나뉜 숫자, 앞의 v 는 떼고)
version_ge() {
  local a=${1#v} b=${2#v}
  [ -n "$a" ] && [ "$(printf '%s\n%s\n' "$b" "$a" | sort -V | head -1)" = "$b" ]
}

compose_version() { docker compose version --short 2>/dev/null | sed 's/^v//' | head -1; }
docker_engine_version() { docker version --format '{{.Server.Version}}' 2>/dev/null | head -1; }
docker_root_dir() { docker info -f '{{.DockerRootDir}}' 2>/dev/null | head -1; }
# --docker-data-root(첫 인자)가 없거나 지금 Docker 의 데이터 위치와 같은가(끝의 / 는 무시) — 같으면 이 옵션으로 묶음에서 설치한 Docker 다.
# Docker 시작에서 멈춘 설치(fapolicyd 등)를 고친 뒤 같은 명령으로 다시 돌리면 '이미 설치됨'으로 멈추던 것을 통과시킨다
docker_root_matches() {
  [ -n "$1" ] || return 0
  local cur
  cur=$(docker_root_dir)
  [ -n "$cur" ] && [ "${cur%/}" = "${1%/}" ]
}

# RHEL 의 podman-docker 패키지는 docker 명령을 podman 으로 바꿔 둔다 — Docker 가 있는 것처럼 보여 --install-docker 가 건너뛰고,
# 그다음 compose 가 없다거나 엔진 버전이 낮다는 엉뚱한 이유로 멈췄다. 먼저 알아보고 바로 이유를 말한다
docker_is_podman() { docker --version 2>/dev/null | grep -qi podman; }
# shellcheck disable=SC2034
PODMAN_MSG="docker 명령이 podman 입니다(podman-docker 패키지) — Docker Engine·Compose 가 아닙니다. 묶음의 Docker 를 쓰려면 sudo dnf remove podman-docker 후 --install-docker (podman 자체는 지우지 않아도 됩니다)"

docker_arch() {
  case "$(uname -m)" in x86_64|amd64) echo x86_64 ;; aarch64|arm64) echo aarch64 ;; *) uname -m ;; esac
}

# 경로가 있는(아직 없으면 생길) 파일 시스템의 종류 — 없는 경로는 있는 조상에서 본다 (findmnt: util-linux)
path_fstype() {
  local p=$1
  while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done
  findmnt -n -o FSTYPE -T "$p" 2>/dev/null | head -1
}
# 네트워크 파일 시스템인가 — Docker 의 overlay2 는 그 위에서 동작하지 않는다(NFS root_squash 면 이미지를 풀지도 못한다)
is_netfs() { case "$1" in nfs*|cifs|smb*|fuse.*|glusterfs|ceph*|9p) return 0 ;; esac; return 1; }

# 묶음의 설치 파일 (make-bundle.sh 가 넣은 이름: docker-<버전>-<arch>.tgz, docker-compose-<버전>-linux-<arch>) — 없으면 빈 글
docker_bundle_tgz() { find "$1" -maxdepth 1 -name "docker-*-$2.tgz" 2>/dev/null | sort -V | tail -1; }
docker_bundle_compose() { find "$1" -maxdepth 1 -name "docker-compose-*-linux-$2" 2>/dev/null | sort -V | tail -1; }

# 설치 전 점검(아무것도 바꾸지 않는다): DIR DATA_ROOT [ROOT] — 설치할 수 없으면 이유를 한 줄 내고 1.
# install.sh 는 설치 직전에, preflight.sh 는 점검표에 같은 함수를 쓴다(둘의 판단이 갈리지 않게).
docker_offline_precheck() {
  local dir=$1 data_root=$2 root=${3:-} arch tgz compose fst
  arch=$(docker_arch)
  tgz=$(docker_bundle_tgz "$dir" "$arch")
  compose=$(docker_bundle_compose "$dir" "$arch")
  if [ -z "$tgz" ] || [ -z "$compose" ]; then
    echo "묶음에 Docker 설치 파일이 없습니다 ($dir, $arch) — 인터넷 PC 에서 make-bundle.sh 를 --no-docker 없이 다시 만드세요"; return 1
  fi
  if [ ! -f "$tgz.sha256" ] || [ ! -f "$compose.sha256" ]; then
    echo "Docker 설치 파일의 해시 파일(.sha256)이 없습니다 ($dir) — 묶음을 다시 만들어 반입하세요"; return 1
  fi
  # 줄 끝 \r 은 지우고 읽는다 — 윈도 PC(autocrlf)에서 만든 묶음은 해시 파일이 CRLF 일 수 있고,
  # sha256sum -c 는 \r 을 파일 이름의 일부로 읽어 '파일 없음'으로 실패한다(RHEL 9 의 coreutils 8.32 에서 재현)
  if ! (cd "$dir" && cat "$(basename "$tgz").sha256" "$(basename "$compose").sha256" | tr -d '\r' | sha256sum --quiet -c - >/dev/null 2>&1); then
    echo "Docker 설치 파일의 해시가 맞지 않습니다 — 반입 중 손상 또는 변조. 묶음을 다시 반입하세요"; return 1
  fi
  if [ -n "$data_root" ]; then
    case "$data_root" in /*) ;; *) echo "--docker-data-root 는 절대 경로여야 합니다: $data_root"; return 1 ;; esac
    case "$data_root" in *[!A-Za-z0-9._/-]*) echo "--docker-data-root 경로에는 영문·숫자·. _ - / 만 쓸 수 있습니다: $data_root"; return 1 ;; esac
    if [ -e "$root/etc/docker/daemon.json" ]; then
      echo "$root/etc/docker/daemon.json 이 이미 있습니다 — data-root 를 그 파일에 직접 적으세요(덮지 않습니다)"; return 1
    fi
  fi
  if [ -e "$root/etc/systemd/system/docker.service" ] || [ -e "$root/usr/lib/systemd/system/docker.service" ] || [ -e "$root/lib/systemd/system/docker.service" ]; then
    echo "docker.service 가 이미 있습니다(예전 설치의 흔적?) — 덮지 않습니다. 정리한 뒤 다시 하거나 그 Docker 를 쓰세요"; return 1
  fi
  fst=$(path_fstype "$root${data_root:-/var/lib/docker}")
  if is_netfs "$fst"; then
    echo "Docker 데이터 위치(${data_root:-/var/lib/docker})가 네트워크 파일 시스템($fst)입니다 — overlay2 가 동작하지 않습니다. 로컬 디스크(xfs·ext4)의 폴더를 --docker-data-root 로 주세요"; return 1
  fi
  if [ -z "$root" ]; then
    [ -d /run/systemd/system ] || { echo "systemd 가 아닙니다 — Docker 서비스를 등록할 수 없습니다 (AIRGAP.md §4 방법 B·C)"; return 1; }
    command -v iptables >/dev/null 2>&1 \
      || { echo "iptables 가 없습니다 — dockerd 가 필요로 합니다. OS 설치 DVD(로컬 저장소)에서 iptables-nft(RHEL 계열)·iptables(Ubuntu) 를 먼저 설치하세요"; return 1; }
  fi
}

# 설치: DIR(묶음의 docker-installers) DATA_ROOT(비면 기본 /var/lib/docker) [ROOT(시험용 접두 — 주면 systemctl 은 부르지 않는다)]
# 실패하면 이유를 한 줄 내고 1. 아무것도 바꾸지 않은 채 멈출 수 있는 것은 먼저 다 본다(docker_offline_precheck).
docker_offline_install() {
  local dir=$1 data_root=$2 root=${3:-} arch tgz compose tmp
  docker_offline_precheck "$dir" "$data_root" "$root" || return 1
  arch=$(docker_arch)
  tgz=$(docker_bundle_tgz "$dir" "$arch")
  compose=$(docker_bundle_compose "$dir" "$arch")

  # 실행 파일: /usr/bin (sudo 의 secure_path 에 /usr/local/bin 이 없는 배포판이 있다 — 공식 정적 설치 안내와 같은 곳)
  tmp=$(mktemp -d) || return 1
  if ! tar -xzf "$tgz" -C "$tmp"; then rm -rf -- "${tmp:?}"; echo "Docker 묶음을 풀지 못했습니다: $tgz"; return 1; fi
  mkdir -p "$root/usr/bin" "$root/usr/local/lib/docker/cli-plugins" "$root/etc/systemd/system" "$root/etc/docker"
  install -m 755 "$tmp"/docker/* "$root/usr/bin/" || { rm -rf -- "${tmp:?}"; echo "실행 파일을 복사하지 못했습니다"; return 1; }
  rm -rf -- "${tmp:?}"
  install -m 755 "$compose" "$root/usr/local/lib/docker/cli-plugins/docker-compose" || { echo "Compose 를 복사하지 못했습니다"; return 1; }
  if [ -n "$data_root" ]; then
    mkdir -p "$root$data_root" && chmod 711 "$root$data_root"
    printf '{\n  "data-root": "%s"\n}\n' "$data_root" > "$root/etc/docker/daemon.json"
  fi
  # dockerd 가 containerd 를 직접 띄운다(정적 바이너리 기본) — 소켓 활성화·별도 containerd 서비스 없이 하나로
  cat > "$root/etc/systemd/system/docker.service" <<'UNIT'
[Unit]
Description=Docker Engine (installed from the Log Monitor offline bundle)
Documentation=https://docs.docker.com
After=network-online.target firewalld.service time-set.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/bin/dockerd
ExecReload=/bin/kill -s HUP $MAINPID
TimeoutStartSec=0
RestartSec=2
Restart=always
LimitNOFILE=infinity
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
Delegate=yes
KillMode=process
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
UNIT
  [ -z "$root" ] || return 0
  local hint="journalctl -u docker 로 원인을 보세요. 고친 뒤 systemctl restart docker, install.sh 를 같은 명령으로 다시"
  # fapolicyd(보안 강화 서버)는 RPM 으로 설치하지 않은 실행 파일을 막는다 — 정적 바이너리인 묶음의 Docker 가 걸린다
  if systemctl is-active --quiet fapolicyd 2>/dev/null; then
    hint="fapolicyd 가 켜져 있어 막혔을 수 있습니다 — 묶음의 Docker 실행 파일을 신뢰 목록에 넣고(docs/AIRGAP.md §12 'fapolicyd') systemctl restart docker, install.sh 를 같은 명령으로 다시. 그 밖에는 journalctl -u docker"
  fi
  if ! { systemctl daemon-reload && systemctl enable --now docker >/dev/null 2>&1; }; then
    echo "docker 서비스를 시작하지 못했습니다 — $hint"; return 1
  fi
  local _
  for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && return 0; sleep 1; done
  echo "Docker 가 60초 안에 준비되지 않았습니다 — $hint"
  return 1
}
