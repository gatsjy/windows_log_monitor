#!/usr/bin/env bash
# 폐쇄망 반입 묶음 만들기 — 인터넷이 되는 PC(Docker 설치)에서 실행한다. 자세한 절차: docs/AIRGAP.md
#
#   deploy/airgap/make-bundle.sh [--platform linux/amd64] [--out dist]
#
#   --platform  폐쇄망 서버의 CPU. 일반 서버는 linux/amd64(기본), ARM 서버는 linux/arm64.
#               Apple Silicon Mac 에서 만들어도 이 값으로 빌드·다운로드한다 (그냥 빌드하면 arm64 가 되어 서버에서 안 뜬다).
#   --out       결과 폴더 (기본 dist)
#   --no-agent-download  Fluent Bit Windows 설치 파일을 자동으로 받지 않음 (agent-installers 에 직접 넣은 것만 사용)
#   FLUENTBIT_VERSION=4.0.14  에이전트용 Fluent Bit 버전 (서버의 syslog 수신기는 docker-compose.yml 의 이미지 — 판이 다르다, ADR-078)
#   --no-docker          서버용 Docker Engine·Compose 오프라인 설치 파일을 넣지 않음 (서버에 Docker 가 이미 있어 묶음을 줄이려면)
#   DOCKER_VERSION=29.9.3 COMPOSE_VERSION=5.7.2  묶음에 넣을 Docker 정적 바이너리·Compose 버전 (install.sh --install-docker 가 설치)
#
# 결과: <out>/log-monitor-<버전>-<arch>.tar.gz 와 .sha256
#   안에: 컨테이너 이미지(images/images.tar.gz), 실행 파일(compose·설정·에이전트·문서·소스), SHA256SUMS, VERSION
#   deploy/airgap/agent-installers/ 에 넣어 둔 Fluent Bit 설치 파일도 함께 묶는다.
#   docker-installers/ 에는 Docker 가 없는 서버용 설치 파일(정적 바이너리, 해시는 deploy/airgap/docker-installers/*.sha256 에 고정).
set -euo pipefail

cd "$(dirname "$0")/../.."
PLATFORM=linux/amd64
OUT=dist
AGENT_DOWNLOAD=1
FLUENTBIT_VERSION=${FLUENTBIT_VERSION:-4.0.14}
WITH_DOCKER=1
DOCKER_VERSION=${DOCKER_VERSION:-29.9.3}
COMPOSE_VERSION=${COMPOSE_VERSION:-5.7.2}
while [ $# -gt 0 ]; do
  case "$1" in
    --platform) PLATFORM=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --no-agent-download) AGENT_DOWNLOAD=0; shift ;;
    --no-docker) WITH_DOCKER=0; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "알 수 없는 옵션: $1 (--help 참고)" >&2; exit 2 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }
# macOS tar(bsdtar)는 Apple 확장 속성을 같이 담아 리눅스에서 경고가 쏟아진다 → 빼고 묶는다
TAR_OPTS=()
if tar --version 2>/dev/null | grep -q bsdtar; then TAR_OPTS=(--no-xattrs --no-mac-metadata); export COPYFILE_DISABLE=1; fi
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' server/app/__init__.py)
ARCH=${PLATFORM#linux/}
NAME="log-monitor-${VERSION}-${ARCH}"
API_IMAGE="log-monitor-api:${VERSION}"
STAGE="${OUT}/${NAME}"
[ -n "$VERSION" ] || { echo "server/app/__init__.py 에서 버전을 읽지 못함" >&2; exit 1; }

step "사전 점검"
docker version --format '  Docker {{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})'
docker buildx version >/dev/null || { echo "docker buildx 가 필요합니다" >&2; exit 1; }
# compose 파일에 적힌 외부 이미지 (db, collector) — compose 를 바꾸면 자동으로 따라온다
EXT_IMAGES=$(docker compose -f docker-compose.yml --profile syslog config --images | grep -v '^log-monitor-api' | sort -u)
# API 이미지의 기반 — 어느 판이 들어갔는지 IMAGES.txt 에 적으려고 따로도 받는다
BASE_IMAGES=$(tr -d '\r' < server/Dockerfile | sed -n 's/^FROM \([^ ]*:[^ ]*\).*/\1/p' | sort -u)
echo "  버전 ${VERSION}, 대상 ${PLATFORM}"
echo "  이미지: ${API_IMAGE} $(echo "$EXT_IMAGES" | tr '\n' ' ')"

step "API 이미지 빌드 (${PLATFORM})"
for image in $BASE_IMAGES; do
  docker pull --quiet --platform "$PLATFORM" "$image"
done
# --pull --no-cache: 이 PC 에 남은 옛 기반 이미지·pip 층을 다시 쓰면 '새로 빌드했는데' 보안 수정이 빠진다(0.9.1 이 2주 지난 기반으로 나갔다)
docker buildx build --pull --no-cache --platform "$PLATFORM" -f server/Dockerfile --target runtime -t "$API_IMAGE" --load .

step "외부 이미지 내려받기 (${PLATFORM})"
for image in $EXT_IMAGES; do
  docker pull --quiet --platform "$PLATFORM" "$image"
done

if [ "$AGENT_DOWNLOAD" = 1 ]; then
  step "에이전트용 Fluent Bit Windows 설치 파일 (${FLUENTBIT_VERSION})"
  # 폐쇄망 PC 에도 그대로 반입할 수 있게 묶음에 넣는다 → 서버 화면 '에이전트 설치 묶음' zip 에 자동 포함
  FB_DIR=deploy/airgap/agent-installers
  FB_ZIP="fluent-bit-${FLUENTBIT_VERSION}-win64.zip"
  mkdir -p "$FB_DIR"
  if [ ! -f "$FB_DIR/$FB_ZIP" ]; then
    curl -fL --retry 3 -o "$FB_DIR/$FB_ZIP.part" "https://packages.fluentbit.io/windows/$FB_ZIP"
    mv "$FB_DIR/$FB_ZIP.part" "$FB_DIR/$FB_ZIP"
  fi
  # 해시는 저장소에 고정한 값으로 확인한다 (같은 서버의 .sha256 은 파일과 함께 바뀔 수 있다).
  # 버전을 올려 고정값이 없을 때만 받아 오고, 저장소에 올리라고 알린다 (CI 윈도 작업도 이 파일을 쓴다)
  if [ ! -f "$FB_DIR/$FB_ZIP.sha256" ]; then
    curl -fsSL --retry 3 -o "$FB_DIR/$FB_ZIP.sha256" "https://packages.fluentbit.io/windows/$FB_ZIP.sha256"
    echo "  (주의) $FB_DIR/$FB_ZIP.sha256 을 새로 받았습니다 — 확인한 뒤 저장소에 커밋하세요" >&2
  fi
  (cd "$FB_DIR" && sha256 -c "$FB_ZIP.sha256") || { echo "Fluent Bit 설치 파일 해시가 맞지 않습니다 — 지우고 다시 실행하세요" >&2; exit 1; }
fi

if [ "$WITH_DOCKER" = 1 ]; then
  # Docker 가 없는 폐쇄망 서버용 (install.sh --install-docker, ADR-071) — 정적 바이너리라 서버 OS 종류와 무관
  case "$ARCH" in amd64) DARCH=x86_64 ;; arm64) DARCH=aarch64 ;; *) echo "Docker 정적 바이너리가 없는 CPU: $ARCH (--no-docker)" >&2; exit 1 ;; esac
  step "서버용 Docker 오프라인 설치 파일 (Docker ${DOCKER_VERSION}, Compose ${COMPOSE_VERSION}, ${DARCH})"
  DK_DIR=deploy/airgap/docker-installers
  DK_TGZ="docker-${DOCKER_VERSION}-${DARCH}.tgz"                  # 받은 파일 이름에 CPU 를 붙인다 (두 CPU 묶음이 같은 이름으로 겹치지 않게)
  DK_COMPOSE="docker-compose-${COMPOSE_VERSION}-linux-${DARCH}"
  mkdir -p "$DK_DIR"
  if [ ! -f "$DK_DIR/$DK_TGZ" ]; then
    curl -fL --retry 3 -o "$DK_DIR/$DK_TGZ.part" "https://download.docker.com/linux/static/stable/${DARCH}/docker-${DOCKER_VERSION}.tgz"
    mv "$DK_DIR/$DK_TGZ.part" "$DK_DIR/$DK_TGZ"
  fi
  if [ ! -f "$DK_DIR/$DK_COMPOSE" ]; then
    curl -fL --retry 3 -o "$DK_DIR/$DK_COMPOSE.part" "https://github.com/docker/compose/releases/download/v${COMPOSE_VERSION}/docker-compose-linux-${DARCH}"
    mv "$DK_DIR/$DK_COMPOSE.part" "$DK_DIR/$DK_COMPOSE"
  fi
  # 해시는 저장소에 고정한 값으로 확인한다. 버전을 올려 고정값이 없으면: Compose 는 공식 .sha256 을 받아 이름만 바꿔 두고,
  # Docker 정적 바이너리는 공식 해시 파일이 없어(404) 받은 파일로 만든다 — 다른 망에서 한 번 더 받아 같은지 확인한 뒤 커밋하라고 알린다
  if [ ! -f "$DK_DIR/$DK_COMPOSE.sha256" ]; then
    curl -fsSL --retry 3 "https://github.com/docker/compose/releases/download/v${COMPOSE_VERSION}/docker-compose-linux-${DARCH}.sha256" \
      | awk -v f="$DK_COMPOSE" '{print $1 "  " f}' > "$DK_DIR/$DK_COMPOSE.sha256"
    echo "  (주의) $DK_DIR/$DK_COMPOSE.sha256 을 공식 해시로 새로 만들었습니다 — 확인한 뒤 저장소에 커밋하세요" >&2
  fi
  if [ ! -f "$DK_DIR/$DK_TGZ.sha256" ]; then
    (cd "$DK_DIR" && sha256 "$DK_TGZ" | awk -v f="$DK_TGZ" '{print $1 "  " f}' > "$DK_TGZ.sha256")
    echo "  (주의) $DK_DIR/$DK_TGZ.sha256 을 받은 파일로 만들었습니다(공식 해시 없음) — 다른 망에서 받은 것과 같은지 확인한 뒤 커밋하세요" >&2
  fi
  (cd "$DK_DIR" && sha256 -c "$DK_TGZ.sha256" "$DK_COMPOSE.sha256") \
    || { echo "Docker 설치 파일 해시가 맞지 않습니다 — $DK_DIR 의 받은 파일을 지우고 다시 실행하세요" >&2; exit 1; }
fi

step "묶음 폴더 만들기: ${STAGE}"
rm -rf "$STAGE"
mkdir -p "$STAGE/images"
# 운영에 필요한 파일만. 개발용 override, .env(비밀값), 보관 파일, 캐시는 넣지 않는다.
tar "${TAR_OPTS[@]}" -cf - \
  --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' --exclude='.ruff_cache' --exclude='.DS_Store' \
  --exclude='config/oracle' --exclude='deploy/airgap/agent-installers' --exclude='deploy/airgap/docker-installers' \
  docker-compose.yml .env.example .dockerignore README.md AGENTS.md \
  agent collector config docs server web deploy tools/simulate.py \
  | tar -xf - -C "$STAGE"
# 묶음의 compose 파일은 이미지 이름(.env 의 WLM_API_IMAGE)이 없으면 시작 전에 멈추게 한다. 묶음을 푼 폴더에서 docker compose up 을 하면 프로젝트 이름이 같아 돌고 있는 서버의
# DB 컨테이너를 공개된 기본값으로 다시 만들고, 없는 이미지(latest)에서 멈춰 화면과 수집이 끊겼다(0.9.4 설치에서 겪음).
# 저장소의 파일은 그대로 둔다 — 개발과 CI 는 .env 없이 기본값으로 뜬다. 값은 파일마다 합치기 전에 풀려 override 로 되돌릴 수도 없다
GUARD='여기는 설치 폴더가 아닙니다. 설치 폴더(install.sh 의 --target, 예 /appl/log-monitor)로 이동해 다시 실행하세요'
sed "s#{WLM_API_IMAGE:-[^}]*}#{WLM_API_IMAGE:?${GUARD}}#" docker-compose.yml > "$STAGE/docker-compose.yml"
grep -qF "image: \${WLM_API_IMAGE:?${GUARD}}" "$STAGE/docker-compose.yml" \
  || { echo "docker-compose.yml 의 WLM_API_IMAGE 줄을 바꾸지 못했습니다 — 이 스크립트의 sed 를 그 줄에 맞추세요" >&2; exit 1; }
# 예시 파일의 값도 비운다 — 이 폴더에서 .env.example 을 .env 로 복사하고 띄우면 공개된 예시 값으로 같은 일이 난다. 설치한 폴더의 값은 install.sh 가 채운다
sed 's/^WLM_API_IMAGE=.*/WLM_API_IMAGE=/' .env.example > "$STAGE/.env.example"
if [ -d deploy/airgap/agent-installers ] && [ -n "$(ls -A deploy/airgap/agent-installers | grep -v README.md || true)" ]; then
  mkdir -p "$STAGE/agent-installers"
  find deploy/airgap/agent-installers -type f ! -name README.md -exec cp {} "$STAGE/agent-installers/" \;
  echo "  에이전트 설치 파일: $(ls "$STAGE/agent-installers" | tr '\n' ' ')"
else
  echo "  (참고) deploy/airgap/agent-installers/ 가 비어 있음 — Fluent Bit 설치 파일은 따로 반입해야 합니다"
fi
if [ "$WITH_DOCKER" = 1 ]; then
  mkdir -p "$STAGE/docker-installers"
  cp "$DK_DIR/$DK_TGZ" "$DK_DIR/$DK_TGZ.sha256" "$DK_DIR/$DK_COMPOSE" "$DK_DIR/$DK_COMPOSE.sha256" "$STAGE/docker-installers/"
  echo "  서버용 Docker 설치 파일: $(ls "$STAGE/docker-installers" | tr '\n' ' ')"
fi

step "이미지 저장 (${PLATFORM}만)"
# shellcheck disable=SC2086
docker save --platform "$PLATFORM" "$API_IMAGE" $EXT_IMAGES | gzip -6 > "$STAGE/images/images.tar.gz"
{
  echo "version=${VERSION}"
  echo "platform=${PLATFORM}"
  echo "api_image=${API_IMAGE}"
  echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "built_on=$(uname -sm)"
} > "$STAGE/VERSION"
{
  for image in "$API_IMAGE" $EXT_IMAGES; do
    echo "${image} $(docker image inspect --format '{{.Id}}' "$image")"
  done
  # 부판까지 적은 태그(postgres:17.12-alpine3.25)도 기반 패키지의 보안 수정이 나오면 다시 만들어진다 — 폐쇄망에서 패치 수준을 보이고 견줄 수 있게
  # 판 번호와 받은 원본의 다이제스트를 적는다
  # (install.sh 가 이 파일을 화면에 보여 주므로 설치 기록에도 남는다)
  for image in "$API_IMAGE" $EXT_IMAGES; do
    docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image" | grep -E '^(PG|FLUENT_BIT|PYTHON)_VERSION=' || true
  done
  for image in $BASE_IMAGES $EXT_IMAGES; do
    docker image inspect --format "{{range .RepoDigests}}{{println \"digest $image\" .}}{{end}}" "$image" | grep . || true
  done
} > "$STAGE/images/IMAGES.txt"
# 이미지에 들어간 파이썬·Debian 패키지 버전 (파이썬은 requirements.lock 그대로, Debian 은 빌드한 날의 보안 수정까지라 빌드마다 다를 수 있다, 반입 기록용).
# 운영 이미지에는 pip 이 없어 표준 라이브러리로 적는다 (모양은 pip freeze 와 같게)
docker run --rm --platform "$PLATFORM" --entrypoint python "$API_IMAGE" -c \
  'from importlib.metadata import distributions as d; print(*sorted({f"{p.name}=={p.version}" for p in d()}, key=str.lower), sep="\n")' \
  > "$STAGE/images/PACKAGES.txt"
echo "  파이썬 패키지 $(wc -l < "$STAGE/images/PACKAGES.txt" | tr -d ' ')개 → images/PACKAGES.txt"
docker run --rm --platform "$PLATFORM" --entrypoint dpkg-query "$API_IMAGE" -W > "$STAGE/images/OS-PACKAGES.txt"
echo "  Debian 패키지 $(wc -l < "$STAGE/images/OS-PACKAGES.txt" | tr -d ' ')개 → images/OS-PACKAGES.txt"

step "체크섬"
(cd "$STAGE" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | sed 's|^\./||' | while read -r f; do sha256 "$f"; done > SHA256SUMS)
tar "${TAR_OPTS[@]}" -czf "${OUT}/${NAME}.tar.gz" -C "$OUT" "$NAME"
(cd "$OUT" && sha256 "${NAME}.tar.gz" > "${NAME}.tar.gz.sha256")
rm -rf "$STAGE"

step "완료"
ls -lh "${OUT}/${NAME}.tar.gz"
cat "${OUT}/${NAME}.tar.gz.sha256"
echo "  반입 기록(신청서)에 위 SHA-256 을 적습니다 (docs/AIRGAP.md §6). 서버에는 .tar.gz 하나만 가져가면 됩니다."
