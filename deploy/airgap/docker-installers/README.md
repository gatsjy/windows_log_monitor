# 서버용 Docker 오프라인 설치 파일 (반입 묶음에 함께 넣을 파일)

Docker 가 없는 폐쇄망 서버에 `install.sh --install-docker` 가 설치하는 파일입니다(ADR-071, [docs/AIRGAP.md](../../../docs/AIRGAP.md) §4).
`make-bundle.sh` 가 받아 해시를 확인하고 반입 묶음의 `docker-installers/` 로 복사합니다(`--no-docker` 면 넣지 않음).
설치 파일은 저장소에 올리지 않고(.gitignore), `*.sha256`(고정 해시)만 둡니다.

| 파일 | 받는 곳 | 해시 |
|---|---|---|
| `docker-<버전>-<x86_64·aarch64>.tgz` — Docker Engine 정적 바이너리(dockerd·docker·containerd·runc 등) | download.docker.com/linux/static/stable/ | 공식 해시 파일이 없어(404) 처음 받은 파일로 고정 |
| `docker-compose-<버전>-linux-<x86_64·aarch64>` — Compose 플러그인 | github.com/docker/compose/releases | 공식 `.sha256` 과 같음 |

버전을 올릴 때(`DOCKER_VERSION`·`COMPOSE_VERSION`):
1. `make-bundle.sh` 를 돌리면 고정 해시가 없는 파일은 해시를 새로 만들고 '확인한 뒤 커밋하세요'라고 알립니다.
2. Docker 정적 바이너리는 공식 해시가 없으니 **다른 망(다른 PC·회선)에서 한 번 더 받아 같은 해시인지** 확인한 뒤 `.sha256` 을 커밋합니다.
3. Compose 는 compose 파일의 `env_file.required` 때문에 **2.24 이상**이어야 합니다(`docker-offline.sh` 의 `COMPOSE_MIN`).

라이선스: Moby(Docker Engine)·containerd·runc·Compose 는 Apache 2.0, docker-init(tini)은 MIT — 저장소 README 의 '구성요소와 라이선스' 표.
