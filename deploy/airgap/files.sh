# shellcheck shell=bash
# 묶음에서 설치 폴더로 옮긴 파일 다루기 — install.sh 가 source 한다. docs/AIRGAP.md §7.2
# 시험: tools/ci/test_airgap_files.sh (CI 는 sudo 로 — 소유자 바꾸기까지), 실제 설치는 Rocky Linux 9 systemd 컨테이너 리허설(AIRGAP.md §13).

# 두 파일의 내용이 같은가. cmp(diffutils)는 최소 설치 OS(Rocky Linux 9 컨테이너 이미지 등)에 없을 수 있다 —
# 없으면 업그레이드 때 고치지 않은 설정까지 모두 '다름'으로 보여 *.new 를 남겼다
same_content() {
  if command -v cmp >/dev/null 2>&1; then cmp -s -- "$1" "$2"
  else [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; fi
}

# 묶음에서 온 프로그램 파일(코드·화면·compose·스크립트·문서)을 root 소유·모두 읽기(쓰기는 소유자만)로 맞춘다: BUNDLE TARGET
# - 일반 계정이 umask 027·077 로 묶음을 풀면 파일이 0640·0600 과 그 계정 소유로 복사되어, api(uid 10001)가 마운트한
#   server/app·web 을 읽지 못해 뜨지 않았다(리허설에서 재현). 그 계정은 컨테이너가 실행하는 코드를 고칠 수도 있었다.
#   root 가 풀어도 묶음을 만든 PC 의 사용자 번호(윈도 PC 면 197xxx)가 그대로 남았다.
# - 묶음에 있는 최상위 이름만 — 설치 폴더에 운영자가 둔 다른 파일(.env 사본 등)은 건드리지 않는다. 심볼릭 링크도 따라가지 않는다.
#   비밀·데이터가 든 곳(.env·config·archive·backups·replica·tls·tls-ca)은 install.sh 가 따로 정하고, 이미지 파일은 복사하지 않는다.
# root 가 아니면 소유자는 두고 권한만 맞춘다(다른 계정의 파일이면 실패 → 1).
normalize_program_files() {
  local bundle=$1 target=$2 p name
  while IFS= read -r -d '' p; do
    name=${p##*/}
    case "$name" in .env|config|archive|backups|replica|tls|tls-ca|images|SHA256SUMS) continue ;; esac
    if [ -L "$target/$name" ] || [ ! -e "$target/$name" ]; then continue; fi
    if [ "$(id -u)" = 0 ]; then chown -R 0:0 -- "$target/$name" || return 1; fi
    chmod -R u+rwX,go+rX,go-w -- "$target/$name" || return 1
  done < <(find "$bundle" -mindepth 1 -maxdepth 1 -print0)
}
