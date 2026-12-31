# shellcheck shell=bash
# 묶음에서 설치 폴더로 옮긴 파일 다루기 — install.sh 가 source 한다. docs/AIRGAP.md §7.2
# 시험: tools/ci/test_airgap_files.sh (CI 는 sudo 로 — 소유자 바꾸기까지), 실제 설치는 Rocky Linux 9 systemd 컨테이너 리허설(AIRGAP.md §13).

# 두 설정 파일의 내용이 같은가 — 줄 끝(CRLF·LF)은 보지 않는다: 윈도 PC(autocrlf)에서 만든 묶음은 CRLF 라, 고치지 않은 설정까지
# 모두 '다름'으로 보여 *.new 를 남겼다. cmp(diffutils)는 최소 설치 OS(Rocky Linux 9 컨테이너 이미지 등)에 없어 쓰지 않는다
same_content() { [ "$(tr -d '\r' < "$1" | sha256sum)" = "$(tr -d '\r' < "$2" | sha256sum)" ]; }

# 설치된 대시보드가 예전 버전의 기본 그대로인가(화면에서 고친 적이 없는가): <설치된 파일> <config/ 아래 이름> <지난 기본값의 해시 목록>
# 그러면 새 기본으로 바꿔도 잃을 것이 없다. *.new 로만 두면 옮기는 사람이 없어, 올린 서버에 새 대시보드가 보이지 않았다.
# 목록(dashboard-defaults.sha256)에 있는 이름만 — 알림 규칙처럼 탐지를 바꾸는 설정은 사람이 견줘 옮긴다
is_old_default() {
  local sum
  sum=$(tr -d '\r' < "$1" | sha256sum) || return 1
  [ -r "$3" ] && tr -d '\r' < "$3" | grep -qxF -- "${sum%% *}  $2"
}

# 묶음에서 온 프로그램 파일(코드·화면·compose·스크립트·문서)을 root 소유·모두 읽기(쓰기는 소유자만)로 맞춘다: BUNDLE TARGET
# - 일반 계정이 umask 027·077 로 묶음을 풀면 파일이 0640·0600 과 그 계정 소유로 복사되어, api(uid 10001)가 마운트한
#   server/app·web 을 읽지 못해 뜨지 않았다(리허설에서 재현). 그 계정은 컨테이너가 실행하는 코드를 고칠 수도 있었다.
#   root 가 풀어도 묶음을 만든 PC 의 사용자 번호(윈도 PC 면 197xxx)가 그대로 남았다.
# - 묶음에 있는 최상위 이름만 — 설치 폴더에 운영자가 둔 다른 파일(.env 사본 등)은 건드리지 않는다. 심볼릭 링크도 따라가지 않는다.
#   비밀·데이터가 든 곳(.env·config·archive·backups·replica·tls·tls-ca)은 install.sh 가 따로 정하고, 이미지 파일은 복사하지 않는다.
# - 설치 폴더 자체도 — tar 가 묶음 폴더의 소유자·권한을 그대로 옮겨, 묶음을 푼 일반 계정이 폴더의 주인이 됐다(리허설에서 재현):
#   안의 파일이 root 소유여도 그 계정이 root 가 실행하는 docker-compose.yml 을 다른 파일로 바꿔 끼울 수 있고, 다른 관리자는 들어가지 못했다(700).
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
  # 끝의 / : 설치 폴더가 다른 디스크로 가는 링크여도 그 폴더를
  if [ "$(id -u)" = 0 ]; then chown 0:0 -- "$target/" || return 1; fi
  chmod u+rwx,go+rx,go-w -- "$target/" || return 1
}

# 데이터 폴더를 소유자만 열게 한다: TARGET — archive/ 에는 수집 로그 원본(계정·IP·메시지), backups/·replica/ 에는 DB 백업이 있다.
# 안의 파일은 컨테이너가 모두 읽기(0644)로 쓰므로 폴더에서 막는다. 예전 설치의 archive/(0755)도 업그레이드 때 여기를 지난다.
# 소유자(archive 는 uid 10001)는 install.sh 7단계가 맞춘다. root 가 아니면 남의 폴더라 못 바꿀 수 있다 → 1 (멈추지 않고 알리게)
restrict_data_dirs() {
  local d rc=0
  for d in archive backups replica; do
    chmod 700 -- "$1/$d" 2>/dev/null || [ "$(stat -c %a -- "$1/$d" 2>/dev/null)" = 700 ] || rc=1
  done
  return "$rc"
}

# 이 서버의 IPv4 하나(없으면 빈 글): 기본 경로가 나가는 네트워크 카드의 것을 먼저, 없으면(폐쇄망은 기본 경로가 없을 수 있다) 처음 나오는 것.
# Docker·가상 머신이 만든 다리의 주소(172.17.0.1 등)는 다른 PC 에서 닿지 않아 뺀다. Docker 의 다리는 늘 br- 뒤 16진수 12자리 —
# 길이까지 봐야 운영자가 만든 br-db·br-fe 를 빼지 않는다({12} 는 옛 mawk 가 모른다)
server_ip() {
  local dev
  if command -v ip >/dev/null 2>&1; then
    dev=$(ip -4 route show default 2>/dev/null | awk '!d {for (i = 1; i < NF; i++) if ($i == "dev") d = $(i + 1)} END {print d}') || dev=""
    ip -4 -o addr show scope global 2>/dev/null | awk -v dev="$dev" '
      $2 ~ /^(docker|veth|virbr|cni|flannel|podman|lxc|lxd)/ || (length($2) == 15 && $2 ~ /^br-[0-9a-f]+$/) {next}
      {sub(/\/.*/, "", $4)} first == "" {first = $4} $2 == dev && own == "" {own = $4}
      END {print (own != "" ? own : first)}' || true
  else
    hostname -I 2>/dev/null | awk '{print $1}' || true
  fi
}

# 사용자가 접속하는 주소(WLM_PUBLIC_URL — 알림 메일의 링크, 에이전트 설치 묶음의 서버 주소): <--public-url 값, 없으면 빈 글> <화면 포트>
# 주지 않으면 이 서버의 IP 로, 'http://' 를 빼고 주면 붙여서. 앞이 없으면 링크가 열리지 않고 서버 주소도 비었다. TLS 는 https:// 로 줄 때만
public_url() {
  local ip
  case "$1" in
    [Hh][Tt][Tt][Pp][Ss]://*) printf 'https://%s' "${1#*://}" ;;   # HTTPS:// 로 주면 https 로 보지 않아 평문으로 설치됐다
    [Hh][Tt][Tt][Pp]://*) printf 'http://%s' "${1#*://}" ;;
    *://*) printf '%s' "$1" ;;
    "") ip=$(server_ip); printf 'http://%s:%s' "${ip:-localhost}" "$2" ;;
    *) printf 'http://%s' "$1" ;;
  esac
}

# config/ 안의 심볼릭 링크(그 밖에 일반 파일·폴더가 아닌 것도)를 다섯 개까지 낸다: TARGET — 없으면 빈 글.
# config/ 는 api(uid 10001)가 쓴다. 침해된 api 가 호스트 파일을 가리키는 링크를 심어 두면, root 로 도는 설치가 새 기본 설정을 복사하다
# 그 파일을 덮어썼다(재현). config 자체가 링크인 것은 api 가 만들 수 없는 것(운영자가 둠)이라 따라간다. cat -v: 이름 속 제어 문자
config_links() {
  [ -d "$1/config" ] || return 0
  find "$1/config/" -mindepth 1 ! -type f ! -type d -print 2>/dev/null | sed -n '1,5p' | cat -v || true
}
