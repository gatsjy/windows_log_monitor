#!/usr/bin/env bash
# Log Monitor Linux 에이전트 설치 (Fluent Bit 을 wlm-agent systemd 서비스로 실행)
#   sudo ./install.sh <서버주소> <포트> <수집 API 키>
#   HTTPS(TLS): sudo TLS_CA_FILE=./ca.crt [TLS_SERVER_NAME=<인증서 DNS 이름>] [TLS_CA_SHA256=<지문>] ./install.sh <서버주소> <포트> <키>
#     설치 묶음의 install-configured.sh 는 서버가 TLS 를 켰으면 이 세 값을 채워서 부른다.
#   Fluent Bit 패키지 폴더: sudo FLUENT_BIT_PACKAGES=./packages ./install.sh ...  (설치 묶음의 install-configured.sh 가 채운다)
#     Fluent Bit 이 없으면 그 폴더에서 이 서버에 맞는 fluent-bit 패키지 하나를 골라 설치한다 — 패키지 관리자(rpm·deb)와
#     아키텍처, 여럿이면 이름의 배포판 표시(el9, bookworm 처럼). 의존 패키지는 설치하지 않는다.
#     설치했으면 지우기(uninstall.sh)가 함께 지우도록 표시를 남긴다.
# 다시 실행하면 설정을 갱신하고 재시작한다.
set -euo pipefail

TLS_CA_FILE=${TLS_CA_FILE:-}           # 서버 인증서를 발급한 CA (PEM). 있으면 TLS 로 보낸다
TLS_SERVER_NAME=${TLS_SERVER_NAME:-}   # 서버 인증서의 DNS 이름. 비우면 서버 주소 (IP 면 필수)
TLS_CA_SHA256=${TLS_CA_SHA256:-}       # 묶음을 만든 서버가 알려 준 CA 지문(첫 인증서 DER 의 SHA-256) — 다른 서버의 ca.crt 와 섞이지 않게
FLUENT_BIT_PACKAGES=${FLUENT_BIT_PACKAGES:-}   # Fluent Bit 패키지(.rpm·.deb)가 든 폴더 (설치 묶음의 packages/)
if [ -n "$TLS_CA_FILE" ]; then DEFAULT_PORT=6977; else DEFAULT_PORT=6976; fi
SERVER_HOST=${1:?사용법: sudo ./install.sh <서버주소> <포트> <수집 API 키>}
SERVER_PORT=${2:-$DEFAULT_PORT}   # 서버의 수집 전용 포트 (평문 WLM_INGEST_PORT 6976, TLS WLM_INGEST_TLS_PORT 6977)
API_KEY=${3:?수집 API 키가 필요합니다}
FLUENT_BIT=${FLUENT_BIT:-/opt/fluent-bit/bin/fluent-bit}
AGENT_HOST=${AGENT_HOST:-$(hostname -s)}
HERE=$(cd "$(dirname "$0")" && pwd)

# 폴더에서 이 서버에 맞는 Fluent Bit 패키지 하나를 고른다 (경로를 출력). 0 = 고름, 1 = 맞는 것이 없거나 여럿(이유를 알림),
# 2 = 폴더에 패키지가 하나도 없음. 첫 파일을 그냥 설치하면 Debian 에서 .rpm 을 만나 rpm 이 없어(127) 멈추거나,
# 이름순으로 앞선 다른 아키텍처 패키지에서 멈췄다.
pick_package() {
  local dir=$1 kind arch tag f example
  local -a all=() fit=() tagged=()
  for f in "$dir"/*.rpm "$dir"/*.deb; do
    if [ -f "$f" ]; then all+=("$f"); fi
  done
  if [ "${#all[@]}" -eq 0 ]; then return 2; fi
  # dpkg 가 자기 자신을 '설치됨'으로 아는 곳이 deb 계열 (rpm 명령만 깔린 Debian 은 deb 로 본다)
  if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' dpkg 2>/dev/null | grep -q 'ok installed'; then
    kind=deb; arch=$(dpkg --print-architecture); example="fluent-bit_4.0.14_${arch}.deb"
  elif command -v rpm >/dev/null 2>&1; then
    kind=rpm; arch=$(uname -m); example="fluent-bit-4.0.14-1.${arch}.rpm"
  else
    echo "rpm·dpkg 가 없어 Fluent Bit 패키지를 설치할 수 없습니다 — Fluent Bit 을 직접 설치한 뒤 다시 실행하세요" >&2
    return 1
  fi
  # 이름이 fluent-bit 인 패키지만 (fluent-bit-4.0.14-1….rpm, fluent-bit_4.0.14…deb). 같은 폴더의 의존 패키지(libpq-….el9_5….rpm)가
  # 배포판 표시로 골라져 설치되고 '설치함' 표시까지 남았다(검토에서 재현). debuginfo·dbgsym 도 빠진다.
  for f in "${all[@]}"; do
    case "$kind:${f##*/}" in
      rpm:fluent-bit-[0-9]*."$arch".rpm | deb:fluent-bit_[0-9]*_"$arch".deb) fit+=("$f") ;;
    esac
  done
  if [ "${#fit[@]}" -gt 1 ]; then
    # 배포판 표시: rpm 은 el + VERSION_ID 앞자리(el9), deb 는 VERSION_CODENAME(bookworm)
    tag=$(
      # shellcheck disable=SC1091
      . /etc/os-release 2>/dev/null || exit 0
      if [ "$kind" = rpm ]; then
        if [ -n "${VERSION_ID:-}" ]; then echo "el${VERSION_ID%%.*}"; fi
      else
        echo "${VERSION_CODENAME:-}"
      fi
    )
    if [ -n "$tag" ]; then
      for f in "${fit[@]}"; do
        case "${f##*/}" in
          *[._-]"$tag"[._-]*) tagged+=("$f") ;;
        esac
      done
      if [ "${#tagged[@]}" -eq 1 ]; then fit=("${tagged[@]}"); fi
    fi
  fi
  if [ "${#fit[@]}" -eq 1 ]; then
    printf '%s\n' "${fit[0]}"
    return 0
  fi
  if [ "${#fit[@]}" -eq 0 ]; then
    echo "이 서버(${kind}, ${arch})에 맞는 Fluent Bit 패키지가 없습니다: ${dir}" >&2
    echo "  있는 것: $(for f in "${all[@]}"; do printf '%s ' "${f##*/}"; done)" >&2
    echo "  필요한 것: ${example} 꼴의 이름 — 그 패키지를 넣은 설치 묶음을 쓰세요" >&2
  else
    echo "이 서버(${kind}, ${arch})에 맞을 수 있는 Fluent Bit 패키지가 여럿입니다: ${dir}" >&2
    echo "  $(for f in "${fit[@]}"; do printf '%s ' "${f##*/}"; done)" >&2
    echo "  하나만 남기거나 이름에 배포판 표시(${tag:-el9·bookworm 처럼})를 넣으세요" >&2
  fi
  return 1
}

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다 (sudo)" >&2
  exit 1
fi
# dpkg 가 풀기만 하고 설정하지 못한 fluent-bit(의존 패키지가 없던 앞선 설치)은 실행 파일이 있어도 쓰지 않는다 —
# 그대로 두면 다시 실행할 때 '완료'로 끝나고 서비스는 공유 라이브러리가 없어 재시작만 되풀이했다
if [ "$FLUENT_BIT" = /opt/fluent-bit/bin/fluent-bit ] && command -v dpkg-query >/dev/null 2>&1; then
  fb_status=$(dpkg-query -W -f='${Status}' fluent-bit 2>/dev/null || true)
  case "$fb_status" in
    *unpacked | *half-configured | *half-installed)
      echo "Fluent Bit 패키지가 반쯤 설치된 상태입니다 (dpkg: $fb_status)." >&2
      echo "  빠진 의존 패키지를 설치한 뒤 sudo dpkg --configure -a, 또는 sudo dpkg -r fluent-bit 로 지운 뒤 다시 실행하세요" >&2
      exit 1 ;;
  esac
fi
# Fluent Bit 이 없으면 패키지를 고르기만 하고, 설치는 아래에서 설정 값을 다 확인한 뒤에 한다
# (잘못된 TLS 이름 등으로 멈출 설치가 패키지만 남기지 않게)
fb_package=""
if [ ! -x "$FLUENT_BIT" ]; then
  rc=2
  # 패키지는 /opt/fluent-bit/bin 에 설치된다 — 다른 FLUENT_BIT 을 정했으면 설치해도 그 파일이 생기지 않는다
  if [ -n "$FLUENT_BIT_PACKAGES" ] && [ "$FLUENT_BIT" = /opt/fluent-bit/bin/fluent-bit ] && ! command -v fluent-bit >/dev/null 2>&1; then
    rc=0; fb_package=$(pick_package "$FLUENT_BIT_PACKAGES") || rc=$?
  fi
  if [ "$rc" -eq 1 ]; then exit 1; fi
  # 패키지로 설치돼 있는데 실행 파일만 없으면 덮어 설치하지 않는다 — 원래 있던 패키지라 지우기 표시를 남길 수 없고,
  # 설치가 실패해 되돌리면 그 패키지까지 지운다
  fb_had=""
  case "$fb_package" in
    *.rpm) if rpm -q fluent-bit >/dev/null 2>&1; then fb_had=1; fi ;;
    *.deb) if dpkg-query -W -f='${Status}' fluent-bit 2>/dev/null | grep -q 'ok installed'; then fb_had=1; fi ;;
  esac
  if [ -n "$fb_had" ]; then
    echo "fluent-bit 패키지는 설치돼 있지만 $FLUENT_BIT 이 없습니다." >&2
    echo "  그 패키지를 다시 설치(rpm -Uvh --replacepkgs 또는 dpkg -i)하거나 지운 뒤 다시 실행하세요" >&2
    exit 1
  fi
  if [ "$rc" -eq 2 ]; then
    echo "Fluent Bit 이 없습니다: $FLUENT_BIT" >&2
    if command -v fluent-bit >/dev/null 2>&1; then
      echo "다른 곳에 있는 Fluent Bit 을 쓰려면: FLUENT_BIT=$(command -v fluent-bit) 로 다시 실행" >&2
    fi
    echo "설치: https://docs.fluentbit.io/manual/installation/linux  (또는 FLUENT_BIT=/경로 지정)" >&2
    exit 1
  fi
  echo "Fluent Bit 패키지: ${fb_package##*/} (설정을 확인한 뒤 설치)"
fi
if [[ "$API_KEY" =~ [\|\&\\] ]]; then
  echo "API 키에 | & \\ 문자는 쓸 수 없습니다" >&2
  exit 1
fi

# TLS: 이름과 CA 를 설치 전에 확인한다. 잘못되면 Fluent Bit 이 뜨지 못하고 재시작만 반복한다(ca_file 오류는 기동 실패).
sed_tls=()
if [ -n "$TLS_CA_FILE" ]; then
  if [ ! -f "$TLS_CA_FILE" ] || ! grep -q -- "-----BEGIN CERTIFICATE-----" "$TLS_CA_FILE"; then
    echo "CA 인증서(PEM) 파일이 아닙니다: $TLS_CA_FILE" >&2
    exit 1
  fi
  if [ -z "$TLS_SERVER_NAME" ]; then
    # Fluent Bit 은 IP SAN 으로 이름을 검증하지 못한다 → 서버 주소가 IP 면 인증서의 DNS 이름을 따로 받는다
    if [[ "$SERVER_HOST" == *:* || ! "$SERVER_HOST" =~ [A-Za-z] ]]; then
      echo "서버 주소가 IP($SERVER_HOST)이면 TLS_SERVER_NAME 에 서버 인증서의 DNS 이름을 주세요" >&2
      exit 1
    fi
    TLS_SERVER_NAME=$SERVER_HOST
  fi
  # DNS 이름만 (영문자 1자 이상). 설정 파일과 sed 치환에 그대로 들어가므로 | & \ 등은 이 정규식에서 걸러진다
  name_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
  if [ "${#TLS_SERVER_NAME}" -gt 253 ] || ! [[ "$TLS_SERVER_NAME" =~ $name_re ]] || ! [[ "$TLS_SERVER_NAME" =~ [A-Za-z] ]]; then
    echo "TLS_SERVER_NAME 이 DNS 이름이 아닙니다: $TLS_SERVER_NAME (영문자·숫자·-·. 만)" >&2
    exit 1
  fi
  # 인증서 블록만 (줄끝 CR 제거) — 개인키·설명 글이 섞인 파일도 PC 에는 인증서만 둔다. 지문은 openssl 없이도 확인한다
  ca_pem=$(tr -d '\r' < "$TLS_CA_FILE" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p')
  first_b64=$(printf '%s\n' "$ca_pem" | awk '/-----BEGIN CERTIFICATE-----/{n++; next} /-----END CERTIFICATE-----/{if (n == 1) exit; next} n == 1 {print}' | tr -d ' \n')
  if [ -z "$first_b64" ] || ! printf '%s' "$first_b64" | base64 -d >/dev/null 2>&1; then
    echo "CA 인증서가 깨졌습니다(base64): $TLS_CA_FILE" >&2
    exit 1
  fi
  ca_sha=$(printf '%s' "$first_b64" | base64 -d | sha256sum | cut -d' ' -f1)
  echo "CA SHA-256: $ca_sha"
  if [ -n "$TLS_CA_SHA256" ] && [ "$ca_sha" != "$(printf '%s' "$TLS_CA_SHA256" | tr 'A-F' 'a-f')" ]; then
    echo "CA 파일이 서버가 묶어 준 것과 다릅니다 (SHA-256 $ca_sha, 묶음 $TLS_CA_SHA256): $TLS_CA_FILE" >&2
    exit 1
  fi
  if command -v openssl >/dev/null 2>&1; then
    if ! printf '%s\n' "$ca_pem" | openssl x509 -noout -subject -enddate; then
      echo "CA 인증서를 읽을 수 없습니다: $TLS_CA_FILE" >&2
      exit 1
    fi
    if ! printf '%s\n' "$ca_pem" | openssl x509 -noout -checkend 0 >/dev/null; then
      echo "CA 인증서가 만료되었습니다: $TLS_CA_FILE" >&2
      exit 1
    fi
    if ! printf '%s\n' "$ca_pem" | openssl x509 -noout -text | grep -q 'CA:TRUE'; then
      echo "CA 인증서가 아닙니다 (server.crt 를 넣었나요?): $TLS_CA_FILE" >&2
      exit 1
    fi
    not_before=$(printf '%s\n' "$ca_pem" | openssl x509 -noout -startdate | cut -d= -f2)
    if [ "$(date -d "$not_before" +%s 2>/dev/null || echo 0)" -gt "$(date +%s)" ]; then
      echo "경고: CA 인증서가 아직 유효하지 않습니다(시작 ${not_before}) — 이 PC 의 시계(NTP)를 확인하세요" >&2
    fi
  else
    echo "경고: openssl 이 없어 CA 의 만료·용도는 확인하지 않았습니다 (지문은 확인함)" >&2
  fi
  # 4칸 + '#' + 3칸으로 적힌 키 줄만 6칸 들여쓰기로 푼다 (install.ps1 Enable-Block 과 같은 결과, 설명 줄은 그대로)
  sed_tls=(-e '/# @@TLS_BEGIN/,/# @@TLS_END/ s/^\( *\)# \(  \)/\1\2/')
  echo "보낼 곳: ${SERVER_HOST}:${SERVER_PORT} (TLS, 인증서 이름 ${TLS_SERVER_NAME})"
else
  if [ -n "$TLS_SERVER_NAME" ]; then
    echo "경고: TLS_CA_FILE 이 없어 TLS_SERVER_NAME 은 쓰지 않습니다 (평문 HTTP)" >&2
  fi
  TLS_SERVER_NAME=""
  echo "보낼 곳: ${SERVER_HOST}:${SERVER_PORT} (평문 HTTP)"
fi

install -d -m 700 /etc/wlm-agent /var/lib/wlm-agent /var/lib/wlm-agent/buffer
if [ -n "$fb_package" ]; then
  case "$fb_package" in
    *.rpm) rpm -Uvh "$fb_package" ;;   # 의존 패키지가 없으면 아무것도 설치하지 않고 실패한다
    *.deb)
      # dpkg 는 의존 패키지가 없으면 풀어 놓기만 하고 실패한다 — 반쯤 설치된 것을 지우고 멈춘다
      # (전에 지운 fluent-bit 의 설정 파일이 남아 있었으면 그것은 두고 이번에 푼 것만 지운다: -r)
      fb_before=$(dpkg-query -W -f='${Status}' fluent-bit 2>/dev/null || true)
      if ! dpkg -i "$fb_package"; then
        case "$fb_before" in
          *config-files) dpkg -r fluent-bit >/dev/null 2>&1 || true ;;
          *) dpkg --purge fluent-bit >/dev/null 2>&1 || true ;;
        esac
        echo "Fluent Bit 패키지를 설치하지 못했습니다 (위 dpkg 메시지 — 빠진 의존 패키지를 먼저 설치한 뒤 다시 실행). 풀어 놓은 것은 지웠습니다." >&2
        exit 1
      fi ;;
  esac
  # 지우기(uninstall.sh)가 이 패키지도 지우게 하는 표시 — 원래 있던 Fluent Bit 에는 남기지 않는다
  echo fluent-bit > /etc/wlm-agent/fluent-bit-package
  if [ ! -x "$FLUENT_BIT" ]; then
    echo "Fluent Bit 패키지를 설치했지만 $FLUENT_BIT 이 없습니다 (FLUENT_BIT=/경로 로 다시 실행)" >&2
    exit 1
  fi
fi
if [ -n "$TLS_CA_FILE" ]; then
  # 틀의 tls.ca_file 위치. 위에서 읽어 둔 인증서 블록만 임시 파일 → 이름 바꾸기 (같은 파일로 다시 실행해도 안전)
  printf '%s\n' "$ca_pem" > /etc/wlm-agent/.ca.crt.new
  chmod 644 /etc/wlm-agent/.ca.crt.new
  mv -f /etc/wlm-agent/.ca.crt.new /etc/wlm-agent/ca.crt
fi
# sed_tls 는 비어 있을 수 있다: set -u 인 옛 bash(4.3 이하)에서도 되도록 ${배열[@]+...} 꼴로 편다
sed -e "s|@SERVER_HOST@|${SERVER_HOST}|g" \
    -e "s|@SERVER_PORT@|${SERVER_PORT}|g" \
    -e "s|@API_KEY@|${API_KEY}|g" \
    -e "s|@AGENT_HOST@|${AGENT_HOST}|g" \
    -e "s|@TLS_SERVER_NAME@|${TLS_SERVER_NAME}|g" \
    ${sed_tls[@]+"${sed_tls[@]}"} \
    "$HERE/fluent-bit.yaml" > /etc/wlm-agent/fluent-bit.yaml
chmod 600 /etc/wlm-agent/fluent-bit.yaml   # API 키 포함
# 지우는 스크립트를 설정 폴더(root 전용)에 둔다 — 설치 묶음(API 키 포함)을 지운 뒤에도 sudo /etc/wlm-agent/uninstall.sh 로
if [ -f "$HERE/uninstall.sh" ]; then
  install -m 700 "$HERE/uninstall.sh" /etc/wlm-agent/uninstall.sh
fi

cat > /etc/systemd/system/wlm-agent.service <<EOF
[Unit]
Description=Log Monitor agent (Fluent Bit)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${FLUENT_BIT} -c /etc/wlm-agent/fluent-bit.yaml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wlm-agent
systemctl restart wlm-agent
sleep 2
systemctl --no-pager --lines=5 status wlm-agent || true
echo "완료: 30초 안에 서버의 '수집 PC' 화면에 ${AGENT_HOST} 가 나타납니다."
if [ -f /etc/wlm-agent/uninstall.sh ]; then
  echo "지우기: sudo /etc/wlm-agent/uninstall.sh"
fi
