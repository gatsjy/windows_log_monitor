#!/usr/bin/env bash
# Log Monitor Linux 에이전트 제거
#   sudo /etc/wlm-agent/uninstall.sh                 지울 것을 보여 주고 물은 뒤 지움 (설치할 때 여기에 복사해 둔다)
#   sudo /etc/wlm-agent/uninstall.sh --yes           묻지 않음 (여러 대: ssh·ansible 로 돌릴 때)
#   sudo /etc/wlm-agent/uninstall.sh --keep-data     읽은 위치·못 보낸 로그(/var/lib/wlm-agent)는 남김 — 다시 설치해도 중복·누락 없게
#   sudo /etc/wlm-agent/uninstall.sh --keep-fluent-bit  설치 묶음이 설치한 Fluent Bit 패키지도 남김
# 지우는 것: wlm-agent 서비스(덧붙인 설정 조각 wlm-agent.service.d 포함), /etc/wlm-agent(설정 — 수집 API 키·CA),
#   /var/lib/wlm-agent(읽은 위치·버퍼), Fluent Bit 패키지 — 설치 묶음이 설치했다는 표시(install.sh 가 묶음의 packages/ 에서
#   설치할 때 남김)가 있고 다른 서비스·프로그램·패키지가 쓰지 않을 때만. 남기면 그 표시도 설정 폴더와 함께 지워진다
#   (그 뒤로는 관리자의 것).
# 설치 묶음 폴더(API 키 포함)를 지운 뒤에도 쓸 수 있게 install.sh 가 이 파일을 /etc/wlm-agent 에 root 전용으로 둔다.
# 종료 코드: 0 = 지움(또는 설치된 것 없음), 1 = 남은 것 있음·취소·root 아님, 2 = 옵션 오류
set -uo pipefail

# 설치된 이 파일(/etc/wlm-agent/uninstall.sh)이 자기 폴더를 지운다 — 본문을 함수로 다 읽은 뒤 맨 아래 한 줄로 실행한다
main() {
  local yes=0 keep_data=0 keep_fb=0 arg
  for arg in "$@"; do
    case "$arg" in
      -y|--yes) yes=1 ;;
      --keep-data) keep_data=1 ;;
      --keep-fluent-bit) keep_fb=1 ;;
      -h|--help) sed -n '2,/^[^#]/{/^#/p}' "$0"; return 0 ;;
      *) echo "모르는 옵션: $arg (--yes, --keep-data, --keep-fluent-bit)" >&2; return 2 ;;
    esac
  done
  if [ "$(id -u)" -ne 0 ]; then
    echo "root 권한이 필요합니다: sudo $0" >&2
    return 1
  fi

  local unit=/etc/systemd/system/wlm-agent.service conf=/etc/wlm-agent data=/var/lib/wlm-agent
  # 관리자가 덧붙인 설정 조각(systemctl edit — /etc, 켜져 있는 동안만 — /run, systemctl set-property 의 자원 제한 —
  # system.control): 서비스와 함께 지운다. 남기면 다음 설치의 서비스에 그대로 붙는다
  local dropins=(/etc/systemd/system/wlm-agent.service.d /run/systemd/system/wlm-agent.service.d
    /etc/systemd/system.control/wlm-agent.service.d /run/systemd/system.control/wlm-agent.service.d)
  local mark=/etc/wlm-agent/fluent-bit-package fb=/opt/fluent-bit/bin/fluent-bit
  local has_unit=0 pkg_tool="" pkg_status="" fb_note="" other="" needed="" chunks=0 work=0 failed=0
  # 유닛 파일만 지워지고 서비스는 아직 도는 경우(앞선 실행이 멈추지 못함)도 서비스가 있는 것으로 본다
  local d
  for d in "${dropins[@]}"; do [ -d "$d" ] && has_unit=1; done
  if [ -f "$unit" ] || systemctl is-active --quiet wlm-agent 2>/dev/null; then
    has_unit=1
  fi
  # Fluent Bit 패키지: 이 설치 묶음이 설치했다는 표시가 있고, 다른 서비스·프로그램·패키지가 그 Fluent Bit 을 쓰지 않을 때만
  # 지운다
  if command -v rpm >/dev/null 2>&1 && rpm -q fluent-bit >/dev/null 2>&1; then
    pkg_tool=rpm
  elif command -v dpkg-query >/dev/null 2>&1; then
    # 상태는 마지막 낱말로 본다 — 'install ok installed' 만 찾으면 보류(hold ok installed)·반쯤 설치된 패키지를 놓쳐
    # 표시만 지우고 패키지는 말없이 남겼다. 지워졌는데 설정 파일만 남은 것(config-files)은 없는 것이다
    pkg_status=$(dpkg-query -W -f='${Status}' fluent-bit 2>/dev/null) || pkg_status=""
    case ${pkg_status##* } in
      ""|not-installed|config-files) ;;
      *) pkg_tool=dpkg ;;
    esac
  fi
  if [ -n "$pkg_tool" ]; then
    # 유닛 파일과 덮어쓰기 조각(*.service.d/*.conf — ExecStart 를 바꾸는 곳)을 systemd 가 읽는 시스템 유닛 폴더 모두에서
    # 본다: 켜져 있는 동안만 있는 유닛(/run), 관리자가 직접 넣는 유닛(/usr/local/lib)까지. 사용자 유닛(systemd --user)은
    # 공용 폴더만 — 사용자 홈(~/.config/systemd/user)은 보지 않는다(응답 없는 네트워크 홈이면 제거가 멈춘다).
    # wlm-agent·fluent-bit 시스템 서비스는 빼고 따로 본다(아래 is-enabled) — 사용자 유닛은 이름이 같아도 다른 것이다.
    # /usr 를 합친 배포판(/lib → usr/lib)이면 /lib 대신 /usr/lib 를 한 번 더 넘겨 sort -u 로 접는다(같은 파일이 두 경로로)
    local lib=/lib
    if [ /lib -ef /usr/lib ]; then lib=/usr/lib; fi
    other=$( {
      grep -l -s -F -- "$fb" \
        /etc/systemd/system/*.service /etc/systemd/system/*.service.d/*.conf \
        /run/systemd/system/*.service /run/systemd/system/*.service.d/*.conf /run/systemd/transient/*.service \
        /usr/local/lib/systemd/system/*.service /usr/local/lib/systemd/system/*.service.d/*.conf \
        /usr/lib/systemd/system/*.service /usr/lib/systemd/system/*.service.d/*.conf \
        "$lib"/systemd/system/*.service "$lib"/systemd/system/*.service.d/*.conf \
        | grep -v -E '/(wlm-agent|fluent-bit)\.service(\.d/[^/]*)?$'
      grep -l -s -F -- "$fb" \
        /etc/systemd/user/*.service /etc/systemd/user/*.service.d/*.conf \
        /run/systemd/user/*.service /run/systemd/user/*.service.d/*.conf \
        /usr/local/lib/systemd/user/*.service /usr/local/lib/systemd/user/*.service.d/*.conf \
        /usr/lib/systemd/user/*.service /usr/lib/systemd/user/*.service.d/*.conf \
        "$lib"/systemd/user/*.service "$lib"/systemd/user/*.service.d/*.conf
    } | sort -u | tr '\n' ' ')
    if [ ! -f "$mark" ]; then
      fb_note="남김 — 이 설치 묶음이 설치했다는 표시가 없습니다 (필요 없으면 직접: $pkg_tool 로 fluent-bit 제거)"
    elif [ "$keep_fb" -eq 1 ]; then
      fb_note="남김 (--keep-fluent-bit)"
    elif systemctl is-enabled --quiet fluent-bit 2>/dev/null || systemctl is-active --quiet fluent-bit 2>/dev/null; then
      fb_note="남김 — fluent-bit 서비스가 켜져 있습니다 (다른 용도로 쓰는 중)"
    elif [ -n "$other" ]; then
      fb_note="남김 — 다른 서비스가 씁니다: $other"
    else
      # 다른 패키지가 이 Fluent Bit 에 의존하면 패키지 관리자가 지우기를 거절한다 — 미리 보고 남긴다(지울 때마다 실패로
      # 끝나 다시 실행해도 같은 데서 멈추지 않게). 시험 실행이라 아무것도 바꾸지 않는다. 메시지는 영어로 읽는다(LC_ALL=C).
      # dpkg 는 이 제거로 깨지는 의존만 ' <패키지> depends on <의존>' 으로 적는다(Pre-Depends 도 — Debian 12 실측, 'pre-depends on'
      # 도 받아 둔다) — 의존 쪽은 이름으로 보지 않는다(대안 'a | fluent-bit' 이면 fluent-bit 이 뒤에 오고, Provides 이름이면 없다)
      if [ "$pkg_tool" = rpm ]; then
        needed=$(LC_ALL=C rpm -e --test fluent-bit 2>&1 | sed -n 's/.* is needed by (installed) \(.*\)$/\1/p' | sort -u | tr '\n' ' ')
      else
        needed=$(LC_ALL=C dpkg --dry-run -r fluent-bit 2>&1 | sed -n 's/^ \([^ ]*\) \(pre-\)\{0,1\}depends on .*$/\1/p' | sort -u | tr '\n' ' ')
      fi
      if [ -n "$needed" ]; then
        fb_note="남김 — 다른 패키지가 이 Fluent Bit 에 의존합니다: $needed"
      fi
    fi
  fi
  if [ -d "$data/buffer" ]; then
    chunks=$(find "$data/buffer" -type f -name '*.flb' 2>/dev/null | wc -l | tr -d ' ')
  fi

  echo "Log Monitor 에이전트 제거"
  if [ "$has_unit" -eq 1 ]; then
    echo "  지움: 서비스 wlm-agent ($(systemctl is-active wlm-agent 2>/dev/null || true))"; work=1
  fi
  if [ -d "$conf" ]; then echo "  지움: $conf (설정 — 수집 API 키·CA)"; work=1; fi
  if [ -d "$data" ]; then
    if [ "$keep_data" -eq 1 ]; then
      echo "  남김: $data (읽은 위치, 못 보낸 로그 조각 ${chunks}개)"
    else
      echo "  지움: $data (읽은 위치, 못 보낸 로그 조각 ${chunks}개)"; work=1
    fi
  fi
  if [ -n "$pkg_tool" ] && [ -z "$fb_note" ]; then
    if [ "${pkg_status%% *}" = hold ]; then
      # 보류는 apt 가 판을 올리지 않게 하는 표시일 뿐 — dpkg -r 은 지운다. 누군가 묶어 둔 것이라 보여 준다
      echo "  지움: Fluent Bit 패키지 (설치 묶음이 설치함 — 보류(hold) 표시가 있지만 지웁니다)"; work=1
    else
      echo "  지움: Fluent Bit 패키지 (설치 묶음이 설치함)"; work=1
    fi
  elif [ -n "$fb_note" ]; then
    echo "  Fluent Bit 패키지: $fb_note"
  fi
  if [ "$work" -eq 0 ]; then
    echo "지울 것이 없습니다: 이 서버에 에이전트가 설치되어 있지 않습니다."
    return 0
  fi
  if [ "$yes" -ne 1 ]; then
    if [ ! -t 0 ]; then
      echo "물어볼 수 없습니다(터미널 아님) — 묻지 않고 지우려면 --yes 를 붙입니다. 바꾼 것은 없습니다." >&2
      return 1
    fi
    local answer=""
    read -r -p "지울까요? [y/N] " answer || answer=""
    case "$answer" in
      y|Y|yes|YES) ;;
      *) echo "취소했습니다. 바꾼 것은 없습니다."; return 1 ;;
    esac
  fi

  if [ "$has_unit" -eq 1 ]; then
    systemctl disable --now wlm-agent >/dev/null 2>&1 || systemctl stop wlm-agent >/dev/null 2>&1 || true
    if systemctl is-active --quiet wlm-agent 2>/dev/null; then
      # 유닛·설정을 남겨 둔다 — 멈춘 뒤 다시 실행하면 이어서 지운다
      echo "서비스 wlm-agent 가 멈추지 않았습니다: sudo systemctl stop wlm-agent 뒤 다시 실행하세요" >&2
      failed=1
    else
      rm -f "$unit"
      rm -rf "${dropins[@]}"
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl reset-failed wlm-agent >/dev/null 2>&1 || true
      echo "지움: 서비스 wlm-agent"
    fi
  fi
  if [ -n "$pkg_tool" ] && [ -z "$fb_note" ] && [ "$failed" -eq 0 ]; then
    # 서비스를 멈춘 뒤에도 이 Fluent Bit(실행 파일)이 돌고 있으면 누군가 따로 쓰는 것이다. 이름(pgrep -x)이 아니라 실행
    # 파일의 장치·inode 로 본다 — 이름만 보면 컨테이너 안의 다른 fluent-bit 때문에 남겼고, pgrep 이 없는 서버도 있다.
    # 먼저 링크 글(readlink — 파일 시스템에 묻지 않음)로 이름이 fluent-bit 인 것만 고른다: 모든 프로세스의 실행 파일을
    # stat 하면 응답 없는 NFS·FUSE 위의 프로그램 하나 때문에 제거가 멈춘다(재현). 이름을 바꾼 하드 링크로 돌리면 놓친다.
    # 패키지를 그 자리에서 올렸으면 돌던 프로세스의 실행 파일은 지워진 옛 파일('… (deleted)', inode 가 다름)이라 그 파일이
    # 있던 폴더를 이 서버의 패키지 폴더와 견준다. 링크 글은 마운트 네임스페이스가 같으면 이 셸의 / 에서 본 경로, 다르면 그
    # 네임스페이스의 / 에서 본 경로다 — 컨테이너·systemd 는 그것을 프로세스의 / 로 삼으므로(pivot_root·/ 위로 옮기기)
    # /proc/<pid>/root 아래에서 찾는다. 그래서 컨테이너 안의 같은 경로(다른 폴더)는 빼고, systemd 가 가둔 서비스(같은 /)와
    # 이 폴더를 다른 경로·다른 루트에 바인드 마운트해 돌리는 것(chroot·nspawn·컨테이너의 -v)은 같은 폴더로 본다.
    # 파일 하나만 바인드했으면(-v …/bin/fluent-bit:/usr/bin/fluent-bit) 폴더가 다르지만, 올린 뒤에도 바인드가 옛 파일을 잡고
    # 있어 그 경로가 지금도 실행 중인 그 파일이다 — 그것도 같은 것으로 본다(다른 곳의 파일 하나를 바인드해 돌다 그 파일이
    # 바뀐 컨테이너도 남기는 쪽으로 본다).
    # 링크 글을 늘 이 셸의 / 에서 찾으면 컨테이너의 같은 경로가 걸리고, 늘 그 프로세스의 / 에서 찾으면 chroot 를 놓친다.
    # 새 네임스페이스에서 / 를 바꾸지 않고 chroot 만 한 것은 놓친다(링크 글이 그 / 에서 본 경로가 아니다)
    local p link at busy=""
    for p in /proc/[0-9]*; do
      link=$(readlink "$p/exe" 2>/dev/null) || continue
      case $link in
        */fluent-bit)
          if [ "$p/exe" -ef "$fb" ]; then busy="$busy ${p#/proc/}"; fi ;;
        */"fluent-bit (deleted)")
          link=${link% (deleted)}
          if [ "$p/ns/mnt" -ef "/proc/$$/ns/mnt" ]; then at=$link; else at=$p/root$link; fi
          if [ "${at%/*}" -ef "${fb%/*}" ] || [ "$at" -ef "$p/exe" ]; then busy="$busy ${p#/proc/}"; fi ;;
      esac
    done
    if [ -n "$busy" ]; then
      echo "Fluent Bit 패키지는 남깁니다: 그 Fluent Bit 을 실행 중인 프로세스가 있습니다 (PID$busy)."
      echo "  필요 없으면 그 프로세스를 끝낸 뒤 직접: $pkg_tool 로 fluent-bit 제거 ($([ "$pkg_tool" = rpm ] && echo 'rpm -e' || echo 'dpkg -r') fluent-bit)"
    else
      # 패키지 관리자가 말한 까닭(오류 출력)을 그대로 보여 준다 — 버리면 왜 멈췄는지 알 수 없었다
      local rc=0 msg=""
      if [ "$pkg_tool" = rpm ]; then msg=$(rpm -e fluent-bit 2>&1 >/dev/null) || rc=$?; else msg=$(dpkg -r fluent-bit 2>&1 >/dev/null) || rc=$?; fi
      if [ "$rc" -eq 0 ]; then
        echo "지움: Fluent Bit 패키지"
      else
        echo "Fluent Bit 패키지를 지우지 못했습니다 ($pkg_tool, 종료 코드 $rc):" >&2
        if [ -n "$msg" ]; then printf '%s\n' "$msg" | sed 's/^/    /' >&2; fi
        echo "  원인을 고친 뒤 다시 실행합니다. 패키지는 남기고 나머지만 지우려면 --keep-fluent-bit 를 붙입니다." >&2
        failed=1
      fi
    fi
  fi
  # 설정 폴더(Fluent Bit 표시 포함)는 위가 다 된 뒤에 — 실패하면 표시가 남아 다시 실행하면 이어서 지운다
  if [ "$failed" -eq 0 ] && [ -d "$conf" ]; then
    if rm -rf "$conf"; then echo "지움: $conf"; else failed=1; fi
  fi
  if [ "$failed" -eq 0 ] && [ -d "$data" ] && [ "$keep_data" -eq 0 ]; then
    if rm -rf "$data"; then echo "지움: $data"; else failed=1; fi
  fi

  if [ "$failed" -ne 0 ]; then
    echo "다 지우지 못했습니다 (위 메시지를 보세요). 원인을 고친 뒤 다시 실행하면 이어서 지웁니다."
    return 1
  fi
  if [ "$has_unit" -eq 1 ]; then
    echo "끝. Log Monitor 화면 '수집 PC' 에서도 이 서버를 삭제하세요 — 그대로 두면 끊긴 PC 로 남습니다."
  else
    echo "끝."
  fi
  return 0
}
main "$@"; exit $?
