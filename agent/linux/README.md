# Linux 에이전트

Linux 서버에 Fluent Bit(Apache 2.0)를 `wlm-agent` 서비스로 설치합니다.

- 기본 수집 대상은 **systemd journal** 입니다. sshd 로그인, sudo, kernel, 각종 서비스 로그가 여기에 있습니다.
- 텍스트 로그 파일은 설정 파일의 `tail` 예시 주석을 풀어서 추가합니다.

## 설치

**권장 (폐쇄망 포함):** 화면 **수집 PC > 에이전트 설치** 에서 Linux 를 골라 설치 묶음을 받고, 압축을 푼 폴더에서 `sudo bash ./install-configured.sh`
(`bash` 로 부르면 윈도 PC 에서 풀어 옮겨 실행 권한이 빠진 파일·noexec 인 /tmp 에서도 됩니다).
서버 주소·수집 포트·API 키가 채워져 있습니다. Fluent Bit 이 없으면 `install.sh` 가 `packages/` 에서 이 서버에 맞는 패키지 하나를 골라 설치합니다.
- 고르는 법: 패키지 관리자(Debian·Ubuntu 는 `.deb`, RHEL·Rocky 는 `.rpm`)와 아키텍처(`*.x86_64.rpm`·`*_amd64.deb` 처럼 이름에 든 것)가 맞는 것.
  같은 종류·아키텍처가 여럿이면 이름의 배포판 표시가 이 서버와 같은 것(예: `fluent-bit-4.0.14-1.el9.x86_64.rpm`, `fluent-bit_4.0.14_bookworm_amd64.deb`).
  받은 파일 이름에 배포판이 없으면(배포판마다 같은 이름일 수 있음), 여러 배포판용을 함께 넣을 때 이름에 표시를 넣어 둡니다.
- 이름이 `fluent-bit-<버전>…` · `fluent-bit_<버전>…` 인 패키지만 봅니다 — 같은 폴더의 다른 패키지(의존 패키지 등)는 설치하지 않습니다.
- 맞는 것이 없거나 하나로 가를 수 없으면 아무것도 바꾸지 않고 무엇이 필요한지 알립니다. 설정 값(서버·TLS)을 다 확인한 뒤에 설치합니다.
- 의존 패키지는 설치하지 않습니다. 서버에 빠진 것이 있어 `.deb` 설치가 실패하면 반쯤 풀린 패키지를 지우고 멈춥니다 — 빠진 패키지를 먼저 설치한 뒤 다시 실행합니다.
  예전 실행이 남긴 반쯤 설치된 `fluent-bit`(dpkg `unpacked` 등)이 있으면 그것을 쓰지 않고 멈춥니다(`sudo dpkg --configure -a` 또는 `sudo dpkg -r fluent-bit` 뒤 다시).
- `fluent-bit` 패키지는 설치돼 있는데 `/opt/fluent-bit/bin/fluent-bit` 만 없으면 덮어 설치하지 않고 멈춥니다(원래 있던 패키지 — 다시 설치하거나 지운 뒤 다시).
  `FLUENT_BIT` 을 다른 경로로 주면 패키지를 쓰지 않습니다(패키지는 `/opt/fluent-bit/bin` 에 설치됨).
- 수동 설치에서도 `sudo FLUENT_BIT_PACKAGES=./packages ./install.sh …` 로 같은 일을 시킬 수 있습니다.
서버가 HTTPS 를 켰으면 묶음에 `ca.crt` 가 들어 있고, `install-configured.sh` 가 아래 TLS 변수를 채워 부릅니다(포트 6977).

```bash
# 수동: 1) Fluent Bit 설치 (배포판 패키지)  2) 이 폴더를 서버에 복사한 뒤
sudo ./install.sh 10.0.0.10 6976 <수집 API 키>     # 6976 = 서버의 수집 전용 포트 (WLM_INGEST_PORT)

# HTTPS(TLS): CA 인증서와 서버 인증서의 DNS 이름을 준다 (포트를 비우면 6977)
sudo TLS_CA_FILE=./ca.crt TLS_SERVER_NAME=logmon.corp.local [TLS_CA_SHA256=<CA 지문>] ./install.sh 10.0.0.10 6977 <수집 API 키>
```

| 환경변수 | 뜻 |
|---|---|
| `TLS_CA_FILE` | 서버 인증서를 발급한 CA 인증서(PEM). 주면 HTTPS 로 보내고 서버 인증서와 이름을 검증합니다(`tls.verify`, `tls.verify_hostname`) |
| `TLS_SERVER_NAME` | 서버 인증서의 **DNS 이름**. 비우면 서버 주소를 씁니다. 서버 주소가 IP 면 필수이고, DNS 에 등록되지 않은 이름이어도 됩니다 |
| `TLS_CA_SHA256` | 서버가 알려 준 CA 지문(첫 인증서 DER 의 SHA-256). 주면 `ca.crt` 와 대조해 다르면 멈춥니다 — 설치 묶음의 `install-configured.sh` 가 채웁니다 |

- `install.sh` 는 설치 전에 확인합니다: CA 파일이 깨지지 않은 PEM 인증서인지, 지문이 묶음과 같은지(openssl 없이도), 이름이 DNS 이름인지. `openssl` 이 있으면 CA 의 이름·만료일을 보여 주고 만료된 CA·CA 가 아닌 인증서(server.crt)는 거부, 아직 유효하지 않으면 시계를 확인하라고 알립니다. 없으면 만료·용도는 확인하지 못했다고 알립니다.
- PC 의 `/etc/wlm-agent/ca.crt` 에는 인증서만 들어갑니다(개인키·설명 글·CRLF 는 빠짐).
- 서버 주소가 IP 여도 이름은 `tls.vhost` 로 검증합니다. Fluent Bit 은 IP 로 인증서를 검증하지 못합니다.
- 검증을 끄는 옵션은 두지 않습니다. 오류는 `journalctl -u wlm-agent | grep -E 'X509|tls'` 로 봅니다. code 62 는 이름 불일치, 19·20·21 은 다른 CA, 10 은 만료입니다.

| 항목 | 위치 |
|---|---|
| 설정 | `/etc/wlm-agent/fluent-bit.yaml` (권한 600, API 키 포함) |
| CA 인증서 (TLS) | `/etc/wlm-agent/ca.crt` |
| 읽은 위치 / 장애 시 버퍼 | `/var/lib/wlm-agent/` (버퍼는 최대 1GB. 하트비트는 쌓지 않고 2번 재시도 후 버림) |
| 서비스 | `systemctl status wlm-agent`, `journalctl -u wlm-agent` |

- 설정 0.2.0 까지는 서버에 보내지 못하는 동안(서버 중단·포트 막힘·키 틀림·TLS 오류) 하트비트가 메모리에 쌓여 메모리가 늘었습니다(ADR-039). '수집 PC' 화면의 설정 버전이 0.2.1 보다 낮으면 새 설치 묶음으로 다시 설치합니다(읽은 위치 기록은 그대로라 유실·중복 없음).

## 에이전트를 설치하지 않는 방법 (rsyslog 전달)

에이전트를 설치하기 어렵다면 rsyslog 전달 방식을 씁니다. 네트워크 장비도 같은 방식입니다.

1. 서버에서 syslog 수신기를 켭니다: `docker compose --profile syslog up -d`
2. 대상 서버의 rsyslog 에 아래 설정을 추가합니다.

```
# /etc/rsyslog.d/90-log-monitor.conf
*.* @@10.0.0.10:514     # @@ = TCP, @ = UDP
```

```bash
sudo systemctl restart rsyslog
```

## 제거

```bash
sudo /etc/wlm-agent/uninstall.sh              # 지울 것을 보여 주고 물은 뒤 지움
sudo /etc/wlm-agent/uninstall.sh --yes        # 여러 대(ssh·ansible): 묻지 않음
sudo /etc/wlm-agent/uninstall.sh --keep-data  # 읽은 위치·못 보낸 로그(/var/lib/wlm-agent)는 남김 — 곧 다시 설치할 때
```

- 서비스 `wlm-agent`, `/etc/wlm-agent`(설정·API 키·CA), `/var/lib/wlm-agent`(읽은 위치·버퍼)를 지웁니다. 서비스의 덮어쓰기 조각(`/etc/systemd/system/wlm-agent.service.d`,
  `systemctl set-property` 의 자원 제한 `/etc/systemd/system.control/wlm-agent.service.d` 등)도 지웁니다.
  `--keep-data` 여도 API 키가 든 `/etc/wlm-agent` 는 지웁니다(다시 설치하면 새로 둠).
- Fluent Bit 패키지는 설치 묶음으로 설치할 때 `install.sh` 가 `packages/` 에서 설치했을 때만 함께 지웁니다(`/etc/wlm-agent/fluent-bit-package` 표시).
  `fluent-bit` 서비스가 켜져 있거나 다른 유닛이 쓰거나 그 실행 파일을 돌리는 프로세스가 있으면 남깁니다(`--keep-fluent-bit` 로도 남김).
  프로세스는 이름이 아니라 실행 파일로 봅니다(패키지를 올려 지워진 옛 실행 파일로 도는 것·systemd 가 가둔 서비스·컨테이너나 chroot 에 이 Fluent Bit(폴더나 실행 파일 하나)을 바인드 마운트해
  돌리는 것도 알아봄, 컨테이너 안의 다른 `fluent-bit` 은 상관없음, `pgrep` 이 없어도 됨). 실행 파일 이름이 `fluent-bit` 인 프로세스만 봅니다 — 모든 프로세스의
  실행 파일을 보면 응답 없는 NFS·FUSE 위의 프로그램 하나 때문에 멈춥니다(다른 이름의 하드 링크로 돌리는 것은 모름). 다른 유닛은 시스템 유닛 폴더 모두(`/usr/local/lib` 포함)와
  사용자 유닛의 공용 폴더(`/etc/systemd/user` 등 — 사용자 홈은 보지 않음)의 유닛 파일과 덮어쓰기 조각(`*.service.d/*.conf`)에서 찾습니다.
  다른 패키지가 Fluent Bit 에 의존하면(대안 의존 `a | fluent-bit` 도) 패키지를 남기고 그 이름을 알립니다. 보류(hold) 표시가 있어도 묶음이 설치한 것이면 지웁니다(목록에 표시).
  패키지 관리자가 지우기를 거절하면 그 메시지를 보여 주고 1 로 끝납니다 — 원인을 고친 뒤 다시 실행하면 이어서 지웁니다(패키지만 남기려면 `--keep-fluent-bit`).
- `install.sh` 가 설치할 때 이 스크립트를 `/etc/wlm-agent/uninstall.sh`(root 전용)에 복사합니다.
  그 전에 설치한 서버(0.9.1 이하 묶음)는 새 묶음 폴더의 `uninstall.sh` 를 `sudo bash ./uninstall.sh` 로 실행합니다 — 여러 대를 지울 때도 이쪽이 모든 서버에서 같습니다.
  옛 설치에는 '묶음이 설치함' 표시가 없어 Fluent Bit 패키지는 남깁니다(필요 없으면 `rpm -e fluent-bit`·`dpkg -r fluent-bit`).
- 지운 서버는 Log Monitor **수집 PC** 화면에서도 삭제합니다.
