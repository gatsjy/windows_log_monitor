# Windows 에이전트

각 Windows PC/서버에 [Fluent Bit](https://fluentbit.io) (Apache 2.0)를 서비스로 설치해서 이벤트 로그를 서버로 보냅니다.
웹 서버(IIS)·DB 서버(SQL Server)에서는 IIS 로그와 SQL Server ERRORLOG 도 함께 보냅니다. 설치 묶음을 받을 때 고르고, 로그 위치도 그때 적을 수 있습니다([가이드](#iissql-server-로그-수집-가이드)).

## 설치 (권장: 서버에서 받은 설치 묶음 — 폐쇄망 PC 도 그대로)

1. Log Monitor 화면 **수집 PC > 에이전트 설치** 에서 설치 묶음(zip)을 내려받습니다 (관리자 또는 '에이전트 배포' 권한).
   - 서버 주소·수집 포트(6976)·API 키가 `settings.json` 에, Fluent Bit 설치 파일이 `fluent-bit\` 에 들어 있습니다.
   - IIS·SQL Server 로그를 고르면 `settings.json` 에 `Iis`·`MssqlErrorlog` 로, 로그 위치를 적으면 `IisLogPath`·`MssqlErrorlogPath` 로 들어갑니다. IIS·SQL Server 가 없는 PC 에도 같은 묶음을 씁니다 — 없다고 한 줄로 알리고 나머지를 설치합니다.
   - 서버가 HTTPS 를 켰으면 묶음에 CA 인증서 `ca.crt` 가 함께 들어 있고, 포트는 6977 입니다. 에이전트는 TLS 로 보냅니다([HTTPS(TLS) 전송](#httpstls-전송)).
2. PC 에 복사해서 압축을 풀고 `install.cmd` 를 **두 번 누릅니다**. 관리자 권한을 묻는 창이 뜨면 '예' — 새 창에서 설치하고 Enter 를 기다립니다.
   - 압축은 자기 폴더(바탕 화면·다운로드 등)에 풉니다. `C:\Temp` 처럼 다른 사용자도 고칠 수 있는 곳은 피합니다 — 관리자 권한으로 실행할 파일입니다.
   - 여러 대: `install.cmd /quiet` 를 GPO 시작 스크립트·SCCM·사내 배포 도구로(관리자나 SYSTEM) 실행합니다. 묻지도 기다리지도 않습니다.
   - Fluent Bit 이 없으면 묶음의 zip 을 `C:\Program Files\fluent-bit` 에 풀어 설치합니다. 인터넷이 필요 없습니다.
     zip 대신 Fluent Bit 설치 프로그램(`fluent-bit-*-win64.exe`)만 넣은 묶음이면 그것을 조용히 실행하고, 깐 폴더와 그 설정 > 앱 항목을 관리자만 고칠 수 있게 잠급니다.
     서비스가 SYSTEM 으로 실행할 파일이라, 그 위의 폴더를 다른 계정이 고칠 수 있거나 풀 곳에 묶음이 만들지 않은 폴더가 이미 있으면 풀지 않고 멈춥니다([문제 해결](#문제-해결)).
     묶음이 전에 푼 폴더(백신이 `fluent-bit.exe` 를 가져갔거나 풀다 끊긴 경우 — `fluent-bit.exe` 까지 복사한 뒤 끊긴 것도)는 권한을 다시 걸고 다시 풉니다 — 이 판부터 푼 폴더(표시 파일)만이고,
     0.9.1 이하 묶음이 푼 폴더에서 `fluent-bit.exe` 가 없어졌으면 그 폴더를 지운 뒤 다시 설치합니다.
   - 설치 끝에 서버 수집 포트로 연결해 보고, 닿지 않으면 경고합니다(방화벽 확인 — 에이전트는 로그를 쌓아 두었다가 보냅니다).
   - **설정 > 앱** 에 `knuh 윈도우 모니터링` 으로 등록됩니다. 지울 때는 거기서([제거](#제거)).
3. 배포가 끝나면 묶음 복사본(API 키 포함)을 지웁니다. 지우기 도구는 PC 에 따로 복사되어 있습니다.

## 설치 (수동)

1. Fluent Bit Windows 설치 파일(64bit, 4.0 계열)을 설치합니다. 기본 경로는 `C:\Program Files\fluent-bit\bin\fluent-bit.exe` 입니다.
2. 이 폴더(`agent/windows`)를 PC로 복사하고 **관리자 PowerShell**에서 실행합니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerHost 10.0.0.10 -ApiKey <수집 API 키>
```

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `-ServerHost` | `settings.json` | Log Monitor 서버 주소 |
| `-ServerPort` | **6976** (TLS 면 **6977**) | 서버의 **수집 전용 포트** (`.env` 의 `WLM_INGEST_PORT`, TLS 는 `WLM_INGEST_TLS_PORT`). 화면 포트(8080)와 다릅니다 |
| `-ApiKey` | `settings.json` | 서버 `.env` 의 `WLM_INGEST_API_KEYS` 중 하나 |
| `-Channels` | System, Application, Security, PowerShell/Operational, Windows Defender/Operational, TerminalServices-LocalSessionManager/Operational | 수집할 이벤트 로그 채널 (콤마로 구분, 없는 채널은 무시) |
| `-Iis` | `settings.json`, 없으면 끔 | IIS 접속 로그(W3C)와 Windows 가 IIS 에 넘기기 전에 거절한 요청의 로그(HTTPERR) 수집 |
| `-IisLogPath` | `settings.json`, 없으면 IIS 설정에서 찾음 | IIS 로그 위치. 폴더·파일·`*` 패턴, `,` 나 `;` 로 여러 곳 (예: `D:\logs\LogFiles`). 주면 `-Iis` 는 없어도 됩니다 |
| `-MssqlErrorlog` | `settings.json`, 없으면 끔 | SQL Server ERRORLOG 수집 (UTF-16) |
| `-MssqlErrorlogPath` | `settings.json`, 없으면 레지스트리에서 모든 인스턴스를 찾음 | ERRORLOG 파일이나 그 폴더, `,` 나 `;` 로 여러 곳 (예: `D:\MSSQL16.MSSQLSERVER\MSSQL\Log`). 주면 `-MssqlErrorlog` 는 없어도 됩니다 |
| `-FluentBitExe` | C:\Program Files\fluent-bit\bin\fluent-bit.exe | Fluent Bit 실행 파일 경로. 서비스가 SYSTEM 으로 실행하므로 일반 사용자가 바꿀 수 없는 곳이어야 합니다 — 묶음이 풀 때는 새 폴더를 잠가 만들고, 묶음이 만들지 않은 그 폴더가 이미 있거나 위의 폴더를 다른 계정이 고칠 수 있으면(예: `C:\` 아래 사용자가 만든 폴더) 멈춥니다. `<폴더>\bin\fluent-bit.exe` 꼴이어야 합니다(두 단계 위가 Fluent Bit 폴더 — 드라이브 맨 위·Windows 폴더가 되면 멈춤). 이미 있는 실행 파일을 쓸 때는 다른 계정이 고칠 수 있으면 경고만 합니다 |
| `-Settings` | 스크립트 옆 `settings.json` | 설치 묶음의 설정 파일. 명령줄 값이 우선 |
| `-CaFile` | `settings.json` 의 `CaFile` | 서버 인증서를 발급한 CA 인증서(PEM). 주면 **HTTPS(TLS)** 로 보내고 서버 인증서와 이름을 검증합니다. `settings.json` 의 상대 경로는 그 파일이 있는 폴더 기준 |
| `-TlsServerName` | `settings.json`, 없으면 `-ServerHost` | 서버 인증서의 **DNS 이름**. 서버 주소가 IP 면 필수입니다. DNS 에 등록되지 않은 이름이어도 됩니다 |
| `-RenderOnly <파일>` | 끔 | 채운 설정 파일만 그 경로에 쓰고 끝냅니다. Fluent Bit·`ProgramData`·권한·서비스를 건드리지 않고 관리자 권한도 필요 없습니다 (미리 보기·CI) |

30초 안에 웹 화면의 **수집 PC** 목록에 나타납니다(하트비트 주기).

## HTTPS(TLS) 전송

서버가 HTTPS 를 켜면(`WLM_TLS=on`, docs/AIRGAP.md §7.5) 설치 묶음이 TLS 설정을 담아 줍니다.

- 묶음 내용: `ca.crt`, 그리고 `settings.json` 의 `CaFile`·`TlsServerName`(인증서 이름)·`CaSha256`(CA 지문). 포트는 6977 입니다.
- `install.ps1` 이 설치 전에 확인하는 것 (하나라도 틀리면 아무것도 바꾸지 않고 멈춥니다):
  - `ca.crt` 가 PEM 형식의 **CA** 인증서이고 만료되지 않았는지 (`server.crt` 를 잘못 넣으면 거부)
  - `ca.crt` 의 SHA-256 이 `settings.json` 의 `CaSha256` 과 같은지 — 다르면 다른 서버의 묶음과 파일이 섞인 것입니다
  - 인증서 이름이 DNS 이름인지 (서버 주소가 IP 인데 이름이 없으면 중단)
- CA 는 `C:\ProgramData\wlm-agent\ca.crt` 에 인증서만 ASCII PEM 으로 다시 써서 둡니다(UTF-16 으로 저장한 파일도 Fluent Bit 이 읽게).
- 그 폴더는 설치가 처음부터 SYSTEM·Administrators 만으로 잠가 만듭니다. 같은 이름의 폴더가 이미 있는데 링크이거나, 다른 계정 소유이거나, 다른 계정이 고칠 수 있으면
  넘겨받지 않고 아무것도 바꾸기 전에 멈춥니다([문제 해결](#문제-해결)) — 일반 사용자가 미리 만들어 둔 폴더로 CA·설정을 바꿀 수 없게(0.9.1 까지는 넘겨받았음, ADR-074).
- 에이전트는 **인증서 체인과 이름을 모두 검증**합니다(`tls.verify`, `tls.verify_hostname`). 검증을 끄는 옵션은 두지 않습니다.
  - Fluent Bit 은 이름 검증의 기본값이 꺼져 있어 설정 틀에서 켭니다. 꺼져 있으면 같은 CA 가 발급한 어떤 인증서든 통과합니다.
  - 서버 주소가 IP 여도 이름은 `tls.vhost`(인증서 이름)로 검증합니다. Fluent Bit 은 IP 로 인증서를 검증하지 못합니다.
- 방화벽에서 서버 **6977/tcp** 아웃바운드를 허용합니다. 서버 화면 **수집 PC** 의 '연결' 칸이 TLS 로 바뀌면 된 것입니다.

수동 설치 예 (묶음 없이):

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerHost 10.0.0.10 -ApiKey <수집 API 키> -CaFile .\ca.crt -TlsServerName logmon.corp.local
# 설정만 미리 보기 (설치하지 않음)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerHost 10.0.0.10 -ApiKey <키> -CaFile .\ca.crt -TlsServerName logmon.corp.local -RenderOnly .\preview.yaml
```

## 수집 채널 추가 예시

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerHost 10.0.0.10 -ApiKey <키> -Channels "System,Application,Security,Microsoft-Windows-PowerShell/Operational,Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
```

- 채널 이름은 `이벤트 뷰어 > 로그 속성 > 전체 이름` 또는 `wevtutil el` 로 확인합니다.
- 없는 채널은 무시됩니다(`ignore_missing_channels: true`).
- Sysmon을 쓰고 있다면 `Microsoft-Windows-Sysmon/Operational` 을 추가합니다.

## IIS·SQL Server 로그 수집 가이드

웹 서버(IIS)와 데이터베이스 서버(SQL Server)의 로그 파일을 함께 모읍니다. 서버의 **수집 PC > 에이전트 설치** 화면에서 고르고 새 묶음으로 설치하거나, 아래 명령으로 켭니다.
**이미 에이전트가 설치된 PC 에서도** 같은 방법으로 다시 설치하면 됩니다. 이미 읽은 곳(sqlite DB)은 그대로 이어 갑니다.

### 1. 켜기

관리자 권한의 PowerShell 에서 묶음 폴더로 가서 실행합니다(서버 주소와 키는 `settings.json` 에서 읽음). Windows 기본 설정은 내려받은 스크립트를 막으므로 앞부분까지 모두 적습니다.

```powershell
# 웹 서버
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Iis

# DB 서버
powershell -ExecutionPolicy Bypass -File .\install.ps1 -MssqlErrorlog

# 로그 위치를 직접 지정 (여러 곳은 , 나 ; 로 구분)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -IisLogPath "D:\logs\LogFiles; E:\web2\logs" -MssqlErrorlogPath "D:\MSSQL16.MSSQLSERVER\MSSQL\Log"
```

위치를 적지 않으면 PC 에서 찾습니다.

| 로그 | 찾는 곳 |
|---|---|
| IIS | IIS 설정(`applicationHost.config`)에 적힌 사이트마다의 로그 폴더, 기본 폴더, 모든 사이트를 한 파일에 쓰는 W3C 로그 폴더. 공유 구성을 쓰거나 설정을 읽지 못하면 `C:\inetpub\logs\LogFiles` 만 |
| HTTPERR | IIS 가 설치된 PC 에서 IIS 로그를 모을 때 함께. 레지스트리의 `ErrorLoggingDir`, 없으면 `C:\Windows\System32\LogFiles\HTTPERR` |
| SQL Server | 레지스트리에 등록된 모든 인스턴스(64·32비트)의 시작 매개 변수 `-e`. 없으면 `C:\Program Files\Microsoft SQL Server` 아래 |

- **찾지 못해도 설치는 계속합니다.** IIS·SQL Server 가 설치되어 있는데 로그를 못 찾으면 경고로 알리고 설치가 끝난 뒤 한 번 더 보여 줍니다. 위치를 적어 다시 설치합니다.
- IIS·SQL Server 가 없는 PC 는 경고 없이 넘어갑니다. 제거한 뒤 남은 옛 로그도 모으지 않습니다(위치를 적으면 모음).
- **에이전트를 먼저 설치하고 나중에 IIS·SQL Server 를 추가했으면 묶음을 다시 실행합니다.** 있는지는 설치할 때만 봅니다.
- W3C 형식이 아니거나 로깅이 꺼진 IIS 사이트는 로그를 읽을 수 없어 이름을 알려 줍니다.
- 고르지 않았는데 IIS·SQL Server 로그가 있는 PC 는 설치 화면에 한 줄로 알리고, 서버의 수집 PC 화면에도 표시됩니다.
- `-RenderOnly` 미리 보기를 관리자가 아닌 계정으로 실행하면 IIS 설정과 로그 폴더를 읽지 못해 실제 설치와 결과가 다를 수 있습니다.

### 2. 로그 위치 적는 방법

| 적은 것 | 모으는 것 |
|---|---|
| IIS 의 로그 폴더 (`D:\logs\LogFiles` — `W3SVC1` 같은 폴더가 들어 있는 곳) | 그 안의 모든 사이트. 나중에 추가한 사이트도 |
| 사이트 하나의 폴더 (`D:\logs\LogFiles\W3SVC1`), `.log` 파일이 바로 들어 있는 폴더 | 그 폴더의 `*.log` |
| 비어 있거나 아직 없는 폴더 | 위의 두 가지 모두 |
| SQL Server 의 `Log` 폴더, 인스턴스 폴더, 인스턴스들이 들어 있는 폴더 | 그 안의 `ERRORLOG` |
| 파일이나 `*` 를 쓴 패턴 (`D:\logs\*\u_ex*.log`) | 적은 그대로 |

- 앞뒤의 공백과 큰따옴표는 없어도 되고 있어도 됩니다. `%SystemDrive%` 같은 환경 변수도 됩니다. 와일드카드는 `*` 만 씁니다(`?` 는 `*` 로 바꿔 읽음).
- 지금 없는 위치도 설정에 넣습니다. 나중에 로그가 생기면 모읍니다. IIS·SQL Server 가 설치된 PC 면 오타일 수도 있으므로 경고로 알립니다.
- **네트워크 드라이브(`Z:`)는 쓸 수 없습니다.** 사용자가 연결한 드라이브는 SYSTEM 으로 도는 서비스에 보이지 않습니다. `\\서버\공유\폴더` 로 적습니다.
- **공유 폴더는 되도록 쓰지 않습니다.** 로그가 있는 서버에 에이전트를 설치하는 것이 낫습니다. 공유한 서버가 꺼져 있는 동안 이 PC 의 수집과 전송(Windows 이벤트까지)이 1분에 20초쯤 멈춥니다.
  - 이 PC 의 컴퓨터 계정(`도메인\PC이름$`)으로 읽습니다. 공유 권한과 폴더 권한에 그 계정의 읽기를 추가합니다.
  - 공유 폴더를 적은 묶음은 그 로그를 모을 PC 한 대에만 설치합니다. 여러 대에 설치하면 읽을 수 있는 PC 마다 같은 로그를 보내 중복됩니다.
- 한글이 든 폴더도 됩니다. Fluent Bit 은 한글 경로를 열지 못하고 오류도 내지 않으므로 설치가 한글 자리에 `*` 를 넣습니다(`D:\웹로그 1\…` → `D:\* 1\…`). 같은 모양의 다른 폴더까지 걸리면 경고로 알립니다. 서버 이름이나 공유 이름이 한글이면 모을 수 없습니다.
- 제어 문자, `" < > |`, `${` 가 든 위치는 설정 파일을 깨뜨리므로 아무것도 바꾸기 전에 멈춥니다.

### 3. 처음 설치할 때 읽는 범위

- 최근 7일 안에 바뀐 IIS 로그 파일과 지금의 ERRORLOG 는 **처음부터** 읽습니다. 설치하자마자 화면에서 확인할 수 있습니다. 7일보다 오래된 IIS 파일은 읽지 않습니다.
- 그 양이 IIS 200MB, ERRORLOG 50MB 를 넘으면 이미 있는 줄은 건너뛰고 새 줄부터 모읍니다. 설치 화면에 크기와 함께 알립니다. 에이전트의 디스크 버퍼(1GB)가 차면 오래된 것부터 버려 Windows 이벤트까지 잃기 때문입니다. 공유 폴더의 크기를 알 수 없을 때도 같습니다.
  - 이렇게 설치한 PC 는 에이전트가 멈춘 사이 새로 생긴 파일도 끝부터 읽습니다. 그 사이의 줄(재부팅 직후 SQL Server 가 쓴 줄 등)은 모으지 못합니다. 옛 로그를 정리한 뒤 다시 설치하면 처음부터 읽습니다.
- **설치 직후 지난 오류로 알림이 한 번 올 수 있습니다.** 알림 규칙은 서버가 받은 시각으로 셉니다. ERRORLOG 는 SQL Server 를 켠 뒤의 것이라 몇 달 전 오류가 들어 있기도 합니다. 그런 알림에는 '지연 수신된 로그 포함'과 발생 시각이 표시됩니다.
- 다시 설치할 때는 이미 읽던 파일을 읽던 곳부터 이어 갑니다.
- IIS 는 로그를 모았다가 씁니다. 요청 뒤 파일에 나타나기까지 1분쯤 걸립니다.

### 4. 설정 파일을 직접 고칠 때

`C:\ProgramData\wlm-agent\fluent-bit.yaml` 을 직접 고칠 수도 있지만 다시 설치하면 덮입니다. 로그 위치는 위의 방법으로 바꾸는 것이 안전합니다.

1. 메모장(관리자 권한)으로 `C:\ProgramData\wlm-agent\fluent-bit.yaml` 열기
2. 켜져 있는 블록(`# @@IIS_BEGIN` ~ `# @@IIS_END`, `# @@MSSQL_BEGIN` ~ `# @@MSSQL_END`)의 `path` 를 고칩니다. 작은따옴표 안에 적고, 경로 안의 `'` 는 `''` 로 씁니다
3. 관리자 PowerShell에서 서비스 재시작: `Restart-Service knuh-agent`

### 5. 특징 및 모니터링 화면

- **IIS W3C 로그:**
  - IIS 관리자 > 로깅의 로그 형식이 **W3C** 여야 합니다 (기본값).
  - 서버가 파일의 `#Fields:` 머리줄을 읽어 사용자 정의 열 순서도 자동으로 맞춥니다. 열 순서는 서버 DB 에 저장되어 서버·에이전트를 다시 시작해도 이어집니다.
  - 설정 버전 0.5.0 부터 에이전트가 멈춘 사이 생긴 새 파일도 머리줄부터 읽습니다(그 전 버전과 [로그 양이 많아 새 줄부터 읽는 PC](#3-처음-설치할-때-읽는-범위)는 끝부터 읽어 그 줄들을 놓침). 머리줄을 못 받은 파일은 서버가 같은 사이트 폴더의 열 순서로 읽고, 맞지 않으면 원문으로 저장합니다(ADR-037).
  - HTTPERR 에는 잘못된 요청(400), 응용 프로그램 풀이 멈춘 동안의 요청(503), 시간 초과처럼 IIS 에 닿지 않은 요청이 남습니다. 사이트의 접속 로그에는 나오지 않습니다.
  - HTTP 상태 코드(5xx 오류, 401/403/429 경고 등), URI, 클라이언트 IP, 응답 시간이 파싱되어 대시보드의 **[웹 서버 (IIS)]** 화면에 실시간 표시됩니다.
- **SQL Server ERRORLOG:**
  - **참고:** SQL Server는 중요한 로그인 실패(18456) 및 심각한 시스템 오류를 Windows **응용 프로그램(Application)** 이벤트 로그에도 기본 기록합니다. 따라서 `-MssqlErrorlog`를 켜지 않아도 기본 설치만으로 대시보드의 **[DB (MSSQL)]** 화면에 로그인 실패가 집계됩니다.
  - 로그인 실패(18456, 잠긴 계정 18486 등)의 수·계정·IP, 알림 'SQL Server 로그인 실패 급증', 점검 보고서는 응용 프로그램 로그로만 셉니다 — ERRORLOG 에도 같은 실패가 남아 둘 다 세면 두 배가 됩니다. `-Channels` 에서 Application 을 빼거나 SQL Server 를 `-n`(응용 프로그램 로그에 쓰지 않음)으로 띄운 서버는 `-MssqlErrorlog` 를 켜도 잡히지 않습니다.
  - `-MssqlErrorlog`는 서버 시작/정지, 체크포인트, DB 백업 완료 등 전체 파일 로그까지 상세하게 모니터링할 때 활성화합니다.
  - 설정 버전 0.4.0 부터 시각으로 시작하지 않는 줄(시작 배너, 시작 인자, 여러 줄 메시지)을 앞 줄과 한 레코드로 묶어 보냅니다(`multiline_parsers` 의 `mssql_errorlog`). **서버를 먼저 올립니다** — 옛 서버는 묶인 레코드의 시각·오류 번호를 읽지 못합니다.
  - 설정 파일을 직접 고칠 때: `multiline.parser` 이름이 틀리면 `--dry-run` 은 통과하지만 서비스가 뜨지 않습니다(윈도 이벤트 수집까지 멈춤). 그 tail 의 `storage.type: filesystem` 은 지우지 않습니다(멈출 때 묶던 레코드를 잃음).

## 동작 방식

| 항목 | 내용 |
|---|---|
| 서비스 이름 / 표시 이름 | `knuh-agent` / `knuh 윈도우 모니터링` (자동 시작, 비정상 종료 시 자동 재시작) |
| 설정/데이터 | `C:\ProgramData\wlm-agent\` (SYSTEM, Administrators 만 접근 가능. API 키가 들어 있음) |
| 읽은 위치 기록 | `winevtlog.sqlite`, `tail-iis.sqlite`, `tail-mssql.sqlite` (재시작해도 중복/누락 없음) |
| 이벤트 필드 | `string_inserts: true` — 이벤트 상세 정보를 StringInserts 로 전달 (서버가 사용자·IP 자동 추출) |
| 장애 대비 | 서버에 연결할 수 없으면 `buffer\` 에 디스크로 쌓아 두었다가 복구되면 전송 (최대 1GB). 하트비트는 쌓지 않고 2번 재시도 후 버림 |
| 메모리 | 로그 조각 최대 8개(약 16MB)만 메모리에, 나머지는 디스크 — 설정 0.4.1 부터 서버 장애 중에도 늘지 않음 (ADR-039) |
| 전송 | 평문 HTTP(6976), 또는 묶음에 `ca.crt` 가 있으면 HTTPS(6977, CA·이름 검증, TLS 1.2 이상) |
| 시작 시점 | Windows 이벤트는 설치 이후 발생한 것부터 (`read_existing_events: false`). IIS·SQL Server 로그 파일은 최근 것을 처음부터 (양이 많으면 새 줄부터 — [읽는 범위](#3-처음-설치할-때-읽는-범위)) |
| 설정 > 앱 | `knuh 윈도우 모니터링` (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\knuh-agent`) — 제거는 `C:\Program Files\knuh-agent\uninstall.cmd` (설치할 때 복사, 관리자만 고칠 수 있음) |
| Fluent Bit | 없으면 묶음의 zip 을 `C:\Program Files\fluent-bit` 에 풀고(설치가 잠가 만든 폴더에만 — 전에 묶음이 만든 폴더는 권한을 다시 걸고) 표시 파일 `installed-by-log-monitor-agent.txt` 를 둠 — 에이전트를 지울 때 함께 지움. 묶음에 설치 프로그램(.exe)만 있으면 그것으로 깔고 잠금 — 표시 파일이 없어 지우기는 남김(설정 > 앱의 Fluent Bit 항목으로 지움) |

## 이벤트 로그 크기와 로테이션 (중요)

Windows 이벤트 로그는 정해진 크기가 차면 오래된 이벤트부터 덮어씁니다. 기본 보안 로그는 20MB 라 몇 시간이면 찹니다.

- 에이전트는 실시간 구독이라 평소에는 문제가 없습니다.
- 다음 상황에서는 크기가 작으면 읽기 전에 덮어써져 **유실**됩니다.
  - 에이전트가 멈춰 있거나 PC가 서버와 오래 끊긴 경우
  - 로그온 실패 폭주처럼 이벤트가 한꺼번에 몰리는 경우

GPO로 크기를 충분히 키웁니다. 경로는 `컴퓨터 구성 > 정책 > 관리 템플릿 > Windows 구성 요소 > 이벤트 로그 서비스` 입니다.

| 로그 | 최대 크기 (권장) | 로그가 가득 찼을 때 |
|---|---|---|
| 보안(Security) | 1~4 GB (서버·DC 는 크게) | 필요 시 이벤트 덮어쓰기 |
| 시스템 / 응용 프로그램 | 256 MB 이상 | 필요 시 이벤트 덮어쓰기 |
| PowerShell/Operational 등 추가 채널 | 128 MB 이상 | 필요 시 이벤트 덮어쓰기 |

```powershell
# 현재 설정 확인 / 한 대만 바꿀 때 (관리자)
wevtutil gl Security
wevtutil sl Security /ms:1073741824      # 1GB
```

- **덮어쓰기를 쓰는 이유:** '가득 차면 보관(archive)'이나 '덮어쓰지 않음'은 디스크가 차거나, 로그가 멈춰 감사 이벤트를 잃게 할 수 있습니다.
- **장기 보관:** 서버(Log Monitor)의 로그 로테이션이 맡습니다. DB 90일 + 압축 보관 파일 1년이며, 자세한 내용은 docs/PROJECT.md §9 에 있습니다.
- **에이전트 쪽 보호:**
  - 서버와 끊긴 동안 받은 이벤트는 `buffer\` 에 최대 1GB 까지 디스크로 쌓아 두었다가 보냅니다(`storage.total_limit_size`).
  - 읽은 위치는 `winevtlog.sqlite` 에 기록하므로, 서비스를 재시작해도 이어서 읽습니다.

## 문제 해결

```powershell
Get-Service knuh-agent
# 또는 표시 이름으로 검색: Get-Service -DisplayName "*knuh*"

# 콘솔에서 직접 실행해서 오류 보기 (서비스를 먼저 중지)
Stop-Service knuh-agent
& "C:\Program Files\fluent-bit\bin\fluent-bit.exe" -c C:\ProgramData\wlm-agent\fluent-bit.yaml
```

- 서버 쪽 로그 `[401]`: API 키가 틀렸습니다.
- 연결 실패: 방화벽에서 서버 수집 포트(**6976**, TLS 는 **6977**) 아웃바운드를 허용합니다. `Test-NetConnection <서버> -Port 6976`(TLS 면 6977)으로 확인합니다.
- IIS·SQL Server 로그가 안 들어옴: 설치 끝의 `Please check (IIS / SQL Server logs)` 아래를 봅니다. 지난 설치라면 묶음 폴더에서 `powershell -ExecutionPolicy Bypass -File .\install.ps1 -RenderOnly .\preview.yaml` 을 관리자 PowerShell 로 실행하면 같은 내용을 다시 보여 줍니다(아무것도 바꾸지 않음).
  - `IIS is on this PC, but its logs were not found` (SQL Server 도 같음): 설치되어 있지만 로그 위치를 찾지 못했습니다. 설치 화면에 위치를 적어 새 묶음으로 다시 설치합니다.
  - `no log file there now`: 적은 위치에 지금 로그 파일이 없습니다. 위치가 맞는지, 사이트의 로깅이 켜져 있는지 봅니다.
  - `IIS is not installed on this PC` (SQL Server 도 같음): 설치할 때 이 PC 에 그 프로그램이 없었습니다. 나중에 추가했으면 묶음을 다시 실행합니다. 다른 곳에서 복사해 온 로그를 모으려면 위치를 적습니다.
  - `is a network drive of a user`: 메시지에 나온 `\\서버\공유` 경로로 바꿔 적습니다.
  - `Invalid location`: 위치에 쓸 수 없는 글자가 있습니다. 아무것도 설치하지 않은 상태이므로 고쳐서 다시 실행합니다.
- 예전 설치(8080 으로 보내던 PC)도 계속 수집됩니다. 화면 포트와 방화벽을 나누려면 새 묶음으로 다시 설치합니다.
- 설치가 `Not using C:\ProgramData\wlm-agent: …` 로 멈춤: 설치가 만들지 않은 같은 이름의 폴더가 있습니다. 다른 폴더로 가는 링크이거나, 다른 계정이 바꿀 수 있거나, 다른 계정 소유인 폴더입니다.
  일반 사용자도 `C:\ProgramData` 에 폴더를 만들 수 있고, 에이전트 서비스(SYSTEM)가 그 폴더의 설정을 읽으므로 넘겨받지 않습니다.
  누가 왜 만들었는지 확인한 뒤 지우고 다시 설치합니다(링크면 `rmdir C:\ProgramData\wlm-agent` — 링크만 지워짐).
- 설치가 `Not unpacking Fluent Bit to …: the folder is there already without the marker file of this agent package` 로 멈춤: Fluent Bit 을 풀 곳에 이 판의 묶음이 만들지 않은 폴더가 있습니다
  (0.9.1 이하 묶음이 풀었는데 `fluent-bit.exe` 가 없어진 폴더, 관리자가 만든 폴더, 예전에 지운 Fluent Bit 이 남긴 폴더 등). 무엇인지 확인하고 지운 뒤 다시 설치하거나, 쓸 `fluent-bit.exe` 를 `-FluentBitExe` 로 줍니다.
- 설치가 `… An earlier unpack or install into it broke off, or it was changed since` 로 멈춤: 묶음이 전에 풀다 끊긴 폴더에 다른 계정 소유 파일이 있습니다
  ('관리자 그룹 구성원이 만든 개체의 기본 소유자'를 '개체 작성자'로 바꾼 PC — 그 계정의 프로그램이 고칠 수 있음). 메시지의 폴더를 지운 뒤 다시 설치합니다.
- 설치가 그 밖의 `Not unpacking Fluent Bit to …` 로 멈춤: 그 폴더나 위의 폴더를 다른 계정이 고칠 수 있거나 링크이거나, 설치하는 사이 누가 그 폴더를 만들었습니다.
  메시지 끝의 안내를 따릅니다: 문제가 그 폴더나 그 안이면 무엇인지 확인하고 지운 뒤 다시, 기본 위치의 위(`C:\Program Files`)면 그 권한을 Windows 기본으로 되돌린 뒤 다시,
  `-FluentBitExe` 로 바꾼 위치의 위면 기본 위치(`C:\Program Files\fluent-bit`)나 관리자만 고칠 수 있는 폴더 아래의 새 폴더를 줍니다.
- 설치가 `… other accounts can change it` 로 경고: 이미 있는 `fluent-bit.exe`(0.9.1 이하가 푼 것 등)를 다른 계정이 고칠 수 있습니다
  ('개체 작성자' 소유자 정책 PC 에서는 설치한 계정 소유). 이 묶음의 `uninstall.cmd` 로 지우고, 남은 `C:\Program Files\fluent-bit` 를 확인해 지운 뒤 다시 설치하면
  관리자만 고칠 수 있는 Fluent Bit 을 새로 풉니다. 메시지 끝의 안내가 원인에 맞는 할 일입니다 — `C:\Program Files` 자체가 문제면 그 권한을 Windows 기본으로 되돌립니다
  (다시 설치해도 같은 이유로 멈춤).
- 설치가 `Not installing Fluent Bit to C:\, a drive root or a folder of Windows itself` 로 멈춤: `-FluentBitExe` 가 `<폴더>\bin\fluent-bit.exe` 꼴이 아닙니다
  (두 단계 위가 Fluent Bit 폴더). 새 폴더 아래의 `bin\fluent-bit.exe` 로 주거나 빼서 기본 위치를 씁니다.
- 설치가 `… the package has only the setup program of Fluent Bit` 로 멈춤: 묶음에 zip 없이 설치 프로그램만 있는데 `-FluentBitExe` 로 다른 곳을 주었습니다 —
  설치 프로그램은 늘 `C:\Program Files\fluent-bit` 에 깝니다. 묶음의 `fluent-bit` 폴더에 zip 을 넣거나 `-FluentBitExe` 를 뺍니다.
- 설치가 `… the setup program of Fluent Bit installed it there …` 나 `… an install of Fluent Bit there by its setup program broke off` 로 멈춤:
  `C:\Program Files\fluent-bit` 에 Fluent Bit 설치 프로그램으로 깐 것(그 제거 프로그램이나 설정 > 앱 항목)이 있습니다. 메시지가 `Remove Fluent Bit with its uninstaller, …\Uninstall.exe`
  이면 그 파일(`C:\Program Files\fluent-bit\Uninstall.exe`)을 관리자로 실행해 Fluent Bit 을 지운 뒤 다시 설치합니다 — 설정 > 앱의 'Fluent Bit' 은 다른 계정이
  만든 닮은 항목일 수 있어 권하지 않습니다. 그 항목이나 폴더를 다른 계정이 고칠 수 있다고(`owned by`·`can be changed by`) 나오면 그 제거 프로그램은
  쓰지 말고 메시지대로 폴더와 항목을 확인해 직접 지웁니다. `Settings > Apps has entries for it … whose uninstaller is gone` 이면 폴더를 손으로 지운 옛 설치의
  항목만 남은 것입니다 — 그 항목을 확인해 지운 뒤 다시 실행합니다(지우기는 묶음이 푼 그 폴더를 지우고 같은 항목을 경고로 알림).
- 설치가 `Not running the setup program of Fluent Bit …` 나 `Not using the Fluent Bit installed to …: its entry …` 로 멈춤(설치 프로그램만 든 묶음): 다른
  계정이 고칠 수 있는 Fluent Bit 설정 > 앱 항목(그 폴더를 가리키거나 이름이 Fluent Bit 인 것)이 있습니다. 설치 프로그램은 그 항목에 쓰고 깔기 전에 그 제거
  명령을 관리자 권한으로 실행할 수 있어 실행하지 않았거나(앞의 것), 실행한 뒤 그 항목을 잠그지 않았습니다(뒤의 것 — `… before the setup program ran` 이면
  실행 전부터 있던 것, 그 계정의 프로그램이 항목을 열어 둔 채 바꿀 수 있음). 메시지의 항목을 확인해 지운 뒤 다시 설치합니다(지우면 열린 것도 끊김).
  지워도 같은 곳에서 또 멈추면 Uninstall 키 자체를 다른 계정이 고칠 수 있는 PC 입니다 — `C:\Program Files\fluent-bit` 폴더도 지우고 묶음의 `fluent-bit` 폴더에 zip 을 넣습니다.
- 설치가 `… Remote Desktop runs in the compatibility mode of Windows NT 4.0 here (TSUserEnabled) …` 로 멈춤(설치 프로그램만 든 묶음): 그 모드에서는 원격
  데스크톱 사용자가 설치 프로그램이 만드는 설정 > 앱 항목을 잠그기 전에 열어 둘 수 있습니다. 묶음의 `fluent-bit` 폴더에 zip 을 넣습니다.
- 설치가 `its entry '…' in Settings > Apps owned by …`(또는 `can be changed by …`)로 경고: 0.9.1 이하 묶음이 Fluent Bit 설치 프로그램으로 깔아 그 설정 > 앱 항목
  (제거 명령 — 관리자 권한으로 실행됨)을 다른 계정이 고칠 수 있습니다. 그 제거 프로그램으로 지우지 말고, 이 묶음의 `uninstall.cmd` 로 에이전트를 지운 뒤
  `C:\Program Files\fluent-bit` 와 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`(또는 `WOW6432Node` 아래)의 그 항목을 확인해 직접 지우고 다시 설치합니다.
  항목의 소유자·권한만 고치지 않습니다 — 그 계정의 프로그램이 이미 열어 둔 것은 그대로 쓸 수 있습니다.
- 두 번 눌렀더니 `PowerShell could not run install.ps1` 로 멈춤: PowerShell 이 스크립트를 열지 못했습니다(바로 위의 PowerShell 메시지 — 그룹 정책의 스크립트 실행 차단,
  백신의 차단 등). 정책을 바꿀 수 없으면 사내 배포 도구로 `install.cmd /quiet` 를 실행합니다.
- `Could not get administrator rights (User Account Control is off on this PC?)`: UAC 가 꺼진 PC 에서 일반 사용자로 실행했습니다. 관리자 계정으로 로그인해 다시 실행합니다.
- `sc.exe did not finish within 60 seconds`: 보안 프로그램이 서비스 명령을 붙잡았습니다. 그 `sc.exe` 가 끝나지 않고 남으면 PC 를 다시 시작해야 사라집니다
  (실측 — 보안 프로그램이 잡은 프로세스는 작업 관리자로도 끝나지 않음).
  - 자동 재시작(복구) 설정에서 그랬으면 설치는 계속합니다 — `services.msc` 의 복구 탭에서 확인합니다.
  - 서비스 지우기에서 그랬거나 지우기가 실패해 서비스가 남으면(삭제 표시도 없음 — 다음 부팅에 다시 돈다): 설치는 `Could not remove the existing service …`,
    제거는 `Service '…' was not removed (…)` 로 1 을 돌려줍니다. 제거는 그 서비스가 쓰는 설정 폴더·Fluent Bit·설정 > 앱 항목을 남깁니다. PC 를 다시 시작한 뒤 다시 실행합니다.
- `Service '…' is still marked for deletion`(설치): 서비스는 지워졌지만 `services.msc`·이벤트 뷰어가 붙잡고 있어 Windows 가 아직 없애지 않았습니다. 그 창들을 닫고 다시 설치합니다.
- 두 번 눌러 연 관리자 창을 X 로 닫으면 처음 창이 끝났는지 알려 줍니다: 설치는 관리자 창이 설치를 끝까지 마쳤으면(마칠 때 서비스 키에 남긴 이번 실행의 번호) 0,
  제거는 서비스와 설정 > 앱 항목이 없으면 끝난 것(0 — 항목이 없던 0.9.1 이하 설치는 지울 폴더도 모두 사라졌을 때). 아니면 `… closed before the … finished` 와 1, 다시 실행합니다.
- 제거가 `may hold the ingest API key` 로 1 을 돌려줌: 에이전트는 설치돼 있었는데 `C:\ProgramData\wlm-agent` 가 설치가 만든 것이 아닌 것으로 보여 남겼습니다(API 키가 들어 있을 수 있음).
  누가 만들었는지 확인하고 지운 뒤 제거를 다시 실행합니다. 설정 > 앱 항목은 그때까지 남습니다.

TLS 오류는 `C:\ProgramData\wlm-agent\fluent-bit.log` 에 `[tls]`·`X509 code` 로 남습니다.

| 로그 | 뜻 | 할 일 |
|---|---|---|
| `hostname mismatch (X509 code: 62)` | 인증서 이름(`-TlsServerName`)이 서버 인증서의 DNS 이름과 다름 | 서버에서 `docker compose exec api python -m app.cli tls-status` 로 이름을 보고 새 묶음으로 다시 설치 |
| `X509 code: 19`·`20`·`21` | `ca.crt` 가 서버 인증서를 발급한 CA 가 아님 | 서버에서 새 묶음을 받아 다시 설치 |
| `X509 code: 47` | 이름이 CA 의 이름 제한 밖 | 서버 인증서 이름 확인 (docs/AIRGAP.md §7.5) |
| `X509 code: 10` | 서버 인증서 만료 | 서버에서 `tls-renew` (에이전트 재설치는 필요 없음) |
| `X509 code: 9` | 인증서 시작 시각보다 PC 시계가 이름 | PC 시간 동기화 |
| `[tls] error`, `unexpected EOF` | TLS 를 평문 포트(6976)로 보냄 | 포트 6977 확인 |
| 서비스가 시작 직후 계속 다시 시작 | `ca.crt` 를 읽지 못함 (Fluent Bit 이 기동하지 못함) | `install.ps1` 을 다시 실행 |

### 메모리를 많이 쓸 때

설정 0.4.0 까지는 서버에 보내지 못하는 동안(서버 중단·포트 막힘·키 틀림·TLS 오류) 하트비트가 메모리에 쌓여 **하루에 약 700MB 씩** 늘었습니다.
'수집 PC' 화면의 설정 버전이 0.4.1 보다 낮으면 새 설치 묶음으로 다시 설치합니다(읽은 위치 기록은 그대로라 유실·중복 없음).

그래도 많으면 설치 묶음의 `check-memory.ps1` 로 잽니다 (관리자 PowerShell, 기본 30분·30초 간격):

```powershell
powershell -ExecutionPolicy Bypass -File .\check-memory.ps1 -Minutes 60
```

- 바탕 화면에 `wlm-agent-memory-<PC이름>.csv`(Private Bytes·Working Set·핸들·버퍼 크기)를 남기고 끝에 판단을 출력합니다.
- 작업 관리자의 '메모리' 칸은 비공유 Working Set 이라 값이 다릅니다. 늘어나는지는 **Private Bytes**(커밋 크기)로 봅니다.
- 계속 오르고 `fluent-bit.log` 에 `EvtRender failed` 가 보이면 Fluent Bit 4.0 의 winevtlog 누수일 수 있습니다 — CSV 와 로그를 관리자에게 보냅니다(BACKLOG B-33).

## 제거

- **한 대:** **설정 > 앱 > 설치된 앱**(Windows 10 '앱 및 기능', 제어판 '프로그램 제거')에서 `knuh 윈도우 모니터링` > **제거**. 묶음 폴더의 `uninstall.cmd` 를 두 번 눌러도 같습니다.
  관리자 권한을 묻고, 지울 것을 보여 준 뒤 `Y` 를 누르면 지웁니다.
- **여러 대 (GPO·SCCM — 관리자나 SYSTEM):** 공유 폴더에 둔 `uninstall.cmd /quiet` (예: `\\파일서버\배포\agent-uninstall\uninstall.cmd /quiet`).
  - 공유 폴더에는 묶음의 `uninstall.cmd`·`uninstall.ps1` 두 파일만 둡니다 — `settings.json` 에 API 키가 있습니다. GPO 시작 스크립트는 PC 계정(SYSTEM)으로 읽으므로 공유 폴더에 PC 들의 읽기 권한이 있어야 합니다.
  - 종료 코드: 0 = 다 지움(설치된 것이 없어도 0), 1 = 남은 것 있음(원인을 고친 뒤 다시 실행하면 이어서 지움), 87 = 모르는 옵션.
  - 0.9.1 이하 묶음으로 설치한 PC 도 알아보고 지웁니다. PC 의 사본 `"C:\Program Files\knuh-agent\uninstall.cmd" /quiet` 도 같지만,
    이 판 이후 묶음으로 설치한 PC 에만 있고 지우면 사라집니다 — 없는 PC 에서는 '경로를 찾을 수 없음'·1 로 끝납니다.
- 지우는 것: 서비스(`knuh-agent`, 0.2.2 이전 이름 `wlm-agent`), `C:\ProgramData\wlm-agent`(설정·API 키·읽은 위치·못 보낸 로그), 묶음이 푼 Fluent Bit, 설정 > 앱 항목과 `C:\Program Files\knuh-agent`.
- `/keepdata`: `C:\ProgramData\wlm-agent` 를 남깁니다 — 곧 다시 설치할 때 이미 보낸 로그를 다시 보내지 않고 못 보낸 로그는 이어서 보냅니다. 남긴 폴더에는 API 키가 있습니다.
- Fluent Bit 은 묶음이 푼 것만 지웁니다(폴더의 표시 파일, 표시가 없는 0.9.1 이전 설치는 `C:\Program Files\fluent-bit` 에 자체 제거 프로그램이 없을 때).
  다른 서비스·예약 작업·실행 중인 프로그램이 쓰거나 Fluent Bit 설치 프로그램으로 깐 것은 남깁니다(필요 없으면 그 제거 프로그램 `C:\Program Files\fluent-bit\Uninstall.exe` 로 —
  묶음이 설치 프로그램으로 깔다 끊긴 것은 `install.cmd` 를 다시 실행해 마친 뒤). 그 제거 프로그램이나 설정 > 앱 항목(그 폴더를 가리키거나 이름이 Fluent Bit 인
  것)을 다른 계정이 고칠 수 있으면 그것으로 지우지 말라고 알립니다 — 확인하고 직접 지웁니다. 폴더를 손으로 지운 옛 설치의 설정 > 앱 항목만 남은 곳에 묶음이 푼
  Fluent Bit(표시 파일이 있는 것)은 지우고 그 항목을 경고로 알립니다 — 확인하고 직접 지웁니다. 표시 파일이 없는데 설정 > 앱 항목이 있으면(MSI 등 다른 설치
  프로그램으로 깐 것도) 남깁니다 — 그 설치 프로그램으로 지웁니다.
  다른 계정 소유인 폴더(0.9.1 이하가 '개체 작성자' 소유자 정책 PC 에 푼 것)도 `keep (owned by …)` 로 남깁니다 — 확인하고 직접 지웁니다.
- 다 지우지 못하면(파일 잠김 등) 설정 > 앱 항목이 남습니다 — 원인을 고친 뒤 다시 지우면 이어서 지웁니다.
- 링크(junction)는 링크만 지우고 가리키는 곳은 건드리지 않습니다. 다른 계정이 바꿀 수 있는 폴더(설치가 만들지 않은 것)는 지우지 않고 경고합니다.
- 지운 PC 는 Log Monitor **수집 PC** 화면에서도 삭제합니다. 그대로 두면 끊긴 PC 로 남습니다.

관리자 PowerShell 에서 직접: `powershell -ExecutionPolicy Bypass -File .\uninstall.ps1` 은 서비스와 설정 > 앱 항목만, `-RemoveData` 는 설정·버퍼까지, `-RemoveFluentBit` 은 묶음이 푼 Fluent Bit 까지 지웁니다.

## 대량 배포

`install.ps1` 은 같은 인자로 다시 실행해도 안전합니다(설정 갱신 후 재시작).

- 여러 대에 배포할 때는 GPO 시작 스크립트, SCCM/Intune, Ansible(`win_shell`) 등으로 같은 명령을 실행합니다.
- 여러 대에서 지울 때도 같은 도구로 공유 폴더의 `uninstall.cmd /quiet` 를 실행합니다([제거](#제거)). SCCM 응용 프로그램은 검색 방법을 설정 > 앱 등록(`…\Uninstall\knuh-agent`)으로 두면 그 항목이 있는 PC 에만 제거를 돌리므로 `QuietUninstallString`(PC 의 사본)을 써도 됩니다.
- 설정 파일을 바꾸면 `config_version` 을 올립니다. 그러면 웹 화면에서 어떤 PC가 옛 설정을 쓰는지 보입니다.
