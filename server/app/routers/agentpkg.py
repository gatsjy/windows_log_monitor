"""에이전트 설치 묶음 내려받기 — 폐쇄망 PC 에 반입·배포하기 위한 zip 하나.

  log-monitor-agent-windows/
    install.cmd            두 번 누르면 관리자 권한을 물은 뒤 설치 (GPO·SCCM 은 install.cmd /quiet)
    uninstall.cmd          지우기 — 설치할 때 C:\\Program Files\\knuh-agent 에 복사되고 '설정 > 앱' 에 등록된다
    install.ps1, uninstall.ps1, fluent-bit.yaml, README.md
    settings.json          이 서버의 주소·수집 포트·API 키·선택 항목 (TLS 면 CaFile·TlsServerName·CaSha256, 포트 6977.
                           IIS·SQL Server 로그 위치를 적었으면 IisLogPath·MssqlErrorlogPath — 없으면 PC 에서 자동으로 찾는다)
    ca.crt                 TLS 면: 서버 인증서를 확인할 루트 CA (공개값)
    fluent-bit/            Fluent Bit 설치 파일 (반입 묶음의 agent-installers 에 있으면)
    설치방법.txt

API 키가 들어가므로 권한(agents.deploy)이 있어야 받을 수 있고, 내려받을 때마다 감사로그에 남긴다(키 값은 기록하지 않음).
TLS 를 켠 서버는 TLS 묶음만 만든다 — 전환 기간에도 새 평문 PC 가 생기지 않게, 그리고 확인할 수 없는 CA·이름으로
수백 대에 잘못 배포되지 않게 만들기 전에 막는다 (ADR-036).
"""

from __future__ import annotations

import io
import json
import re
import shlex
import unicodedata
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from .. import __version__, db, tlsutil
from ..auth.deps import client_ip, require_permission
from ..auth.service import User
from ..config import settings

router = APIRouter(tags=["agents"])

# 에이전트 폴더에 실수로 들어간 개인키가 묶음(수백 대)에 섞이지 않게
_NEVER_PACK = (".key", ".pfx", ".p12", ".pem")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}|\[?[0-9A-Fa-f:]{2,45}\]?")
# 로그 위치: 드라이브(D:\…)·공유 폴더(\\서버\공유…)·환경 변수로 시작(%SystemDrive%\… — IIS 관리자가 보여 주는 모양 그대로).
# ':' 는 드라이브 글자 뒤에만 있다. 서버 이름 자리의 '.' 는 장치 경로(\\.\)라 받지 않는다
_LOG_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\(?!\.\\)[^\\:*]+\\[^\\:*]+(?:\\|$)|%[A-Za-z_][A-Za-z0-9_()]*%\\)[^:]*")
_LOG_PATHS_CHARS, _LOG_PATHS_MAX = 1000, 20
IIS_LABEL, MSSQL_LABEL = "IIS 로그", "SQL Server 로그"   # 오류 문구가 이 이름으로 시작한다 — 화면이 그 칸을 표시한다 (web/js/views/agents.js)
# 붙여 넣을 때 끝에 딸려 오는 보이지 않는 문자 — Windows 의 파일 속성 창에서 복사하면 앞에 U+202A 가 붙는다
_PASTED = " \t\r\n\u00a0\u200b\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff"
INSTALLER_PATTERNS = {
    "windows": ("fluent-bit-*-win64.zip", "fluent-bit-*-win64.exe"),
    "linux": ("*.rpm", "*.deb"),
}


def _installers(os_name: str) -> list[Path]:
    """agent-installers 안의 설치 파일 (하위 폴더 windows/, linux/ 도 찾는다). 같은 종류는 최신 이름 하나만."""
    base = Path(settings.agent_installers_dir)
    found: list[Path] = []
    for pattern in INSTALLER_PATTERNS[os_name]:
        files = sorted({*base.glob(pattern), *base.glob(f"*/{pattern}")}, key=lambda p: p.name)
        if os_name == "windows" and files:
            found.append(files[-1])
        else:
            found.extend(files)
    return [f for f in found if f.is_file()]


def _visible(text: str) -> str:
    """오류 문구에 넣을 입력값 — 보이지 않는 문자는 번호로, 길면 자른다."""
    shown = "".join(c if c.isprintable() else f"[U+{ord(c):04X}]" for c in text[:80])
    return shown + ("…" if len(text) > 80 else "")


def _log_paths(label: str, picked: bool, text: str | None) -> str | None:
    """로그 위치 칸 → settings.json 에 넣을 값 (쉼표로 이은 Windows 경로). 비었으면 None = PC 에서 자동으로 찾는다.
    관리자 권한 서비스의 설정 파일에 들어가므로 경로가 아닌 것은 만들기 전에 막는다 — 수백 대에 설치한 뒤에 알게 되지 않게."""
    if len(text or "") > _LOG_PATHS_CHARS:
        raise HTTPException(422, f"{label} 위치는 {_LOG_PATHS_CHARS:,}자까지 입력할 수 있습니다.")
    paths: list[str] = []
    for part in re.split(r"[,;]", text or ""):
        path = part.strip(_PASTED)
        if len(path) > 2 and path[0] == path[-1] == '"':   # 탐색기의 '경로로 복사'는 따옴표로 감싼다
            path = path[1:-1].strip(_PASTED)
        path = path.replace("/", "\\")   # '/' 는 파일 이름에 쓸 수 없으니 D:/IISLogs 는 늘 이 뜻이다
        if not path:
            continue
        # ${ 는 Fluent Bit 설정에서 환경 변수로 바뀐다. Fluent Bit 의 와일드카드는 * 뿐이라 ? 가 든 위치는 아무것도 찾지 못한다. U+FFFD 는 깨진 글자
        if any(c in '"<>|?\ufffd' or unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in path) or "${" in path:
            raise HTTPException(422, f"{label} 위치에 사용할 수 없는 문자가 있습니다: {_visible(path)}. "
                                     "큰따옴표, <, >, |, ?, ${, 보이지 않는 문자를 빼고 입력하세요. 와일드카드는 *만 사용합니다.")
        if not _LOG_PATH.fullmatch(path):
            raise HTTPException(422, f"{label} 위치가 Windows 경로가 아닙니다: {_visible(path)}. "
                                     "D:\\Logs 또는 \\\\서버\\공유폴더 형식으로 입력하세요.")
        if path.lower() not in (p.lower() for p in paths):
            paths.append(path)
    if len(paths) > _LOG_PATHS_MAX:
        raise HTTPException(422, f"{label} 위치는 {_LOG_PATHS_MAX}곳까지 입력할 수 있습니다.")
    if paths and not picked:
        # 조용히 버리면 위치를 적은 사람은 수집되는 줄 안다
        raise HTTPException(422, f"{label} 위치를 입력했지만 수집하도록 선택하지 않았습니다. Windows 묶음에서 {label}를 선택하세요.")
    return ",".join(paths) or None


def _guide(os_name: str, server: str, port: int, installers: list[Path], tls: dict | None = None,
           logs: dict[str, str | None] | None = None) -> str:
    """logs = 고른 추가 수집 {이름: 적은 위치 또는 None(자동)} — Windows 만."""
    fb = ", ".join(f.name for f in installers) or "없음. Fluent Bit 을 먼저 설치하세요."
    if os_name == "windows":
        extra = [f"{label}: {path or '위치를 자동으로 찾습니다. 없는 PC 에서는 건너뜁니다.'}" for label, path in (logs or {}).items()]
        extra.append("  - 찾지 못하면 '에이전트 설치' 화면의 '로그 위치'에 입력하고 묶음을 다시 내려받습니다." if logs else
                     "IIS·SQL Server 로그: 이 묶음은 수집하지 않습니다. 수집하려면 '에이전트 설치' 화면에서 선택합니다.")
        steps = [
            "1. 이 폴더를 PC 의 사용자 폴더(예: 바탕 화면, 다운로드)에 복사합니다.",
            "   - 관리자 권한으로 실행하는 파일입니다. 다른 사용자가 수정할 수 있는 폴더(예: C:\\Temp)에는 두지 않습니다.",
            "2. install.cmd 를 더블클릭하고 관리자 권한 창에서 '예'를 누릅니다.",
            "   - 여러 대 배포(GPO 시작 스크립트·SCCM, 관리자 또는 SYSTEM 권한): install.cmd /quiet",
            "3. 30초 안에 Log Monitor '수집 PC' 목록에 표시되는지 확인합니다.",
            "   - 서버 수집 포트에 연결할 수 없다는 경고가 나오면 방화벽을 확인합니다.",
            "",
            *extra,
            "  - 이미 설치한 PC 는 제거하지 않고 새 묶음의 install.cmd 만 다시 실행합니다.",
            "",
            "제거 (서비스·Fluent Bit·설정 모두):",
            "  - 한 대: 설정 > 앱 > 설치된 앱(또는 제어판 > 프로그램 제거)에서 'knuh 윈도우 모니터링' > 제거",
            "    또는 이 폴더의 uninstall.cmd 를 더블클릭",
            "  - 여러 대(GPO·SCCM, 관리자 또는 SYSTEM 권한): 공유 폴더에 둔 uninstall.cmd /quiet",
            "    · 공유 폴더에는 uninstall.cmd·uninstall.ps1 두 파일만 둡니다. settings.json 에는 API 키가 있습니다.",
            "    · 0.9.1 이하 묶음으로 설치한 PC 에도 사용합니다. 제거할 항목이 없으면 종료 코드 0, 남은 항목이 있으면 1 입니다. 1 이면 다시 실행합니다.",
            "    · PC 의 \"C:\\Program Files\\knuh-agent\\uninstall.cmd\" /quiet 도 같습니다. 이 버전 이후 묶음으로 설치한 PC 에만 있습니다.",
            "  - 곧 다시 설치할 PC: /keepdata 를 붙이면 C:\\ProgramData\\wlm-agent(읽은 위치·미전송 로그·수집 API 키가 든 설정)를 남깁니다.",
            "    다시 설치하지 않으면 /keepdata 없이 한 번 더 제거합니다.",
            "  - 제거한 PC 는 Log Monitor '수집 PC' 화면에서도 삭제합니다.",
        ]
    else:
        steps = [
            "1. 이 폴더를 서버에 복사합니다.",
            "2. 복사한 폴더에서 실행합니다: sudo bash ./install-configured.sh",
            "   - Fluent Bit 이 없으면 packages/ 의 패키지(rpm·deb)를 설치합니다.",
            "     의존 패키지는 포함되어 있지 않습니다. 없으면 먼저 설치합니다.",
            "3. 30초 안에 Log Monitor '수집 PC' 목록에 표시되는지 확인합니다.",
            "",
            "제거: sudo /etc/wlm-agent/uninstall.sh",
            "  - 확인 없이 제거(여러 대): --yes / 읽은 위치·미전송 로그 유지: --keep-data",
            "  - 이 묶음이 설치한 Fluent Bit 패키지도 제거합니다. 다른 서비스가 사용 중이면 남깁니다.",
            "  - 이전 버전 묶음으로 설치해 /etc/wlm-agent/uninstall.sh 가 없는 서버: 이 폴더에서 sudo bash ./uninstall.sh",
            "  - 제거한 서버는 Log Monitor '수집 PC' 화면에서도 삭제합니다.",
        ]
    lines = [
        "Log Monitor 에이전트 설치 묶음",
        f"생성 시각: {datetime.now(UTC):%Y-%m-%d %H:%M} UTC · 서버 버전 {__version__}",
        f"수집 서버: {server}:{port} ({'TLS' if tls else '평문, 암호화 안 함'})",
        *([f"서버 인증서 이름: {tls['name']} (DNS 등록 불필요)",
           f"CA 지문(SHA-256): {tls['ca_sha256'][:16]}…"] if tls else []),
        f"Fluent Bit 설치 파일: {fb}",
        "",
        *steps,
        "",
        "주의: settings.json(또는 install-configured.sh)에 수집 API 키가 있습니다. 배포가 끝나면 이 폴더를 삭제하세요.",
        "방화벽: PC → 서버 TCP " + str(port) + " 허용 필요",
    ]
    return "\ufeff" + "\r\n".join(lines) + "\r\n"  # 메모장에서 한글이 깨지지 않도록 BOM + CRLF


@router.get("/api/agents/package/info")
async def package_info(admin: User = Depends(require_permission("agents.deploy"))):
    """내려받기 창에 보여 줄 정보: 기본 서버 주소·포트, 들어갈 설치 파일."""
    from urllib.parse import urlsplit

    st = tlsutil.status(settings)
    return {
        "server": urlsplit(settings.public_url).hostname or "",
        "port": settings.ingest_tls_public_port if st.enabled else settings.ingest_public_port,
        "installers": {os_name: [f.name for f in _installers(os_name)] for os_name in INSTALLER_PATTERNS},
        "has_key": bool(settings.ingest_api_keys),
        "tls": {**st.as_dict(), "port": settings.ingest_tls_public_port} if st.enabled else {"enabled": False},
    }


def _tls_bundle(server: str, name: str | None) -> dict:
    """TLS 묶음에 넣을 값. 에이전트가 이 CA·이름으로 서버를 확인하지 못할 묶음은 만들지 않는다
    (status 가 에이전트와 같은 OpenSSL 로 핸드셰이크해 본 결과 — 만료·용도·이름 제한·중간 CA·키 짝)."""
    st = tlsutil.status(settings)
    errors = [text for level, text in st.problems if level == "error"]
    if errors:   # 서버 인증서를 못 읽음·만료·에이전트가 믿지 않음 등 — 진짜 원인을 먼저
        raise HTTPException(409, errors[0])
    if st.ca_sha256 is None:
        raise HTTPException(409, f"CA 인증서({settings.tls_ca_file})가 없어 TLS 설치 묶음을 만들 수 없습니다 (docs/AIRGAP.md §7.5)")
    if not st.dns_names:
        raise HTTPException(409, "서버 인증서에 DNS 이름이 없어 에이전트가 서버를 확인할 수 없습니다. "
                                 "python -m app.cli tls-renew --name <이름> 으로 추가하세요.")
    if name:
        name = name.strip().lower().rstrip(".")
        if tlsutil.is_ip(name):
            raise HTTPException(422, "인증서 이름에 IP 는 사용할 수 없습니다. DNS 이름을 입력하세요.")
        # 와일드카드 SAN 에 맞더라도 그대로 설정 파일·스크립트에 들어가므로 DNS 이름 모양만 받는다
        if not tlsutil.is_dns_name(name):
            raise HTTPException(422, "인증서 이름은 DNS 이름(영문자·숫자·하이픈·점)만 사용할 수 있습니다. 와일드카드와 공백은 사용할 수 없습니다.")
        if not any(tlsutil.name_matches(n, name) for n in st.dns_names):
            raise HTTPException(422, f"서버 인증서에 없는 이름입니다. 가능한 이름: {', '.join(st.dns_names)}")
    else:
        name = tlsutil.pick_server_name(st, server)
        if not name:   # 와일드카드(*.corp.local)만 있고 서버 주소가 IP 등이라 고를 수 없다
            raise HTTPException(409, f"서버 인증서에 와일드카드 이름({', '.join(st.wildcards)})만 있습니다. "
                                     "'인증서 이름'에 서버 이름을 입력하세요 (예: logmon.corp.local).")
    try:
        ca = tlsutil.ca_bundle_pem(settings.tls_ca_file)   # 인증서만 다시 써서 (개인키가 섞인 파일도 퍼지지 않게)
    except (OSError, ValueError) as exc:
        raise HTTPException(409, f"CA 인증서를 읽을 수 없습니다: {exc}") from exc
    return {"name": name, "ca_sha256": st.ca_sha256, "ca": ca}


@router.get("/api/agents/package")
async def agent_package(
    request: Request,
    os: str = Query("windows", pattern="^(windows|linux)$"),
    server: str = Query(..., min_length=1, max_length=255),
    port: int | None = Query(None, ge=1, le=65535),
    iis: bool = False,
    mssql: bool = False,
    iis_path: str | None = Query(None, description="IIS 로그 위치 (Windows 경로, 쉼표로 여러 곳). 비우면 PC 에서 자동으로 찾는다"),
    mssql_path: str | None = Query(None, description="SQL Server ERRORLOG 위치. 형식은 iis_path 와 같다"),
    name: str | None = Query(None, max_length=253, description="TLS: 에이전트가 확인할 서버 인증서의 DNS 이름"),
    admin: User = Depends(require_permission("agents.deploy")),
):
    server = server.strip()
    if not _HOST.fullmatch(server):
        raise HTTPException(422, "서버 주소에는 호스트 이름 또는 IP 만 입력하세요 (예: logmon.corp.local, 10.0.0.10).")
    iis_path = _log_paths(IIS_LABEL, iis and os == "windows", iis_path)
    mssql_path = _log_paths(MSSQL_LABEL, mssql and os == "windows", mssql_path)
    if not settings.ingest_api_keys:
        raise HTTPException(409, "서버에 수집 API 키(WLM_INGEST_API_KEYS)가 설정되지 않았습니다. .env 를 확인하세요.")
    tls = _tls_bundle(server, name) if settings.tls else None
    port = port or (settings.ingest_tls_public_port if tls else settings.ingest_public_port)
    key = settings.ingest_api_keys[0]
    source = Path(settings.agent_dir) / os
    if not source.is_dir():
        raise HTTPException(500, f"에이전트 파일이 없습니다: {source}")
    installers = _installers(os)
    prefix = f"log-monitor-agent-{os}"

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(source.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix.lower() not in _NEVER_PACK:
                arcname = f"{prefix}/{path.relative_to(source).as_posix()}"
                if path.suffix == ".sh":
                    # 실행 권한을 이미지 안 파일 모드에 맡기지 않는다 (리눅스에서 푼 묶음은 sudo ./uninstall.sh 도 되게 —
                    # 안내는 윈도에서 풀어 옮긴 묶음도 되는 sudo bash ./… 꼴)
                    info = zipfile.ZipInfo.from_file(path, arcname)
                    info.external_attr = 0o100755 << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    zf.writestr(info, path.read_bytes())
                else:
                    zf.write(path, arcname)
        if tls:
            zf.writestr(f"{prefix}/ca.crt", tls["ca"])
        if os == "windows":
            conf = {"ServerHost": server, "ServerPort": port, "ApiKey": key, "Iis": iis, "MssqlErrorlog": mssql}
            if iis_path:
                conf["IisLogPath"] = iis_path
            if mssql_path:
                conf["MssqlErrorlogPath"] = mssql_path
            if tls:   # install.ps1 이 CaFile 이 있을 때만 TLS 를 켜고, CaSha256 으로 ca.crt 가 바뀌지 않았는지 본다
                conf.update(CaFile="ca.crt", TlsServerName=tls["name"], CaSha256=tls["ca_sha256"])
            zf.writestr(f"{prefix}/settings.json", json.dumps(conf, ensure_ascii=False, indent=2))
            for f in installers:
                zf.write(f, f"{prefix}/fluent-bit/{f.name}")
        else:
            # 패키지 고르기(rpm·deb·아키텍처·배포판)와 '묶음이 설치함' 표시는 install.sh 가 한다 — 그쪽은 CI 가 Rocky·Debian
            # 컨테이너에서 실제로 돌려 보지만, 여기서 만든 글은 실행해 볼 수 없다
            script = (
                "#!/usr/bin/env bash\n# Log Monitor 서버에서 내려받은, 이 서버로 보내도록 설정된 설치 스크립트\n"
                "set -euo pipefail\ncd \"$(dirname \"$0\")\"\n"
                + ("# Fluent Bit 이 없으면 install.sh 가 packages/ 에서 이 서버에 맞는 패키지를 골라 설치한다\n"
                   "FLUENT_BIT_PACKAGES=\"$PWD/packages\" " if installers else "")
                + (f"TLS_CA_FILE=\"$PWD/ca.crt\" TLS_SERVER_NAME={shlex.quote(tls['name'])} "
                   f"TLS_CA_SHA256={tls['ca_sha256']} " if tls else "")
                # bash 로: 윈도 PC 에서 풀어 옮기면 실행 권한이 빠지고, /tmp 가 noexec 인 서버도 있다
                + f"exec bash ./install.sh {shlex.quote(server)} {port} {shlex.quote(key)}\n"
            )
            info = zipfile.ZipInfo(f"{prefix}/install-configured.sh")
            info.external_attr = 0o755 << 16
            zf.writestr(info, script)
            for f in installers:
                zf.write(f, f"{prefix}/packages/{f.name}")
        logs = {label: path for label, on, path in ((IIS_LABEL, iis, iis_path), (MSSQL_LABEL, mssql, mssql_path)) if on}
        zf.writestr(f"{prefix}/설치방법.txt", _guide(os, server, port, installers, tls, logs))

    await db.audit(admin.username, "agents.package.download", os,
                   {"server": server, "port": port, "iis": iis, "mssql": mssql,
                    **{k: v for k, v in (("iis_path", iis_path), ("mssql_path", mssql_path)) if v},
                    "installers": [f.name for f in installers], "tls": bool(tls),
                    **({"server_name": tls["name"], "ca_sha256": tls["ca_sha256"]} if tls else {})},
                   actor_ip=client_ip(request))
    filename = f"{prefix}-{server}.zip"
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})
