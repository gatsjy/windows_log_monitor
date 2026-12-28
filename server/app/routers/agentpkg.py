"""에이전트 설치 묶음 내려받기 — 폐쇄망 PC 에 반입·배포하기 위한 zip 하나.

  log-monitor-agent-windows/
    install.cmd            두 번 누르면 관리자 권한을 물은 뒤 설치 (GPO·SCCM 은 install.cmd /quiet)
    uninstall.cmd          지우기 — 설치할 때 C:\\Program Files\\knuh-agent 에 복사되고 '설정 > 앱' 에 등록된다
    install.ps1, uninstall.ps1, fluent-bit.yaml, README.md
    settings.json          이 서버의 주소·수집 포트·API 키·선택 항목 (TLS 면 CaFile·TlsServerName·CaSha256, 포트 6977)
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


def _guide(os_name: str, server: str, port: int, installers: list[Path], tls: dict | None = None) -> str:
    fb = ", ".join(f.name for f in installers) or "없음 — Fluent Bit 을 먼저 설치하세요"
    if os_name == "windows":
        steps = [
            "1. 이 폴더를 PC 의 자기 폴더(바탕 화면·다운로드 등)에 복사합니다.",
            "   - C:\\Temp 처럼 다른 사용자도 고칠 수 있는 곳은 피합니다 (관리자 권한으로 실행할 파일입니다).",
            "2. install.cmd 를 두 번 누릅니다. 관리자 권한을 묻는 창이 뜨면 '예'.",
            "   - 여러 대에 배포할 때(GPO 시작 스크립트·SCCM — 관리자나 SYSTEM 으로): install.cmd /quiet",
            "3. 30초 안에 Log Monitor 화면의 '수집 PC' 목록에 나타나면 끝입니다.",
            "   - 설치 끝에 서버 수집 포트에 닿지 않는다는 경고가 나오면 방화벽을 확인합니다.",
            "",
            "지우기 (서비스·Fluent Bit·설정을 한 번에):",
            "  - 한 대: 설정 > 앱 > 설치된 앱(또는 제어판 > 프로그램 제거)에서 'knuh 윈도우 모니터링' > 제거",
            "    (이 폴더의 uninstall.cmd 를 두 번 눌러도 같습니다)",
            "  - 여러 대(GPO·SCCM — 관리자나 SYSTEM 으로): 공유 폴더에 둔 uninstall.cmd /quiet",
            "    · 공유 폴더에는 이 폴더의 uninstall.cmd·uninstall.ps1 두 파일만 둡니다 (settings.json 에는 API 키가 있습니다).",
            "    · 0.9.1 이하 묶음으로 설치한 PC 도 지우고, 지울 것이 없으면 0 을 돌려줍니다 (1 = 남은 것 있음 — 다시 실행하면 이어서 지움).",
            "    · PC 의 \"C:\\Program Files\\knuh-agent\\uninstall.cmd\" /quiet 도 같지만, 이 버전 이후 묶음으로 설치한 PC 에만 있습니다.",
            "  - /keepdata 를 붙이면 C:\\ProgramData\\wlm-agent(읽은 위치·못 보낸 로그, 수집 API 키가 든 설정)를 남깁니다 — 곧 다시 설치할 때만.",
            "    다시 설치하지 않으면 /keepdata 없이 한 번 더 지웁니다.",
            "  - 지운 PC 는 Log Monitor '수집 PC' 화면에서도 삭제합니다 (그대로 두면 끊긴 PC 로 남습니다).",
        ]
    else:
        steps = [
            "1. 이 폴더를 서버에 복사합니다.",
            "2. 그 폴더에서: sudo bash ./install-configured.sh",
            "   - bash 로 부르면 윈도 PC 에서 풀어 옮겨 실행 권한이 빠진 파일도 됩니다.",
            "   - Fluent Bit 이 없으면 packages/ 에서 이 서버에 맞는 패키지(rpm·deb, 아키텍처)를 골라 설치합니다",
            "     (의존 패키지는 설치하지 않습니다 — 빠졌으면 그것을 먼저 설치합니다).",
            "3. 30초 안에 '수집 PC' 목록에 나타나면 끝입니다.",
            "",
            "지우기: sudo /etc/wlm-agent/uninstall.sh",
            "  - 묻지 않고(여러 대): --yes / 읽은 위치·못 보낸 로그를 남기려면: --keep-data",
            "  - 이 묶음이 설치한 Fluent Bit 패키지도 함께 지웁니다 (다른 서비스가 쓰면 남김).",
            "  - /etc/wlm-agent/uninstall.sh 는 이 버전 이후 묶음으로 설치한 서버에만 있습니다 — 옛 서버는 이 폴더에서 sudo bash ./uninstall.sh",
            "  - 지운 서버는 Log Monitor '수집 PC' 화면에서도 삭제합니다.",
        ]
    lines = [
        "Log Monitor 에이전트 설치 묶음",
        f"만든 시각: {datetime.now(UTC):%Y-%m-%d %H:%M} UTC · 서버 버전 {__version__}",
        f"보낼 곳: {server}:{port} (수집 전용 포트, {'TLS' if tls else '평문 — 암호화하지 않음'})",
        *([f"서버 인증서 이름: {tls['name']} (확인용 — DNS 에 등록되어 있지 않아도 됩니다)",
           f"CA 지문(SHA-256): {tls['ca_sha256'][:16]}… — 설치 스크립트가 ca.crt 와 대조합니다"] if tls else []),
        f"Fluent Bit 설치 파일: {fb}",
        "",
        *steps,
        "",
        ("주의: settings.json(또는 install-configured.sh)에는 수집 API 키가 들어 있습니다. 배포가 끝나면 이 폴더를 지우세요 "
         "(지우기 도구는 설치할 때 PC 에 따로 복사됩니다)."),
        "방화벽: PC → 서버 TCP " + str(port) + " 이 열려 있어야 합니다.",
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
        raise HTTPException(409, "서버 인증서에 DNS 이름이 없어 에이전트가 서버를 확인할 수 없습니다 — "
                                 "python -m app.cli tls-renew --name <이름> 으로 이름을 넣으세요")
    if name:
        name = name.strip().lower().rstrip(".")
        if tlsutil.is_ip(name):
            raise HTTPException(422, "인증서 이름은 DNS 이름이어야 합니다 (에이전트는 IP 로 서버를 확인하지 못합니다)")
        # 와일드카드 SAN 에 맞더라도 그대로 설정 파일·스크립트에 들어가므로 DNS 이름 모양만 받는다
        if not tlsutil.is_dns_name(name):
            raise HTTPException(422, "인증서 이름은 DNS 이름(영문자·숫자·하이픈과 점)만 됩니다 (와일드카드·공백 불가)")
        if not any(tlsutil.name_matches(n, name) for n in st.dns_names):
            raise HTTPException(422, f"서버 인증서에 없는 이름입니다. 가능한 이름: {', '.join(st.dns_names)}")
    else:
        name = tlsutil.pick_server_name(st, server)
        if not name:   # 와일드카드(*.corp.local)만 있고 서버 주소가 IP 등이라 고를 수 없다
            raise HTTPException(409, f"서버 인증서에 와일드카드 이름({', '.join(st.wildcards)})만 있습니다 — "
                                     "그 아래의 서버 이름(예: logmon.corp.local)을 '인증서 이름'으로 지정하세요")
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
    name: str | None = Query(None, max_length=253, description="TLS: 에이전트가 확인할 서버 인증서의 DNS 이름"),
    admin: User = Depends(require_permission("agents.deploy")),
):
    server = server.strip()
    if not _HOST.fullmatch(server):
        raise HTTPException(422, "서버 주소는 호스트 이름 또는 IP 만 적습니다 (예: logmon.corp.local, 10.0.0.10)")
    if not settings.ingest_api_keys:
        raise HTTPException(409, "서버에 수집 API 키(WLM_INGEST_API_KEYS)가 설정되어 있지 않습니다")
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
        zf.writestr(f"{prefix}/설치방법.txt", _guide(os, server, port, installers, tls))

    await db.audit(admin.username, "agents.package.download", os,
                   {"server": server, "port": port, "iis": iis, "mssql": mssql,
                    "installers": [f.name for f in installers], "tls": bool(tls),
                    **({"server_name": tls["name"], "ca_sha256": tls["ca_sha256"]} if tls else {})},
                   actor_ip=client_ip(request))
    filename = f"{prefix}-{server}.zip"
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})
