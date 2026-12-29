"""파이썬 의존성 잠금 파일 만들기 — server/requirements*.txt(범위) → server/requirements*.lock(정확한 버전 + SHA-256).

  docker run --rm -v "$PWD:/repo" python:3.13-slim python /repo/tools/lock_requirements.py

왜: 범위만 적으면 이미지를 빌드할 때마다 들어가는 버전이 달라지고, PyPI 의 파일이 바뀌어도 모른다(B-84).
이미지와 같은 기반(server/Dockerfile 의 FROM)에서 돌려야 파이썬 버전·플랫폼 조건이 맞는다. 표준 라이브러리와 pip 만 쓴다.

requirements*.txt 를 고쳤거나 라이브러리를 올릴 때(이미지 점검이 '높음'으로 실패했을 때) 다시 돌리고, 시험을 거쳐 .lock 을 함께 커밋한다.
"""

import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "server"
# 이미지는 x86_64·ARM 둘(make-bundle.sh --platform). 다른 플랫폼 파일의 해시까지 적으면 파일이 몇 배로 길어진다
WHEEL = re.compile(r"-(?:py3|py2\.py3|cp313|cp3\d+-abi3)[^/]*-(?:any|manylinux[^/]*_(?:x86_64|aarch64))\.whl$")
HEADER = """\
# 자동 생성 — 손으로 고치지 않는다. 다시 만들기: tools/lock_requirements.py (맨 위의 명령)
# {source} 의 범위를 푼 정확한 버전과 파일 해시. server/Dockerfile 이 --require-hashes 로 설치한다.
# 범위: {ranges}
"""


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def resolve(*args: str) -> dict[str, str]:
    """pip 이 고른 {이름: 버전} (설치하지 않음)."""
    out = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--root-user-action=ignore",
         "--dry-run", "--ignore-installed", "--only-binary", ":all:", "--report", "-", *args],
        check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    items = (i["metadata"] for i in json.loads(out)["install"])
    return dict(sorted((normalize(m["name"]), m["version"]) for m in items))


def hashes(name: str, version: str) -> list[str]:
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=30) as res:
        files = json.load(res)["urls"]
    found = sorted(f["digests"]["sha256"] for f in files if WHEEL.search(f["filename"]) and not f["yanked"])
    if not found:
        raise SystemExit(f"{name} {version}: 리눅스용 wheel 이 없습니다")
    return found


def ranges(source: str) -> str:
    """무엇을 풀었는지 — 시험이 지금의 .txt 와 견준다(uvicorn[standard] 의 [standard] 처럼 버전만 봐서는 모르는 것까지)."""
    lines = (line.split("#")[0].strip() for line in (SERVER / source).read_text(encoding="utf-8").splitlines())
    return " | ".join(line for line in lines if line)


def write(source: str, packages: dict[str, str]) -> None:
    lines = [HEADER.format(source=source, ranges=ranges(source))]
    for name, version in packages.items():
        lines.append(" \\\n".join([f"{name}=={version}", *(f"    --hash=sha256:{h}" for h in hashes(name, version))]) + "\n")
    path = SERVER / source.replace(".txt", ".lock")
    path.write_text("".join(lines), encoding="utf-8", newline="\n")
    print(f"{path.name}: {len(packages)}개")


def main() -> None:
    runtime = resolve("-r", str(SERVER / "requirements.txt"))
    write("requirements.txt", runtime)
    # 개발용은 운영 버전 위에 얹는다 — 운영 버전을 바꾸지 않게 고정한 채로 풀고, 더해진 것만 적는다
    pinned = [f"{n}=={v}" for n, v in runtime.items()]
    dev = resolve("-r", str(SERVER / "requirements-dev.txt"), *pinned)
    write("requirements-dev.txt", {n: v for n, v in dev.items() if n not in runtime})


if __name__ == "__main__":
    main()
