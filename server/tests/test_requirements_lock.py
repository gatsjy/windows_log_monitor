"""잠금 파일(requirements*.lock)이 범위 파일(requirements*.txt)과 맞는지 — 범위만 고치고 잠금 파일을 다시 만들지 않은 것을 잡는다 (B-84).

이미지는 잠금 파일로만 설치하므로, 어긋나면 고친 범위가 조용히 무시된다.
"""

import re
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[1]   # 저장소 server/, 이미지 /app
FILES = ["requirements", "requirements-dev"]


def _locked(name: str) -> dict[str, tuple[str, list[str]]]:
    path = ROOT / f"{name}.lock"
    if not path.exists():
        pytest.skip("잠금 파일이 생기기 전에 만든 개발 이미지 — docker compose build api")
    text = re.sub(r"^#.*\n", "", path.read_text(encoding="utf-8"), flags=re.MULTILINE).replace("\\\n", "")
    found = {}
    for line in text.splitlines():
        spec, *hashes = line.split()
        pkg, version = spec.split("==")
        found[pkg] = (version, hashes)
    return found


@pytest.mark.parametrize("name", FILES)
def test_lock_satisfies_the_ranges(name):
    locked = _locked(name)
    lines = (line.split("#")[0].strip() for line in (ROOT / f"{name}.txt").read_text(encoding="utf-8").splitlines())
    wanted = [line for line in lines if line]
    # 잠금 파일에 적어 둔 '무엇을 풀었는지' 와 글자까지 같아야 한다 — [standard] 를 더한 것처럼 버전만 봐서는 모르는 변경도 잡는다
    assert f"# 범위: {' | '.join(wanted)}\n" in (ROOT / f"{name}.lock").read_text(encoding="utf-8"), "tools/lock_requirements.py 를 다시 돌리세요"
    for req in map(Requirement, wanted):
        version = locked.get(canonicalize_name(req.name), ("없음",))[0]
        assert version != "없음" and req.specifier.contains(version), f"{req} ≠ 잠금 {version} — tools/lock_requirements.py 를 다시 돌리세요"


@pytest.mark.parametrize("name", FILES)
def test_every_locked_package_has_hashes(name):
    for pkg, (version, hashes) in _locked(name).items():
        assert hashes and all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", h) for h in hashes), f"{pkg}=={version}"


def test_dev_lock_does_not_repeat_runtime_packages():
    """개발 이미지는 운영 잠금 위에 얹는다 — 같은 라이브러리가 둘에 있으면 시험한 버전과 나가는 버전이 달라질 수 있다."""
    assert not set(_locked("requirements")) & set(_locked("requirements-dev"))
