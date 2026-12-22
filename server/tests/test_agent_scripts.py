"""윈도 에이전트 설치·지우기 스크립트가 함께 쓰는 판단 (B-28, ADR-074).

install.ps1 과 uninstall.ps1 은 따로 실행된다(설정 > 앱은 C:\\Program Files\\knuh-agent 의 지우기 사본만 부른다).
그래서 '누가 고칠 수 있나'·'Fluent Bit 설치 프로그램이 깐 것인가'·'Windows 폴더인가' 판단 함수와 경로·권한 상수를
한 벌씩 갖는다. 한쪽만 고치면 설치가 잠가 둔 Fluent Bit 을 지우기가 '남이 고칠 수 있음'으로 남기거나, 설치가 거절할
폴더를 지우기가 지운다 — 글자까지 같은지 본다.

목록은 고정이다(스크립트에서 뽑지 않는다): 한쪽에서 함수를 빼면 그 비교도 같이 사라지지 않고 실패한다.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.config import settings

SHARED_FUNCTIONS = (
    "Get-Attributes",
    "Get-ChangeProblem",
    "Get-KeyChangeProblem",
    "Test-TsUserSid",
    "Get-SetupEntries",
    "Test-OwnSetup",
    "Get-NamedSetupEntries",
    "Get-SetupEntryProblems",
    "Get-SetupProblems",
    "Test-SystemFolder",
    "Invoke-Sc",
    "Wait-Close",
    "Test-Admin",
)
SHARED_VALUES = (
    "$AppDir",
    "$AppKey",
    "$DataDir",
    "$FluentBitMarker",
    "$MarkerSetup",
    "$TrustedSids",
    "$ChangeRights",
    "$KeyChangeRights",
    "$UninstallKey",
    "$SystemFolders",
)


def _script(name: str) -> str:
    path = Path(settings.agent_dir) / "windows" / name
    if not path.exists():
        pytest.skip(f"에이전트 스크립트가 없습니다: {path}")
    # ASCII 로 읽는다 — PowerShell 5.1 은 BOM 없는 파일을 ANSI 로 읽어 한글이 깨진다(AGENTS.md 절대 규칙 8)
    return path.read_text(encoding="ascii").replace("\r\n", "\n")


# PowerShell 이 줄바꿈을 문장 끝으로 보지 않는 줄 끝(주석을 뗀 코드의): 파이프·백틱·쉼표·여는 괄호·대입·더하기·-bor 같은 연산자
_CONTINUES = re.compile(r"(\||`|,|\(|\[|\{|=|\+|-[A-Za-z]+)\s*$")


def _code(text: str) -> tuple[str, bool]:
    """문자열과 줄 끝 주석을 뺀 코드(줄바꿈은 남김), 그리고 닫히지 않은 문자열로 끝나는지.

    작은따옴표는 '' 로, 큰따옴표는 "" 와 백틱으로 따옴표를 넣는다. 주석의 따옴표·괄호는 세지 않는다 —
    PowerShell 은 '-bor   # 설명' 다음 줄도 같은 문장으로 읽는다.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "#":
            j = text.find("\n", i)
            if j < 0:
                break
            i = j
            continue
        if c in "'\"":
            j = i + 1
            while True:
                if j >= n:
                    return "".join(out), True
                if c == '"' and text[j] == "`":
                    j += 2
                    continue
                if text[j] == c:
                    if j + 1 < n and text[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            # 문자열 하나는 값 하나 — 여러 줄 문자열 뒤의 코드가 그 문장의 마지막 줄이다
            out.append("0")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), False


def _open(text: str) -> int:
    # 문자열·주석 밖에서 연 괄호 수 - 닫은 괄호 수
    bare = _code(text)[0]
    return sum(bare.count(c) for c in "([{") - sum(bare.count(c) for c in ")]}")


def _function(text: str, name: str) -> str:
    # 맨 앞 칸의 function 줄부터 맨 앞 칸의 } 줄까지 (두 스크립트의 함수는 모두 이 모양)
    found = re.findall(rf"^function {re.escape(name)}\b[^\n]*\n(?:.*\n)*?\}}\n", text, re.MULTILINE)
    assert len(found) == 1, f"{name}: {len(found)}개"
    # here-string 안의 맨 앞 칸 } 에서 일찍 끊기면 뒷부분을 비교하지 못한다 — 그런 모양을 막는다
    assert "@\"" not in found[0] and "@'" not in found[0], f"{name}: here-string"
    assert "<#" not in found[0], f"{name}: 여러 줄 주석"
    assert _open(found[0]) == 0, f"{name}: 괄호가 맞지 않음 — 함수 끝을 잘못 찾음"
    return found[0]


def _value(text: str, name: str) -> str:
    # 대입 한 문장: 이어지는 줄(_CONTINUES, 닫히지 않은 괄호)까지, 바로 뒤의 'if (…) { $이름 += … }' 한 줄도
    lines = text.split("\n")
    starts = [i for i, line in enumerate(lines) if line.startswith(f"{name} = ")]
    assert len(starts) == 1, f"{name}: {len(starts)}번 대입"
    i = starts[0]
    out = [lines[i]]
    while True:
        code, unclosed = _code("\n".join(out))
        if not (unclosed or _CONTINUES.search(code.rstrip()) or _open("\n".join(out)) > 0):
            break
        i += 1
        assert i < len(lines), f"{name}: 문장이 끝나지 않음"
        out.append(lines[i])
    assert "<#" not in "\n".join(out), f"{name}: 여러 줄 주석"
    if lines[i + 1].startswith("if (") and f"{name} +=" in lines[i + 1]:
        out.append(lines[i + 1])
    return "\n".join(out)


@pytest.mark.parametrize(
    "first, second",
    [
        # 연산자·여는 괄호로 끝나 다음 줄로 이어진다
        ("$X = 0x2 -bor\n    0x40\n$Y = 1\n", "$X = 0x2 -bor\n    0x80\n$Y = 1\n"),
        # 줄 끝 주석 뒤에서도 (주석 앞의 연산자로 이어진다)
        ("$X = 0x2 -bor   # A, B\n    0x40\n$Y = 1\n", "$X = 0x2 -bor   # A, B\n    0x80\n$Y = 1\n"),
        ("$X = @(1) |   # the agent's (see below\n    Where-Object { $_ }\n$Y = 1\n",
         "$X = @(1) |   # the agent's (see below\n    Where-Object { -not $_ }\n$Y = 1\n"),
        # 연산자 다음에 주석만 있는 줄이나 빈 줄이 끼어도
        ("$X = 0x2 -bor\n    # c\n    0x40\n$Y = 1\n", "$X = 0x2 -bor\n    # c\n    0x80\n$Y = 1\n"),
        ("$X = 0x2 -bor\n\n    0x40\n$Y = 1\n", "$X = 0x2 -bor\n\n    0x80\n$Y = 1\n"),
        # 주석의 닫는 괄호는 괄호를 닫지 않는다
        ("$X = @(  # 1) SYSTEM\n    1,\n    2)\n$Y = 1\n", "$X = @(  # 1) SYSTEM\n    1,\n    3)\n$Y = 1\n"),
        # 여러 줄 문자열
        ('$X = "a\n b"\n$Y = 1\n', '$X = "a\n c"\n$Y = 1\n'),
    ],
)
def test_value_reads_the_whole_statement(first, second):
    # 둘째 줄만 다른 두 글이 같다고 나오면 안 된다
    assert _value(first, "$X") != _value(second, "$X")


def test_value_stops_at_the_end_of_the_statement():
    assert _value("$X = @(\n    1,\n    2)\n$Y = 1\n", "$X") == "$X = @(\n    1,\n    2)"
    # 따옴표를 넣는 법('' 과 백틱)과 문자열 안의 괄호·# 는 문장을 잇지 않는다
    text = "$X = 'it''s (' + \"a`\"( # \"\n$Y = 1\n"
    assert _value(text, "$X") == text.split("\n")[0]


@pytest.mark.parametrize("name", SHARED_FUNCTIONS)
def test_shared_function_is_the_same(name):
    assert _function(_script("install.ps1"), name) == _function(_script("uninstall.ps1"), name)


@pytest.mark.parametrize("name", SHARED_VALUES)
def test_shared_value_is_the_same(name):
    assert _value(_script("install.ps1"), name) == _value(_script("uninstall.ps1"), name)
