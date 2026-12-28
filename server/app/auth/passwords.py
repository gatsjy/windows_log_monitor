"""비밀번호 해시(scrypt, 표준 라이브러리)와 비밀번호 정책.

저장 형식: scrypt$N$r$p$<salt base64>$<hash base64>
  - N=2^17, r=8, p=1 은 OWASP 권고 최소값. 변수를 형식 안에 저장하므로 나중에 올려도 기존 해시는 검증된다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import string

from ..config import settings

_R, _P, _DKLEN = 8, 1, 32
_MAXMEM = 512 * 1024 * 1024


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str, n: int | None = None) -> str:
    n = n or settings.password_hash_n
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=_R, p=_P, maxmem=_MAXMEM, dklen=_DKLEN)
    return f"scrypt${n}${_R}${_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt, expected = encoded.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r),
                                p=int(p), maxmem=_MAXMEM, dklen=len(base64.b64decode(expected)))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, base64.b64decode(expected))


def needs_rehash(encoded: str) -> bool:
    """해시 비용을 올렸으면 다음 로그인 때 새 비용으로 다시 저장."""
    try:
        return int(encoded.split("$")[1]) != settings.password_hash_n
    except (IndexError, ValueError):
        return True


_dummy: str | None = None


def dummy_verify(password: str) -> None:
    """없는 아이디로 로그인할 때도 같은 시간이 걸리게 해서 아이디 존재 여부를 숨긴다."""
    global _dummy
    _dummy = _dummy or hash_password("dummy-password-for-timing")
    verify_password(password, _dummy)


# -------------------------------------------------------------- 정책

_CLASSES = (string.ascii_lowercase, string.ascii_uppercase, string.digits)


def _class_count(password: str) -> int:
    count = sum(any(c in chars for c in password) for chars in _CLASSES)
    return count + (1 if any(not c.isalnum() for c in password) else 0)


# 흔한 비밀번호 — 길이·글자 종류 규칙은 지나지만 먼저 맞혀 보는 것들. 값을 늘어놓지 않고 낱말만 두고, 숫자·기호를 떼고 비교한다
# (Password1!, P@ssw0rd2026, qwer1234!, 1q2w3e4r! 가 모두 낱말 하나로 줄어든다)
_COMMON_WORDS = """
qwe qwer qwert qwerty qwertyuiop qwerasdf qweasd qweasdzxc asd asdf asdfg asdfgh asdfghjkl asdfqwer zxc zxcv zxcvb zxcvbn zxcvbnm
qaz qazwsx qazwsxedc wsx zaq zaqwsx zaqxsw qwaszx rewq poiu poiuytrewq mnbv wasd qpwoeiruty
abc abcd abcde abcdef abcdefg abcdefgh aabbcc
password passwd pass passpass pwd secret letmein welcome hello changeme change login logon access default sample demo
admin adminadmin administrator manager master super superuser superman supervisor root toor system sysadmin operator user guest
test tester testtest testuser temp server service database oracle postgres mssql sqlserver windows linux network security computer
internet monitor monitoring logmonitor logmon wlm syslog audit viewer backup office company samsung korea seoul daegu
knuh knuhadmin adminknuh knuhknuh knu hospital medical doctor nurse patient clinic
love iloveyou loveyou monkey dragon sunshine princess football baseball batman shadow starwars pokemon angel happy
spring summer autumn winter trustno
qlalfqjsgh rhksflwk dkssud dkssudgktpdy tkfkd tkfkdgo eogksalsrnr quddnjs rudqnreo rudqnreoquddnjs wjstkstlf qhdks cjstk
"""   # 마지막 줄: 한글을 영문 자판으로 친 것 — 비밀번호·관리자·안녕·안녕하세요·사랑·사랑해·대한민국·병원·경북대·경북대병원·전산실·보안·천사
# 글자 대신 자주 쓰는 숫자·기호. 1 은 i·l 둘 다라 l 도 i 로 모은다 (낱말 쪽도 같게 바꿔 비교한다)
_LOOKALIKE = str.maketrans({"0": "o", "1": "i", "l": "i", "!": "i", "3": "e", "4": "a", "@": "a", "5": "s", "$": "s", "7": "t"})
_COMMON = frozenset(word.translate(_LOOKALIKE) for word in _COMMON_WORDS.split())
_DIGIT_RUNS = " ".join(("0123456789" * 2, "9876543210" * 2, "1234" * 4, "123" * 5, "112233445566778899"))


def _is_common(password: str) -> bool:
    text = password.lower()
    letters = "".join(c for c in text if c.isalpha())
    digits = "".join(c for c in text if c.isdigit())
    if len(letters) <= 2 and len(digits) >= 5 and digits in _DIGIT_RUNS:   # Aa123456!, 1234567890!
        return True
    head = re.sub(r"[^a-z]+$", "", text)   # 끝의 1234!·2026! 부터 떼어야 한다 — 먼저 바꾸면 그 숫자도 글자가 된다
    forms = (letters, head, re.sub(r"^[^a-z]+", "", head))
    return any("".join(c for c in f.translate(_LOOKALIKE) if c.isalpha()) in _COMMON for f in forms)


def check_policy(password: str, username: str = "") -> str | None:
    """정책 위반이면 사용자에게 보여줄 문구, 통과하면 None.

    영문 대문자·소문자·숫자·특수문자 중 3종 이상이면 8자 이상, 2종이면 10자 이상
    (개인정보 안전성 확보조치 기준 해설서의 일반적 해석). 아이디 포함·같은 문자 4번 반복·흔한 비밀번호 금지.
    """
    if len(password) > 128:
        return "비밀번호는 128자 이하여야 합니다"
    classes = _class_count(password)
    if not ((classes >= 3 and len(password) >= 8) or (classes >= 2 and len(password) >= 10)):
        return "영문 대·소문자, 숫자, 특수문자 중 3종류 이상이면 8자 이상, 2종류면 10자 이상이어야 합니다"
    if username and len(username) >= 3 and username.lower() in password.lower():
        return "비밀번호에 아이디를 포함할 수 없습니다"
    if re.search(r"(.)\1{3,}", password):
        return "같은 문자를 4번 이상 연속해서 사용할 수 없습니다"
    if _is_common(password):
        return ("추측하기 쉬운 비밀번호입니다. 흔한 단어에 숫자·기호만 붙이거나 연속된 숫자로 만든 비밀번호는"
                " 사용할 수 없습니다 (예: password1!, qwer1234!)")
    return None


def generate_password(length: int = 14) -> str:
    """정책을 만족하는 임시 비밀번호 (헷갈리는 문자 0 O l 1 I 제외)."""
    lower, upper, digits, special = "abcdefghjkmnpqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!@#$%^*-_"
    while True:
        chars = [secrets.choice(s) for s in (lower, upper, digits, special)]
        chars += [secrets.choice(lower + upper + digits) for _ in range(length - len(chars))]
        secrets.SystemRandom().shuffle(chars)
        candidate = "".join(chars)
        if check_policy(candidate) is None:
            return candidate
