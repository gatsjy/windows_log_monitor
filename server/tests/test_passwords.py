import pytest

from app.auth.passwords import check_policy, generate_password, hash_password, needs_rehash, verify_password


def test_hash_and_verify():
    encoded = hash_password("Correct#Horse9")
    assert encoded.startswith("scrypt$")
    assert verify_password("Correct#Horse9", encoded)
    assert not verify_password("correct#horse9", encoded)
    assert not verify_password("x", "garbage")


def test_salt_makes_hashes_differ():
    assert hash_password("Same#Pass99") != hash_password("Same#Pass99")


def test_needs_rehash_when_cost_changes():
    assert not needs_rehash(hash_password("A#b1cdefgh"))
    assert needs_rehash(hash_password("A#b1cdefgh", n=2**10))


@pytest.mark.parametrize("password, ok", [
    ("Mkvdqr1!", True),        # 4종 8자
    ("mkvdqr12!", True),       # 3종 9자
    ("mkvdqrst12", True),      # 2종 10자
    ("mkvdqrs1", False),       # 2종 8자
    ("mkvdqrstuw", False),     # 1종
    ("Ab1!", False),           # 짧음
    ("Aaaaa1!xyz", False),     # 같은 문자 4번 연속
])
def test_policy(password, ok):
    assert (check_policy(password) is None) is ok


@pytest.mark.parametrize("password", [
    "Password1!", "P@ssw0rd1!", "pa$$word2026", "Passw0rd!!", "Welcome1!", "we1come2026", "Changeme1!", "Letmein123!", "$ystem2026!",
    "Qwer1234!", "qwer1234!", "1q2w3e4r!", "1q2w3e4r5t", "!Q2w3e4r", "q1w2e3r4t5", "1qaz2wsx!", "zaq12wsx!", "asdf1234!", "Asdfghjkl1!", "zxcv1234!",
    "Admin1234!", "admin2026!", "@dm1n2026!", "2026Admin!", "Administrator1", "Knuh2026!", "knuh1234!", "Hospital2026!", "LogMonitor2026!",
    "log-monitor1!", "Viewer1234!", "Test1234!", "abcd123456", "Abcdef1!", "abcdefgh12", "Summer2026!",
    "qlalfqjsgh1!", "dkssud1234!", "Tkfkdgo1!", "rudqnreoquddnjs1!",          # 비밀번호·안녕·사랑해·경북대병원 (영문 자판)
    "Aa123456!", "Aa123456", "1234567890!", "1234567890a", "9876543210!", "Ab123123!",
])
def test_common_passwords_are_refused(password):
    """길이·글자 종류 규칙을 지나는 흔한 비밀번호 — 계정마다 몇 번씩만 맞혀 보면 잠기지 않는다."""
    assert "쉽게 맞힐 수 있는" in check_policy(password)


@pytest.mark.parametrize("password", [
    "Root#Changed2026", "Viewer#Pass2026", "Correct#Horse9", "Tiger-lamp-42", "k7#Zp!m2Qw", "Admin.kim!77river", "A!b@7#k%^&*1",
    "우리강아지이름12345!", "testimony#88", "passport-Blue7",
])
def test_other_passwords_still_pass(password):
    assert check_policy(password) is None


def test_policy_rejects_username():
    assert "아이디" in check_policy("Kim.Minsu#2026", "kim.minsu")


def test_generated_passwords_meet_policy():
    for _ in range(2000):
        password = generate_password()
        assert len(password) == 14 and check_policy(password) is None


def test_bootstrap_ignores_initial_password_read_from_comment(monkeypatch):
    """'.env' 의 'WLM_ADMIN_INITIAL_PASSWORD=    # 설명' 은 compose 가 설명문을 값으로 넘긴다 → 공개 문구를 비밀번호로 쓰지 않음."""
    import asyncio
    import dataclasses

    from app.auth import service

    created = {}

    async def fetch_one(*_args, **_kwargs):
        return {"n": 0}

    async def create_user(*_args, password=None, **_kwargs):
        created["password"] = password
        return {}, "random-temp"

    monkeypatch.setattr(service.db, "fetch_one", fetch_one)
    monkeypatch.setattr(service, "create_user", create_user)
    monkeypatch.setattr(service, "settings", dataclasses.replace(service.settings, admin_initial_password="# 비우면 무작위"))
    asyncio.run(service.bootstrap_admin())
    assert created["password"] is None
