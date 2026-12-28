import dataclasses

import pytest

from app import secrets


def test_round_trip_and_ciphertext_hides_value():
    token = secrets.encrypt({"password": "Tiger#2026"})
    assert "Tiger" not in token
    assert secrets.decrypt(token) == {"password": "Tiger#2026"}


def test_merge_keeps_existing_when_blank_and_deletes_on_none():
    token = secrets.encrypt({"password": "a", "url": "https://x"})
    kept = secrets.merge(token, {"password": ""})
    assert secrets.decrypt(kept) == {"password": "a", "url": "https://x"}
    changed = secrets.merge(token, {"password": "b", "url": None})
    assert secrets.decrypt(changed) == {"password": "b"}
    assert secrets.merge(None, {}) is None


def test_wrong_key_is_reported(monkeypatch):
    token = secrets.encrypt({"password": "a"})
    monkeypatch.setattr(secrets, "settings", dataclasses.replace(secrets.settings, secret_key="another-key"))
    with pytest.raises(secrets.SecretError, match="복호화"):
        secrets.decrypt(token)


def test_new_values_replace_what_the_old_key_locked(monkeypatch):
    """키를 바꾼 뒤에는 '다시 입력'이 유일한 길인데, 저장이 옛 값을 먼저 풀려다 실패해 메일 설정을 화면에서 고칠 수 없었다."""
    token = secrets.encrypt({"password": "a"})
    monkeypatch.setattr(secrets, "settings", dataclasses.replace(secrets.settings, secret_key="another-key"))
    assert secrets.decrypt(secrets.merge(token, {"password": "b"})) == {"password": "b"}
    assert secrets.merge(token, {"password": None}) is None
    for keep in ({"password": ""}, {}):   # 그대로 두기 — 지킬 값을 풀 수 없으니 알린다
        with pytest.raises(secrets.SecretError, match="다시 입력"):
            secrets.merge(token, keep)
