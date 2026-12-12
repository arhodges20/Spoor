import logging

import pytest
from cryptography.fernet import Fernet

from spoor.crypto import CryptoError, Secret, Vault, load_or_create_key
from spoor.db import DEFAULT_SETTINGS

PASSWORD = "Hunter2-very-secret!"


def test_credential_round_trip(db):
    tid = db.add_target(
        name="win10",
        host="192.168.56.10",
        username="spoor-svc",
        password=PASSWORD,
        domain="",
        now=1.0,
    )
    target = db.get_target(tid)
    assert PASSWORD not in target.password_enc
    creds = db.credentials(target)
    assert creds.password.reveal() == PASSWORD
    assert creds.account == ".\\spoor-svc"


def test_password_stored_encrypted_on_disk(db):
    db.add_target(name="t", host="10.0.0.1", username="u", password=PASSWORD, domain="", now=1)
    rows = db.query("SELECT * FROM targets")
    assert PASSWORD not in repr(rows)


def test_secrets_never_in_repr_or_logs(db, caplog):
    tid = db.add_target(
        name="t", host="10.0.0.1", username="u", password=PASSWORD, domain="LAB", now=1
    )
    target = db.get_target(tid)
    creds = db.credentials(target)
    with caplog.at_level(logging.DEBUG):
        logging.getLogger("spoor").info("target=%r creds=%r creds=%s", target, creds, creds)
    for text in (repr(target), repr(creds), str(creds), repr(creds.password), caplog.text):
        assert PASSWORD not in text
        assert target.password_enc not in text
    assert "***" in repr(creds.password)


def test_secret_wrapper():
    s = Secret("abc")
    assert s.reveal() == "abc"
    assert "abc" not in repr(s) and "abc" not in str(s) and "abc" not in f"{s}"


def test_key_generated_and_persisted(tmp_path):
    k1 = load_or_create_key(tmp_path)
    k2 = load_or_create_key(tmp_path)
    assert k1 == k2
    assert (tmp_path / "secret.key").stat().st_mode & 0o077 == 0


def test_env_key_used(tmp_path):
    key = Fernet.generate_key().decode()
    assert load_or_create_key(tmp_path, key) == key.encode()
    assert not (tmp_path / "secret.key").exists()


def test_bad_env_key(tmp_path):
    with pytest.raises(CryptoError):
        load_or_create_key(tmp_path, "not-a-key")


def test_wrong_key_cannot_decrypt():
    token = Vault(Fernet.generate_key()).encrypt("x")
    with pytest.raises(CryptoError):
        Vault(Fernet.generate_key()).decrypt(token)


def test_safe_default_settings(db):
    s = db.get_settings()
    assert s["paused"] is True
    assert s["allow_system_changes"] is False
    assert s["syslog_enabled"] is False


def test_settings_persist(db):
    db.update_settings(difficulty=3, scope_cidrs=["10.0.0.0/8"])
    s = db.get_settings()
    assert s["difficulty"] == 3 and s["scope_cidrs"] == ["10.0.0.0/8"]
    assert set(s) == set(DEFAULT_SETTINGS)
    with pytest.raises(KeyError):
        db.update_settings(bogus=1)


def test_update_target_keeps_password_when_blank(db):
    tid = db.add_target(
        name="t", host="10.0.0.1", username="u", password=PASSWORD, domain="", now=1
    )
    db.update_target(tid, name="t2", host="10.0.0.2", username="u", domain="", password="")
    assert db.credentials(db.get_target(tid)).password.reveal() == PASSWORD
    db.update_target(tid, name="t2", host="10.0.0.2", username="u", domain="", password="new")
    assert db.credentials(db.get_target(tid)).password.reveal() == "new"
