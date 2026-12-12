import pytest
from cryptography.fernet import Fernet

from spoor.crypto import Vault
from spoor.db import Database


@pytest.fixture
def vault():
    return Vault(Fernet.generate_key())


@pytest.fixture
def db(vault):
    database = Database(":memory:", vault)
    yield database
    database.close()


class Clock:
    """A controllable clock for scheduler tests."""

    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def config(tmp_path):
    from spoor.config import Config

    return Config(
        admin_password="test-password",
        advertise_host="192.168.56.2",
        data_dir=tmp_path,
        scheduler_enabled=False,
    )


@pytest.fixture
def lab(db, clock):
    """A DB with a scope allowlist and one target that passed preflight."""
    db.update_settings(scope_cidrs=["192.168.56.0/24"], wizard_done=True)
    tid = db.add_target(
        name="win10",
        host="192.168.56.10",
        username="spoor-svc",
        password="Passw0rd!",
        domain="",
        now=clock(),
    )
    db.set_preflight(tid, "pass", [], clock())
    return tid
