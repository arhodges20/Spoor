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
    db.update_settings(scope_cidrs=["192.168.56.0/24"])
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


AUTH = ("admin", "test-password")


@pytest.fixture
def app(config, db, clock, lab):
    from spoor.executors.base import FakeExecutor
    from spoor.main import create_app

    fake = FakeExecutor()
    application = create_app(config, executors={"winrm": fake, "wmi": fake}, clock=clock, db=db)
    application.state.fake = fake
    return application


@pytest.fixture
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------------- agent mode
@pytest.fixture
def lab_app(config, db, clock):
    """An app with a 192.168.56.0/24 scope and Docker's gateway as the known NAT address."""
    from spoor.executors.base import FakeExecutor
    from spoor.hops import SpoorSide
    from spoor.main import create_app
    from tests.agent_lab import DOCKER_GW

    db.update_settings(scope_cidrs=["192.168.56.0/24"])
    fake = FakeExecutor()
    app = create_app(config, executors={"winrm": fake, "wmi": fake}, clock=clock, db=db)
    app.state.agent_nat_addresses = frozenset({DOCKER_GW})
    app.state.spoor_side = SpoorSide(config.advertise_host, config.port, ["172.18.0.2"], [])
    app.state.fake = fake
    return app


@pytest.fixture
def admin(lab_app):
    """A signed-in browser session against lab_app."""
    from fastapi.testclient import TestClient

    with TestClient(lab_app) as c:
        c.post("/login", data={"username": AUTH[0], "password": AUTH[1]})
        yield c
