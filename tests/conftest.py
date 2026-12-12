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
