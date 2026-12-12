"""Credential encryption at rest (Fernet = AES-128-CBC + HMAC-SHA256).

The key comes from ``SPOOR_SECRET_KEY``. If that isn't set, a key is generated on first run
and stored in the data volume (``/data/secret.key``, mode 0600). Lose the key and stored
target passwords can't be decrypted: you'd re-enter them.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

KEY_FILENAME = "secret.key"


class CryptoError(RuntimeError):
    pass


class Secret:
    """Wraps a sensitive string so it never shows up in repr(), str() or logs by accident.

    Call ``.reveal()`` at the exact point the plaintext is needed (handing it to pypsrp or
    Impacket), and nowhere else.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret('***')"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(self._value)

    def __bool__(self) -> bool:
        return bool(self._value)


@dataclass(frozen=True)
class Credentials:
    username: str
    password: Secret = field(repr=False)
    domain: str = ""

    @property
    def account(self) -> str:
        """The account as Windows logs it, e.g. LAB\\spoor-svc or .\\spoor-svc."""
        return f"{self.domain}\\{self.username}" if self.domain else f".\\{self.username}"


def load_or_create_key(data_dir: Path, env_key: str | None = None) -> bytes:
    if env_key:
        key = env_key.encode()
    else:
        path = Path(data_dir) / KEY_FILENAME
        if path.exists():
            key = path.read_bytes().strip()
        else:
            Path(data_dir).mkdir(parents=True, exist_ok=True)
            key = Fernet.generate_key()
            # Create with 0600 from the start so the key is never world-readable.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
    try:
        Fernet(key)
    except (ValueError, TypeError) as exc:
        raise CryptoError(
            "SPOOR_SECRET_KEY is not a valid Fernet key (32 url-safe base64 bytes). "
            "Generate one with: python -c 'from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())'"
        ) from exc
    return key


class Vault:
    """Encrypts and decrypts short secrets (target passwords)."""

    def __init__(self, key: bytes):
        self._fernet = Fernet(key)

    def __repr__(self) -> str:
        return "Vault(***)"

    def encrypt(self, plaintext: str | Secret) -> str:
        if isinstance(plaintext, Secret):
            plaintext = plaintext.reveal()
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> Secret:
        try:
            return Secret(self._fernet.decrypt(token.encode("ascii")).decode("utf-8"))
        except InvalidToken as exc:
            raise CryptoError(
                "Could not decrypt a stored credential; was the secret key changed?"
            ) from exc
