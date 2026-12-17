"""Environment-based configuration.

Only a handful of things come from the environment; everything a user changes day to day
(scope, schedule, difficulty...) lives in the settings table instead (see ``db.py``).
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(RuntimeError):
    pass


# A host name or IPv4 address. Bare IPv6 addresses are accepted separately (see
# valid_advertise_host) and bracketed in URLs by Config.url_host.
ADVERTISE_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


def valid_advertise_host(host: str) -> bool:
    if ADVERTISE_HOST_RE.fullmatch(host):
        return True
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return "%" not in host  # no zone ids: they don't belong in a URL a target pastes


@dataclass(frozen=True)
class Config:
    admin_password: str = field(repr=False)
    advertise_host: str
    admin_user: str = "admin"
    port: int = 8000
    data_dir: Path = Path("/data")
    secret_key: str | None = field(default=None, repr=False)
    scheduler_enabled: bool = True
    tick_seconds: float = 5.0

    @property
    def url_host(self) -> str:
        """The advertise host as it appears in a URL (IPv6 literals need brackets)."""
        return f"[{self.advertise_host}]" if ":" in self.advertise_host else self.advertise_host

    @property
    def base_url(self) -> str:
        """How targets reach Spoor: agents poll here, installers download from here."""
        return f"http://{self.url_host}:{self.port}"

    @property
    def sink_url(self) -> str:
        """Base URL targets use to reach Spoor's sink (beacons, stages, exfil)."""
        return f"{self.base_url}/sink"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "spoor.db"


def load_config(env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ if env is None else env)
    password = env.get("SPOOR_ADMIN_PASSWORD", "")
    if not password:
        raise ConfigError(
            "SPOOR_ADMIN_PASSWORD is required. Set it in .env (see .env.example) and restart."
        )
    if len(password) < 8:
        raise ConfigError("SPOOR_ADMIN_PASSWORD must be at least 8 characters.")
    advertise = env.get("SPOOR_ADVERTISE_HOST", "").strip()
    if not advertise:
        raise ConfigError(
            "SPOOR_ADVERTISE_HOST is required: the lab IP of the Docker host, which targets "
            "use to reach Spoor's sink."
        )
    if not valid_advertise_host(advertise):
        # It is pasted into commands that run on targets (as @@sink@@), so only plain host
        # characters are allowed: no scheme, port, path, quotes or spaces.
        raise ConfigError(
            f"SPOOR_ADVERTISE_HOST={advertise!r} is not a plain IP address or host name "
            "(no http://, port or path)."
        )
    return Config(
        admin_password=password,
        advertise_host=advertise,
        admin_user=env.get("SPOOR_ADMIN_USER", "admin"),
        port=int(env.get("SPOOR_PORT", "8000")),
        data_dir=Path(env.get("SPOOR_DATA_DIR", "/data")),
        secret_key=env.get("SPOOR_SECRET_KEY") or None,
        scheduler_enabled=env.get("SPOOR_SCHEDULER", "1") not in ("0", "false", "no"),
        tick_seconds=float(env.get("SPOOR_TICK_SECONDS", "5")),
    )
