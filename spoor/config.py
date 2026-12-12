"""Environment-based configuration.

Only a handful of things come from the environment; everything a user changes day to day
(scope, schedule, difficulty...) lives in the settings table instead (see ``db.py``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(RuntimeError):
    pass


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
    def sink_url(self) -> str:
        """Base URL targets use to reach Spoor's sink (beacons, stages, exfil)."""
        return f"http://{self.advertise_host}:{self.port}/sink"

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
