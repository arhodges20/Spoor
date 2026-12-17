"""FastAPI app factory and process entry point.

``create_app()`` wires everything together: config -> secret key -> database -> library ->
scheduler -> routes. Tests call it with a Config, fake executors and the scheduler disabled.
"""

from __future__ import annotations

import logging
import sys
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from . import __version__, answerkey
from .agent.protocol import ReplayGuard
from .agent.templates import build_allowlist
from .config import Config, ConfigError, load_config
from .crypto import Vault, load_or_create_key
from .db import Database
from .executors import Executor, default_executors
from .hops import SpoorSide
from .library import get_library
from .netinfo import container_addresses, docker_desktop_addresses, nat_source_addresses
from .scheduler import Scheduler
from .scope import Resolver
from .sink import RateLimiter
from .sink import build_router as build_sink_router
from .web.agent_routes import router as agent_router
from .web.api import router as api_router
from .web.routes import public as public_router
from .web.routes import router as web_router
from .web.session import LoginRequired, SessionStore, derive_session_key, login_redirect

log = logging.getLogger("spoor")
WEB_DIR = Path(__file__).parent / "web"


def create_app(
    config: Config | None = None,
    *,
    executors: dict[str, Executor] | None = None,
    resolver: Resolver | None = None,
    clock: Callable[[], float] = time.time,
    db: Database | None = None,
) -> FastAPI:
    config = config or load_config()
    secret_key = load_or_create_key(config.data_dir, config.secret_key)
    vault = Vault(secret_key)
    db = db or Database(config.db_path, vault)
    library = get_library()  # validates the YAML; an unsafe library stops startup here
    scheduler = Scheduler(
        db,
        library,
        config,
        executors if executors is not None else default_executors(),
        clock=clock,
        resolver=resolver,
        on_campaign_complete=lambda cid: answerkey.maybe_forward(db, cid, "complete", clock()),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if config.scheduler_enabled:
            scheduler.start()
            log.info("scheduler started (tick %.0fs)", config.tick_seconds)
        yield
        scheduler.stop()

    app = FastAPI(
        title="Spoor",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,  # no unauthenticated API browser
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.db = db
    app.state.library = library
    app.state.scheduler = scheduler
    app.state.clock = clock
    app.state.resolver = resolver
    # Sign-in sessions: the cookie-signing key is derived from the data-volume key.
    app.state.session_key = derive_session_key(secret_key)
    app.state.sessions = SessionStore()
    app.add_exception_handler(LoginRequired, login_redirect)
    # Agent mode: the command allowlist (rule 1), the replay guard (requests signed before
    # this process started are refused), and the addresses that mean "Docker NAT".
    app.state.agent_allowlist = build_allowlist(library)
    app.state.replay_guard = ReplayGuard(started_at=clock())
    app.state.agent_nat_addresses = nat_source_addresses()
    # Spoor's own network position, for preflight's Spoor-side checks and fix snippets.
    app.state.spoor_side = SpoorSide(
        advertise_host=config.advertise_host,
        port=config.port,
        container_ips=container_addresses(),
        docker_desktop=docker_desktop_addresses(),
    )
    # Install-script fetches and enrollments, per source IP (slows token guessing).
    app.state.enroll_limiter = RateLimiter(limit=20, window=60.0)
    # Failed agent signatures, per source IP: bounds log noise from a misconfigured agent.
    app.state.agent_failure_limiter = RateLimiter(limit=30, window=60.0)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict:
        db.query_one("SELECT 1 AS ok")
        return {"ok": True, "version": __version__}

    app.include_router(build_sink_router())
    app.include_router(api_router)
    app.include_router(agent_router)
    app.include_router(public_router)
    app.include_router(web_router)
    app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")
    return app


def run() -> None:
    """Entry point for ``python -m spoor.main`` (used by the Docker image)."""
    import os

    import uvicorn

    os.umask(0o077)  # the DB and key file hold secrets: owner-only permissions

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    try:
        config = load_config()
    except ConfigError as exc:
        print(f"spoor: {exc}", file=sys.stderr)
        sys.exit(2)
    app = create_app(config)
    log.info(
        "Spoor %s listening on 0.0.0.0:%s (sink %s)", __version__, config.port, config.sink_url
    )
    uvicorn.run(app, host="0.0.0.0", port=config.port, log_level="info", access_log=False)


if __name__ == "__main__":
    run()
