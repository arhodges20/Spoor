"""Credential checks, plus a same-origin check on state-changing requests.

There is one admin account: ``SPOOR_ADMIN_USER`` (default ``admin``) with
``SPOOR_ADMIN_PASSWORD``. The web UI signs in with a form and a session cookie
(``session.py``); scripts use HTTP Basic on ``/api/*``. A hostile page could try to make your
browser POST to Spoor (CSRF), so every unsafe request whose Origin/Referer points at a
different host is refused, however it is authenticated.
"""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

basic = HTTPBasic(realm="Spoor", auto_error=False)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def credentials_ok(request: Request, username: str, password: str) -> bool:
    """Constant-time check of both fields (always both, so timing reveals nothing)."""
    config = request.app.state.config
    user_ok = secrets.compare_digest(username.encode(), config.admin_user.encode())
    pass_ok = secrets.compare_digest(password.encode(), config.admin_password.encode())
    return user_ok and pass_ok


def require_admin(
    request: Request, credentials: HTTPBasicCredentials | None = Depends(basic)
) -> str:
    """API auth: a signed-in browser session, or HTTP Basic (scripts, curl)."""
    from .session import current_session  # local import: session.py builds on this module

    session = current_session(request)
    if session is not None:
        if request.method not in SAFE_METHODS:
            check_same_origin(request)
        return session["u"]
    denied = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials",
        headers={"WWW-Authenticate": 'Basic realm="Spoor"'},
    )
    if credentials is None:
        raise denied
    # Same per-IP limit as the sign-in page, so /api/* can't be used to guess the password.
    sessions, now = request.app.state.sessions, request.app.state.clock()
    ip = request.client.host if request.client else "unknown"
    if sessions.rate_limited(ip, now):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed sign-ins")
    if not credentials_ok(request, credentials.username, credentials.password):
        sessions.record_failure(ip, now)
        raise denied
    sessions.clear_failures(ip)
    if request.method not in SAFE_METHODS:
        check_same_origin(request)
    return credentials.username


def check_same_origin(request: Request) -> None:
    source = request.headers.get("origin") or request.headers.get("referer")
    if not source:
        return  # non-browser clients (curl, scripts) send neither header
    host = request.headers.get("host", "")
    # "null" (sandboxed iframes, file://) has no netloc, so it is refused too.
    if urlsplit(source).netloc != host:
        raise HTTPException(status_code=403, detail="Cross-origin request refused")
