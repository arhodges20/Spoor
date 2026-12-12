"""HTTP Basic auth for the UI/API, plus a same-origin check on state-changing requests.

There is one admin account: ``SPOOR_ADMIN_USER`` (default ``admin``) with
``SPOOR_ADMIN_PASSWORD``. Browsers cache Basic credentials, so a hostile page could try to
make your browser POST to Spoor (CSRF). We refuse unsafe requests whose Origin/Referer
points at a different host.
"""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

basic = HTTPBasic(realm="Spoor")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def require_admin(request: Request, credentials: HTTPBasicCredentials = Depends(basic)) -> str:
    config = request.app.state.config
    user_ok = secrets.compare_digest(credentials.username.encode(), config.admin_user.encode())
    pass_ok = secrets.compare_digest(credentials.password.encode(), config.admin_password.encode())
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": 'Basic realm="Spoor"'},
        )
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
