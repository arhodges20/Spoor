"""Sign-in sessions for the web UI.

The UI uses a sign-in page and a session cookie instead of the browser's HTTP Basic dialog.
Scripts keep using HTTP Basic on ``/api/*`` (see ``auth.py``).

Session cookie
    ``spoor_session`` holds a small JSON payload (user, session id, expiry) plus an HMAC-SHA256
    signature. The HMAC key is derived from the Fernet key on the data volume (never from
    source code), so rotating that key signs everyone out. The cookie is HttpOnly (scripts
    can't read it) and SameSite=Strict (other sites can't make the browser send it), and it
    expires after 12 hours.

Sign out
    Clears the cookie and remembers the session id as revoked until it would have expired, so
    a copied cookie stops working too. The revocation list lives in memory: a restart forgets
    it, which is acceptable for a single-admin lab tool (and rotating the key revokes all).

Brute force
    At most ``MAX_FAILURES`` failed sign-ins per client IP per ``WINDOW_S`` seconds; after that
    sign-in is refused (even with the right password) until the window passes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
from collections import deque
from urllib.parse import quote

from fastapi import Request
from fastapi.responses import RedirectResponse, Response

from .auth import SAFE_METHODS, check_same_origin

COOKIE = "spoor_session"
LIFETIME_S = 12 * 3600
MAX_FAILURES = 5
WINDOW_S = 60.0


def derive_session_key(fernet_key: bytes) -> bytes:
    """A separate key for signing cookies, derived from the data-volume key."""
    return hmac.new(fernet_key, b"spoor web session v1", hashlib.sha256).digest()


# --------------------------------------------------------------------------- tokens
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token(key: bytes, user: str, now: float) -> str:
    payload = _b64(
        json.dumps(
            {"u": user, "sid": secrets.token_urlsafe(16), "exp": int(now + LIFETIME_S)},
            separators=(",", ":"),
        ).encode()
    )
    sig = _b64(hmac.new(key, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def read_token(key: bytes, token: str | None, now: float) -> dict | None:
    """The token's payload if the signature is valid and it hasn't expired, else None."""
    if not token or token.count(".") != 1:
        return None
    payload, sig = token.split(".")
    expected = _b64(hmac.new(key, payload.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig.encode(), expected.encode()):
        return None
    try:
        data = json.loads(_unb64(payload))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or data.get("exp", 0) <= now:
        return None
    return data


class SessionStore:
    """Revoked session ids and failed sign-in attempts (in memory, thread-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked: dict[str, float] = {}  # sid -> expiry
        self._failures: dict[str, deque[float]] = {}

    def revoke(self, sid: str, exp: float) -> None:
        with self._lock:
            self._revoked[sid] = exp

    def is_revoked(self, sid: str, now: float) -> bool:
        with self._lock:
            self._revoked = {s: e for s, e in self._revoked.items() if e > now}
            return sid in self._revoked

    def rate_limited(self, ip: str, now: float) -> bool:
        with self._lock:
            q = self._failures.get(ip)
            while q and q[0] <= now - WINDOW_S:
                q.popleft()
            return bool(q) and len(q) >= MAX_FAILURES

    def record_failure(self, ip: str, now: float) -> None:
        with self._lock:
            self._failures.setdefault(ip, deque()).append(now)

    def clear_failures(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)


# --------------------------------------------------------------------------- request helpers
def current_session(request: Request) -> dict | None:
    state = request.app.state
    now = state.clock()
    data = read_token(state.session_key, request.cookies.get(COOKIE), now)
    if data is None or state.sessions.is_revoked(data.get("sid", ""), now):
        return None
    return data


def set_session_cookie(request: Request, response: Response, user: str) -> None:
    token = make_token(request.app.state.session_key, user, request.app.state.clock())
    response.set_cookie(
        COOKIE,
        token,
        max_age=LIFETIME_S,
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",  # Spoor is usually plain HTTP on a lab IP
        path="/",
    )


def clear_session(request: Request, response: Response) -> None:
    data = current_session(request)
    if data:
        request.app.state.sessions.revoke(data["sid"], data["exp"])
    response.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict")


def safe_next(target: str | None) -> str:
    """Only allow redirects back into Spoor (a local path), never to another site."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


class LoginRequired(Exception):  # noqa: N818 - reads naturally at the raise site
    def __init__(self, next_path: str):
        self.next_path = next_path


def login_redirect(request: Request, exc: LoginRequired) -> Response:
    url = "/login" + (f"?next={quote(exc.next_path)}" if exc.next_path != "/" else "")
    if request.headers.get("hx-request"):
        # An HTMX poll must not swap the sign-in page into a panel: ask for a full redirect.
        return Response(status_code=401, headers={"HX-Redirect": url})
    return RedirectResponse(url, status_code=303)


def require_session(request: Request) -> str:
    """Dependency for UI routes: a valid session, plus the same-origin check on writes."""
    data = current_session(request)
    if data is None:
        path = request.url.path
        if request.url.query:
            path += "?" + request.url.query
        raise LoginRequired(path if request.method in SAFE_METHODS else "/")
    if request.method not in SAFE_METHODS:
        check_same_origin(request)
    return data["u"]
