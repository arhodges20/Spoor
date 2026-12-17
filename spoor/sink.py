"""The sink: Spoor's own in-lab HTTP endpoint for beacons, staged downloads and exfil.

Techniques that need a "C2 server" point at ``@@sink@@``, which is this router, so no
traffic leaves the lab. The sink is deliberately boring: it returns tiny fixed responses,
throws request bodies away, and logs each hit against the campaign whose token it carries.

Routes are unauthenticated (targets have to reach them) but rate-limited per source IP.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, HTTPException, Path, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

MAX_UPLOAD = 64 * 1024
RATE_LIMIT = 120  # requests ...
RATE_WINDOW = 60.0  # ... per this many seconds, per source IP
TOKEN = Path(pattern=r"^[0-9a-f]{8}$")
PREFLIGHT_TOKEN = Path(pattern=r"^[0-9a-f]{16}$")  # one per reverse-path test (preflight)

STAGE_SCRIPT = "Write-Output 'spoor stage'\n"
BENIGN_PAGE = (
    "<!doctype html><html><head><title>Intranet</title></head>"
    "<body><h1>Intranet</h1><p>Nothing to see here.</p></body></html>"
)


class RateLimiter:
    """Sliding-window limiter, in memory. Good enough for a single container."""

    def __init__(self, limit: int = RATE_LIMIT, window: float = RATE_WINDOW):
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


def build_router() -> APIRouter:
    router = APIRouter(prefix="/sink", tags=["sink"])
    limiter = RateLimiter()

    def client_addr(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def check_rate(request: Request) -> None:
        if not limiter.allow(client_addr(request)):
            raise HTTPException(status_code=429, detail="slow down")

    def record(request: Request, kind: str, token: str | None, size: int = 0) -> None:
        request.app.state.db.record_hit(
            kind=kind,
            token=token,
            remote_addr=client_addr(request),
            user_agent=request.headers.get("user-agent"),
            size=size,
            now=request.app.state.clock(),
        )

    def hit(request: Request, kind: str, token: str | None) -> None:
        check_rate(request)
        record(request, kind, token)

    @router.get("/beacon/{token}", status_code=204)
    def beacon(request: Request, token: str = TOKEN) -> Response:
        hit(request, "beacon", token)
        return Response(status_code=204)

    @router.get("/stage/{token}.ps1", response_class=PlainTextResponse)
    def stage(request: Request, token: str = TOKEN) -> PlainTextResponse:
        hit(request, "stage", token)
        return PlainTextResponse(STAGE_SCRIPT)

    @router.post("/up/{token}", status_code=204)
    async def upload(request: Request, token: str = TOKEN) -> Response:
        check_rate(request)
        size = 0
        async for chunk in request.stream():
            size += len(chunk)  # count and discard: exfil data is never stored
            if size > MAX_UPLOAD:
                raise HTTPException(status_code=413, detail="too large")
        record(request, "up", token, size)
        return Response(status_code=204)

    @router.get("/preflight/{token}", status_code=204)
    def preflight(request: Request, token: str = PREFLIGHT_TOKEN) -> Response:
        """Preflight's reverse-path test: the target fetched this, so target -> Spoor works."""
        hit(request, "preflight", token)
        return Response(status_code=204)

    @router.get("/benign", response_class=HTMLResponse)
    def benign(request: Request) -> HTMLResponse:
        hit(request, "benign", None)
        return HTMLResponse(BENIGN_PAGE)

    return router
