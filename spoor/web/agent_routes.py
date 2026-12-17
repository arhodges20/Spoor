"""HTTP endpoints for agents (no admin session: they are gated by tokens and signatures).

    GET  /agent/install.ps1?t=<token>   the installer for one target (token-gated)
    POST /agent/v1/enroll                trade the one-time token for an agent id + secret
    POST /agent/v1/poll                  signed: get the next due step (if any)
    POST /agent/v1/result                signed: report a step's outcome

Every response to a signed request is itself signed and bound to the request's nonce (see
``spoor/agent/protocol.py``); the agent ignores anything else. The enroll response is signed
with the enrollment token as the key, since the agent has no secret yet.
"""

from __future__ import annotations

import base64
import json
import logging
import re
from dataclasses import dataclass
from importlib import resources

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response

from ..agent import protocol, service
from ..agent.protocol import H_AGENT, H_NONCE, H_SIG, H_TIMESTAMP
from ..db import Agent

log = logging.getLogger("spoor.agent")

router = APIRouter(prefix="/agent", include_in_schema=False)
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
MAX_BODY = 64 * 1024


# ---------------------------------------------------------------------- helpers
def ps_file(name: str) -> bytes:
    return resources.files("spoor.agent").joinpath("ps", name).read_bytes()


def spoor_url(request: Request) -> str:
    return request.app.state.config.base_url


def install_command(base_url: str, token: str) -> str:
    """The one-liner shown in the UI: download the installer to a file, then run it.

    Saving to a file (instead of piping into Invoke-Expression) lets you read the script
    before it runs, and keeps the install from looking like a download cradle in your hunt.
    """
    path = r"$env:TEMP\spoor-install.ps1"
    return (
        "Set-ExecutionPolicy -Scope Process Bypass -Force; "
        f"Invoke-WebRequest -UseBasicParsing '{base_url}/agent/install.ps1?t={token}' "
        f'-OutFile "{path}"; & "{path}"'
    )


def _ps_quote(value: str) -> str:
    return value.replace("'", "''")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def signed_json(
    key: bytes, request_nonce: str, payload: dict, now: float, status_code: int = 200
) -> Response:
    body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode()
    ts = str(int(now))
    sig = protocol.response_mac(key, ts, request_nonce, status_code, body)
    return Response(
        content=body,
        status_code=status_code,
        media_type="application/json",
        headers={H_TIMESTAMP: ts, H_SIG: sig},
    )


async def read_body(request: Request) -> bytes:
    """The request body, refusing anything over MAX_BODY without buffering it all first."""
    declared = request.headers.get("content-length", "")
    if declared and (not declared.isdigit() or int(declared) > MAX_BODY):
        raise HTTPException(413, "request too large")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY:
            raise HTTPException(413, "request too large")
        chunks.append(chunk)
    return b"".join(chunks)


def parse_json(body: bytes) -> dict:
    try:
        data = json.loads(body or b"{}")
    except ValueError as exc:
        raise HTTPException(400, "body is not JSON") from exc
    if not isinstance(data, dict):
        raise HTTPException(400, "body must be a JSON object")
    return data


def path_with_query(request: Request) -> str:
    raw = request.scope.get("raw_path") or request.url.path.encode()
    query = request.scope.get("query_string") or b""
    return raw.decode("latin-1") + (("?" + query.decode("latin-1")) if query else "")


@dataclass
class Signed:
    agent: Agent
    key: bytes
    nonce: str
    timestamp: int
    data: dict
    now: float


async def verify_signed(request: Request) -> Signed:
    """Authenticate an agent request. Raises 401 (unsigned) on any failure."""
    state = request.app.state
    now = state.clock()
    uid = request.headers.get(H_AGENT, "")
    ts = request.headers.get(H_TIMESTAMP, "")
    nonce = request.headers.get(H_NONCE, "")
    sig = request.headers.get(H_SIG, "")
    body = await read_body(request)

    def deny(reason: str) -> HTTPException:
        # Unsigned on purpose: a refusal carries no task. Past a few failures a minute from
        # one address, stop logging each one (and slow the sender down).
        if not state.agent_failure_limiter.allow(client_ip(request)):
            return HTTPException(429, "slow down")
        log.warning("agent request refused from %s: %s", client_ip(request), reason)
        return HTTPException(401, reason)

    if not protocol.AGENT_UID_RE.match(uid) or not protocol.NONCE_RE.match(nonce):
        raise deny("missing or malformed agent headers")
    problem = state.replay_guard.fresh(ts, now)
    if problem:
        raise deny(problem)
    agent = state.db.agent_by_uid(uid)
    if agent is None:
        raise deny("unknown agent")
    key = state.db.agent_secret(agent)
    expected = protocol.request_mac(key, ts, nonce, request.method, path_with_query(request), body)
    if not protocol.macs_equal(expected, sig):
        raise deny("bad signature")
    if not state.replay_guard.remember(uid, nonce, now):
        raise deny("replayed nonce")
    data = parse_json(body)
    return Signed(agent=agent, key=key, nonce=nonce, timestamp=int(ts), data=data, now=now)


# ---------------------------------------------------------------------- install + enroll
@router.get("/install.ps1", response_class=PlainTextResponse)
def install_script(request: Request, t: str = "") -> PlainTextResponse:
    state = request.app.state
    if not state.enroll_limiter.allow(client_ip(request)):
        raise HTTPException(429, "slow down")
    row = state.db.peek_enrollment_token(t, state.clock()) if TOKEN_RE.match(t) else None
    if row is None:
        return PlainTextResponse(
            "throw 'Spoor: this install link is invalid, used or expired. "
            "Create a new one on the Targets page.'\n",
            status_code=404,
        )
    script = ps_file("install.ps1").decode("utf-8")
    values = {
        "__SPOOR_URL__": _ps_quote(spoor_url(request)),
        "__ENROLL_TOKEN__": _ps_quote(t),
        "__RUN_AS__": _ps_quote(row["run_as"]),
        "__AGENT_B64__": base64.b64encode(ps_file("agent.ps1")).decode(),
        "__UNINSTALL_B64__": base64.b64encode(ps_file("Uninstall-SpoorAgent.ps1")).decode(),
    }
    for marker, value in values.items():
        script = script.replace(marker, value)
    return PlainTextResponse(script, headers={"Cache-Control": "no-store"})


@router.post("/v1/enroll")
async def enroll(request: Request) -> Response:
    state = request.app.state
    now = state.clock()
    if not state.enroll_limiter.allow(client_ip(request)):
        raise HTTPException(429, "slow down")
    nonce = request.headers.get(H_NONCE, "")
    if not protocol.NONCE_RE.match(nonce):
        raise HTTPException(400, "missing nonce")
    data = parse_json(await read_body(request))
    token = str(data.get("token") or "")
    if not TOKEN_RE.match(token):
        raise HTTPException(403, "enrollment token is invalid, already used, or expired")
    key = token.encode()
    try:
        enrolled = service.enroll(
            state.db,
            token=token,
            body=data,
            source_ip=client_ip(request),
            nat_addresses=state.agent_nat_addresses,
            resolver=state.resolver,
            now=now,
            spoor=state.spoor_side,
        )
    except service.EnrollRefused as exc:
        # Signed with the token so the installer can trust (and show) the reason.
        return signed_json(key, nonce, {"error": exc.reason}, now, exc.status_code)
    s = state.db.get_settings()
    return signed_json(
        key,
        nonce,
        {
            "agent_id": enrolled.agent.agent_uid,
            "secret": enrolled.secret,
            "sink_url": state.config.sink_url,
            "poll_min": s["agent_poll_min"],
            "poll_max": s["agent_poll_max"],
            "expiry_days": s["agent_expiry_days"],
        },
        now,
    )


# ---------------------------------------------------------------------- poll + result
def gone(signed: Signed) -> Response:
    """For an agent Spoor no longer uses. A removed one is (again) told to uninstall itself,
    in case the first answer was lost; a replaced one only stops, because a newer agent on the
    same machine now owns the scheduled task and the folder."""
    control = "uninstall" if signed.agent.status == "removed" else "stop"
    return signed_json(signed.key, signed.nonce, {"control": control}, signed.now, 410)


@router.post("/v1/poll")
async def poll(request: Request) -> Response:
    signed = await verify_signed(request)
    state = request.app.state
    if signed.agent.status in ("replaced", "removed"):
        return gone(signed)
    payload = service.next_task(
        state.db,
        signed.agent,
        allowlist=state.agent_allowlist,
        sink_url=state.config.sink_url,
        resolver=state.resolver,
        now=signed.now,
    )
    return signed_json(signed.key, signed.nonce, payload, signed.now)


@router.post("/v1/checkin")
async def checkin(request: Request) -> Response:
    signed = await verify_signed(request)
    state = request.app.state
    if signed.agent.status in ("replaced", "removed"):
        return gone(signed)
    payload = service.checkin(
        state.db,
        signed.agent,
        signed.data,
        request_ts=signed.timestamp,
        resolver=state.resolver,
        now=signed.now,
        spoor=state.spoor_side,
    )
    return signed_json(signed.key, signed.nonce, payload, signed.now)


@router.post("/v1/result")
async def result(request: Request) -> Response:
    signed = await verify_signed(request)
    state = request.app.state
    if signed.agent.status in ("replaced", "removed"):
        return gone(signed)
    payload = service.record_result(state.db, signed.agent, signed.data, signed.now)
    code = 200 if payload.get("ack") else 404
    return signed_json(signed.key, signed.nonce, payload, signed.now, code)
