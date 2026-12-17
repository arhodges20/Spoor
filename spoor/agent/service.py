"""Agent-mode logic behind the /agent/v1 endpoints: enroll, hand out steps, record results.

Agentless steps are *pushed* by the scheduler's worker pool. Agent steps (channel ``agent``) are
*pulled*: the scheduler leaves them alone, and an agent's poll claims the next due one. The rules
are the same as for pushed steps:

* while paused only cleanup is handed out (rule 6: cleanup runs even while paused);
* one step at a time per target;
* the scope guard is re-checked right before a step is handed out (rule 2);
* the command is verified against its technique template before it leaves the server
  (rule 1; the agent verifies it again);
* lost steps and cleanup retries are handled by the scheduler's housekeeping, as before.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import secrets
from dataclasses import dataclass

from ..db import Agent, Database, Target
from ..executors.base import DEFAULT_TIMEOUT, FAILED, OUTPUT_LIMIT, classify, truncate
from ..modes import AGENT_CHANNEL, RUN_AS_SYSTEM
from ..preflight import CLOCK_SKEW_WARN_S, FAIL, INFO, PASS, WARN, _posture_checks
from ..scope import Resolver, check_host, is_private, system_resolver
from .templates import check_command

log = logging.getLogger("spoor.agent")

REFUSED = "refused"
OUTCOMES = ("ran", "refused", "timeout", "error")
CHECKIN_EVERY_S = 600  # how often the agent reports posture (it also does so at startup)
# Posture keys the agent may report, as gathered by agent.ps1 (Get-SpoorPosture). Anything else
# is dropped; values are truncated, so a check-in can't bloat the database.
POSTURE_KEYS = ("utc", "scriptblock", "cmdline", "audit_process", "sysmon", "sysmon_status",
                "defender_rtp", "ps_version")  # fmt: skip

# Source-address verdicts for enrollment (see classify_source).
VERIFIED, NAT, MISMATCH, PUBLIC = "verified", "nat", "mismatch", "public"


class EnrollRefused(Exception):
    def __init__(self, reason: str, status_code: int = 403):
        super().__init__(reason)
        self.reason = reason
        self.status_code = status_code


@dataclass
class Enrollment:
    agent: Agent
    secret: str  # base64; returned to the agent once, stored encrypted


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address((text or "").split("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def classify_source(source_ip: str, reported_ip: str, nat_addresses: frozenset[str]) -> str:
    """How the TCP source of an enrollment relates to the IP the agent reported.

    * ``verified``  same address: the connection really came from the target.
    * ``nat``       a Docker gateway / NAT address (or loopback, i.e. Docker's userland proxy):
                    the real source can't be seen, so the reported IP is taken on its own.
    * ``mismatch``  a different routable private address: someone else is enrolling. Refuse.
    * ``public``    a public address: can't be NAT inside a lab. Refuse.
    """
    src, reported = _ip(source_ip), _ip(reported_ip)
    if src is None or reported is None:
        return MISMATCH
    if src == reported:
        return VERIFIED
    if src.is_loopback or str(src) in nat_addresses:
        return NAT
    if not is_private(src):
        return PUBLIC
    return MISMATCH


def _target_addresses(target: Target, resolver: Resolver | None) -> set[str]:
    ip = _ip(target.host)
    if ip is not None:
        return {str(ip)}
    try:
        return {str(_ip(a)) for a in (resolver or system_resolver)(target.host) if _ip(a)}
    except (OSError, UnicodeError):
        return set()


def _text(body: dict, key: str, limit: int = 255) -> str:
    value = body.get(key)
    return "" if value is None else str(value)[:limit]


def enroll(
    db: Database,
    *,
    token: str,
    body: dict,
    source_ip: str,
    nat_addresses: frozenset[str],
    resolver: Resolver | None,
    now: float,
) -> Enrollment:
    """Use up the token and, if every check passes, create the agent and its secret.

    The token is spent even when enrollment is refused: a token presented from the wrong place
    should be treated as leaked. The reason is kept so the UI can show it.
    """
    row = db.consume_enrollment_token(token, now)
    if row is None:
        raise EnrollRefused("enrollment token is invalid, already used, or expired", 403)
    try:
        return _enroll(db, row, body, source_ip, nat_addresses, resolver, now)
    except EnrollRefused as exc:
        db.refuse_enrollment(token, exc.reason)
        log.warning("agent enrollment for target %s refused: %s", row["target_id"], exc.reason)
        raise


def _enroll(db, row, body, source_ip, nat_addresses, resolver, now) -> Enrollment:
    target = db.get_target(row["target_id"])
    if target is None or not target.is_agent:
        raise EnrollRefused("this token's target no longer exists or is not in agent mode")
    scope_cidrs = db.get_settings()["scope_cidrs"]

    # 1. The reported IP: private, in the allowlist, and the address of the target record.
    reported = _text(body, "ip", 64)
    scope = check_host(reported, scope_cidrs, resolver)
    if _ip(reported) is None or not scope.ok:
        raise EnrollRefused(f"reported IP refused by the scope guard: {scope.reason or reported}")
    record_scope = check_host(target.host, scope_cidrs, resolver)
    if not record_scope.ok:
        raise EnrollRefused(f"target record refused by the scope guard: {record_scope.reason}")
    addresses = _target_addresses(target, resolver)
    if str(_ip(reported)) not in addresses:
        raise EnrollRefused(
            f"reported IP {reported} is not the target's address "
            f"({target.host} -> {', '.join(sorted(addresses)) or 'unresolved'})"
        )

    # 2. The TCP source: the same machine, or Docker NAT we can't see through.
    verdict = classify_source(source_ip, reported, nat_addresses)
    if verdict == MISMATCH:
        raise EnrollRefused(
            f"connection came from {source_ip}, a different lab address than the reported "
            f"{reported}"
        )
    if verdict == PUBLIC:
        raise EnrollRefused(f"connection came from a public address ({source_ip})")

    secret = base64.b64encode(secrets.token_bytes(32)).decode()
    agent = db.create_agent(
        target_id=target.id,
        run_as=row["run_as"],
        secret=secret,
        hostname=_text(body, "hostname"),
        ip=str(_ip(reported)),
        source_ip=source_ip,
        source_verified=verdict == VERIFIED,
        os=_text(body, "os"),
        elevated=bool(body.get("elevated")),
        now=now,
    )
    status, checks = agent_checks(agent, db.get_settings(), now)
    db.set_preflight(target.id, status, checks, now)
    log.info("agent enrolled for target %s (%s, source %s)", target.id, agent.hostname, verdict)
    return Enrollment(agent=agent, secret=secret)


def _row(cid: str, name: str, status: str, detail: str, fix: str = "") -> dict:
    icon = {PASS: "✓", WARN: "⚠", FAIL: "✗", INFO: "ℹ"}[status]
    return {"id": cid, "name": name, "status": status, "detail": detail, "fix": fix, "icon": icon}


def agent_checks(agent: Agent, settings: dict, now: float) -> tuple[str, list[dict]]:
    """Preflight rows for an agent-mode target, from what its agent last reported.

    Agent mode has no network hops to diagnose from Spoor's side: if the agent checks in, the
    path works. What's left is how healthy the agent is and whether the telemetry is worth
    hunting (the same posture checks as agentless preflight).
    """
    stale = agent.is_stale(now, settings["agent_poll_max"], settings["agent_stale_polls"])
    seen = agent.last_seen or agent.enrolled_at
    reach = f"last check-in {max(0, int(now - seen))} s ago"
    if agent.latency_ms is not None:
        reach += f", round trip {agent.latency_ms} ms"
    checks = [
        _row("agent_reach", "Agent reaches Spoor", WARN if stale else PASS,
             reach + (" (stale: missed several polls)" if stale else ""),
             "Is the VM on? Can it reach Spoor on its port? See the agent log in "
             "%ProgramData%\\Spoor\\logs." if stale else ""),
        _row("agent_source", "Source address", PASS if agent.source_verified else INFO,
             f"verified ({agent.ip})" if agent.source_verified
             else f"source IP not verifiable (NAT via {agent.source_ip})"),
    ]  # fmt: skip
    if agent.ip_problem:
        checks.append(
            _row("agent_ip", "Agent address", FAIL, agent.ip_problem,
                 "Steps are held until this is fixed: edit the target's host, or reinstall.")
        )  # fmt: skip
    checks.append(
        _row("agent_elevated", "Elevated", PASS if agent.elevated else WARN,
             f"runs as {agent.run_as}" if agent.elevated else "not elevated",
             "" if agent.elevated else "Reinstall from an elevated PowerShell.")
    )  # fmt: skip
    if agent.skew_s is not None:
        skew = agent.skew_s
        status = PASS if abs(skew) <= CLOCK_SKEW_WARN_S else WARN if abs(skew) <= 300 else FAIL
        checks.append(
            _row("clock", "Clock skew", status, f"{-skew:+.0f}s vs Spoor",
                 "" if status == PASS else "Run w32tm /resync on the target. Beyond 5 minutes "
                 "Spoor refuses the agent's requests.")
        )  # fmt: skip
    posture = agent.posture
    if posture:
        checks += _posture_rows(posture, now)
        checks.append(_row("agent_ps", "PowerShell", INFO, str(posture.get("ps_version") or "?")))
    else:
        checks.append(_row("posture", "Logging posture", INFO, "reported at the first check-in"))
    if any(c["status"] == FAIL for c in checks):
        overall = FAIL
    elif any(c["status"] == WARN for c in checks):
        overall = WARN
    else:
        overall = PASS
    return overall, checks


def _posture_rows(posture: dict, now: float) -> list[dict]:
    from dataclasses import asdict

    rows = [c for c in _posture_checks(posture, now) if c.id != "clock"]  # measured server-side
    return [asdict(c) | {"icon": c.icon} for c in rows]


def address_problem(db: Database, target: Target, ip: str, resolver: Resolver | None) -> str | None:
    """Why steps must be held for an agent at ``ip``, or None (rule 2 for agent mode)."""
    if _ip(ip) is None:
        return f"the agent reported {ip!r}, which is not an IP address"
    scope = check_host(ip, db.get_settings()["scope_cidrs"], resolver)
    if not scope.ok:
        return f"the agent's address {ip} is refused by the scope guard: {scope.reason}"
    addresses = _target_addresses(target, resolver)
    if str(_ip(ip)) not in addresses:
        return (
            f"the agent now reports {ip}, but the target record is {target.host} "
            f"({', '.join(sorted(addresses)) or 'unresolved'})"
        )
    return None


# ---------------------------------------------------------------------- check-in
def _posture(raw) -> dict:
    if not isinstance(raw, dict):
        return {}
    out: dict = {}
    for key in POSTURE_KEYS:
        value = raw.get(key)
        if isinstance(value, bool) or value is None:
            out[key] = "" if value is None else str(value)
        elif isinstance(value, int):
            out[key] = value
        else:
            out[key] = str(value)[:100]
    return out


def checkin(
    db: Database,
    agent: Agent,
    body: dict,
    *,
    request_ts: int,
    resolver: Resolver | None,
    now: float,
) -> dict:
    """Record the agent's posture report and refresh the target's preflight rows."""
    target = db.get_target(agent.target_id)
    if target is None:
        return {"ok": False}
    ip = _text(body, "ip", 64) or (agent.ip or "")
    problem = address_problem(db, target, ip, resolver)
    if problem and problem != agent.ip_problem:
        log.warning("agent for target %s: %s; holding its steps", target.id, problem)
    latency = body.get("latency_ms")
    latency = latency if isinstance(latency, int) and 0 <= latency < 600_000 else None
    ip_value = _ip(ip)
    db.record_checkin(
        agent.id,
        hostname=_text(body, "hostname") or (agent.hostname or ""),
        ip=str(ip_value) if ip_value else (agent.ip or ""),
        os=_text(body, "os") or (agent.os or ""),
        elevated=bool(body.get("elevated")),
        posture=_posture(body.get("posture")),
        latency_ms=latency,
        skew_s=round(now - request_ts, 1),
        ip_problem=problem,
        now=now,
    )
    settings = db.get_settings()
    status, checks = agent_checks(db.agent_by_uid(agent.agent_uid), settings, now)
    db.set_preflight(target.id, status, checks, now)
    return {
        "ok": True,
        "checkin_s": CHECKIN_EVERY_S,
        "config": {
            "poll_min": settings["agent_poll_min"],
            "poll_max": settings["agent_poll_max"],
            "expiry_days": settings["agent_expiry_days"],
        },
    }


# ---------------------------------------------------------------------- poll
def account_label(run_as: str) -> str:
    return "NT AUTHORITY\\SYSTEM" if run_as == RUN_AS_SYSTEM else f".\\{run_as}"


def next_task(
    db: Database,
    agent: Agent,
    *,
    allowlist: dict[str, dict],
    sink_url: str,
    resolver: Resolver | None,
    now: float,
) -> dict:
    """The poll response body: at most one step, plus whether more are already due."""
    db.touch_agent(agent.id, now)
    target = db.get_target(agent.target_id)
    if target is None:
        return {"tasks": [], "more": False}
    busy = db.query_one(
        "SELECT 1 AS x FROM steps WHERE target_id=? AND status='dispatched' LIMIT 1",
        (target.id,),
    )
    if busy:  # one step at a time per target; a lost one is reaped by housekeeping
        return {"tasks": [], "more": False}

    settings = db.get_settings()
    uninstalling = agent.status == "uninstalling"
    due = [
        s
        for s in db.due_steps(now, cleanup_only=settings["paused"] or uninstalling)
        if s["target_id"] == target.id and s["channel"] == AGENT_CHANNEL
    ]
    # Rule 2 for the machine the agent actually runs on: its last reported address must still
    # be in scope and be the target's address. If not, steps wait (cleanup included, so it is
    # retried once the address is fixed) rather than run somewhere the user didn't approve.
    held = agent.ip_problem or address_problem(db, target, agent.ip or "", resolver)
    if uninstalling and (held or not due):
        return _finish_uninstall(db, agent, target, held, now)
    if not due:
        return {"tasks": [], "more": False}
    if held:
        return {"tasks": [], "more": False, "held": held}
    for i, step in enumerate(due):
        scope = check_host(target.host, settings["scope_cidrs"], resolver)
        if not scope.ok:  # rule 2: re-checked before every execution
            db.record_result(
                step["id"],
                status=FAILED,
                error=f"scope guard refused: {scope.reason}",
                finished_at=now,
            )
            continue
        phase = "cleanup" if step["is_cleanup"] else "run"
        reason = check_command(
            allowlist,
            technique_id=step["technique_id"],
            phase=phase,
            shell=step["shell"],
            command=step["command"],
            sink_url=sink_url,
        )
        if reason:  # rule 1: never ship a command that isn't a library template fill
            db.record_result(
                step["id"], status=REFUSED, error=f"refused by server: {reason}", finished_at=now
            )
            log.error("step %s refused by the server's template check: %s", step["id"], reason)
            continue
        if not db.claim_step(step["id"], now):
            continue
        task = {
            "step_id": step["id"],
            "technique_id": step["technique_id"],
            "phase": phase,
            "shell": step["shell"],
            "command": step["command"],
            "timeout": int(DEFAULT_TIMEOUT),
            # v0.2: "source" will name a beachhead/pivot host relaying this task.
        }
        # While uninstalling, ask the agent to poll again straight away: the uninstall
        # instruction follows the last cleanup.
        return {"tasks": [task], "more": len(due) > i + 1 or uninstalling}
    return {"tasks": [], "more": False}


def begin_uninstall(db: Database, agent: Agent, now: float) -> dict:
    """UI "Uninstall agent": cancel pending attacks, run pending cleanup now, then remove.

    The agent keeps polling while its target's cleanup runs (even when Spoor is paused, as
    always for cleanup); once none is left, its next poll gets ``control: uninstall``.
    """
    aborted = db.abort_pending_attacks(now, agent.target_id, reason="agent uninstalled")
    expedited = db.expedite_cleanup(now, agent.target_id)
    db.set_agent_status(agent.id, "uninstalling")
    log.info("agent for target %s: uninstalling after %s cleanup step(s)", agent.target_id,
             expedited)  # fmt: skip
    return {"aborted": aborted, "cleanup": expedited}


def _finish_uninstall(db: Database, agent: Agent, target: Target, held: str | None, now: float):
    if held:
        # The agent is somewhere the scope guard won't let Spoor run commands, so its cleanup
        # can't run. Removing Spoor's own agent is still the right thing to do; the answer key
        # records which cleanups didn't happen.
        db.execute(
            "UPDATE steps SET status='failed', finished_at=?, error=? "
            "WHERE target_id=? AND is_cleanup=1 AND status='pending'",
            (now, f"not run: {held}; the agent was uninstalled", target.id),
        )
    if db.open_cleanup_count(target.id):
        return {"tasks": [], "more": False}  # a cleanup is still out on the agent
    db.set_agent_status(agent.id, "removed")
    log.info("agent for target %s told to uninstall itself", target.id)
    return {"tasks": [], "more": False, "control": "uninstall"}


# ---------------------------------------------------------------------- result
def record_result(db: Database, agent: Agent, body: dict, now: float) -> dict:
    """Store what the agent reports for a step it was given. Idempotent per step."""
    try:
        step_id = int(body.get("step_id"))
    except (TypeError, ValueError):
        return {"ack": False, "error": "missing step_id"}
    step = db.get_step(step_id)
    if step is None or step["target_id"] != agent.target_id or step["channel"] != AGENT_CHANNEL:
        return {"ack": False, "error": "unknown step"}
    if step["status"] != "dispatched":
        return {"ack": True, "duplicate": True}  # already recorded (a retried POST)

    outcome = body.get("outcome")
    output = truncate(str(body.get("output") or ""), OUTPUT_LIMIT)
    detail = truncate(str(body.get("error") or ""), 500)
    exit_code = body.get("exit_code")
    exit_code = exit_code if isinstance(exit_code, int) else None
    if outcome == "ran":
        status = classify(exit_code, output, tuple(json.loads(step["ok_exit_codes"])))
        error = detail
    elif outcome == "refused":
        status, error = REFUSED, f"refused by agent: {detail or 'template mismatch'}"
        log.error("agent %s refused step %s: %s", agent.id, step_id, detail)
    elif outcome == "timeout":
        status, error = FAILED, detail or "timed out on the target"
    else:
        status, error = FAILED, detail or "the agent could not run the step"

    db.record_result(
        step_id,
        status=status,
        exit_code=exit_code,
        output=output,
        error=error,
        started_at=step["dispatched_at"],
        finished_at=now,
        source_ip=agent.ip,  # local execution: the activity originates on the target itself
        target_ip=agent.ip,
        account=_text(body, "account", 100) or account_label(agent.run_as),
    )
    db.touch_agent(agent.id, now)
    return {"ack": True}
