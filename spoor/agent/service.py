"""Agent-mode logic behind the /agent/v1 endpoints: enroll, hand out steps, record results.

Agentless steps are *pushed* by the scheduler's worker pool. Agent steps (channel ``agent``) are
*pulled*: the scheduler leaves them alone, and an agent's poll claims the next due one. The rules
are the same as for pushed steps:

* while paused only cleanup is handed out (rule 6: cleanup runs even while paused), plus
  manual campaigns started during this pause, exactly as for pushed steps;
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
import re
import secrets
from dataclasses import dataclass

from ..db import Agent, Database, Target
from ..executors.base import DEFAULT_TIMEOUT, FAILED, OUTPUT_LIMIT, classify, truncate
from ..hops import (
    AT_NETWORK,
    AT_TARGET,
    UNKNOWN,
    Check,
    Link,
    Path,
    Report,
    SpoorSide,
    Verdict,
    network_fix,
    reverse_path,
    reverse_verdict,
    spoor_checks,
    spoor_host_fix,
)
from ..modes import AGENT_CHANNEL, RUN_AS_SYSTEM
from ..preflight import CLOCK_SKEW_WARN_S, FAIL, INFO, PASS, REVERSE_RESULTS, WARN, _posture_checks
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
    spoor: SpoorSide | None = None,
) -> Enrollment:
    """Use up the token and, if every check passes, create the agent and its secret.

    The token is spent even when enrollment is refused: a token presented from the wrong place
    should be treated as leaked. The reason is kept so the UI can show it.
    """
    row = db.consume_enrollment_token(token, now)
    if row is None:
        raise EnrollRefused("enrollment token is invalid, already used, or expired", 403)
    try:
        return _enroll(db, row, body, source_ip, nat_addresses, resolver, now, spoor)
    except EnrollRefused as exc:
        db.refuse_enrollment(token, exc.reason)
        log.warning("agent enrollment for target %s refused: %s", row["target_id"], exc.reason)
        raise


def _enroll(db, row, body, source_ip, nat_addresses, resolver, now, spoor) -> Enrollment:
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
    save_agent_report(db, target.id, agent, now, spoor)
    log.info("agent enrolled for target %s (%s, source %s)", target.id, agent.hostname, verdict)
    return Enrollment(agent=agent, secret=secret)


def agent_report(
    agent: Agent, settings: dict, now: float, spoor: SpoorSide | None = None
) -> Report:
    """Preflight for an agent-mode target, from what its agent last reported.

    Nothing is probed from Spoor's side: the agent opens every connection, so the path that
    matters is target -> Spoor. If the agent keeps checking in, that path works; when it goes
    quiet (stale after several missed polls), the verdict points at the VM, the agent's task, or
    the target -> Spoor path, with the Spoor-host and network fixes. The agent also fetches the
    sink the way techniques do (through the system proxy settings) at each check-in, which feeds
    the reverse-path row and the sink fallback.
    """
    stale = agent.is_stale(now, settings["agent_poll_max"], settings["agent_stale_polls"])
    seen = agent.last_seen or agent.enrolled_at
    ago = max(0, int(now - seen))
    reach = f"last check-in {ago} s ago"
    if agent.latency_ms is not None:
        reach += f", round trip {agent.latency_ms} ms"
    checks = [
        Check("agent_reach", "Agent reaches Spoor", WARN if stale else PASS,
              reach + (" (stale: missed several polls)" if stale else ""),
              "Is the VM on? Can it reach Spoor on its port? See the agent log in "
              "%ProgramData%\\Spoor\\logs." if stale else "", AT_NETWORK if stale else ""),
        Check("agent_source", "Source address", PASS if agent.source_verified else INFO,
              f"verified ({agent.ip})" if agent.source_verified
              else f"source IP not verifiable (NAT via {agent.source_ip})"),
    ]  # fmt: skip
    if agent.checkin_at is None:
        message = "Enrolled, awaiting the first check-in. Installation is unconfirmed."
        if stale:
            message = f"No first check-in. Last contact was {ago} s ago."
        checks[0] = Check("agent_reach", "First check-in", UNKNOWN, message)
        checks.append(Check("posture", "Logging posture", INFO, "reported at the first check-in"))
        return Report(
            mode="agent", status=UNKNOWN, checks=checks, verdict=Verdict(UNKNOWN, "", message)
        )
    verdicts: list[Verdict] = []
    if agent.ip_problem:
        checks.append(
            Check("agent_ip", "Agent address", FAIL, agent.ip_problem,
                  "Steps are held until this is fixed: edit the target's host, or reinstall.",
                  AT_TARGET)
        )  # fmt: skip
        verdicts.append(Verdict(FAIL, AT_TARGET, f"Steps are held: {agent.ip_problem}."))
    checks.append(
        Check("agent_elevated", "Elevated", PASS if agent.elevated else WARN,
              f"runs as {agent.run_as}" if agent.elevated else "not elevated",
              "" if agent.elevated else "Reinstall from an elevated PowerShell.")
    )  # fmt: skip
    if not agent.elevated:
        verdicts.append(
            Verdict(WARN, AT_TARGET, "The agent isn't elevated, so techniques that need admin "
                    "rights will fail. Reinstall it from an elevated PowerShell.")
        )  # fmt: skip
    if agent.skew_s is not None:
        skew = agent.skew_s
        status = PASS if abs(skew) <= CLOCK_SKEW_WARN_S else WARN if abs(skew) <= 300 else FAIL
        checks.append(
            Check("clock", "Clock skew", status, f"{-skew:+.0f}s vs Spoor",
                  "" if status == PASS else "Run w32tm /resync on the target. Beyond 5 minutes "
                  "Spoor refuses the agent's requests.")
        )  # fmt: skip

    report = Report(mode="agent", status=UNKNOWN, checks=checks, verdict=Verdict(PASS, "", ""))
    host = agent.hostname or "target"
    label = f"{host} ({agent.ip})" if agent.ip else host
    if spoor is not None:
        report.spoor = spoor_checks(spoor, targets_exist=True)
        nodes = [label, "network", f"Spoor ({spoor.endpoint})"]
        if stale:
            links = [Link(FAIL, f"no check-in for {ago} s"), Link(UNKNOWN)]
        else:
            links = [Link(PASS), Link(PASS, f"polled {ago} s ago")]
        report.paths.append(Path("Agent polls (outbound only)", nodes, links))
        if stale:
            verdicts.insert(
                0,
                Verdict(
                    WARN,
                    AT_NETWORK,
                    f"The agent hasn't checked in for {ago} s. The VM may be off or asleep, the "
                    "SpoorAgent scheduled task stopped, or something now blocks "
                    f"{host} → Spoor on TCP {spoor.port}. The agent's log is in "
                    "%ProgramData%\\Spoor\\logs on the target.",
                ),
            )
            report.fixes += [
                spoor_host_fix(spoor, agent.ip),
                network_fix(spoor, agent.ip or host, reverse=True),
            ]

    sink = agent.posture.get("sink") if agent.posture else None
    if isinstance(sink, dict) and spoor is not None:
        hit, result = bool(sink.get("hit")), str(sink.get("result", ""))
        report.sink_reachable = hit
        report.paths.append(reverse_path(label, spoor, result, hit))
        if hit:
            checks.append(Check("reverse", "Sink, as techniques reach it", PASS, "reachable"))
        else:
            if stale:
                verdict = reverse_verdict(spoor, result, hit, str(sink.get("detail", "")))
            else:  # the agent's own polls get through, so the difference is the proxy
                verdict = Verdict(
                    WARN,
                    AT_TARGET,
                    "The agent reaches Spoor directly, but requests made the way techniques make "
                    f"them (with the system proxy settings) don't ({result}). A proxy is "
                    f"configured on the target: add {spoor.advertise_host} to its bypass list. "
                    "Campaigns still run: sink techniques switch to offline variants.",
                )
            checks.append(
                Check("reverse", "Sink, as techniques reach it", WARN,
                      f"{result}: {str(sink.get('detail', ''))[:200]}", "", verdict.where)
            )  # fmt: skip
            verdicts.append(verdict)

    posture = {k: v for k, v in agent.posture.items() if k != "sink"}
    if posture:
        checks += [c for c in _posture_checks(posture, now) if c.id != "clock"]  # skew: above
        checks.append(Check("agent_ps", "PowerShell", INFO, str(posture.get("ps_version") or "?")))
    else:
        checks.append(Check("posture", "Logging posture", INFO, "reported at the first check-in"))

    if any(c.status == FAIL for c in checks):
        report.status = FAIL
    elif any(c.status == WARN for c in checks):
        report.status = WARN
    else:
        report.status = PASS
    if not verdicts and report.status == WARN:
        verdicts.append(
            Verdict(WARN, AT_TARGET, "The agent is healthy, but some logging is off: see the "
                    "rows marked ⚠.")
        )  # fmt: skip
    report.conclude(verdicts, f"The agent is healthy: last check-in {ago} s ago.")
    return report


def save_agent_report(
    db: Database, target_id: int, agent: Agent, now: float, spoor: SpoorSide | None
) -> Report:
    """Recompute the agent target's preflight from its agent's last report, and store it."""
    report = agent_report(agent, db.get_settings(), now, spoor)
    db.set_preflight(target_id, report.status, report.to_dict(), now)
    if report.sink_reachable is not None:
        db.set_sink_reachable(target_id, report.sink_reachable)
    return report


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
    spoor: SpoorSide | None = None,
) -> dict:
    """Record the agent's posture report and refresh the target's preflight report."""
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
        posture=_posture(body.get("posture")) | _sink_probe(db, body.get("sink_probe")),
        latency_ms=latency,
        skew_s=round(now - request_ts, 1),
        ip_problem=problem,
        now=now,
    )
    settings = db.get_settings()
    save_agent_report(db, target.id, db.agent_by_uid(agent.agent_uid), now, spoor)
    return {
        "ok": True,
        "checkin_s": CHECKIN_EVERY_S,
        "config": {
            "poll_min": settings["agent_poll_min"],
            "poll_max": settings["agent_poll_max"],
            "expiry_days": settings["agent_expiry_days"],
        },
    }


def _sink_probe(db: Database, raw) -> dict:
    """The agent's sink test, checked against what the sink actually saw.

    The agent fetches ``<sink>/preflight/<token>`` just before checking in and reports how that
    went. Only a hit the sink recorded counts as reachable: a proxy answering in Spoor's place
    returns "ok" to the agent but never reaches the sink.
    """
    if not isinstance(raw, dict):
        return {}
    token = str(raw.get("token", ""))
    result = str(raw.get("result", ""))
    if not re.fullmatch(r"[0-9a-f]{16}", token) or result not in REVERSE_RESULTS:
        return {}
    hit = db.preflight_hit(token)
    return {"sink": {"result": result, "hit": hit, "detail": str(raw.get("detail", ""))[:200]}}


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
        for s in db.due_steps(
            now,
            cleanup_only=settings["paused"] or uninstalling,
            pause_seq=settings["pause_seq"] if settings["paused"] and not uninstalling else None,
        )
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
