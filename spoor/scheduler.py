"""The scheduler: a background thread that ticks every few seconds.

Each tick does three things, in order:
1. **Housekeeping**: skip stale steps, mark lost ones, close finished campaigns.
2. **Continuous mode**: start a new random campaign when one is due.
3. **Dispatch**: hand due steps to a small worker pool (max 4 at once, one per target),
   re-checking scope right before each execution. While paused, only cleanup runs, plus
   manual campaigns started during this pause ("Run campaign now" works while paused).
"""

from __future__ import annotations

import json
import logging
import os
import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .config import Config
from .db import Database
from .executors.base import DEFAULT_TIMEOUT, FAILED, UNREACHABLE, ExecTarget, Executor
from .generator import CampaignSettings, Plan, generate
from .library import Library
from .modes import AGENT_CHANNEL
from .scope import Resolver, check_host

log = logging.getLogger("spoor.scheduler")

MAX_WORKERS = 4
STALE_PENDING_S = 30 * 60  # pending attack/noise steps this overdue are skipped
LOST_DISPATCH_S = 10 * 60  # dispatched steps with no result after this are lost
CLEANUP_RETRY_MAX_S = 30 * 60  # cleanup backoff caps at 30 minutes between tries
CLEANUP_MAX_ATTEMPTS = 400  # ~a week of retries at the cap, then give up and say so
START_DELAY_S = (60, 300)  # first continuous campaign lands 1-5 min after pressing Start

ELIGIBLE_PREFLIGHT = ("pass", "warn")


def container_local_hour(ts: float) -> int:
    """Hour of day in the container's TZ (an IANA name like "Europe/London"; default UTC)."""
    try:
        tz = ZoneInfo(os.environ.get("TZ", "UTC") or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        tz = ZoneInfo("UTC")
    return datetime.fromtimestamp(ts, tz).hour


def in_active_hours(hour: int, start: int, end: int) -> bool:
    """True if ``hour`` is inside [start, end). Handles windows that wrap midnight."""
    if start == end:
        return True
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def campaign_settings(settings: dict, sink_url: str) -> CampaignSettings:
    return CampaignSettings(
        tactics=list(settings["tactics"]),
        difficulty=int(settings["difficulty"]),
        noise=float(settings["noise"]),
        profile=settings["profile"],
        allow_system_changes=bool(settings["allow_system_changes"]),
        linger_min=float(settings["linger_min"]),
        channels=list(settings["channels"]),
        sink_url=sink_url,
    )


class Scheduler:
    def __init__(
        self,
        db: Database,
        library: Library,
        config: Config,
        executors: dict[str, Executor],
        *,
        clock: Callable[[], float] = time.time,
        local_hour: Callable[[float], int] | None = None,
        resolver: Resolver | None = None,
        max_workers: int = MAX_WORKERS,
        timeout: float = DEFAULT_TIMEOUT,
        on_campaign_complete: Callable[[int], None] | None = None,
    ):
        self.db = db
        self.library = library
        self.config = config
        self.executors = executors
        self.clock = clock
        self.local_hour = local_hour or container_local_hour
        self.resolver = resolver
        self.max_workers = max_workers
        self.timeout = timeout
        self.on_campaign_complete = on_campaign_complete
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="spoor-step")
        self._dispatch_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._rng = random.Random()  # only for continuous-mode timing, never for plans

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="spoor-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        self._pool.shutdown(wait=False, cancel_futures=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # the loop must survive anything
                log.exception("scheduler tick failed")
            self._stop.wait(self.config.tick_seconds)

    def tick(self, wait: bool = False) -> list[Future]:
        now = self.clock()
        self.housekeeping(now)
        self.maybe_start_continuous(now)
        futures = self.dispatch(now)
        if wait:
            for f in futures:
                f.result()
            self.housekeeping(self.clock())
        return futures

    # ------------------------------------------------------------------ housekeeping
    def housekeeping(self, now: float) -> None:
        db = self.db
        db.execute(
            "UPDATE steps SET status='skipped', finished_at=?, error='more than 30 min overdue' "
            "WHERE status='pending' AND is_cleanup=0 AND due_at < ?",
            (now, now - STALE_PENDING_S),
        )
        # Lost attack/noise steps are final; lost cleanup goes back in the queue (rule 6).
        db.execute(
            "UPDATE steps SET status='lost', finished_at=?, error='no result after 10 min' "
            "WHERE status='dispatched' AND is_cleanup=0 AND dispatched_at < ?",
            (now, now - LOST_DISPATCH_S),
        )
        db.execute(
            "UPDATE steps SET status='pending', due_at=?, error='lost; retrying cleanup' "
            "WHERE status='dispatched' AND is_cleanup=1 AND dispatched_at < ?",
            (now, now - LOST_DISPATCH_S),
        )
        for c in db.running_campaigns():
            open_steps = db.query_one(
                "SELECT COUNT(*) AS n FROM steps WHERE campaign_id=? "
                "AND status IN ('pending','dispatched')",
                (c["id"],),
            )["n"]
            if open_steps == 0:
                aborted = db.query_one(
                    "SELECT COUNT(*) AS n FROM steps WHERE campaign_id=? AND status='aborted'",
                    (c["id"],),
                )["n"]
                db.set_campaign_status(c["id"], "aborted" if aborted else "completed", now)
                if self.on_campaign_complete:
                    try:
                        self.on_campaign_complete(c["id"])
                    except Exception:
                        log.exception("campaign-complete hook failed for %s", c["id"])

    # ------------------------------------------------------------------ campaigns
    def eligible_targets(self, settings: dict) -> list:
        """Targets with a passing preflight that are in scope right now.

        An agent-mode target also needs a working agent: enrolled, not removed, checking in
        (not stale), and at the target's address (a problem there fails its preflight).
        """
        return [
            t
            for t in self.db.list_targets()
            if t.preflight_status in ELIGIBLE_PREFLIGHT
            and check_host(t.host, settings["scope_cidrs"], self.resolver).ok
            and (not t.is_agent or self.agent_ready(t.id, settings))
        ]

    def agent_ready(self, target_id: int, settings: dict) -> bool:
        agent = self.db.current_agent(target_id)
        return (
            agent is not None
            and agent.status == "active"
            and agent.checkin_at is not None
            and not agent.ip_problem
            and not agent.is_stale(
                self.clock(), settings["agent_poll_max"], settings["agent_stale_polls"]
            )
        )

    def plan_campaign(self, seed: int | None = None, target_id: int | None = None) -> Plan:
        settings = self.db.get_settings()
        targets = self.eligible_targets(settings)
        if target_id is not None:
            targets = [t for t in targets if t.id == target_id]
        if not targets:
            raise ValueError(
                "No eligible target. A target needs a passing (or warning) preflight and must "
                "be inside the scope allowlist."
            )
        return generate(
            self.library, campaign_settings(settings, self.config.sink_url), targets, seed
        )

    def create_campaign(
        self, seed: int | None = None, target_id: int | None = None, trigger: str = "manual"
    ) -> int:
        """Generate and store a campaign. Its steps start running on the next tick."""
        plan = self.plan_campaign(seed, target_id)
        settings = self.db.get_settings()
        target = self.db.get_target(plan.target_id)
        snapshot = asdict(campaign_settings(settings, self.config.sink_url))
        # Started by hand while paused: it runs anyway, until the next pause.
        paused_run = settings["pause_seq"] if settings["paused"] and trigger == "manual" else None
        cid = self.db.create_campaign(
            plan, target, snapshot, trigger, self.clock(), paused_run=paused_run
        )
        log.info("campaign %s created: seed=%s persona=%s", cid, plan.seed, plan.profile)
        return cid

    def maybe_start_continuous(self, now: float) -> int | None:
        s = self.db.get_settings()
        if s["paused"]:
            return None
        if not in_active_hours(self.local_hour(now), s["active_start"], s["active_end"]):
            return None
        if self.db.has_active_attack():
            return None
        if s["next_campaign_at"] is None:
            self.db.update_settings(next_campaign_at=now + self._rng.uniform(*START_DELAY_S))
            return None
        if now < s["next_campaign_at"]:
            return None
        if not self.eligible_targets(s):
            return None
        freq_s = float(s["frequency_min"]) * 60
        self.db.update_settings(next_campaign_at=now + self._rng.uniform(0.5, 1.5) * freq_s)
        try:
            return self.create_campaign(trigger="continuous")
        except ValueError as exc:
            log.warning("continuous campaign not started: %s", exc)
            return None

    # ------------------------------------------------------------------ controls
    def start_continuous(self) -> None:
        now = self.clock()
        self.db.update_settings(
            paused=False, next_campaign_at=now + self._rng.uniform(*START_DELAY_S)
        )

    def pause(self) -> None:
        self.db.update_settings(paused=True, next_campaign_at=None)

    def kill_switch(self) -> dict:
        """Pause everything, cancel pending attack/noise steps, run cleanup now."""
        now = self.clock()
        self.pause()
        aborted = self.db.abort_pending_attacks(now)
        expedited = self.db.expedite_cleanup(now)
        self.dispatch(now)
        log.warning("KILL SWITCH: aborted %s steps, %s cleanups queued now", aborted, expedited)
        return {"aborted": aborted, "cleanup": expedited}

    # ------------------------------------------------------------------ dispatch
    def dispatch(self, now: float) -> list[Future]:
        with self._dispatch_lock:
            settings = self.db.get_settings()
            paused = settings["paused"]
            busy = self.db.busy_target_ids()
            in_flight = self.db.query_one(
                "SELECT COUNT(*) AS n FROM steps WHERE status='dispatched' AND channel != ?",
                (AGENT_CHANNEL,),
            )["n"]
            futures: list[Future] = []
            for step in self.db.due_steps(
                now, cleanup_only=paused, pause_seq=settings["pause_seq"] if paused else None
            ):
                if step["channel"] == AGENT_CHANNEL:
                    continue  # pulled by the target's agent (spoor/agent/service.py)
                if in_flight >= self.max_workers:
                    break
                if step["target_id"] in busy:
                    continue  # one step at a time per target
                if not self.db.claim_step(step["id"], now):
                    continue
                busy.add(step["target_id"])
                in_flight += 1
                futures.append(self._pool.submit(self._execute_safely, step["id"]))
            return futures

    def _execute_safely(self, step_id: int) -> None:
        try:
            self.execute_step(step_id)
        except Exception as exc:
            log.exception("step %s crashed", step_id)
            self.db.record_result(
                step_id, status=FAILED, error=f"internal error: {exc}", finished_at=self.clock()
            )

    def execute_step(self, step_id: int) -> str:
        step = self.db.get_step(step_id)
        settings = self.db.get_settings()
        started = self.clock()
        target = self.db.get_target(step["target_id"])
        if target is None:
            self.db.record_result(
                step_id, status=FAILED, error="target was deleted", finished_at=started
            )
            return FAILED

        # Scope is re-checked before EVERY execution (rule 2): DNS or settings may have changed.
        scope = check_host(target.host, settings["scope_cidrs"], self.resolver)
        if not scope.ok:
            self.db.record_result(
                step_id,
                status=FAILED,
                error=f"scope guard refused: {scope.reason}",
                started_at=started,
                finished_at=self.clock(),
            )
            log.warning("step %s refused by scope guard: %s", step_id, scope.reason)
            return FAILED

        executor = self.executors.get(step["channel"])
        if executor is None:
            self.db.record_result(
                step_id, status=FAILED, error=f"no executor for {step['channel']}"
            )
            return FAILED

        creds = self.db.credentials(target)
        result = executor.run(
            ExecTarget(host=target.host, address=scope.address),
            creds,
            step["shell"],
            step["command"],
            timeout=self.timeout,
            ok_exit_codes=tuple(json.loads(step["ok_exit_codes"])),
        )

        if result.status == UNREACHABLE and step["is_cleanup"]:
            attempts = step["attempts"]
            if attempts < CLEANUP_MAX_ATTEMPTS:
                backoff = min(60 * 2 ** (attempts - 1), CLEANUP_RETRY_MAX_S)
                self.db.reschedule(
                    step_id, self.clock() + backoff, f"host unreachable, retry #{attempts}"
                )
                return "retry"

        self.db.record_result(
            step_id,
            status=result.status,
            exit_code=result.exit_code,
            output=result.output,
            error=result.error,
            started_at=started,
            finished_at=self.clock(),
            source_ip=self.config.advertise_host,
            target_ip=scope.address,
            account=creds.account,
        )
        return result.status
