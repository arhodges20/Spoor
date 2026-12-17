"""First-run guidance: the Dashboard "Get started" checklist.

Setup is guidance, not a gate. The Dashboard is always reachable; this module works out which
setup steps are done and, if no campaign can run yet, explains exactly what is missing. The same
explanation is used by the UI (disabled buttons) and the server (which refuses the request too).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..db import Database
from ..scheduler import ELIGIBLE_PREFLIGHT, Scheduler


@dataclass(frozen=True)
class Step:
    key: str
    title: str
    hint: str
    done: bool
    href: str
    action: str


@dataclass(frozen=True)
class SetupState:
    steps: list[Step] = field(default_factory=list)
    blocker: str | None = None  # why no campaign can run right now (None = ready)

    @property
    def done_count(self) -> int:
        return sum(s.done for s in self.steps)

    @property
    def complete(self) -> bool:
        return all(s.done for s in self.steps)

    @property
    def next_step(self) -> Step | None:
        """The first unfinished step: where empty states and disabled buttons point.

        If every step is done but campaigns are still blocked, the passing target must have
        fallen out of scope, so point at the scope step.
        """
        pending = next((s for s in self.steps if not s.done), None)
        if pending is None and self.blocker:
            return self.steps[0]
        return pending

    @property
    def can_run(self) -> bool:
        return self.blocker is None


def run_blocker(db: Database, scheduler: Scheduler, settings: dict) -> str | None:
    """Human explanation of why a campaign cannot start, or None if one can."""
    if scheduler.eligible_targets(settings):
        return None
    targets = db.list_targets()
    if not settings["scope_cidrs"]:
        return "Define your scope, then add a target and pass preflight first."
    if not targets:
        return "Add a target and pass preflight first."
    if any(t.is_agent and not scheduler.agent_ready(t.id, settings) for t in targets):
        return "No eligible target. Check agent status and preflight on the Targets page."
    if not any(t.preflight_status in ELIGIBLE_PREFLIGHT for t in targets):
        return "No target has passed preflight yet. Run preflight on the Targets page first."
    return "No target that passed preflight is inside the current scope. Check Settings → Safety."


def setup_state(db: Database, scheduler: Scheduler, settings: dict) -> SetupState:
    targets = db.list_targets()
    ran = db.query_one("SELECT COUNT(*) AS n FROM campaigns") or {"n": 0}
    steps = [
        Step(
            key="scope",
            title="Define scope",
            hint="List the lab subnets Spoor may touch.",
            done=bool(settings["scope_cidrs"]),
            href="/settings#safety",
            action="Set scope",
        ),
        Step(
            key="target",
            title="Add a target",
            hint="A Windows lab VM with a lab-only admin account.",
            done=bool(targets),
            href="/targets#add-target",
            action="Add target",
        ),
        Step(
            key="preflight",
            title="Pass preflight on a target",
            hint="Passing (✓) or warnings (⚠) are both fine.",
            done=any(
                t.preflight_status in ELIGIBLE_PREFLIGHT
                and (not t.is_agent or scheduler.agent_ready(t.id, settings))
                for t in targets
            ),
            href="/targets",
            action="Run preflight",
        ),
        Step(
            key="campaign",
            title="Run your first campaign",
            hint="One campaign, starting within seconds.",
            done=ran["n"] > 0,
            href="/#run-now",
            action="Run campaign",
        ),
    ]
    return SetupState(steps=steps, blocker=run_blocker(db, scheduler, settings))
