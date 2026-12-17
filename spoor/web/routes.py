"""HTML pages: setup wizard, dashboard, targets, settings, campaigns.

Forms post back and redirect (Post/Redirect/Get). HTMX is used for the live status panel and
for running preflight without a full page reload. Every route requires admin auth.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import SAFETY_BANNER, __version__, answerkey
from ..agent.service import save_agent_report
from ..generator import PROFILES
from ..hops import spoor_checks
from ..library import CHANNELS, PHASES
from ..modes import (
    AGENT,
    DEFAULT_MODE,
    MODE_LABELS,
    MODES,
    RUN_AS_CHOICES,
    RUN_AS_SERVICE_ACCOUNT,
)
from ..preflight import fix_script, run_preflight
from ..scope import ScopeError, check_host, parse_allowlist
from .api import status_payload
from .auth import check_same_origin, credentials_ok
from .onboarding import SetupState, setup_state
from .session import (
    clear_session,
    current_session,
    require_session,
    safe_next,
    set_session_cookie,
)

# Every UI page needs a signed-in session; /login and /logout are the only public pages.
router = APIRouter(dependencies=[Depends(require_session)], include_in_schema=False)
public = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")

DIFFICULTY = {1: "Easy (loud)", 2: "Medium", 3: "Hard (quiet)"}
NOISE_LEVELS = {0.0: "Off", 0.2: "Low", 0.5: "Medium", 0.8: "High"}
WIZARD_STEPS = ["Scope", "Target", "Preflight", "Campaign settings", "Finish"]


# ---------------------------------------------------------------------- template helpers
def fmt_ts(ts: float | None) -> str:
    if not ts:
        return "—"
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def fmt_eta(ts: float | None, now: float | None = None) -> str:
    if not ts:
        return "—"
    delta = ts - (now if now is not None else time.time())
    if delta <= 0:
        return "due now"
    minutes = int(delta // 60)
    if minutes < 1:
        return f"in {int(delta)}s"
    if minutes < 120:
        return f"in {minutes} min"
    return f"in {minutes // 60} h {minutes % 60} min"


def fmt_duration(start: float | None, end: float | None) -> str:
    """Human duration between two epoch timestamps, e.g. '1 h 05 min' or '42 s'."""
    if not start or not end or end < start:
        return "—"
    secs = int(end - start)
    if secs < 60:
        return f"{secs} s"
    minutes = secs // 60
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60:02d} min"


templates.env.filters["ts"] = fmt_ts
templates.env.filters["duration"] = fmt_duration
templates.env.globals.update(
    banner=SAFETY_BANNER,
    version=__version__,
    PHASES=PHASES,
    CHANNELS=CHANNELS,
    PROFILES=PROFILES,
    DIFFICULTY=DIFFICULTY,
    NOISE_LEVELS=NOISE_LEVELS,
    MODE_LABELS=MODE_LABELS,
    DEFAULT_MODE=DEFAULT_MODE,
    RUN_AS_CHOICES=RUN_AS_CHOICES,
)


log = logging.getLogger(__name__)


def render(request: Request, name: str, status_code: int = 200, **ctx) -> HTMLResponse:
    ctx.setdefault("ok", request.query_params.get("ok"))
    ctx.setdefault("err", request.query_params.get("err"))
    ctx["settings"] = ctx.get("settings") or request.app.state.db.get_settings()
    ctx["now"] = request.app.state.clock()
    ctx.setdefault("advertise_host", request.app.state.config.advertise_host)
    ctx.setdefault("SPOOR_PORT", request.app.state.config.port)
    ctx["eta"] = lambda ts: fmt_eta(ts, ctx["now"])
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def redirect(path: str, **params) -> RedirectResponse:
    query = {k: v for k, v in params.items() if v}
    url = path + ("?" + urlencode(query) if query else "")
    return RedirectResponse(url, status_code=303)


def state(request: Request):
    return request.app.state


def setup(request: Request) -> SetupState:
    """Get-started checklist and the reason (if any) no campaign can run yet."""
    s = state(request)
    return setup_state(s.db, s.scheduler, s.db.get_settings())


# ---------------------------------------------------------------------- sign in / out
@public.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/"):  # noqa: A002 - the query parameter's name
    if current_session(request):
        return redirect(safe_next(next))
    return render(request, "login.html", next=safe_next(next), username="", login_error=None)


@public.post("/login")
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    next: str = Form("/"),  # noqa: A002 - the form field's name
):
    check_same_origin(request)  # no logging in from another site's form (login CSRF)
    s = state(request)
    now = s.clock()
    ip = request.client.host if request.client else "unknown"
    target = safe_next(next)

    def again(status_code: int, message: str) -> HTMLResponse:
        return render(
            request,
            "login.html",
            status_code=status_code,
            next=target,
            username=username,
            login_error=message,
        )

    if s.sessions.rate_limited(ip, now):
        return again(429, "Too many failed sign-ins. Wait a minute, then try again.")
    if not credentials_ok(request, username, password):
        s.sessions.record_failure(ip, now)
        log.warning("failed sign-in from %s", ip)  # never the username or password
        return again(401, "Wrong username or password.")
    s.sessions.clear_failures(ip)
    response = RedirectResponse(target, status_code=303)
    set_session_cookie(request, response, username)
    return response


@public.post("/logout")
def logout(request: Request):
    check_same_origin(request)
    response = redirect("/login", ok="Signed out.")
    clear_session(request, response)
    return response


# ---------------------------------------------------------------------- dashboard
def dashboard_context(request: Request) -> dict:
    """Read-only numbers for the dashboard stat row and active-campaign card.

    Shows only what the status API already exposes plus persona and seed, which are visible
    on the campaigns list too. Nothing here reveals techniques before the answer key.
    """
    db = state(request).db
    status = status_payload(request)
    targets = db.list_targets()
    active = None
    if status["running"]:
        first = status["running"][0]
        row = db.get_campaign(first["id"]) or {}
        active = {
            **first,
            "seed": row.get("seed"),
            "persona": row.get("profile"),
            "started_ts": row.get("created_at"),
        }
    total = db.query_one("SELECT COUNT(*) AS n FROM campaigns") or {"n": 0}
    stats = {
        "targets_total": len(targets),
        "targets_ok": sum(1 for t in targets if t.preflight_status in ("pass", "warn")),
        "campaign_total": total["n"],
        "running": len(status["running"]),
    }
    return {
        "status": status,
        "active": active,
        "stats": stats,
        "targets": targets,
        "setup": setup(request),
    }


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    # Always the landing page. Setup is guided by the "Get started" card, never forced.
    s = state(request)
    return render(
        request,
        "dashboard.html",
        campaigns=s.db.list_campaigns(limit=5),
        **dashboard_context(request),
    )


@router.get("/partials/status", response_class=HTMLResponse)
def status_partial(request: Request):
    return render(request, "_status.html", **dashboard_context(request))


@router.post("/run")
async def run_now(request: Request):
    form = await request.form()
    seed_text = str(form.get("seed", "")).strip()
    target_text = str(form.get("target_id", "")).strip()
    try:
        seed = int(seed_text) if seed_text else None
        target_id = int(target_text) if target_text else None
    except ValueError:
        return redirect("/", err="Seed must be a whole number.")
    blocker = setup(request).blocker  # the UI disables the button too; never rely on that alone
    if blocker:
        return redirect("/", err=f"Can't run a campaign yet. {blocker}")
    try:
        cid = state(request).scheduler.create_campaign(seed=seed, target_id=target_id)
    except ValueError as exc:
        return redirect("/", err=str(exc))
    c = state(request).db.get_campaign(cid)
    return redirect(f"/campaigns/{cid}", ok=f"Campaign #{cid} started with seed {c['seed']}.")


@router.post("/start")
def start(request: Request):
    blocker = setup(request).blocker
    if blocker:
        return redirect("/", err=f"Can't start continuous mode yet. {blocker}")
    state(request).scheduler.start_continuous()
    return redirect("/", ok="Continuous mode started.")


@router.post("/pause")
def pause(request: Request):
    state(request).scheduler.pause()
    return redirect("/", ok="Paused. Pending cleanup will still run.")


@router.post("/kill")
def kill(request: Request):
    r = state(request).scheduler.kill_switch()
    return redirect(
        "/", ok=f"Kill switch: paused, {r['aborted']} steps aborted, {r['cleanup']} cleanups now."
    )


@router.post("/onboarding/dismiss")
def onboarding_dismiss(request: Request):
    if not setup(request).complete:
        return redirect("/", err="Finish the Get started checklist first.")
    state(request).db.update_settings(onboarding_dismissed=True)
    return redirect("/")


# ---------------------------------------------------------------------- wizard
# Optional guided setup. Every step can be skipped; the Dashboard checklist tracks progress.
@router.get("/wizard", response_class=HTMLResponse)
def wizard(request: Request, step: int = 1, target: int | None = None):
    s = state(request)
    targets = s.db.list_targets()
    step = max(1, min(step, len(WIZARD_STEPS)))
    # Pre-fill from existing data: the chosen target, else the newest one.
    chosen = next((t for t in targets if t.id == target), targets[-1] if targets else None)
    return render(
        request,
        "wizard.html",
        step=step,
        steps=WIZARD_STEPS,
        targets=targets,
        target=chosen,
        agents=agent_states(request, [chosen]) if chosen and step == 3 else {},
        advertise_host=s.config.advertise_host,
        setup=setup(request),
    )


@router.post("/wizard/scope")
async def wizard_scope(request: Request):
    form = await request.form()
    err = save_scope(request, str(form.get("scope_cidrs", "")))
    if err:
        return redirect("/wizard", step=1, err=err)
    return redirect("/wizard", step=2)


@router.post("/wizard/target")
async def wizard_target(request: Request):
    form = await request.form()
    tid, err, token = add_target_from_form(request, form)
    if err:
        return redirect("/wizard", step=2, err=err)
    if token:
        return token_redirect(request, tid, token, "/wizard?step=4")
    return redirect("/wizard", step=3, ok="Target added. Run preflight next.")


@router.post("/wizard/settings")
async def wizard_settings(request: Request):
    form = await request.form()
    err = save_settings_from_form(request, form)
    if err:
        return redirect("/wizard", step=4, err=err)
    return redirect("/wizard", step=5)


@router.post("/wizard/finish")
def wizard_finish(request: Request):
    # Sets no flag: the Dashboard checklist shows whatever is still left. Spoor stays paused.
    if setup(request).blocker:
        return redirect("/", ok="Guided setup closed. The Get started card shows what's left.")
    return redirect("/", ok="You're set up. Spoor is paused: press Start or Run campaign now.")


# ---------------------------------------------------------------------- targets
def agent_states(request: Request, targets) -> dict[int, dict]:
    """For each agent-mode target: its agent (if any), whether it's stale, a waiting token."""
    s = state(request)
    now, settings = s.clock(), s.db.get_settings()
    out: dict[int, dict] = {}
    for t in targets:
        if not t.is_agent:
            continue
        agent = s.db.current_agent(t.id)
        out[t.id] = {
            "agent": agent,
            "stale": bool(
                agent
                and agent.is_stale(now, settings["agent_poll_max"], settings["agent_stale_polls"])
            ),
            "waiting": s.db.pending_enrollment(t.id, now) is not None,
        }
    return out


@router.get("/targets", response_class=HTMLResponse)
def targets_page(request: Request):
    targets = state(request).db.list_targets()
    return render(
        request,
        "targets.html",
        targets=targets,
        agents=agent_states(request, targets),
        spoor_checks=spoor_checks(state(request).spoor_side, bool(targets)),
        edit=None,
        setup=setup(request),
    )


@router.get("/targets/{target_id}/edit", response_class=HTMLResponse)
def target_edit_page(request: Request, target_id: int):
    s = state(request)
    t = s.db.get_target(target_id)
    if t is None:
        raise HTTPException(status_code=404)
    targets = s.db.list_targets()
    return render(
        request,
        "targets.html",
        targets=targets,
        agents=agent_states(request, targets),
        edit=t,
        setup=setup(request),
    )


@router.post("/targets")
async def target_add(request: Request):
    form = await request.form()
    tid, err, token = add_target_from_form(request, form)
    if err:
        return redirect("/targets", err=err)
    if token:
        return token_redirect(request, tid, token)
    return redirect("/targets", ok="Target added. Run preflight.")


@router.post("/targets/{target_id}")
async def target_update(request: Request, target_id: int):
    s = state(request)
    t = s.db.get_target(target_id)
    if t is None:
        raise HTTPException(status_code=404)
    form = await request.form()
    fields, err = target_fields(request, form, require_password=False, agent=t.is_agent)
    if err:
        return redirect(f"/targets/{target_id}/edit", err=err)
    s.db.update_target(target_id, **fields)
    if t.is_agent:
        return redirect("/targets", ok="Target updated. Reinstall the agent if the host changed.")
    return redirect("/targets", ok="Target updated. Re-run preflight.")


@router.post("/targets/{target_id}/delete")
def target_delete(request: Request, target_id: int):
    s = state(request)
    pending = s.db.query_one(
        "SELECT COUNT(*) AS n FROM steps WHERE target_id=? AND is_cleanup=1 AND status='pending'",
        (target_id,),
    )["n"]
    if pending:
        return redirect(
            "/targets",
            err=f"This target still has {pending} pending cleanup step(s). Let them finish "
            "(or use the kill switch) before deleting it.",
        )
    agent = s.db.current_agent(target_id)
    settings = s.db.get_settings()
    if agent and not agent.is_stale(
        s.clock(), settings["agent_poll_max"], settings["agent_stale_polls"]
    ):
        return redirect(
            "/targets",
            err="Uninstall the agent first, so it removes itself (task, files and account). "
            "You can delete the target once it has, or if the machine is gone for good.",
        )
    s.db.delete_target(target_id)
    if agent:
        return redirect(
            "/targets",
            ok=f"Target deleted. Its agent wasn't responding; if the machine comes back, the "
            f"agent removes itself after {settings['agent_expiry_days']} days without reaching "
            "Spoor (or run Uninstall-SpoorAgent.ps1 there).",
        )
    return redirect("/targets", ok="Target deleted.")


# ---------------------------------------------------------------------- agent install
def agent_context(request: Request, t) -> dict:
    from .agent_routes import spoor_url

    s = state(request)
    now = s.clock()
    settings = s.db.get_settings()
    pending = s.db.pending_enrollment(t.id, now)
    agent = s.db.current_agent(t.id)
    last = s.db.last_enrollment(t.id)
    # "Agent removed" stays on the page until a newer install command is created.
    removed = None if agent else s.db.last_agent(t.id, status="removed")
    if removed and last and last["created_at"] > removed.enrolled_at:
        removed = None
    return {
        "target": t,
        "agent": agent,
        "uninstalling": bool(agent and agent.status == "uninstalling"),
        "cleanups_left": s.db.open_cleanup_count(t.id) if agent else 0,
        "removed": removed,
        "stale": bool(
            agent and agent.is_stale(now, settings["agent_poll_max"], settings["agent_stale_polls"])
        ),
        "pending": pending,
        "refused": last["refused_reason"] if last and not agent else None,
        "install_cmd": None,  # set by the page route when it holds the fresh token
        "spoor_url": spoor_url(request),
        "now": now,
    }


@router.get("/targets/{target_id}/agent", response_class=HTMLResponse)
def agent_install_page(request: Request, target_id: int, next: str = ""):  # noqa: A002
    from .agent_routes import install_command, spoor_url

    s = state(request)
    t = s.db.get_target(target_id)
    if t is None or not t.is_agent:
        raise HTTPException(status_code=404)
    ctx = agent_context(request, t)
    token = request.cookies.get(f"spoor_enroll_{t.id}")
    if ctx["pending"] and token and s.db.peek_enrollment_token(token, s.clock()):
        ctx["install_cmd"] = install_command(spoor_url(request), token)
    return render(
        request,
        "agent_install.html",
        next=safe_next(next) if next else "",
        run_as_choices=RUN_AS_CHOICES,
        **ctx,
    )


@router.post("/targets/{target_id}/agent/token")
async def agent_new_token(request: Request, target_id: int):
    s = state(request)
    t = s.db.get_target(target_id)
    if t is None or not t.is_agent:
        raise HTTPException(status_code=404)
    form = await request.form()
    run_as = str(form.get("run_as", RUN_AS_SERVICE_ACCOUNT))
    if run_as not in RUN_AS_CHOICES:
        return redirect(f"/targets/{target_id}/agent", err="Choose what the agent runs as.")
    token = s.db.create_enrollment_token(target_id, run_as, s.clock())
    return token_redirect(request, target_id, token, str(form.get("next", "")))


def token_redirect(request: Request, target_id: int, token: str, next_path: str = ""):
    """Show a fresh token once: it travels in a short-lived HttpOnly cookie, never in a URL."""
    params = {"next": safe_next(next_path)} if next_path else {}
    response = redirect(f"/targets/{target_id}/agent", **params)
    response.set_cookie(
        f"spoor_enroll_{target_id}",
        token,
        max_age=3600,
        httponly=True,
        samesite="strict",
        path=f"/targets/{target_id}/agent",
    )
    return response


@router.post("/targets/{target_id}/agent/uninstall")
def agent_uninstall(request: Request, target_id: int):
    """Run the target's pending cleanup now, then have the agent remove itself."""
    from ..agent import service

    s = state(request)
    t = s.db.get_target(target_id)
    if t is None or not t.is_agent:
        raise HTTPException(status_code=404)
    agent = s.db.current_agent(target_id)
    if agent is None:
        return redirect(f"/targets/{target_id}/agent", err="There is no agent to uninstall.")
    if agent.status != "uninstalling":
        done = service.begin_uninstall(s.db, agent, s.clock())
        message = (
            f"Uninstalling. {done['cleanup']} cleanup step(s) run first"
            if done["cleanup"]
            else "Uninstalling"
        )
        return redirect(
            f"/targets/{target_id}/agent",
            ok=f"{message}; then the agent removes its task, files and account at its next "
            "check-in.",
        )
    return redirect(f"/targets/{target_id}/agent")


@router.get("/targets/{target_id}/agent/status", response_class=HTMLResponse)
def agent_status_partial(request: Request, target_id: int):
    s = state(request)
    t = s.db.get_target(target_id)
    if t is None or not t.is_agent:
        raise HTTPException(status_code=404)
    return render(request, "_agent_status.html", **agent_context(request, t))


@router.post("/targets/{target_id}/preflight", response_class=HTMLResponse)
def target_preflight(request: Request, target_id: int, network_only: bool = False):
    """Run preflight v2 for one target. ``network_only`` skips everything that needs a login."""
    s = state(request)
    t = s.db.get_target(target_id)
    if t is None:
        raise HTTPException(status_code=404)
    now = s.clock()
    if t.is_agent:
        # Nothing to probe from here: re-read the agent's last report (staleness is live).
        agent = s.db.current_agent(t.id)
        if agent is not None:
            save_agent_report(s.db, t.id, agent, now, s.spoor_side)
        return render(
            request,
            "_preflight.html",
            target=s.db.get_target(target_id),
            agents=agent_states(request, [t]),
        )
    settings = s.db.get_settings()
    report = run_preflight(
        host=t.host,
        creds=None if network_only else s.db.credentials(t),
        scope_cidrs=settings["scope_cidrs"],
        channels=settings["channels"],
        executors=s.scheduler.executors,
        now=now,
        spoor=s.spoor_side,
        targets_exist=True,
        resolver=s.resolver,
        sink_hit=s.db.preflight_hit,
        **getattr(s, "preflight_overrides", {}),
    )
    status = report.status
    if network_only and status == "unknown" and t.preflight_status in ("pass", "warn"):
        status = t.preflight_status  # a clean network test doesn't undo an earlier full pass
    s.db.set_preflight(target_id, status, report.to_dict(), now)
    if report.sink_reachable is not None:
        s.db.set_sink_reachable(target_id, report.sink_reachable)
    return render(request, "_preflight.html", target=s.db.get_target(target_id))


@router.get("/targets/{target_id}/fix-script.ps1", response_class=PlainTextResponse)
def target_fix_script(request: Request, target_id: int):
    s = state(request)
    t = s.db.get_target(target_id)
    if t is None:
        raise HTTPException(status_code=404)
    return PlainTextResponse(
        fix_script(t.preflight, s.config.advertise_host),
        headers={"Content-Disposition": f'attachment; filename="Enable-SpoorTarget-{t.id}.ps1"'},
    )


# ---------------------------------------------------------------------- settings
@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    return render(request, "settings.html")


@router.post("/settings")
async def settings_save(request: Request):
    form = await request.form()
    err = save_scope(request, str(form.get("scope_cidrs", "")))
    err = err or save_settings_from_form(request, form, include_schedule=True)
    if err:
        return redirect("/settings", err=err)
    return redirect("/settings", ok="Settings saved.")


# ---------------------------------------------------------------------- campaigns
@router.get("/campaigns", response_class=HTMLResponse)
def campaigns_page(request: Request):
    return render(
        request,
        "campaigns.html",
        campaigns=state(request).db.list_campaigns(),
        setup=setup(request),
    )


@router.get("/campaigns/{campaign_id}", response_class=HTMLResponse)
def campaign_detail(request: Request, campaign_id: int):
    s = state(request)
    c = s.db.get_campaign(campaign_id)
    if c is None:
        raise HTTPException(status_code=404)
    key = answerkey.build(s.db, campaign_id) if c["revealed_at"] else None
    return render(
        request,
        "campaign_detail.html",
        campaign=c,
        summary=answerkey.summary(s.db, campaign_id),
        key=key,
    )


@router.post("/campaigns/{campaign_id}/reveal")
def campaign_reveal(request: Request, campaign_id: int):
    s = state(request)
    if s.db.get_campaign(campaign_id) is None:
        raise HTTPException(status_code=404)
    answerkey.reveal(s.db, campaign_id, s.clock())
    return redirect(f"/campaigns/{campaign_id}")


# ---------------------------------------------------------------------- form helpers
def save_scope(request: Request, text: str) -> str | None:
    cidrs = [c.strip() for c in text.replace(",", "\n").splitlines() if c.strip()]
    if not cidrs:
        return "Enter at least one lab CIDR, e.g. 192.168.56.0/24."
    try:
        parse_allowlist(cidrs)
    except ScopeError as exc:
        return str(exc)
    state(request).db.update_settings(scope_cidrs=cidrs)
    return None


def target_fields(
    request: Request, form, require_password: bool, agent: bool = False
) -> tuple[dict, str | None]:
    """Validated target fields. Agent-mode targets have no credentials (the agent enrolls)."""
    host = str(form.get("host", "")).strip()
    username = "" if agent else str(form.get("username", "")).strip()
    password = "" if agent else str(form.get("password", ""))
    domain = "" if agent else str(form.get("domain", "")).strip()
    name = str(form.get("name", "")).strip() or host
    if not host:
        return {}, "Host is required."
    if not agent and not username:
        return {}, "Host and username are required."
    if not agent and require_password and not password:
        return {}, "Password is required."
    settings = state(request).db.get_settings()
    scope = check_host(host, settings["scope_cidrs"], state(request).resolver)
    if not scope.ok:
        return {}, f"Refused by scope guard: {scope.reason}"
    return {
        "name": name[:100],
        "host": host,
        "username": username,
        "domain": domain,
        "password": password or None,
    }, None


def add_target_from_form(request: Request, form) -> tuple[int | None, str | None, str | None]:
    """Create a target from the add form. Returns (target id, error, enrollment token).

    Agent-mode targets get a one-time enrollment token straight away (shown once, then only
    its hash is kept); agentless targets return None for the token.
    """
    mode = str(form.get("mode", DEFAULT_MODE))
    if mode not in MODES:
        return None, "Choose agent or agentless.", None
    agent = mode == AGENT
    fields, err = target_fields(request, form, require_password=True, agent=agent)
    if err:
        return None, err, None
    s = state(request)
    if agent:
        run_as = str(form.get("run_as", RUN_AS_SERVICE_ACCOUNT))
        if run_as not in RUN_AS_CHOICES:
            return None, "Choose what the agent runs as.", None
        tid = s.db.add_agent_target(name=fields["name"], host=fields["host"], now=s.clock())
        return tid, None, s.db.create_enrollment_token(tid, run_as, s.clock())
    tid = s.db.add_target(
        name=fields["name"],
        host=fields["host"],
        username=fields["username"],
        password=fields["password"],
        domain=fields["domain"],
        now=s.clock(),
    )
    return tid, None, None


def _int(form, key: str, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(float(str(form.get(key, default))))))
    except ValueError:
        return default


# Agent settings: (key, lowest, highest) accepted from the Settings form.
AGENT_LIMITS = (
    ("agent_poll_min", 5, 3600),
    ("agent_poll_max", 5, 3600),
    ("agent_stale_polls", 2, 100),
    ("agent_expiry_days", 1, 365),
)


def save_settings_from_form(request: Request, form, include_schedule: bool = False) -> str | None:
    tactics = [t for t in form.getlist("tactics") if t in PHASES]
    channels = [c for c in form.getlist("channels") if c in CHANNELS]
    if not tactics:
        return "Enable at least one tactic."
    if not channels:
        return "Enable at least one channel."
    profile = str(form.get("profile", "random"))
    if profile not in PROFILES:
        return "Unknown persona."
    try:
        noise = max(0.0, min(1.0, float(str(form.get("noise", 0.3)))))
    except ValueError:
        return "Noise must be a number between 0 and 1."
    values = {
        "tactics": tactics,
        "channels": channels,
        "profile": profile,
        "noise": noise,
        "difficulty": _int(form, "difficulty", 1, 3, 2),
        "linger_min": _int(form, "linger_min", 0, 1440, 10),
        "allow_system_changes": form.get("allow_system_changes") == "on",
    }
    if include_schedule:
        syslog_protocol = str(form.get("syslog_protocol", "udp"))
        syslog_when = str(form.get("syslog_when", "reveal"))
        values.update(
            frequency_min=_int(form, "frequency_min", 5, 10080, 60),
            active_start=_int(form, "active_start", 0, 23, 8),
            active_end=_int(form, "active_end", 0, 23, 22),
            syslog_enabled=form.get("syslog_enabled") == "on",
            syslog_host=str(form.get("syslog_host", "")).strip(),
            syslog_port=_int(form, "syslog_port", 1, 65535, 514),
            syslog_protocol=syslog_protocol if syslog_protocol in ("udp", "tcp") else "udp",
            syslog_when=syslog_when if syslog_when in ("reveal", "complete") else "reveal",
        )
        if values["syslog_enabled"] and not values["syslog_host"]:
            return "Syslog forwarding needs a destination host."
        current = state(request).db.get_settings()
        for key, lo, hi in AGENT_LIMITS:
            if key in form:  # a form without the Agents section leaves them alone
                values[key] = _int(form, key, lo, hi, current[key])
        poll_min = values.get("agent_poll_min", current["agent_poll_min"])
        if values.get("agent_poll_max", current["agent_poll_max"]) < poll_min:
            return "The agent poll maximum must be at least the minimum."
    state(request).db.update_settings(**values)
    return None
