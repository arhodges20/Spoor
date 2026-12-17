"""Agent mode, thin vertical slice: install -> enroll -> poll -> run -> result -> answer key.

Everything goes through the real HTTP endpoints, the real install script and the allowlist
embedded in the shipped agent.ps1, with FakeAgent standing in for PowerShell.
"""

import base64
import re
from pathlib import Path

import pytest

from spoor import answerkey
from spoor.agent import service
from spoor.agent.launch import agent_command_line
from spoor.agent.service import MISMATCH, NAT, PUBLIC, VERIFIED, classify_source
from spoor.generator import CampaignSettings, generate
from spoor.library import get_library
from spoor.modes import AGENT, AGENT_CHANNEL
from spoor.web.agent_routes import ps_file
from tests.agent_lab import DOCKER_GW, TARGET_IP, add_agent_target, enrolled_agent
from tests.fake_agent import FakeAgent


# ---------------------------------------------------------------------- install + UI
def test_targets_page_shows_agent_checks_and_never_runs_winrm_preflight(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    page = admin.get("/targets").text
    assert "Agent reaches Spoor" in page
    assert "network_only" not in page  # agent targets: "Re-check" re-reads the agent's report
    r = admin.post(f"/targets/{tid}/preflight", headers={"HX-Request": "true"})
    assert r.status_code == 200 and "Agent status" in r.text
    assert lab_app.state.fake.calls == []  # no WinRM/WMI attempt against an agent target


def test_add_agent_target_shows_a_one_time_install_command(admin, lab_app):
    tid, cmd = add_agent_target(admin)
    t = lab_app.state.db.get_target(tid)
    assert t.mode == AGENT and t.username == ""
    assert cmd.startswith("Set-ExecutionPolicy -Scope Process Bypass -Force; Invoke-WebRequest")
    assert "/agent/install.ps1?t=" in cmd and "| iex" not in cmd  # saved to a file, not piped
    token = re.search(r"\?t=([A-Za-z0-9_-]+)", cmd).group(1)
    # The token is never stored, only its hash, and never travels in a redirect URL.
    assert token not in str(lab_app.state.db.query("SELECT * FROM enrollment_tokens"))
    page = admin.get(f"/targets/{tid}/agent").text
    assert "Waiting for check-in" in page and "Uninstall-SpoorAgent.ps1" in page
    assert 'data-copy-feedback="install-copy-feedback"' in page
    assert 'id="install-copy-feedback"' in page
    assert "waiting for check-in" in admin.get("/targets").text
    # Without the one-time cookie the command can't be shown again; you make a new one.
    admin.cookies.delete(f"spoor_enroll_{tid}", path=f"/targets/{tid}/agent")
    assert "only shown once" in admin.get(f"/targets/{tid}/agent").text


def test_install_script_is_token_gated_and_ships_the_packaged_agent(admin, lab_app, clock):
    _, cmd = add_agent_target(admin, run_as="SYSTEM")
    agent = FakeAgent(lab_app, ip=TARGET_IP, clock=clock)
    script = agent.install(cmd)
    assert "__" not in re.sub(r"\$[A-Za-z]+B64\s+= '[^']*'", "", script)  # every marker filled
    assert agent.run_as == "SYSTEM"
    assert agent.spoor_url == "http://192.168.56.2:8000"
    assert agent.agent_ps1.encode() == ps_file("agent.ps1")
    uninstall = re.search(r"^\$UninstB64\s+= '([^']*)'", script, re.M).group(1)
    assert base64.b64decode(uninstall) == ps_file("Uninstall-SpoorAgent.ps1")
    assert len(agent.allowlist) == len(get_library())
    assert "$taskAction = New-ScheduledTaskAction" in script
    assert "-Action $taskAction" in script
    assert "Enrollment succeeded, but installation did not complete." in script
    description = re.search(r"-AccountNeverExpires -Description '([^']+)'", script).group(1)
    assert len(description) <= 48
    bad = agent.client.get("/agent/install.ps1?t=not-a-real-token-at-all")
    assert bad.status_code == 404 and bad.text.startswith("throw ")


def test_agentless_setup_account_description_fits_windows_limit():
    script = (Path(__file__).resolve().parents[1] / "scripts/Enable-SpoorTarget.ps1").read_text()
    description = re.search(r"New-LocalUser.*?-Description '([^']+)'", script, re.S).group(1)
    assert len(description) <= 48


# ---------------------------------------------------------------------- enrollment
def test_enroll_from_the_target_itself(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    db = lab_app.state.db
    record = db.current_agent(tid)
    assert record.source_verified == 1 and record.ip == TARGET_IP
    assert db.agent_secret(record) == agent.secret  # what the agent got is what Spoor keeps
    t = db.get_target(tid)
    assert t.preflight_status == "unknown"
    assert lab_app.state.scheduler.eligible_targets(db.get_settings()) == []
    status_page = admin.get(f"/targets/{tid}/agent/status").text
    assert "Agent enrolled" in status_page and "Agent connected" not in status_page
    assert 'hx-trigger="every 3s"' in status_page
    # Single use.
    status, data = agent.enroll()
    assert status == 403 and "already used" in data["error"]


def test_enroll_through_docker_nat_is_accepted_and_flagged(admin, lab_app, clock):
    tid, _ = enrolled_agent(lab_app, admin, clock, source_ip=DOCKER_GW)
    record = lab_app.state.db.current_agent(tid)
    assert record.source_verified == 0 and record.source_ip == DOCKER_GW
    assert "not verifiable (NAT" in str(lab_app.state.db.get_target(tid).preflight)
    assert "Source IP not verifiable (NAT" in admin.get(f"/targets/{tid}/agent").text


def test_enroll_refused_when_another_lab_host_presents_the_token(admin, lab_app, clock):
    tid, cmd = add_agent_target(admin)
    thief = FakeAgent(lab_app, ip=TARGET_IP, source_ip="192.168.56.99", clock=clock)
    thief.install(cmd)
    status, data = thief.enroll()
    assert status == 403 and "different lab address" in data["error"]
    assert lab_app.state.db.current_agent(tid) is None
    # The token is burned: even the real target can't use it now.
    real = FakeAgent(lab_app, ip=TARGET_IP, clock=clock)
    real.token = thief.token
    assert real.enroll()[0] == 403
    assert "Enrollment refused" in admin.get(f"/targets/{tid}/agent/status").text


@pytest.mark.parametrize(
    ("reported", "source", "reason"),
    [
        (TARGET_IP, "8.8.8.8", "public address"),
        ("192.168.56.12", "192.168.56.12", "not the target's address"),
        ("10.9.9.9", "10.9.9.9", "scope guard"),
        ("not-an-ip", TARGET_IP, "scope guard"),
    ],
)
def test_enroll_refusals(admin, lab_app, clock, reported, source, reason):
    tid, cmd = add_agent_target(admin)
    agent = FakeAgent(lab_app, ip=reported, source_ip=source, clock=clock)
    agent.install(cmd)
    status, data = agent.enroll()
    assert status == 403 and reason in data["error"], data
    assert lab_app.state.db.current_agent(tid) is None


@pytest.mark.parametrize(
    ("source", "reported", "verdict"),
    [
        ("192.168.56.11", "192.168.56.11", VERIFIED),
        ("::ffff:192.168.56.11", "192.168.56.11", VERIFIED),
        (DOCKER_GW, "192.168.56.11", NAT),
        ("127.0.0.1", "192.168.56.11", NAT),  # Docker's userland proxy
        ("192.168.56.99", "192.168.56.11", MISMATCH),
        ("10.0.0.5", "192.168.56.11", MISMATCH),
        ("8.8.8.8", "192.168.56.11", PUBLIC),
        ("garbage", "192.168.56.11", MISMATCH),
    ],
)
def test_classify_source(source, reported, verdict):
    assert classify_source(source, reported, frozenset({DOCKER_GW})) == verdict


# ---------------------------------------------------------------------- the campaign
def run_campaign_through_agent(lab_app, agent, clock, cid, limit=3000):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    for _ in range(limit):
        sched.tick(wait=True)  # the scheduler must leave agent steps alone
        agent.poll_until_idle()
        sched.housekeeping(clock())
        if db.get_campaign(cid)["status"] != "running":
            return
        clock.advance(15)
    raise AssertionError("campaign never finished")


def test_campaign_runs_end_to_end_through_the_agent(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(paused=False, allow_system_changes=True, linger_min=1)
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = sched.create_campaign(seed=1234, target_id=tid)
    steps = db.campaign_steps(cid)
    assert steps and all(s["channel"] == AGENT_CHANNEL for s in steps)
    assert any(s["is_cleanup"] for s in steps)

    run_campaign_through_agent(lab_app, agent, clock, cid)

    assert lab_app.state.fake.calls == []  # nothing was pushed over WinRM/WMI
    assert not agent.refused
    assert db.get_campaign(cid)["status"] == "completed"
    key = answerkey.build(db, cid, require_revealed=False)
    assert key["campaign"]["mode"] == AGENT
    for row, step in zip(key["timeline"], db.campaign_steps(cid), strict=True):
        assert row["status"] == "done", row
        assert row["mode"] == AGENT
        assert row["channel"] == AGENT_CHANNEL
        assert row["command_as_run"] == agent_command_line(step["shell"], step["command"])
        assert row["account"] == "WIN11-1\\spoor-agent"
        assert row["source"] == TARGET_IP
    assert len(agent.ran) == len(steps)
    # Cleanup ran after its attack, as in agentless mode.
    order = [t["step_id"] for t in agent.ran]
    for s in db.campaign_steps(cid):
        if s["is_cleanup"]:
            attack = next(
                a for a in db.campaign_steps(cid) if a["grp"] == s["grp"] and not a["is_cleanup"]
            )
            assert order.index(s["id"]) > order.index(attack["id"])


def test_paused_agent_gets_cleanup_only(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(
        paused=False, allow_system_changes=True, tactics=["persistence"], noise=0, linger_min=1
    )
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = sched.create_campaign(seed=1, target_id=tid)
    db.update_settings(paused=True)
    clock.advance(3 * 3600)  # everything is due
    agent.poll_until_idle()
    ran = {t["step_id"] for t in agent.ran}
    steps = db.campaign_steps(cid)
    assert ran and all(s["is_cleanup"] for s in steps if s["id"] in ran)
    assert all(s["status"] == "pending" for s in steps if not s["is_cleanup"])


def test_kill_switch_aborts_attacks_and_runs_cleanup_through_the_agent(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(
        paused=False, allow_system_changes=True, tactics=["persistence"], noise=0, linger_min=30
    )
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = sched.create_campaign(seed=1, target_id=tid)
    first = db.campaign_steps(cid)[0]
    clock.advance(first["offset_s"] + 1)
    agent.poll()  # the first attack runs
    sched.kill_switch()
    agent.poll_until_idle()
    steps = db.campaign_steps(cid)
    assert all(s["status"] in ("done", "aborted") for s in steps if not s["is_cleanup"])
    done_attacks = {s["grp"] for s in steps if not s["is_cleanup"] and s["status"] == "done"}
    for s in steps:
        if s["is_cleanup"] and s["grp"] in done_attacks:
            assert s["status"] == "done"  # its cleanup ran right away, not after the linger


# ---------------------------------------------------------------------- safety rule 1
def test_server_refuses_to_ship_a_tampered_command(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(paused=False, noise=0)
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = sched.create_campaign(seed=7, target_id=tid)
    first = db.campaign_steps(cid)[0]
    db.execute("UPDATE steps SET command = command || ' & calc.exe' WHERE id=?", (first["id"],))
    clock.advance(first["offset_s"] + 1)
    agent.poll()
    assert first["id"] not in {t["step_id"] for t in agent.ran}
    step = db.get_step(first["id"])
    assert step["status"] == "refused" and "refused by server" in step["error"]


def test_agent_refuses_a_tampered_command_even_if_the_server_sends_it(
    admin, lab_app, clock, monkeypatch
):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(paused=False, noise=0)
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = sched.create_campaign(seed=7, target_id=tid)
    first = db.campaign_steps(cid)[0]
    db.execute("UPDATE steps SET command = command || ' & calc.exe' WHERE id=?", (first["id"],))
    # Simulate a compromised or buggy server: its own template check waves everything through.
    monkeypatch.setattr(service, "check_command", lambda *a, **k: None)
    clock.advance(first["offset_s"] + 1)
    agent.poll()
    assert [t["step_id"] for t in agent.refused] == [first["id"]]
    assert first["id"] not in {t["step_id"] for t in agent.ran}
    step = db.get_step(first["id"])
    assert step["status"] == "refused" and "refused by agent" in step["error"]


def test_generator_gives_the_same_plan_in_both_modes():
    lib = get_library()
    settings = CampaignSettings(allow_system_changes=True)
    agentless = generate(lib, settings, [{"id": 1, "mode": "agentless"}], seed=99)
    agent = generate(lib, settings, [{"id": 1, "mode": "agent"}], seed=99)
    strip = lambda p: [(s.technique_id, s.command, s.offset_s, s.is_cleanup) for s in p.steps]  # noqa: E731
    assert strip(agentless) == strip(agent)
    assert {s.channel for s in agent.steps} == {AGENT_CHANNEL}
    assert AGENT_CHANNEL not in {s.channel for s in agentless.steps}


def test_manual_campaign_started_while_paused_reaches_the_agent(admin, lab_app, clock):
    """Same pause rule as pushed steps: "Run campaign now" works while paused."""
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(allow_system_changes=True, tactics=["persistence"], noise=0, linger_min=1)
    assert db.get_settings()["paused"]
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = sched.create_campaign(seed=1, target_id=tid)
    clock.advance(3 * 3600)
    agent.poll_until_idle()
    steps = db.campaign_steps(cid)
    assert any(not s["is_cleanup"] and s["status"] == "done" for s in steps)


def test_incomplete_install_never_reports_connected(admin, lab_app, clock):
    tid, _ = enrolled_agent(lab_app, admin, clock)
    db = lab_app.state.db
    scheduler = lab_app.state.scheduler
    # Simulate an enrollment-only pass saved by an older server.
    db.set_preflight(tid, "pass", [], clock())
    assert scheduler.eligible_targets(db.get_settings()) == []
    admin.post(f"/targets/{tid}/preflight")
    assert db.get_target(tid).preflight_status == "unknown"
    for path in ("/targets", f"/wizard?step=3&target={tid}", f"/targets/{tid}/agent"):
        page = admin.get(path).text
        assert "Installation is unconfirmed" in page
        assert "Agent connected" not in page and "The agent is healthy" not in page
    clock.advance(256)
    status = admin.get(f"/targets/{tid}/agent/status").text
    assert "Agent is stale" in status and "No first check-in" in status
    assert "Agent connected" not in status


def test_first_report_then_stale_cached_preflight(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    status = f"/targets/{tid}/agent/status"
    connected = admin.get(status).text
    assert "Agent connected" in connected and 'hx-trigger="every 15s"' in connected
    clock.advance(256)
    assert "Agent is stale" in admin.get(status).text
    page = admin.get("/targets").text
    assert "Cached preflight" in page and "Agent is stale" in page
    assert "The agent is healthy" not in page and "last check-in 0 s ago" not in page
    result = admin.post(f"/targets/{tid}/preflight", headers={"HX-Request": "true"}).text
    assert "256 s" in result and "Agent is stale" in result
    assert lab_app.state.fake.calls == []


def test_stale_warning_is_marked_as_cached(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin(elevated=False)
    assert lab_app.state.db.get_target(tid).preflight_status == "warn"
    clock.advance(256)
    page = admin.get("/targets").text
    assert "Agent is stale" in page and "<details><summary>View cached diagnostics" in page


def test_dashboard_requires_first_report_and_recent_contact(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    lab_app.state.db.set_preflight(tid, "pass", [], clock())

    def assert_ready(expected):
        context = admin.get("/partials/status").context
        assert context["stats"]["targets_ok"] == int(expected)
        step = next(s for s in context["setup"].steps if s.key == "preflight")
        assert step.done is expected

    assert_ready(False)
    agent.checkin()
    assert_ready(True)
    clock.advance(256)
    assert_ready(False)
