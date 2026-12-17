"""Agent mode follows the same lifecycle rules as agentless (safety rules 5 and 6), plus uninstall.

Pause: only cleanup runs. Kill switch: attacks cancelled, cleanup now. Cleanup is never given
up on while the host is offline. "Uninstall agent" runs pending cleanup first, then tells the
agent to remove itself.
"""

from tests.agent_lab import enrolled_agent


def persistence_campaign(lab_app, tid, linger_min=30, seed=1):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(
        paused=False, allow_system_changes=True, tactics=["persistence"], noise=0,
        linger_min=linger_min,
    )  # fmt: skip
    cid = sched.create_campaign(seed=seed, target_id=tid)
    assert any(s["is_cleanup"] for s in db.campaign_steps(cid))
    return cid


def run_first_attack(lab_app, clock, agent, cid):
    """Advance to the first attack, let the agent run it; its cleanup is now pending."""
    db = lab_app.state.db
    first = next(s for s in db.campaign_steps(cid) if not s["is_cleanup"])
    clock.advance(first["offset_s"] + 1)
    agent.poll()
    assert db.get_step(first["id"])["status"] == "done"
    return first


def statuses(db, cid, cleanup):
    return {s["status"] for s in db.campaign_steps(cid) if bool(s["is_cleanup"]) == cleanup}


# ---------------------------------------------------------------------- uninstall
def test_uninstall_runs_pending_cleanup_first_then_removes_the_agent(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=120)
    first = run_first_attack(lab_app, clock, agent, cid)

    r = admin.post(f"/targets/{tid}/agent/uninstall", follow_redirects=False)
    assert r.status_code == 303 and "cleanup" in admin.get(r.headers["location"]).text
    assert db.current_agent(tid).status == "uninstalling"
    assert statuses(db, cid, cleanup=False) <= {"done", "aborted"}  # nothing else will run
    assert "Uninstalling" in admin.get(f"/targets/{tid}/agent/status").text

    agent.poll_until_idle()  # the cleanup for the attack that ran goes first...
    cleanup = next(
        s for s in db.campaign_steps(cid) if s["is_cleanup"] and s["grp"] == first["grp"]
    )
    assert db.get_step(cleanup["id"])["status"] == "done"
    assert agent.uninstalled  # ...then the agent is told to remove itself
    assert db.current_agent(tid) is None
    assert db.last_agent(tid).status == "removed"

    # If that answer was lost, the next request gets the same instruction again.
    status, data, _ = agent.signed("/agent/v1/poll", {})
    assert status == 410 and data == {"control": "uninstall"}

    page = admin.get(f"/targets/{tid}/agent").text
    assert "Agent removed" in page
    assert "Install agent" in admin.get("/targets").text
    assert lab_app.state.scheduler.eligible_targets(db.get_settings()) == []


def test_uninstall_while_paused_still_runs_cleanup(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=120)
    run_first_attack(lab_app, clock, agent, cid)
    db.update_settings(paused=True)
    admin.post(f"/targets/{tid}/agent/uninstall")
    agent.poll_until_idle()
    assert agent.uninstalled
    assert "pending" not in statuses(db, cid, cleanup=True)


def test_uninstall_waits_for_a_cleanup_still_out_on_the_agent(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=120)
    run_first_attack(lab_app, clock, agent, cid)
    admin.post(f"/targets/{tid}/agent/uninstall")
    status, data, _ = agent.signed("/agent/v1/poll", {})  # takes the cleanup, no result yet
    task = data["tasks"][0]
    assert task["phase"] == "cleanup"
    status, data, _ = agent.signed("/agent/v1/poll", {})
    assert data == {"tasks": [], "more": False}  # not yet: the cleanup hasn't reported
    agent.signed("/agent/v1/result", {"step_id": task["step_id"], "outcome": "ran", "exit_code": 0})
    status, data, _ = agent.signed("/agent/v1/poll", {})
    assert data["control"] == "uninstall"


def test_uninstall_of_an_agent_outside_scope_records_the_skipped_cleanup(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=120)
    run_first_attack(lab_app, clock, agent, cid)
    agent.checkin(ip="192.168.56.200")  # moved: Spoor won't run commands there any more
    admin.post(f"/targets/{tid}/agent/uninstall")
    assert agent.poll() == "stop" and agent.uninstalled  # removing Spoor's own agent is fine
    failed = [s for s in db.campaign_steps(cid) if s["is_cleanup"] and s["status"] == "failed"]
    assert failed and "192.168.56.200" in failed[0]["error"]
    assert "the agent was uninstalled" in failed[0]["error"]


def test_uninstall_button_only_for_a_working_agent(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    assert "/agent/uninstall" in admin.get(f"/targets/{tid}/agent").text
    admin.post(f"/targets/{tid}/agent/uninstall")
    assert "/agent/uninstall" not in admin.get(f"/targets/{tid}/agent").text
    agent.poll_until_idle()
    r = admin.post(f"/targets/{tid}/agent/uninstall", follow_redirects=False)
    assert "no agent" in admin.get(r.headers["location"]).text


def test_reinstalling_after_removal_works(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    admin.post(f"/targets/{tid}/agent/uninstall")
    agent.poll_until_idle()
    clock.advance(5)
    admin.post(f"/targets/{tid}/agent/token", data={"run_as": "SYSTEM"})
    page = admin.get(f"/targets/{tid}/agent").text
    assert "Agent removed" not in page and "Waiting for check-in" in page
    assert db.current_agent(tid) is None


# ---------------------------------------------------------------------- offline + lost steps
def test_cleanup_waits_for_an_offline_agent_however_long_it_takes(admin, lab_app, clock):
    db = lab_app.state.db
    sched = lab_app.state.scheduler
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=1)
    run_first_attack(lab_app, clock, agent, cid)
    clock.advance(6 * 3600)  # the VM is off for six hours
    sched.housekeeping(clock())
    assert "pending" in statuses(db, cid, cleanup=True)  # never given up on (rule 6)
    assert "pending" not in statuses(db, cid, cleanup=False)  # overdue attacks were skipped
    agent.poll_until_idle()  # back online
    assert statuses(db, cid, cleanup=True) <= {"done"}


def test_a_lost_cleanup_is_handed_out_again(admin, lab_app, clock):
    db = lab_app.state.db
    sched = lab_app.state.scheduler
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=1)
    run_first_attack(lab_app, clock, agent, cid)
    clock.advance(3600)
    _, data, _ = agent.signed("/agent/v1/poll", {})
    lost = data["tasks"][0]
    assert lost["phase"] == "cleanup"  # taken, but the result never arrives (agent rebooted)
    clock.advance(11 * 60)
    sched.housekeeping(clock())
    assert db.get_step(lost["step_id"])["status"] == "pending"
    agent.poll_until_idle()
    assert db.get_step(lost["step_id"])["status"] == "done"
    assert db.get_step(lost["step_id"])["attempts"] == 2


def test_kill_switch_while_offline_cleans_up_when_the_agent_returns(admin, lab_app, clock):
    db = lab_app.state.db
    sched = lab_app.state.scheduler
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = persistence_campaign(lab_app, tid, linger_min=120)
    run_first_attack(lab_app, clock, agent, cid)
    sched.kill_switch()  # paused now, and the agent happens to be offline
    clock.advance(2 * 3600)
    sched.housekeeping(clock())
    assert db.get_settings()["paused"]
    agent.poll_until_idle()
    assert statuses(db, cid, cleanup=False) <= {"done", "aborted"}
    assert "pending" not in statuses(db, cid, cleanup=True)
