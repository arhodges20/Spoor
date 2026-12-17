"""Agent check-in (posture, latency, clock skew, address changes) and protocol error paths."""

import json
import secrets

from fastapi.testclient import TestClient

from spoor.agent import protocol
from tests.agent_lab import TARGET_IP, enrolled_agent


def checks_by_id(db, tid) -> dict:
    return {c["id"]: c for c in db.get_target(tid).preflight}


# ---------------------------------------------------------------------- check-in
def test_enrollment_alone_waits_for_posture(admin, lab_app, clock):
    tid, _ = enrolled_agent(lab_app, admin, clock)
    checks = checks_by_id(lab_app.state.db, tid)
    assert checks["posture"]["detail"] == "reported at the first check-in"
    assert "clock" not in checks


def test_checkin_records_posture_latency_and_skew(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    clock.advance(60)  # (a timestamp from before Spoor started would be refused)
    status, data = agent.checkin(ts=int(clock()) - 40)  # the target's clock is 40 s behind
    assert status == 200 and data["ok"]
    assert data["config"] == {"poll_min": 10, "poll_max": 20, "expiry_days": 7}
    assert data["checkin_s"] >= 60

    a = db.current_agent(tid)
    assert a.latency_ms == 12 and a.skew_s == 40 and a.checkin_at == clock()
    assert a.posture["sysmon"] == "Sysmon64"
    checks = checks_by_id(db, tid)
    assert checks["clock"]["status"] == "pass" and checks["clock"]["detail"] == "-40s vs Spoor"
    assert checks["scriptblock"]["status"] == "pass"
    assert checks["sysmon"]["status"] == "pass"
    assert checks["defender"]["status"] == "info"
    assert "round trip 12 ms" in checks["agent_reach"]["detail"]
    assert db.get_target(tid).preflight_status == "pass"


def test_poor_posture_and_skew_are_warnings_with_fixes(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    clock.advance(400)
    posture = {"scriptblock": 0, "cmdline": 0, "audit_process": "No Auditing", "sysmon": ""}
    agent.checkin(ts=int(clock()) - 200, posture=posture, elevated=False)
    checks = checks_by_id(db, tid)
    for cid in ("clock", "scriptblock", "cmdline", "sysmon", "agent_elevated"):
        assert checks[cid]["status"] == "warn" and checks[cid]["fix"], cid
    assert db.get_target(tid).preflight_status == "warn"


def test_posture_is_sanitised(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin(posture={"sysmon": "S" * 5000, "evil": "x" * 100, "scriptblock": True})
    posture = db.current_agent(tid).posture
    assert "evil" not in posture and len(posture["sysmon"]) == 100
    assert posture["scriptblock"] == "True"  # a bool is not the int 1 the check wants
    agent.checkin(posture="not a dict", latency_ms=-5, sink_probe=None)
    a = db.current_agent(tid)
    assert a.posture == {} and a.latency_ms is None


def test_checkin_keeps_the_agent_fresh_for_campaigns(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(paused=False)
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    settings = db.get_settings()
    assert [t.id for t in sched.eligible_targets(settings)] == [tid]
    clock.advance(20 * 3 + 1)  # three slowest polls missed
    assert sched.eligible_targets(settings) == []
    assert checks_by_id(db, tid)["agent_reach"]["status"] == "pass"  # rows are a snapshot...
    agent.checkin()
    assert [t.id for t in sched.eligible_targets(settings)] == [tid]
    clock.advance(61)
    agent.poll()  # ...but any poll counts as contact
    assert [t.id for t in sched.eligible_targets(settings)] == [tid]


# ---------------------------------------------------------------------- address changes (rule 2)
def campaign_due(lab_app, clock, tid):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    db.update_settings(paused=False, allow_system_changes=True, noise=0, linger_min=1)
    cid = sched.create_campaign(seed=3, target_id=tid)
    clock.advance(3 * 3600)
    return cid


def test_steps_are_held_while_the_agent_reports_another_address(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = campaign_due(lab_app, clock, tid)

    agent.checkin(ip="192.168.56.99")  # in scope, but not this target's address (DHCP moved it)
    checks = checks_by_id(db, tid)
    assert (
        checks["agent_ip"]["status"] == "fail" and "192.168.56.99" in checks["agent_ip"]["detail"]
    )
    assert db.get_target(tid).preflight_status == "fail"
    assert sched.eligible_targets(db.get_settings()) == []
    status, data, _ = agent.signed("/agent/v1/poll", {})
    assert status == 200 and data["tasks"] == [] and "192.168.56.99" in data["held"]
    assert all(s["status"] == "pending" for s in db.campaign_steps(cid))  # held, not failed

    agent.checkin(ip=TARGET_IP)  # back where the user approved it
    assert "agent_ip" not in checks_by_id(db, tid)
    agent.poll_until_idle()
    assert agent.ran


def test_an_out_of_scope_address_holds_steps_too(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    campaign_due(lab_app, clock, tid)
    agent.checkin(ip="8.8.8.8")
    assert "scope guard" in checks_by_id(db, tid)["agent_ip"]["detail"]
    agent.poll_until_idle()
    assert agent.ran == []


def test_narrowing_the_scope_holds_steps_before_the_next_checkin(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = campaign_due(lab_app, clock, tid)
    db.update_settings(scope_cidrs=["10.0.0.0/8"])
    status, data, _ = agent.signed("/agent/v1/poll", {})
    assert data["tasks"] == [] and data["held"]
    assert all(s["status"] == "pending" for s in db.campaign_steps(cid))


# ---------------------------------------------------------------------- error paths
def raw_signed(agent, path: str, body: bytes):
    nonce, ts = secrets.token_hex(16), str(int(agent.clock()))
    mac = protocol.request_mac(agent.secret, ts, nonce, "POST", path, body)
    headers = {
        protocol.H_AGENT: agent.agent_id,
        protocol.H_TIMESTAMP: ts,
        protocol.H_NONCE: nonce,
        protocol.H_SIG: mac,
    }
    return agent.client.post(path, content=body, headers=headers)


def test_malformed_bodies_are_rejected_after_authentication(admin, lab_app, clock):
    _, agent = enrolled_agent(lab_app, admin, clock)
    assert raw_signed(agent, "/agent/v1/poll", b"{not json").status_code == 400
    assert raw_signed(agent, "/agent/v1/poll", b"[1, 2]").status_code == 400
    assert raw_signed(agent, "/agent/v1/checkin", b'"text"').status_code == 400


def test_streamed_oversized_body_is_cut_off(admin, lab_app, clock):
    _, agent = enrolled_agent(lab_app, admin, clock)

    def chunks():  # no Content-Length: the server has to count as it reads
        for _ in range(100):
            yield b"x" * 1024

    r = agent.client.post("/agent/v1/poll", content=chunks())
    assert r.status_code == 413
    r = agent.client.post("/agent/v1/poll", content=b"{}", headers={"content-length": "999999"})
    assert r.status_code == 413


def test_repeated_bad_signatures_are_throttled(admin, lab_app, clock):
    _, agent = enrolled_agent(lab_app, admin, clock)
    codes = [agent.signed("/agent/v1/poll", {}, key=b"wrong", verify=False)[0] for _ in range(35)]
    assert codes[:30] == [401] * 30 and set(codes[30:]) == {429}
    other = TestClient(lab_app, client=("192.168.56.12", 5000))  # a different source is not
    assert other.post("/agent/v1/poll", content=b"{}").status_code == 401


def test_results_only_for_this_agents_steps(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    cid = campaign_due(lab_app, clock, tid)
    # Another target's agent can't report on this target's steps.
    other_tid = db.add_agent_target(name="win11-2", host="192.168.56.12", now=clock())
    other_cmd = db.create_enrollment_token(other_tid, "SYSTEM", clock())
    from tests.fake_agent import FakeAgent

    other = FakeAgent(lab_app, ip="192.168.56.12", clock=clock)
    other.token = other_cmd
    assert other.enroll()[0] == 200
    step = db.campaign_steps(cid)[0]
    status, data, _ = other.signed("/agent/v1/result", {"step_id": step["id"], "outcome": "ran"})
    assert status == 404 and data["error"] == "unknown step"

    # A step that wasn't handed out yet can't be completed by a forged early result.
    status, data, _ = agent.signed("/agent/v1/result", {"step_id": step["id"], "outcome": "ran"})
    assert data == {"ack": True, "duplicate": True}
    assert db.get_step(step["id"])["status"] == "pending"


def test_unknown_outcome_counts_as_a_failure(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    campaign_due(lab_app, clock, tid)
    status, data, _ = agent.signed("/agent/v1/poll", {})
    task = data["tasks"][0]
    agent.signed("/agent/v1/result", {"step_id": task["step_id"], "outcome": "pwned"})
    assert db.get_step(task["step_id"])["status"] == "failed"


def test_removed_and_replaced_agents_are_turned_away_everywhere(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent_id = db.current_agent(tid).id
    for status_value, control in (("removed", "uninstall"), ("replaced", "stop")):
        db.set_agent_status(agent_id, status_value)
        for path in ("/agent/v1/poll", "/agent/v1/checkin", "/agent/v1/result"):
            status, data, _ = agent.signed(path, {})
            assert status == 410 and data == {"control": control}, (status_value, path)


def test_deleting_the_target_revokes_the_agent(admin, lab_app, clock):
    tid, agent = enrolled_agent(lab_app, admin, clock)
    r = admin.post(f"/targets/{tid}/delete", follow_redirects=False)
    assert lab_app.state.db.get_target(tid) is not None  # refused: uninstall it first
    assert "Uninstall" in admin.get(r.headers["location"]).text
    clock.advance(3 * 20 + 1)  # the machine is gone: the agent went stale
    admin.post(f"/targets/{tid}/delete")
    assert lab_app.state.db.get_target(tid) is None
    status, _, r = agent.signed("/agent/v1/poll", {}, verify=False)
    assert status == 401 and json.loads(r.text)["detail"] == "unknown agent"
