import threading

import pytest

from spoor.executors.base import BLOCKED, DONE, UNREACHABLE, FakeExecutor, Result
from spoor.library import load_library
from spoor.scheduler import Scheduler, in_active_hours

LIB = load_library()


def make_scheduler(db, config, clock, executor=None, hour=12, resolver=None, **kw):
    fake = executor or FakeExecutor()
    sched = Scheduler(
        db,
        LIB,
        config,
        {"winrm": fake, "wmi": fake},
        clock=clock,
        local_hour=lambda ts: hour,
        resolver=resolver,
        **kw,
    )
    return sched, fake


def statuses(db, cid):
    return [s["status"] for s in db.campaign_steps(cid)]


def run_until_idle(sched, clock, step=30, limit=2000):
    for _ in range(limit):
        sched.tick(wait=True)
        if not sched.db.query_one(
            "SELECT 1 AS x FROM steps WHERE status IN ('pending','dispatched')"
        ):
            return
        clock.advance(step)
    raise AssertionError("steps never finished")


def test_due_steps_dispatched_in_order(db, config, clock, lab):
    db.update_settings(paused=False, allow_system_changes=True, linger_min=1)
    sched, fake = make_scheduler(db, config, clock)
    cid = sched.create_campaign(seed=42)
    steps = db.campaign_steps(cid)
    sched.tick(wait=True)  # nothing due at t=0 (first step starts 5-30 s in)
    assert not fake.calls
    run_until_idle(sched, clock)
    assert all(s == DONE for s in statuses(db, cid))
    assert [c["command"] for c in fake.calls] == [s["command"] for s in steps]
    done = db.campaign_steps(cid)
    assert all(s["account"] == ".\\spoor-svc" and s["source_ip"] == "192.168.56.2" for s in done)
    assert db.get_campaign(cid)["status"] == "completed"


def test_one_step_at_a_time_per_target(db, config, clock, lab):
    db.update_settings(paused=False, noise=1.0)
    gate = threading.Event()

    def blocker(target, shell, command):
        gate.wait(5)
        return Result(DONE, exit_code=0)

    sched, fake = make_scheduler(db, config, clock, FakeExecutor(responder=blocker))
    cid = sched.create_campaign(seed=7)
    clock.advance(10_000)  # make everything due at once
    # make the steps not stale for this test
    db.execute("UPDATE steps SET due_at=? WHERE campaign_id=?", (clock() - 1, cid))
    futures = sched.dispatch(clock())
    assert len(futures) == 1
    assert len(sched.dispatch(clock())) == 0  # target busy -> nothing else goes
    gate.set()
    for f in futures:
        f.result()
    assert len(sched.dispatch(clock())) == 1


def test_max_concurrency_across_targets(db, config, clock, lab):
    gate = threading.Event()
    sched, _ = make_scheduler(
        db, config, clock, FakeExecutor(responder=lambda *a: (gate.wait(5), Result(DONE))[1])
    )
    db.update_settings(paused=False)
    for i in range(6):
        tid = db.add_target(
            name=f"t{i}",
            host=f"192.168.56.{20 + i}",
            username="u",
            password="p",
            domain="",
            now=clock(),
        )
        db.set_preflight(tid, "pass", [], clock())
        sched.create_campaign(seed=i, target_id=tid)
    db.execute("UPDATE steps SET due_at=?", (clock() - 1,))
    futures = sched.dispatch(clock())
    assert len(futures) == 4
    gate.set()
    [f.result() for f in futures]


def test_paused_runs_cleanup_only(db, config, clock, lab):
    db.update_settings(paused=False, allow_system_changes=True, tactics=["persistence"], noise=0)
    sched, fake = make_scheduler(db, config, clock)
    cid = sched.create_campaign(seed=1)
    sched.pause()
    db.execute("UPDATE steps SET due_at=? WHERE campaign_id=?", (clock() - 1, cid))
    sched.tick(wait=True)
    steps = db.campaign_steps(cid)
    assert any(s["is_cleanup"] for s in steps)
    for s in steps:
        if s["is_cleanup"]:
            assert s["status"] == DONE
        else:
            assert s["status"] == "pending"
    assert all(
        "delete" in c["command"].lower() or "remove-item" in c["command"].lower()
        for c in fake.calls
    )


def test_manual_campaign_runs_while_paused_until_the_next_pause(db, config, clock, lab):
    """ "Run campaign now" works while paused (a fresh install starts paused), but Pause still
    holds whatever is running when it is pressed."""
    db.update_settings(allow_system_changes=True, tactics=["persistence"], noise=0)
    assert db.get_settings()["paused"]  # fresh install
    sched, fake = make_scheduler(db, config, clock)

    def due_now(cid):
        db.execute("UPDATE steps SET due_at=? WHERE campaign_id=?", (clock() - 1, cid))

    def ran(cid):
        return [s for s in db.campaign_steps(cid) if not s["is_cleanup"] and s["status"] == DONE]

    manual = sched.create_campaign(seed=1)
    due_now(manual)
    sched.tick(wait=True)
    assert ran(manual)  # started by hand while paused: it runs

    auto = sched.create_campaign(seed=2, trigger="continuous")
    due_now(auto)
    sched.tick(wait=True)
    assert not ran(auto)  # paused: nothing automatic

    sched.start_continuous()
    later = sched.create_campaign(seed=3)
    sched.pause()  # a new pause holds campaigns that were running, manual ones included
    due_now(later)
    held = [s["status"] for s in db.campaign_steps(later) if not s["is_cleanup"]]
    sched.tick(wait=True)
    assert [s["status"] for s in db.campaign_steps(later) if not s["is_cleanup"]] == held
    assert all(status == "pending" for status in held)


def test_kill_switch(db, config, clock, lab):
    db.update_settings(
        paused=False,
        allow_system_changes=True,
        linger_min=30,
        noise=0.5,
        tactics=["execution", "persistence", "discovery"],
    )
    sched, fake = make_scheduler(db, config, clock)
    cid = None
    for seed in range(50):  # find a plan that includes persistence (so there is cleanup)
        plan = sched.plan_campaign(seed=seed)
        if any(s.is_cleanup for s in plan.steps):
            cid = sched.create_campaign(seed=seed)
            break
    assert cid
    clock.advance(31)
    sched.tick(wait=True)  # first step(s) run
    result = sched.kill_switch()
    sched.tick(wait=True)
    # Cleanup runs one at a time per target; keep ticking without advancing much time.
    for _ in range(20):
        sched.tick(wait=True)
        clock.advance(1)
    steps = db.campaign_steps(cid)
    assert db.get_settings()["paused"] is True
    assert result["aborted"] > 0
    assert all(s["status"] != "pending" for s in steps)
    assert all(s["status"] == DONE for s in steps if s["is_cleanup"])
    assert any(s["status"] == "aborted" for s in steps)
    assert db.get_campaign(cid)["status"] == "aborted"
    # cleanup happened ~now, not 30 minutes later
    assert max(s["finished_at"] or 0 for s in steps if s["is_cleanup"]) < clock() + 1


def test_stale_pending_skipped_and_lost_marked(db, config, clock, lab):
    sched, _ = make_scheduler(db, config, clock)
    db.update_settings(paused=True, allow_system_changes=True)
    cid = sched.create_campaign(seed=3)
    clock.advance(31 * 60 + 10_000)
    sched.housekeeping(clock())
    steps = db.campaign_steps(cid)
    assert all(s["status"] == "skipped" for s in steps if not s["is_cleanup"])
    assert all(s["status"] == "pending" for s in steps if s["is_cleanup"])  # cleanup never skipped

    sid = steps[0]["id"]
    db.execute(
        "UPDATE steps SET status='dispatched', dispatched_at=? WHERE id=?", (clock() - 11 * 60, sid)
    )
    sched.housekeeping(clock())
    assert db.get_step(sid)["status"] == "lost"


def test_lost_cleanup_requeued(db, config, clock, lab):
    db.update_settings(allow_system_changes=True, tactics=["persistence"])
    sched, _ = make_scheduler(db, config, clock)
    cid = sched.create_campaign(seed=1)
    cleanup = next(s for s in db.campaign_steps(cid) if s["is_cleanup"])
    db.execute(
        "UPDATE steps SET status='dispatched', dispatched_at=? WHERE id=?",
        (clock() - 11 * 60, cleanup["id"]),
    )
    sched.housekeeping(clock())
    assert db.get_step(cleanup["id"])["status"] == "pending"


def test_unreachable_cleanup_retried(db, config, clock, lab):
    db.update_settings(allow_system_changes=True, tactics=["persistence"], paused=False)
    offline = {"down": True}

    def responder(target, shell, command):
        if offline["down"]:
            return Result(UNREACHABLE, error="connection refused")
        return Result(DONE, exit_code=0)

    sched, _ = make_scheduler(db, config, clock, FakeExecutor(responder=responder))
    cid = sched.create_campaign(seed=1)
    sched.pause()  # attacks held; cleanup still runs (and is retried) while paused
    db.execute("UPDATE steps SET due_at=? WHERE campaign_id=? AND is_cleanup=1", (clock(), cid))
    sched.tick(wait=True)
    cleanup = next(s for s in db.campaign_steps(cid) if s["is_cleanup"])
    assert cleanup["status"] == "pending" and cleanup["due_at"] > clock()
    offline["down"] = False
    clock.advance(61)
    sched.tick(wait=True)
    assert db.get_step(cleanup["id"])["status"] == DONE


def test_blocked_status_recorded(db, config, clock, lab):
    db.update_settings(paused=False, tactics=["execution"], noise=0)

    def edr(target, shell, command):
        return Result(BLOCKED, exit_code=1, output="This script contains malicious content")

    sched, _ = make_scheduler(db, config, clock, FakeExecutor(responder=edr))
    cid = sched.create_campaign(seed=2)
    run_until_idle(sched, clock)
    assert set(statuses(db, cid)) == {BLOCKED}


def test_scope_recheck_blocks_if_ip_changes(db, config, clock):
    db.update_settings(
        scope_cidrs=["192.168.56.0/24"], paused=False, noise=0, tactics=["discovery"]
    )
    table = {"win10.lab": ["192.168.56.10"]}
    resolver = lambda host: table[host]  # noqa: E731
    tid = db.add_target(
        name="w", host="win10.lab", username="u", password="p", domain="", now=clock()
    )
    db.set_preflight(tid, "pass", [], clock())
    sched, fake = make_scheduler(db, config, clock, resolver=resolver)
    cid = sched.create_campaign(seed=5)
    table["win10.lab"] = ["203.0.113.50"]  # DNS now points somewhere public
    run_until_idle(sched, clock)
    assert not fake.calls
    for s in db.campaign_steps(cid):
        assert s["status"] == "failed" and "scope guard" in s["error"]


def test_scope_recheck_when_allowlist_shrinks(db, config, clock, lab):
    db.update_settings(paused=False, noise=0, tactics=["discovery"])
    sched, fake = make_scheduler(db, config, clock)
    cid = sched.create_campaign(seed=5)
    db.update_settings(scope_cidrs=["10.0.0.0/8"])
    run_until_idle(sched, clock)
    assert not fake.calls
    assert set(statuses(db, cid)) == {"failed"}


def test_executor_connects_to_checked_ip(db, config, clock):
    db.update_settings(
        scope_cidrs=["192.168.56.0/24"], paused=False, noise=0, tactics=["discovery"]
    )
    tid = db.add_target(
        name="w", host="win10.lab", username="u", password="p", domain="", now=clock()
    )
    db.set_preflight(tid, "pass", [], clock())
    sched, fake = make_scheduler(db, config, clock, resolver=lambda h: ["192.168.56.77"])
    sched.create_campaign(seed=5)
    run_until_idle(sched, clock)
    assert {c["target"].address for c in fake.calls} == {"192.168.56.77"}


def test_continuous_respects_active_hours(db, config, clock, lab):
    db.update_settings(active_start=8, active_end=22, frequency_min=30)
    sched, _ = make_scheduler(db, config, clock, hour=3)
    sched.start_continuous()
    clock.advance(10_000)
    sched.tick()
    assert db.list_campaigns() == []

    sched.local_hour = lambda ts: 10
    sched.tick()
    assert len(db.list_campaigns()) == 1


def test_continuous_respects_frequency(db, config, clock, lab):
    db.update_settings(frequency_min=60, noise=0)
    sched, _ = make_scheduler(db, config, clock)
    sched.start_continuous()
    nca = db.get_settings()["next_campaign_at"]
    assert clock() + 60 <= nca <= clock() + 300
    sched.maybe_start_continuous(clock())
    assert db.list_campaigns() == []  # not yet due
    clock.now = nca
    sched.tick()
    assert len(db.list_campaigns()) == 1
    nxt = db.get_settings()["next_campaign_at"]
    assert clock() + 0.5 * 3600 <= nxt <= clock() + 1.5 * 3600
    # no second campaign while one is running, even if due
    clock.now = nxt
    sched.maybe_start_continuous(clock())
    assert len(db.list_campaigns()) == 1


def test_continuous_needs_passing_preflight(db, config, clock, lab):
    db.set_preflight(lab, "fail", [], clock())
    sched, _ = make_scheduler(db, config, clock)
    sched.start_continuous()
    clock.advance(10_000)
    sched.tick()
    assert db.list_campaigns() == []


def test_paused_never_starts_campaigns(db, config, clock, lab):
    sched, _ = make_scheduler(db, config, clock)
    db.update_settings(next_campaign_at=clock() - 1)
    clock.advance(10_000)
    sched.tick()
    assert db.list_campaigns() == []


def test_replay_same_seed_same_plan(db, config, clock, lab):
    sched, _ = make_scheduler(db, config, clock)
    a = sched.create_campaign(seed=99)
    b = sched.create_campaign(seed=99)
    keys = ("technique_id", "command", "channel", "offset_s", "is_cleanup", "is_noise")
    pa = [{k: s[k] for k in keys} for s in db.campaign_steps(a)]
    pb = [{k: s[k] for k in keys} for s in db.campaign_steps(b)]
    assert pa == pb


def test_no_eligible_target_message(db, config, clock):
    sched, _ = make_scheduler(db, config, clock)
    with pytest.raises(ValueError, match="No eligible target"):
        sched.create_campaign()


@pytest.mark.parametrize(
    "hour,start,end,expected",
    [
        (10, 8, 22, True),
        (7, 8, 22, False),
        (22, 8, 22, False),
        (23, 22, 6, True),
        (3, 22, 6, True),
        (12, 22, 6, False),
        (5, 0, 0, True),
    ],
)
def test_in_active_hours(hour, start, end, expected):
    assert in_active_hours(hour, start, end) is expected


def test_container_local_hour_uses_tz(monkeypatch):
    from spoor.scheduler import container_local_hour

    ts = 1_700_000_000  # 2023-11-14 22:13:20 UTC
    monkeypatch.setenv("TZ", "UTC")
    assert container_local_hour(ts) == 22
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    assert container_local_hour(ts) == 7
    monkeypatch.setenv("TZ", "Not/AZone")
    assert container_local_hour(ts) == 22
