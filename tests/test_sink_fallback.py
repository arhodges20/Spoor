"""Sink fallback: a target that can't reach Spoor's sink still gets a full campaign.

Techniques that talk to the sink are swapped for an offline variant (their ``fallback``), or
for another technique of the same tactic, and the answer key says so. Deterministic per seed.
"""

import pytest

from spoor import answerkey
from spoor.generator import CampaignSettings, generate
from spoor.library import Library, LibraryError, check_fallbacks, load_library, parse_technique
from tests.agent_lab import enrolled_agent

SINK = "http://192.168.56.2:8000/sink"
SEEDS = range(80)


@pytest.fixture(scope="module")
def lib():
    return load_library()


def settings(**kw):
    return CampaignSettings(**({"sink_url": SINK, "allow_system_changes": True, "noise": 0.6} | kw))


def plan(lib, seed, reachable, **kw):
    return generate(lib, settings(**kw), [{"id": 1, "sink_reachable": reachable}], seed=seed)


def test_reachable_or_unknown_sink_changes_nothing(lib):
    for seed in SEEDS:
        unknown, yes = plan(lib, seed, None), plan(lib, seed, True)
        assert unknown.to_dict() == yes.to_dict() == plan(lib, seed, 1).to_dict()
        assert plan(lib, seed, 0).to_dict() == plan(lib, seed, False).to_dict()  # as stored
        assert yes.notes == [] and all(s.note == "" for s in yes.steps)


def test_fallback_only_techniques_are_never_picked_on_their_own(lib):
    only = {t.id for t in lib.all() if t.fallback_only}
    assert only
    for seed in SEEDS:
        assert not only & {s.technique_id for s in plan(lib, seed, True).steps}


def test_unreachable_sink_removes_every_sink_command_deterministically(lib):
    for seed in SEEDS:
        p = plan(lib, seed, False)
        assert p.steps, seed  # never an empty campaign
        assert not any(SINK in s.command for s in p.steps), seed
        assert not any(lib[s.technique_id].needs_sink for s in p.steps), seed
        assert p.to_dict() == plan(lib, seed, False).to_dict()


def first_seed_with(lib, technique_id, **kw):
    for seed in range(500):
        if any(s.technique_id == technique_id for s in plan(lib, seed, True, **kw).steps):
            return seed
    raise AssertionError(f"no seed picks {technique_id}")


@pytest.mark.parametrize(
    "original,fallback,tactic",
    [
        ("c2-http-beacon", "c2-dns-beacon", "command-and-control"),
        ("exec-ps-cradle", "exec-ps-cradle-invalid", "execution"),
        ("exfil-http-post", "exfil-http-post-invalid", "exfiltration"),
    ],
)
def test_sink_techniques_swap_to_their_offline_variant(lib, original, fallback, tactic):
    seed = first_seed_with(lib, original, tactics=[tactic])
    before = plan(lib, seed, True, tactics=[tactic])
    after = plan(lib, seed, False, tactics=[tactic])
    swapped = [s for s in after.steps if s.note]
    assert swapped and {s.technique_id for s in swapped} <= {fallback} | {
        t.id for t in lib.all() if t.tactic == tactic
    }
    note = swapped[0].note
    assert note.startswith("Sink unreachable: ") and lib[original].name in note
    assert ".invalid" in " ".join(s.command for s in after.steps if not s.is_cleanup)
    # Same campaign shape: as many technique instances as before.
    assert len({s.group for s in after.steps}) == len({s.group for s in before.steps})


def test_beacon_falls_back_to_dns_with_the_answer_key_wording(lib):
    seed = first_seed_with(lib, "c2-http-beacon", tactics=["command-and-control"])
    after = plan(lib, seed, False, tactics=["command-and-control"])
    dns = [s for s in after.steps if s.technique_id == "c2-dns-beacon" and s.note]
    if dns:  # unless the DNS beacon was already in the plan (then another C2 stands in)
        assert dns[0].note == (
            "Sink unreachable: HTTP beacon to sink replaced by DNS beacon (.invalid)."
        )
        assert all(s.note == dns[0].note for s in dns)  # every repeat carries it


def test_noise_that_needs_the_sink_is_left_out_and_noted(lib):
    notes = set()
    for seed in SEEDS:
        p = plan(lib, seed, False)
        assert "noise-benign-web" not in {s.technique_id for s in p.steps}
        notes.update(p.notes)
    assert any("Fetch an intranet page" in n for n in notes)


def test_a_c2_only_campaign_still_runs_without_the_sink(lib):
    for seed in range(20):
        p = plan(lib, seed, False, tactics=["command-and-control"], noise=0)
        assert p.steps and all(s.technique_id != "c2-http-beacon" for s in p.steps)


# ---------------------------------------------------------------------- library validation
BASE = {"name": "x", "tactic": "command-and-control", "shell": "cmd", "loudness": 1, "weight": 1,
        "attack_id": "T1071"}  # fmt: skip


def library_of(*raws) -> Library:
    lib = Library()
    for raw in raws:
        t = parse_technique(BASE | raw)
        lib.techniques[t.id] = t
    return lib


@pytest.mark.parametrize(
    "raws,problem",
    [
        ([{"id": "a", "command": "curl @@sink@@/x", "fallback": "nope"}], "is not a technique"),
        (
            [{"id": "a", "command": "curl @@sink@@/x", "fallback": "b"},
             {"id": "b", "command": "curl @@sink@@/y"}],
            "needs the sink too",
        ),
        (
            [{"id": "a", "command": "curl @@sink@@/x", "fallback": "b"},
             {"id": "b", "command": "whoami", "tactic": "discovery", "attack_id": "T1033"}],
            "is discovery",
        ),
        (
            [{"id": "a", "command": "whoami", "fallback": "b"}, {"id": "b", "command": "hostname"}],
            "doesn't use @@sink@@",
        ),
        ([{"id": "a", "command": "curl @@sink@@/x", "fallback_only": True}], "must not need"),
    ],
)  # fmt: skip
def test_bad_fallbacks_are_rejected(raws, problem):
    with pytest.raises(LibraryError, match=problem):
        check_fallbacks(library_of(*raws))


# ---------------------------------------------------------------------- end to end
def test_unreachable_target_campaign_runs_through_the_agent_with_notes(admin, lab_app, clock):
    db, sched = lab_app.state.db, lab_app.state.scheduler
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    db.set_sink_reachable(tid, False)
    db.update_settings(paused=False, allow_system_changes=True, noise=0.6,
                       tactics=["command-and-control", "exfiltration", "execution"])  # fmt: skip
    seed = next(
        s for s in range(200)
        if any(st.note for st in sched.plan_campaign(seed=s, target_id=tid).steps)
    )  # fmt: skip
    cid = sched.create_campaign(seed=seed, target_id=tid)
    clock.advance(4 * 3600)
    agent.poll_until_idle()
    assert agent.refused == []  # the offline variants are in the agent's allowlist too
    db.mark_revealed(cid, clock())
    key = answerkey.build(db, cid)
    assert any(r["note"].startswith("Sink unreachable") for r in key["timeline"])
    assert all(SINK not in r["command"] for r in key["timeline"])
    page = admin.get(f"/campaigns/{cid}").text
    assert "Sink unreachable" in page
