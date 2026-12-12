import statistics

import pytest

from spoor.generator import PERSONAS, CampaignSettings, generate
from spoor.library import PHASES, load_library

TARGETS = [{"id": 1}, {"id": 2}]


@pytest.fixture(scope="module")
def lib():
    return load_library()


def test_same_seed_same_plan(lib):
    s = CampaignSettings(allow_system_changes=True, noise=0.7)
    a = generate(lib, s, TARGETS, seed=1234).to_dict()
    b = generate(lib, s, TARGETS, seed=1234).to_dict()
    assert a == b


def test_different_seeds_differ(lib):
    s = CampaignSettings(allow_system_changes=True)
    plans = {str(generate(lib, s, TARGETS, seed=i).to_dict()["steps"]) for i in range(20)}
    assert len(plans) > 15


def test_seed_none_generates_seed(lib):
    plan = generate(lib, CampaignSettings(), TARGETS)
    assert isinstance(plan.seed, int)
    assert plan.to_dict() == generate(lib, CampaignSettings(), TARGETS, seed=plan.seed).to_dict()


def test_tactic_filtering(lib):
    s = CampaignSettings(tactics=["discovery"], noise=0, profile="hands-on-keyboard")
    for seed in range(50):
        plan = generate(lib, s, TARGETS, seed=seed)
        assert {st.tactic for st in plan.steps} == {"discovery"}


def test_system_changes_filtered_when_disallowed(lib):
    s = CampaignSettings(allow_system_changes=False, noise=0.5)
    modifying = {t.id for t in lib.all() if t.modifies_system}
    for seed in range(200):
        plan = generate(lib, s, TARGETS, seed=seed)
        assert not any(st.technique_id in modifying for st in plan.steps)
        assert not any(st.is_cleanup for st in plan.steps)


def test_no_qualifying_technique_raises(lib):
    s = CampaignSettings(tactics=["persistence"], allow_system_changes=False)
    with pytest.raises(ValueError, match="No technique qualifies"):
        generate(lib, s, TARGETS, seed=1)


def test_no_targets_raises(lib):
    with pytest.raises(ValueError, match="No targets"):
        generate(lib, CampaignSettings(), [], seed=1)


def test_phase_order_respected(lib):
    s = CampaignSettings(allow_system_changes=True, noise=0)
    for seed in range(100):
        plan = generate(lib, s, TARGETS, seed=seed)
        attacks = [st for st in plan.steps if not st.is_cleanup]
        order = [PHASES.index(st.tactic) for st in attacks]
        assert order == sorted(order), seed


def test_difficulty_bias(lib):
    """Easy favours loud techniques; hard favours quiet ones (statistical, 500 seeds)."""
    loud = {t.id: t.loudness for t in lib.all()}

    def mean_loudness(difficulty):
        s = CampaignSettings(difficulty=difficulty, noise=0, allow_system_changes=True)
        values = []
        for seed in range(500):
            plan = generate(lib, s, TARGETS, seed=seed)
            values += [loud[st.technique_id] for st in plan.steps if not st.is_cleanup]
        return statistics.mean(values)

    easy, medium, hard = mean_loudness(1), mean_loudness(2), mean_loudness(3)
    assert easy > medium > hard


def test_cleanup_after_linger(lib):
    s = CampaignSettings(allow_system_changes=True, linger_min=7, noise=0.5)
    modifying = {t.id for t in lib.all() if t.modifies_system}
    seen_cleanup = False
    for seed in range(300):
        plan = generate(lib, s, TARGETS, seed=seed)
        attacks = [st for st in plan.steps if not st.is_cleanup and not st.is_noise]
        last_attack = max(st.offset_s for st in attacks)
        for st in attacks:
            if st.technique_id in modifying:
                cleanups = [c for c in plan.steps if c.is_cleanup and c.group == st.group]
                assert len(cleanups) == 1, (seed, st.technique_id)
                c = cleanups[0]
                assert c.offset_s >= last_attack + 7 * 60
                assert c.channel == st.channel  # same channel as the change it undoes
                seen_cleanup = True
    assert seen_cleanup


def test_noise_ratio_tracks_setting(lib):
    def noise_fraction(noise):
        s = CampaignSettings(noise=noise, allow_system_changes=True)
        total = noisy = 0
        for seed in range(300):
            plan = generate(lib, s, TARGETS, seed=seed)
            total += len(plan.steps)
            noisy += sum(st.is_noise for st in plan.steps)
        return noisy / total

    assert noise_fraction(0.0) == 0
    low, high = noise_fraction(0.2), noise_fraction(1.0)
    assert 0 < low < high


def test_noise_within_span(lib):
    s = CampaignSettings(noise=1.0)
    for seed in range(100):
        plan = generate(lib, s, TARGETS, seed=seed)
        last_attack = max(st.offset_s for st in plan.steps if not st.is_noise and not st.is_cleanup)
        for st in plan.steps:
            if st.is_noise:
                assert 0 <= st.offset_s <= last_attack + 90.1


def test_repeating_techniques_expand(lib):
    s = CampaignSettings(tactics=["command-and-control"], noise=0, profile="commodity-loader")
    for seed in range(100):
        plan = generate(lib, s, TARGETS, seed=seed)
        by_tech = {}
        for st in plan.steps:
            by_tech.setdefault(st.technique_id, []).append(st)
        for tid, steps in by_tech.items():
            lo, hi = lib[tid].repeat
            assert lo <= len(steps) <= hi
            assert len({st.channel for st in steps}) == 1


def test_steps_sorted_and_indexed(lib):
    plan = generate(lib, CampaignSettings(noise=1.0, allow_system_changes=True), TARGETS, seed=9)
    assert [s.idx for s in plan.steps] == list(range(len(plan.steps)))
    offsets = [s.offset_s for s in plan.steps]
    assert offsets == sorted(offsets)


def test_one_target_per_campaign(lib):
    plan = generate(lib, CampaignSettings(), TARGETS, seed=5)
    assert plan.target_id in (1, 2)


def test_channel_restriction(lib):
    s = CampaignSettings(channels=["wmi"], noise=1.0)
    for seed in range(50):
        assert {st.channel for st in generate(lib, s, TARGETS, seed=seed).steps} == {"wmi"}


def test_persona_selected(lib):
    for name in PERSONAS:
        assert generate(lib, CampaignSettings(profile=name), TARGETS, seed=3).profile == name
    assert generate(lib, CampaignSettings(), TARGETS, seed=3).profile in PERSONAS


def test_placeholders_filled(lib):
    s = CampaignSettings(allow_system_changes=True, noise=1.0)
    for seed in range(100):
        for st in generate(lib, s, TARGETS, seed=seed).steps:
            assert "@@" not in st.command
