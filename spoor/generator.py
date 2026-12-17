"""Seeded campaign generator.

``generate()`` turns (library, settings, targets, seed) into a Plan: an ordered list of steps
with offsets in seconds from campaign start. It is **pure and deterministic**: the only source
of randomness is ``random.Random(seed)``, and it never reads the clock. The same seed plus the
same settings always produce the same plan, which is what makes campaigns replayable.
"""

from __future__ import annotations

import random
import secrets
from dataclasses import asdict, dataclass, field

from .library import BENIGN, CHANNELS, PHASES, Library, Technique
from .modes import AGENT, AGENT_CHANNEL


@dataclass(frozen=True)
class Persona:
    name: str
    phase_prob: dict[str, float]
    per_phase: tuple[int, int]
    gap: tuple[float, float]


# Short phase keys used in the spec, mapped to full tactic names below.
_SHORT = {
    "exec": "execution",
    "evas": "defense-evasion",
    "disc": "discovery",
    "pers": "persistence",
    "cred": "credential-access",
    "lat": "lateral-movement",
    "c2": "command-and-control",
    "coll": "collection",
    "exfil": "exfiltration",
}


def _probs(**short: float) -> dict[str, float]:
    return {_SHORT[k]: v for k, v in short.items()}


PERSONAS: dict[str, Persona] = {
    "commodity-loader": Persona(
        "commodity-loader",
        _probs(
            exec=1.0, disc=0.9, pers=0.6, c2=0.9, cred=0.4, coll=0.3, exfil=0.4, evas=0.4, lat=0.1
        ),  # noqa: E501
        per_phase=(1, 2),
        gap=(10, 60),
    ),
    "hands-on-keyboard": Persona(
        "hands-on-keyboard",
        _probs(
            exec=1.0, disc=1.0, pers=0.5, c2=0.6, cred=0.8, coll=0.5, exfil=0.4, evas=0.6, lat=0.6
        ),  # noqa: E501
        per_phase=(1, 3),
        gap=(30, 240),
    ),
    "insider-data-theft": Persona(
        "insider-data-theft",
        _probs(
            exec=0.5, disc=0.6, pers=0.1, c2=0.1, cred=0.3, coll=1.0, exfil=1.0, evas=0.3, lat=0.2
        ),  # noqa: E501
        per_phase=(1, 2),
        gap=(60, 300),
    ),
}
PROFILES = ("random", *PERSONAS)

# Believable names for scheduled tasks, Run values, files: e.g. "updateSync42".
_NAME_PREFIX = (
    "update", "onedrive", "edge", "office", "teams", "adobe", "java", "chrome",
    "defender", "win", "system", "telemetry", "cache", "host", "intel", "nvidia",
)  # fmt: skip
_NAME_SUFFIX = (
    "Sync", "Helper", "Update", "Svc", "Agent", "Task", "Check", "Broker",
    "Service", "Monitor", "Launcher", "Host",
)  # fmt: skip

LONG_PAUSE_CHANCE = 0.12
CHANNEL_STICKINESS = 0.70


@dataclass
class CampaignSettings:
    """The subset of settings the generator needs. Defaults match a fresh install."""

    tactics: list[str] = field(default_factory=lambda: list(PHASES))
    difficulty: int = 2  # 1 easy (loud) .. 3 hard (quiet)
    noise: float = 0.3  # 0..1
    profile: str = "random"
    allow_system_changes: bool = False
    linger_min: float = 10.0
    channels: list[str] = field(default_factory=lambda: list(CHANNELS))
    sink_url: str = "http://127.0.0.1:8000/sink"


@dataclass
class Step:
    idx: int
    technique_id: str
    attack_id: str | None
    name: str
    tactic: str
    shell: str
    command: str
    channel: str
    is_noise: bool
    is_cleanup: bool
    offset_s: float
    token: str  # the @@hex@@ value; lets the sink tie HTTP hits back to this step
    group: int  # technique-instance number; a cleanup shares its attack's group
    ok_exit_codes: list[int] = field(default_factory=lambda: [0])
    source: str = "spoor"  # v0.2: beachhead/pivot host the step runs from
    note: str = ""  # shown in the answer key, e.g. why a technique was swapped


@dataclass
class Plan:
    seed: int
    profile: str
    target_id: int
    steps: list[Step]
    notes: list[str] = field(default_factory=list)  # campaign-level, for the answer key

    def to_dict(self) -> dict:
        return {
            "seed": self.seed,
            "profile": self.profile,
            "target_id": self.target_id,
            "steps": [asdict(s) for s in self.steps],
            "notes": list(self.notes),
        }


def new_seed() -> int:
    """A fresh random seed for when the user didn't supply one."""
    return secrets.randbelow(2**31)


def render(template: str, params: dict[str, str]) -> str:
    """Fill ``@@name@@``-style placeholders. Unknown placeholders are left alone (and are
    rejected earlier by library validation)."""
    out = template
    for key, value in params.items():
        out = out.replace(f"@@{key}@@", value)
    return out


def _make_params(rng: random.Random, sink_url: str) -> dict[str, str]:
    name = f"{rng.choice(_NAME_PREFIX)}{rng.choice(_NAME_SUFFIX)}{rng.randint(10, 99)}"
    return {"name": name, "hex": f"{rng.getrandbits(32):08x}", "sink": sink_url.rstrip("/")}


def _difficulty_factor(tech: Technique, difficulty: int) -> int:
    """Easy prefers loud techniques, hard prefers quiet ones, medium is neutral."""
    if difficulty <= 1:
        return tech.loudness
    if difficulty >= 3:
        return 4 - tech.loudness
    return 1


def _weighted_sample(rng: random.Random, items: list[Technique], weights: list[float], k: int):
    """Weighted sampling without replacement (deterministic for a given rng state)."""
    items, weights = list(items), list(weights)
    chosen: list[Technique] = []
    for _ in range(min(k, len(items))):
        pick = rng.choices(range(len(items)), weights=weights, k=1)[0]
        chosen.append(items.pop(pick))
        weights.pop(pick)
    return chosen


def _pick_channel(rng: random.Random, allowed: list[str], previous: str | None) -> str:
    if previous in allowed and rng.random() < CHANNEL_STICKINESS:
        return previous
    return rng.choice(allowed)


def _allowed_channels(tech: Technique, enabled: list[str]) -> list[str]:
    return [c for c in CHANNELS if c in enabled and c in tech.channels]


def generate(
    library: Library,
    settings: CampaignSettings,
    targets: list,
    seed: int | None = None,
) -> Plan:
    """Build a campaign plan. ``targets`` is a list of objects/dicts with an ``id``."""
    if seed is None:
        seed = new_seed()
    rng = random.Random(seed)

    def attr(t, name):
        return t.get(name) if isinstance(t, dict) else getattr(t, name, None)

    target_ids = sorted(attr(t, "id") for t in targets)
    modes = {attr(t, "id"): attr(t, "mode") for t in targets}
    # No only when preflight showed the target can't reach the sink (False, or 0 from the
    # database); unknown (None) counts as yes.
    sink_ok = {
        attr(t, "id"): attr(t, "sink_reachable") is None or bool(attr(t, "sink_reachable"))
        for t in targets
    }
    if not target_ids:
        raise ValueError("No targets available. Add a target and pass preflight first.")
    enabled_channels = [c for c in CHANNELS if c in settings.channels]
    if not enabled_channels:
        raise ValueError("No execution channels are enabled. Enable WinRM and/or WMI in Settings.")

    # 1. Resolve persona and filter the attack pool.
    if settings.profile == "random":
        persona = PERSONAS[rng.choice(sorted(PERSONAS))]
    elif settings.profile in PERSONAS:
        persona = PERSONAS[settings.profile]
    else:
        raise ValueError(f"Unknown persona {settings.profile!r}")

    def usable(t: Technique) -> bool:
        if t.modifies_system and not settings.allow_system_changes:
            return False
        return bool(_allowed_channels(t, enabled_channels))

    pool = [
        t
        for t in library.attacks()
        if t.tactic in settings.tactics and usable(t) and not t.fallback_only
    ]

    # 2. Walk the kill chain, choosing techniques per phase.
    chosen: list[Technique] = []
    for phase in PHASES:
        candidates = [t for t in pool if t.tactic == phase]
        if not candidates or rng.random() >= persona.phase_prob.get(phase, 0.0):
            continue
        k = rng.randint(*persona.per_phase)
        weights = [t.weight * _difficulty_factor(t, settings.difficulty) for t in candidates]
        chosen.extend(_weighted_sample(rng, candidates, weights, k))

    if not chosen and pool:
        # Every phase lost its coin flip. Rather than an empty campaign, run the phase this
        # persona is most likely to use (ties broken by kill-chain order).
        phase = max(
            (p for p in PHASES if any(t.tactic == p for t in pool)),
            key=lambda p: persona.phase_prob.get(p, 0.0),
        )
        candidates = [t for t in pool if t.tactic == phase]
        weights = [t.weight * _difficulty_factor(t, settings.difficulty) for t in candidates]
        chosen = _weighted_sample(rng, candidates, weights, 1)

    if not chosen:
        raise ValueError(
            "No technique qualifies with these settings. Enable more tactics, or turn on "
            "'allow system changes' so persistence and staging techniques can run."
        )

    # 3 + 4. Lay out offsets and channels; one target per campaign (v0.1).
    target_id = rng.choice(target_ids)  # v0.2: per-step targets for pivoting A->B->C
    notes: list[str] = []
    step_notes: dict[int, str] = {}  # group -> note
    if not sink_ok[target_id]:
        # The target can't reach Spoor's sink (a one-way lab VLAN, say). Swap sink techniques
        # for their offline variant, or another technique of the same tactic, so the campaign
        # keeps its shape instead of stalling on HTTP that can never arrive. Only this branch
        # draws extra random numbers, so plans for reachable targets are unchanged.
        chosen, step_notes, notes = _without_sink(
            rng, library, chosen, pool, usable, settings.difficulty
        )
        if not chosen:
            raise ValueError(
                "The target can't reach Spoor's sink and every technique picked needs it. "
                "Enable more tactics, or fix the path back to Spoor (see preflight)."
            )
    steps: list[Step] = []
    cleanups: list[tuple[Technique, dict[str, str], str, int]] = []
    t = rng.uniform(5, 30)
    previous_channel: str | None = None
    for group, tech in enumerate(chosen):
        params = _make_params(rng, settings.sink_url)
        channel = _pick_channel(rng, _allowed_channels(tech, enabled_channels), previous_channel)
        previous_channel = channel
        repeats = rng.randint(*tech.repeat) if tech.repeat else 1
        for r in range(repeats):
            if r > 0:
                t += rng.uniform(*tech.repeat_interval)
            steps.append(
                _step(tech, tech.command, params, channel, t, group, cleanup=False,
                      note=step_notes.get(group, ""))
            )  # fmt: skip
        if tech.cleanup:
            cleanups.append((tech, params, channel, group))
        gap = rng.uniform(*persona.gap)
        if rng.random() < LONG_PAUSE_CHANCE:
            gap *= rng.uniform(2, 4)
        t += gap
    last_attack = max(s.offset_s for s in steps)

    # 5. Cleanups linger, then run newest-first (undo in reverse), using the same channel as
    #    the step that made the change so %TEMP% etc. resolve the same way.
    ct = last_attack + settings.linger_min * 60
    for tech, params, channel, group in reversed(cleanups):
        ct += rng.uniform(2, 8)
        steps.append(_step(tech, tech.cleanup, params, channel, ct, group, cleanup=True))

    # 6. Benign noise sprinkled across the attack span.
    noise_pool = [t for t in library.noise() if usable(t)]
    if not sink_ok[target_id]:
        offline = [t for t in noise_pool if not t.needs_sink]
        if len(offline) < len(noise_pool):
            left_out = ", ".join(t.name for t in noise_pool if t.needs_sink)
            notes.append(f"Sink unreachable: noise that needs it was left out ({left_out}).")
        noise_pool = offline
    if noise_pool and settings.noise > 0:
        slots = 3 * len(chosen) + 3 * settings.difficulty
        group = len(chosen)
        for _ in range(slots):
            if rng.random() >= settings.noise * 0.6:
                continue
            tech = rng.choices(noise_pool, weights=[n.weight for n in noise_pool], k=1)[0]
            params = _make_params(rng, settings.sink_url)
            channel = rng.choice(_allowed_channels(tech, enabled_channels))
            offset = rng.uniform(0, last_attack + 90)
            steps.append(_step(tech, tech.command, params, channel, offset, group, cleanup=False))
            group += 1

    # Agent-mode targets run every step through their agent. The channels were still drawn
    # above, so a seed gives the same techniques, timing and placeholders in either mode and
    # only the transport differs.
    if modes.get(target_id) == AGENT:
        for s in steps:
            s.channel = AGENT_CHANNEL

    # 7. Sort and number.
    steps.sort(key=lambda s: (s.offset_s, s.is_cleanup, s.group))
    for i, s in enumerate(steps):
        s.idx = i
    return Plan(seed=seed, profile=persona.name, target_id=target_id, steps=steps, notes=notes)


def _without_sink(rng, library, chosen, pool, usable, difficulty):
    """Replace techniques that need the sink.

    In order of preference: the technique's own ``fallback`` (an offline variant), then
    another technique of the same tactic that doesn't need the sink, else it is dropped.
    Returns (new chosen list, {group index: step note}, [campaign notes]).
    """
    out: list[Technique] = []
    step_notes: dict[int, str] = {}
    notes: list[str] = []
    for tech in chosen:
        if not tech.needs_sink:
            out.append(tech)
            continue
        taken = {t.id for t in out} | {t.id for t in chosen if not t.needs_sink}
        fallback = library.techniques.get(tech.fallback) if tech.fallback else None
        if fallback is not None and usable(fallback) and fallback.id not in taken:
            step_notes[len(out)] = f"Sink unreachable: {tech.name} replaced by {fallback.name}."
            out.append(fallback)
            continue
        others = [
            t for t in pool if t.tactic == tech.tactic and not t.needs_sink and t.id not in taken
        ]
        if others:
            weights = [t.weight * _difficulty_factor(t, difficulty) for t in others]
            pick = _weighted_sample(rng, others, weights, 1)[0]
            step_notes[len(out)] = f"Sink unreachable: {tech.name} skipped; {pick.name} instead."
            out.append(pick)
        else:
            notes.append(f"Sink unreachable: {tech.name} skipped (no offline variant).")
    return out, step_notes, notes


def _step(tech, template, params, channel, offset, group, cleanup: bool, note: str = "") -> Step:
    return Step(
        idx=-1,
        technique_id=tech.id,
        attack_id=tech.attack_id,
        name=("Cleanup: " + tech.name) if cleanup else tech.name,
        tactic=tech.tactic,
        shell=tech.shell,
        command=render(template, params),
        channel=channel,
        is_noise=tech.tactic == BENIGN,
        is_cleanup=cleanup,
        offset_s=round(offset, 1),
        token=params["hex"],
        group=group,
        ok_exit_codes=[0, 1] if cleanup else list(tech.ok_exit_codes),
        note=note,
    )
