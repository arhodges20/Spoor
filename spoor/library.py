"""Load and validate the technique library (``spoor/techniques/*.yaml``).

The library is the *only* source of command text in Spoor. The UI and API refer to
techniques by ID; they never accept commands. Validation runs every time the library is
loaded, so an unsafe edit to a YAML file stops Spoor from starting instead of running.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

TECHNIQUES_DIR = Path(__file__).parent / "techniques"

# Kill-chain phase order. The generator walks phases in this order.
PHASES: tuple[str, ...] = (
    "execution",
    "defense-evasion",
    "discovery",
    "persistence",
    "credential-access",
    "lateral-movement",
    "command-and-control",
    "collection",
    "exfiltration",
)
BENIGN = "benign"
VALID_TACTICS = frozenset(PHASES) | {BENIGN}
SHELLS = frozenset({"cmd", "powershell", "powershell_encoded"})
CHANNELS: tuple[str, ...] = ("winrm", "wmi")  # v0.2: smb-service, remote-schtask channels
PLACEHOLDERS = frozenset({"name", "hex", "sink"})

ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
PLACEHOLDER_RE = re.compile(r"@@([a-z]+)@@")

# Anything matching this is refused outright. It catches the obvious ways a technique could
# do real harm: credential dumping, AV tampering, log clearing, destruction, internet tools.
DENYLIST_RE = re.compile(
    r"""
      lsass
    | procdump
    | comsvcs
    | mimikatz
    | sekurlsa
    | ntdsutil
    | reg(\.exe)?\s+save\s+HKLM\\(SAM|SECURITY|SYSTEM)
    | vssadmin(\.exe)?\s+delete
    | wevtutil(\.exe)?\s+cl\b
    | Clear-EventLog
    | Set-MpPreference
    | Add-MpPreference
    | (^|[\s&|;(])format(\.com)?\s
    | cipher(\.exe)?\s+/w
    | bcdedit
    | Remove-Item\s+(-\w+\s+)*['"]?C:\\
    | certutil.*-urlcache
    | Start-BitsTransfer
    """,
    re.IGNORECASE | re.VERBOSE,
)

# Literal URLs in a command. Allowed URLs are built from @@sink@@, so a literal http(s)://
# is only acceptable when its host is a *.invalid domain (RFC 2606: guaranteed not to resolve).
LITERAL_URL_RE = re.compile(r"https?://([^/\s'\"]+)", re.IGNORECASE)


class LibraryError(ValueError):
    """Raised when the technique library fails validation."""


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    shell: str
    command: str
    loudness: int
    weight: int
    modifies_system: bool = False
    cleanup: str | None = None
    attack_id: str | None = None
    repeat: tuple[int, int] | None = None
    repeat_interval: tuple[int, int] | None = None
    channels: tuple[str, ...] = CHANNELS
    ok_exit_codes: tuple[int, ...] = (0,)
    # Sink fallback: when a target can't reach Spoor's sink, a technique that needs it is
    # replaced by ``fallback`` (another technique's id). ``fallback_only`` techniques exist only
    # for that and are never picked on their own.
    fallback: str | None = None
    fallback_only: bool = False

    @property
    def is_noise(self) -> bool:
        return self.tactic == BENIGN

    @property
    def needs_sink(self) -> bool:
        """Does this technique talk to Spoor's sink (and so need the target to reach it)?"""
        return "@@sink@@" in self.command or "@@sink@@" in (self.cleanup or "")


@dataclass
class Library:
    techniques: dict[str, Technique] = field(default_factory=dict)

    def __getitem__(self, technique_id: str) -> Technique:
        return self.techniques[technique_id]

    def __contains__(self, technique_id: object) -> bool:
        return technique_id in self.techniques

    def __len__(self) -> int:
        return len(self.techniques)

    def all(self) -> list[Technique]:
        return list(self.techniques.values())

    def attacks(self) -> list[Technique]:
        return [t for t in self.techniques.values() if not t.is_noise]

    def noise(self) -> list[Technique]:
        return [t for t in self.techniques.values() if t.is_noise]


def _pair(value, field_name: str, tid: str) -> tuple[int, int]:
    if not (isinstance(value, list | tuple) and len(value) == 2):
        raise LibraryError(f"{tid}: {field_name} must be a [min, max] pair")
    lo, hi = int(value[0]), int(value[1])
    if lo < 1 or hi < lo:
        raise LibraryError(f"{tid}: {field_name} must satisfy 1 <= min <= max")
    return lo, hi


def check_command_safety(tid: str, text: str) -> list[str]:
    """Return a list of safety problems with one command string (empty list = safe)."""
    problems: list[str] = []
    if DENYLIST_RE.search(text):
        problems.append(f"{tid}: command matches the safety denylist: {text!r}")
    for host in LITERAL_URL_RE.findall(text):
        hostname = host.split(":")[0].lower()
        if not hostname.endswith(".invalid"):
            problems.append(f"{tid}: URL host {hostname!r} is not @@sink@@ or *.invalid")
    for name in PLACEHOLDER_RE.findall(text):
        if name not in PLACEHOLDERS:
            problems.append(f"{tid}: unknown placeholder @@{name}@@")
    return problems


def parse_technique(raw: dict) -> Technique:
    """Turn one YAML mapping into a Technique, validating field by field."""
    if not isinstance(raw, dict):
        raise LibraryError(f"technique entry must be a mapping, got {type(raw).__name__}")
    tid = raw.get("id")
    if not isinstance(tid, str) or not ID_RE.match(tid):
        raise LibraryError(f"invalid technique id: {tid!r} (must be kebab-case)")

    for required in ("name", "tactic", "shell", "command", "loudness", "weight"):
        if required not in raw:
            raise LibraryError(f"{tid}: missing required field {required!r}")

    tactic = raw["tactic"]
    if tactic not in VALID_TACTICS:
        raise LibraryError(f"{tid}: invalid tactic {tactic!r}")
    shell = raw["shell"]
    if shell not in SHELLS:
        raise LibraryError(f"{tid}: invalid shell {shell!r}")

    loudness = int(raw["loudness"])
    if loudness not in (1, 2, 3):
        raise LibraryError(f"{tid}: loudness must be 1, 2 or 3")
    weight = int(raw["weight"])
    if weight < 1:
        raise LibraryError(f"{tid}: weight must be >= 1")

    modifies = bool(raw.get("modifies_system", False))
    cleanup = raw.get("cleanup")
    if modifies and not cleanup:
        raise LibraryError(f"{tid}: modifies_system is true but no cleanup is defined")

    attack_id = raw.get("attack_id")
    if tactic != BENIGN and not attack_id:
        raise LibraryError(f"{tid}: attack techniques need an attack_id")
    if attack_id and not re.match(r"^T\d{4}(\.\d{3})?$", attack_id):
        raise LibraryError(f"{tid}: malformed attack_id {attack_id!r}")

    channels = tuple(raw.get("channels", CHANNELS))
    bad = [c for c in channels if c not in CHANNELS]
    if bad or not channels:
        raise LibraryError(f"{tid}: invalid channels {channels!r}")

    repeat = _pair(raw["repeat"], "repeat", tid) if "repeat" in raw else None
    repeat_interval = None
    if repeat:
        if "repeat_interval" not in raw:
            raise LibraryError(f"{tid}: repeat requires repeat_interval")
        repeat_interval = _pair(raw["repeat_interval"], "repeat_interval", tid)

    command = str(raw["command"])
    problems = check_command_safety(tid, command)
    if cleanup:
        problems += check_command_safety(tid + " (cleanup)", str(cleanup))
    if shell == "powershell":
        for label, text in (("command", command), ("cleanup", cleanup or "")):
            if '"' in text:
                problems.append(
                    f"{tid}: powershell {label} must not contain double quotes "
                    "(use single quotes so it can be wrapped for WMI)"
                )
    if problems:
        raise LibraryError("; ".join(problems))

    return Technique(
        id=tid,
        name=str(raw["name"]),
        tactic=tactic,
        shell=shell,
        command=command,
        loudness=loudness,
        weight=weight,
        modifies_system=modifies,
        cleanup=str(cleanup) if cleanup else None,
        attack_id=attack_id,
        repeat=repeat,
        repeat_interval=repeat_interval,
        channels=channels,
        ok_exit_codes=tuple(int(c) for c in raw.get("ok_exit_codes", (0,))),
        fallback=str(raw["fallback"]) if raw.get("fallback") else None,
        fallback_only=bool(raw.get("fallback_only", False)),
    )


def check_fallbacks(lib: Library) -> None:
    """A fallback must exist, work without the sink, and do the same kind of thing."""
    problems = []
    for t in lib.all():
        if t.fallback is None:
            continue
        fb = lib.techniques.get(t.fallback)
        if fb is None:
            problems.append(f"{t.id}: fallback {t.fallback!r} is not a technique")
        elif fb.needs_sink:
            problems.append(f"{t.id}: fallback {fb.id} needs the sink too")
        elif fb.tactic != t.tactic:
            problems.append(f"{t.id}: fallback {fb.id} is {fb.tactic}, not {t.tactic}")
        elif fb.modifies_system and not t.modifies_system:
            problems.append(f"{t.id}: fallback {fb.id} changes the system and {t.id} doesn't")
        if not t.needs_sink:
            problems.append(f"{t.id}: has a fallback but doesn't use @@sink@@")
    for t in lib.all():
        if t.fallback_only and t.needs_sink:
            problems.append(f"{t.id}: fallback_only techniques must not need the sink")
    if problems:
        raise LibraryError("; ".join(problems))


def load_library(directory: Path | str = TECHNIQUES_DIR) -> Library:
    """Load every ``*.yaml`` file in ``directory`` into a validated Library."""
    lib = Library()
    files = sorted(Path(directory).glob("*.yaml"))
    if not files:
        raise LibraryError(f"no technique files found in {directory}")
    for path in files:
        entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(entries, list):
            raise LibraryError(f"{path.name}: top level must be a list of techniques")
        for raw in entries:
            tech = parse_technique(raw)
            if tech.id in lib.techniques:
                raise LibraryError(f"duplicate technique id: {tech.id}")
            lib.techniques[tech.id] = tech
    check_fallbacks(lib)
    return lib


_cached: Library | None = None


def get_library() -> Library:
    """Return the bundled library, loaded once per process."""
    global _cached
    if _cached is None:
        _cached = load_library()
    return _cached
