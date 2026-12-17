"""The agent's allowlist and the command verifier (safety rule 1, end to end).

The server only ever sends an agent a technique ID plus that technique's YAML command with the
generator's placeholders filled in. The agent does not trust that: it carries a copy of every
template (generated from the YAML at build time, see ``scripts/gen_agent_allowlist.py``) and
runs a command only if it is *exactly* a legal fill of the template for that technique.

A template becomes a regular expression by escaping every literal character and replacing each
placeholder with a narrow character class::

    @@name@@  ->  [A-Za-z0-9]{4,32}
    @@hex@@   ->  [0-9a-f]{8}
    @@sink@@  ->  the agent's enrolled sink URL, exactly

and the whole command must match (``fullmatch``). Nothing can be appended, prepended or
injected, because every character outside a placeholder is a fixed literal and the placeholder
classes contain no spaces, quotes or shell metacharacters. The server runs the same check
before handing a step out (defence in depth). ``agent.ps1`` implements the same algorithm
(``Test-SpoorCommand``) and its Pester tests use the same accept/reject cases.
"""

from __future__ import annotations

import json
import re

from ..library import PLACEHOLDER_RE, Library

# Character classes for each placeholder. Keep in sync with agent.ps1 ($SpoorPlaceholderClass).
PLACEHOLDER_CLASSES = {
    "name": "[A-Za-z0-9]{4,32}",
    "hex": "[0-9a-f]{8}",
}
# What @@sink@@ may be: a plain http(s) URL with no quotes, spaces or shell metacharacters, so
# substituting it can never change a command's structure. Keep in sync with agent.ps1
# ($SpoorSinkUrlPattern), which also refuses to enroll against a URL that doesn't match.
SINK_URL_PATTERN = (
    r"https?://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*/?"
)
SINK_URL_RE = re.compile(SINK_URL_PATTERN)
SHELLS = ("cmd", "powershell", "powershell_encoded")
PHASES = ("run", "cleanup")  # which of a technique's templates a step uses

ALLOWLIST_BEGIN = (
    "# --- BEGIN GENERATED ALLOWLIST (scripts/gen_agent_allowlist.py; do not edit) ---"
)
ALLOWLIST_END = "# --- END GENERATED ALLOWLIST ---"


def build_allowlist(library: Library) -> dict[str, dict]:
    """technique id -> {"shell", "run", "cleanup"} for every technique in the library."""
    return {
        t.id: {"shell": t.shell, "run": t.command, "cleanup": t.cleanup}
        for t in sorted(library.all(), key=lambda t: t.id)
    }


def allowlist_json(library: Library) -> str:
    """The allowlist as embedded in agent.ps1 (stable formatting, so staleness is a diff)."""
    text = json.dumps(build_allowlist(library), indent=1, sort_keys=True, ensure_ascii=True)
    # It is embedded in a PowerShell single-quoted here-string, which ends at a line that
    # starts with '@. JSON produced this way never starts a line with a quote, but check.
    if any(line.startswith("'@") for line in text.splitlines()):
        raise ValueError("allowlist JSON would terminate the here-string")
    return text


def allowlist_block(library: Library) -> str:
    body = allowlist_json(library)
    return f"{ALLOWLIST_BEGIN}\n$SpoorAllowlistJson = @'\n{body}\n'@\n{ALLOWLIST_END}"


def normalise_sink(sink_url: str) -> str:
    return sink_url.rstrip("/")


def template_pattern(template: str, sink_url: str) -> re.Pattern[str]:
    """Compile a template into an anchored pattern that matches only legal fills."""
    parts = PLACEHOLDER_RE.split(template)  # literal, name, literal, name, ..., literal
    out: list[str] = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            out.append(re.escape(part))
        elif part == "sink":
            out.append(re.escape(normalise_sink(sink_url)))
        elif part in PLACEHOLDER_CLASSES:
            out.append(PLACEHOLDER_CLASSES[part])
        else:
            raise ValueError(f"unknown placeholder @@{part}@@")
    return re.compile("".join(out))


def check_command(
    allowlist: dict[str, dict],
    *,
    technique_id: str,
    phase: str,
    shell: str,
    command: str,
    sink_url: str,
) -> str | None:
    """None if ``command`` is a legal fill of the technique's template, else the reason."""
    entry = allowlist.get(technique_id)
    if entry is None:
        return f"unknown technique {technique_id!r}"
    if phase not in PHASES:
        return f"unknown phase {phase!r}"
    template = entry.get(phase)
    if not template:
        return f"{technique_id} has no {phase} command"
    if shell not in SHELLS or shell != entry["shell"]:
        return f"shell {shell!r} does not match the technique ({entry['shell']})"
    if not isinstance(command, str):
        return "command is not text"
    if not SINK_URL_RE.fullmatch(sink_url):
        return "the enrolled sink URL is not a plain http(s) URL"
    if template_pattern(template, sink_url).fullmatch(command) is None:
        return "command does not match the technique's template"
    return None
