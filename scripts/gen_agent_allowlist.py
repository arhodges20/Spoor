"""Regenerate the agent's generated files from the technique library.

    python scripts/gen_agent_allowlist.py

Writes:

- the allowlist embedded in ``spoor/agent/ps/agent.ps1``. The agent only runs commands that
  exactly match a template in it (safety rule 1, see spoor/agent/templates.py), so it must be
  regenerated whenever a technique's command or cleanup changes;
- ``scripts/Uninstall-SpoorAgent.ps1``, a copy of the packaged uninstaller for people removing
  an agent by hand;
- ``tests/agent/vectors.json``, accept/reject cases computed by the Python implementation. The
  Pester tests (tests/agent/Agent.Tests.ps1) run the PowerShell agent against the same cases, so
  the two implementations can't drift apart.

A test fails if any of these is out of date.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from spoor.agent.launch import agent_command_line  # noqa: E402
from spoor.agent.protocol import request_mac, response_mac  # noqa: E402
from spoor.agent.templates import (  # noqa: E402
    ALLOWLIST_BEGIN,
    ALLOWLIST_END,
    PLACEHOLDER_CLASSES,
    SINK_URL_PATTERN,
    SINK_URL_RE,
    allowlist_block,
    build_allowlist,
    check_command,
)
from spoor.generator import CampaignSettings, generate  # noqa: E402
from spoor.library import load_library  # noqa: E402

AGENT = ROOT / "spoor" / "agent" / "ps" / "agent.ps1"
UNINSTALL_SRC = ROOT / "spoor" / "agent" / "ps" / "Uninstall-SpoorAgent.ps1"
UNINSTALL_COPY = ROOT / "scripts" / "Uninstall-SpoorAgent.ps1"
VECTORS = ROOT / "tests" / "agent" / "vectors.json"
BLOCK_RE = re.compile(re.escape(ALLOWLIST_BEGIN) + r".*?" + re.escape(ALLOWLIST_END), re.S)

VECTOR_KEY = "dGVzdC12ZWN0b3Itc2VjcmV0LW5vdC1hLXJlYWwtb25l"  # a test key, not a real secret
VECTOR_SINK = "http://192.168.56.2:8000/sink"

# Each turns a genuine command into something the verifier must refuse.
INJECTIONS = {
    "semicolon": lambda c: c + " ; calc",
    "ampersand": lambda c: c + " & calc.exe",
    "pipe": lambda c: c + " | iex",
    "subexpression": lambda c: c + " $(calc)",
    "backticks": lambda c: c + " `calc`",
    "extra-arg": lambda c: c + " -ExtraArg 1",
    "newline": lambda c: c + "\ncalc.exe",
    "trailing-newline": lambda c: c + "\n",
    "prefix": lambda c: "calc.exe & " + c,
    "truncated": lambda c: c[:-1],
    "case-changed": lambda c: c.swapcase(),
}

SINK_URLS = {
    "http://192.168.56.2:8000/sink": True,
    "http://192.168.56.2:8000/sink/": True,
    "http://[fd00::5]:8000/sink": True,
    "https://spoor-lab.invalid/sink": True,
    "http://10.0.0.5/sink": True,
    "": False,
    "192.168.56.2:8000/sink": False,
    "ftp://192.168.56.2/sink": False,
    'http://192.168.56.2:8000/sink"': False,
    "http://192.168.56.2:8000/sink'": False,
    "http://192.168.56.2:8000/sink calc": False,
    "http://192.168.56.2:8000/sink;calc": False,
    "http://192.168.56.2:8000/sink?x=1": False,
    "http://192.168.56.2:8000/$(calc)": False,
    "http://192.168.56.2:8000/`calc`": False,
    "http://192.168.56.2:8000/sink\n": False,
    "http://user@192.168.56.2/sink": False,
}


def render_agent() -> str:
    text = AGENT.read_text(encoding="utf-8")
    if not BLOCK_RE.search(text):
        raise SystemExit(f"allowlist markers not found in {AGENT}")
    block = allowlist_block(load_library())
    return BLOCK_RE.sub(lambda _: block, text, count=1)


def _command_case(allow, technique_id, phase, shell, command, sink=VECTOR_SINK, why="genuine"):
    reason = check_command(
        allow, technique_id=technique_id, phase=phase, shell=shell, command=command, sink_url=sink
    )
    case = {
        "why": why,
        "technique_id": technique_id,
        "phase": phase,
        "shell": shell,
        "command": command,
        "sink": sink,
        "ok": reason is None,
    }
    if reason is None:
        case["launch"] = agent_command_line(shell, command)
    return case


def build_vectors() -> dict:
    library = load_library()
    allow = build_allowlist(library)
    settings = CampaignSettings(allow_system_changes=True, noise=1.0, sink_url=VECTOR_SINK)
    key = VECTOR_KEY.encode("ascii")

    requests = []
    responses = []
    bodies = ["", "{}", '{"step_id":7,"outcome":"ran"}', '{"note":"caf\u00e9 \u2713"}']
    for i, body in enumerate(bodies):
        raw = body.encode("utf-8")
        ts, nonce = str(1_700_000_000 + i), f"{i:02x}" * 16
        for method, path in (("POST", "/agent/v1/poll"), ("POST", "/agent/v1/result?retry=1")):
            requests.append(
                {"ts": ts, "nonce": nonce, "method": method, "path": path, "body": body,
                 "mac": request_mac(key, ts, nonce, method, path, raw)}
            )  # fmt: skip
        for status in (200, 410):
            responses.append(
                {"ts": ts, "nonce": nonce, "status": status, "body": body,
                 "mac": response_mac(key, ts, nonce, status, raw)}
            )  # fmt: skip

    commands = []
    seen: set[tuple[str, str]] = set()
    for seed in range(60):
        plan = generate(library, settings, [{"id": 1, "mode": "agent"}], seed=seed)
        for step in plan.steps:
            phase = "cleanup" if step.is_cleanup else "run"
            if (step.technique_id, phase) in seen:
                continue
            seen.add((step.technique_id, phase))
            commands.append(
                _command_case(allow, step.technique_id, phase, step.shell, step.command)
            )
    genuine = list(commands)
    for i, (why, mutate) in enumerate(INJECTIONS.items()):
        for base in genuine[i :: len(INJECTIONS)][:6]:
            commands.append(
                _command_case(allow, base["technique_id"], base["phase"], base["shell"],
                              mutate(base["command"]), why=why)
            )  # fmt: skip
    first = genuine[0]
    with_sink = next(c for c in genuine if VECTOR_SINK in c["command"])
    other_shell = next(s for s in ("cmd", "powershell") if s != first["shell"])
    for why, changes in {
        "unknown-technique": {"technique_id": "not-a-technique"},
        "technique-case": {"technique_id": first["technique_id"].upper()},
        "unknown-phase": {"phase": "setup"},
        "wrong-shell": {"shell": other_shell},
        "other-sink": {"sink": "http://10.9.9.9:8000/sink"},
        "unsafe-sink": {"sink": 'http://192.168.56.2:8000/sink"'},
    }.items():
        base = with_sink if "sink" in why else first
        args = {k: base[k] for k in ("technique_id", "phase", "shell", "command", "sink")}
        commands.append(_command_case(allow, **(args | changes), why=why))

    return {
        "comment": "Generated by scripts/gen_agent_allowlist.py; do not edit.",
        "key": VECTOR_KEY,
        "sink": VECTOR_SINK,
        "placeholder_classes": PLACEHOLDER_CLASSES,
        "sink_url_pattern": SINK_URL_PATTERN,
        "request_macs": requests,
        "response_macs": responses,
        "commands": commands,
        "sink_urls": [{"url": url, "ok": bool(SINK_URL_RE.fullmatch(url))} for url in SINK_URLS],
    }


def vectors_json() -> str:
    vectors = build_vectors()
    for case in vectors["sink_urls"]:  # the table above is the spec; the regex must agree
        assert case["ok"] == SINK_URLS[case["url"]], case
    for case in vectors["commands"]:  # every mutation must be refused, every genuine fill run
        assert case["ok"] == (case["why"] == "genuine"), case
    return json.dumps(vectors, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    AGENT.write_text(render_agent(), encoding="utf-8", newline="\n")
    UNINSTALL_COPY.write_bytes(UNINSTALL_SRC.read_bytes())
    VECTORS.parent.mkdir(parents=True, exist_ok=True)
    VECTORS.write_text(vectors_json(), encoding="utf-8", newline="\n")
    for path in (AGENT, UNINSTALL_COPY, VECTORS):
        print(f"wrote {path.relative_to(ROOT)}")
