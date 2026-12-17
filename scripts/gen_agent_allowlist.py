"""Regenerate the allowlist embedded in the agent, from the technique library.

    python scripts/gen_agent_allowlist.py

The agent only runs commands that exactly match a template in this allowlist (safety rule 1,
see spoor/agent/templates.py), so it must be regenerated whenever a technique's command or
cleanup changes. It also refreshes scripts/Uninstall-SpoorAgent.ps1, a copy of the packaged
uninstaller for people removing an agent by hand. A test fails if either is out of date.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from spoor.agent.templates import ALLOWLIST_BEGIN, ALLOWLIST_END, allowlist_block  # noqa: E402
from spoor.library import load_library  # noqa: E402

AGENT = ROOT / "spoor" / "agent" / "ps" / "agent.ps1"
UNINSTALL_SRC = ROOT / "spoor" / "agent" / "ps" / "Uninstall-SpoorAgent.ps1"
UNINSTALL_COPY = ROOT / "scripts" / "Uninstall-SpoorAgent.ps1"
BLOCK_RE = re.compile(re.escape(ALLOWLIST_BEGIN) + r".*?" + re.escape(ALLOWLIST_END), re.S)


def render_agent() -> str:
    text = AGENT.read_text(encoding="utf-8")
    if not BLOCK_RE.search(text):
        raise SystemExit(f"allowlist markers not found in {AGENT}")
    block = allowlist_block(load_library())
    return BLOCK_RE.sub(lambda _: block, text, count=1)


if __name__ == "__main__":
    AGENT.write_text(render_agent(), encoding="utf-8", newline="\n")
    UNINSTALL_COPY.write_bytes(UNINSTALL_SRC.read_bytes())
    print(f"wrote {AGENT.relative_to(ROOT)} and {UNINSTALL_COPY.relative_to(ROOT)}")
