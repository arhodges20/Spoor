"""Execution modes: how a target's steps reach it.

* ``agentless`` (v0.1): Spoor pushes each command over WinRM or WMI. Needs inbound remoting on
  the target; telemetry shows real remote execution (wsmprovhost.exe / WmiPrvSE.exe parents,
  network logons).
* ``agent``: a PowerShell agent on the target pulls signed tasks from Spoor and runs them
  locally. Needs one outbound port (target -> Spoor); telemetry shows a local implant
  (powershell.exe parent).

Everything else (generator, answer key, cleanup, pause, kill switch, scope guard) is the same
in both modes. See docs/design/agent-mode.md.
"""

from __future__ import annotations

AGENTLESS = "agentless"
AGENT = "agent"
MODES: tuple[str, ...] = (AGENT, AGENTLESS)

# New targets default to agent mode (easiest setup). Targets created before modes existed are
# migrated to agentless, because that is how they were already set up.
DEFAULT_MODE = AGENT

# The answer-key channel for steps an agent ran. Agentless steps keep "winrm" / "wmi".
AGENT_CHANNEL = "agent"

# How the agent runs on the target.
RUN_AS_SERVICE_ACCOUNT = "spoor-agent"  # dedicated local admin, denied interactive/RDP logon
RUN_AS_SYSTEM = "SYSTEM"
RUN_AS_CHOICES: tuple[str, ...] = (RUN_AS_SERVICE_ACCOUNT, RUN_AS_SYSTEM)

MODE_LABELS = {AGENT: "Agent", AGENTLESS: "Agentless"}
