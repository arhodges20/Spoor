"""How the agent starts each shell. ``agent.ps1`` (Get-SpoorLaunch) builds the same lines.

Every step runs as a child process of the agent's ``powershell.exe``, so the telemetry shows a
local implant spawning children: that is what agent mode is meant to look like. The library
guarantees PowerShell commands contain no double quotes, so the ``-Command "..."`` wrapping is
safe (the WMI channel relies on the same guarantee).
"""

from __future__ import annotations

from ..executors.base import encoded_command_line


def agent_command_line(shell: str, command: str) -> str:
    if shell == "powershell_encoded":
        return encoded_command_line(command)
    if shell == "powershell":
        return f'powershell.exe -NoProfile -NonInteractive -Command "{command}"'
    return f"cmd.exe /c {command}"
