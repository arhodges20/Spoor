"""Execution channels. Each maps a channel name to an Executor."""

from .base import BLOCKED, DONE, FAILED, UNREACHABLE, ExecTarget, Executor, FakeExecutor, Result


def default_executors() -> dict[str, Executor]:
    """The real channels, keyed by the name used in technique YAML and settings."""
    # v0.2: register beachhead, smb-service and remote-schtask channels here.
    from .winrm import WinRMExecutor
    from .wmi import WMIExecutor

    return {"winrm": WinRMExecutor(), "wmi": WMIExecutor()}


__all__ = [
    "BLOCKED",
    "DONE",
    "FAILED",
    "UNREACHABLE",
    "ExecTarget",
    "Executor",
    "FakeExecutor",
    "Result",
    "default_executors",
]
