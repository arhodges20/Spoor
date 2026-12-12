"""Executor interface, the Result type, and helpers shared by every channel.

An executor runs **one** library command on **one** target over **one** channel and reports
what happened. Executors never raise into the scheduler: every failure becomes a Result with
a status. Statuses:

* ``done``        the command ran (exit code acceptable, or unknown over WMI)
* ``failed``      the command ran and failed, or auth/protocol errors
* ``blocked``     the command was stopped by AV/EDR, which is valid telemetry, not a tool bug
* ``unreachable`` couldn't connect (host down, port closed, timeout)
"""

from __future__ import annotations

import base64
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..crypto import Credentials

OUTPUT_LIMIT = 2048
DEFAULT_TIMEOUT = 90.0

DONE, FAILED, BLOCKED, UNREACHABLE = "done", "failed", "blocked", "unreachable"

# Phrases Windows / Defender / AMSI print when they stop something.
BLOCK_PATTERNS = re.compile(
    r"blocked by your antivirus"
    r"|This script contains malicious content"
    r"|Operation did not complete successfully because the file contains a virus"
    r"|has been blocked by your administrator"
    r"|ScriptContainedMaliciousContent"
    r"|Access is denied by (the )?(EDR|security)",
    re.IGNORECASE,
)

# Output that means the command itself failed even when we have no exit code (WMI).
ERROR_PATTERNS = re.compile(
    r"is not recognized as an internal or external command"
    r"|is not recognized as the name of a cmdlet"
    r"|FullyQualifiedErrorId",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ExecTarget:
    host: str  # what the user typed (hostname or IP)
    address: str  # the IP that just passed the scope check; we connect to exactly this


@dataclass
class Result:
    status: str
    exit_code: int | None = None
    output: str = ""
    error: str = ""
    started_at: float = field(default_factory=time.time)
    finished_at: float = field(default_factory=time.time)


def truncate(text: str, limit: int = OUTPUT_LIMIT) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated {len(text) - limit} chars]"


def encode_powershell(script: str) -> str:
    """Base64 of UTF-16LE, the format ``powershell.exe -EncodedCommand`` expects."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def encoded_command_line(script: str) -> str:
    return f"powershell.exe -NoProfile -EncodedCommand {encode_powershell(script)}"


def classify(exit_code: int | None, output: str, ok_exit_codes: tuple[int, ...] = (0,)) -> str:
    """Turn an exit code plus output into done / failed / blocked."""
    if BLOCK_PATTERNS.search(output or ""):
        return BLOCKED
    if exit_code is None:  # WMI gives us no exit code; fall back to the output
        return FAILED if ERROR_PATTERNS.search(output or "") else DONE
    return DONE if exit_code in ok_exit_codes else FAILED


def run_with_deadline(fn: Callable[[], Result], timeout: float) -> Result:
    """Run ``fn`` in a daemon thread and give up after ``timeout`` seconds.

    Network libraries don't always honour their own timeouts (DCOM in particular), so this
    is the backstop that keeps a hung host from wedging a scheduler worker.
    """
    started = time.time()
    box: dict[str, Result] = {}

    def target() -> None:
        try:
            box["result"] = fn()
        except Exception as exc:  # executors should catch everything; this is the last net
            box["result"] = Result(FAILED, error=f"{type(exc).__name__}: {exc}")

    thread = threading.Thread(target=target, daemon=True, name="spoor-exec")
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return Result(
            UNREACHABLE,
            error=f"timed out after {timeout:.0f}s",
            started_at=started,
            finished_at=time.time(),
        )
    return box["result"]


class Executor:
    """Base class. Subclasses implement ``_run``; callers use ``run``."""

    channel: str = ""

    def run(
        self,
        target: ExecTarget,
        creds: Credentials,
        shell: str,
        command: str,
        timeout: float = DEFAULT_TIMEOUT,
        ok_exit_codes: tuple[int, ...] = (0,),
    ) -> Result:
        def call() -> Result:
            try:
                return self._run(target, creds, shell, command, timeout, ok_exit_codes)
            except Exception as exc:
                return self.map_exception(exc)

        result = run_with_deadline(call, timeout + 15)
        result.output = truncate(result.output)
        result.error = truncate(result.error, 500)
        return result

    def _run(self, target, creds, shell, command, timeout, ok_exit_codes) -> Result:
        raise NotImplementedError

    def map_exception(self, exc: Exception) -> Result:
        """Translate a library exception into a Result. Never includes credentials."""
        text = f"{type(exc).__name__}: {exc}"
        lowered = text.lower()
        unreachable_markers = (
            "timed out",
            "timeout",
            "connection refused",
            "no route to host",
            "network is unreachable",
            "name or service not known",
            "failed to establish a new connection",
            "connectionerror",
            "connection reset",
            "host is down",
        )
        if isinstance(exc, ConnectionError | TimeoutError) or any(
            m in lowered for m in unreachable_markers
        ):
            return Result(UNREACHABLE, error=text)
        return Result(FAILED, error=text)


class FakeExecutor(Executor):
    """Records calls instead of touching a network. Used by tests (and handy for demos).

    ``responder(target, shell, command) -> Result`` lets a test choose the outcome.
    """

    def __init__(self, channel: str = "fake", responder=None, delay: float = 0.0):
        self.channel = channel
        self.responder = responder
        self.delay = delay
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def _run(self, target, creds, shell, command, timeout, ok_exit_codes) -> Result:
        with self._lock:
            self.calls.append(
                {"target": target, "account": creds.account, "shell": shell, "command": command}
            )
        if self.delay:
            time.sleep(self.delay)
        if self.responder:
            return self.responder(target, shell, command)
        return Result(DONE, exit_code=0, output="ok")
