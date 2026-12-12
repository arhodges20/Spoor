"""WinRM channel (WS-Management over HTTP 5985, NTLM, message encryption on).

Telemetry this produces on the target:
* a network logon (4624 type 3) from the Spoor host,
* ``cmd`` and ``powershell_encoded`` steps run as child processes of ``winrshost.exe`` /
  ``wsmprovhost.exe``,
* ``powershell`` steps run *inside* ``wsmprovhost.exe`` (a PSRP runspace), so look for them
  in script-block logging (4104) rather than process creation.
"""

from __future__ import annotations

import time

from ..crypto import Credentials
from .base import (
    FAILED,
    ExecTarget,
    Executor,
    Result,
    classify,
    encoded_command_line,
)

WINRM_PORT = 5985


class WinRMExecutor(Executor):
    channel = "winrm"

    def __init__(self, port: int = WINRM_PORT):
        self.port = port

    def client(self, target: ExecTarget, creds: Credentials, timeout: float):
        from pypsrp.client import Client  # imported lazily so tests never need a network stack

        username = f"{creds.domain}\\{creds.username}" if creds.domain else creds.username
        op_timeout = max(5, int(min(timeout, 60)) - 5)
        return Client(
            target.address,
            port=self.port,
            ssl=False,
            auth="ntlm",
            encryption="auto",  # NTLM message encryption: credentials and output aren't cleartext
            username=username,
            password=creds.password.reveal(),
            connection_timeout=15,
            operation_timeout=op_timeout,
            read_timeout=op_timeout + 10,
            reconnection_retries=0,
            no_proxy=True,  # lab traffic goes direct, never via a proxy
        )

    def _run(self, target, creds, shell, command, timeout, ok_exit_codes) -> Result:
        started = time.time()
        client = self.client(target, creds, timeout)
        if shell == "powershell":
            output, streams, had_errors = client.execute_ps(command)
            errors = "\n".join(str(e) for e in streams.error)
            text = "\n".join(filter(None, [output, errors]))
            exit_code = 1 if had_errors else 0
        else:
            line = encoded_command_line(command) if shell == "powershell_encoded" else command
            stdout, stderr, exit_code = client.execute_cmd(line)
            if stderr.startswith("#< CLIXML"):
                stderr = ""  # PowerShell progress records, not real errors
            text = "\n".join(filter(None, [stdout, stderr]))
        return Result(
            classify(exit_code, text, ok_exit_codes),
            exit_code=exit_code,
            output=text,
            started_at=started,
            finished_at=time.time(),
        )

    def map_exception(self, exc: Exception) -> Result:
        text = str(exc)
        if "401" in text or "Unauthorized" in text or type(exc).__name__ == "AuthenticationError":
            return Result(
                FAILED,
                error="WinRM authentication failed (401). Check the username/password; for a "
                "local account set LocalAccountTokenFilterPolicy=1 (Enable-SpoorTarget.ps1).",
            )
        return super().map_exception(exc)
