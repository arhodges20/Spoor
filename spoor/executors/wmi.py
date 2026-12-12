"""WMI channel, with the same semantics as Impacket's ``wmiexec.py``.

How it works (and what a defender sees):
1. SMB login to the target (445) and DCOM/RPC (135 + a dynamic port), both as network logons.
2. ``Win32_Process.Create`` runs
   ``cmd.exe /Q /c <command> 1> \\\\127.0.0.1\\ADMIN$\\__<timestamp> 2>&1``.
   The process's parent is ``WmiPrvSE.exe``, the classic wmiexec fingerprint.
3. Spoor reads the output file back over SMB (ADMIN$) and deletes it.

WMI returns no exit code for the process, so the result status comes from the output
(error and AV-block phrases); ``exit_code`` is left empty.
"""

from __future__ import annotations

import contextlib
import time

from .base import (
    FAILED,
    UNREACHABLE,
    Executor,
    Result,
    classify,
    encoded_command_line,
)

OUTPUT_SHARE = "ADMIN$"
POLL_INTERVAL = 1.0


def wmi_command_line(shell: str, command: str, output_file: str) -> str:
    """Build the exact command line Win32_Process.Create receives."""
    if shell == "powershell_encoded":
        inner = encoded_command_line(command)
    elif shell == "powershell":
        # Library validation guarantees no double quotes, so this wrapping is safe.
        inner = f'powershell.exe -NoProfile -NonInteractive -Command "{command}"'
    else:
        inner = command
    return f"cmd.exe /Q /c {inner} 1> \\\\127.0.0.1\\{OUTPUT_SHARE}\\{output_file} 2>&1"


class WMIExecutor(Executor):
    channel = "wmi"

    def _run(self, target, creds, shell, command, timeout, ok_exit_codes) -> Result:
        # Imported lazily: Impacket is heavy and tests never need it.
        from impacket.dcerpc.v5.dcom import wmi
        from impacket.dcerpc.v5.dcomrt import DCOMConnection
        from impacket.dcerpc.v5.dtypes import NULL
        from impacket.smbconnection import SMBConnection

        started = time.time()
        deadline = started + timeout
        output_file = f"__{started:.5f}"
        password = creds.password.reveal()

        smb = SMBConnection(target.address, target.address, timeout=15)
        dcom = None
        try:
            smb.login(creds.username, password, creds.domain)
            dcom = DCOMConnection(
                target.address,
                creds.username,
                password,
                creds.domain,
                oxidResolver=True,
            )
            iface = dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
            login = wmi.IWbemLevel1Login(iface)
            services = login.NTLMLogin("//./root/cimv2", NULL, NULL)
            login.RemRelease()
            win32_process, _ = services.GetObject("Win32_Process")
            win32_process.Create(wmi_command_line(shell, command, output_file), "C:\\", None)

            text = self._read_output(smb, output_file, deadline)
            if text is None:
                return Result(
                    UNREACHABLE,
                    error=f"no output file after {timeout:.0f}s (command may still be running)",
                    started_at=started,
                    finished_at=time.time(),
                )
            return Result(
                classify(None, text, ok_exit_codes),
                exit_code=None,
                output=text,
                started_at=started,
                finished_at=time.time(),
            )
        finally:
            if dcom is not None:
                with contextlib.suppress(Exception):
                    dcom.disconnect()
            with contextlib.suppress(Exception):
                smb.logoff()

    @staticmethod
    def _read_output(smb, output_file: str, deadline: float) -> str | None:
        """Poll ADMIN$ until cmd.exe releases the output file, then read and delete it."""
        chunks: list[bytes] = []
        while time.time() < deadline:
            try:
                chunks.clear()
                smb.getFile(OUTPUT_SHARE, output_file, chunks.append)
            except Exception as exc:
                msg = str(exc)
                if "STATUS_SHARING_VIOLATION" in msg or "STATUS_OBJECT_NAME_NOT_FOUND" in msg:
                    time.sleep(POLL_INTERVAL)  # still running, or not created yet
                    continue
                raise
            with contextlib.suppress(Exception):
                smb.deleteFile(OUTPUT_SHARE, output_file)
            return b"".join(chunks).decode("cp437", errors="replace")
        return None

    def map_exception(self, exc: Exception) -> Result:
        text = str(exc)
        if "rpc_s_access_denied" in text or "E_ACCESSDENIED" in text:
            return Result(
                FAILED,
                error="WMI access denied (rpc_s_access_denied). The account needs local admin; "
                "for local accounts set LocalAccountTokenFilterPolicy=1.",
            )
        if "STATUS_LOGON_FAILURE" in text:
            return Result(FAILED, error="SMB logon failed: check the username/password/domain.")
        if "STATUS_ACCESS_DENIED" in text or "STATUS_BAD_NETWORK_NAME" in text:
            return Result(FAILED, error=f"ADMIN$ share not accessible: {text}")
        return super().map_exception(exc)
