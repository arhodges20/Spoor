import base64

from spoor.crypto import Credentials, Secret
from spoor.executors.base import (
    BLOCKED,
    DONE,
    FAILED,
    UNREACHABLE,
    ExecTarget,
    classify,
    encode_powershell,
    truncate,
)
from spoor.executors.winrm import WinRMExecutor
from spoor.executors.wmi import wmi_command_line

TARGET = ExecTarget("win10", "192.168.56.10")
CREDS = Credentials("spoor-svc", Secret("S3cret-pass!"), "")


def test_encoded_powershell_is_utf16le_base64():
    b64 = encode_powershell("whoami")
    assert base64.b64decode(b64).decode("utf-16-le") == "whoami"


def test_wmi_command_line_shapes():
    out = "__123.45"
    assert wmi_command_line("cmd", "whoami", out) == (
        "cmd.exe /Q /c whoami 1> \\\\127.0.0.1\\ADMIN$\\__123.45 2>&1"
    )
    ps = wmi_command_line("powershell", "Get-Process | Select-Object -First 1", out)
    assert 'powershell.exe -NoProfile -NonInteractive -Command "Get-Process' in ps
    enc = wmi_command_line("powershell_encoded", "whoami", out)
    assert "powershell.exe -NoProfile -EncodedCommand " + encode_powershell("whoami") in enc


def test_classify():
    assert classify(0, "ok") == DONE
    assert classify(1, "nope") == FAILED
    assert classify(1, "nope", (0, 1)) == DONE
    assert classify(1, "This script contains malicious content") == BLOCKED
    assert (
        classify(None, "Operation did not complete successfully because the file contains a virus")
        == BLOCKED
    )  # noqa: E501
    assert classify(None, "fine") == DONE
    assert classify(None, "'foo' is not recognized as an internal or external command") == FAILED


def test_truncate():
    assert truncate("x" * 10) == "x" * 10
    assert len(truncate("x" * 5000)) < 2100


class FakeStreams:
    error = []


class FakeClient:
    def __init__(self, calls):
        self.calls = calls

    def execute_cmd(self, line):
        self.calls.append(("cmd", line))
        return "out", "", 0

    def execute_ps(self, script):
        self.calls.append(("ps", script))
        return "psout", FakeStreams(), False


def test_winrm_dispatches_by_shell(monkeypatch):
    calls = []
    ex = WinRMExecutor()
    monkeypatch.setattr(ex, "client", lambda *a: FakeClient(calls))
    assert ex.run(TARGET, CREDS, "cmd", "whoami").status == DONE
    assert ex.run(TARGET, CREDS, "powershell", "Get-Process").status == DONE
    ex.run(TARGET, CREDS, "powershell_encoded", "whoami")
    assert calls[0] == ("cmd", "whoami")
    assert calls[1] == ("ps", "Get-Process")
    assert calls[2] == (
        "cmd",
        "powershell.exe -NoProfile -EncodedCommand " + encode_powershell("whoami"),
    )


def test_winrm_errors_mapped_without_leaking_password(monkeypatch):
    ex = WinRMExecutor()

    def boom(*a):
        raise ConnectionError("Connection refused")

    monkeypatch.setattr(ex, "client", boom)
    r = ex.run(TARGET, CREDS, "cmd", "whoami")
    assert r.status == UNREACHABLE

    def unauthorized(*a):
        raise RuntimeError("Bad HTTP response returned from server. Code 401")

    monkeypatch.setattr(ex, "client", unauthorized)
    r = ex.run(TARGET, CREDS, "cmd", "whoami")
    assert r.status == FAILED and "401" in r.error
    assert "S3cret-pass!" not in r.error + r.output


def test_hung_executor_times_out(monkeypatch):
    import time

    ex = WinRMExecutor()

    class Slow:
        def execute_cmd(self, line):
            time.sleep(5)

    monkeypatch.setattr(ex, "client", lambda *a: Slow())
    from spoor.executors import base

    r = base.run_with_deadline(lambda: ex._run(TARGET, CREDS, "cmd", "x", 1, (0,)), 0.2)
    assert r.status == UNREACHABLE and "timed out" in r.error
