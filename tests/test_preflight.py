import json

from spoor.crypto import Credentials, Secret
from spoor.executors.base import DONE, FAILED, FakeExecutor, Result
from spoor.preflight import POSTURE_SCRIPT, fix_script, run_preflight

CREDS = Credentials("u", Secret("p"))
NOW = 1_700_000_000.0


def posture(**over):
    data = {
        "utc": "2023-11-14T22:13:20Z",
        "scriptblock": 1,
        "cmdline": 1,
        "audit_process": "Success",
        "sysmon": "Sysmon64",
        "sysmon_status": "Running",
        "defender_rtp": "True",
    }
    data.update(over)
    return json.dumps(data)


def run(posture_json=None, winrm_ok=True, wmi_ok=True, ports=True, channels=("winrm", "wmi")):
    def winrm(target, shell, command):
        if command == POSTURE_SCRIPT:
            return Result(DONE, 0, posture_json or posture())
        return Result(
            DONE if winrm_ok else FAILED,
            0 if winrm_ok else 1,
            "lab\\u",
            error="" if winrm_ok else "401",
        )

    def wmi(target, shell, command):
        return Result(DONE if wmi_ok else FAILED, None, "lab\\u")

    return run_preflight(
        host="192.168.56.10",
        creds=CREDS,
        scope_cidrs=["192.168.56.0/24"],
        channels=list(channels),
        executors={"winrm": FakeExecutor(responder=winrm), "wmi": FakeExecutor(responder=wmi)},
        now=NOW,
        port_check=lambda a, p: ports,
        share_check=lambda a, c: (True, "ok"),
    )


def by_id(checks):
    return {c["id"]: c for c in checks}


def test_all_green():
    overall, checks = run()
    assert overall == "pass", checks
    assert by_id(checks)["clock"]["status"] == "pass"
    assert by_id(checks)["defender"]["status"] == "info"


def test_out_of_scope_fails_fast():
    overall, checks = run_preflight(
        host="8.8.8.8",
        creds=CREDS,
        scope_cidrs=["192.168.56.0/24"],
        channels=["winrm"],
        executors={},
        now=NOW,
    )
    assert overall == "fail" and checks[0]["id"] == "scope"


def test_clock_skew_and_logging_warn():
    overall, checks = run(posture(utc="2023-11-14T22:30:00Z", scriptblock=0, sysmon=""))
    c = by_id(checks)
    assert overall == "warn"
    assert c["clock"]["status"] == "warn" and c["scriptblock"]["status"] == "warn"
    assert c["sysmon"]["status"] == "warn"


def test_one_channel_down_is_warn_both_down_is_fail():
    assert run(wmi_ok=False)[0] == "warn"
    assert run(wmi_ok=False, channels=["winrm"])[0] in ("pass", "warn")
    assert run(winrm_ok=False, wmi_ok=False)[0] == "fail"
    assert run(ports=False)[0] == "fail"


def test_fix_script_only_includes_needed_sections():
    _, checks = run(posture(scriptblock=0))
    script = fix_script(checks, "192.168.56.2")
    assert "ScriptBlockLogging" in script and "Enable-PSRemoting" not in script
    _, checks = run()
    assert "Nothing to fix" in fix_script(checks, "192.168.56.2")
    assert "$SpoorHost = 'a''b'" in fix_script(checks, "a'b")
