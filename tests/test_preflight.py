"""Preflight v2: hop classification, blame, login diagnosis, reverse path, fixes.

Nothing here touches a network: TCP connects go through fake probes or a fake connector, and
WinRM/WMI through FakeExecutor.
"""

import errno
import json
import re

import pytest

from spoor.crypto import Credentials, Secret
from spoor.executors.base import DONE, FAILED, FakeExecutor, Result
from spoor.hops import (
    CONNECTED,
    REFUSED,
    TIMEOUT,
    UNREACHABLE,
    Link,
    Path,
    SpoorSide,
    probe_tcp,
    spoor_checks,
    spoor_host_fix,
)
from spoor.preflight import (
    POSTURE_SCRIPT,
    SmbProbe,
    fix_script,
    run_preflight,
)

CREDS = Credentials("u", Secret("p"))
DOMAIN_CREDS = Credentials("u", Secret("p"), "LAB")
NOW = 1_700_000_000.0
HOST = "192.168.56.10"
SPOOR = SpoorSide("192.168.56.2", 8000, container_ips=["172.18.0.2"])
ALL_UP = {5985: CONNECTED, 445: CONNECTED, 135: CONNECTED}
ADMIN = SmbProbe(True, True)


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


class Lab:
    """A fake target: which ports answer, how logins go, what the reverse path sees."""

    def __init__(
        self,
        ports=None,
        winrm_ok=True,
        winrm_error="",
        wmi_ok=True,
        smb=ADMIN,
        reverse="ok",
        hit=True,
        posture_json=None,
    ):
        self.ports = dict(ALL_UP if ports is None else ports)
        self.winrm_ok, self.winrm_error, self.wmi_ok = winrm_ok, winrm_error, wmi_ok
        self.smb, self.reverse, self.hit = smb, reverse, hit
        self.posture_json = posture_json or posture()
        self.tokens: list[str] = []
        self.winrm = FakeExecutor(responder=self.respond_winrm)
        self.wmi = FakeExecutor(responder=self.respond_wmi)

    def respond_any(self, command):
        if command == POSTURE_SCRIPT:
            return Result(DONE, 0, self.posture_json)
        m = re.search(r"/sink/preflight/([0-9a-f]{16})", command)
        if m:
            self.tokens.append(m.group(1))
            return Result(DONE, 0, json.dumps({"result": self.reverse, "detail": "x"}))
        return None

    def respond_winrm(self, target, shell, command):
        if not self.winrm_ok:
            return Result(FAILED, error=self.winrm_error or "WinRM authentication failed (401).")
        return self.respond_any(command) or Result(DONE, 0, "lab\\u")

    def respond_wmi(self, target, shell, command):
        if not self.wmi_ok:
            return Result(FAILED, error="rpc_s_access_denied")
        if shell == "powershell_encoded":  # the reverse/posture probes, sent encoded over WMI
            return self.respond_any(command) or Result(DONE, None, "")
        return Result(DONE, None, "lab\\u")

    def run(self, host=HOST, creds=CREDS, channels=("winrm", "wmi"), spoor=SPOOR, **kw):
        return run_preflight(
            host=host,
            creds=creds,
            scope_cidrs=["192.168.56.0/24"],
            channels=list(channels),
            executors={"winrm": self.winrm, "wmi": self.wmi},
            now=NOW,
            spoor=spoor,
            resolver=kw.pop("resolver", lambda name: [HOST]),
            port_probe=lambda addr, port: self.ports[port],
            smb_probe=lambda addr, creds: self.smb,
            sink_hit=lambda token: self.hit and token in self.tokens,
            **kw,
        )


def by_id(report):
    return {c.id: c for c in report.checks}


def fix(report, fid):
    return next(f for f in report.fixes if f.id == fid)


def code(report, fid):
    return "\n".join(s.code for s in fix(report, fid).snippets)


# ---------------------------------------------------------------------- TCP probe
def raising(exc):
    def connect(addr, timeout):
        raise exc

    return connect


@pytest.mark.parametrize(
    ("exc", "want"),
    [
        (ConnectionRefusedError(), REFUSED),
        (TimeoutError(), TIMEOUT),
        (OSError(errno.ETIMEDOUT, "timed out"), TIMEOUT),
        (OSError(errno.EHOSTUNREACH, "no route to host"), UNREACHABLE),
        (OSError(errno.ENETUNREACH, "network unreachable"), UNREACHABLE),
        (OSError(errno.EACCES, "permission denied"), "error"),
    ],
)
def test_tcp_probe_classifies_how_the_connect_ended(exc, want):
    assert probe_tcp(HOST, 5985, connect=raising(exc)) == want


def test_tcp_probe_connected_closes_the_socket():
    class Sock:
        closed = False

        def close(self):
            self.closed = True

    sock = Sock()
    assert probe_tcp(HOST, 5985, connect=lambda addr, timeout: sock) == CONNECTED
    assert sock.closed


def test_hop_diagram_text():
    p = Path("WinRM 5985", ["Spoor (10.10.20.5)", "network", "win11-1:5985"],
             [Link("pass"), Link("fail", "timeout")])  # fmt: skip
    assert p.to_text() == "Spoor (10.10.20.5) ──✓──▶ network ──✗ timeout──▶ win11-1:5985"


# ---------------------------------------------------------------------- all green
def test_all_green():
    lab = Lab()
    report = lab.run()
    assert report.status == "pass", report.verdict
    assert report.verdict.where == "none" and report.verdict.text.startswith("Ready")
    assert report.sink_reachable is True and report.fixes == []
    rows = by_id(report)
    for cid in ("scope", "port_5985", "port_445", "port_135", "credentials", "winrm_exec",
                "admin_share", "wmi_exec", "reverse", "clock"):  # fmt: skip
        assert rows[cid].status == "pass", (cid, rows[cid])
    texts = [p.to_text() for p in report.paths]
    assert "Spoor (192.168.56.2) ──✓──▶ network ──✓ connected──▶ 192.168.56.10:5985" in texts
    assert f"{HOST} ──✓──▶ network ──✓ reached──▶ Spoor sink (192.168.56.2:8000)" in texts
    assert report.to_dict()["v"] == 2


# ---------------------------------------------------------------------- hop blame
def test_host_firewall_is_blamed_when_another_port_answers():
    lab = Lab(ports={5985: TIMEOUT, 445: CONNECTED, 135: CONNECTED})
    report = lab.run(channels=("winrm",))
    row = by_id(report)["port_5985"]
    assert row.status == "fail" and row.where == "target"
    assert "its firewall drops this one" in row.detail
    assert report.verdict.where == "target"
    assert "is up (TCP 445/135 answered)" in report.verdict.text
    assert "its firewall drops TCP 5985" in report.verdict.text
    texts = [p.to_text() for p in report.paths]
    assert "Spoor (192.168.56.2) ──✓──▶ network ──✗ timeout──▶ 192.168.56.10:5985" in texts
    snippet = code(report, "target_firewall")
    assert "-LocalPort 5985 -RemoteAddress $Spoor" in snippet and "'192.168.56.2'" in snippet
    assert "Enable-PSRemoting" not in snippet  # it was dropped, not refused
    assert "Spoor SMB" not in snippet  # only what failed


def test_refused_port_means_the_service_is_off():
    lab = Lab(ports={5985: REFUSED, 445: CONNECTED, 135: CONNECTED})
    report = lab.run(channels=("winrm",))
    assert "refused" in by_id(report)["port_5985"].detail
    assert "5985 is refused" in report.verdict.text
    assert "Enable-PSRemoting" in code(report, "target_firewall")
    assert "──✗ refused──▶" in report.paths[0].to_text()


def test_nothing_answers_blames_the_network():
    lab = Lab(ports={5985: TIMEOUT, 445: TIMEOUT, 135: TIMEOUT})
    report = lab.run()
    assert report.status == "fail"
    assert report.verdict.where == "network"
    assert report.verdict.text.startswith("Nothing reaches 192.168.56.10")
    assert "between Spoor (192.168.56.2)" in report.verdict.text
    assert "the host is on" in report.verdict.text
    assert by_id(report)["port_5985"].where == "network"
    assert report.paths[0].to_text().endswith("──✗ timeout──▶ network ──?──▶ 192.168.56.10:5985")
    table = fix(report, "network_rules").table
    assert table == [
        {
            "direction": "Spoor → target",
            "source": "192.168.56.2",
            "destination": HOST,
            "protocol": "TCP",
            "ports": "135, 445, 5985, 49152-65535",
            "purpose": "Run techniques (agentless: WinRM / WMI + SMB)",
        }
    ]
    assert "VLAN" in fix(report, "network_rules").note
    assert not any(f.id == "target_firewall" for f in report.fixes)
    assert lab.winrm.calls == [] and lab.wmi.calls == []  # no login attempt


def test_unreachable_is_the_network_too():
    lab = Lab(ports={5985: UNREACHABLE, 445: UNREACHABLE, 135: UNREACHABLE})
    report = lab.run()
    assert report.verdict.where == "network"
    assert "──✗ unreachable──▶ network ──?──▶" in report.paths[0].to_text()


def test_unneeded_port_is_info_not_failure():
    lab = Lab(ports={5985: CONNECTED, 445: CONNECTED, 135: TIMEOUT}, wmi_ok=False)
    report = lab.run(channels=("winrm",))
    row = by_id(report)["port_135"]
    assert row.status == "info" and "not needed" in row.detail
    assert report.status == "pass"


def test_name_resolution_failure_stops_early():
    def resolver(name):
        raise OSError("Name or service not known")

    lab = Lab()
    report = lab.run(host="win11-1.lab", resolver=resolver)
    assert report.status == "fail" and report.verdict.where == "dns"
    assert "can't resolve win11-1.lab" in report.verdict.text
    assert [c.id for c in report.checks] == ["dns"]


def test_hostname_is_resolved_then_scope_checked():
    lab = Lab()
    report = lab.run(host="win11-1.lab")
    assert by_id(report)["dns"].detail == "win11-1.lab → 192.168.56.10"
    assert report.status == "pass"


def test_out_of_scope_fails_fast():
    lab = Lab()
    report = lab.run(host="10.0.0.5")
    assert report.status == "fail" and report.verdict.where == "scope"
    assert by_id(report)["scope"].status == "fail"
    assert lab.winrm.calls == [] and lab.wmi.calls == []


# ---------------------------------------------------------------------- the login
def test_wrong_password():
    refused = SmbProbe(False, False, "SessionError: code: 0xc000006d - STATUS_LOGON_FAILURE")
    lab = Lab(winrm_ok=False, wmi_ok=False, smb=refused)
    report = lab.run()
    row = by_id(report)["credentials"]
    assert row.status == "fail" and row.where == "account"
    assert "rejected the username or password for .\\u" in row.detail
    assert report.verdict.where == "account"
    assert not any(f.id == "account" for f in report.fixes)  # the fix is the password
    assert lab.wmi.calls == []  # don't hammer a wrong password over a second channel


def test_local_admin_blocked_by_uac_remote_restrictions():
    lab = Lab(winrm_ok=False, wmi_ok=False,
              smb=SmbProbe(True, False, "SessionError: STATUS_ACCESS_DENIED"))  # fmt: skip
    report = lab.run()
    text = report.verdict.text
    assert "password for .\\u is right" in text and "UAC remote restrictions" in text
    snippet = code(report, "account")
    assert "Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'u'" in snippet
    assert "LocalAccountTokenFilterPolicy" in snippet


def test_domain_account_that_isnt_admin():
    lab = Lab(winrm_ok=False, wmi_ok=False,
              smb=SmbProbe(True, False, "SessionError: STATUS_ACCESS_DENIED"))  # fmt: skip
    report = lab.run(creds=DOMAIN_CREDS)
    assert report.verdict.text == (
        "The password for LAB\\u is right, but it isn't a local administrator on 192.168.56.10."
    )
    snippet = code(report, "account")
    assert "-Member 'LAB\\u'" in snippet
    assert "LocalAccountTokenFilterPolicy" not in snippet  # UAC filtering only hits local accounts


def test_account_problem_is_named():
    lab = Lab(winrm_ok=False, wmi_ok=False,
              smb=SmbProbe(False, False, "SessionError: STATUS_ACCOUNT_DISABLED"))  # fmt: skip
    report = lab.run()
    assert "the account is disabled" in by_id(report)["credentials"].detail


def test_winrm_401_without_smb_is_reported_as_ambiguous():
    lab = Lab(ports={5985: CONNECTED, 445: TIMEOUT, 135: TIMEOUT}, winrm_ok=False)
    report = lab.run(channels=("winrm",))
    text = by_id(report)["credentials"].detail
    assert "wrong password, or an account that isn't an administrator" in text
    assert "Open TCP 445" in text


def test_admin_share_missing():
    lab = Lab(winrm_ok=True, smb=SmbProbe(True, False, "SessionError: STATUS_BAD_NETWORK_NAME"))
    report = lab.run()
    row = by_id(report)["admin_share"]
    assert row.status == "fail" and row.where == "target" and "turned off" in row.detail
    assert "AutoShareWks" in fix_script([c.to_dict() for c in report.checks], "192.168.56.2")


def test_one_channel_down_is_warn_both_down_is_fail():
    assert Lab(wmi_ok=False).run().status == "warn"
    assert Lab(winrm_ok=False, wmi_ok=False, smb=SmbProbe(True, True)).run().status == "fail"


# ---------------------------------------------------------------------- reverse path
def test_reverse_path_blocked_at_the_spoor_host():
    lab = Lab(reverse="timeout", hit=False)
    report = lab.run()
    assert report.status == "warn"  # campaigns still run: the sink fallback takes over
    assert report.sink_reachable is False
    assert report.verdict.where == "spoor"
    assert "drops inbound TCP 8000" in report.verdict.text
    assert "offline variants" in report.verdict.text
    want = f"{HOST} ──✗ timeout──▶ network ──?──▶ Spoor sink (192.168.56.2:8000)"
    assert want in [p.to_text() for p in report.paths]
    snippet = code(report, "spoor_host_firewall")
    assert "-LocalPort 8000 -RemoteAddress '192.168.56.10'" in snippet
    assert "DOCKER-USER -p tcp -s 192.168.56.10 -m conntrack --ctorigdstport 8000" in snippet
    assert "ufw allow proto tcp from 192.168.56.10 to any port 8000" in snippet
    assert fix(report, "network_rules").table[0]["direction"] == "target → Spoor"


def test_reverse_path_answered_by_someone_else():
    report = Lab(reverse="ok", hit=False).run()
    assert report.sink_reachable is False
    assert "Spoor never saw the request" in report.verdict.text
    assert report.verdict.where == "target"


@pytest.mark.parametrize(
    ("result", "where", "phrase"),
    [
        ("refused", "spoor", "port 8000 refused"),
        ("dns", "dns", "can't resolve 192.168.56.2"),
        ("unreachable", "spoor", "find no route"),
    ],
)
def test_reverse_path_outcomes(result, where, phrase):
    report = Lab(reverse=result, hit=False).run()
    assert report.verdict.where == where and phrase in report.verdict.text


def test_reverse_path_with_a_loopback_advertise_host_is_not_even_tried():
    lab = Lab()
    report = lab.run(spoor=SpoorSide("127.0.0.1", 8000))
    assert by_id(report)["reverse"].status == "fail"
    assert report.verdict.where == "spoor" and "calling itself" in report.verdict.text
    assert lab.tokens == []
    assert report.sink_reachable is False
    assert report.spoor[0].status == "fail"  # Spoor-side check flags the same thing


def test_reverse_path_and_posture_run_over_wmi_when_winrm_is_down():
    lab = Lab(ports={5985: TIMEOUT, 445: CONNECTED, 135: CONNECTED})
    report = lab.run(channels=("wmi",))
    assert report.sink_reachable is True
    assert by_id(report)["clock"].status == "pass"
    shells = {call["shell"] for call in lab.wmi.calls}
    assert shells == {"cmd", "powershell_encoded"}


# ---------------------------------------------------------------------- network test only
def test_network_test_only_never_logs_in():
    lab = Lab()
    report = lab.run(creds=None)
    assert report.network_only and report.status == "unknown"
    assert lab.winrm.calls == [] and lab.wmi.calls == []
    assert by_id(report)["reverse"].status == "skip"
    assert "network path is open" in report.verdict.text
    assert "credentials" not in by_id(report)


def test_network_test_only_reports_blocks():
    report = Lab(ports={5985: TIMEOUT, 445: TIMEOUT, 135: TIMEOUT}).run(creds=None)
    assert report.status == "fail" and report.verdict.where == "network"


# ---------------------------------------------------------------------- posture + fixes
def test_clock_skew_and_logging_warn():
    lab = Lab(posture_json=posture(utc="2023-11-14T22:23:20Z", scriptblock=0, sysmon=""))
    report = lab.run()
    rows = by_id(report)
    assert rows["clock"].status == "warn" and "+600s" in rows["clock"].detail
    assert rows["scriptblock"].status == "warn" and rows["sysmon"].status == "warn"
    assert report.status == "warn" and "logging is off" in report.verdict.text


def test_fix_script_only_includes_target_side_sections():
    report = Lab(ports={5985: TIMEOUT, 445: CONNECTED, 135: CONNECTED}, reverse="timeout",
                 hit=False, posture_json=posture(scriptblock=0)).run()  # fmt: skip
    script = fix_script([c.to_dict() for c in report.checks], "192.168.56.2")
    assert "$SpoorHost = '192.168.56.2'" in script
    assert "Enable-PSRemoting" in script and "ScriptBlockLogging" in script
    assert "w32tm" not in script and "AutoShareWks" not in script
    # the network can't be fixed from the target
    nothing = Lab(ports={5985: TIMEOUT, 445: TIMEOUT, 135: TIMEOUT}).run()
    assert "Nothing to fix" in fix_script([c.to_dict() for c in nothing.checks], "x")


def test_fix_script_still_reads_v1_results():
    v1 = [{"id": "winrm_port", "status": "fail"}, {"id": "wmi_ports", "status": "pass"}]
    assert "Enable-PSRemoting" in fix_script(v1, "192.168.56.2")


# ---------------------------------------------------------------------- Spoor side
def test_spoor_side_checks():
    rows = {c.id: c for c in spoor_checks(SPOOR, targets_exist=True)}
    assert rows["advertise"].status == "pass"
    assert "172.18.0.2" in rows["addresses"].detail
    assert "No ping or traceroute" in rows["no_icmp"].detail
    assert "docker_desktop" not in rows

    desktop = SpoorSide("192.168.1.20", 8000, ["172.17.0.2"], docker_desktop=["192.168.65.254"])
    rows = {c.id: c for c in spoor_checks(desktop, targets_exist=True)}
    assert "host's LAN IP" in rows["docker_desktop"].detail
    assert "inbound TCP 8000" in rows["docker_desktop"].detail

    for host in ("127.0.0.1", "localhost", "::1"):
        loop = {c.id: c for c in spoor_checks(SpoorSide(host, 8000), targets_exist=True)}
        assert loop["advertise"].status == "fail", host
    lonely = {c.id: c for c in spoor_checks(SpoorSide("127.0.0.1", 8000), targets_exist=False)}
    assert lonely["advertise"].status == "warn"


def test_spoor_host_fix_without_a_known_source_allows_any():
    snippet = "\n".join(s.code for s in spoor_host_fix(SPOOR, None).snippets)
    assert "-RemoteAddress 'Any'" in snippet and "from any to any port 8000" in snippet
    assert "-s " not in snippet.split("DOCKER-USER", 1)[1].split("\n", 1)[0]


def test_verdict_is_the_first_blocked_hop_and_the_rest_are_kept():
    # TCP 135 dropped by the host firewall (WMI down) and the reverse path blocked: the earlier
    # hop leads; the reverse path isn't lost, and it doesn't block (sink fallback).
    report = Lab(ports={5985: CONNECTED, 445: CONNECTED, 135: TIMEOUT}, reverse="timeout",
                 hit=False).run()  # fmt: skip
    assert report.status == "warn"
    assert report.verdict.where == "target" and "drops TCP 135" in report.verdict.text
    assert len(report.also) == 1 and "drops inbound TCP 8000" in report.also[0]
    assert {f.id for f in report.fixes} == {"target_firewall", "spoor_host_firewall",
                                            "network_rules"}  # fmt: skip
