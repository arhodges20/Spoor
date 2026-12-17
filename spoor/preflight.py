"""Per-target preflight v2: walk the path hop by hop and say which hop is blocked.

Agentless targets are checked in the order traffic flows, stopping where later checks can't work:

1. name resolution (hostnames only), then the scope guard;
2. TCP 5985 / 445 / 135, each classified as connected, refused, timeout or unreachable, with
   the blame logic from ``spoor.hops`` (host firewall vs. network);
3. the login: wrong password, not an administrator, or UAC remote restrictions;
4. running a command and reading its output, per channel (WinRM; WMI + ADMIN$);
5. the reverse path: the target fetches ``@@sink@@/preflight/<token>`` and Spoor confirms the hit;
6. clock, logging posture and Defender.

The result is a ``hops.Report``: the rows, a hop diagram, one plain-English verdict for the
first blocked hop, and fix snippets for the place that needs changing. With no credentials
("Network test only", or ``spoor doctor`` without ``--user``) only steps 1 and 2 run.

The commands below are fixed, read-only probes. They are not library techniques, and the user
can't change them; the reverse-path URL is Spoor's own sink.
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from .crypto import Credentials
from .executors.base import DONE, ExecTarget, Executor, Result
from .hops import (
    AGENTLESS_PORTS,
    AT_ACCOUNT,
    AT_DNS,
    AT_NETWORK,
    AT_SCOPE,
    AT_SPOOR,
    AT_TARGET,
    CHANNEL_PORTS,
    CONNECTED,
    FAIL,
    INFO,
    NOWHERE,
    PASS,
    PORT_NAMES,
    REFUSED,
    SKIP,
    SMB_PORT,
    TIMEOUT,
    UNKNOWN,
    UNREACHABLE,
    WARN,
    WINRM_PORT,
    Check,
    Fix,
    PortProbe,
    Report,
    Snippet,
    SpoorSide,
    Verdict,
    blame_port,
    forward_path,
    host_is_up,
    is_ip,
    network_fix,
    probe_tcp,
    ps_quote,
    reverse_path,
    reverse_verdict,
    spoor_checks,
    spoor_host_fix,
    target_firewall_fix,
)
from .scope import Resolver, check_host, system_resolver

__all__ = ["PASS", "WARN", "FAIL", "INFO", "SKIP", "UNKNOWN", "Check", "run_preflight"]

CLOCK_SKEW_WARN_S = 120
PREFLIGHT_TIMEOUT = 30.0

# One read-only PowerShell probe for clock and logging posture. Returns a JSON line.
POSTURE_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$sbl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging
$cmd = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit').ProcessCreationIncludeCmdLine_Enabled
$audit = (auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /r | ConvertFrom-Csv).'Inclusion Setting'
$sysmon = Get-Service -Name 'Sysmon*' | Select-Object -First 1
$mp = Get-MpComputerStatus
[pscustomobject]@{
  utc = [DateTime]::UtcNow.ToString('o')
  scriptblock = [int]$sbl
  cmdline = [int]$cmd
  audit_process = [string]$audit
  sysmon = [string]$sysmon.Name
  sysmon_status = [string]$sysmon.Status
  defender_rtp = if ($mp) { [string]$mp.RealTimeProtectionEnabled } else { '' }
} | ConvertTo-Json -Compress
""".strip()  # noqa: E501

# The reverse-path probe: one HTTP GET from the target to Spoor's sink, through the same
# default proxy settings the techniques use. Prints a JSON line saying how the request ended:
# ok | http (a server answered with an error status) | timeout | refused | unreachable | dns |
# error. The agent's Test-SpoorSinkPath reports the same outcomes.
REVERSE_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
$out = [ordered]@{ result = 'ok'; detail = '' }
try {
  $r = Invoke-WebRequest -Uri __URL__ -UseBasicParsing -TimeoutSec 10
  $out.detail = 'HTTP ' + [int]$r.StatusCode
} catch {
  $out.result = 'error'
  $out.detail = [string]$_.Exception.Message
  $sock = ''; $web = ''; $e = $_.Exception
  while ($e) {
    if ($e -is [System.Net.Sockets.SocketException] -and -not $sock) { $sock = [string]$e.SocketErrorCode }
    if ($e -is [System.Net.WebException] -and -not $web) { $web = [string]$e.Status }
    $e = $e.InnerException
  }
  if ($sock -eq 'ConnectionRefused') { $out.result = 'refused' }
  elseif ($sock -eq 'TimedOut' -or $web -eq 'Timeout') { $out.result = 'timeout' }
  elseif ($sock -in 'HostUnreachable', 'NetworkUnreachable') { $out.result = 'unreachable' }
  elseif ($sock -in 'HostNotFound', 'NoData', 'TryAgain' -or $web -eq 'NameResolutionFailure') { $out.result = 'dns' }
  elseif ($web -eq 'ProtocolError') { $out.result = 'http' }
  elseif ($_.Exception.GetType().Name -match 'Timeout|TaskCanceled') { $out.result = 'timeout' }
}
$out | ConvertTo-Json -Compress
""".strip()  # noqa: E501
REVERSE_RESULTS = ("ok", "http", "timeout", "refused", "unreachable", "dns", "error")


def reverse_script(sink_url: str, token: str) -> str:
    return REVERSE_SCRIPT.replace("__URL__", ps_quote(f"{sink_url.rstrip('/')}/preflight/{token}"))


# ---------------------------------------------------------------------- SMB login probe
@dataclass
class SmbProbe:
    """What an SMB login tells us about the credentials (and so about WinRM's 401s too)."""

    login: bool | None  # True: password accepted; False: refused; None: couldn't test
    admin: bool  # ADMIN$ could be listed, so the login has admin rights
    error: str = ""  # whatever failed, e.g. "SessionError: ... STATUS_LOGON_FAILURE ..."

    @property
    def status_name(self) -> str:
        m = re.search(r"STATUS_[A-Z_]+", self.error)
        return m.group(0) if m else ""


def smb_login_probe(address: str, creds: Credentials) -> SmbProbe:
    """Log in over SMB, then list ADMIN$ (WMI reads its output back through it)."""

    def err(exc: Exception) -> str:
        return f"{type(exc).__name__}: {exc}"[:300]  # impacket errors never include the password

    try:
        from impacket.smbconnection import SMBConnection

        smb = SMBConnection(address, address, timeout=10)
    except Exception as exc:
        return SmbProbe(None, False, err(exc))
    try:
        try:
            smb.login(creds.username, creds.password.reveal(), creds.domain)
        except Exception as exc:
            return SmbProbe(False, False, err(exc))
        try:
            smb.listPath("ADMIN$", "*")
        except Exception as exc:
            return SmbProbe(True, False, err(exc))
        return SmbProbe(True, True)
    finally:
        with contextlib.suppress(Exception):
            smb.close()


# NT statuses that mean "the password is right, but this account may not log on".
ACCOUNT_PROBLEMS = {
    "STATUS_ACCOUNT_DISABLED": "the account is disabled",
    "STATUS_ACCOUNT_LOCKED_OUT": "the account is locked out",
    "STATUS_ACCOUNT_EXPIRED": "the account has expired",
    "STATUS_PASSWORD_EXPIRED": "the password has expired",
    "STATUS_PASSWORD_MUST_CHANGE": "the password must be changed at next logon",
    "STATUS_ACCOUNT_RESTRICTION": "an account restriction applies (often a blank password, "
    "which Windows refuses over the network)",
    "STATUS_INVALID_LOGON_HOURS": "the account may not log on at this time",
    "STATUS_INVALID_WORKSTATION": "the account may not log on to this computer",
}


def is_local_account(creds: Credentials, host: str) -> bool:
    """Local (SAM) account: no domain, ".", or the computer's own name as the domain."""
    domain = (creds.domain or "").strip().lower()
    return domain in ("", ".") or domain == host.split(".")[0].lower()


def account_label(creds: Credentials) -> str:
    return f"{creds.domain}\\{creds.username}" if creds.domain else f".\\{creds.username}"


def account_fix(creds: Credentials, local: bool) -> Fix:
    member = f"{creds.domain}\\{creds.username}" if creds.domain else creds.username
    lines = [
        "# Elevated PowerShell on the TARGET.",
        "# 1. Make the account a local administrator",
        "#    (S-1-5-32-544 is the Administrators group in any language):",
        f"Add-LocalGroupMember -SID 'S-1-5-32-544' -Member {ps_quote(member)} "
        "-ErrorAction SilentlyContinue",
    ]
    if local:
        lines += [
            "# 2. Local accounts: keep admin rights over the network (UAC remote restrictions).",
            "New-ItemProperty -Path "
            "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
            "-Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force | Out-Null",
        ]
    return Fix(
        "account",
        AT_ACCOUNT,
        "Target: admin rights for the Spoor account",
        "Agentless mode needs an administrator login over the network.",
        [Snippet("PowerShell (on the target)", "powershell", "\n".join(lines))],
    )


def classify_login(
    winrm: Result | None, smb: SmbProbe | None, creds: Credentials, host: str
) -> tuple[Check, Verdict | None, bool]:
    """Bad password vs. not an administrator vs. UAC remote restrictions.

    WinRM answers 401 for all three, so the SMB login is the tie-breaker: SMB says
    STATUS_LOGON_FAILURE for a wrong password but lets a valid non-admin log in (only ADMIN$ is
    then denied). Returns (row, verdict or None, whether the account-rights fix applies).
    """
    user = account_label(creds)
    local = is_local_account(creds, host)
    name = "Login + admin rights"
    if winrm is not None and winrm.status == DONE:
        return Check("credentials", name, PASS, f"{user}: WinRM login works"), None, False
    if smb is not None and smb.admin:
        return Check("credentials", name, PASS, f"{user}: admin over SMB (ADMIN$)"), None, False

    winrm_err = (winrm.error or winrm.output) if winrm is not None else ""
    status = smb.status_name if smb else ""
    if smb is not None and smb.login is False:
        if status in ACCOUNT_PROBLEMS:
            why = ACCOUNT_PROBLEMS[status]
            text = f"The password for {user} is right, but {why} ({status})."
            fix = "Fix the account on the target (or in AD), or use another one."
        else:
            text = f"Windows rejected the username or password for {user} ({status or smb.error})."
            fix = (
                "Edit the target and re-enter the credentials. Domain accounts need the Domain "
                "field; for a local account leave it empty."
            )
        return (
            Check("credentials", name, FAIL, text, fix, AT_ACCOUNT),
            Verdict(FAIL, AT_ACCOUNT, f"Spoor reaches {host}, but the login fails. {text}"),
            False,
        )

    denied_smb = smb is not None and smb.login is True and "ACCESS_DENIED" in status
    denied_winrm = bool(re.search(r"access (is )?denied|accessdenied", winrm_err, re.I))
    if denied_smb or denied_winrm:
        if local:
            text = (
                f"The password for {user} is right, but the login gets no admin rights over the "
                "network. For a local account that means it isn't in Administrators, or it is and "
                "UAC remote restrictions strip its admin token (LocalAccountTokenFilterPolicy is 0 "
                "by default). From outside, Spoor can't tell which; the account fix covers both."
            )
        else:
            text = (
                f"The password for {user} is right, but it isn't a local administrator on {host}."
            )
        return (
            Check("credentials", name, FAIL, text, "Apply the account fix below.", AT_ACCOUNT),
            Verdict(FAIL, AT_ACCOUNT, text),
            True,
        )

    if smb is not None and smb.login is True:  # e.g. ADMIN$ missing: password fine, rights unknown
        return (
            Check("credentials", name, WARN, f"{user}: password accepted (SMB); {smb.error}"),
            None,
            False,
        )
    if winrm is not None and "401" in winrm_err:
        text = (
            f"WinRM refused the login for {user} (401): a wrong password, or an account that "
            "isn't an administrator (for local accounts, possibly UAC remote restrictions). Open "
            "TCP 445 to Spoor and re-run: the SMB login tells these apart."
        )
        return (
            Check("credentials", name, FAIL, text, "Check the credentials first.", AT_ACCOUNT),
            Verdict(FAIL, AT_ACCOUNT, text),
            True,
        )
    if winrm is None and smb is None:
        return Check("credentials", name, SKIP, "no login port answered"), None, False
    detail = winrm_err or (smb.error if smb else "") or "unknown error"
    return (
        Check("credentials", name, FAIL, detail[:300], "See the detail.", AT_ACCOUNT),
        Verdict(FAIL, AT_ACCOUNT, f"Logging in to {host} failed: {detail[:200]}"),
        False,
    )


# ---------------------------------------------------------------------- the run
PORT_DETAIL = {
    CONNECTED: "connected",
    REFUSED: "refused: the host is up, but nothing listens or its firewall rejects",
    UNREACHABLE: "unreachable: the network has no way to this address",
}


def _port_detail(result: str, host_up: bool) -> str:
    if result == TIMEOUT:
        return (
            "timeout: the host is up (another port answered), so its firewall drops this one"
            if host_up
            else "timeout: no answer on any port"
        )
    return PORT_DETAIL.get(result, "error: the connect failed locally")


def run_preflight(
    *,
    host: str,
    creds: Credentials | None,
    scope_cidrs: list[str],
    channels: list[str],
    executors: dict[str, Executor],
    now: float,
    spoor: SpoorSide,
    targets_exist: bool = True,
    resolver: Resolver | None = None,
    port_probe: PortProbe = probe_tcp,
    smb_probe: Callable[[str, Credentials], SmbProbe] = smb_login_probe,
    sink_hit: Callable[[str], bool] = lambda token: False,
    new_token: Callable[[], str] = lambda: secrets.token_hex(8),
) -> Report:
    """Run the checks for one agentless target. ``creds=None`` runs the network test only."""
    network_only = creds is None
    checks: list[Check] = []
    verdicts: list[Verdict] = []
    report = Report(
        mode="agentless",
        status=UNKNOWN,
        checks=checks,
        verdict=Verdict(UNKNOWN, NOWHERE, ""),
        spoor=spoor_checks(spoor, targets_exist),
        network_only=network_only,
    )

    def finish(status: str, ok_text: str) -> Report:
        report.status = status
        report.conclude(verdicts, ok_text)
        return report

    # 1. Name resolution, then scope -------------------------------------------------------
    if not is_ip(host.split("%")[0]):
        try:
            found = (resolver or system_resolver)(host)
        except (OSError, UnicodeError):
            found = []
        if not found:
            text = (
                f"Spoor can't resolve {host}. Use the target's IP address, or fix DNS for the "
                "Spoor host (the container uses the host's resolver)."
            )
            checks.append(Check("dns", "Name resolution", FAIL, text, "", AT_DNS))
            verdicts.append(Verdict(FAIL, AT_DNS, text))
            return finish(FAIL, "")
        checks.append(Check("dns", "Name resolution", PASS, f"{host} → {', '.join(found)}"))

    scope = check_host(host, scope_cidrs, resolver)
    if not scope.ok:
        checks.append(
            Check("scope", "In scope", FAIL, scope.reason, "Add the target's subnet in Settings.",
                  AT_SCOPE)
        )  # fmt: skip
        verdicts.append(Verdict(FAIL, AT_SCOPE, scope.reason))
        return finish(FAIL, "")
    address = scope.address or host
    checks.append(Check("scope", "In scope", PASS, f"{host} → {address}"))
    target_label = host if host == address else f"{host} ({address})"

    # 2. TCP: what answers, and who is to blame for what doesn't ---------------------------
    results = {port: port_probe(address, port) for port in AGENTLESS_PORTS}
    up = host_is_up(results)
    needed = sorted({p for c in channels for p in CHANNEL_PORTS.get(c, ())})
    for port, result in results.items():
        status = PASS if result == CONNECTED else FAIL if port in needed else INFO
        detail = _port_detail(result, up)
        if port not in needed and result != CONNECTED:
            detail += " (not needed by the enabled channels)"
        checks.append(
            Check(f"port_{port}", f"TCP {port} ({PORT_NAMES[port]})", status, detail,
                  "" if status == PASS else "See the verdict and fixes.", blame_port(result, up))
        )  # fmt: skip
        report.paths.append(forward_path(spoor, host, port, result, up))

    blocked = [p for p in needed if results[p] != CONNECTED]
    usable = {c: all(results[p] == CONNECTED for p in CHANNEL_PORTS[c]) for c in CHANNEL_PORTS}
    any_usable = any(usable[c] for c in channels if c in usable)
    port_status = WARN if any_usable else FAIL
    if blocked and not up:
        verdicts.append(
            Verdict(
                FAIL,
                AT_NETWORK,
                f"Nothing reaches {target_label}: no port answered. Check routing and any "
                f"VLAN/firewall rule between Spoor ({spoor.advertise_host}) and the target, or "
                "that the host is on.",
            )
        )
        report.fixes.append(
            network_fix(spoor, address, forward_ports=blocked, wmi="wmi" in channels)
        )
    elif blocked:
        answered = [p for p, r in results.items() if r in (CONNECTED, REFUSED)]
        dropped = [p for p in blocked if results[p] == TIMEOUT]
        refused = [p for p in blocked if results[p] == REFUSED]
        unreachable = [p for p in blocked if results[p] not in (TIMEOUT, REFUSED)]
        parts = []
        if dropped:
            parts.append(f"its firewall drops TCP {_ports(dropped)}")
        if refused:
            parts.append(
                f"TCP {_ports(refused)} is refused (the service isn't listening, e.g. WinRM not "
                "enabled, or the firewall rejects it)"
            )
        if unreachable:
            parts.append(f"TCP {_ports(unreachable)} failed ({results[unreachable[0]]})")
        verdicts.append(
            Verdict(
                port_status,
                AT_TARGET,
                f"{target_label} is up (TCP {_ports(answered)} answered), but "
                + "; ".join(parts)
                + ". Fix it on the target.",
            )
        )
        report.fixes.append(
            target_firewall_fix({p: results[p] for p in blocked}, _spoor_ip(spoor, resolver))
        )

    if network_only:
        checks.append(
            Check("reverse", "Reverse path: target → Spoor sink", SKIP,
                  "needs a login on the target: run the full preflight")
        )  # fmt: skip
        if blocked and not any_usable:
            return finish(FAIL, "")
        ok = ", ".join(f"{PORT_NAMES[p]} {p}" for p in needed if results[p] == CONNECTED)
        return finish(
            WARN if blocked else UNKNOWN,
            f"The network path is open: {ok} answer. Next, run the full preflight to test the "
            "login and the path back from the target to Spoor.",
        )
    assert creds is not None
    target = ExecTarget(host=host, address=address)

    # 3 + 4. Login, then run + read output per channel -------------------------------------
    winrm_r = None
    if results[WINRM_PORT] == CONNECTED and "winrm" in executors:
        winrm_r = executors["winrm"].run(target, creds, "cmd", "whoami", timeout=PREFLIGHT_TIMEOUT)
    smb = smb_probe(address, creds) if results[SMB_PORT] == CONNECTED else None
    login_row, login_verdict, wants_account_fix = classify_login(winrm_r, smb, creds, host)
    checks.append(login_row)
    if login_verdict:
        verdicts.append(login_verdict)
    if wants_account_fix:
        report.fixes.append(account_fix(creds, is_local_account(creds, host)))

    winrm_ok = winrm_r is not None and winrm_r.status == DONE
    if winrm_r is None:
        checks.append(Check("winrm_exec", "WinRM: run + read output", SKIP, "TCP 5985 not open"))
    else:
        checks.append(
            Check("winrm_exec", "WinRM: run + read output", PASS if winrm_ok else FAIL,
                  (winrm_r.output.strip() or "ok") if winrm_ok
                  else (winrm_r.error or winrm_r.output)[:300],
                  "" if winrm_ok else "See the login row and the verdict.")
        )  # fmt: skip

    if smb is None:
        checks.append(Check("admin_share", "ADMIN$ access (WMI output)", SKIP, "TCP 445 not open"))
    elif smb.admin:
        checks.append(Check("admin_share", "ADMIN$ access (WMI output)", PASS, "ADMIN$ readable"))
    elif smb.login and "BAD_NETWORK_NAME" in smb.status_name:
        checks.append(
            Check("admin_share", "ADMIN$ access (WMI output)", FAIL,
                  "the ADMIN$ share doesn't exist (administrative shares are turned off)",
                  "Turn administrative shares back on (fix script).", AT_TARGET)
        )  # fmt: skip
        if "wmi" in channels:
            verdicts.append(
                Verdict(WARN, AT_TARGET, "WMI can't read output back: ADMIN$ is turned off.")
            )
    else:
        checks.append(
            Check("admin_share", "ADMIN$ access (WMI output)", FAIL, smb.error or "denied",
                  "See the login row.", AT_ACCOUNT)
        )  # fmt: skip

    wmi_ok = False
    if usable["wmi"] and "wmi" in executors and (smb is None or smb.login is not False):
        r = executors["wmi"].run(target, creds, "cmd", "whoami", timeout=PREFLIGHT_TIMEOUT)
        wmi_ok = r.status == DONE
        checks.append(
            Check("wmi_exec", "WMI: run + read output", PASS if wmi_ok else FAIL,
                  (r.output.strip() or "ok") if wmi_ok else (r.error or r.output)[:300],
                  "" if wmi_ok else "Check DCOM/UAC remote restrictions and the RPC firewall "
                  "rules (dynamic ports).")
        )  # fmt: skip
        if not wmi_ok and "wmi" in channels and not login_verdict:
            verdicts.append(
                Verdict(WARN if winrm_ok else FAIL, AT_TARGET,
                        f"WMI connects but running a command failed: {(r.error or r.output)[:200]}")
            )  # fmt: skip
    else:
        checks.append(Check("wmi_exec", "WMI: run + read output", SKIP, "not reachable"))
    if winrm_r is not None and not winrm_ok and "winrm" in channels and not login_verdict:
        verdicts.append(
            Verdict(WARN if wmi_ok else FAIL, AT_TARGET,
                    f"WinRM connects but running a command failed: "
                    f"{(winrm_r.error or winrm_r.output)[:200]}")
        )  # fmt: skip

    # A working channel to run the remaining probes over (WinRM runs PowerShell natively;
    # WMI goes through cmd, so the script is passed encoded).
    runner: tuple[str, str] | None = None
    if winrm_ok:
        runner = ("winrm", "powershell")
    elif wmi_ok:
        runner = ("wmi", "powershell_encoded")

    def run_ps(script: str) -> Result:
        assert runner is not None
        return executors[runner[0]].run(target, creds, runner[1], script, timeout=PREFLIGHT_TIMEOUT)

    # 5. Reverse path: target -> Spoor's sink ------------------------------------------------
    name = "Reverse path: target → Spoor sink"
    if spoor.advertise_is_loopback:
        text = (
            f"SPOOR_ADVERTISE_HOST is {spoor.advertise_host}, so the target would be calling "
            "itself. Set it to this machine's LAN IP. Campaigns still run: sink techniques switch "
            "to offline variants."
        )
        checks.append(Check("reverse", name, FAIL, text, "", AT_SPOOR))
        verdicts.append(Verdict(WARN, AT_SPOOR, text))
        report.sink_reachable = False
    elif runner is None:
        checks.append(Check("reverse", name, SKIP, "needs a working channel to run the test"))
    else:
        token = new_token()
        r = run_ps(reverse_script(f"http://{spoor.endpoint}/sink", token))
        outcome = _parse_json_line(r.output)
        result = str(outcome.get("result", "")) if outcome else ""
        result = result if result in REVERSE_RESULTS else ""
        hit = sink_hit(token)
        if hit or result:
            report.sink_reachable = hit
            verdict = reverse_verdict(spoor, result, hit, str(outcome.get("detail", ""))[:200])
            report.paths.append(reverse_path(host, spoor, result, hit))
            detail = (
                f"reached http://{spoor.endpoint}/sink"
                if hit
                else f"{result}: {str(outcome.get('detail', ''))[:200]}"
            )
            checks.append(Check("reverse", name, verdict.status, detail, "", verdict.where))
            if not hit:
                # Not blocking: campaigns still run, with the offline variants (sink fallback).
                verdicts.append(Verdict(WARN, verdict.where, verdict.text))
                if verdict.where == AT_SPOOR:
                    report.fixes.append(spoor_host_fix(spoor, address))
                    report.fixes.append(network_fix(spoor, address, reverse=True))
        else:
            checks.append(
                Check("reverse", name, WARN, f"the test didn't run: {(r.error or r.output)[:200]}")
            )

    # 6. Clock, logging posture, Defender --------------------------------------------------
    if runner is None:
        checks.append(Check("posture", "Clock + logging posture", SKIP, "needs a working channel"))
    else:
        checks.extend(_posture_checks(_parse_json_line(run_ps(POSTURE_SCRIPT).output) or {}, now))

    # Overall ------------------------------------------------------------------------------
    channel_ok = {"winrm": winrm_ok, "wmi": wmi_ok}
    enabled = [c for c in channels if c in channel_ok]
    if not enabled or not any(channel_ok[c] for c in enabled):
        overall = FAIL
        if not verdicts:
            verdicts.append(Verdict(FAIL, AT_TARGET, "No enabled channel works yet."))
    elif not all(channel_ok[c] for c in enabled) or any(c.status in (WARN, FAIL) for c in checks):
        overall = WARN
        if not verdicts:
            verdicts.append(
                Verdict(WARN, AT_TARGET, "Ready, with warnings: some logging is off, so part of "
                        "the telemetry won't be there to hunt. See the rows marked ⚠.")
            )  # fmt: skip
    else:
        overall = PASS
    working = " and ".join(c.upper() if c == "wmi" else "WinRM" for c in enabled if channel_ok[c])
    back = " and the target reaches the sink" if report.sink_reachable else ""
    return finish(overall, f"Ready: Spoor runs commands on {host} over {working}{back}.")


def _ports(ports: list[int]) -> str:
    return "/".join(str(p) for p in ports)


def _spoor_ip(spoor: SpoorSide, resolver: Resolver | None) -> str | None:
    """Spoor's address as targets see it, for firewall rules (they need an IP, not a name)."""
    if is_ip(spoor.advertise_host):
        return spoor.advertise_host
    try:
        found = (resolver or system_resolver)(spoor.advertise_host)
    except (OSError, UnicodeError):
        return None
    return found[0] if found else None


def _parse_json_line(output: str) -> dict | None:
    for line in reversed((output or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                return None
            return value if isinstance(value, dict) else None
    return None


def _posture_checks(posture: dict, now: float) -> list[Check]:
    if not posture:
        return [
            Check(
                "posture",
                "Clock + logging posture",
                WARN,
                "Could not read posture (needs a working channel).",
                "Fix WinRM or WMI, then re-run preflight.",
            )
        ]
    from datetime import datetime

    out: list[Check] = []
    try:
        target_ts = datetime.fromisoformat(posture["utc"].replace("Z", "+00:00")).timestamp()
        skew = target_ts - now
        ok = abs(skew) <= CLOCK_SKEW_WARN_S
        out.append(
            Check(
                "clock",
                "Clock skew",
                PASS if ok else WARN,
                f"{skew:+.0f}s vs Spoor",
                "" if ok else "Run w32tm /resync on the target (and check NTP on the Docker host).",
            )
        )
    except (KeyError, ValueError):
        out.append(Check("clock", "Clock skew", WARN, "unknown", "Re-run preflight."))

    sbl = posture.get("scriptblock") == 1
    out.append(
        Check(
            "scriptblock",
            "PowerShell script-block logging (4104)",
            PASS if sbl else WARN,
            "enabled" if sbl else "not enabled by policy",
            "" if sbl else "Enable it (section 'logging' of the fix script).",
        )
    )
    cmdline = posture.get("cmdline") == 1
    audit = "success" in str(posture.get("audit_process", "")).lower()
    out.append(
        Check(
            "cmdline",
            "Process creation auditing with command line (4688)",
            PASS if cmdline and audit else WARN,
            f"command line {'on' if cmdline else 'off'}, audit "
            f"{posture.get('audit_process') or 'off'}",
            "" if cmdline and audit else "Enable it (section 'logging' of the fix script).",
        )
    )
    sysmon = posture.get("sysmon")
    out.append(
        Check(
            "sysmon",
            "Sysmon service",
            PASS if sysmon else WARN,
            f"{sysmon} ({posture.get('sysmon_status')})" if sysmon else "not installed",
            "" if sysmon else "Install Sysmon with a community config (see docs/TARGET_SETUP.md).",
        )
    )
    rtp = str(posture.get("defender_rtp", "")).lower()
    out.append(
        Check(
            "defender",
            "Defender real-time protection",
            INFO,
            {"true": "on: some steps may show as blocked", "false": "off"}.get(rtp, "unknown"),
            "Detect-only/audit mode is recommended for first runs." if rtp == "true" else "",
        )
    )
    return out


# ---------------------------------------------------------------------- fix script
FIX_SECTIONS: dict[str, str] = {
    "winrm": r"""
# --- WinRM (HTTP 5985, NTLM) -----------------------------------------------------------
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
Get-NetFirewallRule -DisplayName 'Spoor WinRM' -EA SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'Spoor WinRM' -Group 'Spoor' -Direction Inbound -Protocol TCP `
  -LocalPort 5985 -RemoteAddress $SpoorHost -Action Allow -Profile Any | Out-Null
Write-Host '[+] WinRM enabled; 5985 allowed from' $SpoorHost
""",
    "token_policy": r"""
# --- Local admin accounts over the network (UAC remote restrictions) -------------------
New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
  -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force | Out-Null
Write-Host '[+] LocalAccountTokenFilterPolicy = 1'
""",
    "wmi": r"""
# --- WMI / RPC / SMB (same rules as scripts/Enable-SpoorTarget.ps1) ----------------------
foreach ($r in @(@{n='Spoor RPC Endpoint Map'; p='RPCEPMap'}, @{n='Spoor RPC Dynamic'; p='RPC'},
                 @{n='Spoor SMB'; p='445'})) {
  Get-NetFirewallRule -DisplayName $r.n -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName $r.n -Group 'Spoor' -Direction Inbound -Protocol TCP `
    -LocalPort $r.p -RemoteAddress $SpoorHost -Action Allow -Profile Any | Out-Null
}
Write-Host '[+] RPC (135 + dynamic) and SMB 445 allowed from' $SpoorHost
""",
    "admin_share": r"""
# --- ADMIN$ share -----------------------------------------------------------------------
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
  -Name AutoShareWks -Value 1 -Type DWord -ErrorAction SilentlyContinue
Restart-Service LanmanServer -Force
Write-Host '[+] Administrative shares enabled'
""",
    "logging": r"""
# --- Logging: script-block logging + process command lines ------------------------------
$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sbl -Force | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord
$audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty -Path $audit -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
Write-Host '[+] Script-block logging and command-line process auditing enabled'
""",
    "clock": r"""
# --- Clock ------------------------------------------------------------------------------
w32tm /resync /force
""",
    "sysmon": r"""
# --- Sysmon -----------------------------------------------------------------------------
# Spoor never downloads anything. Install Sysmon yourself with a community config, e.g.:
#   Sysmon64.exe -accepteula -i sysmonconfig.xml
# See docs/TARGET_SETUP.md.
""",
}

CHECK_TO_SECTIONS = {
    "port_5985": ["winrm"],
    "port_135": ["wmi"],
    "port_445": ["wmi"],
    "credentials": ["token_policy"],
    "winrm_exec": ["winrm", "token_policy"],
    "admin_share": ["admin_share"],
    "wmi_exec": ["wmi", "token_policy"],
    "scriptblock": ["logging"],
    "cmdline": ["logging"],
    "clock": ["clock"],
    "sysmon": ["sysmon"],
    "posture": ["winrm"],
    # v1 check ids, for results stored before preflight v2
    "winrm_port": ["winrm"],
    "winrm_auth": ["winrm", "token_policy"],
    "wmi_ports": ["wmi"],
}
# Problems the target can't fix: the network, Spoor's own host, DNS or scope.
NOT_ON_TARGET = (AT_NETWORK, AT_SPOOR, AT_DNS, AT_SCOPE)


def fix_script(checks: list[dict], spoor_host: str) -> str:
    """A tailored PowerShell script for the target that addresses each failed/warned check."""
    wanted: list[str] = []
    for c in checks:
        if c["status"] not in (FAIL, WARN) or c.get("where") in NOT_ON_TARGET:
            continue
        sections = CHECK_TO_SECTIONS.get(c["id"], [])
        if c["id"] == "admin_share" and c.get("where") == AT_ACCOUNT:
            sections = ["token_policy"]  # ADMIN$ exists, the login just isn't admin
        for section in sections:
            if section not in wanted:
                wanted.append(section)
    order = list(FIX_SECTIONS)
    wanted.sort(key=order.index)
    quoted_host = spoor_host.replace("'", "''")  # PowerShell single-quote escaping
    header = (
        "# Spoor preflight fix script (generated). Review it, then run in an elevated\n"
        "# PowerShell on the TARGET. Lab machines only. Undo: scripts/Disable-SpoorTarget.ps1\n"
        "#Requires -RunAsAdministrator\n"
        f"$SpoorHost = '{quoted_host}'\n"
    )
    if not wanted:
        return header + "Write-Host 'Nothing to fix: preflight is green.'\n"
    return header + "".join(FIX_SECTIONS[s] for s in wanted)
