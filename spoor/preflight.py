"""Per-target preflight: can Spoor reach this host, and will the telemetry be worth hunting?

Each check returns ✓ pass / ⚠ warn / ✗ fail / ℹ info with a one-line fix. Failures feed a
generated, tailored ``Enable-SpoorTarget.ps1`` snippet the user can download and run.

The commands below are fixed, read-only probes. They are not library techniques and the
user cannot change them.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from dataclasses import asdict, dataclass

from .crypto import Credentials
from .executors.base import DONE, ExecTarget, Executor
from .scope import Resolver, check_host

PASS, WARN, FAIL, INFO, SKIP = "pass", "warn", "fail", "info", "skip"
ICONS = {PASS: "✓", WARN: "⚠", FAIL: "✗", INFO: "ℹ", SKIP: "–"}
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


@dataclass
class Check:
    id: str
    name: str
    status: str
    detail: str = ""
    fix: str = ""

    @property
    def icon(self) -> str:
        return ICONS[self.status]


def tcp_open(address: str, port: int, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def admin_share_ok(address: str, creds: Credentials) -> tuple[bool, str]:
    """Log in over SMB and list ADMIN$ (WMI output is read back through it)."""
    try:
        from impacket.smbconnection import SMBConnection

        smb = SMBConnection(address, address, timeout=10)
        smb.login(creds.username, creds.password.reveal(), creds.domain)
        smb.listPath("ADMIN$", "*")
        smb.logoff()
        return True, "ADMIN$ readable"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"[:300]


def run_preflight(
    *,
    host: str,
    creds: Credentials,
    scope_cidrs: list[str],
    channels: list[str],
    executors: dict[str, Executor],
    now: float,
    resolver: Resolver | None = None,
    port_check: Callable[[str, int], bool] = tcp_open,
    share_check: Callable[[str, Credentials], tuple[bool, str]] = admin_share_ok,
) -> tuple[str, list[dict]]:
    """Run every check and return (overall_status, [check dicts])."""
    checks: list[Check] = []

    scope = check_host(host, scope_cidrs, resolver)
    if not scope.ok:
        checks.append(
            Check("scope", "In scope", FAIL, scope.reason, "Add the target's subnet in Settings.")
        )
        return FAIL, [asdict(c) | {"icon": c.icon} for c in checks]
    address = scope.address
    checks.append(Check("scope", "In scope", PASS, f"{host} -> {address}"))
    target = ExecTarget(host=host, address=address)

    # --- WinRM -----------------------------------------------------------------------------
    winrm_port = port_check(address, 5985)
    checks.append(
        Check(
            "winrm_port",
            "TCP 5985 (WinRM)",
            PASS if winrm_port else FAIL,
            "open" if winrm_port else "closed or filtered",
            "" if winrm_port else "Run Enable-SpoorTarget.ps1 (enables WinRM + firewall rule).",
        )
    )
    winrm_ok = False
    posture: dict = {}
    if winrm_port and "winrm" in executors:
        r = executors["winrm"].run(target, creds, "cmd", "whoami", timeout=PREFLIGHT_TIMEOUT)
        winrm_ok = r.status == DONE
        checks.append(
            Check(
                "winrm_auth",
                "WinRM auth + whoami",
                PASS if winrm_ok else FAIL,
                (r.output.strip() or "ok") if winrm_ok else (r.error or r.output)[:300],
                ""
                if winrm_ok
                else "Check credentials; local accounts need LocalAccountTokenFilterPolicy=1.",
            )
        )
        if winrm_ok:
            p = executors["winrm"].run(
                target, creds, "powershell", POSTURE_SCRIPT, timeout=PREFLIGHT_TIMEOUT
            )
            try:
                posture = json.loads(p.output.strip().splitlines()[-1])
            except (ValueError, IndexError):
                posture = {}
    else:
        checks.append(Check("winrm_auth", "WinRM auth + whoami", SKIP, "port closed"))

    # --- WMI -------------------------------------------------------------------------------
    rpc_port = port_check(address, 135)
    smb_port = port_check(address, 445)
    checks.append(
        Check(
            "wmi_ports",
            "TCP 135 + 445 (RPC, SMB)",
            PASS if rpc_port and smb_port else FAIL,
            f"135 {'open' if rpc_port else 'closed'}, 445 {'open' if smb_port else 'closed'}",
            "" if rpc_port and smb_port else "Enable the WMI and SMB firewall rules for Spoor.",
        )
    )
    if smb_port:
        ok, detail = share_check(address, creds)
        checks.append(
            Check(
                "admin_share",
                "ADMIN$ access",
                PASS if ok else FAIL,
                detail,
                "" if ok else "Account needs local admin; set LocalAccountTokenFilterPolicy=1.",
            )
        )
    else:
        checks.append(Check("admin_share", "ADMIN$ access", SKIP, "port 445 closed"))

    wmi_ok = False
    if rpc_port and smb_port and "wmi" in executors:
        r = executors["wmi"].run(target, creds, "cmd", "whoami", timeout=PREFLIGHT_TIMEOUT)
        wmi_ok = r.status == DONE
        checks.append(
            Check(
                "wmi_exec",
                "WMI exec + output read",
                PASS if wmi_ok else FAIL,
                (r.output.strip() or "ok") if wmi_ok else (r.error or r.output)[:300],
                "" if wmi_ok else "Check DCOM/UAC remote restrictions and the WMI firewall rule.",
            )
        )
    else:
        checks.append(Check("wmi_exec", "WMI exec + output read", SKIP, "ports closed"))

    # --- Clock and logging posture (needs WinRM) ------------------------------------------
    checks.extend(_posture_checks(posture, now))

    # --- Overall ---------------------------------------------------------------------------
    channel_ok = {"winrm": winrm_ok, "wmi": wmi_ok}
    enabled = [c for c in channels if c in channel_ok]
    if not enabled or not any(channel_ok[c] for c in enabled):
        overall = FAIL
    elif not all(channel_ok[c] for c in enabled) or any(c.status in (WARN, FAIL) for c in checks):
        overall = WARN
    else:
        overall = PASS
    return overall, [asdict(c) | {"icon": c.icon} for c in checks]


def _posture_checks(posture: dict, now: float) -> list[Check]:
    if not posture:
        return [
            Check(
                "posture",
                "Clock + logging posture",
                WARN,
                "Could not read posture (needs WinRM).",
                "Fix WinRM, then re-run preflight.",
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
    "winrm_port": ["winrm"],
    "winrm_auth": ["winrm", "token_policy"],
    "wmi_ports": ["wmi"],
    "admin_share": ["admin_share", "token_policy"],
    "wmi_exec": ["wmi", "token_policy"],
    "scriptblock": ["logging"],
    "cmdline": ["logging"],
    "clock": ["clock"],
    "sysmon": ["sysmon"],
    "posture": ["winrm"],
}


def fix_script(checks: list[dict], spoor_host: str) -> str:
    """A tailored PowerShell snippet that addresses each failed/warned check."""
    wanted: list[str] = []
    for c in checks:
        if c["status"] in (FAIL, WARN):
            for section in CHECK_TO_SECTIONS.get(c["id"], []):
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
