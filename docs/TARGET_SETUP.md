# Target setup

Spoor is agentless: nothing is installed on targets. It needs remote-management access (WinRM
and/or WMI) with a local-admin account, and it needs your telemetry pipeline to already be
collecting from the host.

## Supported targets (v0.1)

- Windows 10 / 11, Windows Server 2016+ (Windows PowerShell 5.1 present).
- Workgroup or domain-joined. Authentication is **NTLM** (Kerberos is planned).
- A lab-only **local admin** account (e.g. `.\spoor-svc`) or a domain account that is local admin.
  Don't reuse a real admin's password.

## Network requirements (from the Spoor host only)

| Port | Used by | Why |
|---|---|---|
| TCP 5985 | WinRM channel, preflight posture checks | WS-Management over HTTP (NTLM-encrypted messages) |
| TCP 135 + dynamic RPC (49152–65535) | WMI channel | DCOM activation of `Win32_Process.Create` |
| TCP 445 | WMI channel | Read command output back from `ADMIN$`, then delete it |

The target also makes outbound HTTP to `SPOOR_ADVERTISE_HOST:SPOOR_PORT` (beacons, staged script,
exfil POSTs to the sink) and DNS lookups for `*.invalid` names (which fail by design).

## Quick setup: `scripts/Enable-SpoorTarget.ps1`

Copy `scripts/Enable-SpoorTarget.ps1` to the target and run it in an **elevated** PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Enable-SpoorTarget.ps1 -SpoorHost 192.168.56.2 -CreateUser spoor-svc -EnableLogging
```

| Switch | Effect |
|---|---|
| `-SpoorHost <ip>` | (required) the only address the new firewall rules allow |
| `-CreateUser <name>` | creates a local admin account (prompts for a password); implies `-LocalAccount` |
| `-LocalAccount` | sets `LocalAccountTokenFilterPolicy=1` so a local admin gets a full token remotely |
| `-EnableLogging` | turns on PowerShell script-block logging (4104) and 4688 command-line auditing |

It prints every change and records the original values in
`C:\ProgramData\Spoor\target-state.json`. `scripts/Disable-SpoorTarget.ps1` restores them
(`-RemoveUser` also deletes the account it created; `-KeepLogging` leaves logging on).

If preflight still shows ✗, download the **tailored fix script** from the target's preflight
panel: it contains only the sections for the checks that failed.

## Manual setup (what the script does)

```powershell
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item WSMan:\localhost\Service\Auth\Basic $false
Set-Item WSMan:\localhost\Service\AllowUnencrypted $false
New-NetFirewallRule -DisplayName 'Spoor WinRM' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort 5985 -RemoteAddress 192.168.56.2 -Action Allow
New-NetFirewallRule -DisplayName 'Spoor RPC Endpoint Map' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort RPCEPMap -RemoteAddress 192.168.56.2 -Action Allow
New-NetFirewallRule -DisplayName 'Spoor RPC Dynamic' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort RPC -RemoteAddress 192.168.56.2 -Action Allow
New-NetFirewallRule -DisplayName 'Spoor SMB' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.2 -Action Allow
# Local accounts only:
New-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force
```

## Logging checklist

Spoor's value is in what your sensors record. Before the first campaign, check:

- [ ] **Sysmon** installed with a community config (e.g. SwiftOnSecurity or Olaf Hartong's
      sysmon-modular). Spoor never downloads anything; install it yourself. Key events:
      1 process create, 3 network connection, 11 file create, 13 registry value set,
      22 DNS query.
- [ ] **PowerShell script-block logging** (Microsoft-Windows-PowerShell/Operational **4104**).
      Essential: `powershell`-shell steps over WinRM run *inside* `wsmprovhost.exe`, so they
      create no new process. 4104 is where you'll see them.
- [ ] **Process creation auditing with command lines** (Security **4688** +
      `ProcessCreationIncludeCmdLine_Enabled=1`), useful if you don't run Sysmon.
- [ ] **Logon events** 4624 (type 3) / 4672 from the Spoor host IP.
- [ ] **Scheduled task events** 4698/4699 (needs "Audit Other Object Access Events").
- [ ] Your agent (Elastic Agent/Defend, Wazuh, Splunk UF, ...) ships the Sysmon, PowerShell
      and Security channels, and you can search them.
- [ ] **EDR in detect-only / audit mode** for first runs. Prevent mode works, but blocked steps
      show as *attempted/blocked* in the answer key (which is itself valid telemetry).
- [ ] Clocks in sync (`w32tm /resync`); preflight warns above 2 minutes of skew.

## What each channel looks like

| Channel | Shell | Process tree on the target |
|---|---|---|
| WinRM | `cmd` | `svchost.exe (WinRM)` → `winrshost.exe` → `cmd.exe /c …` |
| WinRM | `powershell` | runs inside `wsmprovhost.exe` (no child process; see 4104) |
| WinRM | `powershell_encoded` | `winrshost.exe` → `cmd.exe` → `powershell.exe -NoProfile -EncodedCommand …` |
| WMI | any | `WmiPrvSE.exe` → `cmd.exe /Q /c … 1> \\127.0.0.1\ADMIN$\__<ts> 2>&1` |

WMI returns no exit code, so Spoor judges WMI step status from the output.

## Tear-down

Run `scripts/Disable-SpoorTarget.ps1` (add `-RemoveUser`), or simply revert the VM snapshot.
