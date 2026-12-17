<#
.SYNOPSIS
  Removes the Spoor agent and everything its installer created.

.DESCRIPTION
  Run it in an elevated PowerShell on the target (or let Spoor's Uninstall button, or the
  agent's 7-day self-expiry, run it for you). It removes:
    - the scheduled tasks "\Spoor Agent" and "\Spoor Agent Uninstall"
    - any running agent process
    - the local account spoor-agent, its profile, and its deny-logon rights
    - the folder %ProgramData%\Spoor (agent, config, logs)
  It is safe to run more than once. Pending campaign cleanups should run first: use Spoor's
  Uninstall button when Spoor is reachable, which queues them before removing the agent.

.PARAMETER Quiet
  No console output (used when Spoor or the agent runs it).
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch] $Quiet)
$ErrorActionPreference = 'Continue'

$Root = Join-Path $env:ProgramData 'Spoor'
$AccountName = 'spoor-agent'

function Say([string] $Text) { if (-not $Quiet) { Write-Host $Text } }

function Set-SpoorLogonDeny([string] $Sid, [bool] $Present) {
    # Adds or removes *SID on the deny-interactive and deny-RDP logon rights (via secedit).
    $work = Join-Path $env:TEMP ('spoor-secedit-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    try {
        $export = Join-Path $work 'export.inf'
        & secedit.exe /export /cfg $export /areas USER_RIGHTS /quiet | Out-Null
        $current = if (Test-Path $export) { Get-Content -Path $export -Encoding Unicode } else { @() }
        $lines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]')
        foreach ($right in @('SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight')) {
            $existing = $current | Where-Object { $_ -match "^\s*$right\s*=" } | Select-Object -First 1
            $values = @()
            if ($existing) { $values = @(($existing -split '=', 2)[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $values = @($values | Where-Object { $_ -ne "*$Sid" })
            if ($Present) { $values += "*$Sid" }
            $lines += "$right = " + ($values -join ',')
        }
        $cfg = Join-Path $work 'spoor.inf'
        Set-Content -Path $cfg -Value $lines -Encoding Unicode
        & secedit.exe /configure /db (Join-Path $work 'spoor.sdb') /cfg $cfg /areas USER_RIGHTS /quiet | Out-Null
    } finally {
        Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 1. Stop and remove the agent's task, then any agent process still running.
$task = Get-ScheduledTask -TaskName 'Spoor Agent' -TaskPath '\' -ErrorAction SilentlyContinue
if ($task) {
    Stop-ScheduledTask -TaskName 'Spoor Agent' -TaskPath '\' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'Spoor Agent' -TaskPath '\' -Confirm:$false
    Say '[+] Removed scheduled task \Spoor Agent'
}
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -like '*\Spoor\agent.ps1*' } |
    ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName Terminate | Out-Null; Say "[+] Stopped agent process $($_.ProcessId)" }

# 2. The spoor-agent account: rights first (they reference its SID), then the user and profile.
$user = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
if ($user) {
    $sid = $user.SID.Value
    Set-SpoorLogonDeny -Sid $sid -Present $false
    Remove-LocalUser -Name $AccountName
    Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue |
        Remove-CimInstance -ErrorAction SilentlyContinue
    Say "[+] Removed local account $AccountName and its profile"
}

# 3. Files.
if (Test-Path $Root) {
    Remove-Item -Path $Root -Recurse -Force
    Say "[+] Removed $Root"
}

# 4. The one-shot uninstall task (if Spoor or the agent started us through it), and our copy.
if (Get-ScheduledTask -TaskName 'Spoor Agent Uninstall' -TaskPath '\' -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName 'Spoor Agent Uninstall' -TaskPath '\' -Confirm:$false
}
if ($PSCommandPath -and $PSCommandPath -like "$env:SystemRoot\Temp\*") {
    Remove-Item -Path $PSCommandPath -Force -ErrorAction SilentlyContinue
}
Say '[+] Spoor agent removed.'
