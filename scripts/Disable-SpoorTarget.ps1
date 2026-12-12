<#
.SYNOPSIS
    Undo Enable-SpoorTarget.ps1 on a lab machine.

.DESCRIPTION
    Run in an elevated PowerShell ON THE TARGET. Reads C:\ProgramData\Spoor\target-state.json
    (written by Enable-SpoorTarget.ps1) and restores what was there before:
      * removes the 'Spoor' firewall rules,
      * restores LocalAccountTokenFilterPolicy, script-block logging and command-line auditing,
      * disables WinRM again if it was not running before,
      * with -RemoveUser, deletes the local account Enable-SpoorTarget.ps1 created.
    Use -KeepLogging to leave the logging settings on (they're useful for any hunting lab).
    Reverting the VM snapshot is the most thorough rollback.

.EXAMPLE
    .\Disable-SpoorTarget.ps1 -RemoveUser
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$RemoveUser,
    [switch]$KeepLogging
)

$ErrorActionPreference = 'Stop'
$statePath = Join-Path $env:ProgramData 'Spoor\target-state.json'
$changes = New-Object System.Collections.Generic.List[string]

function Restore-RegValue($Path, $Name, $Original) {
    if ($null -eq $Original) {
        Remove-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    } else {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -PropertyType DWord -Value ([int]$Original) -Force | Out-Null
    }
}

# Firewall rules are removed even without a state file.
$rules = Get-NetFirewallRule -Group 'Spoor' -ErrorAction SilentlyContinue
if ($rules) {
    $rules | Remove-NetFirewallRule
    $changes.Add("Removed $(@($rules).Count) 'Spoor' firewall rules")
}

if (-not (Test-Path $statePath)) {
    Write-Host "[!] No state file at $statePath; only firewall rules were removed." -ForegroundColor Yellow
    $changes | ForEach-Object { Write-Host "  [-] $_" }
    return
}
$state = Get-Content $statePath -Raw | ConvertFrom-Json

Restore-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy' $state.token_policy
$changes.Add("LocalAccountTokenFilterPolicy restored to '$($state.token_policy)'")

if ($state.logging_changed -and -not $KeepLogging) {
    Restore-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' $state.scriptblock_logging
    Restore-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' $state.cmdline_auditing
    if ("$($state.process_audit_before)" -notmatch 'Success') {
        auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:disable | Out-Null
    }
    $changes.Add('Logging settings restored')
}

if (-not $state.winrm_was_running) {
    Disable-PSRemoting -Force -WarningAction SilentlyContinue
    Stop-Service WinRM -Force
    Set-Service WinRM -StartupType $state.winrm_start_type
    $changes.Add('WinRM stopped (it was not running before Spoor)')
}

if ($RemoveUser -and $state.created_user) {
    Remove-LocalUser -Name $state.created_user -ErrorAction SilentlyContinue
    $changes.Add("Removed local account '$($state.created_user)'")
}

Remove-Item -Path $statePath -Force
Write-Host 'Spoor target rollback:' -ForegroundColor Green
$changes | ForEach-Object { Write-Host "  [-] $_" }
