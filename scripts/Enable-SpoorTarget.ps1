<#
.SYNOPSIS
    Prepare a Windows LAB machine to be a Spoor target (WinRM + WMI, agentless).

.DESCRIPTION
    Run this in an elevated PowerShell ON THE TARGET. It:
      * enables WinRM (HTTP 5985, NTLM; Basic auth and unencrypted traffic stay OFF),
      * opens the firewall for the Spoor host IP only: 5985 (WinRM), 135 + dynamic RPC (WMI/DCOM),
        445 (SMB, used to read WMI output from ADMIN$),
      * with -LocalAccount, sets LocalAccountTokenFilterPolicy=1 so a local admin account gets a
        full token over the network (needed for WMI/ADMIN$ and WinRM as a non-builtin admin),
      * with -EnableLogging, turns on PowerShell script-block logging (4104) and process-creation
        auditing with command lines (4688).
    It records what it changed in C:\ProgramData\Spoor\target-state.json so
    Disable-SpoorTarget.ps1 can put things back. Snapshot the VM first anyway.

    For lab networks you own or are authorized to test. Spoor generates suspicious activity on purpose.

.PARAMETER SpoorHost
    The lab IP of the Docker host running Spoor (SPOOR_ADVERTISE_HOST).

.PARAMETER LocalAccount
    You will add this target to Spoor with a LOCAL account (e.g. .\spoor-svc), not a domain account.

.PARAMETER EnableLogging
    Also enable script-block logging and command-line process auditing (recommended).

.PARAMETER CreateUser
    Create a local admin account with this name (you'll be prompted for its password).
    Implies -LocalAccount.

.EXAMPLE
    .\Enable-SpoorTarget.ps1 -SpoorHost 192.168.56.2 -LocalAccount -EnableLogging

.EXAMPLE
    .\Enable-SpoorTarget.ps1 -SpoorHost 192.168.56.2 -CreateUser spoor-svc -EnableLogging
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F:.]+$')]
    [string]$SpoorHost,
    [switch]$LocalAccount,
    [switch]$EnableLogging,
    [string]$CreateUser
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $env:ProgramData 'Spoor'
$statePath = Join-Path $stateDir 'target-state.json'
$changes = New-Object System.Collections.Generic.List[string]

function Get-RegValue($Path, $Name) {
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $item) { return $item.$Name } else { return $null }
}

function Set-RegDword($Path, $Name, $Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
}

# Keep the ORIGINAL state from the first run, so running this twice doesn't lose it.
if (Test-Path $statePath) {
    $state = Get-Content $statePath -Raw | ConvertFrom-Json
    Write-Host "[i] Existing state file found; keeping the original pre-Spoor values."
} else {
    $winrmSvc = Get-Service WinRM
    $state = [pscustomobject]@{
        created              = (Get-Date).ToString('o')
        winrm_was_running    = ($winrmSvc.Status -eq 'Running')
        winrm_start_type     = [string]$winrmSvc.StartType
        token_policy         = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy'
        scriptblock_logging  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
        cmdline_auditing     = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
        process_audit_before = ((auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /r | ConvertFrom-Csv).'Inclusion Setting')
        logging_changed      = $false
        created_user         = $null
    }
}

Write-Host "Spoor target setup (Spoor host: $SpoorHost)" -ForegroundColor Magenta

# --- Optional lab account ------------------------------------------------------------------
if ($CreateUser) {
    $LocalAccount = $true
    if (-not (Get-LocalUser -Name $CreateUser -ErrorAction SilentlyContinue)) {
        $pw = Read-Host -AsSecureString "Password for new local admin '$CreateUser'"
        New-LocalUser -Name $CreateUser -Password $pw -PasswordNeverExpires `
            -Description 'Spoor lab account (adversary simulation). Remove when done.' | Out-Null
        $adminGroup = (Get-LocalGroup -SID 'S-1-5-32-544').Name
        Add-LocalGroupMember -Group $adminGroup -Member $CreateUser
        $state.created_user = $CreateUser
        $changes.Add("Created local admin account '$CreateUser'")
    } else {
        Write-Host "[i] User '$CreateUser' already exists; not changing it."
    }
}

# --- WinRM -------------------------------------------------------------------------------
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
$changes.Add('WinRM enabled (HTTP 5985, NTLM/Kerberos; Basic and unencrypted disabled)')

# --- Firewall: only the Spoor host ---------------------------------------------------------
$rules = @(
    @{ Name = 'Spoor WinRM';            Port = '5985' },
    @{ Name = 'Spoor RPC Endpoint Map'; Port = 'RPCEPMap' },
    @{ Name = 'Spoor RPC Dynamic';      Port = 'RPC' },
    @{ Name = 'Spoor SMB';              Port = '445' }
)
foreach ($r in $rules) {
    Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $r.Name -Group 'Spoor' -Direction Inbound -Protocol TCP `
        -LocalPort $r.Port -RemoteAddress $SpoorHost -Action Allow -Profile Any | Out-Null
    $changes.Add("Firewall: allow TCP $($r.Port) from $SpoorHost ($($r.Name))")
}

# --- Local account token policy ------------------------------------------------------------
if ($LocalAccount) {
    Set-RegDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy' 1
    $changes.Add('LocalAccountTokenFilterPolicy = 1 (local admins get a full token over the network)')
}

# --- Logging -------------------------------------------------------------------------------
if ($EnableLogging) {
    Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
    Set-RegDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
    auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
    $state.logging_changed = $true
    $changes.Add('PowerShell script-block logging enabled (event 4104)')
    $changes.Add('Process creation auditing with command lines enabled (event 4688)')
}

New-Item -Path $stateDir -ItemType Directory -Force | Out-Null
$state | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8

Write-Host ''
Write-Host 'Changes made:' -ForegroundColor Green
$changes | ForEach-Object { Write-Host "  [+] $_" }
Write-Host ''
Write-Host "State saved to $statePath (used by Disable-SpoorTarget.ps1)."
if (-not (Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue)) {
    Write-Host '[!] Sysmon is not installed. Spoor works without it, but hunting is much richer with it.' -ForegroundColor Yellow
}
Write-Host 'Next: add this host in the Spoor wizard and run Preflight.'
