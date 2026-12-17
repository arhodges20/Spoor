# Isolated language regression. No agent files, networking or Windows services.
#requires -Version 5.1
$ErrorActionPreference = 'Stop'
& {
    . {
        [CmdletBinding()]
        param([ValidateSet('run', 'once')] [string] $Action = 'run', [switch] $NoMain)
    } -NoMain

    try {
        $action = 'MSFT_TaskExecAction'
        throw 'Expected validation to reject the assignment.'
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'ValidateSetFailure*') { throw }
        if ($Action -ne 'run') { throw 'The rejected assignment changed the parameter.' }
        Write-Output "Reproduced $($_.FullyQualifiedErrorId) on PowerShell $($PSVersionTable.PSVersion)"
    }

    $taskAction = [pscustomobject]@{ Type = 'MSFT_TaskExecAction' }
    if ($Action -ne 'run' -or $taskAction.Type -ne 'MSFT_TaskExecAction') {
        throw 'The task action changed the execution parameter.'
    }
}
