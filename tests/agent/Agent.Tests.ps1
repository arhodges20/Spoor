<#
  Pester tests for the PowerShell agent (spoor/agent/ps/agent.ps1).

    Invoke-Pester -Path tests/agent -Output Detailed

  They run on Linux in CI (pwsh on ubuntu-latest) and on Windows. Nothing here touches a
  network or the machine: HTTP, process launch and uninstall are mocked. The accept/reject
  cases come from tests/agent/vectors.json, which scripts/gen_agent_allowlist.py writes from
  the Python implementation, so both implementations are held to the same answers.
#>

BeforeDiscovery {
    # -ForEach turns hashtable keys into variables ($nonce, $command, ...), so convert the
    # JSON objects into hashtables while the tests are being discovered.
    function ConvertTo-Cases($Items) {
        foreach ($item in $Items) {
            $h = @{}
            foreach ($p in $item.PSObject.Properties) { $h[$p.Name] = $p.Value }
            $h
        }
    }
    $v = Get-Content -Raw (Join-Path $PSScriptRoot 'vectors.json') | ConvertFrom-Json
    $RequestCases = @(ConvertTo-Cases $v.request_macs)
    $ResponseCases = @(ConvertTo-Cases $v.response_macs)
    $CommandCases = @(ConvertTo-Cases $v.commands)
    $LaunchCases = @(ConvertTo-Cases ($v.commands | Where-Object { $_.ok }))
    $SinkCases = @(ConvertTo-Cases $v.sink_urls)
}

BeforeAll {
    $repo = Resolve-Path (Join-Path $PSScriptRoot '..' '..')
    . (Join-Path $repo 'spoor' 'agent' 'ps' 'agent.ps1') -NoMain
    $script:Vectors = Get-Content -Raw (Join-Path $PSScriptRoot 'vectors.json') | ConvertFrom-Json
    $script:Key = [Text.Encoding]::ASCII.GetBytes($Vectors.key)
    $script:Allow = ConvertTo-SpoorAllowlist $SpoorAllowlistJson
    # Dot-sourcing put the agent's loop state in this block's scope; its functions read it as
    # $script:..., so give the test file's script scope the same defaults.
    foreach ($name in 'SpoorLastRttMs', 'SpoorCheckinEvery', 'SpoorNextCheckin', 'SpoorLastWrite', 'SpoorTaskCount') {
        Set-Variable -Scope Script -Name $name -Value (Get-Variable -Name $name -ValueOnly)
    }

    function Get-Utf8([string] $Text) { , [Text.Encoding]::UTF8.GetBytes($Text) }
}

Describe 'Installer variable scope' {
    It 'keeps the validated agent execution parameter separate from the task action' {
        & {
            . (Join-Path $repo 'spoor' 'agent' 'ps' 'agent.ps1') -NoMain
            try {
                $action = 'MSFT_TaskExecAction'
                throw 'Expected the validated parameter to reject a task action.'
            } catch {
                $_.FullyQualifiedErrorId | Should -BeLike 'ValidateSetFailure*'
            }
            $taskAction = [pscustomobject]@{ Type = 'MSFT_TaskExecAction' }
            $Action | Should -BeExactly 'run'
            $taskAction.Type | Should -BeExactly 'MSFT_TaskExecAction'
        }
        $installScript = Get-Content -Raw (Join-Path $repo 'spoor' 'agent' 'ps' 'install.ps1')
        $installScript | Should -Not -Match '(?i)\$action\b'
    }
}

Describe 'Request and response signatures' {
    It 'signs requests exactly like Spoor (<path>, body "<body>")' -ForEach $RequestCases {
        Get-SpoorRequestMac $Key $ts $nonce $method $path (Get-Utf8 $body) | Should -BeExactly $mac
    }

    It 'computes response signatures exactly like Spoor (HTTP <status>)' -ForEach $ResponseCases {
        Get-SpoorResponseMac $Key $ts $nonce $status (Get-Utf8 $body) | Should -BeExactly $mac
    }

    Context 'Test-SpoorResponse' {
        BeforeAll {
            $script:R = $Vectors.response_macs[2]
            $script:Body = Get-Utf8 $R.body
            $script:Now = [double]$R.ts + 10
        }

        It 'accepts the genuine response' {
            Test-SpoorResponse $Key $R.nonce $R.status $Body $R.ts $R.mac $Now | Should -BeNullOrEmpty
        }
        It 'rejects an unsigned response' {
            Test-SpoorResponse $Key $R.nonce $R.status $Body $null $null $Now | Should -Match 'unsigned'
        }
        It 'rejects a captured response replayed to a later request (another nonce)' {
            $other = 'ff' * 16
            Test-SpoorResponse $Key $other $R.status $Body $R.ts $R.mac $Now | Should -Match 'signature'
        }
        It 'rejects a response signed with another key' {
            $wrong = [Text.Encoding]::ASCII.GetBytes('another-agents-secret')
            Test-SpoorResponse $wrong $R.nonce $R.status $Body $R.ts $R.mac $Now | Should -Match 'signature'
        }
        It 'rejects a tampered body' {
            $tampered = Get-Utf8 ($R.body + ' ')
            Test-SpoorResponse $Key $R.nonce $R.status $tampered $R.ts $R.mac $Now | Should -Match 'signature'
        }
        It 'rejects a changed status code' {
            Test-SpoorResponse $Key $R.nonce 500 $Body $R.ts $R.mac $Now | Should -Match 'signature'
        }
        It 'rejects a response more than 5 minutes old or ahead' {
            Test-SpoorResponse $Key $R.nonce $R.status $Body $R.ts $R.mac ($Now + 301) | Should -Match '5-minute'
            Test-SpoorResponse $Key $R.nonce $R.status $Body $R.ts $R.mac ($Now - 400) | Should -Match '5-minute'
        }
        It 'rejects a malformed timestamp' {
            Test-SpoorResponse $Key $R.nonce $R.status $Body '12.5' $R.mac $Now | Should -Match 'timestamp'
        }
    }

    It 'compares signatures without short-circuiting on length or content' {
        Test-SpoorEqual 'abcd' 'abcd' | Should -BeTrue
        Test-SpoorEqual 'abcd' 'abce' | Should -BeFalse
        Test-SpoorEqual 'abcd' 'abc' | Should -BeFalse
        Test-SpoorEqual 'ABCD' 'abcd' | Should -BeFalse
        Test-SpoorEqual '' '' | Should -BeTrue
    }

    It 'makes 32-hex-character nonces that differ every time' {
        $a = New-SpoorNonce; $b = New-SpoorNonce
        $a | Should -Match '^[0-9a-f]{32}$'
        $a | Should -Not -Be $b
    }
}

Describe 'Template verification (safety rule 1)' {
    It 'uses the same placeholder classes and sink pattern as Spoor' {
        $SpoorPlaceholderClass.name | Should -BeExactly $Vectors.placeholder_classes.name
        $SpoorPlaceholderClass.hex | Should -BeExactly $Vectors.placeholder_classes.hex
        $SpoorSinkUrlPattern | Should -BeExactly $Vectors.sink_url_pattern
    }

    It 'gives the same verdict as Spoor: <why> <technique_id>/<phase> -> <ok>' -ForEach $CommandCases {
        $reason = Test-SpoorCommand $Allow $technique_id $phase $shell $command $sink
        if ($ok) { $reason | Should -BeNullOrEmpty } else { $reason | Should -Not -BeNullOrEmpty }
    }

    It 'launches accepted commands exactly as the answer key shows (<technique_id>)' -ForEach $LaunchCases {
        $l = Get-SpoorLaunch $shell $command
        "$($l.File) $($l.Arguments)" | Should -BeExactly $launch
    }

    It 'accepts only plain http(s) sink URLs: "<url>" -> <ok>' -ForEach $SinkCases {
        Test-SpoorSinkUrl $url | Should -Be $ok
    }

    It 'treats technique ids case-sensitively' {
        $id = @($Allow.Keys)[0]
        $Allow.ContainsKey($id) | Should -BeTrue
        $Allow.ContainsKey($id.ToUpperInvariant()) | Should -BeFalse
    }

    It 'covers every technique in the embedded allowlist' {
        $Allow.Count | Should -BeGreaterThan 30
        foreach ($id in $Allow.Keys) { $Allow[$id].run | Should -Not -BeNullOrEmpty }
    }

    It 'refuses an unknown launch shell instead of guessing' {
        { Get-SpoorLaunch 'bash' 'id' } | Should -Throw '*unknown shell*'
    }
}

Describe 'Running tasks' {
    BeforeAll {
        $script:SpoorAllowlist = $Allow
        $script:SpoorConfig = [pscustomobject]@{ sink_url = $Vectors.sink; url = 'http://192.168.56.2:8000' }
        $script:SpoorTaskCount = 0
        $script:SpoorRoot = Join-Path $TestDrive 'Spoor'
        $script:Genuine = $Vectors.commands | Where-Object { $_.ok -and $_.why -eq 'genuine' } | Select-Object -First 1
    }

    BeforeEach {
        Mock Invoke-SpoorProcess { @{ outcome = 'ran'; exit_code = 0; output = 'ok' } }
        Mock Invoke-SpoorSigned { @{ Status = 200; Data = [pscustomobject]@{ ack = $true } } }
    }

    It 'runs a genuine step and reports it' {
        $task = [pscustomobject]@{ step_id = 7; technique_id = $Genuine.technique_id; phase = $Genuine.phase
                                   shell = $Genuine.shell; command = $Genuine.command; timeout = 90 }
        Invoke-SpoorTask $task
        Should -Invoke Invoke-SpoorProcess -Times 1 -Exactly
        Should -Invoke Invoke-SpoorSigned -Times 1 -Exactly -ParameterFilter {
            $PathWithQuery -eq '/agent/v1/result' -and $Payload.outcome -eq 'ran' -and $Payload.step_id -eq 7
        }
    }

    It 'refuses a tampered step without starting a process: <name>' -ForEach @(
        @{ name = 'appended command'; suffix = ' ; calc' }
        @{ name = 'subexpression'; suffix = ' $(calc)' }
        @{ name = 'backticks'; suffix = ' `calc`' }
        @{ name = 'extra argument'; suffix = ' -Extra 1' }
    ) {
        $task = [pscustomobject]@{ step_id = 8; technique_id = $Genuine.technique_id; phase = $Genuine.phase
                                   shell = $Genuine.shell; command = $Genuine.command + $suffix; timeout = 90 }
        Invoke-SpoorTask $task
        Should -Invoke Invoke-SpoorProcess -Times 0 -Exactly
        Should -Invoke Invoke-SpoorSigned -Times 1 -Exactly -ParameterFilter {
            $Payload.outcome -eq 'refused' -and $Payload.error -match 'template'
        }
    }

    It 'clamps the timeout Spoor asks for' {
        $task = [pscustomobject]@{ step_id = 9; technique_id = $Genuine.technique_id; phase = $Genuine.phase
                                   shell = $Genuine.shell; command = $Genuine.command; timeout = 99999 }
        Invoke-SpoorTask $task
        Should -Invoke Invoke-SpoorProcess -Times 1 -Exactly -ParameterFilter { $TimeoutSeconds -eq 600 }
    }
}

Describe 'Polling and lifecycle' {
    BeforeAll {
        $script:SpoorAllowlist = $Allow
        $script:SpoorRoot = Join-Path $TestDrive 'Spoor'
        $script:SpoorLastWrite = 0
    }
    BeforeEach {
        Mock Set-SpoorLastContact { }
        Mock Invoke-SpoorSelfUninstall { }
        Mock Invoke-SpoorTask { }
    }

    It 'stops, without uninstalling, when a newer install replaced it (410 stop)' {
        Mock Invoke-SpoorSigned { @{ Status = 410; Data = [pscustomobject]@{ control = 'stop' } } }
        Invoke-SpoorPoll | Should -Be 'stop'
        Should -Invoke Invoke-SpoorSelfUninstall -Times 0 -Exactly
    }

    It 'uninstalls itself when it was removed in Spoor (410 uninstall, e.g. a lost first answer)' {
        Mock Invoke-SpoorSigned { @{ Status = 410; Data = [pscustomobject]@{ control = 'uninstall' } } }
        Invoke-SpoorPoll | Should -Be 'stop'
        Should -Invoke Invoke-SpoorSelfUninstall -Times 1 -Exactly
    }

    It 'obeys the same controls on check-in' {
        Mock Get-SpoorLocalIp { '192.168.56.11' }
        Mock Get-SpoorPosture { @{} }
        Mock Test-SpoorSinkPath { @{ token = '0123456789abcdef'; result = 'ok'; detail = '' } }
        Mock Get-SpoorOsName { 'Windows 11 Pro 10.0.22631' }
        Mock Test-SpoorElevated { $true }
        $script:SpoorConfig = [pscustomobject]@{ url = 'http://192.168.56.2:8000' }
        Mock Invoke-SpoorSigned { @{ Status = 410; Data = [pscustomobject]@{ control = 'uninstall' } } }
        Invoke-SpoorCheckin | Should -Be 'stop'
        Should -Invoke Invoke-SpoorSelfUninstall -Times 1 -Exactly
    }

    It 'applies the poll settings Spoor returns at check-in' {
        Mock Get-SpoorLocalIp { '192.168.56.11' }
        Mock Get-SpoorPosture { @{} }
        Mock Test-SpoorSinkPath { @{ token = '0123456789abcdef'; result = 'ok'; detail = '' } }
        Mock Get-SpoorOsName { 'Windows 11 Pro 10.0.22631' }
        Mock Test-SpoorElevated { $true }
        $script:SpoorCheckinEvery = 600
        $script:SpoorConfig = [pscustomobject]@{ url = 'http://192.168.56.2:8000'; poll_min = 10; poll_max = 20; expiry_days = 7 }
        Mock Invoke-SpoorSigned {
            @{ Status = 200; Data = [pscustomobject]@{ ok = $true; checkin_s = 600
               config = [pscustomobject]@{ poll_min = 30; poll_max = 45; expiry_days = 3 } } }
        }
        Invoke-SpoorCheckin | Should -Be 'ok'
        $script:SpoorConfig.poll_max | Should -Be 45
        $script:SpoorConfig.expiry_days | Should -Be 3
    }

    It 'uninstalls itself when Spoor asks' {
        Mock Invoke-SpoorSigned { @{ Status = 200; Data = [pscustomobject]@{ control = 'uninstall'; tasks = @(); more = $false } } }
        Invoke-SpoorPoll | Should -Be 'stop'
        Should -Invoke Invoke-SpoorSelfUninstall -Times 1 -Exactly
    }

    It 'runs each task it is given and asks again when more are due' {
        Mock Invoke-SpoorSigned {
            @{ Status = 200; Data = [pscustomobject]@{ tasks = @([pscustomobject]@{ step_id = 1 }); more = $true } }
        }
        Invoke-SpoorPoll | Should -Be 'more'
        Should -Invoke Invoke-SpoorTask -Times 1 -Exactly
    }

    It 'uninstalls itself after expiry_days without reaching Spoor' {
        Mock Read-SpoorConfig {
            Set-Variable -Scope Script -Name SpoorConfig -Value ([pscustomobject]@{
                url = 'http://192.168.56.2:8000'; expiry_days = 7; poll_min = 10; poll_max = 20 })
        }
        Mock Invoke-SpoorCheckin { throw 'unreachable' }
        Mock Invoke-SpoorPoll { throw 'unreachable' }
        Mock Get-SpoorLastContact { (Get-SpoorNow) - 8 * 86400 }
        Start-SpoorAgent -Once
        Should -Invoke Invoke-SpoorSelfUninstall -Times 1 -Exactly
    }

    It 'keeps trying while Spoor has been away for less than expiry_days' {
        Mock Read-SpoorConfig {
            Set-Variable -Scope Script -Name SpoorConfig -Value ([pscustomobject]@{
                url = 'http://192.168.56.2:8000'; expiry_days = 7; poll_min = 10; poll_max = 20 })
        }
        Mock Invoke-SpoorCheckin { throw 'unreachable' }
        Mock Invoke-SpoorPoll { throw 'unreachable' }
        Mock Get-SpoorLastContact { (Get-SpoorNow) - 6 * 86400 }
        Start-SpoorAgent -Once | Should -Match 'poll: idle'
        Should -Invoke Invoke-SpoorSelfUninstall -Times 0 -Exactly
    }
}

Describe 'Sink path test (reverse path, as techniques reach it)' {
    It 'classifies <name> as <want>' -ForEach @(
        @{ name = 'a refused connect'; want = 'refused'
           make = { [System.Net.WebException]::new('x', [System.Net.Sockets.SocketException]::new(10061)) } }
        @{ name = 'a socket timeout'; want = 'timeout'
           make = { [System.Net.WebException]::new('x', [System.Net.Sockets.SocketException]::new(10060)) } }
        @{ name = 'no route to host'; want = 'unreachable'
           make = { [System.Net.Sockets.SocketException]::new(10065) } }
        @{ name = 'a DNS failure'; want = 'dns'
           make = { [System.Net.WebException]::new('x', [System.Net.WebExceptionStatus]::NameResolutionFailure) } }
        @{ name = 'a WebException timeout'; want = 'timeout'
           make = { [System.Net.WebException]::new('x', [System.Net.WebExceptionStatus]::Timeout) } }
        @{ name = 'an HTTP error status'; want = 'http'
           make = { [System.Net.WebException]::new('x', [System.Net.WebExceptionStatus]::ProtocolError) } }
        @{ name = 'a cancelled request (PowerShell 7 timeout)'; want = 'timeout'
           make = { [System.Threading.Tasks.TaskCanceledException]::new('x') } }
        @{ name = 'anything else'; want = 'error'
           make = { [System.InvalidOperationException]::new('x') } }
    ) {
        ConvertTo-SpoorProbeResult (& $make) | Should -Be $want
    }

    It 'fetches the preflight URL under the enrolled sink with a fresh 16-hex token' {
        $script:SpoorConfig = [pscustomobject]@{ sink_url = 'http://192.168.56.2:8000/sink' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 204 } }
        $p = Test-SpoorSinkPath
        $p.token | Should -Match '\A[0-9a-f]{16}\z'
        $p.result | Should -Be 'ok'
        $p.detail | Should -Be 'HTTP 204'
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
            $Uri -eq "http://192.168.56.2:8000/sink/preflight/$($p.token)"
        }
        (Test-SpoorSinkPath).token | Should -Not -Be $p.token
    }

    It 'reports how the request failed instead of throwing' {
        $script:SpoorConfig = [pscustomobject]@{ sink_url = 'http://192.168.56.2:8000/sink' }
        Mock Invoke-WebRequest { throw [System.Net.WebException]::new('timed out', [System.Net.WebExceptionStatus]::Timeout) }
        $p = Test-SpoorSinkPath
        $p.result | Should -Be 'timeout'
        $p.detail | Should -Be 'timed out'
    }
}

Describe 'Logging' {
    BeforeAll { $script:SpoorRoot = Join-Path $TestDrive 'Spoor' }

    It 'rotates the log and keeps at most five old files' {
        $SpoorLogMaxBytes = 200
        1..60 | ForEach-Object { Write-SpoorLog ("line {0} " -f $_ + ('x' * 40)) }
        $files = Get-ChildItem (Join-Path $SpoorRoot 'logs') -Filter 'agent*.log'
        $files.Count | Should -BeLessOrEqual 6
        (Get-Item (Join-Path $SpoorRoot 'logs' 'agent.log')).Length | Should -BeLessOrEqual 400
    }

    It 'never throws, even when the log folder cannot be written' {
        $SpoorRoot = Join-Path $TestDrive 'missing' "bad`0name"
        { Write-SpoorLog 'hello' } | Should -Not -Throw
    }
}

Describe 'Known infrastructure stays identical' {
    It 'has the same Set-SpoorLogonDeny in the agent and the uninstaller' {
        $repo = Resolve-Path (Join-Path $PSScriptRoot '..' '..')
        $get = {
            param($file)
            $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
            $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Set-SpoorLogonDeny' }, $true).Extent.Text
        }
        $agentFn = & $get (Join-Path $repo 'spoor' 'agent' 'ps' 'agent.ps1')
        $uninstallFn = & $get (Join-Path $repo 'spoor' 'agent' 'ps' 'Uninstall-SpoorAgent.ps1')
        $agentFn | Should -Not -BeNullOrEmpty
        $agentFn | Should -BeExactly $uninstallFn
    }

    It 'parses every shipped script without errors' {
        $repo = Resolve-Path (Join-Path $PSScriptRoot '..' '..')
        foreach ($name in 'agent.ps1', 'install.ps1', 'Uninstall-SpoorAgent.ps1') {
            $errors = $null
            [void][Management.Automation.Language.Parser]::ParseFile(
                (Join-Path $repo 'spoor' 'agent' 'ps' $name), [ref]$null, [ref]$errors)
            $errors | Should -BeNullOrEmpty -Because $name
        }
    }
}
