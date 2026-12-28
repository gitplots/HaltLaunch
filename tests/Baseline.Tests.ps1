BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Now = Get-Date '2026-12-13T10:00:00'

    # No test reads the real services, tasks, ports, accounts or event logs: all are replaced.
    function Get-TestItem {
        param([string]$Key, [string]$Name = $Key, [string]$Command = '', [string]$Start = '', [string]$Account = '')
        [pscustomobject]@{ Key = $Key; Name = $Name; Command = $Command; Start = $Start; Account = $Account }
    }
    function Get-TestSnapshot {
        param([hashtable]$With = @{}, [string[]]$Unreadable = @(), [datetime]$Time = $script:Now)
        $sections = [ordered]@{}
        foreach ($name in 'services', 'tasks', 'startup', 'listeners', 'users', 'admins') {
            $sections[$name] = if ($With.ContainsKey($name)) { @($With[$name]) } else { @() }
        }
        [pscustomobject]@{ Schema = 1; Time = $Time.ToUniversalTime().ToString('o'); Sections = $sections; Unreadable = $Unreadable }
    }
    function Get-DiffFinding {
        param($Before, $After)
        , @(InModuleScope HaltLaunch -Parameters @{ B = $Before; A = $After } { Get-HLSnapshotDiffFinding -Before $B -After $A })
    }
    function Get-TestEvent {
        param([int]$Id, [hashtable]$Data = @{}, [datetime]$Time = $script:Now, [int]$Level = 4)
        [pscustomobject]@{ Time = $Time; Id = $Id; Level = $Level; Data = $Data }
    }
    $script:Svc = Get-TestItem -Key 'Spooler' -Name 'Print Spooler' -Command 'C:\Windows\System32\spoolsv.exe' -Start 'Auto' -Account 'LocalSystem'
}

Describe 'Compare-HLSnapshotSection' {
    It 'finds what is new, changed and gone' {
        $before = @(
            (Get-TestItem -Key 'a' -Command 'one.exe')
            (Get-TestItem -Key 'b' -Command 'two.exe')
            (Get-TestItem -Key 'c' -Command 'three.exe')
        )
        $after = @(
            (Get-TestItem -Key 'a' -Command 'one.exe')
            (Get-TestItem -Key 'b' -Command 'other.exe')
            (Get-TestItem -Key 'd' -Command 'four.exe')
        )
        $d = InModuleScope HaltLaunch -Parameters @{ B = $before; A = $after } { Compare-HLSnapshotSection -Before $B -After $A }
        @($d.Added).Count | Should -Be 1
        $d.Added[0].Key | Should -Be 'd'
        @($d.Changed).Count | Should -Be 1
        $d.Changed[0].What | Should -Match "command was 'two.exe', now 'other.exe'"
        @($d.Removed).Count | Should -Be 1
        $d.Removed[0].Key | Should -Be 'c'
    }

    It 'copes with empty lists' {
        $d = InModuleScope HaltLaunch { Compare-HLSnapshotSection -Before @() -After @() }
        @($d.Added).Count + @($d.Changed).Count + @($d.Removed).Count | Should -Be 0
    }
}

Describe 'Get-HLCommandRisk' {
    It 'rates <Case>' -ForEach @(
        @{ Case = 'a program in Program Files as fine'; Command = '"C:\Program Files\Tool\tool.exe" --service'; Expected = '' }
        @{ Case = 'a program in AppData as amber'; Command = 'C:\Users\me\AppData\Local\Tool\tool.exe'; Expected = 'Amber' }
        @{ Case = 'a program in a Temp folder as red'; Command = 'C:\Users\me\AppData\Local\Temp\x\tool.exe'; Expected = 'Red' }
        @{ Case = 'a program in Downloads as red'; Command = 'C:\Users\me\Downloads\tool.exe /quiet'; Expected = 'Red' }
        @{ Case = 'a hidden window as red'; Command = ('powershell.exe -W' + 'indowStyle Hid' + 'den -File C:\Tools\a.ps1'); Expected = 'Red' }
        @{ Case = 'an encoded command as red'; Command = ('powershell.exe -e' + 'nc ' + ('QUJD' * 8)); Expected = 'Red' }
        @{ Case = 'download-and-run as red'; Command = ('powershell -c (New-Object Net.WebClient).Down' + 'loadStr' + 'ing(1)'); Expected = 'Red' }
    ) {
        (InModuleScope HaltLaunch -Parameters @{ C = $Command } { Get-HLCommandRisk -Command $C }).Severity | Should -Be $Expected
    }
}

Describe 'Get-HLSnapshotDiffFinding' {
    It 'is all green when nothing changed' {
        $snap = Get-TestSnapshot -With @{ services = @($script:Svc) }
        $f = Get-DiffFinding $snap $snap
        @($f | Where-Object Severity -ne 'Green').Count | Should -Be 0
        $f.Count | Should -Be 6
    }

    It 'reports a new service as amber, with what it runs' {
        $new = Get-TestItem -Key 'ToolSvc' -Name 'Tool Service' -Command '"C:\Program Files\Tool\svc.exe"' -Start 'Auto' -Account 'LocalSystem'
        $f = Get-DiffFinding (Get-TestSnapshot -With @{ services = @($script:Svc) }) (Get-TestSnapshot -With @{ services = @($script:Svc, $new) })
        $hit = @($f | Where-Object { $_.Title -eq 'New service: Tool Service' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Detail | Should -Match 'svc\.exe'
        $hit[0].Detail | Should -Match 'LocalSystem'
    }

    It 'reports a new service running from a Temp folder as red' {
        $new = Get-TestItem -Key 'x' -Name 'Updater' -Command 'C:\Windows\Temp\u.exe' -Start 'Auto'
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ services = @($new) })
        (@($f | Where-Object { $_.Title -eq 'New service: Updater' }))[0].Severity | Should -Be 'Red'
    }

    It 'reports a changed service command' {
        $changed = Get-TestItem -Key 'Spooler' -Name 'Print Spooler' -Command 'C:\Other\spool.exe' -Start 'Auto' -Account 'LocalSystem'
        $f = Get-DiffFinding (Get-TestSnapshot -With @{ services = @($script:Svc) }) (Get-TestSnapshot -With @{ services = @($changed) })
        $hit = @($f | Where-Object { $_.Title -eq 'Changed service: Print Spooler' })
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Detail | Should -Match 'spoolsv\.exe'
    }

    It 'ignores a scheduled task that only went from Ready to Running' {
        $a = Get-TestItem -Key '\T' -Name 'T' -Command 't.exe' -Start 'Ready'
        $b = Get-TestItem -Key '\T' -Name 'T' -Command 't.exe' -Start 'Running'
        $f = Get-DiffFinding (Get-TestSnapshot -With @{ tasks = @($a) }) (Get-TestSnapshot -With @{ tasks = @($b) })
        @($f | Where-Object { $_.Source -eq 'Scheduled tasks' -and $_.Severity -ne 'Green' }).Count | Should -Be 0
    }

    It 'reports a new scheduled task and a new startup item' {
        $task = Get-TestItem -Key '\Tool\Update' -Name 'Update' -Command 'C:\Program Files\Tool\up.exe /silent' -Account 'SYSTEM'
        $run = Get-TestItem -Key 'HKCU:\...\Run|Tool' -Name 'Tool' -Command 'C:\Users\me\AppData\Local\Tool\tool.exe' -Start 'HKCU Run'
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ tasks = @($task); startup = @($run) })
        (@($f | Where-Object { $_.Title -eq 'New scheduled task: Update' }))[0].Severity | Should -Be 'Amber'
        $startup = (@($f | Where-Object { $_.Title -eq 'New startup item: Tool' }))[0]
        $startup.Severity | Should -Be 'Amber'
        $startup.Detail | Should -Match 'any program can write to'
    }

    It 'reports a new administrator as red and a new account as amber' {
        $admin = Get-TestItem -Key 'S-1-5-21-1-2-3-1005' -Name 'PC\helper' -Start 'User'
        $user = Get-TestItem -Key 'S-1-5-21-1-2-3-1005' -Name 'helper' -Start 'enabled'
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ admins = @($admin); users = @($user) })
        (@($f | Where-Object { $_.Title -eq 'New administrator: PC\helper' }))[0].Severity | Should -Be 'Red'
        (@($f | Where-Object { $_.Title -eq 'New local account: helper' }))[0].Severity | Should -Be 'Amber'
    }

    It 'treats a port open to the network as amber and a loopback-only port as information' {
        $open = Get-TestItem -Key 'TCP|0.0.0.0|8080|tool' -Name 'TCP port 8080' -Command 'tool' -Start '0.0.0.0'
        $local = Get-TestItem -Key 'TCP|127.0.0.1|5000|tool' -Name 'TCP port 5000' -Command 'tool' -Start '127.0.0.1'
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ listeners = @($open, $local) })
        (@($f | Where-Object { $_.Title -match '^New listening port: TCP port 8080' }))[0].Severity | Should -Be 'Amber'
        (@($f | Where-Object { $_.Title -match 'reachable from this PC only' }))[0].Severity | Should -Be 'Info'
    }

    It 'lists a new device-discovery listener (such as mDNS from a browser) as information' {
        $mdns = Get-TestItem -Key 'UDP|::|5353|brave' -Name 'UDP port 5353' -Command 'brave' -Start '::'
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ listeners = @($mdns) })
        $hit = @($f | Where-Object { $_.Source -eq 'Listening ports' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Info'
        $hit[0].Detail | Should -Match 'UDP port 5353 \(brave\)'
    }

    It 'is NOT CHECKED (gap), not green, for a part that could not be read' {
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -Unreadable @('tasks'))
        $hit = @($f | Where-Object { $_.Source -eq 'Scheduled tasks' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Gap'
        $hit[0].Title | Should -Match 'Not compared'
    }

    It 'says the new <Kind> past the first 15 were NOT checked (gap), and not when they all fit' -ForEach @(
        @{ Kind = 'services'; Section = 'services'; Words = '2 more new services' }
        @{ Kind = 'listening ports'; Section = 'listeners'; Words = '2 more new listening ports' }
    ) {
        $items = @(1..17 | ForEach-Object {
                if ($Section -eq 'listeners') { Get-TestItem -Key "TCP port $(5000 + $_)" -Command "tool$_.exe" -Start '0.0.0.0' }
                else { Get-TestItem -Key "s$_" -Name "Svc $_" -Command "C:\Program Files\Tool\a$_.exe" -Start 'Auto' }
            })
        $f = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ $Section = $items })
        $gap = @($f | Where-Object Severity -eq 'Gap')
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match $Words
        @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 15
        (InModuleScope HaltLaunch -Parameters @{ F = $f } { (Get-HLVerdict -Findings $F).Verdict }) | Should -Be 'Incomplete'

        $few = Get-DiffFinding (Get-TestSnapshot) (Get-TestSnapshot -With @{ $Section = $items[0..14] })
        @($few | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'says so (gap) when more changed services exist than are listed, and not when they all fit' {
        $names = 1..20 | ForEach-Object { $_ }
        $before = @($names | ForEach-Object { Get-TestItem -Key "s$_" -Name "Svc $_" -Command "C:\Tool\a$_.exe" -Start 'Auto' })
        $after = @($names | ForEach-Object { Get-TestItem -Key "s$_" -Name "Svc $_" -Command "C:\Tool\b$_.exe" -Start 'Auto' })
        $f = Get-DiffFinding (Get-TestSnapshot -With @{ services = $before }) (Get-TestSnapshot -With @{ services = $after })
        $gap = @($f | Where-Object Severity -eq 'Gap')
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match '5 more changed services were NOT listed'
        $few = Get-DiffFinding (Get-TestSnapshot -With @{ services = $before[0..2] }) (Get-TestSnapshot -With @{ services = $after[0..2] })
        @($few | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'mentions what is gone as information' {
        $f = Get-DiffFinding (Get-TestSnapshot -With @{ services = @($script:Svc) }) (Get-TestSnapshot)
        (@($f | Where-Object { $_.Title -match 'no longer there' }))[0].Severity | Should -Be 'Info'
    }
}

Describe 'Saving and loading a baseline' {
    BeforeAll {
        $script:Data = Join-Path $TestDrive 'data-roundtrip'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
    }

    It 'has no baseline before one is saved' {
        InModuleScope HaltLaunch { Get-HLLatestBaselinePath } | Should -BeNullOrEmpty
    }

    It 'round-trips a snapshot and finds the newest file' {
        $snap = Get-TestSnapshot -With @{ services = @($script:Svc) } -Unreadable @('admins')
        $first = InModuleScope HaltLaunch -Parameters @{ S = $snap; N = $script:Now } { Save-HLSnapshotFile -Snapshot $S -Now $N }
        $second = InModuleScope HaltLaunch -Parameters @{ S = $snap; N = $script:Now.AddMinutes(5) } { Save-HLSnapshotFile -Snapshot $S -Label 'before obs!' -Now $N }
        (Split-Path -Leaf $second) | Should -Be '20261213-100500-before-obs.json'
        [System.IO.File]::ReadAllBytes($first)[0] | Should -Be ([byte][char]'{')
        InModuleScope HaltLaunch { Get-HLLatestBaselinePath } | Should -Be $second
        $back = InModuleScope HaltLaunch -Parameters @{ P = $second } { Read-HLSnapshotFile -Path $P }
        @($back.Sections['services']).Count | Should -Be 1
        $back.Sections['services'][0].Command | Should -Be 'C:\Windows\System32\spoolsv.exe'
        @($back.Sections['tasks']).Count | Should -Be 0
        @($back.Unreadable) | Should -Be @('admins')
        ([datetime]$back.Time).ToUniversalTime() | Should -Be $script:Now.ToUniversalTime()
    }

    It 'rejects a file that is not a baseline' {
        $bad = Join-Path $TestDrive 'bad.json'
        Set-Content -LiteralPath $bad -Value '{ "hello": 1 }'
        { InModuleScope HaltLaunch -Parameters @{ P = $bad } { Read-HLSnapshotFile -Path $P } } | Should -Throw '*Not a HaltLaunch baseline*'
    }
}

Describe 'New-HLBaseline (baseline)' {
    BeforeAll {
        $script:Data = Join-Path $TestDrive 'data-baseline'
        $script:Reports = Join-Path $TestDrive 'reports-baseline'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Show-HLResult { }
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLSnapshotService { $script:Svc }
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotListener { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotUser { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotAdmin { }
    }

    It 'has the baseline and post-run-check aliases' {
        (Get-Alias baseline).Definition | Should -Be 'New-HLBaseline'
        (Get-Alias post-run-check).Definition | Should -Be 'Invoke-HLPostRunCheck'
    }

    It 'saves a snapshot file and a report, and says what to do next' {
        $r = New-HLBaseline -Label 'test' -PassThru
        $r.Verdict | Should -Be 'Go'
        Test-Path -LiteralPath $r.BaselinePath | Should -BeTrue
        $r.BaselinePath | Should -Match '-test\.json$'
        $r.Findings[0].Detail | Should -Match '1 services'
        $r.Findings[0].Advice | Should -Match 'post-run-check'
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
    }

    It 'is Incomplete when a part could not be read, and records that in the file' {
        Mock -ModuleName HaltLaunch Get-HLSnapshotAdmin { throw 'access denied' }
        $r = New-HLBaseline -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        (@($r.Findings | Where-Object Severity -eq 'Gap'))[0].Title | Should -Match 'admins could not be read'
        (Get-Content -LiteralPath $r.BaselinePath -Raw | ConvertFrom-Json).unreadable | Should -Be 'admins'
    }
}

Describe 'ConvertTo-HLSinceTime' {
    It 'reads <Text>' -ForEach @(
        @{ Text = '90m'; Expected = (Get-Date '2026-12-13T08:30:00') }
        @{ Text = '2h'; Expected = (Get-Date '2026-12-13T08:00:00') }
        @{ Text = '3d'; Expected = (Get-Date '2026-12-10T10:00:00') }
        @{ Text = '2026-12-13 07:15'; Expected = (Get-Date '2026-12-13T07:15:00') }
    ) {
        InModuleScope HaltLaunch -Parameters @{ T = $Text; N = $script:Now } { ConvertTo-HLSinceTime -Text $T -Now $N } | Should -Be $Expected
    }

    It 'explains what it accepts when it cannot read the text' {
        { InModuleScope HaltLaunch { ConvertTo-HLSinceTime -Text 'a while ago' } } | Should -Throw '*90m, 2h, 3d*'
    }
}

Describe 'Event log findings' {
    BeforeAll {
        function Get-LogFinding {
            param([string]$Reader)
            , @(InModuleScope HaltLaunch -Parameters @{ R = $Reader; S = $script:Now.AddHours(-1); U = $script:Now } { & $R -Since $S -Until $U })
        }
    }

    BeforeEach {
        $script:Events = @{}
        $script:Unreadable = @()
        $script:Empty = @()
        $script:HitLimit = $false
        Mock -ModuleName HaltLaunch Test-HLEventLogReadable { $script:Unreadable -notcontains $LogName }
        Mock -ModuleName HaltLaunch Test-HLEventLogEmpty { $script:Empty -contains $LogName }
        # Never read the real copy the weekly admin task leaves on this PC.
        Mock -ModuleName HaltLaunch Get-HLAdminSecurityEvent { $null }
        Mock -ModuleName HaltLaunch Get-HLEventRecord {
            $note = Get-Variable -Name LimitNote -ValueOnly -ErrorAction SilentlyContinue
            if ($script:HitLimit -and $null -ne $note) { $note.Add("$LogName (limit reached)") }
            foreach ($one in $Id) { if ($script:Events.ContainsKey("$LogName|$one")) { $script:Events["$LogName|$one"] } }
        }
    }

    Context 'System log' {
        It 'is green when nothing was logged' {
            $f = Get-LogFinding 'Get-HLPostRunSystemFinding'
            @($f | Where-Object Severity -ne 'Green').Count | Should -Be 0
            $f.Count | Should -Be 2
        }

        It 'reports a logged service install as amber, and as red when it runs from Temp' {
            $script:Events['System|7045'] = @(
                (Get-TestEvent -Id 7045 -Data @{ ServiceName = 'ToolSvc'; ImagePath = '"C:\Program Files\Tool\svc.exe"'; AccountName = 'LocalSystem'; StartType = 'auto start' })
                (Get-TestEvent -Id 7045 -Data @{ ServiceName = 'Odd'; ImagePath = 'C:\Windows\Temp\odd.exe'; AccountName = 'LocalSystem'; StartType = 'demand start' })
            )
            $f = Get-LogFinding 'Get-HLPostRunSystemFinding'
            (@($f | Where-Object { $_.Title -match 'new service: ToolSvc' }))[0].Severity | Should -Be 'Amber'
            (@($f | Where-Object { $_.Title -match 'new service: Odd' }))[0].Severity | Should -Be 'Red'
        }

        It 'reports a cleared event log as red' {
            $script:Events['System|104'] = @(Get-TestEvent -Id 104 -Data @{ Channel = 'Application' })
            $hit = @((Get-LogFinding 'Get-HLPostRunSystemFinding') | Where-Object { $_.Title -match 'was cleared' })
            $hit[0].Severity | Should -Be 'Red'
            $hit[0].Detail | Should -Match 'Application'
        }

        It 'asks only for events from the right source (a 104 from a device driver is not a cleared log)' {
            $null = Get-LogFinding 'Get-HLPostRunSystemFinding'
            Should -Invoke -ModuleName HaltLaunch Get-HLEventRecord -Times 1 -Exactly -Scope It -ParameterFilter { $Id -contains 104 -and $ProviderName -eq 'Microsoft-Windows-Eventlog' }
            Should -Invoke -ModuleName HaltLaunch Get-HLEventRecord -Times 1 -Exactly -Scope It -ParameterFilter { $Id -contains 7045 -and $ProviderName -eq 'Service Control Manager' }
            Should -Invoke -ModuleName HaltLaunch Get-HLEventRecord -Times 0 -Exactly -Scope It -ParameterFilter { -not $ProviderName }
        }

        It 'lists a service that was logged several times only once, with the count' {
            $driver = @{ ServiceName = 'Drv'; ImagePath = 'C:\Program Files\Tool\drv.sys'; AccountName = ''; StartType = 'demand start' }
            $script:Events['System|7045'] = @(
                (Get-TestEvent -Id 7045 -Data $driver -Time $script:Now)
                (Get-TestEvent -Id 7045 -Data $driver -Time $script:Now.AddHours(-5))
                (Get-TestEvent -Id 7045 -Data $driver -Time $script:Now.AddDays(-1))
            )
            $hit = @((Get-LogFinding 'Get-HLPostRunSystemFinding') | Where-Object { $_.Title -match 'new service: Drv' })
            $hit.Count | Should -Be 1
            $hit[0].Detail | Should -Match '^Logged 3 times'
        }

        It 'says the services past the first 15 were NOT checked (gap), and not when they all fit' {
            $script:Events['System|7045'] = @(1..17 | ForEach-Object {
                    Get-TestEvent -Id 7045 -Data @{ ServiceName = "Svc$_"; ImagePath = "C:\Program Files\Tool\s$_.exe"; AccountName = 'LocalSystem'; StartType = 'auto start' }
                })
            $f = Get-LogFinding 'Get-HLPostRunSystemFinding'
            $gap = @($f | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match '2 more new services'
            @($f | Where-Object { $_.Title -match 'new service: Svc' }).Count | Should -Be 15
            @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 15
            (InModuleScope HaltLaunch -Parameters @{ F = $f } { (Get-HLVerdict -Findings $F).Verdict }) | Should -Be 'Incomplete'

            $script:Events['System|7045'] = @($script:Events['System|7045'][0..14])
            @((Get-LogFinding 'Get-HLPostRunSystemFinding') | Where-Object Severity -eq 'Gap').Count | Should -Be 0
        }

        It 'is NOT CHECKED (gap) when the log cannot be read' {
            $script:Unreadable = @('System')
            $f = Get-LogFinding 'Get-HLPostRunSystemFinding'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Gap'
        }

        It 'is information, not a gap, when the log can be read but is empty' {
            $script:Unreadable = @('System')
            $script:Empty = @('System')
            $f = Get-LogFinding 'Get-HLPostRunSystemFinding'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Info'
            $f[0].Title | Should -Match 'empty'
        }

        It 'says so (gap) when the event limit was reached, and not when it was not' {
            $script:HitLimit = $true
            $f = Get-LogFinding 'Get-HLPostRunSystemFinding'
            $gap = @($f | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match 'event limit'
            $script:HitLimit = $false
            @((Get-LogFinding 'Get-HLPostRunSystemFinding') | Where-Object Severity -eq 'Gap').Count | Should -Be 0
        }
    }

    Context 'Security log' {
        It 'is one amber finding that says what was not checked when it cannot be read, and never asks the log' {
            $script:Unreadable = @('Security')
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Title | Should -Match 'NOT checked'
            $f[0].Detail | Should -Match '4625'
            $f[0].Advice | Should -Match "post-run-check '2026-12-13 09:00'"
            Should -Invoke -ModuleName HaltLaunch Get-HLEventRecord -Times 0 -Exactly -Scope It
        }

        It 'says so (gap) when more than 10 services or accounts were created than are listed' {
            $script:Events['Security|4697'] = @(1..12 | ForEach-Object { Get-TestEvent -Id 4697 -Data @{ ServiceName = "S$_"; ServiceFileName = 'C:\Program Files\T\s.exe'; SubjectUserName = 'x' } })
            $script:Events['Security|4720'] = @(1..3 | ForEach-Object { Get-TestEvent -Id 4720 -Data @{ TargetUserName = "u$_"; SubjectUserName = 'x' } })
            $gap = @((Get-LogFinding 'Get-HLPostRunSecurityFinding') | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match '2 more service installs were NOT listed'
        }

        It 'says so (gap) when the Security event limit was reached, and never "nothing of note"' {
            $script:HitLimit = $true
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            $gap = @($f | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match 'Security log'
            @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
        }

        It 'asks for the 4624 logons of type 3 and 10 only, so the cap counts only those' {
            $null = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            Should -Invoke -ModuleName HaltLaunch Get-HLEventRecord -Times 1 -Exactly -Scope It -ParameterFilter {
                $Id -contains 4624 -and (@($LogonType) -join ',') -eq '3,10' -and $null -ne $LimitNote
            }
        }

        It 'gives no gap and a green line when the logon cap was not reached' {
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            @($f | Where-Object Severity -eq 'Gap').Count | Should -Be 0
            @($f | Where-Object Severity -eq 'Green').Count | Should -Be 1
        }

        It 'is green when it can be read and nothing happened' {
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Green'
        }

        It 'reports a cleared Security log and a new administrator as red' {
            $script:Events['Security|1102'] = @(Get-TestEvent -Id 1102)
            $script:Events['Security|4732'] = @(
                (Get-TestEvent -Id 4732 -Data @{ TargetUserName = 'Administrators'; TargetSid = 'S-1-5-32-544'; MemberSid = 'S-1-5-21-1-2-3-1005'; SubjectUserName = 'someone' })
                (Get-TestEvent -Id 4732 -Data @{ TargetUserName = 'Users'; TargetSid = 'S-1-5-32-545'; MemberSid = 'S-1-5-21-1-2-3-1005'; SubjectUserName = 'someone' })
            )
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            (@($f | Where-Object { $_.Title -eq 'The Security log was cleared' }))[0].Severity | Should -Be 'Red'
            (@($f | Where-Object { $_.Title -match "group 'Administrators'" }))[0].Severity | Should -Be 'Red'
            (@($f | Where-Object { $_.Title -match "group 'Users'" }))[0].Severity | Should -Be 'Amber'
        }

        It 'reports new services, tasks and accounts from the log' {
            $script:Events['Security|4697'] = @(Get-TestEvent -Id 4697 -Data @{ ServiceName = 'ToolSvc'; ServiceFileName = 'C:\Program Files\Tool\svc.exe'; SubjectUserName = 'me' })
            $script:Events['Security|4698'] = @(Get-TestEvent -Id 4698 -Data @{ TaskName = '\Tool\Update'; SubjectUserName = 'me' })
            $script:Events['Security|4720'] = @(Get-TestEvent -Id 4720 -Data @{ TargetUserName = 'helper'; SubjectUserName = 'me' })
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            @($f | Where-Object { $_.Title -eq 'A service was installed: ToolSvc' }).Count | Should -Be 1
            @($f | Where-Object { $_.Title -eq 'Scheduled tasks created or changed: Tool (1 event(s), 1 task(s))' }).Count | Should -Be 1
            @($f | Where-Object { $_.Title -eq 'A local account was created: helper' }).Count | Should -Be 1
            @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
        }

        It 'puts every task event under \Microsoft\Windows\ into ONE information line with a count' {
            $script:Events['Security|4698'] = @(Get-TestEvent -Id 4698 -Data @{ TaskName = '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan'; SubjectUserName = 'SYSTEM' })
            $script:Events['Security|4702'] = @(1..40 | ForEach-Object { Get-TestEvent -Id 4702 -Data @{ TaskName = "\Microsoft\Windows\Thing\Task$($_ % 4)"; SubjectUserName = 'SYSTEM' } })
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            $hit = @($f | Where-Object { $_.Title -match 'scheduled-task event' })
            $hit.Count | Should -Be 1
            $hit[0].Severity | Should -Be 'Info'
            $hit[0].Title | Should -Be "41 scheduled-task event(s) for Windows' own tasks under \Microsoft\Windows\ (5 task(s))"
            @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 0
            # Nothing else happened, so the log is still "nothing of note".
            @($f | Where-Object { $_.Severity -eq 'Green' -and $_.Title -match 'nothing of note' }).Count | Should -Be 1
        }

        It 'does not treat a look-alike folder as Windows own tasks' {
            $script:Events['Security|4698'] = @(
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\Microsoft\WindowsUpdater\Run'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\Microsoft\Office\Heartbeat'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\Other\Microsoft\Windows\Run'; SubjectUserName = 'me' })
            )
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            @($f | Where-Object { $_.Title -match "Windows' own tasks" }).Count | Should -Be 0
            $amber = @($f | Where-Object Severity -eq 'Amber')
            ($amber.Title -join '|') | Should -Match 'Microsoft\\WindowsUpdater \(1 event'
            ($amber.Title -join '|') | Should -Match 'Microsoft\\Office \(1 event'
            ($amber.Title -join '|') | Should -Match 'created or changed: Other \(1 event'
        }

        It 'groups the other task events by vendor, one amber finding each' {
            $script:Events['Security|4698'] = @(
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\Mozilla\Firefox Default Browser Agent'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\GoogleUpdateTaskMachineCore{11111111-2222-3333-4444-555555555555}'; SubjectUserName = 'SYSTEM' })
            )
            $script:Events['Security|4702'] = @(
                (Get-TestEvent -Id 4702 -Data @{ TaskName = '\Mozilla\Firefox Default Browser Agent'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4702 -Data @{ TaskName = '\Mozilla\Firefox Background Update'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4702 -Data @{ TaskName = '\OneDrive Reporting Task-S-1-5-21-1-2-3-1001'; SubjectUserName = 'me' })
            )
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            $amber = @($f | Where-Object Severity -eq 'Amber')
            $amber.Count | Should -Be 3
            $mozilla = @($amber | Where-Object { $_.Title -eq 'Scheduled tasks created or changed: Mozilla (3 event(s), 2 task(s))' })
            $mozilla.Count | Should -Be 1
            $mozilla[0].Id | Should -Be 'task-events-mozilla'
            $mozilla[0].Detail | Should -Match 'Firefox Default Browser Agent: created x1, changed x1'
            $mozilla[0].Detail | Should -Match 'by me'
            ($amber.Title -join '|') | Should -Match 'created or changed: GoogleUpdateTaskMachineCore \(1 event'
            ($amber.Title -join '|') | Should -Match 'created or changed: OneDrive \(1 event'
            @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
        }

        It 'groups tasks without a folder by the first word of their name' {
            $script:Events['Security|4698'] = @(
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\MSI Task Host - PowerModeWatcher'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\MSI_LAN_Manager_Tool'; SubjectUserName = 'me' })
                (Get-TestEvent -Id 4698 -Data @{ TaskName = '\Bitdefender Agent WatchDog_0123456789ABCDEF0123456789ABCDEF'; SubjectUserName = 'SYSTEM' })
            )
            $amber = @((Get-LogFinding 'Get-HLPostRunSecurityFinding') | Where-Object Severity -eq 'Amber')
            $amber.Count | Should -Be 2
            ($amber.Title -join '|') | Should -Match 'created or changed: MSI \(2 event\(s\), 2 task\(s\)\)'
            ($amber.Title -join '|') | Should -Match 'created or changed: Bitdefender \(1 event'
            ($amber | Where-Object Title -match 'MSI').Detail | Should -Match 'MSI_LAN_Manager_Tool'
        }

        It 'caps the vendor groups and says how many more there are' {
            $script:Events['Security|4698'] = @(1..13 | ForEach-Object { Get-TestEvent -Id 4698 -Data @{ TaskName = "\Vendor$_\Update"; SubjectUserName = 'me' } })
            $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
            @($f | Where-Object { $_.Title -match '^Scheduled tasks created or changed' }).Count | Should -Be 10
            $more = @($f | Where-Object { $_.Title -eq '...and scheduled-task changes for 3 more vendor(s)' })
            $more.Count | Should -Be 1
            $more[0].Severity | Should -Be 'Amber'
        }

        Context "HaltLaunch's own tasks in the log" -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
            BeforeEach {
                $script:Events['Security|4698'] = @(Get-TestEvent -Id 4698 -Data @{ TaskName = '\HaltLaunch\HaltLaunch Watcher'; SubjectUserName = 'me' })
                $script:Events['Security|4702'] = @(
                    (Get-TestEvent -Id 4702 -Data @{ TaskName = '\HaltLaunch\HaltLaunch Watcher'; SubjectUserName = 'me' })
                    (Get-TestEvent -Id 4702 -Data @{ TaskName = '\HaltLaunch\HaltLaunch Admin Audit'; SubjectUserName = 'me' })
                )
            }

            It 'is information when the task is, right now, exactly what the registration script creates' {
                Mock -ModuleName HaltLaunch Get-HLOwnTaskState { 'match' }
                $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
                $own = @($f | Where-Object { $_.Title -match "HaltLaunch's own task was registered again" })
                $own.Count | Should -Be 2
                $own.Severity | Sort-Object -Unique | Should -Be 'Info'
                ($own.Title -join '|') | Should -Match 'HaltLaunch Watcher \(2 event'
                ($own.Title -join '|') | Should -Match 'HaltLaunch Admin Audit \(1 event'
                @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 0
            }

            It 'stays amber when the task is "<State>"' -ForEach @(
                @{ State = 'changed'; Says = 'does NOT match' }
                @{ State = 'not found'; Says = 'could not be looked at' }
            ) {
                $script:State = $State
                Mock -ModuleName HaltLaunch Get-HLOwnTaskState { $script:State }
                $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
                $amber = @($f | Where-Object Severity -eq 'Amber')
                $amber.Count | Should -Be 2
                $amber[0].Title | Should -Match 'NOT confirmed as its own'
                $amber[0].Detail | Should -Match $Says
                @($f | Where-Object { $_.Title -match 'registered again' }).Count | Should -Be 0
            }

            It 'is amber for any other task in the HaltLaunch folder' {
                Mock -ModuleName HaltLaunch Get-HLOwnTaskState { 'match' }
                $script:Events['Security|4698'] = @(Get-TestEvent -Id 4698 -Data @{ TaskName = '\HaltLaunch\HaltLaunch Helper'; SubjectUserName = 'me' })
                $script:Events['Security|4702'] = @()
                $f = Get-LogFinding 'Get-HLPostRunSecurityFinding'
                $amber = @($f | Where-Object Severity -eq 'Amber')
                $amber.Count | Should -Be 1
                $amber[0].Title | Should -Be 'Scheduled tasks created or changed: HaltLaunch (1 event(s), 1 task(s))'
            }
        }

        Context 'Get-HLOwnTaskState' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
            BeforeAll {
                $script:Expected = @(InModuleScope HaltLaunch { Get-HLOwnTaskDefinition })
                function Get-OwnItem {
                    param([string]$Name, [string]$Command, [string]$RunLevel)
                    $e = $script:Expected | Where-Object { $_.Key -eq "\HaltLaunch\$Name" }
                    [pscustomobject]@{ Key = $e.Key; Name = $Name; Start = 'Ready'; Account = $e.Account
                        Command = $(if ($Command) { $Command } else { $e.Command }); RunLevel = $(if ($RunLevel) { $RunLevel } else { $e.RunLevel }) }
                }
            }
            BeforeEach {
                $script:LiveTasks = @()
                $script:ListTasks = $null
                Mock -ModuleName HaltLaunch Get-HLSnapshotTask { $script:LiveTasks }
                Mock -ModuleName HaltLaunch Get-HLAdminTaskList {
                    if ($null -eq $script:ListTasks) { return $null }
                    [pscustomobject]@{ Collected = (Get-Date); Complete = $true; Problems = @(); Tasks = $script:ListTasks }
                }
            }

            It 'is "match" for a task this window can see that is exactly as registered' {
                $script:LiveTasks = @(Get-OwnItem -Name 'HaltLaunch Watcher')
                InModuleScope HaltLaunch { Get-HLOwnTaskState -Key '\HaltLaunch\HaltLaunch Watcher' } | Should -Be 'match'
            }
            It 'is "changed" when the command differs' {
                $script:LiveTasks = @(Get-OwnItem -Name 'HaltLaunch Watcher' -Command 'powershell.exe -File C:\Users\Public\other.ps1')
                InModuleScope HaltLaunch { Get-HLOwnTaskState -Key '\HaltLaunch\HaltLaunch Watcher' } | Should -Be 'changed'
            }
            It 'reads the SYSTEM task from the admin task list' {
                $script:ListTasks = @(Get-OwnItem -Name 'HaltLaunch Admin Audit')
                InModuleScope HaltLaunch { Get-HLOwnTaskState -Key '\HaltLaunch\HaltLaunch Admin Audit' } | Should -Be 'match'
                $script:ListTasks = @(Get-OwnItem -Name 'HaltLaunch Admin Audit' -RunLevel 'Limited')
                InModuleScope HaltLaunch { Get-HLOwnTaskState -Key '\HaltLaunch\HaltLaunch Admin Audit' } | Should -Be 'changed'
            }
            It 'is "not found" when the task can be seen nowhere' {
                InModuleScope HaltLaunch { Get-HLOwnTaskState -Key '\HaltLaunch\HaltLaunch Admin Audit' } | Should -Be 'not found'
            }
        }

        It 'treats a couple of failed logons as information and many as amber' {
            $one = Get-TestEvent -Id 4625 -Data @{ TargetUserName = 'me'; IpAddress = '127.0.0.1'; LogonType = '2' }
            $script:Events['Security|4625'] = @($one, $one)
            (@((Get-LogFinding 'Get-HLPostRunSecurityFinding') | Where-Object { $_.Title -match 'failed logon' }))[0].Severity | Should -Be 'Info'
            $script:Events['Security|4625'] = @($one, $one, $one, $one, $one, $one)
            (@((Get-LogFinding 'Get-HLPostRunSecurityFinding') | Where-Object { $_.Title -match '6 failed logon' }))[0].Severity | Should -Be 'Amber'
        }

        It 'reports Remote Desktop and network logons from other devices, but not local ones' {
            $script:Events['Security|4624'] = @(
                (Get-TestEvent -Id 4624 -Data @{ LogonType = '10'; IpAddress = '192.168.1.50'; TargetUserName = 'me' })
                (Get-TestEvent -Id 4624 -Data @{ LogonType = '3'; IpAddress = '192.168.1.60'; TargetUserName = 'me' })
                (Get-TestEvent -Id 4624 -Data @{ LogonType = '3'; IpAddress = '127.0.0.1'; TargetUserName = 'me' })
                (Get-TestEvent -Id 4624 -Data @{ LogonType = '3'; IpAddress = '-'; TargetUserName = 'SYSTEM' })
                (Get-TestEvent -Id 4624 -Data @{ LogonType = '5'; IpAddress = '-'; TargetUserName = 'SYSTEM' })
            )
            $hit = @((Get-LogFinding 'Get-HLPostRunSecurityFinding') | Where-Object { $_.Title -match 'from another device' })
            $hit[0].Severity | Should -Be 'Amber'
            $hit[0].Title | Should -Match '^2 logon\(s\) from another device \(1 by Remote Desktop\)'
        }
    }

    Context 'Application and PowerShell logs' {
        It 'is NOT CHECKED (gap) when the Application or PowerShell log cannot be read, information when it is empty' {
            $script:Unreadable = @('Application', 'Microsoft-Windows-PowerShell/Operational')
            $f = Get-LogFinding 'Get-HLPostRunOtherLogFinding'
            (@($f | Where-Object Source -eq 'Application log'))[0].Severity | Should -Be 'Gap'
            (@($f | Where-Object Source -eq 'PowerShell log'))[0].Severity | Should -Be 'Gap'
            $script:Empty = @('Application', 'Microsoft-Windows-PowerShell/Operational')
            $g = Get-LogFinding 'Get-HLPostRunOtherLogFinding'
            (@($g | Where-Object Source -eq 'Application log'))[0].Severity | Should -Be 'Info'
            (@($g | Where-Object Source -eq 'PowerShell log'))[0].Severity | Should -Be 'Info'
            @($g | Where-Object Severity -eq 'Gap').Count | Should -Be 0
        }


        It 'lists what Windows Installer installed' {
            $script:Events['Application|1033'] = @(Get-TestEvent -Id 1033 -Data @{ Data0 = 'Some Tool'; Data1 = '1.2.3' })
            $hit = @((Get-LogFinding 'Get-HLPostRunOtherLogFinding') | Where-Object { $_.Source -eq 'Application log' })
            $hit[0].Severity | Should -Be 'Info'
            $hit[0].Detail | Should -Match 'installed Some Tool 1\.2\.3'
        }

        It 'counts marked PowerShell script blocks without copying their text' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
            $secret = 'token-' + 'value-12345'
            $script:Events['Microsoft-Windows-PowerShell/Operational|4104'] = @(
                (Get-TestEvent -Id 4104 -Level 3 -Data @{ Path = 'C:\Tools\a.ps1'; ScriptBlockText = "do-thing $secret" })
                (Get-TestEvent -Id 4104 -Level 3 -Data @{ Path = ''; ScriptBlockText = "other $secret" })
                (Get-TestEvent -Id 4104 -Level 3 -Data @{ Path = (Join-Path (Split-Path -Parent $PSScriptRoot) 'HaltLaunch\Private\Lockdown.ps1'); ScriptBlockText = 'own' })
            )
            $hit = @((Get-LogFinding 'Get-HLPostRunOtherLogFinding') | Where-Object { $_.Source -eq 'PowerShell log' })
            $hit[0].Severity | Should -Be 'Info'
            $hit[0].Title | Should -Match '2 script block'
            $hit[0].Detail | Should -Match 'C:\\Tools\\a\.ps1'
            $hit[0].Detail | Should -Not -Match 'Lockdown\.ps1'
            ($hit[0].Title + $hit[0].Detail + $hit[0].Advice) | Should -Not -Match 'token-value'
        }

        It 'says "at least" when the PowerShell script block limit was reached' {
            $script:HitLimit = $true
            $script:Events['Microsoft-Windows-PowerShell/Operational|4104'] = @(
                (Get-TestEvent -Id 4104 -Level 3 -Data @{ Path = 'C:\Tools\a.ps1' })
            )
            $hit = @((Get-LogFinding 'Get-HLPostRunOtherLogFinding') | Where-Object { $_.Source -eq 'PowerShell log' -and $_.Severity -eq 'Info' })
            $hit[0].Title | Should -Match 'at least 1 script block'
            $script:HitLimit = $false
            $again = @((Get-LogFinding 'Get-HLPostRunOtherLogFinding') | Where-Object { $_.Source -eq 'PowerShell log' -and $_.Severity -eq 'Info' })
            $again[0].Title | Should -Not -Match 'at least'
        }

        It 'does not say "no script blocks" when the limit was reached and every block was HaltLaunch''s own' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
            $own = Join-Path (Split-Path -Parent $PSScriptRoot) 'HaltLaunch\Private\Lockdown.ps1'
            $script:Events['Microsoft-Windows-PowerShell/Operational|4104'] = @(
                (Get-TestEvent -Id 4104 -Level 3 -Data @{ Path = $own })
                (Get-TestEvent -Id 4104 -Level 3 -Data @{ Path = $own })
            )
            $script:HitLimit = $true
            $f = @((Get-LogFinding 'Get-HLPostRunOtherLogFinding') | Where-Object { $_.Source -eq 'PowerShell log' })
            @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
            $gap = @($f | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match 'limit was reached'
            $script:HitLimit = $false
            $clean = @((Get-LogFinding 'Get-HLPostRunOtherLogFinding') | Where-Object { $_.Source -eq 'PowerShell log' })
            @($clean | Where-Object { $_.Severity -eq 'Green' -and $_.Title -match 'no script blocks' }).Count | Should -Be 1
            @($clean | Where-Object Severity -eq 'Gap').Count | Should -Be 0
        }
    }
}

Describe 'Get-HLEventRecord with a logon type filter' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'builds a query for only the wanted logon types, and reads it with FilterXml' {
        Mock -ModuleName HaltLaunch Get-WinEvent { @() }
        $null = @(InModuleScope HaltLaunch {
                Get-HLEventRecord -LogName 'Security' -Id 4624 -Since ([datetime]'2026-12-13 09:00') -Until ([datetime]'2026-12-13 10:00') -LogonType '3', '10' -MaxEvents 50
            })
        Should -Invoke -ModuleName HaltLaunch Get-WinEvent -Times 1 -Exactly -ParameterFilter {
            $FilterXml.OuterXml -match 'EventID=4624' -and $FilterXml.OuterXml -match "Data\[@Name='LogonType'\]='3'" -and
            $FilterXml.OuterXml -match "Data\[@Name='LogonType'\]='10'" -and $FilterXml.OuterXml -match 'SystemTime' -and $MaxEvents -eq 50
        }
    }

    It 'writes the times in the query the same way under a culture with a different time separator' {
        Mock -ModuleName HaltLaunch Get-WinEvent { @() }
        $since = [datetime]'2026-12-13 09:00'
        $until = [datetime]'2026-12-13 10:00'
        $null = @(InModuleScope HaltLaunch -Parameters @{ S = $since; U = $until } {
                $thread = [System.Threading.Thread]::CurrentThread
                $saved = $thread.CurrentCulture
                $odd = [cultureinfo]::InvariantCulture.Clone()
                $odd.DateTimeFormat.TimeSeparator = '.'
                try {
                    $thread.CurrentCulture = $odd
                    Get-HLEventRecord -LogName 'Security' -Id 4624 -Since $S -Until $U -LogonType '3'
                }
                finally { $thread.CurrentCulture = $saved }
            })
        $invariant = [cultureinfo]::InvariantCulture
        $from = $since.ToUniversalTime().ToString('yyyy-MM-dd''T''HH:mm:ss.fff', $invariant) + 'Z'
        $to = $until.ToUniversalTime().ToString('yyyy-MM-dd''T''HH:mm:ss.fff', $invariant) + 'Z'
        $from | Should -Match '^2026-12-1\dT\d\d:\d\d:00\.000Z$'
        Should -Invoke -ModuleName HaltLaunch Get-WinEvent -Times 1 -Exactly -ParameterFilter {
            $FilterXml.OuterXml.Contains("@SystemTime&gt;='$from'") -and $FilterXml.OuterXml.Contains("@SystemTime&lt;='$to'")
        }
    }

    It 'keeps using the hashtable query when no logon type is given' {
        Mock -ModuleName HaltLaunch Get-WinEvent { @() }
        $null = @(InModuleScope HaltLaunch {
                Get-HLEventRecord -LogName 'System' -Id 7045 -Since ([datetime]'2026-12-13 09:00') -Until ([datetime]'2026-12-13 10:00')
            })
        Should -Invoke -ModuleName HaltLaunch Get-WinEvent -Times 1 -Exactly -ParameterFilter { $null -ne $FilterHashtable }
    }
}

Describe 'Invoke-HLPostRunCheck (post-run-check)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports-postrun'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        $script:Green = [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'log ok'; Detail = ''; Advice = ''; Source = 'log' }
        $script:NewSvc = Get-TestItem -Key 'ToolSvc' -Name 'Tool Service' -Command '"C:\Program Files\Tool\svc.exe"' -Start 'Auto' -Account 'LocalSystem'
    }

    BeforeEach {
        $script:Data = Join-Path $TestDrive ('data-' + [guid]::NewGuid().ToString('N'))
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { $script:Green }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { $script:Green }
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { $script:Green }
        Mock -ModuleName HaltLaunch Get-HLSystemSnapshot { Get-TestSnapshot -With @{ services = @($script:Svc, $script:NewSvc) } -Time (Get-Date) }
        function Add-TestBaseline {
            param([datetime]$Time = (Get-Date).AddMinutes(-30))
            $snap = Get-TestSnapshot -With @{ services = @($script:Svc) } -Time $Time
            InModuleScope HaltLaunch -Parameters @{ S = $snap; N = $Time } { Save-HLSnapshotFile -Snapshot $S -Now $N }
        }
    }

    It 'is Incomplete and says so when there is no baseline, but still reads the logs' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $r = Invoke-HLPostRunCheck -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        (@($r.Findings | Where-Object Severity -eq 'Gap'))[0].Title | Should -Match 'no baseline'
        Should -Invoke -ModuleName HaltLaunch Get-HLPostRunSystemFinding -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemSnapshot -Times 0 -Exactly -Scope It
    }

    It 'compares with the newest baseline and reports what is new' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $null = Add-TestBaseline
        $r = Invoke-HLPostRunCheck -PassThru
        $r.Verdict | Should -Be 'Caution'
        @($r.Findings | Where-Object { $_.Title -eq 'New service: Tool Service' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Source -eq 'Bitdefender' }).Count | Should -Be 1
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
    }

    It 'is Go when nothing changed and the logs are clean' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $null = Add-TestBaseline
        Mock -ModuleName HaltLaunch Get-HLSystemSnapshot { Get-TestSnapshot -With @{ services = @($script:Svc) } -Time (Get-Date) }
        (Invoke-HLPostRunCheck -PassThru).Verdict | Should -Be 'Go'
    }

    It 'reads the logs from the time of the baseline when no start time is given' {
        $time = (Get-Date).AddMinutes(-45)
        $null = Add-TestBaseline -Time $time
        $r = Invoke-HLPostRunCheck -PassThru
        [math]::Abs(($r.Since - $time).TotalSeconds) | Should -BeLessThan 2
    }

    It 'uses the start time you give' {
        $null = Add-TestBaseline
        # However long the check itself takes, the start time is two hours before some moment during the call.
        $before = (Get-Date).AddHours(-2).AddSeconds(-1)
        $r = Invoke-HLPostRunCheck '2h' -PassThru
        $after = (Get-Date).AddHours(-2).AddSeconds(1)
        $r.Since | Should -BeGreaterThan $before
        $r.Since | Should -BeLessThan $after
    }

    It 'refuses a start time in the future and a baseline file that is not there' {
        { Invoke-HLPostRunCheck '2099-01-01 00:00' } | Should -Throw '*not in the past*'
        { Invoke-HLPostRunCheck -Baseline (Join-Path $TestDrive 'nope.json') } | Should -Throw '*not found*'
    }

    It 'is Incomplete when part of the log check fails' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $null = Add-TestBaseline
        Mock -ModuleName HaltLaunch Get-HLSystemSnapshot { Get-TestSnapshot -With @{ services = @($script:Svc) } -Time (Get-Date) }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { throw 'boom' }
        $r = Invoke-HLPostRunCheck -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        (@($r.Findings | Where-Object Severity -eq 'Gap'))[0].Title | Should -Match 'event log check failed'
    }

    It 'is Incomplete when the baseline file cannot be read or the comparison cannot be carried out' {
        $null = Add-TestBaseline
        Mock -ModuleName HaltLaunch Get-HLLatestBaselinePath { Join-Path $TestDrive 'broken-baseline.json' }
        Set-Content -LiteralPath (Join-Path $TestDrive 'broken-baseline.json') -Value '{ not json'
        $r = Invoke-HLPostRunCheck -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        (@($r.Findings | Where-Object Severity -eq 'Gap'))[0].Title | Should -Match 'could not be read, so nothing was compared'

        Mock -ModuleName HaltLaunch Get-HLLatestBaselinePath { (Get-ChildItem -LiteralPath $script:Data -Recurse -Filter '*.json' | Select-Object -First 1).FullName }
        Mock -ModuleName HaltLaunch Get-HLSystemSnapshot { throw 'snapshot broke' }
        $s = Invoke-HLPostRunCheck -PassThru
        $s.Verdict | Should -Be 'Incomplete'
        (@($s.Findings | Where-Object Severity -eq 'Gap'))[0].Title | Should -Match 'comparison with the baseline could not be carried out'
    }
}
