BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Now = Get-Date '2026-12-13T10:00:00'

    # Nothing here touches the real PC or the network: the commands scan-system reuses, the
    # VirusTotal call, signatures, services, tasks and Docker are all replaced.
    function Get-TestFinding {
        param([string]$Severity = 'Green', [string]$Title = 'ok', [string]$Source = 'test', [string]$Detail = '', [string]$Id = '')
        [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = $Title; Detail = $Detail; Advice = ''; Source = $Source }
    }
    function Get-TestResult {
        param([object[]]$Findings = @())
        [pscustomobject]@{ Verdict = 'Go'; Summary = ''; Findings = $Findings; JsonPath = ''; TextPath = '' }
    }
    function Get-TestSignature {
        param([string]$Status = 'Valid', [string]$Subject = 'CN=Example Ltd, O=Example Ltd')
        [pscustomobject]@{ Status = $Status; StatusMessage = ''; Subject = $Subject; Issuer = ''; Timestamped = $true }
    }
    function Get-TestItem {
        param([string]$Name, [string]$Command)
        [pscustomobject]@{ Key = $Name; Name = $Name; Command = $Command; Start = 'Auto'; Account = '' }
    }
    $script:Microsoft = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond'
}

Describe 'Get-HLNestedFinding' {
    It 'keeps red and amber findings, prefixed, and adds one summary line' {
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = (Get-TestResult -Findings @(
                        (Get-TestFinding -Severity Red -Title 'bad thing' -Id 'x-1')
                        (Get-TestFinding -Severity Amber -Title 'odd thing')
                        (Get-TestFinding -Severity Green -Title 'fine')
                        (Get-TestFinding -Severity Accepted -Title 'known')
                    )) } {
                Get-HLNestedFinding -Label 'Repo demo' -Source 'Repos' -ArgumentList @($R) -Script { param($x) $x }
            })
        $f.Count | Should -Be 3
        $f[0].Title | Should -Be 'Repo demo: bad thing'
        $f[0].Severity | Should -Be 'Red'
        $f[0].Id | Should -Be 'x-1'
        $f[1].Title | Should -Be 'Repo demo: odd thing'
        $f[2].Severity | Should -Be 'Info'
        $f[2].Title | Should -Match '1 red, 0 not checked, 1 amber'
        $f[2].Title | Should -Match '1 accepted by you'
    }

    It 'is green when nothing needs attention' {
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = (Get-TestResult -Findings @((Get-TestFinding))) } {
                Get-HLNestedFinding -Label 'Extensions' -Source 'Extensions' -ArgumentList @($R) -Script { param($x) $x }
            })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
    }

    It 'is NOT CHECKED (gap), not clean, when the command fails or returns nothing' {
        $f = @(InModuleScope HaltLaunch { Get-HLNestedFinding -Label 'MCP' -Source 'MCP' -Script { throw 'broken' } })
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could NOT be checked'
        $g = @(InModuleScope HaltLaunch { Get-HLNestedFinding -Label 'MCP' -Source 'MCP' -Script { } })
        $g[0].Severity | Should -Be 'Gap'
    }

    It 'passes a gap up, prefixed with the label, and counts it in the summary' {
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = (Get-TestResult -Findings @(
                        (Get-TestFinding -Severity Gap -Title 'OSV-Scanner is not installed' -Id 'g-1')
                        (Get-TestFinding -Severity Green -Title 'fine')
                    )) } {
                Get-HLNestedFinding -Label 'Repo demo' -Source 'Repos' -ArgumentList @($R) -Script { param($x) $x }
            })
        $f.Count | Should -Be 2
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Be 'Repo demo: OSV-Scanner is not installed'
        $f[0].Id | Should -Be 'g-1'
        $f[1].Severity | Should -Be 'Info'
        $f[1].Title | Should -Match '0 red, 1 not checked, 0 amber'
        $f[1].Title | Should -Match '; 1 other check\(s\)'
    }

    It 'keeps the reused command quiet: no report file and nothing printed' {
        $root = Join-Path $TestDrive 'nested-reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $root }
        Mock -ModuleName HaltLaunch Write-Information { }
        $r = InModuleScope HaltLaunch {
            Invoke-HLNestedCommand -Script {
                $f = New-HLFinding -Severity Amber -Title 'x' -Source 'y'
                $report = Write-HLReport -Command 'check-model' -Findings @($f)
                Show-HLResult -Heading 'h' -Findings @($f) -Report $report
                $report
            }
        }
        $r.Verdict | Should -Be 'Caution'
        $r.TextPath | Should -BeNullOrEmpty
        Test-Path -LiteralPath $root | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Write-Information -Times 0 -Exactly -Scope It
        InModuleScope HaltLaunch { Test-HLNestedRun } | Should -BeFalse
    }
}

Describe 'Get-HLCommandExecutable' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'finds the program in <Command>' -ForEach @(
        @{ Command = '"C:\Program Files\Tool\tool.exe" --service'; Expected = 'C:\Program Files\Tool\tool.exe' }
        @{ Command = 'C:\Program Files\Tool\tool.exe -k run'; Expected = 'C:\Program Files\Tool\tool.exe' }
        @{ Command = 'C:\Tools\job.cmd'; Expected = 'C:\Tools\job.cmd' }
        @{ Command = '(some-guid handler)'; Expected = '' }
        @{ Command = ''; Expected = '' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ C = $Command } { Get-HLCommandExecutable -Command $C } | Should -Be $Expected
    }

    It 'places bare and system-relative names in System32' {
        $sys = Join-Path $env:SystemRoot 'System32'
        InModuleScope HaltLaunch { Get-HLCommandExecutable -Command 'rundll32 shell32.dll,Thing' } | Should -Be (Join-Path $sys 'rundll32.exe')
        InModuleScope HaltLaunch { Get-HLCommandExecutable -Command 'system32\svchost.exe -k netsvcs' } | Should -Be (Join-Path $env:SystemRoot 'system32\svchost.exe')
        InModuleScope HaltLaunch { Get-HLCommandExecutable -Command '%SystemRoot%\System32\svchost.exe -k x' } | Should -Be (Join-Path $sys 'svchost.exe')
    }
}

Describe 'Get-HLSystemScanAutostartFinding' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Dir = Join-Path $TestDrive 'Program Files\Tool'
        $script:AppData = Join-Path $TestDrive 'AppData\Local\Thing'
        $script:Temp = Join-Path $TestDrive 'Temp\x'
        $null = New-Item -ItemType Directory -Path $script:Dir, $script:AppData, $script:Temp -Force
        foreach ($name in 'ms.exe', 'signed.exe', 'unsigned.exe') { Set-Content -LiteralPath (Join-Path $script:Dir $name) -Value 'x' }
        Set-Content -LiteralPath (Join-Path $script:AppData 'app.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Temp 'drop.exe') -Value 'x'
        function Get-Autostart { , @(InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding }) }
    }

    BeforeEach {
        $script:Services = @()
        Mock -ModuleName HaltLaunch Get-HLSnapshotService { $script:Services }
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { }
        # These tests are about the tasks this window can see; the admin task's list is tested below.
        Mock -ModuleName HaltLaunch Get-HLSystemScanTaskList { [pscustomobject]@{ Items = @($Live); Findings = @() } }
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { }
        # Pester's test folder is itself under Temp, so the real risk check would call everything red.
        Mock -ModuleName HaltLaunch Get-HLCommandRisk {
            if ($Command -like '*\Temp\x\*') { [pscustomobject]@{ Severity = 'Red'; Why = 'it runs from a temporary folder' } }
            elseif ($Command -like '*\AppData\Local\Thing\*') { [pscustomobject]@{ Severity = 'Amber'; Why = 'it runs from a folder any program can write to' } }
            else { [pscustomobject]@{ Severity = ''; Why = '' } }
        }
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo {
            if ($Path -like '*ms.exe') { Get-TestSignature -Subject $script:Microsoft }
            elseif ($Path -like '*unsigned.exe' -or $Path -like '*drop.exe') { Get-TestSignature -Status 'NotSigned' -Subject '' }
            else { Get-TestSignature }
        }
    }

    It 'skips Microsoft programs and lists signed ones from a normal folder only in the summary' {
        $script:Services = @(
            (Get-TestItem -Name 'MsSvc' -Command "`"$(Join-Path $script:Dir 'ms.exe')`" -k")
            (Get-TestItem -Name 'ToolSvc' -Command "`"$(Join-Path $script:Dir 'signed.exe')`"")
        )
        $f = @((Get-Autostart) | Where-Object Source -eq 'Services')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match '^2 service\(s\) looked at; 0 listed'
        $f[0].Detail | Should -Match "Microsoft's own: 1"
        $f[0].Detail | Should -Match 'ToolSvc \(Example Ltd\)'
    }

    It 'flags an unsigned program as amber' {
        $script:Services = @(Get-TestItem -Name 'Odd' -Command (Join-Path $script:Dir 'unsigned.exe'))
        $hit = @((Get-Autostart) | Where-Object { $_.Title -eq 'Starts by itself (service): Odd' })
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Detail | Should -Match 'not signed'
    }

    It 'flags a signed program that runs from AppData as amber, naming the signer' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $script:Services = @(Get-TestItem -Name 'Thing' -Command (Join-Path $script:AppData 'app.exe'))
        $hit = @((Get-Autostart) | Where-Object { $_.Title -match 'Thing$' })
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Detail | Should -Match 'Signed by: Example Ltd'
        $hit[0].Detail | Should -Match 'any program can write to'
    }

    It 'flags anything running from a Temp folder as red' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $script:Services = @(Get-TestItem -Name 'Drop' -Command (Join-Path $script:Temp 'drop.exe'))
        (@((Get-Autostart) | Where-Object { $_.Title -match 'Drop$' }))[0].Severity | Should -Be 'Red'
    }

    It 'judges a Startup-folder shortcut by the program it points to' {
        $link = Join-Path $script:AppData 'Tool.lnk'
        $script:LinkTarget = "`"$(Join-Path $script:Dir 'signed.exe')`" --tray"
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { Get-TestItem -Name 'Tool.lnk' -Command (Join-Path $script:AppData 'Tool.lnk') }
        Mock -ModuleName HaltLaunch Get-HLShortcutTarget { $script:LinkTarget }
        $f = @((Get-Autostart) | Where-Object Source -eq 'Startup items')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'Tool\.lnk \(Example Ltd\)'
        Should -Invoke -ModuleName HaltLaunch Get-HLShortcutTarget -Times 1 -Exactly -Scope It -ParameterFilter { $Path -eq $link }

        $script:LinkTarget = ''
        $g = @((Get-Autostart) | Where-Object { $_.Title -match 'Tool\.lnk$' })
        $g[0].Severity | Should -Be 'Gap'
        $g[0].Detail | Should -Match 'could NOT be read'
    }

    It 'is NOT CHECKED (gap) when a list cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { throw 'denied' }
        $hit = @((Get-Autostart) | Where-Object Source -eq 'Scheduled tasks')
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Gap'
        $hit[0].Title | Should -Match 'could NOT be read'
    }
}

Describe 'HaltLaunch''s own scheduled tasks' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Own = @(InModuleScope HaltLaunch { Get-HLOwnTaskDefinition })
        function Get-OwnItem {
            param([string]$Name, [string]$Command = '', [string]$Account = '')
            $definition = $script:Own | Where-Object { $_.Key -eq "\HaltLaunch\$Name" }
            [pscustomobject]@{
                Key     = "\HaltLaunch\$Name"
                Name    = $Name
                Command = $(if ($Command) { $Command } else { $definition.Command })
                Start   = 'Ready'
                Account = $(if ($Account) { $Account } else { $definition.Account })
            }
        }
        function Get-TaskFinding { , @((InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding }) | Where-Object Source -eq 'Scheduled tasks') }
    }

    BeforeEach {
        $script:Tasks = @()
        $script:RunLevel = @{ 'HaltLaunch Admin Audit' = 'Highest'; 'HaltLaunch Weekly Review' = 'Limited'; 'HaltLaunch Watcher' = 'Limited' }
        Mock -ModuleName HaltLaunch Get-HLSnapshotService { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { $script:Tasks }
        # These tests are about the tasks this window can see; the admin task's list is tested below.
        Mock -ModuleName HaltLaunch Get-HLSystemScanTaskList { [pscustomobject]@{ Items = @($Live); Findings = @() } }
        Mock -ModuleName HaltLaunch Get-HLTaskRunLevel { $script:RunLevel[(Split-Path -Leaf $Key)] }
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-TestSignature -Subject $script:Microsoft }
    }

    It 'registers exactly three tasks, with the commands the registration script writes' {
        $script:Own.Count | Should -Be 3
        $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\setup\Register-HaltLaunchTasks.ps1') -Raw
        $text | Should -Match ([regex]::Escape('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$systemScript`"'))
        $text | Should -Match ([regex]::Escape('-NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -Command `"Import-Module ''$moduleQuoted''; Invoke-HLWeeklyReview`"'))
        $text | Should -Match ([regex]::Escape('-NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -Command `"Import-Module ''$moduleQuoted''; Start-HLWatcher`"'))
        foreach ($name in 'HaltLaunch Admin Audit', 'HaltLaunch Weekly Review', 'HaltLaunch Watcher') { $text | Should -Match ([regex]::Escape("-TaskName '$name'")) }
        ($script:Own | Where-Object Key -like '*Watcher').Command | Should -Match ([regex]::Escape((Join-Path (Split-Path -Parent $PSScriptRoot) 'HaltLaunch\HaltLaunch.psd1')))
    }

    It 'lists all three as information when everything matches, and nothing red' {
        $script:Tasks = @((Get-OwnItem 'HaltLaunch Admin Audit'), (Get-OwnItem 'HaltLaunch Weekly Review'), (Get-OwnItem 'HaltLaunch Watcher'))
        $f = Get-TaskFinding
        @($f | Where-Object { $_.Severity -eq 'Info' -and $_.Title -match "^HaltLaunch's own task: " }).Count | Should -Be 3
        @($f | Where-Object { $_.Severity -in 'Red', 'Amber' }).Count | Should -Be 0
        $f[-1].Title | Should -Match '^3 scheduled task\(s\) looked at; 0 listed'
        $f[-1].Detail | Should -Match "HaltLaunch's own: 3"
    }

    It 'accepts the account with or without the PC name in front' {
        $script:Tasks = @(Get-OwnItem 'HaltLaunch Watcher' -Account "$env:COMPUTERNAME\$env:USERNAME")
        (Get-TaskFinding)[0].Severity | Should -Be 'Info'
    }

    It 'is red and says "changed" when <What> differs' -ForEach @(
        @{ What = 'the command (an extra step)'; Change = { param($d) @{ Command = $d.Command.Replace('Start-HLWatcher', 'Start-HLWatcher; calc') } }; Says = 'command is not the one' }
        @{ What = 'the module path'; Change = { param($d) @{ Command = $d.Command.Replace('\HaltLaunch\HaltLaunch.psd1', '\Other\HaltLaunch.psd1') } }; Says = 'path of the module' }
        @{ What = 'the execution policy'; Change = { param($d) @{ Command = $d.Command.Replace('RemoteSigned', 'Bypass') } }; Says = 'command is not the one' }
        @{ What = 'the account'; Change = { param($d) $null = $d; @{ Account = 'SYSTEM' } }; Says = "account is 'SYSTEM'" }
    ) {
        $definition = $script:Own | Where-Object Key -like '*Watcher'
        $changed = & $Change $definition
        $script:Tasks = @(Get-OwnItem 'HaltLaunch Watcher' @changed)
        $f = Get-TaskFinding
        $f[0].Severity | Should -Be 'Red'
        $f[0].Id | Should -Be 'haltlaunch-task-changed'
        $f[0].Title | Should -Be "HaltLaunch's task was CHANGED: HaltLaunch Watcher"
        $f[0].Detail | Should -Match $Says
        @($f | Where-Object { $_.Title -match "own task" }).Count | Should -Be 0
    }

    It 'is red when a task that should not be elevated runs with highest privileges' {
        $script:RunLevel['HaltLaunch Weekly Review'] = 'Highest'
        $script:Tasks = @(Get-OwnItem 'HaltLaunch Weekly Review')
        $f = Get-TaskFinding
        $f[0].Severity | Should -Be 'Red'
        $f[0].Detail | Should -Match "run level is 'Highest', expected 'Limited'"
    }


    It 'is red for any other task placed in the HaltLaunch folder' {
        $script:Tasks = @([pscustomobject]@{ Key = '\HaltLaunch\HaltLaunch Helper'; Name = 'HaltLaunch Helper'; Command = 'C:\Windows\System32\cmd.exe /c x'; Start = 'Ready'; Account = $env:USERNAME })
        $f = Get-TaskFinding
        $f[0].Severity | Should -Be 'Red'
        $f[0].Id | Should -Be 'haltlaunch-task-unknown'
    }

    It 'gives no special treatment to a task with the same name in another folder' {
        $definition = $script:Own | Where-Object Key -like '*Watcher'
        $script:Tasks = @([pscustomobject]@{ Key = '\Other\HaltLaunch Watcher'; Name = 'HaltLaunch Watcher'; Command = $definition.Command; Start = 'Ready'; Account = $env:USERNAME })
        $f = Get-TaskFinding
        @($f | Where-Object { $_.Title -match "own task" }).Count | Should -Be 0
        (@($f | Where-Object { $_.Title -match 'Starts by itself' }))[0].Severity | Should -Be 'Red'
    }
}

Describe 'Scheduled tasks only SYSTEM can see (the admin task''s list)' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Own = @(InModuleScope HaltLaunch { Get-HLOwnTaskDefinition })
        $script:Shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $script:ListFile = Join-Path $TestDrive 'scheduled-tasks.json'
        function Get-ListTask {
            param([string]$Path, [string]$Name, [string]$Execute, [string]$Arguments = '', [string]$Account = 'SYSTEM', [string]$RunLevel = 'Highest')
            [ordered]@{ path = $Path; name = $Name; account = $Account; runLevel = $RunLevel; state = 'Ready'
                actions = @([ordered]@{ execute = $Execute; arguments = $Arguments; workingDirectory = ''; classId = '' }) }
        }
        function Get-AdminAuditTask {
            param([string]$Arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$env:ProgramData\HaltLaunch\Write-HaltLaunchAdminAudit.ps1`"", [string]$Account = 'SYSTEM', [string]$RunLevel = 'Highest')
            Get-ListTask -Path '\HaltLaunch\' -Name 'HaltLaunch Admin Audit' -Execute $script:Shell -Arguments $Arguments -Account $Account -RunLevel $RunLevel
        }
        function Save-TaskList {
            param([object[]]$Tasks = @(), [datetime]$Collected = (Get-Date), [bool]$Complete = $true, [string[]]$Problems = @())
            $value = [ordered]@{ collected = $Collected.ToUniversalTime().ToString('o'); complete = $Complete; problems = @($Problems); tasks = @($Tasks) }
            [System.IO.File]::WriteAllText($script:ListFile, ($value | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
        }
        function Get-TaskFinding { , @((InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding }) | Where-Object Source -eq 'Scheduled tasks') }
    }

    BeforeEach {
        $script:Tasks = @()
        Remove-Item -LiteralPath $script:ListFile -ErrorAction SilentlyContinue
        Mock -ModuleName HaltLaunch Get-HLAdminTaskListPath { $script:ListFile }
        Mock -ModuleName HaltLaunch Get-HLSnapshotService { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { $script:Tasks }
        Mock -ModuleName HaltLaunch Get-HLTaskRunLevel { throw 'a task from the list must not be asked for live' }
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-TestSignature -Subject $script:Microsoft }
    }

    It 'is amber, not silent, when there is no list' {
        $f = Get-TaskFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'admin-task-list-missing'
        $f[0].Title | Should -Match 'that are hidden from a normal window were NOT checked'
        $f[0].Advice | Should -Match '-Addon background-watching'
    }

    It 'is amber when the list file is damaged' {
        Set-Content -LiteralPath $script:ListFile -Value '{ not json'
        (Get-TaskFinding)[0].Id | Should -Be 'admin-task-list-missing'
    }

    It 'judges a hidden SYSTEM task the same way as a visible one, and says where it came from' {
        $hiddenCommand = "-NoProfile -WindowStyle Hidden -Command `"Import-Module 'C:\x\y.psd1'; Start-Thing`""
        Save-TaskList -Tasks @(Get-ListTask -Path '\Updates\' -Name 'Quiet Updater' -Execute $script:Shell -Arguments $hiddenCommand)
        $f = Get-TaskFinding
        $hit = @($f | Where-Object Title -eq 'Starts by itself (scheduled task): Quiet Updater')
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Red'
        $hit[0].Detail | Should -Match 'Runs as: SYSTEM'
        $hit[0].Detail | Should -Match 'normal window cannot see this task'
        # The very same command as a visible task gets the same severity.
        Remove-Item -LiteralPath $script:ListFile
        $script:Tasks = @([pscustomobject]@{ Key = '\Updates\Quiet Updater'; Name = 'Quiet Updater'; Command = "$($script:Shell) $hiddenCommand"; Start = 'Ready'; Account = 'SYSTEM' })
        $again = Get-TaskFinding
        (@($again | Where-Object Title -eq 'Starts by itself (scheduled task): Quiet Updater'))[0].Severity | Should -Be 'Red'
    }

    It 'judges a task once when it is both visible and in the list, and counts the hidden ones' {
        $script:Tasks = @([pscustomobject]@{ Key = '\Seen\Both'; Name = 'Both'; Command = 'C:\Windows\System32\ms.exe /a'; Start = 'Ready'; Account = 'SYSTEM' })
        Save-TaskList -Tasks @(
            (Get-ListTask -Path '\Seen\' -Name 'Both' -Execute 'C:\Windows\System32\ms.exe' -Arguments '/a'),
            (Get-ListTask -Path '\Hidden\' -Name 'Only SYSTEM' -Execute 'C:\Windows\System32\ms.exe' -Arguments '/b'))
        $f = Get-TaskFinding
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match "^1 scheduled task\(s\) that a normal window cannot see were judged from the admin task's list"
        $f[-1].Title | Should -Match '^2 scheduled task\(s\) looked at'
    }

    It "recognises HaltLaunch's own Admin Audit task (account written as <Account>)" -ForEach @(
        @{ Account = 'SYSTEM' }, @{ Account = 'S-1-5-18' }, @{ Account = 'NT AUTHORITY\SYSTEM' }
    ) {
        Save-TaskList -Tasks @(Get-AdminAuditTask -Account $Account)
        $f = Get-TaskFinding
        $own = @($f | Where-Object Title -eq "HaltLaunch's own task: HaltLaunch Admin Audit")
        $own.Count | Should -Be 1
        $own[0].Severity | Should -Be 'Info'
        @($f | Where-Object Severity -in 'Red', 'Amber').Count | Should -Be 0
    }

    It 'is red and says "changed" when the Admin Audit task <What>' -ForEach @(
        @{ What = 'runs another script'; Change = @{ Arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "C:\ProgramData\Other\Write-HaltLaunchAdminAudit.ps1"' }; Says = 'command is not the one' }
        @{ What = 'has the execution policy switched off'; Change = @{ Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$env:ProgramData\HaltLaunch\Write-HaltLaunchAdminAudit.ps1`"" }; Says = 'command is not the one' }
        @{ What = 'runs as another account'; Change = @{ Account = 'Administrator' }; Says = "account is 'Administrator'" }
        @{ What = 'has another run level'; Change = @{ RunLevel = 'Limited' }; Says = "run level is 'Limited', expected 'Highest'" }
    ) {
        Save-TaskList -Tasks @(Get-AdminAuditTask @Change)
        $f = Get-TaskFinding
        $hit = @($f | Where-Object Title -eq "HaltLaunch's task was CHANGED: HaltLaunch Admin Audit")
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Red'
        $hit[0].Detail | Should -Match $Says
    }

    It 'is red for an unknown hidden task in the HaltLaunch folder' {
        Save-TaskList -Tasks @(Get-ListTask -Path '\HaltLaunch\' -Name 'HaltLaunch Helper' -Execute 'C:\Windows\System32\cmd.exe' -Arguments '/c x')
        $f = Get-TaskFinding
        (@($f | Where-Object Severity -eq 'Red'))[0].Id | Should -Be 'haltlaunch-task-unknown'
    }

    It 'still judges the tasks from an old list, and says it is old' {
        Save-TaskList -Collected (Get-Date).AddDays(-10) -Tasks @(Get-AdminAuditTask)
        $r = InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }
        @($r.Items).Count | Should -Be 1
        $r.Findings[0].Severity | Should -Be 'Amber'
        $r.Findings[0].Id | Should -Be 'admin-task-list-stale'
        $r.Findings[0].Title | Should -Match '10 days old'
    }

    It 'is amber when the admin task could not read the task list, or some tasks' {
        Save-TaskList -Complete $false -Problems @('Scheduled tasks: access denied')
        (InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }).Findings[0].Id | Should -Be 'admin-task-list-incomplete'
        Save-TaskList -Tasks @(Get-AdminAuditTask) -Problems @('Task \X\Y: broken')
        $one = (InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }).Findings[0]
        $one.Severity | Should -Be 'Gap'
        $one.Title | Should -Match '1 task\(s\) could NOT be read'
        Save-TaskList -Tasks @(Get-AdminAuditTask)
        (InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }).Findings[0].Severity | Should -Be 'Info'
    }

    It 'the weekly review gets the same check, because it runs scan-system' {
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Public\Invoke-HLWeeklyReview.ps1') -Raw) | Should -Match 'Invoke-HLSystemScan -PassThru'
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Public\Invoke-HLSystemScan.ps1') -Raw) | Should -Match 'Get-HLSystemScanAutostartFinding'
    }
}

Describe 'The SYSTEM script''s scheduled-task export' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:SystemText = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\setup\system\Write-HaltLaunchAdminAudit.ps1') -Raw
        $start = $script:SystemText.IndexOf('# 4. Every scheduled task')
        $script:ExportCode = $script:SystemText.Substring($start)
    }

    It 'only reads tasks: it changes, starts, stops and registers none' {
        $start | Should -BeGreaterThan 0
        $script:ExportCode | Should -Match 'Get-ScheduledTask'
        $script:ExportCode | Should -Match "'scheduled-tasks\.json'"
        $script:SystemText | Should -Not -Match '(?i)(Set|Start|Stop|Enable|Disable|Register|Unregister|Export)-ScheduledTask|schtasks'
    }

    It 'writes a list the module reads back with the same command text as a direct look (read-only, this PC)' {
        $out = Join-Path $TestDrive 'export'
        $null = New-Item -ItemType Directory -Path $out
        $run = [scriptblock]::Create(@"
param(`$OutFolder)
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
function Write-JsonFile { param([string]`$Path, `$Value) [System.IO.File]::WriteAllText(`$Path, (`$Value | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding(`$false))) }
`$now = Get-Date
$($script:ExportCode)
"@)
        & $run $out
        $file = Join-Path $out 'scheduled-tasks.json'
        Test-Path -LiteralPath $file | Should -BeTrue
        Mock -ModuleName HaltLaunch Get-HLAdminTaskListPath { $file }
        $list = InModuleScope HaltLaunch { Get-HLAdminTaskList }
        $list.Complete | Should -BeTrue
        $live = @(InModuleScope HaltLaunch { Get-HLSnapshotTask })
        @($list.Tasks).Count | Should -Be $live.Count
        $byKey = @{}
        foreach ($t in $list.Tasks) { $byKey[$t.Key] = $t }
        foreach ($t in $live) {
            $byKey.ContainsKey($t.Key) | Should -BeTrue
            $byKey[$t.Key].Command | Should -Be $t.Command
            $byKey[$t.Key].RunLevel | Should -BeIn 'Limited', 'Highest'
        }
    }
}

Describe 'Get-HLSystemScanProgramFinding' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Root = Join-Path $TestDrive 'programs'
        $null = New-Item -ItemType Directory -Path $script:Root -Force
        foreach ($name in 'good.exe', 'plain.exe', 'rare.exe', 'nasty.exe') { Set-Content -LiteralPath (Join-Path $script:Root $name) -Value "content of $name" }
        $script:Data = Join-Path $TestDrive 'data-programs'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Get-HLProgramScanRoot { $script:Root }
        Mock -ModuleName HaltLaunch Write-Information { }
        function Get-ProgramFinding {
            param([System.Collections.IDictionary]$State, [hashtable]$Extra = @{})
            $p = @{ State = $State; Now = $script:Now }
            foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
            , @(InModuleScope HaltLaunch -Parameters @{ P = $p } { Get-HLSystemScanProgramFinding @P })
        }
        function Get-NewState { @{ findings = @{}; signatures = @{}; virustotal = @{}; lastRun = '' } }
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo {
            if ($Path -like '*good.exe') { Get-TestSignature } else { Get-TestSignature -Status 'NotSigned' -Subject '' }
        }
        $script:Asked = @()
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding {
            $script:Lookups++
            $script:Asked += $Sha256
            $nasty = (Get-FileHash -LiteralPath (Join-Path $script:Root 'nasty.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
            $rare = (Get-FileHash -LiteralPath (Join-Path $script:Root 'rare.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($Sha256 -eq $nasty) { Get-TestFinding -Severity Red -Id 'virustotal-detections' -Title 'VirusTotal: 40 of 70 antivirus engines call this file malicious' -Source 'VirusTotal' }
            elseif ($Sha256 -eq $rare) { Get-TestFinding -Severity Amber -Id 'virustotal-unknown' -Title 'VirusTotal has never seen this file' -Source 'VirusTotal' }
            else { Get-TestFinding -Severity Green -Id 'virustotal-clean' -Title 'VirusTotal: 0 of 70 engines flag this file' -Source 'VirusTotal' }
        }
        $script:Lookups = 0
    }

    It 'looks up only the unsigned programs, by hash, and reports each kind of answer' {
        $f = Get-ProgramFinding -State (Get-NewState)
        $script:Lookups | Should -Be 3
        Should -Invoke -ModuleName HaltLaunch Get-HLVirusTotalFinding -Times 3 -Exactly -Scope It -ParameterFilter { $Sha256 -match '^[0-9a-f]{64}$' }
        (@($f | Where-Object { $_.Title -match '^nasty\.exe: VirusTotal: 40 of 70' }))[0].Severity | Should -Be 'Red'
        $unknown = @($f | Where-Object { $_.Title -match '1 unsigned program\(s\) that VirusTotal has never seen' })
        $unknown[0].Severity | Should -Be 'Amber'
        $unknown[0].Detail | Should -Match 'rare\.exe'
        $f[-1].Title | Should -Match '^4 program\(s\) looked at in 1 folder\(s\): 1 signed, 3 unsigned'
        $f[-1].Detail | Should -Match 'knows 1 as clean'
    }

    It 'marks the VirusTotal detections red as known malware, fresh and from the cache, and nothing else' {
        $state = Get-NewState
        foreach ($round in 1, 2) {
            $f = Get-ProgramFinding -State $state
            $nasty = @($f | Where-Object { $_.Title -match '^nasty\.exe: VirusTotal' })
            $nasty.Count | Should -Be 1
            $nasty[0].Severity | Should -Be 'Red'
            $nasty[0].PSObject.Properties['KnownMalware'] | Should -Not -BeNullOrEmpty
            [bool]$nasty[0].KnownMalware | Should -BeTrue
            @($f | Where-Object { $null -ne $_.PSObject.Properties['KnownMalware'] }).Count | Should -Be 1
        }
        $script:Lookups | Should -Be 3
    }

    It 'stops at the lookup limit, says so, and carries on next run without repeating lookups' {
        $state = Get-NewState
        $f = Get-ProgramFinding -State $state -Extra @{ MaxVirusTotalLookups = 1 }
        $script:Lookups | Should -Be 1
        $skipped = @($f | Where-Object { $_.Title -match '2 unsigned program\(s\) were skipped' })
        $skipped[0].Severity | Should -Be 'Gap'
        $skipped[0].Detail | Should -Match "limit of 1 lookups"
        $skipped[0].Detail | Should -Match 'Skipped: .*\.exe; .*\.exe'
        $f[-1].Detail | Should -Match 'VirusTotal lookups this run: 1, of which re-checks: 0 '

        Test-Path -LiteralPath (Join-Path $script:Data 'scan-system\state.json') | Should -BeTrue

        $reloaded = InModuleScope HaltLaunch { Read-HLSystemScanState }
        $reloaded['virustotal'].Count | Should -Be 1
        $reloaded['signatures'].Count | Should -Be 4
        $g = Get-ProgramFinding -State $reloaded -Extra @{ MaxVirusTotalLookups = 5 }
        $script:Lookups | Should -Be 3
        @($g | Where-Object { $_.Title -match 'were skipped' }).Count | Should -Be 0
        $g[-1].Detail | Should -Match 'Signatures checked this run: 0'
    }

    It 'does no lookups with -SkipOnline and reports them as waiting' {
        $f = Get-ProgramFinding -State (Get-NewState) -Extra @{ SkipOnline = $true }
        $script:Lookups | Should -Be 0
        $skipped = @($f | Where-Object { $_.Title -match '3 unsigned program\(s\) were skipped' })
        $skipped[0].Detail | Should -Match 'SkipOnline'
        $skipped[0].Severity | Should -Be 'Gap'
    }

    It 'asks again at once when a file changed, and not before a re-check is due' {
        $state = Get-NewState
        $null = Get-ProgramFinding -State $state
        $script:Lookups | Should -Be 3
        $null = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(6) }
        $script:Lookups | Should -Be 3
        Should -Invoke -ModuleName HaltLaunch Get-HLAuthenticodeInfo -Times 4 -Exactly -Scope It

        Add-Content -LiteralPath (Join-Path $script:Root 'plain.exe') -Value 'changed'
        $null = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(6) }
        $script:Lookups | Should -Be 4
        Set-Content -LiteralPath (Join-Path $script:Root 'plain.exe') -Value 'content of plain.exe'
    }

    It 're-checks "never seen" files after 7 days and clean files after 90, but not detections' {
        $state = Get-NewState
        $null = Get-ProgramFinding -State $state
        $rare = (Get-FileHash -LiteralPath (Join-Path $script:Root 'rare.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
        $plain = (Get-FileHash -LiteralPath (Join-Path $script:Root 'plain.exe') -Algorithm SHA256).Hash.ToLowerInvariant()

        $script:Asked = @()
        $f = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(8) }
        $script:Asked | Should -Be @($rare)
        $state['virustotal'][$rare]['when'] | Should -Be '2026-12-21T10:00:00'
        $f[-1].Detail | Should -Match 'of which re-checks: 1 '

        $script:Asked = @()
        $null = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(89) }
        $script:Asked | Should -Be @($rare)

        $script:Asked = @()
        $null = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(91) }
        $script:Asked | Should -Be @($plain)
    }

    It 'within the limit, takes never-checked files first, then re-checks oldest first, and names what waits' {
        $state = Get-NewState
        $null = Get-ProgramFinding -State $state
        $null = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(8) }
        $plain = (Get-FileHash -LiteralPath (Join-Path $script:Root 'plain.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
        Set-Content -LiteralPath (Join-Path $script:Root 'zz-new.exe') -Value 'brand new'
        $new = (Get-FileHash -LiteralPath (Join-Path $script:Root 'zz-new.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
        try {
            # Day 100: plain (clean, day 0) and rare (unknown, day 8) are both due; zz-new was never checked.
            $script:Asked = @()
            $f = Get-ProgramFinding -State $state -Extra @{ Now = $script:Now.AddDays(100); MaxVirusTotalLookups = 2 }
            $script:Asked | Should -Be @($new, $plain)
            $wait = @($f | Where-Object { $_.Title -eq '1 VirusTotal re-check(s) are due and waiting' })
            $wait[0].Severity | Should -Be 'Info'
            $wait[0].Detail | Should -Match 'rare\.exe \(last checked 2026-12-21\)'
            @($f | Where-Object { $_.Title -match 'were skipped' }).Count | Should -Be 0
        }
        finally { Remove-Item -LiteralPath (Join-Path $script:Root 'zz-new.exe') }
    }

    It 'shows the date each answer was last checked' {
        $f = Get-ProgramFinding -State (Get-NewState)
        (@($f | Where-Object { $_.Title -match '^nasty\.exe' }))[0].Detail | Should -Match 'Last checked on VirusTotal: 2026-12-13\.'
        (@($f | Where-Object { $_.Title -match 'has never seen' }))[0].Detail | Should -Match 'rare\.exe \(last checked 2026-12-13\)'
        $f[-1].Detail | Should -Match 'knows 1 as clean \(last checked 2026-12-13\)'
    }

    It 'stops at its own daily limit across runs, and starts counting again the next day' {
        $state = Get-NewState
        $f = Get-ProgramFinding -State $state -Extra @{ DailyVirusTotalLimit = 2 }
        $script:Lookups | Should -Be 2
        (@($f | Where-Object { $_.Title -match '1 unsigned program\(s\) were skipped' }))[0].Detail | Should -Match 'limit of 2 lookups a day'
        $null = Get-ProgramFinding -State $state -Extra @{ DailyVirusTotalLimit = 2 }
        $script:Lookups | Should -Be 2
        $null = Get-ProgramFinding -State $state -Extra @{ DailyVirusTotalLimit = 2; Now = $script:Now.AddDays(1) }
        $script:Lookups | Should -Be 3
    }

    It 'only walks program files (.exe and .msi), not other files' {
        Set-Content -LiteralPath (Join-Path $script:Root 'notes.txt') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Root 'lib.dll') -Value 'x'
        $names = @(InModuleScope HaltLaunch -Parameters @{ R = $script:Root } { Get-HLProgramFile -Root $R } | ForEach-Object Name | Sort-Object)
        $names | Should -Be @('good.exe', 'nasty.exe', 'plain.exe', 'rare.exe')
        Remove-Item -LiteralPath (Join-Path $script:Root 'notes.txt'), (Join-Path $script:Root 'lib.dll')
    }

    It 'treats a 0-byte file as information: no signature check and no VirusTotal lookup' {
        $emptyFile = Join-Path $script:Root 'placeholder.exe'
        $null = New-Item -ItemType File -Path $emptyFile
        try {
            $state = Get-NewState
            $f = Get-ProgramFinding -State $state
            $hit = @($f | Where-Object { $_.Title -eq '1 empty file(s), cannot run' })
            $hit[0].Severity | Should -Be 'Info'
            $hit[0].Detail | Should -Match 'placeholder\.exe'
            $script:Lookups | Should -Be 3
            $script:Asked | Should -Not -Contain 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
            Should -Invoke -ModuleName HaltLaunch Get-HLAuthenticodeInfo -Times 0 -Exactly -Scope It -ParameterFilter { $Path -like '*placeholder.exe' }
            $f[-1].Title | Should -Match '^5 program\(s\) looked at in 1 folder\(s\): 1 signed, 3 unsigned or badly signed, 1 empty'
            @($f | Where-Object { $_.Severity -ne 'Info' -and "$($_.Title) $($_.Detail)" -match 'placeholder' }).Count | Should -Be 0
            $state['signatures'].Count | Should -Be 4
        }
        finally { Remove-Item -LiteralPath $emptyFile }
    }

    It 'stops asking and is amber when VirusTotal cannot be asked (no key)' {
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding {
            $script:Lookups++
            Get-TestFinding -Severity Amber -Id 'virustotal-not-checked' -Title 'VirusTotal was not asked: no API key is stored' -Source 'VirusTotal' | Add-Member -PassThru -NotePropertyName Addon -NotePropertyValue 'online-lookups'
        }
        $f = Get-ProgramFinding -State (Get-NewState)
        $script:Lookups | Should -Be 1
        (@($f | Where-Object { $_.Title -match 'lookups stopped' }))[0].Severity | Should -Be 'Amber'
        # No key is the user's choice and has its own Amber: the waiting list is Amber too, never a gap.
        (@($f | Where-Object { $_.Title -match 'were skipped' }))[0].Severity | Should -Be 'Amber'
        @($f | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'does not stop the lookups for the other programs when one answer had no scan results' {
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding {
            $script:Lookups++
            if ($script:Lookups -eq 1) {
                Get-TestFinding -Severity Amber -Id 'virustotal-not-checked' -Title 'VirusTotal''s answer had no scan results in it' -Source 'VirusTotal'
            }
            else { Get-TestFinding -Severity Green -Id 'virustotal-clean' -Title 'clean' -Source 'VirusTotal' }
        }
        $f = Get-ProgramFinding -State (Get-NewState)
        $script:Lookups | Should -BeGreaterThan 1
        @($f | Where-Object { $_.Title -match 'lookups stopped|were skipped' }).Count | Should -Be 0
        @($f | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'is NOT CHECKED (gap) when a VirusTotal lookup failed or gave no answer' -ForEach @(
        @{ Why = 'a Gap answer'; Answer = 'gap' }
        @{ Why = 'no answer at all'; Answer = 'none' }
    ) {
        $script:VtAnswer = $Answer
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding {
            $script:Lookups++
            if ($script:VtAnswer -eq 'gap') { Get-TestFinding -Severity Gap -Title 'The VirusTotal lookup failed, so the file was NOT checked' -Source 'VirusTotal' }
        }
        $f = Get-ProgramFinding -State (Get-NewState)
        $script:Lookups | Should -Be 1
        (@($f | Where-Object { $_.Title -match 'lookups stopped' }))[0].Severity | Should -Be 'Gap'
        (@($f | Where-Object { $_.Title -match 'were skipped' }))[0].Severity | Should -Be 'Gap'
    }

    It 'does not store a failed lookup as an answer' {
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding {
            Get-TestFinding -Severity Gap -Title 'The VirusTotal lookup failed, so the file was NOT checked' -Source 'VirusTotal'
        }
        $state = Get-NewState
        $null = Get-ProgramFinding -State $state
        $state['virustotal'].Count | Should -Be 0
    }

    It 'reports a program changed after signing as red' {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo {
            if ($Path -like '*plain.exe') { Get-TestSignature -Status 'HashMismatch' } else { Get-TestSignature }
        }
        $f = Get-ProgramFinding -State (Get-NewState) -Extra @{ SkipOnline = $true }
        (@($f | Where-Object { $_.Title -match 'changed after it was signed: plain\.exe' }))[0].Severity | Should -Be 'Red'
    }

    It 'checks a signature again only when the file changed' {
        $state = Get-NewState
        $null = Get-ProgramFinding -State $state -Extra @{ SkipOnline = $true }
        Add-Content -LiteralPath (Join-Path $script:Root 'good.exe') -Value 'changed'
        $g = Get-ProgramFinding -State $state -Extra @{ SkipOnline = $true }
        $g[-1].Detail | Should -Match 'Signatures checked this run: 1 '
        Set-Content -LiteralPath (Join-Path $script:Root 'good.exe') -Value 'content of good.exe'
    }
}

Describe 'Get-HLSystemScanDockerFinding' {
    BeforeAll {
        $script:Digest = 'sha256:' + ('ab' * 32)
        function Get-DockerFinding {
            param([switch]$SkipOnline)
            , @(InModuleScope HaltLaunch -Parameters @{ S = [bool]$SkipOnline; N = $script:Now } { Get-HLSystemScanDockerFinding -SkipOnline:$S -Now $N })
        }
    }

    BeforeEach {
        $script:DockerState = [pscustomobject]@{ Installed = $true; Running = $true; Version = '29' }
        $script:Images = @(
            '{"Repository":"node","Tag":"26.15.0-bookworm-slim","Digest":"' + $script:Digest + '","ID":"aaa","CreatedAt":"2026-12-09 10:00:00 +0000 UTC","Size":"355MB"}'
            '{"Repository":"someone/tool","Tag":"1","Digest":"' + $script:Digest + '","ID":"bbb","CreatedAt":"2026-01-02 10:00:00 +0000 UTC","Size":"50MB"}'
        )
        Mock -ModuleName HaltLaunch Get-HLDockerState { $script:DockerState }
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = ($script:Images -join "`n"); StdErr = ''; TimedOut = $false } }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { [pscustomobject]@{ badge = '' } }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { Join-Path $TestDrive 'no-accepted.json' }
    }

    It 'never starts Docker: not running is reported as not checked' {
        $script:DockerState = [pscustomobject]@{ Installed = $true; Running = $false; Version = '' }
        $f = Get-DockerFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'NOT checked'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly -Scope It
    }

    It 'lists an official image as information and an unverified one as amber, with age' {
        $f = Get-DockerFinding
        $official = @($f | Where-Object { $_.Title -match '^Docker image node:26' })
        $official[0].Severity | Should -Be 'Info'
        $official[0].Title | Should -Match 'Docker Official Image'
        $official[0].Detail | Should -Match 'Built 2026-12-09'
        $other = @($f | Where-Object { $_.Title -match 'someone/tool:1' })
        $other[0].Severity | Should -Be 'Amber'
        $other[0].Detail | Should -Match 'over 6 months old'
    }

    It 'does not ask Docker Hub with -SkipOnline, and says the publisher was not checked' {
        $f = Get-DockerFinding -SkipOnline
        $one = @($f | Where-Object { $_.Title -match 'someone/tool:1' })
        $one[0].Title | Should -Match 'NOT checked'
        $one[0].Severity | Should -Be 'Gap'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
    }

    It 'is NOT CHECKED (gap) when docker cannot list the images' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'daemon error'; TimedOut = $false } }
        $f = Get-DockerFinding
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could NOT be listed'
    }

    It 'is NOT CHECKED (gap) for a row of docker output that is not valid JSON' {
        $script:Images = @($script:Images[0], '{"Repository": broken')
        $f = Get-DockerFinding
        $bad = @($f | Where-Object { $_.Severity -eq 'Gap' })
        $bad.Count | Should -Be 1
        $bad[0].Title | Should -Match '1 line\(s\) of the Docker image list could not be read'
        @($f | Where-Object { $_.Title -match '^Docker image node:26' }).Count | Should -Be 1
    }

    It 'is NOT CHECKED (gap), not "not Official", when Docker Hub cannot be asked about the publisher' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'offline' }
        $f = Get-DockerFinding
        $other = @($f | Where-Object { $_.Title -match 'someone/tool:1' })
        $other[0].Severity | Should -Be 'Gap'
        $other[0].Title | Should -Match 'publisher NOT checked'
    }

    It 'is NOT CHECKED (gap) when the global Python packages cannot be listed, and a failing package part is a gap' {
        $r = @(InModuleScope HaltLaunch {
                Mock Get-Command { [pscustomobject]@{ Name = 'python' } } -ParameterFilter { $Name -eq 'python' }
                Mock Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'pip broke'; TimedOut = $false } }
                Get-HLGlobalPipFinding
            })
        $r[0].Severity | Should -Be 'Gap'
        $r[0].Title | Should -Match 'could NOT be listed'
        Mock -ModuleName HaltLaunch Get-HLGlobalNpmFinding { throw 'npm broke' }
        Mock -ModuleName HaltLaunch Get-HLGlobalPipFinding { }
        Mock -ModuleName HaltLaunch Get-HLPackageManagerFinding { }
        Mock -ModuleName HaltLaunch Get-HLProgramsFolderFinding { }
        $p = @(InModuleScope HaltLaunch { Get-HLSystemScanPackageFinding })
        $p[0].Severity | Should -Be 'Gap'
        $p[0].Title | Should -Match 'could NOT be checked'
    }

    It 'is NOT CHECKED (gap) when pip-audit fails on the global Python packages, whatever it printed' -ForEach @(
        @{ Case = 'timeout'; StdErr = ''; TimedOut = $true }
        @{ Case = 'connection error'; StdErr = 'ConnectionError: Max retries exceeded'; TimedOut = $false }
        @{ Case = 'not-pinned text'; StdErr = 'ERROR:pip_audit._cli:requirement requests is not pinned to an exact version: requests>=2'; TimedOut = $false }
    ) {
        $r = @(InModuleScope HaltLaunch -Parameters @{ StdErr = $StdErr; TimedOut = $TimedOut } {
                Mock Get-Command { [pscustomobject]@{ Name = 'python' } } -ParameterFilter { $Name -eq 'python' }
                Mock Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = "requests==2.19.0`r`nurllib3==1.24.0"; StdErr = ''; TimedOut = $false } }
                Mock Get-HLPipAuditPath { 'C:\fake\pip-audit.exe' }
                $script:TestPipAuditResult = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = $StdErr; TimedOut = $TimedOut }
                Mock Invoke-HLPipAudit { $script:TestPipAuditResult }
                Get-HLGlobalPipFinding
            })
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'Gap'
        $r[0].Title | Should -Match '^2 global Python package\(s\): pip-audit'
        $r[0].Source | Should -Be 'Global Python packages'
    }

    It 'is green when there are no images' {
        $script:Images = @()
        (Get-DockerFinding)[0].Severity | Should -Be 'Green'
    }
}

Describe 'Select-HLSystemScanChange' {
    BeforeAll {
        function Get-Change {
            param($State, [object[]]$Entries, [string[]]$PartsRun = @('a'), [switch]$ShowAll)
            InModuleScope HaltLaunch -Parameters @{ S = $State; E = $Entries; P = $PartsRun; A = [bool]$ShowAll; N = $script:Now } {
                Select-HLSystemScanChange -State $S -Entries $E -PartsRun $P -ShowAll:$A -Now $N
            }
        }
        function Get-Entry { param([string]$Part = 'a', [string]$Severity = 'Amber', [string]$Title) @{ Part = $Part; Finding = (Get-TestFinding -Severity $Severity -Title $Title) } }
    }

    It 'shows everything on the first scan and remembers it' {
        $state = @{ findings = @{}; lastRun = '' }
        $c = Get-Change $state @((Get-Entry -Title 'one'), (Get-Entry -Severity Green -Title 'two'))
        $c.FirstRun | Should -BeTrue
        @($c.Shown).Count | Should -Be 2
        $state['findings'].Count | Should -Be 2
        $state['lastRun'] | Should -Be '2026-12-13 10:00'
    }

    It 'lists only new and changed findings on later scans, and counts the rest' {
        $state = @{ findings = @{}; lastRun = '' }
        $null = Get-Change $state @((Get-Entry -Title 'one'), (Get-Entry -Severity Green -Title 'two'), (Get-Entry -Severity Info -Title 'three'))
        $state['findings']['a|test|three'] = 'Green'
        $c = Get-Change $state @((Get-Entry -Title 'one'), (Get-Entry -Severity Green -Title 'two'), (Get-Entry -Severity Info -Title 'three'), (Get-Entry -Title 'four'))
        $titles = @($c.Shown | ForEach-Object Title)
        $titles | Should -Contain 'NEW: four'
        $titles | Should -Contain 'CHANGED (was Green): three'
        $titles | Should -Not -Contain 'one'
        $summary = @($c.Shown | Where-Object { $_.Title -match '^Unchanged since the last scan' })
        $summary[0].Severity | Should -Be 'Amber'
        $summary[0].Title | Should -Match '1 amber, 0 for information, 1 fine'
        $c.NewCount | Should -Be 2
        @($c.Shown | Where-Object IsNew).Count | Should -Be 2
    }

    It 'always lists an unchanged NOT CHECKED finding again, so it stays INCOMPLETE and is counted' {
        $state = @{ findings = @{}; lastRun = '' }
        $null = Get-Change $state @((Get-Entry -Severity Gap -Title 'lookup failed'), (Get-Entry -Severity Gap -Title 'list failed'), (Get-Entry -Severity Green -Title 'fine'))
        $c = Get-Change $state @((Get-Entry -Severity Gap -Title 'lookup failed'), (Get-Entry -Severity Gap -Title 'list failed'), (Get-Entry -Severity Green -Title 'fine'))
        $titles = @($c.Shown | ForEach-Object Title)
        $titles | Should -Contain 'STILL NOT CHECKED: lookup failed'
        $titles | Should -Contain 'STILL NOT CHECKED: list failed'
        @($c.Shown | Where-Object { $_.Title -match '^STILL NOT CHECKED' } | ForEach-Object Severity) | Should -Be @('Gap', 'Gap')
        @($c.Shown | Where-Object { $_.Title -match '^STILL NOT CHECKED' })[0].IsNew | Should -BeFalse
        $summary = @($c.Shown | Where-Object { $_.Title -match '^Unchanged since the last scan' })
        $summary[0].Severity | Should -Be 'Info'
        $summary[0].Title | Should -Not -Match 'not checked'
        $verdict = InModuleScope HaltLaunch -Parameters @{ F = $c.Shown } { Get-HLVerdict -Findings $F }
        $verdict.Verdict | Should -Be 'Incomplete'
        $verdict.Summary | Should -Match '^INCOMPLETE: 2 check\(s\) could not run'
    }

    It 'always lists a red finding again' {
        $state = @{ findings = @{}; lastRun = '' }
        $null = Get-Change $state @((Get-Entry -Severity Red -Title 'bad'))
        $c = Get-Change $state @((Get-Entry -Severity Red -Title 'bad'))
        @($c.Shown)[0].Title | Should -Be 'STILL THERE: bad'
        @($c.Shown)[0].Severity | Should -Be 'Red'
        @($c.Shown)[0].IsNew | Should -BeFalse
    }

    It 'lists everything with -ShowAll' {
        $state = @{ findings = @{}; lastRun = '' }
        $null = Get-Change $state @((Get-Entry -Title 'one'))
        @((Get-Change $state @((Get-Entry -Title 'one')) -ShowAll).Shown | ForEach-Object Title) | Should -Contain 'one'
    }

    It 'treats a part that runs for the first time as its own first scan, and keeps what other parts saw' {
        $state = @{ findings = @{}; lastRun = '' }
        $null = Get-Change $state @((Get-Entry -Title 'one')) -PartsRun @('a')
        $c = Get-Change $state @((Get-Entry -Part 'b' -Title 'first of b')) -PartsRun @('b')
        @($c.Shown | ForEach-Object Title) | Should -Contain 'first of b'
        $state['findings'].Contains('a|test|one') | Should -BeTrue
        $state['findings'].Contains('b|test|first of b') | Should -BeTrue
    }

    It 'forgets findings that are gone from a part that ran' {
        $state = @{ findings = @{}; lastRun = '' }
        $null = Get-Change $state @((Get-Entry -Title 'one'), (Get-Entry -Title 'two'))
        $null = Get-Change $state @((Get-Entry -Title 'one'))
        $state['findings'].Contains('a|test|two') | Should -BeFalse
    }
}

Describe 'Invoke-HLSystemScan (scan-system)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports-scan'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
    }

    BeforeEach {
        $script:Data = Join-Path $TestDrive ('data-scan-' + [guid]::NewGuid().ToString('N'))
        $script:ModelSeverity = 'Green'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Get-HLSystemScanModelFinding { Get-TestFinding -Severity $script:ModelSeverity -Title 'models' -Source 'Ollama models' }
        Mock -ModuleName HaltLaunch Get-HLSystemScanHuggingFaceFinding { Get-TestFinding -Severity Info -Title 'hf' -Source 'Hugging Face cache' }
        Mock -ModuleName HaltLaunch Get-HLSystemScanRepoFinding { Get-TestFinding -Title 'repos' -Source 'Repos' }
        Mock -ModuleName HaltLaunch Get-HLSystemScanProgramFinding { Get-TestFinding -Title 'programs' -Source 'Programs on disk' }
        Mock -ModuleName HaltLaunch Get-HLSystemScanAutostartFinding { Get-TestFinding -Title 'autostart' -Source 'Services' }
        Mock -ModuleName HaltLaunch Get-HLSystemScanPackageFinding { Get-TestFinding -Title 'packages' -Source 'Package managers' }
        Mock -ModuleName HaltLaunch Get-HLSystemScanDockerFinding { Get-TestFinding -Title 'docker' -Source 'Docker images' }
        Mock -ModuleName HaltLaunch Get-HLExtensionAudit { Get-TestResult -Findings @((Get-TestFinding -Title 'ext')) }
        Mock -ModuleName HaltLaunch Get-HLMcpAudit { Get-TestResult -Findings @((Get-TestFinding -Title 'mcp')) }
    }

    It 'has the scan-system alias' {
        (Get-Alias scan-system).Definition | Should -Be 'Invoke-HLSystemScan'
    }

    It 'runs parts 1, 2, 5 and 7 by default (quick) and not the others' {
        $r = Invoke-HLSystemScan -PassThru
        $r.Mode | Should -Be 'Quick'
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanModelFinding -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanHuggingFaceFinding -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanAutostartFinding -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLExtensionAudit -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLMcpAudit -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanRepoFinding -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanProgramFinding -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanPackageFinding -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanDockerFinding -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Title -match '^Quick scan:' }).Count | Should -Be 1
    }

    It 'runs all eight parts with -Full' {
        $r = Invoke-HLSystemScan -Full -PassThru
        $r.Mode | Should -Be 'Full'
        foreach ($name in 'Get-HLSystemScanModelFinding', 'Get-HLSystemScanHuggingFaceFinding', 'Get-HLSystemScanRepoFinding', 'Get-HLSystemScanProgramFinding',
            'Get-HLSystemScanAutostartFinding', 'Get-HLSystemScanPackageFinding', 'Get-HLExtensionAudit', 'Get-HLMcpAudit', 'Get-HLSystemScanDockerFinding') {
            Should -Invoke -ModuleName HaltLaunch $name -Times 1 -Exactly -Scope It
        }
    }

    It 'always ends with the Bitdefender reminder and writes one report' {
        $r = Invoke-HLSystemScan -PassThru
        $r.Findings[-1].Source | Should -Be 'Bitdefender'
        $r.Findings[-1].Title | Should -Match 'full Bitdefender scan'
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
        @(Get-ChildItem -LiteralPath $script:Reports -Recurse -Filter '*scan-system*.txt').Count | Should -BeGreaterThan 0
    }

    It 'lists everything on the first scan, then only what is new' {
        $first = Invoke-HLSystemScan -PassThru
        $first.FirstRun | Should -BeTrue
        @($first.Findings | Where-Object { $_.Title -eq 'autostart' }).Count | Should -Be 1
        $first.Verdict | Should -Be 'Go'

        $script:ModelSeverity = 'Red'
        $second = Invoke-HLSystemScan -PassThru
        $second.FirstRun | Should -BeFalse
        $second.Verdict | Should -Be 'Stop'
        @($second.Findings | Where-Object { $_.Title -eq 'CHANGED (was Green): models' }).Count | Should -Be 1
        @($second.Findings | Where-Object { $_.Title -eq 'autostart' }).Count | Should -Be 0
        @($second.NewFindings).Count | Should -Be 1
        @($second.Findings | Where-Object { $_.Title -match '^Unchanged since the last scan' }).Count | Should -Be 1

        $third = Invoke-HLSystemScan -PassThru
        @($third.Findings | Where-Object { $_.Title -eq 'STILL THERE: models' }).Count | Should -Be 1
        @($third.NewFindings).Count | Should -Be 0
    }

    It 'lists an unchanged NOT CHECKED finding again on the next scan and stays Incomplete' {
        $script:ModelSeverity = 'Gap'
        $null = Invoke-HLSystemScan -PassThru
        $second = Invoke-HLSystemScan -PassThru
        @($second.Findings | Where-Object { $_.Title -eq 'STILL NOT CHECKED: models' -and $_.Severity -eq 'Gap' }).Count | Should -Be 1
        $second.Verdict | Should -Be 'Incomplete'
        $second.Summary | Should -Match '^INCOMPLETE: 1 check\(s\) could not run'
    }

    It 'passes -SkipOnline on to the parts that go online' {
        $null = Invoke-HLSystemScan -Full -SkipOnline
        Should -Invoke -ModuleName HaltLaunch Get-HLMcpAudit -Times 1 -Exactly -Scope It -ParameterFilter { $SkipOnline }
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanRepoFinding -Times 1 -Exactly -Scope It -ParameterFilter { $SkipOnline }
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanProgramFinding -Times 1 -Exactly -Scope It -ParameterFilter { $SkipOnline }
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanDockerFinding -Times 1 -Exactly -Scope It -ParameterFilter { $SkipOnline }
    }

    It 'is Incomplete, not clean, when a part fails' {
        Mock -ModuleName HaltLaunch Get-HLSystemScanAutostartFinding { throw 'boom' }
        $r = Invoke-HLSystemScan -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        (@($r.Findings | Where-Object Severity -eq 'Gap'))[0].Title | Should -Match 'Could NOT scan: services'
    }

    It 'is Incomplete when an inner scan is Incomplete and nothing is red' {
        Mock -ModuleName HaltLaunch Get-HLMcpAudit { Get-TestResult -Findings @((Get-TestFinding -Severity Gap -Title 'a config could not be read')) }
        $r = Invoke-HLSystemScan -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' -and $_.Title -eq 'MCP and plugins: a config could not be read' }).Count | Should -Be 1
    }

    It 'stays Stop when an inner scan has a gap and another part is red' {
        $script:ModelSeverity = 'Red'
        Mock -ModuleName HaltLaunch Get-HLMcpAudit { Get-TestResult -Findings @((Get-TestFinding -Severity Gap -Title 'x')) }
        (Invoke-HLSystemScan -PassThru).Verdict | Should -Be 'Stop'
    }

    It 'gives Go for a clean quick scan (a quick scan adds no gap of its own)' {
        $r = Invoke-HLSystemScan -PassThru
        $r.Verdict | Should -Be 'Go'
        @($r.Findings | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'says at the top level that -SkipOnline left online lookups out, as a gap' {
        $r = Invoke-HLSystemScan -SkipOnline -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        $hit = @($r.Findings | Where-Object { $_.Severity -eq 'Gap' -and $_.Source -eq 'scan-system' })
        $hit.Count | Should -Be 1
        $hit[0].Title | Should -Match '-SkipOnline'
    }
}

Describe 'Repo discovery and the Hugging Face cache' {
    It 'finds code folders at the top level and one level down' {
        $root = Join-Path $TestDrive 'Projects'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $root 'alpha\.git'), (Join-Path $root 'group\beta'), (Join-Path $root 'group\notes'), (Join-Path $root 'plain')
        Set-Content -LiteralPath (Join-Path $root 'group\beta\package.json') -Value '{}'
        $found = @(InModuleScope HaltLaunch -Parameters @{ R = $root } { Get-HLProjectRepository -Root $R })
        $found | Should -Be @((Join-Path $root 'alpha'), (Join-Path $root 'group\beta'))
    }

    It 'is NOT CHECKED (gap) when a projects folder cannot be listed' {
        $root = Join-Path $TestDrive 'Projects3'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $root 'alpha\.git'), (Join-Path $root 'group')
        Mock -ModuleName HaltLaunch Invoke-HLRepositoryScan { Get-TestResult -Findings @((Get-TestFinding)) }
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = $root } {
                Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq (Join-Path $R 'group') }
                Get-HLSystemScanRepoFinding -Root $R
            })
        $gap = @($f | Where-Object Severity -eq 'Gap')
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'could not be listed'
    }

    It 'gives no gap when every projects folder can be listed' {
        $root = Join-Path $TestDrive 'Projects4'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $root 'alpha\.git'), (Join-Path $root 'plain')
        Mock -ModuleName HaltLaunch Invoke-HLRepositoryScan { Get-TestResult -Findings @((Get-TestFinding)) }
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = $root } { Get-HLSystemScanRepoFinding -Root $R })
        @($f | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'scans each code folder with scan-repo, without installs, and labels the results' {
        $root = Join-Path $TestDrive 'Projects2'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $root 'alpha\.git')
        Mock -ModuleName HaltLaunch Invoke-HLRepositoryScan { Get-TestResult -Findings @((Get-TestFinding -Severity Red -Title 'postinstall script')) }
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = $root } { Get-HLSystemScanRepoFinding -Root $R -SkipOnline })
        $f[0].Title | Should -Be 'Repo alpha: postinstall script'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRepositoryScan -Times 1 -Exactly -Scope It -ParameterFilter { $SkipOnline -and -not $InstallDependencies -and $PassThru }
    }

    It 'says so when there is no Hugging Face cache, and scans it when there is' {
        $cache = Join-Path $TestDrive 'hf'
        Mock -ModuleName HaltLaunch Get-HLHuggingFaceCachePath { $cache }
        Mock -ModuleName HaltLaunch Get-HLModelFileFinding { Get-TestFinding -Severity Red -Title 'ModelScan: 1 dangerous operation(s)' -Source 'ModelScan' }
        (@(InModuleScope HaltLaunch { Get-HLSystemScanHuggingFaceFinding }))[0].Title | Should -Match 'No Hugging Face cache'
        $null = New-Item -ItemType Directory -Force -Path $cache
        Set-Content -LiteralPath (Join-Path $cache 'model.bin') -Value 'x'
        $f = @(InModuleScope HaltLaunch { Get-HLSystemScanHuggingFaceFinding })
        $f[0].Title | Should -Be 'Hugging Face cache: ModelScan: 1 dangerous operation(s)'
        $f[0].Severity | Should -Be 'Red'
    }
}
