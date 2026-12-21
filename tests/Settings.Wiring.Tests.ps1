# Task 2 of the settings plan: every result carries the settings findings, and the six
# "how much is checked" settings are wired in. Tests never touch the real settings.json:
# Get-HLSettingPath is mocked to a file under $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $script:Accepted = Join-Path $TestDrive 'accepted.json'
    $script:Reports = Join-Path $TestDrive 'reports'
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:Accepted }
    Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }

    function Initialize-TestSetting([string]$Json) {
        [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }
    function Initialize-TestRepo {
        param([string]$Name, [hashtable]$Files = @{})
        $root = Join-Path $TestDrive $Name
        $null = New-Item -ItemType Directory -Path $root -Force
        foreach ($relative in $Files.Keys) {
            $full = Join-Path $root $relative
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force
            [System.IO.File]::WriteAllText($full, [string]$Files[$relative])
        }
        $root
    }
    function Get-StaticFinding {
        param([string]$Function, [string]$Root)
        , @(InModuleScope HaltLaunch -Parameters @{ Function = $Function; Root = $Root } {
                $files = @(Get-HLRepoFile -Path $Root)
                & $Function -Root $Root -Files $files
            })
    }
    function Get-NativeResult([string]$StdOut, [int]$ExitCode = 0) {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = ''; TimedOut = $false }
    }
    function Write-TestReport([object[]]$Findings) {
        InModuleScope HaltLaunch -Parameters @{ F = $Findings; R = $script:Reports } {
            Write-HLReport -Command 'test-cmd' -Target 'x' -Findings $F -ReportRoot $R -Now (Get-Date)
        }
    }
    function Get-TestFinding([string]$Severity, [string]$Title, [string]$Source = 'test') {
        [pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = $Source }
    }
    function Get-TestGreen {
        Get-TestFinding Green 'all fine' 'test'
    }
}

Describe 'Settings findings in every result' {
    BeforeEach {
        foreach ($f in $script:SettingsFile, $script:Accepted) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
        if (Test-Path -LiteralPath $script:Reports) { Remove-Item -LiteralPath $script:Reports -Recurse -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    Context 'Write-HLReport and Show-HLResult' {
        It 'add nothing without a settings file' {
            $r = Write-TestReport @(Get-TestGreen)
            $r.Verdict | Should -Be 'Go'
            $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
            @($json.findings).Count | Should -Be 1
            (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Not -Match 'Settings changed'
            $out = InModuleScope HaltLaunch { Show-HLResult -Heading 'h' -Findings @(New-HLFinding -Severity Green -Title 'fine') 6>&1 | Out-String }
            $out | Should -Not -Match 'Settings changed'
        }

        It 'put a changed-but-not-weaker line in the .txt, the .json and the console without changing the verdict' {
            Initialize-TestSetting '{ "DashboardDays": 60 }'
            $r = Write-TestReport @(Get-TestGreen)
            $r.Verdict | Should -Be 'Go'
            (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Match 'Settings changed from the defaults: DashboardDays=60'
            $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
            $line = @($json.findings | Where-Object { $_.Source -eq 'Settings' })
            $line.Count | Should -Be 1
            $line[0].Severity | Should -Be 'Info'
            $out = InModuleScope HaltLaunch { Show-HLResult -Heading 'h' -Findings @(New-HLFinding -Severity Green -Title 'fine') 6>&1 | Out-String }
            $out | Should -Match 'Settings changed from the defaults: DashboardDays=60'
            $out | Should -Match 'GO:'
        }

        It 'count a weaker setting towards the verdict, in the report and on screen' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $r = Write-TestReport @(Get-TestGreen)
            $r.Verdict | Should -Be 'Caution'
            $r.Summary | Should -Match 'CAUTION: 1 thing'
            (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Match 'Settings changed from the defaults: RepoFileLimit=1000'
            $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
            (@($json.findings | Where-Object { $_.PSObject.Properties['Id'] -and $_.Id -eq 'settings-weakened' })).Count | Should -Be 1
            $out = InModuleScope HaltLaunch { Show-HLResult -Heading 'h' -Findings @(New-HLFinding -Severity Green -Title 'fine') 6>&1 | Out-String }
            $out | Should -Match 'CAUTION'
            $out | Should -Match 'RepoFileLimit=1000'
        }

        It 'count an ignored value as Amber' {
            Initialize-TestSetting '{ "RepoFileLimit": 5 }'
            $r = Write-TestReport @(Get-TestGreen)
            $r.Verdict | Should -Be 'Caution'
            (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Match 'setting\(s\) in settings.json were ignored'
        }

        It 'never list the settings line twice when the command already added it' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $own = InModuleScope HaltLaunch { @(Get-HLSettingFinding) }
            $r = Write-TestReport (@(Get-TestGreen) + $own)
            $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
            @($json.findings | Where-Object { $_.Source -eq 'Settings' }).Count | Should -Be 1
            $out = InModuleScope HaltLaunch -Parameters @{ O = $own } { Show-HLResult -Heading 'h' -Findings (@(New-HLFinding -Severity Green -Title 'fine') + $O) 6>&1 | Out-String }
            ([regex]::Matches($out, 'Settings changed from the defaults')).Count | Should -Be 1
        }

        It 'count the line in the verdict but do not print it again when the first part was already shown (-Skip)' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $out = InModuleScope HaltLaunch {
                $all = @((New-HLFinding -Severity Green -Title 'first'), (New-HLFinding -Severity Green -Title 'second'))
                Show-HLResult -Heading 'h' -Findings $all -Skip 1 6>&1 | Out-String
            }
            $out | Should -Match 'CAUTION'
            $out | Should -Not -Match 'RepoFileLimit=1000'
        }

        It 'leave a nested run alone (scan-system writes the one report)' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            Mock -ModuleName HaltLaunch Test-HLNestedRun { $true }
            $r = Write-TestReport @(Get-TestGreen)
            $r.Verdict | Should -Be 'Go'
        }
    }

    Context 'a command result (scan-repo)' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLOsvFinding { Get-TestFinding Green 'osv ok' 'OSV-Scanner' }
            Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { Get-TestFinding Green 'audit ok' 'npm audit' }
            Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
            Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
            Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
        }

        It 'carries the settings line in the verdict, the report and the PassThru findings (which the app and alerts read)' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $root = Initialize-TestRepo 'wire-clean' @{ 'main.js' = 'console.log(1)' }
            $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
            $r.Verdict | Should -Be 'Caution'
            @($r.Findings | Where-Object { $_.Source -eq 'Settings' }).Count | Should -Be 1
            (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Match 'RepoFileLimit=1000'
            @((Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json).findings | Where-Object { $_.Source -eq 'Settings' }).Count | Should -Be 1
        }

        It 'is unchanged with no settings file' {
            $root = Initialize-TestRepo 'wire-plain' @{ 'main.js' = 'console.log(1)' }
            $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
            $r.Verdict | Should -Be 'Go'
            @($r.Findings | Where-Object { $_.Source -eq 'Settings' }).Count | Should -Be 0
        }

        It 'reaches the alert email through the PassThru result' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
            Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
            Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = '' } }
            $root = Initialize-TestRepo 'wire-alert' @{ 'main.js' = 'console.log(1)' }
            $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
            $null = InModuleScope HaltLaunch -Parameters @{ R = $r } { Send-HLFindingAlert -What 'repo' -Result $R -EmailFrom Amber }
            Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Body -match 'Settings changed from the defaults: RepoFileLimit=1000' }
        }

        It 'reaches the dashboard through the report file, once however many commands ran' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $null = Write-TestReport @(Get-TestGreen)
            $root = Initialize-TestRepo 'wire-dash' @{ 'main.js' = 'console.log(1)' }
            $null = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
            $model = InModuleScope HaltLaunch -Parameters @{ R = $script:Reports } {
                $data = Get-HLDashboardReport -ReportRoot $R -Since (Get-Date).AddDays(-1)
                Get-HLDashboardModel -Reports $data.Reports -Unreadable $data.Unreadable -Now (Get-Date)
            }
            @($model.Latest).Count | Should -Be 2
            @($model.Open | Where-Object { $_.Finding.Source -eq 'Settings' }).Count | Should -Be 1
            $model.Amber | Should -Be 1
        }
    }

    Context 'lockdown-audit accepts the weaker-settings finding' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLNpmIgnoreScriptsFinding { Get-TestFinding Green 'npm ok' 'npm' }
            Mock -ModuleName HaltLaunch Get-HLMcpPinFinding { Get-TestFinding Green 'mcp ok' 'mcp' }
            Mock -ModuleName HaltLaunch Get-HLGlobalNpmFinding { Get-TestFinding Green 'g ok' 'npm' }
            Mock -ModuleName HaltLaunch Get-HLWorkspaceTrustFinding { Get-TestFinding Green 'trust ok' 'vs' }
            Mock -ModuleName HaltLaunch Get-HLDiscoveryServiceFinding { Get-TestFinding Green 'svc ok' 's' }
            foreach ($extra in 'Get-HLDiskEncryptionFinding', 'Get-HLFirewallFinding', 'Get-HLMalwareProtectionFinding', 'Get-HLRemoteAccessFinding') { Mock -ModuleName HaltLaunch $extra { } }
            Mock -ModuleName HaltLaunch Get-HLSecurityLogFinding { Get-TestFinding Info 'needs admin' 'e' }
            Mock -ModuleName HaltLaunch Test-HLSafeChain { Get-TestFinding Green 'sc ok' 'sc' }
            Mock -ModuleName HaltLaunch Get-HLClaudeHookFinding { Get-TestFinding Green 'hook ok' 'h' }
            Mock -ModuleName HaltLaunch Get-HLOllamaListenerFinding { Get-TestFinding Green 'ollama ok' 'o' }
            Mock -ModuleName HaltLaunch Get-HLPackageManagerFinding { Get-TestFinding Green 'pm ok' 'p' }
            Mock -ModuleName HaltLaunch Get-HLProgramsFolderFinding { Get-TestFinding Green 'programs ok' 'p' }
        }

        It 'lists the weaker-settings finding as Amber with an accept hint, and shows it once' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $r = Invoke-HLLockdownAudit -PassThru 6>$null
            $r.Verdict | Should -Be 'Caution'
            $f = @($r.Findings | Where-Object { $_.Source -eq 'Settings' })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Advice | Should -Match 'lockdown-audit -Accept settings-weakened'
            @((Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json).findings | Where-Object { $_.Source -eq 'Settings' }).Count | Should -Be 1
        }

        It 'accepts it with -Accept, and a later change of a weaker setting brings it back' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $r = Invoke-HLLockdownAudit -Accept settings-weakened -Reason 'I want quick scans' -PassThru 6>$null
            $f = @($r.Findings | Where-Object { $_.Source -eq 'Settings' })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Accepted'
            $r.Verdict | Should -Be 'Go'

            # The next run (from every other command too) still shows it as accepted.
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $again = Invoke-HLLockdownAudit -PassThru 6>$null
            @($again.Findings | Where-Object { $_.Source -eq 'Settings' })[0].Severity | Should -Be 'Accepted'
            $again.Verdict | Should -Be 'Go'

            # Changing a weaker setting means it is no longer what was accepted.
            Initialize-TestSetting '{ "RepoFileLimit": 2000 }'
            $changed = Invoke-HLLockdownAudit -PassThru 6>$null
            $f2 = @($changed.Findings | Where-Object { $_.Source -eq 'Settings' })
            $f2.Count | Should -Be 1
            $f2[0].Severity | Should -Be 'Amber'
            $f2[0].Title | Should -Match 'CHANGED SINCE YOU ACCEPTED IT'
            $changed.Verdict | Should -Be 'Caution'

            # Adding a second weaker setting brings it back too.
            Initialize-TestSetting '{ "RepoFileLimit": 1000, "OverdueDays": 20 }'
            $more = Invoke-HLLockdownAudit -PassThru 6>$null
            @($more.Findings | Where-Object { $_.Source -eq 'Settings' })[0].Severity | Should -Be 'Amber'
        }

        It 'refuses -Accept settings-weakened when nothing is weaker' {
            $null = Invoke-HLLockdownAudit -Accept settings-weakened -Reason 'x' -PassThru -WarningVariable w -WarningAction SilentlyContinue 6>$null
            "$w" | Should -Match 'was not accepted'
            Test-Path -LiteralPath $script:Accepted | Should -BeFalse
        }
    }
}

Describe 'The limits come from settings' {
    BeforeEach {
        if (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        if (Test-Path -LiteralPath $script:Accepted) { Remove-Item -LiteralPath $script:Accepted -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    Context 'RepoFileLimit' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLOsvFinding { Get-TestFinding Green 'osv ok' 'OSV-Scanner' }
            Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { Get-TestFinding Green 'audit ok' 'npm audit' }
            Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
            Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
            Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
            $files = @{}
            1..1100 | ForEach-Object { $files["d$($_ % 10)\f$_.txt"] = 'x' }
            $script:Big = Initialize-TestRepo 'wire-big' $files
        }

        It 'lists 1000 files at the setting and the default lists all 1100' {
            InModuleScope HaltLaunch -Parameters @{ P = $script:Big } { @(Get-HLRepoFile -Path $P).Count } | Should -Be 1100
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            InModuleScope HaltLaunch -Parameters @{ P = $script:Big } { @(Get-HLRepoFile -Path $P).Count } | Should -Be 1000
        }

        It 'gives the Gap at the new limit and says the limit is the setting' {
            Initialize-TestSetting '{ "RepoFileLimit": 1000 }'
            $r = Invoke-HLRepositoryScan -Path $script:Big -PassThru 6>$null
            $gap = @($r.Findings | Where-Object { $_.Title -match 'Only the first 1000 files' })
            $gap.Count | Should -Be 1
            $gap[0].Severity | Should -Be 'Gap'
            $gap[0].Advice | Should -Match 'This limit is the RepoFileLimit setting'
            $r.Verdict | Should -Be 'Incomplete'
        }

        It 'gives no such Gap and no setting note at the default' {
            $r = Invoke-HLRepositoryScan -Path $script:Big -PassThru 6>$null
            @($r.Findings | Where-Object { $_.Title -match 'Only the first' }).Count | Should -Be 0
        }
    }

    Context 'MaxFileSizeMB' {
        It 'reads a 1.5 MB file at the default and refuses it at 1 MB, with a Gap that names the setting' {
            $path = Join-Path $TestDrive 'size.txt'
            [IO.File]::WriteAllText($path, ('#' * (1MB + 512KB)))
            InModuleScope HaltLaunch -Parameters @{ P = $path } { (Read-HLTextFile -Path $P).Length } | Should -Be (1MB + 512KB)
            Initialize-TestSetting '{ "MaxFileSizeMB": 1 }'
            InModuleScope HaltLaunch -Parameters @{ P = $path } { Read-HLTextFile -Path $P } | Should -BeNullOrEmpty
            $gap = InModuleScope HaltLaunch -Parameters @{ P = $path } {
                New-HLUnreadableFileFinding -Source 'README' -Relative 'size.txt' -File (Get-Item -LiteralPath $P)
            }
            $gap.Severity | Should -Be 'Gap'
            $gap.Detail | Should -Match 'over 1 MB'
            $gap.Advice | Should -Match 'This limit is the MaxFileSizeMB setting'
        }

        It 'still says 2 MB with no setting, and no setting note' {
            $path = Join-Path $TestDrive 'size2.txt'
            [IO.File]::WriteAllText($path, ('#' * (2MB + 10)))
            InModuleScope HaltLaunch -Parameters @{ P = $path } { Read-HLTextFile -Path $P } | Should -BeNullOrEmpty
            $gap = InModuleScope HaltLaunch -Parameters @{ P = $path } {
                New-HLUnreadableFileFinding -Source 'README' -Relative 'size2.txt' -File (Get-Item -LiteralPath $P)
            }
            $gap.Detail | Should -Match 'over 2 MB'
            $gap.Advice | Should -Not -Match 'setting'
        }
    }

    Context 'ReadmeLimit' {
        It 'checks 5 README files at the setting, gives the Gap for the 6th and names the setting' {
            $files = @{}
            1..6 | ForEach-Object { $files["r$_\README.md"] = '# hi' }
            $root = Initialize-TestRepo 'wire-readme' $files
            @(Get-StaticFinding 'Get-HLReadmeFinding' $root | ForEach-Object { $_ } | Where-Object Severity -eq 'Gap').Count | Should -Be 0
            Initialize-TestSetting '{ "ReadmeLimit": 5 }'
            $gap = @(Get-StaticFinding 'Get-HLReadmeFinding' $root | ForEach-Object { $_ } | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match 'Only the first 5 of 6'
            $gap[0].Detail | Should -Match '^1 file'
            $gap[0].Advice | Should -Match 'This limit is the ReadmeLimit setting'
        }
    }

    Context 'LockfileLimit' {
        It 'audits 2 lockfiles at the setting, gives the Gap for the 3rd and names the setting' {
            Mock -ModuleName HaltLaunch Invoke-HLNpmAudit { Get-NativeResult '{"auditReportVersion":2,"vulnerabilities":{},"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}' 0 }
            $files = @{}
            1..3 | ForEach-Object { $files["p$_\package-lock.json"] = '{}' }
            $root = Initialize-TestRepo 'wire-locks' $files
            @(Get-StaticFinding 'Get-HLNpmAuditFinding' $root | ForEach-Object { $_ } | Where-Object Severity -eq 'Gap').Count | Should -Be 0
            Initialize-TestSetting '{ "LockfileLimit": 2 }'
            $gap = @(Get-StaticFinding 'Get-HLNpmAuditFinding' $root | ForEach-Object { $_ } | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match 'only the first 2 of 3'
            $gap[0].Advice | Should -Match 'This limit is the LockfileLimit setting'
            # 3 lockfiles at the default, then 2 at the setting.
            Should -Invoke -ModuleName HaltLaunch Invoke-HLNpmAudit -Times 5 -Exactly -Scope It
        }
    }

    Context 'RequirementsLimit' {
        It 'audits 2 requirements files at the setting, gives the Gap for the 3rd and names the setting' {
            Mock -ModuleName HaltLaunch Get-HLPipAuditPath { 'C:\fake\pip-audit.exe' }
            Mock -ModuleName HaltLaunch Invoke-HLPipAudit { Get-NativeResult '{"dependencies":[]}' 0 }
            $files = @{}
            1..3 | ForEach-Object { $files["r$_\requirements.txt"] = 'requests==2.19.0' }
            $root = Initialize-TestRepo 'wire-reqs' $files
            @(Get-StaticFinding 'Get-HLPipAuditFinding' $root | ForEach-Object { $_ } | Where-Object Severity -eq 'Gap').Count | Should -Be 0
            Initialize-TestSetting '{ "RequirementsLimit": 2 }'
            $gap = @(Get-StaticFinding 'Get-HLPipAuditFinding' $root | ForEach-Object { $_ } | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match 'only the first 2 of 3'
            $gap[0].Advice | Should -Match 'This limit is the RequirementsLimit setting'
        }
    }

    Context 'NewItemsListed' {
        BeforeAll {
            function Get-TestItem {
                param([string]$Key)
                [pscustomobject]@{ Key = $Key; Name = $Key; Command = 'C:\Program Files\Tool\t.exe'; Start = ''; Account = '' }
            }
            function Get-TestSnapshot {
                param([object[]]$Services = @())
                $sections = [ordered]@{}
                foreach ($name in 'services', 'tasks', 'startup', 'listeners', 'users', 'admins') { $sections[$name] = @() }
                $sections['services'] = $Services
                [pscustomobject]@{ Schema = 1; Time = (Get-Date).ToUniversalTime().ToString('o'); Sections = $sections; Unreadable = @() }
            }
        }

        It 'lists 5 new services at the setting and the rest become a Gap that names the setting' {
            $after = Get-TestSnapshot -Services @(1..8 | ForEach-Object { Get-TestItem "Svc$_" })
            $before = Get-TestSnapshot
            $run = { InModuleScope HaltLaunch -Parameters @{ B = $before; A = $after } { @(Get-HLSnapshotDiffFinding -Before $B -After $A) } }
            @(& $run | Where-Object Severity -eq 'Gap').Count | Should -Be 0
            Initialize-TestSetting '{ "NewItemsListed": 5 }'
            $f = @(& $run)
            @($f | Where-Object { $_.Title -match '^New service' }).Count | Should -Be 5
            $gap = @($f | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match '3 more new services'
            $gap[0].Advice | Should -Match 'This limit is the NewItemsListed setting'
        }

        It 'does the same for the newly logged services in the System log' {
            Mock -ModuleName HaltLaunch Test-HLEventLogReadable { $true }
            Mock -ModuleName HaltLaunch Test-HLEventLogEmpty { $false }
            Mock -ModuleName HaltLaunch Get-HLEventRecord {
                if ($Id -contains 7045) {
                    1..8 | ForEach-Object {
                        [pscustomobject]@{ Time = (Get-Date); Id = 7045; Level = 4; Data = @{ ServiceName = "Svc$_"; ImagePath = "C:\Program Files\Tool\s$_.exe"; AccountName = 'LocalSystem'; StartType = 'auto start' } }
                    }
                }
            }
            $run = { InModuleScope HaltLaunch { @(Get-HLPostRunSystemFinding -Since (Get-Date).AddHours(-1) -Until (Get-Date).AddHours(1)) } }
            @(& $run | Where-Object Severity -eq 'Gap').Count | Should -Be 0
            Initialize-TestSetting '{ "NewItemsListed": 5 }'
            $f = @(& $run)
            @($f | Where-Object { $_.Title -match 'logged a new service' }).Count | Should -Be 5
            $gap = @($f | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match '3 more new services'
            $gap[0].Advice | Should -Match 'This limit is the NewItemsListed setting'
        }
    }
}
