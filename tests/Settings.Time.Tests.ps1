# Task 4 of the settings plan: the time, count and online-lookup settings are wired in.
# Tests never touch the real settings.json, the real data folder, the network or Docker.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data' }
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }

    function Initialize-TestSetting {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; writes to TestDrive only.')]
        param([string]$Json)
        if ($Json) { [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false)) }
        elseif (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }
    function Get-TestFinding {
        param([string]$Severity = 'Green', [string]$Title = 'ok', [string]$Source = 'test', [string]$Id = '')
        [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = $Source }
    }
    function Get-TestResult {
        param([string]$Verdict = 'Go', [object[]]$Findings = @())
        [pscustomobject]@{ Verdict = $Verdict; Summary = "$($Verdict.ToUpper()): test"; Findings = $Findings; JsonPath = ''; TextPath = 'C:\reports\x.txt' }
    }
}

Describe 'WeeklyReviewDays' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-time' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { Get-TestResult -Findings @(Get-TestFinding) }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { Get-TestResult -Findings @(Get-TestFinding) }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = '' } }
    }

    It 'reviews 7 days by default' {
        Initialize-TestSetting ''
        $null = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLPostRunSecurityFinding -Times 1 -Exactly -Scope It -ParameterFilter { [math]::Abs((($Until - $Since).TotalDays) - 7) -lt 0.01 }
    }
    It 'reviews the number of days in the setting' {
        Initialize-TestSetting '{ "WeeklyReviewDays": 14 }'
        $r = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLPostRunSecurityFinding -Times 1 -Exactly -Scope It -ParameterFilter { [math]::Abs((($Until - $Since).TotalDays) - 14) -lt 0.01 }
        (Get-Content -Raw -LiteralPath $r.TextPath) | Should -Match 'last 14 days'
    }
    It 'lets an explicit -Days win over the setting' {
        Initialize-TestSetting '{ "WeeklyReviewDays": 14 }'
        $null = Invoke-HLWeeklyReview -Days 3 -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLPostRunSecurityFinding -Times 1 -Exactly -Scope It -ParameterFilter { [math]::Abs((($Until - $Since).TotalDays) - 3) -lt 0.01 }
    }
}

Describe 'DashboardDays' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { @() }
        $script:EmptyReports = Join-Path $TestDrive 'no-reports'
        $null = New-Item -ItemType Directory -Path $script:EmptyReports -Force
    }
    It 'is 30 days by default' {
        Initialize-TestSetting ''
        (Get-HLDashboardData -ReportRoot $script:EmptyReports -Now $script:Now).Days | Should -Be 30
    }
    It 'follows the setting in Get-HLDashboardData' {
        Initialize-TestSetting '{ "DashboardDays": 90 }'
        (Get-HLDashboardData -ReportRoot $script:EmptyReports -Now $script:Now).Days | Should -Be 90
    }
    It 'lets an explicit -Days win in Get-HLDashboardData' {
        Initialize-TestSetting '{ "DashboardDays": 90 }'
        (Get-HLDashboardData -Days 7 -ReportRoot $script:EmptyReports -Now $script:Now).Days | Should -Be 7
    }
    Context 'Show-HLDashboard' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Write-Information { }
            Mock -ModuleName HaltLaunch Get-HLDashboardReport { [pscustomobject]@{ Reports = @(); Unreadable = @(); TestRuns = 0 } }
            Mock -ModuleName HaltLaunch Get-HLDashboardData { [pscustomobject]@{ Headline = 'test'; Overall = 'Go'; Red = 0; Gap = 0; Amber = 0; Notes = @(); Open = @(); Acknowledged = @(); Latest = @(); History = @() } }
            Mock -ModuleName HaltLaunch ConvertTo-HLDashboardHtml { '<html></html>' }
        }
        It 'looks back 30 days by default and the setting when it is set' {
            Initialize-TestSetting ''
            $null = Show-HLDashboard -ReportRoot $script:EmptyReports -OutFile (Join-Path $TestDrive 'd1.html') -NoOpen -PassThru
            Should -Invoke -ModuleName HaltLaunch Get-HLDashboardData -Times 1 -Exactly -Scope It -ParameterFilter { $Days -eq 30 }
            Initialize-TestSetting '{ "DashboardDays": 60 }'
            $null = Show-HLDashboard -ReportRoot $script:EmptyReports -OutFile (Join-Path $TestDrive 'd2.html') -NoOpen -PassThru
            Should -Invoke -ModuleName HaltLaunch Get-HLDashboardData -Times 1 -Exactly -Scope It -ParameterFilter { $Days -eq 60 }
        }
        It 'lets an explicit -Days win' {
            Initialize-TestSetting '{ "DashboardDays": 60 }'
            $null = Show-HLDashboard -Days 5 -ReportRoot $script:EmptyReports -OutFile (Join-Path $TestDrive 'd3.html') -NoOpen -PassThru
            Should -Invoke -ModuleName HaltLaunch Get-HLDashboardData -Times 1 -Exactly -Scope It -ParameterFilter { $Days -eq 5 }
        }
    }
}

Describe 'OverdueDays' {
    Context 'the weekly admin task (Automation)' {
        BeforeAll {
            $script:AuditFile = Join-Path $TestDrive 'admin-audit.json'
            Set-Content -LiteralPath $script:AuditFile -Value '{}'
            $script:LocalNow = Get-Date '2026-12-12T12:00:00'
            Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { $script:AuditFile }
            function Get-Freshness {
                param([double]$AgeDays)
                (Get-Item -LiteralPath $script:AuditFile).LastWriteTime = $script:LocalNow.AddDays(-$AgeDays)
                @(InModuleScope HaltLaunch -Parameters @{ N = $script:LocalNow } { Get-HLAdminTaskFreshnessFinding -Now $N })[0]
            }
        }
        It 'is green at 8 days and amber just past it, by default' {
            Initialize-TestSetting ''
            (Get-Freshness 8).Severity | Should -Be 'Green'
            (Get-Freshness 8.5).Severity | Should -Be 'Amber'
        }
        It 'moves with the setting' {
            Initialize-TestSetting '{ "OverdueDays": 3 }'
            (Get-Freshness 3).Severity | Should -Be 'Green'
            (Get-Freshness 3.5).Severity | Should -Be 'Amber'
            Initialize-TestSetting '{ "OverdueDays": 20 }'
            (Get-Freshness 15).Severity | Should -Be 'Green'
        }
    }

    Context 'the dashboard notes' {
        BeforeAll {
            function Get-StaleNote {
                param([double]$AgeDays, [hashtable]$Extra = @{})
                $reports = @([pscustomobject]@{ Command = 'lockdown-audit'; Target = ''; Time = $script:Now.AddDays(-$AgeDays); Verdict = 'Go'; Findings = @() })
                @((InModuleScope HaltLaunch -Parameters @{ R = $reports; N = $script:Now; X = $Extra } {
                            (Get-HLDashboardModel -Reports $R -Now $N -Days 30 @X).Notes
                        }) | Where-Object { $_ -like 'lockdown-audit last ran*' })
            }
        }
        It 'notes a check after 8 days by default and not at 8' {
            Initialize-TestSetting ''
            @(Get-StaleNote 8).Count | Should -Be 0
            @(Get-StaleNote 9).Count | Should -Be 1
        }
        It 'moves with the setting' {
            Initialize-TestSetting '{ "OverdueDays": 3 }'
            @(Get-StaleNote 4).Count | Should -Be 1
            Initialize-TestSetting '{ "OverdueDays": 20 }'
            @(Get-StaleNote 9).Count | Should -Be 0
        }
        It 'lets an explicit -StaleDays win' {
            Initialize-TestSetting '{ "OverdueDays": 20 }'
            @(Get-StaleNote 9 @{ StaleDays = 5 }).Count | Should -Be 1
        }
        It 'reaches the model through Get-HLDashboardData' {
            Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { @() }
            Mock -ModuleName HaltLaunch Get-HLDashboardReport {
                [pscustomobject]@{ Reports = @([pscustomobject]@{ Command = 'lockdown-audit'; Target = ''; Time = $script:Now.AddDays(-12); Verdict = 'Go'; Findings = @() }); Unreadable = @(); TestRuns = 0 }
            }
            Initialize-TestSetting ''
            @((Get-HLDashboardData -ReportRoot $TestDrive -Now $script:Now).Notes | Where-Object { $_ -like 'lockdown-audit last ran*' }).Count | Should -Be 1
            Initialize-TestSetting '{ "OverdueDays": 30 }'
            @((Get-HLDashboardData -ReportRoot $TestDrive -Now $script:Now).Notes | Where-Object { $_ -like 'lockdown-audit last ran*' }).Count | Should -Be 0
        }
    }

    Context 'the exported scheduled-task list (scan-system)' {
        BeforeAll {
            function Get-ListFinding {
                param([double]$AgeDays, [hashtable]$Extra = @{})
                $script:ListAge = $AgeDays
                @((InModuleScope HaltLaunch -Parameters @{ N = $script:Now; X = $Extra } { Get-HLSystemScanTaskList -Live @() -Now $N @X }).Findings)[0]
            }
            Mock -ModuleName HaltLaunch Get-HLAdminTaskListPath { Join-Path $TestDrive 'tasks.json' }
            Mock -ModuleName HaltLaunch Get-HLAdminTaskList {
                [pscustomobject]@{ Collected = $script:Now.AddDays(-$script:ListAge); Complete = $true; Problems = @(); Tasks = @() }
            }
        }
        It 'calls a list stale after 8 days by default' {
            Initialize-TestSetting ''
            (Get-ListFinding 8).Id | Should -BeNullOrEmpty
            (Get-ListFinding 9).Id | Should -Be 'admin-task-list-stale'
        }
        It 'moves with the setting' {
            Initialize-TestSetting '{ "OverdueDays": 3 }'
            (Get-ListFinding 4).Id | Should -Be 'admin-task-list-stale'
            Initialize-TestSetting '{ "OverdueDays": 20 }'
            (Get-ListFinding 15).Id | Should -BeNullOrEmpty
        }
        It 'lets an explicit -StaleDays win' {
            Initialize-TestSetting '{ "OverdueDays": 20 }'
            (Get-ListFinding 15 @{ StaleDays = 5 }).Id | Should -Be 'admin-task-list-stale'
        }
    }
}

Describe 'PackageCooldownHours' {
    Context 'Get-HLPackageAge' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
                '{"name":"x","time":{"1.0.0":"2026-12-12T11:00:00.000Z","1.0.1":"2026-12-10T12:06:00.000Z","1.0.2":"2026-12-10T12:00:00.000Z","1.0.3":"2026-12-05T11:00:00.000Z"}}' | ConvertFrom-Json
            }
        }
        It 'uses 48 hours by default: 47.9 is too new, 48 is not' {
            Initialize-TestSetting ''
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.1 -Now $script:Now).AgeHours | Should -Be 47.9
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.1 -Now $script:Now).IsTooNew | Should -BeTrue
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.2 -Now $script:Now).IsTooNew | Should -BeFalse
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.2 -Now $script:Now).ThresholdHours | Should -Be 48
        }
        It 'uses the setting: 168 hours makes a 2-day-old version too new' {
            Initialize-TestSetting '{ "PackageCooldownHours": 168 }'
            $r = Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.2 -Now $script:Now
            $r.IsTooNew | Should -BeTrue
            $r.ThresholdHours | Should -Be 168
            $r.Note | Should -Match '168 hours'
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.3 -Now $script:Now).IsTooNew | Should -BeFalse
        }
        It 'is never too new at 0 hours' {
            Initialize-TestSetting '{ "PackageCooldownHours": 0 }'
            $r = Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.0 -Now $script:Now
            $r.AgeHours | Should -Be 1
            $r.IsTooNew | Should -BeFalse
        }
        It 'lets an explicit -ThresholdHours win' {
            Initialize-TestSetting '{ "PackageCooldownHours": 168 }'
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.2 -Now $script:Now -ThresholdHours 48).IsTooNew | Should -BeFalse
            Initialize-TestSetting '{ "PackageCooldownHours": 0 }'
            (Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.0 -Now $script:Now -ThresholdHours 48).IsTooNew | Should -BeTrue
        }
    }

    Context 'check-pip age line' {
        BeforeAll {
            function Get-PipAge {
                param([double]$Hours)
                $package = [pscustomobject]@{ Name = 'demo'; FirstUploadUtc = $null; ReleaseCount = 3; Summary = ''
                    Versions = @{ '1.0.0' = [pscustomobject]@{ Yanked = $false; YankedReason = ''; UploadedUtc = $script:Now.AddHours(-$Hours); HasWheel = $true } }
                }
                @(InModuleScope HaltLaunch -Parameters @{ P = $package; N = $script:Now } { Get-HLPipAgeFinding -Package $P -Version '1.0.0' -Now $N })
            }
        }
        It 'is amber under 48 hours and green past it, with the same words as before' {
            Initialize-TestSetting ''
            $a = Get-PipAge 47.9
            $a[0].Severity | Should -Be 'Amber'
            $a[0].Title | Should -Be 'demo 1.0.0 was published only 47.9 hours ago'
            $a[0].Advice | Should -Be 'Wait until it is 48 hours old, or choose the previous version.'
            $g = Get-PipAge 48
            $g[0].Severity | Should -Be 'Green'
            $g[0].Title | Should -Match 'old \(past the 48-hour cooldown\)$'
        }
        It 'prints the effective number at 168 hours' {
            Initialize-TestSetting '{ "PackageCooldownHours": 168 }'
            $a = Get-PipAge 100
            $a[0].Severity | Should -Be 'Amber'
            $a[0].Advice | Should -Match '168 hours old'
            (Get-PipAge 170)[0].Title | Should -Match 'past the 168-hour cooldown'
        }
        It 'says the check is off at 0, and never claims a cooldown was passed' {
            Initialize-TestSetting '{ "PackageCooldownHours": 0 }'
            $f = Get-PipAge 1
            $f[0].Severity | Should -Be 'Info'
            $f[0].Title | Should -Match 'the too-new check is turned off \(PackageCooldownHours=0\)'
            $f[0].Title | Should -Not -Match 'past the'
        }
    }

    Context 'check-repo npm age line' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLSecret { $null }
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
                $json = @{ name = 'good-project'; version = '2.0.0' } | ConvertTo-Json
                switch -Regex ($Uri) {
                    '/contents/package\.json$' { return ([pscustomobject]@{ encoding = 'base64'; content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)) }) }
                    'registry\.npmjs\.org' {
                        return ([pscustomobject]@{ name = 'good-project'; 'dist-tags' = [pscustomobject]@{ latest = '2.0.0' }
                                time = [pscustomobject]@{ '2.0.0' = $script:Now.AddHours(-$script:PublishedHoursAgo).ToString('o') }
                                repository = [pscustomobject]@{ type = 'git'; url = 'git+https://github.com/good/project.git' }
                                maintainers = @([pscustomobject]@{ name = 'ann' }) })
                    }
                }
                throw "Unexpected URL in test: $Uri"
            }
            function Get-NpmAge {
                param([double]$Hours)
                $script:PublishedHoursAgo = $Hours
                @(@(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Get-HLRepoNpmFinding -Owner good -Repo project -Now $N }) |
                        Where-Object { $_.Title -match 'published only|old \(past|turned off' })
            }
        }
        It 'is unchanged at the default' {
            Initialize-TestSetting ''
            $a = Get-NpmAge 47.9
            $a[0].Severity | Should -Be 'Amber'
            $a[0].Advice | Should -Be 'Wait until it is 48 hours old, or install the previous version.'
            (Get-NpmAge 48)[0].Title | Should -Match 'past the 48-hour cooldown'
        }
        It 'prints the effective number at 168 hours' {
            Initialize-TestSetting '{ "PackageCooldownHours": 168 }'
            $a = Get-NpmAge 100
            $a[0].Severity | Should -Be 'Amber'
            $a[0].Advice | Should -Match '168 hours old'
        }
        It 'says the check is off at 0' {
            Initialize-TestSetting '{ "PackageCooldownHours": 0 }'
            $f = Get-NpmAge 1
            $f[0].Severity | Should -Be 'Info'
            $f[0].Title | Should -Match 'the too-new check is turned off \(PackageCooldownHours=0\)'
        }
    }

    Context 'message text' {
        It 'audit-mcp names the effective number' {
            Mock -ModuleName HaltLaunch Get-HLPackageAge { [pscustomobject]@{ PublishedUtc = [datetime]'2026-12-12'; IsTooNew = $true; Note = '' } }
            $server = [pscustomobject]@{ File = 'C:\cfg\.claude.json'; Scope = 'user'; Name = 'files'; Transport = 'stdio'; Command = 'npx'
                Arguments = @(); Url = ''; Runner = 'npx'; Package = '@modelcontextprotocol/server-filesystem@9.9.9'; Pinned = $true
            }
            Initialize-TestSetting ''
            $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server; N = $script:Now } { Get-HLMcpServerFinding -Servers @($S) -Now $N })
            $f[0].Title | Should -Match 'which is under 48 hours old$'
            $f[0].Advice | Should -Be 'Pin the previous version until this one is two days old.'
            Initialize-TestSetting '{ "PackageCooldownHours": 168 }'
            $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server; N = $script:Now } { Get-HLMcpServerFinding -Servers @($S) -Now $N })
            $f[0].Title | Should -Match 'which is under 168 hours old$'
            $f[0].Advice | Should -Match '168 hours old'
        }
        It 'the image build names the effective number' {
            Mock -ModuleName HaltLaunch Write-Information { }
            Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' } }
            Mock -ModuleName HaltLaunch Get-HLPackageAge { [pscustomobject]@{ IsTooNew = $true; AgeHours = 100; Note = '' } }
            Initialize-TestSetting '{ "PackageCooldownHours": 168 }'
            $f = @(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Invoke-HLIsolationImageBuild -Now $N })
            $f[0].Title | Should -Match 'published less than 168 hours ago'
            $f[0].Advice | Should -Match 'at least 168 hours old'
            Initialize-TestSetting ''
            $f = @(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Invoke-HLIsolationImageBuild -Now $N })
            $f[0].Title | Should -Match 'published less than 48 hours ago'
        }
    }

    It 'the setup script asks for the 48-hour cooldown whatever the setting is' {
        (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\setup\Install-Prerequisites.ps1')) |
            Should -Match 'Get-HLPackageAge -Ecosystem \$Ecosystem -Name \$Name -Version \$Version -ThresholdHours 48'
    }

    It 'VirusTotal first-seen still warns under 48 hours when the cooldown is 0' {
        Initialize-TestSetting '{ "PackageCooldownHours": 0 }'
        Mock -ModuleName HaltLaunch Get-HLSecret { $k = New-Object securestring; foreach ($c in 'not-a-real-key'.ToCharArray()) { $k.AppendChar($c) }; $k }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
            $first = ([datetimeoffset]$script:Now.AddHours(-47)).ToUnixTimeSeconds()
            [pscustomobject]@{ data = [pscustomobject]@{ attributes = [pscustomobject]@{
                        first_submission_date = $first; last_analysis_date = $first
                        last_analysis_stats   = [pscustomobject]@{ malicious = 0; suspicious = 0; undetected = 60; harmless = 10 }
                    }
                }
            }
        }
        $f = @(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Get-HLVirusTotalFinding -Sha256 ('ab' * 32) -Now $N })
        $f[0].Id | Should -Be 'virustotal-new'
        $f[0].Severity | Should -Be 'Amber'
    }
}

Describe 'IsolatedRunMinutes and IsolatedRunMemoryGB' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-iso' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun { @() }
        $script:Code = Join-Path $TestDrive 'code-iso'
        $null = New-Item -ItemType Directory -Path $script:Code -Force
    }
    It 'uses 30 minutes and 4 GB by default' {
        Initialize-TestSetting ''
        $null = Invoke-HLIsolatedRun -Path $script:Code -Command 'npm test' -PassThru
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun -Times 1 -Exactly -Scope It -ParameterFilter { $TimeoutMinutes -eq 30 -and $MemoryGB -eq 4 }
    }
    It 'uses the settings' {
        Initialize-TestSetting '{ "IsolatedRunMinutes": 90, "IsolatedRunMemoryGB": 8 }'
        $null = Invoke-HLIsolatedRun -Path $script:Code -Command 'npm test' -PassThru
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun -Times 1 -Exactly -Scope It -ParameterFilter { $TimeoutMinutes -eq 90 -and $MemoryGB -eq 8 }
    }
    It 'lets explicit parameters win' {
        Initialize-TestSetting '{ "IsolatedRunMinutes": 90, "IsolatedRunMemoryGB": 8 }'
        $null = Invoke-HLIsolatedRun -Path $script:Code -Command 'npm test' -TimeoutMinutes 10 -MemoryGB 2 -PassThru
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun -Times 1 -Exactly -Scope It -ParameterFilter { $TimeoutMinutes -eq 10 -and $MemoryGB -eq 2 }
    }
}

Describe 'VirusTotalPerScan and VirusTotalPerDay' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-vt' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanModelFinding { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanHuggingFaceFinding { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanRepoFinding { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanProgramFinding { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanAutostartFinding { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanPackageFinding { }
        Mock -ModuleName HaltLaunch Get-HLSystemScanDockerFinding { }
        Mock -ModuleName HaltLaunch Get-HLExtensionAudit { [pscustomobject]@{ Verdict = 'Go'; Findings = @() } }
        Mock -ModuleName HaltLaunch Get-HLMcpAudit { [pscustomobject]@{ Verdict = 'Go'; Findings = @() } }
    }
    It 'scan-system -Full passes 20 a scan and 200 a day by default' {
        Initialize-TestSetting ''
        $null = Invoke-HLSystemScan -Full -SkipOnline -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanProgramFinding -Times 1 -Exactly -Scope It -ParameterFilter { $MaxVirusTotalLookups -eq 20 -and $DailyVirusTotalLimit -eq 200 }
    }
    It 'scan-system -Full passes the settings' {
        Initialize-TestSetting '{ "VirusTotalPerScan": 5, "VirusTotalPerDay": 50 }'
        $null = Invoke-HLSystemScan -Full -SkipOnline -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanProgramFinding -Times 1 -Exactly -Scope It -ParameterFilter { $MaxVirusTotalLookups -eq 5 -and $DailyVirusTotalLimit -eq 50 }
    }
    It 'falls back to both defaults when the per-scan number is above the per-day number' {
        Initialize-TestSetting '{ "VirusTotalPerScan": 100, "VirusTotalPerDay": 50 }'
        $null = Invoke-HLSystemScan -Full -SkipOnline -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanProgramFinding -Times 1 -Exactly -Scope It -ParameterFilter { $MaxVirusTotalLookups -eq 20 -and $DailyVirusTotalLimit -eq 200 }
    }
    It 'lets an explicit -MaxVirusTotalLookups win' {
        Initialize-TestSetting '{ "VirusTotalPerScan": 5, "VirusTotalPerDay": 50 }'
        $null = Invoke-HLSystemScan -Full -SkipOnline -MaxVirusTotalLookups 2 -PassThru
        Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanProgramFinding -Times 1 -Exactly -Scope It -ParameterFilter { $MaxVirusTotalLookups -eq 2 -and $DailyVirusTotalLimit -eq 50 }
    }

}

Describe 'VirusTotal limits in the program lookups' {
    Context 'the program lookups themselves' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        BeforeAll {
            Mock -ModuleName HaltLaunch Write-Information { }
            $script:Root = Join-Path $TestDrive 'programs-vt'
            $null = New-Item -ItemType Directory -Path $script:Root -Force
            foreach ($name in 'a.exe', 'b.exe', 'c.exe') { Set-Content -LiteralPath (Join-Path $script:Root $name) -Value "content of $name" }
            Mock -ModuleName HaltLaunch Get-HLProgramScanRoot { $script:Root }
            Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { [pscustomobject]@{ Status = 'NotSigned'; StatusMessage = ''; Subject = ''; Issuer = ''; Timestamped = $false } }
            Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding { $script:Lookups++; Get-TestFinding -Id 'virustotal-clean' -Title 'clean' -Source 'VirusTotal' }
            function Get-ProgramFinding {
                param([hashtable]$Extra = @{}, [int]$UsedToday = 0)
                $script:Lookups = 0
                $state = @{ findings = @{}; signatures = @{}; virustotal = @{}; lastRun = '' }
                if ($UsedToday -gt 0) { $state['virustotalDay'] = @{ day = $script:Now.ToString('yyyy-MM-dd'); count = $UsedToday } }
                $p = @{ State = $state; Now = $script:Now }
                foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
                , @(InModuleScope HaltLaunch -Parameters @{ P = $p } { Get-HLSystemScanProgramFinding @P })
            }
        }
        BeforeEach { $script:DataFolder = Join-Path $TestDrive ('data-vt-' + [guid]::NewGuid().ToString('N')) }

        It 'at 0 per scan asks nothing, and still says the programs were not looked up' {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataFolder }
            Initialize-TestSetting '{ "VirusTotalPerScan": 0 }'
            $f = Get-ProgramFinding @{ MaxVirusTotalLookups = 0 }
            $script:Lookups | Should -Be 0
            $waiting = @($f | Where-Object { $_.Title -like '*still waiting for a VirusTotal lookup' })
            $waiting.Count | Should -Be 1
            $waiting[0].Severity | Should -Be 'Gap'
        }
        It 'names the setting when the per-scan limit is not the default' {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataFolder }
            Initialize-TestSetting '{ "VirusTotalPerScan": 1 }'
            $f = Get-ProgramFinding @{ MaxVirusTotalLookups = 1 }
            $script:Lookups | Should -Be 1
            @($f | Where-Object { $_.Title -like '*still waiting*' })[0].Advice | Should -Match 'This limit is the VirusTotalPerScan setting\.'
        }
        It 'does not name a setting at the default' {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataFolder }
            Initialize-TestSetting ''
            $f = Get-ProgramFinding @{ MaxVirusTotalLookups = 1 }
            @($f | Where-Object { $_.Title -like '*still waiting*' })[0].Advice | Should -Not -Match 'setting'
        }
        It 'names the setting when the per-day limit is not the default' {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataFolder }
            Initialize-TestSetting '{ "VirusTotalPerScan": 1, "VirusTotalPerDay": 1 }'
            $f = Get-ProgramFinding @{ MaxVirusTotalLookups = 1; DailyVirusTotalLimit = 1 } -UsedToday 1
            $script:Lookups | Should -Be 0
            @($f | Where-Object { $_.Title -like '*still waiting*' })[0].Advice | Should -Match 'This limit is the VirusTotalPerDay setting\.'
        }
    }
}
