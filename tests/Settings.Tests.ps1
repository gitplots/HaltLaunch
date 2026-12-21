BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    # Nothing accepted unless a test says so.
    Mock -ModuleName HaltLaunch Get-HLAcceptedFinding { }

    function Write-TestSettingFile([string]$Json) {
        [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false))
    }
    function Get-TestState {
        InModuleScope HaltLaunch { $script:SettingsCache = $null; Get-HLSettingState }
    }
}

Describe 'Settings' {
    BeforeEach {
        if (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    Describe 'Settings definitions' {
        It 'lists every setting of the design with a complete definition' {
            InModuleScope HaltLaunch {
                $defs = @(Get-HLSettingDefinition)
                $names = @('AntivirusName', 'AntivirusScan', 'ReportFolder', 'WatchFolder', 'CodeFolder', 'MailServer', 'MailPort', 'OllamaCheck', 'OllamaPort',
                    'AgentFileLimit', 'RepoFileLimit', 'MaxFileSizeMB', 'ReadmeLimit', 'LockfileLimit', 'RequirementsLimit', 'NewItemsListed',
                    'WeeklyReviewDays', 'DashboardDays', 'PackageCooldownHours', 'OverdueDays', 'IsolatedRunMinutes', 'IsolatedRunMemoryGB', 'ProgramAbilitiesSeconds', 'ImageScanDatabaseMaxAgeDays',
                    'AlertEmailLevel', 'DesktopNotices', 'VirusTotalPerScan', 'VirusTotalPerDay', 'OverrideDays', 'SandboxDays', 'UpdateCheck')
                $defs.Count | Should -Be $names.Count
                foreach ($n in $names) { ($defs.Name -contains $n) | Should -BeTrue -Because $n }
                foreach ($d in $defs) {
                    $d.Group | Should -Not -BeNullOrEmpty
                    $d.Description | Should -Not -BeNullOrEmpty
                    @('int', 'choice', 'bool', 'folder', 'host') | Should -Contain $d.Type
                }
            }
        }

        It 'has the design defaults, ranges and weaker directions' {
            InModuleScope HaltLaunch {
                $d = Get-HLSettingDefinition -Name RepoFileLimit
                $d.Default | Should -Be 50000
                $d.Min | Should -Be 1000
                $d.Max | Should -Be 500000
                $d.Weaker | Should -Be 'lower'
                (Get-HLSettingDefinition -Name OverdueDays).Weaker | Should -Be 'higher'
                (Get-HLSettingDefinition -Name OllamaCheck).Weaker | Should -Be 'off'
                (Get-HLSettingDefinition -Name AlertEmailLevel).Weaker | Should -Be 'Stop'
                (Get-HLSettingDefinition -Name DashboardDays).Weaker | Should -Be 'none'
            }
        }

        It 'expands folder defaults under the user profile' {
            InModuleScope HaltLaunch {
                (Get-HLSettingDefinition -Name ReportFolder).Default | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews')
                (Get-HLSettingDefinition -Name WatchFolder).Default | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads')
                (Get-HLSettingDefinition -Name CodeFolder).Default | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Projects')
            }
        }

        It 'returns nothing for an unknown name' {
            InModuleScope HaltLaunch { @(Get-HLSettingDefinition -Name NoSuchThing).Count | Should -Be 0 }
        }
    }

    Describe 'Get-HLSettingState' {
        It 'gives all defaults and no problems when there is no file' {
            $s = Get-TestState
            $s.Problems.Count | Should -Be 0
            @($s.Changed).Count | Should -Be 0
            $s.Values['RepoFileLimit'] | Should -Be 50000
            $s.Values['AlertEmailLevel'] | Should -Be 'AsBuilt'
            $s.Values['OllamaCheck'] | Should -BeTrue
        }

        It 'uses a good value and lists it as changed' {
            Write-TestSettingFile '{ "RepoFileLimit": 60000 }'
            $s = Get-TestState
            $s.Problems.Count | Should -Be 0
            $s.Values['RepoFileLimit'] | Should -Be 60000
            $c = @($s.Changed)
            $c.Count | Should -Be 1
            $c[0].Name | Should -Be 'RepoFileLimit'
            $c[0].Value | Should -Be 60000
            $c[0].Default | Should -Be 50000
            $c[0].Weaker | Should -BeFalse
        }

        It 'does not call a value equal to the default changed' {
            Write-TestSettingFile '{ "RepoFileLimit": 50000, "OllamaCheck": true, "AlertEmailLevel": "AsBuilt" }'
            $s = Get-TestState
            @($s.Changed).Count | Should -Be 0
            $s.Problems.Count | Should -Be 0
        }

        It 'accepts the lowest and highest allowed number and rejects one outside' {
            foreach ($case in @(
                    @{ V = 1000; Ok = $true }, @{ V = 500000; Ok = $true }, @{ V = 999; Ok = $false }, @{ V = 500001; Ok = $false })) {
                InModuleScope HaltLaunch { $script:SettingsCache = $null }
                Write-TestSettingFile ('{ "RepoFileLimit": ' + $case.V + ' }')
                $s = Get-TestState
                if ($case.Ok) {
                    $s.Values['RepoFileLimit'] | Should -Be $case.V
                    $s.Problems.Count | Should -Be 0
                }
                else {
                    $s.Values['RepoFileLimit'] | Should -Be 50000
                    $s.Problems.Count | Should -Be 1
                    $s.Problems[0] | Should -Match 'RepoFileLimit'
                    $s.Problems[0] | Should -Match '1000'
                    $s.Problems[0] | Should -Match '500000'
                    $s.Problems[0] | Should -Match ([string]$case.V)
                }
            }
        }

        It 'handles zero as a valid minimum where the range starts at 0' {
            Write-TestSettingFile '{ "PackageCooldownHours": 0, "VirusTotalPerScan": 0 }'
            $s = Get-TestState
            $s.Values['PackageCooldownHours'] | Should -Be 0
            $s.Values['VirusTotalPerScan'] | Should -Be 0
            $s.Problems.Count | Should -Be 0
        }

        It 'treats a number given as a string as a wrong type' {
            Write-TestSettingFile '{ "RepoFileLimit": "60000" }'
            $s = Get-TestState
            $s.Values['RepoFileLimit'] | Should -Be 50000
            $s.Problems.Count | Should -Be 1
            $s.Problems[0] | Should -Match 'RepoFileLimit'
        }

        It 'rejects a fractional number, a boolean and null for an int setting' {
            foreach ($raw in @('60000.5', 'true', 'null')) {
                InModuleScope HaltLaunch { $script:SettingsCache = $null }
                Write-TestSettingFile ('{ "RepoFileLimit": ' + $raw + ' }')
                $s = Get-TestState
                $s.Values['RepoFileLimit'] | Should -Be 50000 -Because $raw
                $s.Problems.Count | Should -Be 1 -Because $raw
            }
        }

        It 'accepts a choice case-insensitively and rejects one that is not listed' {
            Write-TestSettingFile '{ "AlertEmailLevel": "stop", "AntivirusName": "windows defender" }'
            $s = Get-TestState
            $s.Values['AlertEmailLevel'] | Should -BeExactly 'Stop'
            $s.Values['AntivirusName'] | Should -BeExactly 'Windows Defender'
            $s.Problems.Count | Should -Be 0

            InModuleScope HaltLaunch { $script:SettingsCache = $null }
            Write-TestSettingFile '{ "AlertEmailLevel": "Everything" }'
            $s = Get-TestState
            $s.Values['AlertEmailLevel'] | Should -Be 'AsBuilt'
            $s.Problems.Count | Should -Be 1
            $s.Problems[0] | Should -Match 'Caution'
        }

        It 'accepts a boolean and rejects a string for a bool setting' {
            Write-TestSettingFile '{ "DesktopNotices": false }'
            $s = Get-TestState
            $s.Values['DesktopNotices'] | Should -BeFalse
            $s.Problems.Count | Should -Be 0

            InModuleScope HaltLaunch { $script:SettingsCache = $null }
            Write-TestSettingFile '{ "DesktopNotices": "off" }'
            $s = Get-TestState
            $s.Values['DesktopNotices'] | Should -BeTrue
            $s.Problems.Count | Should -Be 1
        }

        It 'accepts a host name and rejects one with a scheme or spaces' {
            Write-TestSettingFile '{ "MailServer": "smtp.example.org" }'
            (Get-TestState).Values['MailServer'] | Should -Be 'smtp.example.org'

            foreach ($bad in @('smtp://example.org', 'bad host', '', '-x.example')) {
                InModuleScope HaltLaunch { $script:SettingsCache = $null }
                Write-TestSettingFile ('{ "MailServer": "' + $bad + '" }')
                $s = Get-TestState
                $s.Values['MailServer'] | Should -Be 'smtp.gmail.com' -Because "'$bad'"
                $s.Problems.Count | Should -Be 1 -Because "'$bad'"
            }
        }

        It 'accepts an existing local folder' {
            $folder = Join-Path $TestDrive 'reports'
            New-Item -ItemType Directory -Path $folder | Out-Null
            Write-TestSettingFile (@{ ReportFolder = $folder } | ConvertTo-Json)
            $s = Get-TestState
            $s.Values['ReportFolder'] | Should -Be $folder
            $s.Problems.Count | Should -Be 0
        }

        It 'rejects a folder that does not exist' {
            $folder = Join-Path $TestDrive 'nowhere'
            Write-TestSettingFile (@{ WatchFolder = $folder } | ConvertTo-Json)
            $s = Get-TestState
            $s.Values['WatchFolder'] | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads')
            $s.Problems.Count | Should -Be 1
            $s.Problems[0] | Should -Match 'WatchFolder'
        }

        It 'rejects a network path, a relative path and a file' {
            $file = Join-Path $TestDrive 'afile.txt'
            Set-Content -LiteralPath $file -Value 'x'
            foreach ($bad in @('\\server\share\reports', 'reports', $file)) {
                InModuleScope HaltLaunch { $script:SettingsCache = $null }
                Write-TestSettingFile (@{ CodeFolder = $bad } | ConvertTo-Json)
                $s = Get-TestState
                $s.Values['CodeFolder'] | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Projects') -Because $bad
                $s.Problems.Count | Should -Be 1 -Because $bad
            }
        }

        It 'rejects a folder on a drive that is not a local fixed drive' {
            $folder = Join-Path $TestDrive 'mapped'
            New-Item -ItemType Directory -Path $folder | Out-Null
            Mock -ModuleName HaltLaunch Get-HLDriveType { 'Network' }
            Write-TestSettingFile (@{ ReportFolder = $folder } | ConvertTo-Json)
            $s = Get-TestState
            $s.Values['ReportFolder'] | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews')
            $s.Problems.Count | Should -Be 1
        }

        It 'ignores an unknown name and says so' {
            Write-TestSettingFile '{ "RepoFileLimit": 60000, "MakeItFaster": 1 }'
            $s = Get-TestState
            $s.Values['RepoFileLimit'] | Should -Be 60000
            $s.Values.ContainsKey('MakeItFaster') | Should -BeFalse
            $s.Problems.Count | Should -Be 1
            $s.Problems[0] | Should -Match 'MakeItFaster'
        }

        It 'uses all defaults and one problem for invalid JSON' {
            Write-TestSettingFile '{ "RepoFileLimit": 60000, '
            $s = Get-TestState
            $s.Values['RepoFileLimit'] | Should -Be 50000
            @($s.Changed).Count | Should -Be 0
            $s.Problems.Count | Should -Be 1
        }

        It 'uses all defaults and one problem when the top level is not an object' {
            Write-TestSettingFile '[1, 2, 3]'
            $s = Get-TestState
            $s.Values['RepoFileLimit'] | Should -Be 50000
            $s.Problems.Count | Should -Be 1
        }

        It 'handles an empty file without throwing' {
            Write-TestSettingFile ''
            $s = Get-TestState
            $s.Values['RepoFileLimit'] | Should -Be 50000
            @($s.Changed).Count | Should -Be 0
            $s.Problems.Count | Should -Be 1
        }

        It 'reads a file that starts with a UTF-8 BOM' {
            $bytes = [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('{ "RepoFileLimit": 60000 }')
            [IO.File]::WriteAllBytes($script:SettingsFile, $bytes)
            $s = Get-TestState
            $s.Problems.Count | Should -Be 0
            $s.Values['RepoFileLimit'] | Should -Be 60000
        }

        It 'falls back to both defaults when VirusTotalPerScan is higher than VirusTotalPerDay' {
            Write-TestSettingFile '{ "VirusTotalPerScan": 100, "VirusTotalPerDay": 50 }'
            $s = Get-TestState
            $s.Values['VirusTotalPerScan'] | Should -Be 20
            $s.Values['VirusTotalPerDay'] | Should -Be 200
            @($s.Changed).Count | Should -Be 0
            $s.Problems.Count | Should -Be 1
            $s.Problems[0] | Should -Match 'VirusTotalPerScan'
        }

        It 'allows VirusTotalPerScan equal to VirusTotalPerDay' {
            Write-TestSettingFile '{ "VirusTotalPerScan": 50, "VirusTotalPerDay": 50 }'
            $s = Get-TestState
            $s.Values['VirusTotalPerScan'] | Should -Be 50
            $s.Values['VirusTotalPerDay'] | Should -Be 50
            $s.Problems.Count | Should -Be 0
        }

        It 'marks changes in the weaker direction' {
            Write-TestSettingFile '{ "RepoFileLimit": 2000, "OverdueDays": 20, "OllamaCheck": false, "AlertEmailLevel": "Stop", "DashboardDays": 10, "MaxFileSizeMB": 5 }'
            $s = Get-TestState
            $by = @{}
            foreach ($c in @($s.Changed)) { $by[$c.Name] = $c }
            $by['RepoFileLimit'].Weaker | Should -BeTrue
            $by['OverdueDays'].Weaker | Should -BeTrue
            $by['OllamaCheck'].Weaker | Should -BeTrue
            $by['AlertEmailLevel'].Weaker | Should -BeTrue
            $by['DashboardDays'].Weaker | Should -BeFalse
            $by['MaxFileSizeMB'].Weaker | Should -BeFalse
        }

        It 'does not call the AntivirusName value None weaker' {
            Write-TestSettingFile '{ "AntivirusName": "None" }'
            $s = Get-TestState
            @($s.Changed)[0].Weaker | Should -BeFalse
        }

        It 'shows hostile text in a bad value as markers, cut to 60 characters' {
            $esc = [string][char]0x1B
            $rlo = [string][char]0x202E
            $text = 'bad' + $esc + '[31m' + $rlo + ('x' * 200)
            Write-TestSettingFile (@{ AlertEmailLevel = $text } | ConvertTo-Json)
            $s = Get-TestState
            $s.Problems.Count | Should -Be 1
            $s.Problems[0] | Should -Match '<U\+001B>'
            $s.Problems[0] | Should -Match '<U\+202E>'
            $s.Problems[0].Contains($esc) | Should -BeFalse
            $s.Problems[0].Contains($rlo) | Should -BeFalse
            $s.Problems[0] | Should -Not -Match ('x{100}')
        }

        It 'reads the file once and again when it changes' {
            Write-TestSettingFile '{ "RepoFileLimit": 60000 }'
            InModuleScope HaltLaunch {
                $script:SettingsCache = $null
                $a = Get-HLSettingState
                $b = Get-HLSettingState
                [object]::ReferenceEquals($a, $b) | Should -BeTrue
            }
            Write-TestSettingFile '{ "RepoFileLimit": 7000000000000 }'
            (InModuleScope HaltLaunch { Get-HLSettingState }).Values['RepoFileLimit'] | Should -Be 50000
        }
    }

    Describe 'Get-HLSetting' {
        It 'returns the effective value' {
            Write-TestSettingFile '{ "ReadmeLimit": 100 }'
            InModuleScope HaltLaunch {
                $script:SettingsCache = $null
                Get-HLSetting -Name ReadmeLimit | Should -Be 100
                Get-HLSetting -Name LockfileLimit | Should -Be 5
            }
        }

        It 'throws on a name that is not in the defaults file' {
            InModuleScope HaltLaunch { { Get-HLSetting -Name NoSuchThing } | Should -Throw }
        }
    }

    Describe 'Get-HLSettingFinding' {
        It 'gives nothing when nothing changed and nothing is wrong' {
            InModuleScope HaltLaunch { @(Get-HLSettingFinding).Count | Should -Be 0 }
        }

        It 'gives one Info line when settings changed but none is weaker' {
            Write-TestSettingFile '{ "RepoFileLimit": 60000, "DashboardDays": 10 }'
            InModuleScope HaltLaunch {
                $f = @(Get-HLSettingFinding)
                $f.Count | Should -Be 1
                $f[0].Severity | Should -Be 'Info'
                $f[0].Source | Should -Be 'Settings'
                $f[0].Title | Should -Match '^Settings changed from the defaults: '
                $f[0].Title | Should -Match 'RepoFileLimit=60000'
                $f[0].Title | Should -Match 'DashboardDays=10'
            }
        }

        It 'gives an Amber with an id and a fingerprint when a setting is weaker' {
            Write-TestSettingFile '{ "RepoFileLimit": 2000, "DashboardDays": 10 }'
            InModuleScope HaltLaunch {
                $f = @(Get-HLSettingFinding)
                $f.Count | Should -Be 1
                $f[0].Severity | Should -Be 'Amber'
                $f[0].Id | Should -Be 'settings-weakened'
                $f[0].Source | Should -Be 'Settings'
                $f[0].Title | Should -Match 'RepoFileLimit=2000'
                $f[0].Detail | Should -Match 'RepoFileLimit'
                $f[0].Detail | Should -Match '50000'
                $f[0].Fingerprint | Should -Match '^[0-9a-f]{64}$'
            }
        }

        It 'changes the fingerprint when a weaker value changes, and not when a harmless one does' {
            $prints = @()
            foreach ($json in @('{ "RepoFileLimit": 2000 }', '{ "RepoFileLimit": 3000 }', '{ "RepoFileLimit": 2000, "DashboardDays": 10 }')) {
                Write-TestSettingFile $json
                $prints += InModuleScope HaltLaunch { $script:SettingsCache = $null; @(Get-HLSettingFinding)[0].Fingerprint }
            }
            $prints[0] | Should -Not -Be $prints[1]
            $prints[0] | Should -Be $prints[2]
        }

        It 'shows the weaker finding as accepted when a matching acceptance exists, and not after a change' {
            Write-TestSettingFile '{ "RepoFileLimit": 2000 }'
            $print = InModuleScope HaltLaunch { $script:SettingsCache = $null; @(Get-HLSettingFinding)[0].Fingerprint }
            Mock -ModuleName HaltLaunch Get-HLAcceptedFinding {
                [pscustomobject]@{ Id = 'settings-weakened'; Reason = 'on purpose'; Accepted = '2026-12-17'; Version = ''; Fingerprint = $print }
            }
            InModuleScope HaltLaunch {
                $script:SettingsCache = $null
                @(Get-HLSettingFinding)[0].Severity | Should -Be 'Accepted'
            }
            Write-TestSettingFile '{ "RepoFileLimit": 3000 }'
            InModuleScope HaltLaunch {
                $script:SettingsCache = $null
                $f = @(Get-HLSettingFinding)[0]
                $f.Severity | Should -Be 'Amber'
                $f.Title | Should -Match 'CHANGED SINCE YOU ACCEPTED IT'
            }
        }

        It 'gives one Amber without an id for ignored settings' {
            Write-TestSettingFile '{ "RepoFileLimit": "lots", "Bogus": 1 }'
            InModuleScope HaltLaunch {
                $f = @(Get-HLSettingFinding)
                $f.Count | Should -Be 1
                $f[0].Severity | Should -Be 'Amber'
                $f[0].Id | Should -BeNullOrEmpty
                $f[0].Source | Should -Be 'Settings'
                $f[0].Title | Should -Be '2 setting(s) in settings.json were ignored'
                $f[0].Detail | Should -Match 'RepoFileLimit'
                $f[0].Detail | Should -Match 'Bogus'
            }
        }

        It 'gives two findings when settings changed and another was ignored' {
            Write-TestSettingFile '{ "RepoFileLimit": 60000, "Bogus": 1 }'
            InModuleScope HaltLaunch {
                $f = @(Get-HLSettingFinding)
                $f.Count | Should -Be 2
                @($f | Where-Object Severity -eq 'Info').Count | Should -Be 1
                @($f | Where-Object { $_.Severity -eq 'Amber' -and -not $_.Id }).Count | Should -Be 1
            }
        }

        It 'never puts a raw hidden character in a finding' {
            $esc = [string][char]0x1B
            Write-TestSettingFile (@{ Evil = "a$esc[2Jb" } | ConvertTo-Json)
            InModuleScope HaltLaunch {
                $f = @(Get-HLSettingFinding)
                foreach ($x in $f) { (($x.Title + $x.Detail + $x.Advice).Contains([string][char]0x1B)) | Should -BeFalse }
            }
        }
    }
}

Describe 'Settings review fixes (F13, F14)' {
    BeforeEach {
        if (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    It 'gives the four free-form settings the weaker direction "any"' {
        InModuleScope HaltLaunch {
            foreach ($n in 'CodeFolder', 'WatchFolder', 'MailServer', 'OllamaPort') { (Get-HLSettingDefinition -Name $n).Weaker | Should -Be 'any' -Because $n }
        }
    }

    It 'counts any change of <Name> as weaker, and the default as not' -ForEach @(
        @{ Name = 'OllamaPort'; Value = 11435; Default = 11434 }
        @{ Name = 'MailServer'; Value = 'mail.example.com'; Default = 'smtp.gmail.com' }
        @{ Name = 'CodeFolder'; Value = 'C:\Other'; Default = (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Projects') }
        @{ Name = 'WatchFolder'; Value = 'C:\Other'; Default = (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads') }
    ) {
        InModuleScope HaltLaunch -Parameters @{ N = $Name; V = $Value; D = $Default } {
            $def = Get-HLSettingDefinition -Name $N
            Test-HLSettingWeaker -Definition $def -Value $V | Should -BeTrue
            Test-HLSettingWeaker -Definition $def -Value $D | Should -BeFalse
        }
    }

    It 'turns a changed OllamaPort into the weakened-settings finding' {
        Write-TestSettingFile '{ "OllamaPort": 11435 }'
        InModuleScope HaltLaunch {
            $script:SettingsCache = $null
            $f = @(Get-HLSettingFinding)
            $f[0].Id | Should -Be 'settings-weakened'
            $f[0].Detail | Should -Match 'OllamaPort=11435'
        }
    }

    It 'names the command to accept the weakened-settings finding' {
        Write-TestSettingFile '{ "RepoFileLimit": 2000 }'
        InModuleScope HaltLaunch {
            $script:SettingsCache = $null
            @(Get-HLSettingFinding)[0].Advice | Should -BeLike '*lockdown-audit -Accept settings-weakened -Reason "<why>"*'
        }
    }
}
