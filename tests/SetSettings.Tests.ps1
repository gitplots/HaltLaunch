# Task 10 of the settings/overrides/sandbox plan: Set-HLSettingValue, Remove-HLSettingValue and
# setup\Set-HaltLaunchSettings.ps1. Nothing here touches the real %LOCALAPPDATA%\HaltLaunch:
# every path is mocked to a folder under $TestDrive, and the questions are answered by a handler.

# Decided while the file is read, before any test runs: -Skip needs it then.
$script:IsAdmin = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { [Environment]::UserName -eq 'root' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests are about what is stored and when, not about the system's password store. On Linux
    # and macOS a made-up key stands in for the one HaltLaunch keeps there, for the test only;
    # tests\SecretStore.Tests.ps1 covers the password store itself, and the refusal without one.
    Mock -ModuleName HaltLaunch Test-HLSecretStore { $true }
    Mock -ModuleName HaltLaunch Get-HLStoreKey { , ([byte[]](1..32)) }
    $script:ScriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\setup\Set-HaltLaunchSettings.ps1')).Path
    $script:SettingsFile = Join-Path $TestDrive 'data\settings.json'
    $script:OverrideFile = Join-Path $TestDrive 'data\overrides.json'
    $script:SandboxFile = Join-Path $TestDrive 'data\sandbox-mode.json'
    # Closures, not $script: variables: inside the script under test, $script: means that script's scope.
    $dataFolder = Join-Path $TestDrive 'data'
    $settingsFile = $script:SettingsFile
    $overrideFile = $script:OverrideFile
    $sandboxFile = $script:SandboxFile
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $settingsFile }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLOverridePath { $overrideFile }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { $sandboxFile }.GetNewClosure()
    # The kind of machine is mocked: no test depends on this PC's hardware.
    Mock -ModuleName HaltLaunch Get-HLMachineKind { [pscustomobject]@{ Kind = 'VirtualMachine'; Evidence = 'mocked' } }

    function Initialize-TestState {
        Remove-Item -LiteralPath (Join-Path $TestDrive 'data') -Recurse -Force -ErrorAction SilentlyContinue
        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'data') -Force
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        Set-HLConfirmHandler -Handler $null
    }
    function Write-TestSetting([string]$Json) {
        [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }
    function Read-TestSetting {
        if (-not (Test-Path -LiteralPath $script:SettingsFile)) { return $null }
        ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($script:SettingsFile))
    }
    # Every question the script asks is recorded here; the handler answers from $script:Answer.
    function Initialize-TestAnswer($Answer) {
        # A closure, not $script: variables: inside the script under test, $script: means that script's scope.
        $box = @{ Asked = (New-Object System.Collections.Generic.List[object]); Answer = $Answer }
        $script:Asked = $box.Asked
        Set-HLConfirmHandler -Handler ({
                param($Question, $GivesUp, $Phrase)
                $box.Asked.Add([pscustomobject]@{ Question = $Question; GivesUp = $GivesUp; Phrase = $Phrase })
                if ($Phrase) { if ($box.Answer -eq $true) { return $Phrase } else { return 'something else' } }
                return $box.Answer
            }.GetNewClosure())
    }
    function Invoke-Script {
        param([hashtable]$Parameters = @{})
        @(& $script:ScriptPath @Parameters *>&1 | ForEach-Object { [string]$_ })
    }
}

AfterAll { Set-HLConfirmHandler -Handler $null }

Describe 'Set-HLSettingValue' {
    BeforeEach { Initialize-TestState }

    It 'turns the text "50" into a whole number and writes only that setting' {
        $result = InModuleScope HaltLaunch { Set-HLSettingValue -Name AgentFileLimit -Value '100' }
        $result.Value | Should -Be 100
        $result.Value | Should -BeOfType [int]
        $json = Read-TestSetting
        @($json.PSObject.Properties).Count | Should -Be 1
        $json.AgentFileLimit | Should -Be 100
        [IO.File]::ReadAllText($script:SettingsFile) | Should -Match '"AgentFileLimit":\s*100\b'
        InModuleScope HaltLaunch { Get-HLSetting -Name AgentFileLimit } | Should -Be 100
    }

    It 'throws and writes nothing for a number out of range' {
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name AgentFileLimit -Value '5' } } | Should -Throw '*AgentFileLimit*'
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'throws for text where a number is wanted and for a number with a decimal point' {
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name AgentFileLimit -Value 'many' } } | Should -Throw '*whole number*'
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name AgentFileLimit -Value '12.5' } } | Should -Throw '*whole number*'
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'throws for a name that is not a setting' {
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name NoSuchThing -Value '1' } } | Should -Throw "*NoSuchThing*"
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'accepts on, off, true and false (any case) for a yes/no setting and rejects anything else' {
        InModuleScope HaltLaunch { Set-HLSettingValue -Name OllamaCheck -Value 'OFF' } | Out-Null
        (Read-TestSetting).OllamaCheck | Should -BeFalse
        InModuleScope HaltLaunch { Set-HLSettingValue -Name DesktopNotices -Value 'false' } | Out-Null
        (Read-TestSetting).DesktopNotices | Should -BeFalse
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name DesktopNotices -Value 'maybe' } } | Should -Throw '*true or false*'
    }

    It 'matches a choice in any case and stores it as spelled in the list' {
        InModuleScope HaltLaunch { Set-HLSettingValue -Name AlertEmailLevel -Value 'stop' } | Out-Null
        (Read-TestSetting).AlertEmailLevel | Should -Be 'Stop'
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name AlertEmailLevel -Value 'loud' } } | Should -Throw '*one of*'
    }

    It 'accepts an existing local folder and rejects one that does not exist' {
        $folder = Join-Path $TestDrive 'reports-here'
        $null = New-Item -ItemType Directory -Path $folder
        InModuleScope HaltLaunch -Parameters @{ Folder = $folder } { Set-HLSettingValue -Name ReportFolder -Value $Folder } | Out-Null
        (Read-TestSetting).ReportFolder | Should -Be $folder
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name CodeFolder -Value 'C:\no\such\folder\here' } } | Should -Throw '*CodeFolder*'
    }

    It 'removes the entry when the value equals the default, and removes the file when it is empty' {
        InModuleScope HaltLaunch { Set-HLSettingValue -Name AgentFileLimit -Value '100' } | Out-Null
        Test-Path -LiteralPath $script:SettingsFile | Should -BeTrue
        InModuleScope HaltLaunch { Set-HLSettingValue -Name AgentFileLimit -Value '50' } | Out-Null
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'keeps the other entries, writes UTF-8 without a byte order mark and leaves no temp file' {
        Write-TestSetting '{ "MaxFileSizeMB": 5 }'
        InModuleScope HaltLaunch { Set-HLSettingValue -Name ReadmeLimit -Value '10' } | Out-Null
        $json = Read-TestSetting
        $json.MaxFileSizeMB | Should -Be 5
        $json.ReadmeLimit | Should -Be 10
        $bytes = [IO.File]::ReadAllBytes($script:SettingsFile)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB) | Should -BeFalse
        @(Get-ChildItem -LiteralPath (Split-Path $script:SettingsFile) -Filter '*.tmp').Count | Should -Be 0
    }

    It 'refuses to overwrite a settings file it cannot read' {
        Write-TestSetting '{ this is not json'
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name ReadmeLimit -Value '10' } } | Should -Throw '*settings.json*'
        [IO.File]::ReadAllText($script:SettingsFile) | Should -Be '{ this is not json'
    }

    It 'never writes VirusTotalPerScan higher than VirusTotalPerDay' {
        Write-TestSetting '{ "VirusTotalPerDay": 10 }'
        { InModuleScope HaltLaunch { Set-HLSettingValue -Name VirusTotalPerScan -Value '20' } } | Should -Throw '*VirusTotalPerDay*'
        (Read-TestSetting).PSObject.Properties.Name | Should -Not -Contain 'VirusTotalPerScan'
    }
}

Describe 'Remove-HLSettingValue' {
    BeforeEach { Initialize-TestState }

    It 'removes one entry and says whether it was there' {
        Write-TestSetting '{ "MaxFileSizeMB": 5, "ReadmeLimit": 10 }'
        InModuleScope HaltLaunch { Remove-HLSettingValue -Name ReadmeLimit } | Should -BeTrue
        $json = Read-TestSetting
        $json.PSObject.Properties.Name | Should -Be @('MaxFileSizeMB')
        InModuleScope HaltLaunch { Remove-HLSettingValue -Name ReadmeLimit } | Should -BeFalse
        InModuleScope HaltLaunch { Get-HLSetting -Name ReadmeLimit } | Should -Be 30
    }

    It 'removes the whole file with -All, and is quiet when there is none' {
        Write-TestSetting '{ "MaxFileSizeMB": 5 }'
        InModuleScope HaltLaunch { Remove-HLSettingValue -All } | Should -BeTrue
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
        InModuleScope HaltLaunch { Remove-HLSettingValue -All } | Should -BeFalse
    }
}

Describe 'Set-HaltLaunchSettings.ps1' -Skip:$script:IsAdmin {
    BeforeEach { Initialize-TestState }
    AfterEach { Set-HLConfirmHandler -Handler $null }

    It 'lists the same settings as the defaults file in its -Name list' {
        $command = Get-Command $script:ScriptPath
        $allowed = @($command.Parameters['Name'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
        $defined = @(InModuleScope HaltLaunch { Get-HLSettingDefinition | ForEach-Object Name })
        $defined.Count | Should -Be 31
        @($allowed | Sort-Object) | Should -Be @($defined | Sort-Object)
    }

    It 'has the parameter sets the plan names' {
        $sets = @((Get-Command $script:ScriptPath).ParameterSets | ForEach-Object Name)
        $sets | Should -Contain 'Show'
        $sets | Should -Contain 'Set'
        $sets | Should -Contain 'Reset'
        $sets | Should -Contain 'ResetAll'
        $sets | Should -Contain 'Sandbox'
        $sets | Should -Contain 'ListOverrides'
        $sets | Should -Contain 'RemoveOverride'
    }

    Context 'showing' {
        It 'shows every setting with its default when there is no settings file, and changes nothing' {
            $text = (Invoke-Script) -join "`n"
            foreach ($name in @(InModuleScope HaltLaunch { Get-HLSettingDefinition | ForEach-Object Name })) { $text | Should -Match ([regex]::Escape($name)) }
            $text | Should -Match 'smtp.gmail.com'
            $text | Should -Match '(?i)sandbox mode: off'
            $text | Should -Match '(?i)no overrides'
            Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
            Test-Path -LiteralPath $script:SandboxFile | Should -BeFalse
        }

        It 'marks a changed setting and shows its default' {
            Write-TestSetting '{ "MaxFileSizeMB": 5 }'
            $line = @(Invoke-Script | Where-Object { $_ -match 'MaxFileSizeMB' })[0]
            $line | Should -Match '5'
            $line | Should -Match '(?i)default 2'
        }
    }

    Context 'changing one setting' {
        It 'sets a stricter value without asking, showing old, new, default and range' {
            Initialize-TestAnswer $false
            $text = (Invoke-Script @{ Name = 'AgentFileLimit'; Value = '100' }) -join "`n"
            $script:Asked.Count | Should -Be 0
            (Read-TestSetting).AgentFileLimit | Should -Be 100
            $text | Should -Match '50'
            $text | Should -Match '100'
            $text | Should -Match 'whole number from 10 to 1000'
        }

        It 'asks before a weaker value, saying what is given up, and a No writes nothing' {
            Initialize-TestAnswer $false
            $text = (Invoke-Script @{ Name = 'AgentFileLimit'; Value = '20' }) -join "`n"
            $script:Asked.Count | Should -Be 1
            $script:Asked[0].GivesUp.Length | Should -BeGreaterThan 20
            Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
            $text | Should -Match '(?i)not changed'
        }

        It 'writes a weaker value after a Yes' {
            Initialize-TestAnswer $true
            $null = Invoke-Script @{ Name = 'AgentFileLimit'; Value = '20' }
            $script:Asked.Count | Should -Be 1
            (Read-TestSetting).AgentFileLimit | Should -Be 20
        }

        It 'does not write when nobody can be asked' {
            Set-HLConfirmHandler -Handler $null
            Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
            $null = Invoke-Script @{ Name = 'OllamaCheck'; Value = 'off' }
            Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
        }

        It 'writes nothing and says why for a value that is not allowed' {
            Initialize-TestAnswer $true
            $text = (Invoke-Script @{ Name = 'AgentFileLimit'; Value = '5000000' }) -join "`n"
            Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
            $text | Should -Match 'AgentFileLimit'
            $text | Should -Match '(?i)not allowed|must be'
        }

        It 'says old reports stay where they are when ReportFolder changes' {
            Initialize-TestAnswer $true
            $folder = Join-Path $TestDrive 'newreports'
            $null = New-Item -ItemType Directory -Path $folder
            $text = (Invoke-Script @{ Name = 'ReportFolder'; Value = $folder }) -join "`n"
            $text | Should -Match '(?i)old reports stay'
            $text | Should -Match '(?i)no longer shown'
            (Read-TestSetting).ReportFolder | Should -Be $folder
        }

        It 'says the mail password must be entered again when MailServer changes' {
            Initialize-TestAnswer $true
            $text = (Invoke-Script @{ Name = 'MailServer'; Value = 'smtp.example.org' }) -join "`n"
            $text | Should -Match '(?i)password must be entered again'
            $script:Asked.Count | Should -Be 1
            (Read-TestSetting).MailServer | Should -Be 'smtp.example.org'
        }

        It 'warns that MailPort 465 will not work' {
            Initialize-TestAnswer $true
            $text = (Invoke-Script @{ Name = 'MailPort'; Value = '465' }) -join "`n"
            $text | Should -Match '(?i)will not work'
            $text | Should -Match '(?i)implicit TLS'
        }
    }

    Context 'resetting' {
        It 'puts one setting back to its default' {
            Write-TestSetting '{ "MaxFileSizeMB": 5, "ReadmeLimit": 10 }'
            $null = Invoke-Script @{ Name = 'ReadmeLimit'; Reset = $true }
            (Read-TestSetting).PSObject.Properties.Name | Should -Be @('MaxFileSizeMB')
        }

        It 'puts every setting back with -ResetAll after a Yes, and does nothing after a No' {
            Write-TestSetting '{ "MaxFileSizeMB": 5 }'
            Initialize-TestAnswer $false
            $null = Invoke-Script @{ ResetAll = $true }
            Test-Path -LiteralPath $script:SettingsFile | Should -BeTrue
            Initialize-TestAnswer $true
            $null = Invoke-Script @{ ResetAll = $true }
            Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
        }
    }

    Context 'sandbox mode' {
        It 'reports Status as off, then on after the typed phrase, then off again' {
            ((Invoke-Script @{ SandboxMode = 'Status' }) -join "`n") | Should -Match '(?i)sandbox mode is off'
            Initialize-TestAnswer $true
            $null = Invoke-Script @{ SandboxMode = 'On' }
            $script:Asked.Count | Should -Be 1
            $script:Asked[0].Phrase | Should -Be 'this machine is a throwaway sandbox'
            Test-Path -LiteralPath $script:SandboxFile | Should -BeTrue
            ((Invoke-Script @{ SandboxMode = 'Status' }) -join "`n") | Should -Match '(?i)sandbox mode is on until'
            $text = (Invoke-Script @{ SandboxMode = 'Off' }) -join "`n"
            Test-Path -LiteralPath $script:SandboxFile | Should -BeFalse
            $text | Should -Match '(?i)turned off'
        }

        It 'does not turn it on when the phrase is wrong' {
            Initialize-TestAnswer $false
            $null = Invoke-Script @{ SandboxMode = 'On' }
            Test-Path -LiteralPath $script:SandboxFile | Should -BeFalse
        }

        It 'says so when Off is asked and it was already off' {
            ((Invoke-Script @{ SandboxMode = 'Off' }) -join "`n") | Should -Match '(?i)already off'
        }
    }

    Context 'overrides' {
        It 'lists each active override with its id, command, title and expiry, never the fingerprint' {
            Mock -ModuleName HaltLaunch Get-HLOverride {
                @([pscustomobject]@{ Id = 'abc123'; Fingerprint = 'SECRETFINGERPRINT'; Command = 'scan-repo'; Target = 'C:\x'; Title = 'Bad script'; Reason = 'I looked'; Made = [datetime]'2026-12-01'; Expires = [datetime]'2027-01-01' })
            }
            $text = (Invoke-Script @{ ListOverrides = $true }) -join "`n"
            $text | Should -Match 'abc123'
            $text | Should -Match 'scan-repo'
            $text | Should -Match 'Bad script'
            $text | Should -Match '2027-01-01'
            $text | Should -Not -Match 'SECRETFINGERPRINT'
        }

        It 'says there are none when there are none' {
            Mock -ModuleName HaltLaunch Get-HLOverride { @() }
            ((Invoke-Script @{ ListOverrides = $true }) -join "`n") | Should -Match '(?i)no overrides'
        }

        It 'removes an override by id and says so, or says none matched' {
            Mock -ModuleName HaltLaunch Remove-HLOverride { $Id -eq 'abc123' }
            ((Invoke-Script @{ RemoveOverride = 'abc123' }) -join "`n") | Should -Match '(?i)removed'
            ((Invoke-Script @{ RemoveOverride = 'zzz' }) -join "`n") | Should -Match '(?i)no override with that id'
        }
    }
}
