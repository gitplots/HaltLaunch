# Task 9 of the easy-setup plan, the module half: Get-HLSettingChangePlan (one place that decides
# whether a typed value is allowed, whether it is weaker, and what it gives up), and the proof that
# setup\Set-HaltLaunchSettings.ps1 says exactly what it said before it used that function.
# Nothing touches the real data folder: every path is under $TestDrive.

$script:IsAdmin = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { [Environment]::UserName -eq 'root' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:ScriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\setup\Set-HaltLaunchSettings.ps1')).Path
    $script:SettingsFile = Join-Path $TestDrive 'data\settings.json'
    $dataFolder = Join-Path $TestDrive 'data'
    $settingsFile = $script:SettingsFile
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $settingsFile }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLOverridePath { Join-Path $dataFolder 'overrides.json' }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { Join-Path $dataFolder 'sandbox-mode.json' }.GetNewClosure()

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
    function Get-Plan([string]$Name, [string]$Text) {
        InModuleScope HaltLaunch -Parameters @{ Name = $Name; Text = $Text } { param($Name, $Text) Get-HLSettingChangePlan -Name $Name -Text $Text }
    }
    function Initialize-TestAnswer($Answer) {
        $box = @{ Asked = (New-Object System.Collections.Generic.List[object]); Answer = $Answer }
        $script:Asked = $box.Asked
        Set-HLConfirmHandler -Handler ({
                param($Question, $GivesUp, $Phrase)
                $box.Asked.Add([pscustomobject]@{ Question = $Question; GivesUp = $GivesUp; Phrase = $Phrase })
                return $box.Answer
            }.GetNewClosure())
    }
    function Invoke-Script {
        param([hashtable]$Parameters = @{})
        @(& $script:ScriptPath @Parameters *>&1 | ForEach-Object { [string]$_ })
    }
}

AfterAll { Set-HLConfirmHandler -Handler $null }

Describe 'Get-HLSettingChangePlan' {
    BeforeEach { Initialize-TestState }

    It 'accepts a stricter number and says nothing is given up' {
        $plan = Get-Plan 'AgentFileLimit' '100'
        $plan.Ok | Should -BeTrue
        $plan.Problem | Should -Be ''
        $plan.Value | Should -Be 100
        $plan.Value | Should -BeOfType [int]
        $plan.Same | Should -BeFalse
        $plan.Weaker | Should -BeFalse
        $plan.GivesUp | Should -Be ''
        @($plan.Notes).Count | Should -Be 0
    }

    It 'finds the name in any case and says Same when the value is the one in force' {
        $plan = Get-Plan 'agentfilelimit' '50'
        $plan.Ok | Should -BeTrue
        $plan.Name | Should -Be 'AgentFileLimit'
        $plan.Same | Should -BeTrue
        Write-TestSetting '{ "AgentFileLimit": 100 }'
        (Get-Plan 'AgentFileLimit' '100').Same | Should -BeTrue
        (Get-Plan 'AgentFileLimit' '50').Same | Should -BeFalse
    }

    It 'marks a weaker value and says what it gives up' {
        $plan = Get-Plan 'AgentFileLimit' '20'
        $plan.Ok | Should -BeTrue
        $plan.Weaker | Should -BeTrue
        $plan.GivesUp | Should -Match 'NOT CHECKED'
    }

    It 'does not call a step back towards stricter weaker, from a value that is already weaker' {
        Write-TestSetting '{ "AgentFileLimit": 20 }'
        $plan = Get-Plan 'AgentFileLimit' '30'
        $plan.Weaker | Should -BeFalse
        $plan.GivesUp | Should -Be ''
        (Get-Plan 'AgentFileLimit' '10').Weaker | Should -BeTrue
    }

    It 'gives the special sentence for a setting that has one' {
        (Get-Plan 'OllamaCheck' 'off').GivesUp | Should -Match 'Ollama'
        (Get-Plan 'OllamaCheck' 'off').Weaker | Should -BeTrue
    }

    It '<Text> for <Name> is a Problem and carries no value' -ForEach @(
        @{ Name = 'AgentFileLimit'; Text = '5000000' }
        @{ Name = 'AgentFileLimit'; Text = 'many' }
        @{ Name = 'OllamaCheck'; Text = 'maybe' }
        @{ Name = 'AlertEmailLevel'; Text = 'loud' }
        @{ Name = 'ReportFolder'; Text = 'C:\this\folder\does\not\exist' }
        @{ Name = 'MailServer'; Text = 'not a host name' }
    ) {
        $plan = Get-Plan $Name $Text
        $plan.Ok | Should -BeFalse
        $plan.Problem | Should -Match $Name
        $plan.Problem | Should -Match '(?i)not allowed'
        $plan.Value | Should -BeNullOrEmpty
    }

    It 'says a name that is not a setting is not one' {
        $plan = Get-Plan 'NoSuchSetting' '1'
        $plan.Ok | Should -BeFalse
        $plan.Problem | Should -Match 'not a HaltLaunch setting'
    }

    It 'writes nothing: planning a change leaves settings.json alone' {
        $null = Get-Plan 'AgentFileLimit' '100'
        $null = Get-Plan 'AgentFileLimit' '20'
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'adds the ReportFolder note and the MailServer note, and asks about MailServer' {
        $folder = Join-Path $TestDrive 'newreports'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $report = Get-Plan 'ReportFolder' $folder
        ($report.Notes | ForEach-Object { $_.Text }) -join ' ' | Should -Match 'Old reports stay'
        $mail = Get-Plan 'MailServer' 'smtp.example.org'
        ($mail.Notes | ForEach-Object { $_.Text }) -join ' ' | Should -Match 'must be entered again'
        $mail.GivesUp | Should -Match 'no alert emails'
    }

    It 'warns that MailPort 465 will not work, and asks' {
        $plan = Get-Plan 'MailPort' '465'
        $plan.Ok | Should -BeTrue
        $warning = @($plan.Notes | Where-Object { $_.Kind -eq 'Warning' })
        $warning.Count | Should -Be 1
        $warning[0].Text | Should -Match 'will not work'
        $plan.GivesUp | Should -Match 'Alert emails would stop working'
        $plan.Weaker | Should -BeFalse
        (Get-Plan 'MailPort' '2525').GivesUp | Should -Be '' -Because 'only port 465 is asked about'
    }
}

Describe 'Set-HaltLaunchSettings.ps1 says what it said before' -Skip:$script:IsAdmin {
    BeforeEach { Initialize-TestState }
    AfterEach { Set-HLConfirmHandler -Handler $null }

    It 'a stricter change: the five lines and the result line' {
        Initialize-TestAnswer $false
        $text = Invoke-Script @{ Name = 'DashboardDays'; Value = '60' }
        $text | Should -Be @(
            'Setting:  DashboardDays - How many days of reports the dashboard shows.'
            'Now:      30'
            'New:      60'
            'Default:  30'
            'Allowed:  a whole number from 1 to 365.'
            'DashboardDays is now 60 (default 30).'
        )
    }

    It 'a weaker change answered No: the lines, then "was not changed", and no file' {
        Initialize-TestAnswer $false
        $text = Invoke-Script @{ Name = 'AgentFileLimit'; Value = '20' }
        $text | Should -Be @(
            'Setting:  AgentFileLimit - How many AI agent files in a repository are read.'
            'Now:      50'
            'New:      20'
            'Default:  50'
            'Allowed:  a whole number from 10 to 1000.'
            'AgentFileLimit was not changed.'
        )
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'a weaker change answered Yes: the amber-line sentence follows' {
        Initialize-TestAnswer $true
        $text = Invoke-Script @{ Name = 'AgentFileLimit'; Value = '20' }
        $text[-2] | Should -Be 'AgentFileLimit is now 20 (default 50).'
        $text[-1] | Should -Be 'Every result will now carry an amber line saying a setting makes a check weaker. To accept it once: lockdown-audit -Accept settings-weakened -Reason "<why>"'
    }

    It 'a value out of range: the warning and "Nothing was changed."' {
        Initialize-TestAnswer $true
        $text = Invoke-Script @{ Name = 'AgentFileLimit'; Value = '5000000' }
        $text | Should -Be @(
            'AgentFileLimit: ''5000000'' is not allowed. It must be a whole number from 10 to 1000.'
            'Nothing was changed.'
        )
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'the value that is already in force: "already" and no write' {
        $text = Invoke-Script @{ Name = 'AgentFileLimit'; Value = '50' }
        $text[-1] | Should -Be 'AgentFileLimit is already 50. Nothing was changed.'
        Test-Path -LiteralPath $script:SettingsFile | Should -BeFalse
    }

    It 'a reset: back to the default, then "already" the second time' {
        Write-TestSetting '{ "AgentFileLimit": 100 }'
        Invoke-Script @{ Name = 'AgentFileLimit'; Reset = $true } | Should -Be @('AgentFileLimit is back to its default, 50.')
        Invoke-Script @{ Name = 'AgentFileLimit'; Reset = $true } | Should -Be @('AgentFileLimit already uses its default, 50. Nothing was changed.')
    }

    It 'the ReportFolder note and the MailServer note come after the five lines' {
        Initialize-TestAnswer $true
        $folder = Join-Path $TestDrive 'newreports'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $report = Invoke-Script @{ Name = 'ReportFolder'; Value = $folder }
        $report[5] | Should -Be 'Note: new reports go to the new folder. Old reports stay where they are and are no longer shown by the dashboard, the weekly review or the app.'
        $mail = Invoke-Script @{ Name = 'MailServer'; Value = 'smtp.example.org' }
        $mail[5] | Should -Match '^Note: the mail password is remembered together with the server it was entered for\. After this change the mail password must be entered again'
        $script:Asked.Count | Should -Be 1
    }

    It 'MailPort 465: the warning, then the question' {
        Initialize-TestAnswer $false
        $text = Invoke-Script @{ Name = 'MailPort'; Value = '465' }
        $text[5] | Should -Match '^Port 465 will not work: HaltLaunch starts TLS after it connects'
        $script:Asked.Count | Should -Be 1
        $text[-1] | Should -Be 'MailPort was not changed.'
    }
}
