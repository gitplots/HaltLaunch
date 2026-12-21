# Task 9 of the easy-setup plan, the settings editor on the Settings screen and the four number
# boxes that follow a setting. A weaker change always shows what is given up and asks; No, Cancel
# and closing write nothing; a value that is not allowed is never written; the app and the script
# write the same file. Everything is under $TestDrive: the real settings, overrides and sandbox
# files are never read or written, and no dialog is shown (the dialogs are mocked).

$script:IsAdmin = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { [Environment]::UserName -eq 'root' }

BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:ScriptPath = (Resolve-Path (Join-Path $PSScriptRoot '..\setup\Set-HaltLaunchSettings.ps1')).Path
    $script:SettingsFile = Join-Path $TestDrive 'data\settings.json'
    $dataFolder = Join-Path $TestDrive 'data'
    $settingsFile = $script:SettingsFile
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $settingsFile }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLOverridePath { Join-Path $dataFolder 'overrides.json' }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { Join-Path $dataFolder 'sandbox-mode.json' }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLMachineKind { [pscustomobject]@{ Kind = 'VirtualMachine'; Evidence = 'mocked' } }
    Mock -ModuleName HaltLaunchApp Set-HLAStatus { }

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
    function Read-TestFile { if (Test-Path -LiteralPath $script:SettingsFile) { [IO.File]::ReadAllText($script:SettingsFile) } else { $null } }
    function Get-Task { param([string]$Id) Get-HLATaskCatalog | Where-Object { $_.Id -eq $Id } }
    function Get-AllButton {
        param($Root)
        $found = New-Object System.Collections.Generic.List[object]
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($Root)
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue()
            if ($item -is [System.Windows.Controls.Button]) { $found.Add($item) }
            if ($item -is [System.Windows.DependencyObject]) { foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) } }
        }
        $found.ToArray()
    }
    function Get-ShownText {
        param($Root)
        $found = New-Object System.Collections.Generic.List[string]
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($Root)
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue()
            if ($item -is [System.Windows.Controls.TextBlock] -or $item -is [System.Windows.Controls.TextBox]) { $found.Add($item.Text) }
            if ($item -is [System.Windows.DependencyObject]) { foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) } }
        }
        $found.ToArray()
    }
    function Save-Setting {
        param([string]$Name, [string]$Text)
        InModuleScope HaltLaunchApp -Parameters @{ Name = $Name; Text = $Text } { param($Name, $Text) Save-HLASetting -Name $Name -Text $Text }
    }
}

AfterAll { Set-HLConfirmHandler -Handler $null }

Describe 'Get-HLASettingRow' {
    BeforeEach { Initialize-TestState }

    It 'lists every setting the module defines, in the module order, with its value and default' {
        $rows = @(InModuleScope HaltLaunchApp { Get-HLASettingRow })
        $names = @(InModuleScope HaltLaunch { Get-HLSettingDefinition | ForEach-Object Name })
        $rows.Count | Should -Be 31
        ($rows | ForEach-Object Name) | Should -Be $names
        $row = $rows | Where-Object Name -eq 'AgentFileLimit'
        $row.Group | Should -Be 'How much is checked'
        $row.ValueText | Should -Be '50'
        $row.DefaultText | Should -Be '50'
        $row.AllowedText | Should -Be 'a whole number from 10 to 1000'
        $row.Changed | Should -BeFalse
        $row.Description | Should -Not -BeNullOrEmpty
    }

    It 'shows a changed value and marks it changed' {
        Write-TestSetting '{ "AgentFileLimit": 100, "OllamaCheck": false }'
        $rows = @(InModuleScope HaltLaunchApp { Get-HLASettingRow })
        ($rows | Where-Object Name -eq 'AgentFileLimit').ValueText | Should -Be '100'
        ($rows | Where-Object Name -eq 'AgentFileLimit').Changed | Should -BeTrue
        ($rows | Where-Object Name -eq 'OllamaCheck').ValueText | Should -Be 'off'
        ($rows | Where-Object Name -eq 'OllamaCheck').Choices | Should -Be @('on', 'off')
        ($rows | Where-Object Name -eq 'AlertEmailLevel').Choices | Should -Be @('Caution', 'AsBuilt', 'Stop')
    }
}

Describe 'Save-HLASetting' {
    BeforeEach {
        Initialize-TestState
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $false }
    }

    It 'saves a stricter value without asking' {
        $r = Save-Setting 'AgentFileLimit' '100'
        $r.Status | Should -Be 'Saved'
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 0 -Exactly
        (ConvertFrom-Json (Read-TestFile)).AgentFileLimit | Should -Be 100
    }

    It 'shows what a weaker value gives up and writes nothing when the answer is No, Cancel or closing' {
        $r = Save-Setting 'AgentFileLimit' '20'
        $r.Status | Should -Be 'Cancelled'
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 1 -Exactly -ParameterFilter {
            $GivesUp -match 'NOT CHECKED' -and $Question -match 'AgentFileLimit' -and $Question -match '20'
        }
        Read-TestFile | Should -BeNullOrEmpty
    }

    It 'writes a weaker value after a Yes' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $true }
        $r = Save-Setting 'AgentFileLimit' '20'
        $r.Status | Should -Be 'Saved'
        $r.Message | Should -Match 'amber line'
        (ConvertFrom-Json (Read-TestFile)).AgentFileLimit | Should -Be 20
    }

    It 'never writes a value that is not allowed, and does not ask' {
        foreach ($case in @(@('AgentFileLimit', '5000000'), @('AgentFileLimit', 'many'), @('OllamaCheck', 'maybe'), @('MailServer', 'a b'), @('ReportFolder', 'C:\no\such\folder'))) {
            $r = Save-Setting $case[0] $case[1]
            $r.Status | Should -Be 'Invalid'
            $r.Message | Should -Match $case[0]
        }
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 0 -Exactly
        Read-TestFile | Should -BeNullOrEmpty
    }

    It 'says Same and writes nothing when the value is already in force' {
        (Save-Setting 'AgentFileLimit' '50').Status | Should -Be 'Same'
        Read-TestFile | Should -BeNullOrEmpty
    }

    It 'passes on the notes: where old reports stay, and that the mail password must be entered again' {
        $folder = Join-Path $TestDrive 'newreports'
        $null = New-Item -ItemType Directory -Path $folder -Force
        (Save-Setting 'ReportFolder' $folder).Message | Should -Match 'Old reports stay'
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $true }
        (Save-Setting 'MailServer' 'smtp.example.org').Message | Should -Match 'must be entered again'
    }

    It 'asks about MailPort 465 and writes nothing on No' {
        $r = Save-Setting 'MailPort' '465'
        $r.Status | Should -Be 'Cancelled'
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 1 -Exactly -ParameterFilter { $GivesUp -match 'Alert emails would stop' }
        Read-TestFile | Should -BeNullOrEmpty
    }

    It 'fails without writing when two settings would contradict each other' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $true }
        (Save-Setting 'VirusTotalPerDay' '50').Status | Should -Be 'Saved'
        $before = Read-TestFile
        $r = Save-Setting 'VirusTotalPerScan' '100'
        $r.Status | Should -Be 'Failed'
        $r.Message | Should -Match 'may not be higher'
        Read-TestFile | Should -Be $before
    }

    It 'does not overwrite a settings file it cannot read' {
        Write-TestSetting '{ not json'
        $before = Read-TestFile
        $r = Save-Setting 'AgentFileLimit' '100'
        $r.Status | Should -Be 'Failed'
        Read-TestFile | Should -Be $before
    }
}

Describe 'Reset-HLASetting' {
    BeforeEach { Initialize-TestState }

    It 'puts one setting back and says when it already was' {
        Write-TestSetting '{ "AgentFileLimit": 100, "ReadmeLimit": 10 }'
        (InModuleScope HaltLaunchApp { Reset-HLASetting -Name AgentFileLimit }).Status | Should -Be 'Reset'
        (ConvertFrom-Json (Read-TestFile)).PSObject.Properties.Name | Should -Be @('ReadmeLimit')
        (InModuleScope HaltLaunchApp { Reset-HLASetting -Name AgentFileLimit }).Status | Should -Be 'AlreadyDefault'
    }

    It 'asks nothing: going back to the default is never weaker' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $false }
        Write-TestSetting '{ "OverdueDays": 30 }'
        (InModuleScope HaltLaunchApp { Reset-HLASetting -Name OverdueDays }).Status | Should -Be 'Reset'
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 0 -Exactly
    }
}

Describe 'The app and the script write the same file' -Skip:$script:IsAdmin {
    BeforeEach { Initialize-TestState }
    AfterEach { Set-HLConfirmHandler -Handler $null }

    It 'for the same changes, byte for byte' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $true }
        $folder = Join-Path $TestDrive 'newreports'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $changes = @(@('AgentFileLimit', '100'), @('OllamaCheck', 'off'), @('AlertEmailLevel', 'stop'), @('ReportFolder', $folder), @('MailServer', 'smtp.example.org'), @('MailPort', '2525'), @('AgentFileLimit', '50'))
        Set-HLConfirmHandler -Handler { $true }
        foreach ($c in $changes) { $null = @(& $script:ScriptPath -Name $c[0] -Value $c[1] *>&1) }
        $fromScript = [IO.File]::ReadAllBytes($script:SettingsFile)
        Initialize-TestState
        foreach ($c in $changes) { $null = Save-Setting $c[0] $c[1] }
        $fromApp = [IO.File]::ReadAllBytes($script:SettingsFile)
        $fromApp.Length | Should -BeGreaterThan 10
        [Convert]::ToBase64String($fromApp) | Should -Be ([Convert]::ToBase64String($fromScript))
    }

    It 'a No writes nothing in either' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $false }
        Set-HLConfirmHandler -Handler { $false }
        $null = @(& $script:ScriptPath -Name AgentFileLimit -Value 20 *>&1)
        $null = Save-Setting 'AgentFileLimit' '20'
        Read-TestFile | Should -BeNullOrEmpty
    }
}

Describe 'The sandbox line and the overrides on the Settings screen' {
    BeforeEach { Initialize-TestState }

    It 'shows sandbox mode as off, and that turning it on stays in the script' {
        $text = InModuleScope HaltLaunchApp { Get-HLASandboxLine }
        $text | Should -Match '(?i)sandbox mode is off'
        $text | Should -Match "-File '[^']*Set-HaltLaunchSettings\.ps1' -SandboxMode On"
    }

    It 'shows sandbox mode as on until the day it ends' {
        Mock -ModuleName HaltLaunch Get-HLSandboxMode { [pscustomobject]@{ Active = $true; Expires = [datetime]'2030-01-05'; MachineKind = 'VirtualMachine'; Problem = '' } }
        (InModuleScope HaltLaunchApp { Get-HLASandboxLine }) | Should -Match '(?i)sandbox mode is on until 2030-01-05'
    }

    It 'lists the overrides in force and removes one by id' {
        Mock -ModuleName HaltLaunch Get-HLOverride {
            [pscustomobject]@{ Id = 'some-id'; Command = 'scan-repo'; Title = 'a red'; Expires = [datetime]'2030-01-05'; Fingerprint = 'x'; Reason = 'r'; Target = 't'; Made = [datetime]'2029-12-01' }
        }
        Mock -ModuleName HaltLaunch Remove-HLOverride { $true }
        $rows = @(InModuleScope HaltLaunchApp { Get-HLAOverrideRow })
        $rows.Count | Should -Be 1
        $rows[0].Id | Should -Be 'some-id'
        $rows[0].Until | Should -Be '2030-01-05'
        (InModuleScope HaltLaunchApp { Remove-HLAOverrideEntry -Id 'some-id' }).Removed | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Remove-HLOverride -Times 1 -Exactly -ParameterFilter { $Id -ceq 'some-id' }
    }
}

Describe 'The Settings screen editor' {
    BeforeEach {
        Initialize-TestState
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $false }
    }
    BeforeAll {
        function Get-ScreenView { InModuleScope HaltLaunchApp { Initialize-HLAApplication; New-HLASettingsScreen } }
    }

    It 'has a row, a value box, Save and Reset for every setting, with its default and allowed range' {
        $view = Get-ScreenView
        $text = (Get-ShownText $view) -join "`n"
        foreach ($name in @(InModuleScope HaltLaunch { Get-HLSettingDefinition | ForEach-Object Name })) { $text | Should -Match ([regex]::Escape($name)) }
        $text | Should -Match 'a whole number from 10 to 1000'
        $buttons = @(Get-AllButton $view)
        @($buttons | Where-Object { $_.Content -eq 'Save' }).Count | Should -Be 31
        @($buttons | Where-Object { $_.Content -eq 'Reset' }).Count | Should -Be 31
    }

    It 'Save with a value that is not allowed writes nothing and says why' {
        $view = Get-ScreenView
        $box = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) (Get-HLAControl -Root $V -Name 'SettingsPanel') }
        $save = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Save' -and $_.Tag.Name -eq 'AgentFileLimit' })[0]
        $save.Tag.Box.Text = '99999999'
        $save.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Read-TestFile | Should -BeNullOrEmpty
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 0 -Exactly
        $save.Tag.Message.Text | Should -Match 'not allowed'
        $box | Should -Not -BeNullOrEmpty
    }

    It 'Save with a weaker value asks, and No leaves the file as it was and the box showing what is in force' {
        $view = Get-ScreenView
        $save = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Save' -and $_.Tag.Name -eq 'AgentFileLimit' })[0]
        $save.Tag.Box.Text = '20'
        $save.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 1 -Exactly
        Read-TestFile | Should -BeNullOrEmpty
        $save.Tag.Message.Text | Should -Match 'not changed'
    }

    It 'Save then Reset, with a Yes, changes the file and puts it back' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $true }
        $view = Get-ScreenView
        $save = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Save' -and $_.Tag.Name -eq 'AgentFileLimit' })[0]
        $save.Tag.Box.Text = '20'
        $save.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        (ConvertFrom-Json (Read-TestFile)).AgentFileLimit | Should -Be 20
        $reset = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Reset' -and $_.Tag.Name -eq 'AgentFileLimit' })[0]
        $reset.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Read-TestFile | Should -BeNullOrEmpty
    }

    It 'the Remove button beside an override removes that override, by its id, when it is clicked' {
        Mock -ModuleName HaltLaunchApp Get-HLAOverrideRow { [pscustomobject]@{ Id = 'repo-npm-script-abc123'; Command = 'scan-repo'; Until = '2027-01-01'; Title = 'A test override' } }
        Mock -ModuleName HaltLaunchApp Remove-HLAOverrideEntry { [pscustomobject]@{ Removed = $true; Message = 'Removed.' } }
        $view = Get-ScreenView
        $remove = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Remove' -and $_.Tag -is [hashtable] -and $_.Tag.Id -eq 'repo-npm-script-abc123' })
        $remove.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunchApp Remove-HLAOverrideEntry -Times 0 -Exactly
        $remove[0].RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Should -Invoke -ModuleName HaltLaunchApp Remove-HLAOverrideEntry -Times 1 -Exactly -ParameterFilter { $Id -eq 'repo-npm-script-abc123' }
    }

    It 'the Refresh button reads the settings again when it is clicked' {
        $view = Get-ScreenView
        Mock -ModuleName HaltLaunchApp Update-HLASettingsScreen { }
        $refresh = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) Get-HLAControl -Root $V -Name 'RefreshButton' }
        $refresh.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Should -Invoke -ModuleName HaltLaunchApp Update-HLASettingsScreen -Times 1 -Exactly
    }

    It 'the secrets button opens the secrets window, and only when it is clicked' {
        Mock -ModuleName HaltLaunchApp Start-HLASecretsWindow { }
        $view = Get-ScreenView
        Should -Invoke -ModuleName HaltLaunchApp Start-HLASecretsWindow -Times 0 -Exactly
        $secrets = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) Get-HLAControl -Root $V -Name 'SecretsButton' }
        $secrets.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Should -Invoke -ModuleName HaltLaunchApp Start-HLASecretsWindow -Times 1 -Exactly
    }
}

Describe 'The number boxes that follow a setting' {
    BeforeEach { Initialize-TestState }
    BeforeAll {
        $script:Boxes = @(
            @{ Task = 'scan-system'; Input = 'MaxVirusTotalLookups'; Setting = 'VirusTotalPerScan'; Parameter = 'MaxVirusTotalLookups'; Today = '20'; Other = '60'; Values = @{ Depth = 'Full' } }
            @{ Task = 'weekly-review'; Input = 'Days'; Setting = 'WeeklyReviewDays'; Parameter = 'Days'; Today = '7'; Other = '10'; Values = @{} }
            @{ Task = 'run-isolated'; Input = 'MemoryGB'; Setting = 'IsolatedRunMemoryGB'; Parameter = 'MemoryGB'; Today = '4'; Other = '8'; Values = @{ Path = 'C:\r'; Command = 'npm test'; Install = 'None' } }
            @{ Task = 'run-isolated'; Input = 'TimeoutMinutes'; Setting = 'IsolatedRunMinutes'; Parameter = 'TimeoutMinutes'; Today = '30'; Other = '45'; Values = @{ Path = 'C:\r'; Command = 'npm test'; Install = 'None' } }
        )
    }

    It 'names the setting each of the four boxes follows' {
        foreach ($b in $script:Boxes) {
            ((Get-Task $b.Task).Inputs | Where-Object Name -eq $b.Input).DefaultSetting | Should -Be $b.Setting
        }
        @(Get-HLATaskCatalog | ForEach-Object { $_.Inputs } | Where-Object { $_.DefaultSetting }).Count | Should -Be 4
    }

    It 'every setting named exists in the module' {
        $defined = @(InModuleScope HaltLaunch { Get-HLSettingDefinition | ForEach-Object Name })
        foreach ($b in $script:Boxes) { $defined | Should -Contain $b.Setting }
    }

    It 'shows today''s numbers when the settings are the defaults' {
        foreach ($b in $script:Boxes) {
            $form = InModuleScope HaltLaunchApp -Parameters @{ T = $b.Task } { param($T) Initialize-HLAApplication; New-HLATaskForm -Task (Get-HLATaskCatalog | Where-Object Id -eq $T) }
            $form.Tag.Controls[$b.Input].Text | Should -Be $b.Today -Because $b.Setting
        }
    }

    It 'shows the setting when it is changed' {
        Write-TestSetting '{ "VirusTotalPerScan": 33, "WeeklyReviewDays": 14, "IsolatedRunMemoryGB": 6, "IsolatedRunMinutes": 12 }'
        $want = @{ MaxVirusTotalLookups = '33'; Days = '14'; MemoryGB = '6'; TimeoutMinutes = '12' }
        foreach ($b in $script:Boxes) {
            $form = InModuleScope HaltLaunchApp -Parameters @{ T = $b.Task } { param($T) Initialize-HLAApplication; New-HLATaskForm -Task (Get-HLATaskCatalog | Where-Object Id -eq $T) }
            $form.Tag.Controls[$b.Input].Text | Should -Be $want[$b.Input] -Because $b.Setting
        }
    }

    It 'does not pass a box that is left at the setting, so the command''s own default applies' {
        foreach ($b in $script:Boxes) {
            $values = $b.Values.Clone(); $values[$b.Input] = $b.Today
            (ConvertTo-HLATaskCall -Task (Get-Task $b.Task) -Values $values).Parameters.ContainsKey($b.Parameter) | Should -BeFalse -Because $b.Setting
        }
        Write-TestSetting '{ "VirusTotalPerScan": 33, "WeeklyReviewDays": 14, "IsolatedRunMemoryGB": 6, "IsolatedRunMinutes": 12 }'
        $want = @{ MaxVirusTotalLookups = '33'; Days = '14'; MemoryGB = '6'; TimeoutMinutes = '12' }
        foreach ($b in $script:Boxes) {
            $values = $b.Values.Clone(); $values[$b.Input] = $want[$b.Input]
            (ConvertTo-HLATaskCall -Task (Get-Task $b.Task) -Values $values).Parameters.ContainsKey($b.Parameter) | Should -BeFalse -Because "$($b.Setting) changed"
        }
    }

    It 'passes an edited box, and it wins over the setting' {
        foreach ($b in $script:Boxes) {
            $values = $b.Values.Clone(); $values[$b.Input] = $b.Other
            (ConvertTo-HLATaskCall -Task (Get-Task $b.Task) -Values $values).Parameters[$b.Parameter] | Should -Be ([int]$b.Other) -Because $b.Setting
        }
        Write-TestSetting '{ "VirusTotalPerScan": 33, "WeeklyReviewDays": 14, "IsolatedRunMemoryGB": 6, "IsolatedRunMinutes": 12 }'
        foreach ($b in $script:Boxes) {
            $values = $b.Values.Clone(); $values[$b.Input] = $b.Today
            (ConvertTo-HLATaskCall -Task (Get-Task $b.Task) -Values $values).Parameters[$b.Parameter] | Should -Be ([int]$b.Today) -Because "$($b.Setting): the old default typed over a changed setting"
        }
    }

    It 'still checks the range of a box that follows a setting' {
        { ConvertTo-HLATaskCall -Task (Get-Task 'weekly-review') -Values @{ Days = '99' } } | Should -Throw '*at most 31*'
        { ConvertTo-HLATaskCall -Task (Get-Task 'weekly-review') -Values @{ Days = 'x' } } | Should -Throw '*whole number*'
    }
}
