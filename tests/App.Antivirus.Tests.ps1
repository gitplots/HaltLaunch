# The antivirus in the app: the three choices by their friendly names, the line that says which
# antivirus Windows names (on, up to date), and the button that shows a file in File Explorer.
# Nothing here depends on this PC's antivirus and File Explorer is never opened: both are mocked.

BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $dataFolder = Join-Path $TestDrive 'data'
    $script:SettingsFile = Join-Path $dataFolder 'settings.json'
    $settingsFile = $script:SettingsFile
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $settingsFile }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLOverridePath { Join-Path $dataFolder 'overrides.json' }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { Join-Path $dataFolder 'sandbox-mode.json' }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Some Antivirus'; Enabled = $true; UpToDate = $true } }
    Mock -ModuleName HaltLaunchApp Set-HLAStatus { $script:LastStatus = $Text }
    Mock -ModuleName HaltLaunchApp Start-HLAExplorerSelect { }
    Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $true }

    function Initialize-TestState {
        Remove-Item -LiteralPath (Join-Path $TestDrive 'data') -Recurse -Force -ErrorAction SilentlyContinue
        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'data') -Force
        InModuleScope HaltLaunch { $script:SettingsCache = $null; $script:AntivirusCache = $null }
        InModuleScope HaltLaunchApp { $script:HLAState = $null }
        $script:LastStatus = ''
    }
    function Read-TestFile { if (Test-Path -LiteralPath $script:SettingsFile) { [IO.File]::ReadAllText($script:SettingsFile) } else { $null } }
    function Get-ScreenView { InModuleScope HaltLaunchApp { Initialize-HLAApplication; New-HLASettingsScreen } }
    function Get-Entry($View) {
        InModuleScope HaltLaunchApp -Parameters @{ V = $View } { param($V) (Get-HLAControl -Root $V -Name 'SettingsPanel').Tag['AntivirusScan'] }
    }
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
    function Invoke-Click($Button) { $Button.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
    function Get-Row($Finding) {
        InModuleScope HaltLaunchApp -Parameters @{ F = $Finding } {
            param($F)
            Initialize-HLAApplication
            New-HLAFindingRow -Finding $F -Task (Get-HLATaskCatalog | Where-Object Id -eq 'check-installer')
        }
    }
}

Describe 'The Antivirus choice on the Settings screen' {
    BeforeEach { Initialize-TestState }

    It 'offers the three choices by their friendly names, ClamAV first' {
        $box = (Get-Entry (Get-ScreenView)).Box
        @($box.Items) | Should -Be @('ClamAV (the free add-on)', 'My installed antivirus', 'None')
        $box.SelectedItem | Should -Be 'My installed antivirus'
    }
    It 'saves the value behind the friendly name' {
        $view = Get-ScreenView
        $save = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Save' -and $_.Tag.Name -eq 'AntivirusScan' })[0]
        $save.Tag.Box.SelectedItem = 'ClamAV (the free add-on)'
        Invoke-Click $save
        (ConvertFrom-Json (Read-TestFile)).AntivirusScan | Should -Be 'ClamAV'
        (Get-Entry $view).Box.SelectedItem | Should -Be 'ClamAV (the free add-on)'
    }
    It 'asks before None, and says what that gives up' {
        Mock -ModuleName HaltLaunchApp Show-HLAConfirmDialog { $false }
        $view = Get-ScreenView
        $save = @(Get-AllButton $view | Where-Object { $_.Content -eq 'Save' -and $_.Tag.Name -eq 'AntivirusScan' })[0]
        $save.Tag.Box.SelectedItem = 'None'
        Invoke-Click $save
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAConfirmDialog -Times 1 -Exactly -ParameterFilter { $GivesUp -match 'No antivirus is asked' }
        Read-TestFile | Should -BeNullOrEmpty
        (Get-Entry $view).Box.SelectedItem | Should -Be 'My installed antivirus'
    }
    It 'leaves the other drop-downs as they were' {
        $view = Get-ScreenView
        $other = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) (Get-HLAControl -Root $V -Name 'SettingsPanel').Tag['AntivirusName'] }
        @($other.Box.Items) | Should -Contain 'Auto'
    }
    It 'shows the antivirus Windows names, on and up to date' {
        (Get-Entry (Get-ScreenView)).Status.Text | Should -Be 'On this PC, as Windows reports it: Some Antivirus: on, up to date.'
    }
    It 'shows off and not up to date, and reads again on Refresh' {
        $view = Get-ScreenView
        Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Some Antivirus'; Enabled = $false; UpToDate = $false } }
        Invoke-Click (InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) Get-HLAControl -Root $V -Name 'RefreshButton' })
        (Get-Entry $view).Status.Text | Should -Match 'Some Antivirus: off, not up to date\. No antivirus on this PC is switched on'
    }
    It 'still shows the screen when Windows cannot be asked' {
        Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { throw 'CIM is not available' }
        (Get-Entry (Get-ScreenView)).Status.Text | Should -Match 'Windows could not be asked which antivirus is on this PC'
    }
}

Describe 'Show in File Explorer' {
    BeforeEach {
        Initialize-TestState
        $script:File = Join-Path $TestDrive 'setup file.exe'
        [IO.File]::WriteAllBytes($script:File, [byte[]](1..20))
        $script:Finding = [pscustomobject]@{ Id = 'antivirus-by-hand'; Severity = 'Info'; Title = 't'; Detail = 'd'; Advice = 'a'; Source = 'Antivirus'; ShowInExplorer = $script:File }
    }

    It 'a finding that names a file gets the button' {
        $buttons = @(Get-AllButton (Get-Row $script:Finding))
        @($buttons | Where-Object { $_.Content -eq 'Show in File Explorer' }).Count | Should -Be 1
    }
    It 'a finding that names no file gets no button' {
        $plain = [pscustomobject]@{ Id = 'x'; Severity = 'Info'; Title = 't'; Detail = 'd'; Advice = 'a'; Source = 's' }
        @(Get-AllButton (Get-Row $plain) | Where-Object { $_.Content -eq 'Show in File Explorer' }).Count | Should -Be 0
    }
    It 'a result from a virtual machine gets no button: the file is not on this PC' {
        $f = $script:Finding
        $row = InModuleScope HaltLaunchApp -Parameters @{ F = $f } {
            param($F)
            Initialize-HLAApplication
            $script:HLAState = @{ Target = 'TestVM' }
            try { New-HLAFindingRow -Finding $F -Task (Get-HLATaskCatalog | Where-Object Id -eq 'check-installer') }
            finally { $script:HLAState = $null }
        }
        @(Get-AllButton $row | Where-Object { $_.Content -eq 'Show in File Explorer' }).Count | Should -Be 0
    }
    It 'opens nothing until it is clicked, then selects the file and says what to do' {
        $button = @(Get-AllButton (Get-Row $script:Finding) | Where-Object { $_.Content -eq 'Show in File Explorer' })[0]
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAExplorerSelect -Times 0 -Exactly
        Invoke-Click $button
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAExplorerSelect -Times 1 -Exactly -ParameterFilter { $Path -eq $script:File }
        $script:LastStatus | Should -Match 'Right-click it and choose the scan entry of your antivirus'
        $script:LastStatus | Should -Match 'Do not double-click'
    }
    It 'says so, and opens nothing, when the file is gone' {
        $button = @(Get-AllButton (Get-Row $script:Finding) | Where-Object { $_.Content -eq 'Show in File Explorer' })[0]
        Remove-Item -LiteralPath $script:File -Force
        Invoke-Click $button
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAExplorerSelect -Times 0 -Exactly
        $script:LastStatus | Should -Match 'not there any more'
    }
    It 'opens nothing for a path with a quote or one that is not a full path' {
        foreach ($bad in 'relative\file.exe', 'C:\a"b\file.exe', '') {
            InModuleScope HaltLaunchApp -Parameters @{ P = $bad } { param($P) Show-HLAInExplorer -Path $P }
        }
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAExplorerSelect -Times 0 -Exactly
    }
    It 'passes the path to File Explorer as one quoted argument' {
        InModuleScope HaltLaunchApp { Get-HLAExplorerSelectArgument -Path 'C:\Some Folder\a.exe' } | Should -Be '/select,"C:\Some Folder\a.exe"'
    }
}
