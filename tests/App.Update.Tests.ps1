# The update check in the app: a card on the Dashboard, a card on the Settings screen, and a
# background check so the window never waits for the network. Nothing here goes online: the
# background check is pointed at a stand-in module under $TestDrive, and no browser is opened.

BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    Mock -ModuleName HaltLaunchApp Set-HLAStatus { }
    Mock -ModuleName HaltLaunchApp Start-HLAUrl { }

    function Get-Answer([string]$Status = 'NewerAvailable', [string]$Url = 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0') {
        $message = switch ($Status) {
            'NewerAvailable' { 'HaltLaunch 0.3.0 is available (released 2027-01-05). You have 0.2.0. Nothing was downloaded: get HaltLaunch-0.3.0.zip from ' + $Url }
            'UpToDate' { 'HaltLaunch 0.2.0 is the latest version.' }
            'NotChecked' { 'The automatic update check is switched off (the UpdateCheck setting). Run check-update to check now. You have 0.2.0.' }
            default { 'Could not check for updates: GitHub could not be reached (no connection, or it did not answer). You have 0.2.0.' }
        }
        [pscustomobject]@{ Status = $Status; Installed = '0.2.0'; Latest = $(if ($Status -eq 'NewerAvailable') { '0.3.0' } else { '' })
            Published = '2027-01-05'; ZipName = 'HaltLaunch-0.3.0.zip'; Url = $(if ($Status -eq 'NewerAvailable') { $Url } else { '' })
            Checked = (Get-Date); FromMemory = $false; Message = $message }
    }
    function Get-Card($Answer) { InModuleScope HaltLaunchApp -Parameters @{ A = $Answer } { param($A) Get-HLAUpdateCard -Result $A } }
    # A stand-in for the HaltLaunch module: its Test-HLUpdate answers at once and says how it was called.
    function Get-StandInModule([string]$Body) {
        $path = Join-Path $TestDrive ("standin-{0}.psm1" -f [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $path -Value "function Test-HLUpdate { param([switch]`$IfDue) $Body }`r`nExport-ModuleMember -Function Test-HLUpdate"
        $path
    }
    function Wait-Check {
        $deadline = (Get-Date).AddSeconds(60)
        do {
            $r = InModuleScope HaltLaunchApp { Receive-HLAUpdateCheck }
            if ($null -ne $r) { return $r }
            Start-Sleep -Milliseconds 100
        } while ((Get-Date) -lt $deadline)
        throw 'The background check did not finish.'
    }
}

AfterAll { InModuleScope HaltLaunchApp { Stop-HLAUpdateCheck } }

Describe 'Test-HLAUpdateUrl' {
    It 'accepts <Url>' -ForEach @(
        @{ Url = 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0' }, @{ Url = 'https://github.com/a-b/my.repo/releases/tag/1.2.3.4' }
    ) { InModuleScope HaltLaunchApp -Parameters @{ U = $Url } { param($U) Test-HLAUpdateUrl -Url $U } | Should -BeTrue }
    It 'refuses <Url>' -ForEach @(
        @{ Url = '' }, @{ Url = 'http://github.com/someone/haltlaunch/releases/tag/v0.3.0' }, @{ Url = 'https://github.com.evil.example/a/b/releases/tag/v1.0' },
        @{ Url = 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0?x=1' }, @{ Url = 'https://github.com/someone/haltlaunch/releases/download/v0.3.0/a.exe' },
        @{ Url = 'C:\Windows\System32\calc.exe' }, @{ Url = 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0 & calc' }, @{ Url = 'file:///C:/x' }
    ) { InModuleScope HaltLaunchApp -Parameters @{ U = $Url } { param($U) Test-HLAUpdateUrl -Url $U } | Should -BeFalse }
}

Describe 'Get-HLAUpdateCard' {
    It 'shows a newer version with its message and release page' {
        $c = Get-Card (Get-Answer)
        $c.Show | Should -BeTrue
        $c.Title | Should -Be 'HaltLaunch 0.3.0 is available'
        $c.Text | Should -Be 'Released 2027-01-05. You have 0.2.0. Nothing was downloaded: the button opens the release page in your browser, where you get HaltLaunch-0.3.0.zip yourself.'
        $c.Url | Should -Be 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0'
    }
    It 'shows nothing for <Status>' -ForEach @(@{ Status = 'UpToDate' }, @{ Status = 'CouldNotCheck' }, @{ Status = 'NotChecked' }) {
        (Get-Card (Get-Answer -Status $Status)).Show | Should -BeFalse
    }
    It 'shows nothing when there is no answer yet' {
        (InModuleScope HaltLaunchApp { Get-HLAUpdateCard -Result $null }).Show | Should -BeFalse
    }
    It 'shows the card without a button when the address is not the release page' {
        $c = Get-Card (Get-Answer -Url 'https://evil.example/x')
        $c.Show | Should -BeTrue
        $c.Url | Should -Be ''
    }
}

Describe 'Open-HLAUpdatePage' {
    It 'opens the release page' {
        InModuleScope HaltLaunchApp { Open-HLAUpdatePage -Url 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0' }
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAUrl -Times 1 -Exactly -ParameterFilter { $Url -eq 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0' }
    }
    It 'opens nothing for any other address' {
        InModuleScope HaltLaunchApp { Open-HLAUpdatePage -Url 'https://evil.example/x' }
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAUrl -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunchApp Set-HLAStatus -ParameterFilter { $Text -eq 'That is not the address of a HaltLaunch release page, so it was not opened.' }
    }
}

Describe 'The Dashboard card' {
    BeforeEach { $script:View = InModuleScope HaltLaunchApp { Import-HLAXaml -Name 'Dashboard' } }
    It 'is hidden until a newer version is known' {
        $View.FindName('UpdatePanel').Visibility | Should -Be 'Collapsed'
        InModuleScope HaltLaunchApp -Parameters @{ V = $View; A = (Get-Answer -Status 'UpToDate') } { param($V, $A) Set-HLAUpdateCard -View $V -Result $A }
        $View.FindName('UpdatePanel').Visibility | Should -Be 'Collapsed'
    }
    It 'shows the newer version and a button that opens the release page' {
        InModuleScope HaltLaunchApp -Parameters @{ V = $View; A = (Get-Answer) } { param($V, $A) Set-HLAUpdateCard -View $V -Result $A }
        $View.FindName('UpdatePanel').Visibility | Should -Be 'Visible'
        $View.FindName('UpdateTitle').Text | Should -Be 'HaltLaunch 0.3.0 is available'
        $View.FindName('UpdateText').Text | Should -Match 'Nothing was downloaded'
        $button = $View.FindName('UpdateButton')
        $button.Content | Should -Be 'Open the release page'
        $button.Visibility | Should -Be 'Visible'
        $button.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Should -Invoke -ModuleName HaltLaunchApp Start-HLAUrl -Times 1 -Exactly -ParameterFilter { $Url -eq 'https://github.com/someone/haltlaunch/releases/tag/v0.3.0' }
    }
    It 'hides again when the next answer is up to date' {
        InModuleScope HaltLaunchApp -Parameters @{ V = $View; A = (Get-Answer) } { param($V, $A) Set-HLAUpdateCard -View $V -Result $A }
        InModuleScope HaltLaunchApp -Parameters @{ V = $View; A = (Get-Answer -Status 'UpToDate') } { param($V, $A) Set-HLAUpdateCard -View $V -Result $A }
        $View.FindName('UpdatePanel').Visibility | Should -Be 'Collapsed'
    }
}

Describe 'The Updates card on the Settings screen' {
    BeforeEach { $script:View = InModuleScope HaltLaunchApp { Import-HLAXaml -Name 'Settings' } }
    It 'has a Check now button and says nothing was checked yet' {
        $View.FindName('UpdateCheckButton').Content | Should -Be 'Check now'
        InModuleScope HaltLaunchApp -Parameters @{ V = $View } { param($V) Set-HLAUpdateText -View $V -Result $null }
        $View.FindName('UpdateStatusText').Text | Should -Be 'Not checked yet in this session.'
        $View.FindName('UpdatePageButton').Visibility | Should -Be 'Collapsed'
    }
    It 'shows the message of <Status>, and the release page button only for a newer version' -ForEach @(
        @{ Status = 'NewerAvailable'; Button = 'Visible' }, @{ Status = 'UpToDate'; Button = 'Collapsed' }, @{ Status = 'CouldNotCheck'; Button = 'Collapsed' }, @{ Status = 'NotChecked'; Button = 'Collapsed' }
    ) {
        $answer = Get-Answer -Status $Status
        InModuleScope HaltLaunchApp -Parameters @{ V = $View; A = $answer } { param($V, $A) Set-HLAUpdateText -View $V -Result $A }
        $View.FindName('UpdateStatusText').Text | Should -Be $answer.Message
        $View.FindName('UpdatePageButton').Visibility | Should -Be $Button
    }
}

Describe 'The background check' {
    AfterEach { InModuleScope HaltLaunchApp { Stop-HLAUpdateCheck } }

    It 'answers nothing while no check is running' {
        InModuleScope HaltLaunchApp { Receive-HLAUpdateCheck } | Should -BeNullOrEmpty
    }
    It 'runs Test-HLUpdate in the background and hands back its answer once' {
        $module = Get-StandInModule "[pscustomobject]@{ Status = 'UpToDate'; Message = 'stand-in'; IfDue = [bool]`$IfDue }"
        (InModuleScope HaltLaunchApp -Parameters @{ M = $module } { param($M) Start-HLAUpdateCheck -ModulePath $M }) | Should -BeTrue
        $r = Wait-Check
        $r.Result.Status | Should -Be 'UpToDate'
        $r.Result.IfDue | Should -BeFalse
        $r.Manual | Should -BeTrue
        InModuleScope HaltLaunchApp { Receive-HLAUpdateCheck } | Should -BeNullOrEmpty
    }
    It 'the automatic check passes -IfDue and is not called manual' {
        $module = Get-StandInModule "[pscustomobject]@{ Status = 'UpToDate'; Message = 'stand-in'; IfDue = [bool]`$IfDue }"
        $null = InModuleScope HaltLaunchApp -Parameters @{ M = $module } { param($M) Start-HLAUpdateCheck -ModulePath $M -IfDue }
        $r = Wait-Check
        $r.Result.IfDue | Should -BeTrue
        $r.Manual | Should -BeFalse
    }
    It 'does not start a second check while one is running' {
        $module = Get-StandInModule "Start-Sleep -Seconds 3; [pscustomobject]@{ Status = 'UpToDate'; Message = 'stand-in' }"
        (InModuleScope HaltLaunchApp -Parameters @{ M = $module } { param($M) Start-HLAUpdateCheck -ModulePath $M }) | Should -BeTrue
        (InModuleScope HaltLaunchApp -Parameters @{ M = $module } { param($M) Start-HLAUpdateCheck -ModulePath $M }) | Should -BeFalse
    }
    It 'a check that breaks is told as could not check, never thrown' {
        $module = Get-StandInModule "throw 'it broke'"
        $null = InModuleScope HaltLaunchApp -Parameters @{ M = $module } { param($M) Start-HLAUpdateCheck -ModulePath $M }
        $r = Wait-Check
        $r.Result.Status | Should -Be 'CouldNotCheck'
        $r.Result.Message | Should -Be 'Could not check for updates: the check itself did not finish.'
    }
}
