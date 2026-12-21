# Task 5 of the settings plan: AlertEmailLevel and DesktopNotices.
# Nothing here sends mail or shows a notice: Send-HLAlert, Add-Type and the log are mocked,
# and the settings file is a file under $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $script:Now = Get-Date '2026-12-12T12:00:00'
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-alerts' }
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }

    function Initialize-TestSetting {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; writes to TestDrive only.')]
        param([string]$Json)
        if ($Json) { [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false)) }
        elseif (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }
    function Get-TestFinding {
        param([string]$Severity = 'Green', [string]$Title = 'ok', [string]$Source = 'test')
        [pscustomobject]@{ Id = ''; Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = $Source }
    }
    function Get-TestResult {
        param([string]$Verdict = 'Go', [object[]]$Findings = @())
        [pscustomobject]@{ Verdict = $Verdict; Summary = "$($Verdict.ToUpper()): test"; Findings = $Findings; JsonPath = ''; TextPath = 'C:\reports\x.txt' }
    }
    function Get-ResultFor {
        param([string]$Verdict)
        switch ($Verdict) {
            'Stop' { Get-TestResult -Verdict Stop -Findings @((Get-TestFinding -Severity Red -Title 'red thing'), (Get-TestFinding -Severity Amber -Title 'amber thing')) }
            'Incomplete' { Get-TestResult -Verdict Incomplete -Findings @((Get-TestFinding -Severity Gap -Title 'gap thing')) }
            'Caution' { Get-TestResult -Verdict Caution -Findings @((Get-TestFinding -Severity Amber -Title 'amber thing')) }
            default { Get-TestResult -Verdict Go -Findings @((Get-TestFinding)) }
        }
    }
}

Describe 'Get-HLAlertEmailFrom' {
    It 'is <Expected> for <Kind> when AlertEmailLevel is <Level>' -ForEach @(
        @{ Level = 'AsBuilt'; Kind = 'Download'; Expected = 'Red' }
        @{ Level = 'AsBuilt'; Kind = 'Model'; Expected = 'Amber' }
        @{ Level = 'AsBuilt'; Kind = 'WeeklyReview'; Expected = 'Red' }
        @{ Level = 'Caution'; Kind = 'Download'; Expected = 'Amber' }
        @{ Level = 'Caution'; Kind = 'Model'; Expected = 'Amber' }
        @{ Level = 'Caution'; Kind = 'WeeklyReview'; Expected = 'Amber' }
        @{ Level = 'Stop'; Kind = 'Download'; Expected = 'Red' }
        @{ Level = 'Stop'; Kind = 'Model'; Expected = 'Red' }
        @{ Level = 'Stop'; Kind = 'WeeklyReview'; Expected = 'Red' }
    ) {
        Initialize-TestSetting ('{ "AlertEmailLevel": "' + $Level + '" }')
        InModuleScope HaltLaunch -Parameters @{ K = $Kind } { Get-HLAlertEmailFrom -Kind $K } | Should -BeExactly $Expected
    }
    It 'is the as-built level with no settings file' {
        Initialize-TestSetting ''
        InModuleScope HaltLaunch { Get-HLAlertEmailFrom -Kind Model } | Should -BeExactly 'Amber'
        InModuleScope HaltLaunch { Get-HLAlertEmailFrom -Kind Download } | Should -BeExactly 'Red'
    }
}

Describe 'AlertEmailLevel in the watcher' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        function Invoke-Pass {
            , @(InModuleScope HaltLaunch -Parameters @{ S = $script:State; D = $script:Dl; N = $script:Now } { Invoke-HLWatchPass -State $S -DownloadsPath $D -Now $N })
        }
        function Add-NewDownload {
            $null = Invoke-Pass
            Set-Content -LiteralPath (Join-Path $script:Dl 'new.exe') -Value 'x'
            $null = Invoke-Pass
            Invoke-Pass
        }
        function Add-NewModel {
            $manifests = Join-Path $TestDrive ('manifests-' + [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Force -Path $manifests
            Set-Content -LiteralPath (Join-Path $manifests 'old') -Value '{}'
            $script:Models = @([pscustomobject]@{ Name = 'old:latest'; Host = 'registry.ollama.ai'; Store = 'manifests'; ManifestPath = (Join-Path $manifests 'old') })
            $null = Invoke-Pass
            Set-Content -LiteralPath (Join-Path $manifests 'new') -Value '{}'
            $script:Models += [pscustomobject]@{ Name = 'someone/new:7b'; Host = 'hf.co'; Store = 'manifests-v2'; ManifestPath = (Join-Path $manifests 'new') }
            $null = Invoke-Pass
            Invoke-Pass
        }
    }
    BeforeEach {
        $script:Dl = Join-Path $TestDrive ('dl-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Force -Path $script:Dl
        $script:State = @{}
        $script:Verdict = 'Go'
        $script:ModelVerdict = 'Go'
        $script:Models = @()
        Mock -ModuleName HaltLaunch Invoke-HLDownloadCheck { Get-ResultFor -Verdict $script:Verdict }
        Mock -ModuleName HaltLaunch Test-HLModel { Get-ResultFor -Verdict $script:ModelVerdict }
        Mock -ModuleName HaltLaunch Get-HLOllamaModel { $script:Models }
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = '' } }
    }
    It 'as built: a Caution download is not emailed, a Caution model is' {
        Initialize-TestSetting ''
        $script:Verdict = 'Caution'
        (Add-NewDownload)[0].Email | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
    }
    It 'as built: a Caution model is emailed' {
        Initialize-TestSetting ''
        $script:ModelVerdict = 'Caution'
        (Add-NewModel)[0].Email | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It
    }
    It 'Stop: sends nothing for a Caution model result' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Stop" }'
        $script:ModelVerdict = 'Caution'
        $rows = Add-NewModel
        $rows[0].Verdict | Should -Be 'Caution'
        $rows[0].Email | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
    }
    It 'Stop: still emails a Stop download' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Stop" }'
        $script:Verdict = 'Stop'
        (Add-NewDownload)[0].Email | Should -BeTrue
    }
    It 'Caution: emails an Incomplete download' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        $script:Verdict = 'Incomplete'
        (Add-NewDownload)[0].Email | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Subject -match 'INCOMPLETE' -and $Body -match '\[NOT CHECKED\] gap thing' }
    }
    It 'Caution: emails a Caution download' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        $script:Verdict = 'Caution'
        (Add-NewDownload)[0].Email | Should -BeTrue
    }
}

Describe 'AlertEmailLevel in the weekly review' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-alerts' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { Get-ResultFor -Verdict Go }
    }
    BeforeEach {
        $script:Lockdown = 'Go'
        $script:MailWorks = $true
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { Get-ResultFor -Verdict $script:Lockdown }
        Mock -ModuleName HaltLaunch Send-HLAlert {
            [pscustomobject]@{ Sent = $script:MailWorks; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = $(if ($script:MailWorks) { '' } else { 'no connection' }) }
        }
    }

    It 'as built: an amber-only review sends nothing' {
        Initialize-TestSetting ''
        $script:Lockdown = 'Caution'
        $r = Invoke-HLWeeklyReview -PassThru
        $r.EmailSent | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Title -eq 'No email was sent: nothing is red' }).Count | Should -Be 1
    }
    It 'Caution: sends its one email for an amber-only review' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        $script:Lockdown = 'Caution'
        $r = Invoke-HLWeeklyReview -PassThru
        $r.EmailSent | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Body -match '\[AMBER\] lockdown-audit: amber thing' }
    }
    It 'Caution: sends its one email for a NOT CHECKED finding' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        $script:Lockdown = 'Incomplete'
        $r = Invoke-HLWeeklyReview -PassThru
        $r.EmailSent | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Body -match '\[NOT CHECKED\] lockdown-audit: gap thing' }
    }
    It 'Caution: sends nothing when nothing needs a look' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        $r = Invoke-HLWeeklyReview -PassThru
        $r.EmailSent | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
    }
    It 'Caution: a red review still says STOP and is one email' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        $script:Lockdown = 'Stop'
        $null = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Subject -match 'STOP' -and $Body -match '\[RED\] lockdown-audit: red thing' }
    }
    It 'Stop: a red review is emailed' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Stop" }'
        $script:Lockdown = 'Stop'
        (Invoke-HLWeeklyReview -PassThru).EmailSent | Should -BeTrue
    }
    It 'when the email fails, the weekly review notice is shown even with notices off' {
        Initialize-TestSetting '{ "DesktopNotices": false }'
        $script:Lockdown = 'Stop'
        $script:MailWorks = $false
        $null = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Always }
    }
}

Describe 'the weekly review notice when the email fails follows what was found' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-alerts2' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding { Get-TestFinding }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { Get-ResultFor -Verdict Go }
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $false; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = 'no connection' } }
    }

    It 'says CAUTION with the amber count, never STOP with 0 red findings' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { Get-ResultFor -Verdict Caution }
        $null = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter {
            $Title -eq 'HaltLaunch weekly review: CAUTION' -and $Text -match '^1 amber or overridden finding\(s\), and the alert email could not be sent' -and $Text -notmatch '0 red'
        }
    }

    It 'says INCOMPLETE for a NOT CHECKED item' {
        Initialize-TestSetting '{ "AlertEmailLevel": "Caution" }'
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { Get-ResultFor -Verdict Incomplete }
        $null = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter {
            $Title -eq 'HaltLaunch weekly review: INCOMPLETE' -and $Text -match '1 NOT CHECKED item\(s\)'
        }
    }

    It 'still says STOP with the red count when something is red' {
        Initialize-TestSetting ''
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { Get-ResultFor -Verdict Stop }
        $null = Invoke-HLWeeklyReview -PassThru
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter {
            $Title -eq 'HaltLaunch weekly review: STOP' -and $Text -match '^1 red finding\(s\), and the alert email could not be sent'
        }
    }
}

Describe 'DesktopNotices' {
    BeforeAll {
        # Reaching Add-Type means the notice would have been shown: it is blocked, and the
        # function logs that it could not show it.
        Mock -ModuleName HaltLaunch Add-Type { throw 'blocked in test' }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
    }
    It 'tries to show a notice by default' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Initialize-TestSetting ''
        InModuleScope HaltLaunch { Show-HLDesktopNotice -Title 't' -Text 'x' }
        Should -Invoke -ModuleName HaltLaunch Add-Type -Times 1 -Scope It
    }
    It 'shows nothing and logs it when the setting is off' {
        Initialize-TestSetting '{ "DesktopNotices": false }'
        InModuleScope HaltLaunch { Show-HLDesktopNotice -Title 't' -Text 'x' }
        Should -Invoke -ModuleName HaltLaunch Add-Type -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Write-HLAutomationLog -Times 1 -Exactly -Scope It -ParameterFilter { $Message -match 'notice not shown \(DesktopNotices is off\)' }
    }
    It 'shows a notice marked -Always even when the setting is off' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Initialize-TestSetting '{ "DesktopNotices": false }'
        InModuleScope HaltLaunch { Show-HLDesktopNotice -Title 't' -Text 'x' -Always }
        Should -Invoke -ModuleName HaltLaunch Add-Type -Times 1 -Scope It
    }

    Context 'the callers' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        }
        BeforeEach {
            Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $script:MailWorks; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = $(if ($script:MailWorks) { '' } else { 'no connection' }) } }
            $script:MailWorks = $true
        }
        It 'a STOP notice is not forced while mail works' {
            Initialize-TestSetting ''
            $null = InModuleScope HaltLaunch -Parameters @{ R = (Get-ResultFor -Verdict Stop) } { Send-HLFindingAlert -What 'a.exe' -Result $R -Now (Get-Date) }
            Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { -not $Always }
        }
        It 'a STOP is never silent: with mail broken the notice is forced' {
            Initialize-TestSetting '{ "DesktopNotices": false }'
            $script:MailWorks = $false
            $null = InModuleScope HaltLaunch -Parameters @{ R = (Get-ResultFor -Verdict Stop) } { Send-HLFindingAlert -What 'a.exe' -Result $R -Now (Get-Date) }
            Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Always -and $Text -match 'could NOT be sent' }
        }
        It 'a check that failed is always announced' {
            Initialize-TestSetting '{ "DesktopNotices": false }'
            $null = InModuleScope HaltLaunch { Invoke-HLWatchItem -What 'new download a.exe' -Path 'C:\x\a.exe' -Kind installer -Check { throw 'scanner broke' } }
            Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Always -and $Title -match 'could not check' }
        }
    }
}
