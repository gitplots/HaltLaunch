# Task 9 of the settings/overrides plan: sandbox mode and the known-malware question.
# Nothing here touches this PC: the sandbox, override and settings files and the reports are
# under $TestDrive, the machine kind comes from mocked Get-HLComputerSystem / Get-HLCurrentUserName,
# and nothing is installed (Install-HLRepoDependency, Install-HLPipPackage and Invoke-HLSafeChain
# are mocked).

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests are about what is stored and when, not about the system's password store. On Linux
    # and macOS a made-up key stands in for the one HaltLaunch keeps there, for the test only;
    # tests\SecretStore.Tests.ps1 covers the password store itself, and the refusal without one.
    Mock -ModuleName HaltLaunch Test-HLSecretStore { $true }
    Mock -ModuleName HaltLaunch Get-HLStoreKey { , ([byte[]](1..32)) }
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Reports = Join-Path $TestDrive 'reports'
    $script:Accepted = Join-Path $TestDrive 'accepted.json'
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $script:OverrideFile = Join-Path $TestDrive 'data\overrides.dpapi'
    $script:SandboxFile = Join-Path $TestDrive 'data\sandbox-mode.dpapi'
    $script:Mode = 'Red'
    $script:Machine = 'VM'
    $script:Answers = @{}
    $script:Asked = New-Object System.Collections.Generic.List[string]
    $script:Typed = New-Object System.Collections.Generic.List[string]
    $script:TypedText = New-Object System.Collections.Generic.List[string]
    $script:MailBodies = New-Object System.Collections.Generic.List[string]
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')

    Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
    Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:Accepted }
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLOverridePath { $script:OverrideFile }
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { $script:SandboxFile }
    Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data' }
    Mock -ModuleName HaltLaunch Get-HLComputerName { 'TESTPC' }
    Mock -ModuleName HaltLaunch Get-HLCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
    Mock -ModuleName HaltLaunch Get-HLCurrentUserName { 'tester' }
    Mock -ModuleName HaltLaunch Get-HLComputerSystem {
        switch ($script:Machine) {
            'VM' { [pscustomobject]@{ Manufacturer = 'Microsoft Corporation'; Model = 'Virtual Machine' } }
            'Physical' { [pscustomobject]@{ Manufacturer = 'Dell Inc.'; Model = 'Test Tower 1' } }
            'Unknown' { throw 'cannot read' }
        }
    }
    Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
    Mock -ModuleName HaltLaunch Get-HLAntivirusScanFinding { }
    Mock -ModuleName HaltLaunch Get-HLOsvFinding { }
    Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { }
    Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
    Mock -ModuleName HaltLaunch Install-HLRepoDependency {
        [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'install step ran'; Detail = ''; Advice = ''; Source = 'Install dependencies' }
    }
    Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
    Mock -ModuleName HaltLaunch Invoke-HLSafeChain { throw 'Safe Chain must not run in these tests' }
    Mock -ModuleName HaltLaunch Send-HLAlert { $script:MailBodies.Add($Body); [pscustomobject]@{ Sent = $true; Problem = ''; Recipient = 'me@example.com' } }
    Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
    Mock -ModuleName HaltLaunch Write-HLAutomationLog { }

    # The real Confirm-HLContinue and Confirm-HLTypedPhrase run; only the answers come from this handler.
    # $script:Answers maps a question kind to $true/$false: 'yesno' for yes/no questions, or the phrase.
    $script:Handler = {
        param($Question, $GivesUp, $Phrase)
        if ($Phrase) {
            $script:Typed.Add($Phrase); $script:TypedText.Add("$Question | $GivesUp")
            if ($script:Answers[$Phrase] -eq $true) { $Phrase } else { 'no' }
        }
        else { $script:Asked.Add($Question); ($script:Answers['yesno'] -eq $true) }
    }
    Mock -ModuleName HaltLaunch Get-HLReadmeFinding {
        InModuleScope HaltLaunch -Parameters @{ Mode = $script:Mode } {
            param($Mode)
            $red = { param($id, $title) New-HLFinding -Severity Red -Source 'README' -Title $title -Id $id | Add-HLFindingFingerprint -Parts @($id) }
            switch ($Mode) {
                'Red' { & $red 'test-red-1' 'red one' }
                'TwoReds' { & $red 'test-red-1' 'red one'; & $red 'test-red-2' 'red two' }
                'Malware' { & $red 'test-mal-1' 'malware one' | Set-HLKnownMalware }
                'TwoMalware' { & $red 'test-mal-1' 'malware one' | Set-HLKnownMalware; & $red 'test-mal-2' 'malware two' | Set-HLKnownMalware }
                'RedAndMalware' { & $red 'test-red-1' 'red one'; & $red 'test-mal-1' 'malware one' | Set-HLKnownMalware }
                'RedAndGap' { & $red 'test-red-1' 'red one'; New-HLFinding -Severity Gap -Source 'README' -Title 'a test gap' -Id 'test-gap-1' }
                'Green' { New-HLFinding -Severity Green -Source 'README' -Title 'fine' }
            }
        }
    }

    function Initialize-TestRepo([string]$Name = 'repo', [switch]$WithPackage) {
        $root = Join-Path $TestDrive $Name
        $null = New-Item -ItemType Directory -Path $root -Force
        [IO.File]::WriteAllText((Join-Path $root 'a.txt'), 'x')
        if ($WithPackage) { [IO.File]::WriteAllText((Join-Path $root 'package.json'), '{}') }
        $root
    }
    function Initialize-TestSandbox {
        param([datetime]$Made = (Get-Date).AddMinutes(-1), [datetime]$Expires = (Get-Date).AddDays(7), [string]$Computer = 'TESTPC',
            [string]$Sid = 'S-1-5-21-1-2-3-1001', [switch]$Plain, [string]$Raw = '')
        InModuleScope HaltLaunch -Parameters @{ Made = $Made; Expires = $Expires; Computer = $Computer; Sid = $Sid; Plain = [bool]$Plain; Raw = $Raw } {
            param($Made, $Expires, $Computer, $Sid, $Plain, $Raw)
            $path = Get-HLSandboxModePath
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force
            $json = [ordered]@{ computer = $Computer; userSid = $Sid; made = $Made.ToUniversalTime().ToString('o'); expires = $Expires.ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress
            $text = if ($Raw) { $Raw } elseif ($Plain) { $json } else { Protect-HLText -Text $json }
            [IO.File]::WriteAllText($path, $text)
        }
    }
    function Get-TestSandbox { InModuleScope HaltLaunch { Get-HLSandboxMode } }
    function Get-Result($Output) { $Output | Where-Object { $_ -is [pscustomobject] -and $null -ne $_.PSObject.Properties['Verdict'] } | Select-Object -First 1 }
    function Get-InfoText($Output) { ($Output | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData }) -join "`n" }
    function Get-StampFinding($Result) { , @($Result.Findings | Where-Object { $_.Source -eq 'Sandbox mode' }) }
    function Initialize-Case {
        foreach ($f in $script:Accepted, $script:SettingsFile, $script:OverrideFile, $script:SandboxFile) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
        if (Test-Path -LiteralPath $script:Reports) { Remove-Item -LiteralPath $script:Reports -Recurse -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $script:Mode = 'Red'
        $script:Machine = 'VM'
        $script:Answers = @{}
        $script:Asked.Clear()
        $script:Typed.Clear()
        $script:TypedText.Clear()
        $script:MailBodies.Clear()
        Set-HLConfirmHandler -Handler $script:Handler
    }
}

AfterAll { Set-HLConfirmHandler }

Describe 'Get-HLSandboxMode' {
    BeforeEach { Initialize-Case }

    It 'is off with no file, says nothing is wrong, and does not look at the hardware' {
        $mode = Get-TestSandbox
        $mode.Active | Should -BeFalse
        $mode.Problem | Should -Be ''
        $mode.MachineKind | Should -Be ''
        Should -Invoke -ModuleName HaltLaunch Get-HLComputerSystem -Times 0 -Exactly
    }

    It 'is on for a usable declaration, with Made, Expires and the machine kind' {
        Initialize-TestSandbox
        $mode = Get-TestSandbox
        $mode.Active | Should -BeTrue
        $mode.MachineKind | Should -Be 'VirtualMachine'
        $mode.Expires | Should -BeGreaterThan (Get-Date).ToUniversalTime()
        $mode.Made | Should -BeLessThan (Get-Date).ToUniversalTime()
    }

    It 'is off when <Name>' -ForEach @(
        @{ Name = 'it has expired'; Arguments = @{ Made = (Get-Date).AddDays(-8); Expires = (Get-Date).AddDays(-1) }; Problem = $false }
        @{ Name = 'it was made in the future'; Arguments = @{ Made = (Get-Date).AddDays(3); Expires = (Get-Date).AddDays(5) }; Problem = $true }
        @{ Name = 'it lasts longer than 30 days'; Arguments = @{ Made = (Get-Date).AddMinutes(-1); Expires = (Get-Date).AddDays(40) }; Problem = $true }
        @{ Name = 'it was made on another computer'; Arguments = @{ Computer = 'OTHERPC' }; Problem = $true }
        @{ Name = 'it was made for another account'; Arguments = @{ Sid = 'S-1-5-21-9-9-9-500' }; Problem = $true }
        @{ Name = 'it is a plain-text file'; Arguments = @{ Plain = $true }; Problem = $true }
        @{ Name = 'it is nonsense'; Arguments = @{ Raw = 'hello' }; Problem = $true }
    ) {
        Initialize-TestSandbox @Arguments
        $mode = Get-TestSandbox
        $mode.Active | Should -BeFalse
        ([bool]$mode.Problem) | Should -Be $Problem
    }
}

Describe 'Enable-HLSandboxMode and Disable-HLSandboxMode' {
    BeforeEach { Initialize-Case }

    It 'refuses when unattended and stores nothing' {
        $script:Answers['this machine is a throwaway sandbox'] = $true
        $result = InModuleScope HaltLaunch { Invoke-HLUnattended -Script { Enable-HLSandboxMode 3>$null } }
        $result | Should -BeFalse
        Test-Path -LiteralPath $script:SandboxFile | Should -BeFalse
        $script:Typed.Count | Should -Be 0
    }

    It 'stores nothing on a wrong phrase' {
        InModuleScope HaltLaunch { Enable-HLSandboxMode 3>$null } | Should -BeFalse
        Test-Path -LiteralPath $script:SandboxFile | Should -BeFalse
        $script:Typed.Count | Should -Be 1
        $script:Typed[0] | Should -Be 'this machine is a throwaway sandbox'
    }

    It 'asks once in a virtual machine and lasts SandboxDays' {
        $script:Answers['this machine is a throwaway sandbox'] = $true
        [IO.File]::WriteAllText($script:SettingsFile, '{"SandboxDays":3}')
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $now = Get-Date
        InModuleScope HaltLaunch -Parameters @{ Now = $now } { param($Now) Enable-HLSandboxMode -Now $Now 6>$null } | Should -BeTrue
        $script:Typed.Count | Should -Be 1
        $script:TypedText[0] | Should -Match 'STOP'
        $mode = Get-TestSandbox
        $mode.Active | Should -BeTrue
        [math]::Round(($mode.Expires - $now.ToUniversalTime()).TotalDays, 1) | Should -Be 3
    }

    It 'asks once in Windows Sandbox' {
        $script:Answers['this machine is a throwaway sandbox'] = $true
        Mock -ModuleName HaltLaunch Get-HLCurrentUserName { 'WDAGUtilityAccount' }
        InModuleScope HaltLaunch { Enable-HLSandboxMode 6>$null } | Should -BeTrue
        $script:Typed.Count | Should -Be 1
    }

    It 'asks a second time on <Machine>, saying it looks like a normal PC with real files' -ForEach @(
        @{ Machine = 'Physical' }
        @{ Machine = 'Unknown' }
    ) {
        $script:Machine = $Machine
        $script:Answers['this machine is a throwaway sandbox'] = $true
        InModuleScope HaltLaunch { Enable-HLSandboxMode 6>$null } | Should -BeTrue
        $script:Typed.Count | Should -Be 2
        $script:TypedText[1] | Should -Match 'This looks like a normal PC with your real files'
        (Get-TestSandbox).Active | Should -BeTrue
    }

    It 'stores nothing when the second phrase on a normal PC is wrong' {
        $script:Machine = 'Physical'

        Set-HLConfirmHandler -Handler {
            param($Question, $GivesUp, $Phrase)
            $null = $GivesUp
            $script:Typed.Add($Phrase)
            if ($Question -match 'normal PC') { 'no' } else { $Phrase }
        }
        InModuleScope HaltLaunch { Enable-HLSandboxMode 3>$null 6>$null } | Should -BeFalse
        $script:Typed.Count | Should -Be 2
        Test-Path -LiteralPath $script:SandboxFile | Should -BeFalse
    }

    It 'turning it off removes it, and says whether it was on' {
        Initialize-TestSandbox
        InModuleScope HaltLaunch { Disable-HLSandboxMode } | Should -BeTrue
        (Get-TestSandbox).Active | Should -BeFalse
        InModuleScope HaltLaunch { Disable-HLSandboxMode } | Should -BeFalse
    }
}

Describe 'the stamp' {
    BeforeEach { Initialize-Case }

    It 'is nowhere when there is no sandbox file and no override file' {
        $script:Mode = 'Green'
        $out = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>&1
        $result = Get-Result $out
        $result.Verdict | Should -Be 'Go'
        @($result.Findings | Where-Object { $_.Source -in 'Sandbox mode', 'Overrides' }).Count | Should -Be 0
        (Get-InfoText $out) | Should -Not -Match 'SANDBOX MODE'
        (Get-Content -Raw -LiteralPath $result.TextPath) | Should -Not -Match 'SANDBOX'
        (Get-Content -Raw -LiteralPath $result.JsonPath) | Should -Not -Match 'sandboxMode'
        Should -Invoke -ModuleName HaltLaunch Get-HLComputerSystem -Times 0 -Exactly
    }

    It 'shows in the console, the .txt, the .json and the findings, and the verdict stays GO' {
        $script:Mode = 'Green'
        Initialize-TestSandbox
        $out = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>&1
        $result = Get-Result $out
        $result.Verdict | Should -Be 'Go'
        $stamp = Get-StampFinding $result
        $stamp.Count | Should -Be 1
        $stamp[0].Severity | Should -Be 'Info'
        $stamp[0].Title | Should -Match '^SANDBOX MODE is on for this machine until \d{4}-\d{2}-\d{2}$'
        (Get-InfoText $out) | Should -Match '(?m)^SANDBOX MODE until \d{4}-\d{2}-\d{2}\r?$'
        (Get-Content -Raw -LiteralPath $result.TextPath) | Should -Match '(?m)^SANDBOX MODE until \d{4}-\d{2}-\d{2}\s*$'
        $json = Get-Content -Raw -LiteralPath $result.JsonPath | ConvertFrom-Json
        $json.sandboxMode.active | Should -BeTrue
        $json.sandboxMode.until | Should -Match '^\d{4}-\d{2}-\d{2}$'
        $json.verdict | Should -Be 'Go'
    }

    It 'does not change the verdict or hide a finding when there is a STOP' {
        Initialize-TestSandbox
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
        $result.Verdict | Should -Be 'Stop'
        @($result.Findings | Where-Object Severity -eq 'Red').Count | Should -Be 1
    }

    It 'is added once per result however often Add-HLSettingFinding runs' {
        Initialize-TestSandbox
        $count = InModuleScope HaltLaunch {
            $list = @(New-HLFinding -Severity Green -Source 'x' -Title 'g')
            $once = @(Add-HLSettingFinding -Findings $list)
            $twice = @(Add-HLSettingFinding -Findings $once)
            @($twice | Where-Object { $_.Source -eq 'Sandbox mode' }).Count
        }
        $count | Should -Be 1
    }

    It 'goes when sandbox mode is turned off' {
        $script:Mode = 'Green'
        Initialize-TestSandbox
        InModuleScope HaltLaunch { $null = Disable-HLSandboxMode }
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
        (Get-StampFinding $result).Count | Should -Be 0
    }

    It 'is not shown for an expired or copied file' {
        $script:Mode = 'Green'
        Initialize-TestSandbox -Computer 'OTHERPC'
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
        (Get-StampFinding $result).Count | Should -Be 0
        $result.Verdict | Should -Be 'Go'
    }

    It 'is in the alert email body' {
        Initialize-TestSandbox
        InModuleScope HaltLaunch {
            $red = New-HLFinding -Severity Red -Source 's' -Title 'a red' -Id 'x-1'
            $verdict = Get-HLVerdict -Findings @($red)
            $result = [pscustomobject]@{ Verdict = $verdict.Verdict; Summary = $verdict.Summary; Findings = @($red); TextPath = '' }
            $null = Send-HLFindingAlert -What 'setup.exe' -Result $result
        }
        $script:MailBodies.Count | Should -Be 1
        $script:MailBodies[0] | Should -Match 'SANDBOX MODE until \d{4}-\d{2}-\d{2}'
    }

    It 'is not in the alert email body when off' {
        InModuleScope HaltLaunch {
            $red = New-HLFinding -Severity Red -Source 's' -Title 'a red' -Id 'x-1'
            $verdict = Get-HLVerdict -Findings @($red)
            $result = [pscustomobject]@{ Verdict = $verdict.Verdict; Summary = $verdict.Summary; Findings = @($red); TextPath = '' }
            $null = Send-HLFindingAlert -What 'setup.exe' -Result $result
        }
        $script:MailBodies[0] | Should -Not -Match 'SANDBOX'
    }

    It 'is in the weekly review (findings, report and email)' {
        Initialize-TestSandbox
        $quiet = { [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'quiet'; Detail = ''; Advice = ''; Source = 'x' } }
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit {
            [pscustomobject]@{ Verdict = 'Stop'; Summary = 's'; JsonPath = ''; TextPath = ''; Findings = @([pscustomobject]@{ Id = 'r-1'; Severity = 'Red'; Title = 'weekly red'; Detail = ''; Advice = ''; Source = 'lockdown-audit' }) }
        }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @(); JsonPath = ''; TextPath = '' } }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding $quiet
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding $quiet
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding $quiet
        Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding $quiet
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        $r = Invoke-HLWeeklyReview -PassThru
        (Get-StampFinding $r).Count | Should -Be 1
        (Get-Content -Raw -LiteralPath $r.TextPath) | Should -Match 'SANDBOX MODE until'
        $script:MailBodies.Count | Should -Be 1
        $script:MailBodies[0] | Should -Match 'SANDBOX MODE until'
    }

    It 'is on the dashboard data and in the dashboard page' {
        Initialize-TestSandbox
        $script:Mode = 'Green'
        $null = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null
        $data = Get-HLDashboardData -ReportRoot $script:Reports
        $data.SandboxMode.Active | Should -BeTrue
        $page = Join-Path $TestDrive 'dash.html'
        $null = Show-HLDashboard -ReportRoot $script:Reports -OutFile $page -NoOpen 6>$null
        (Get-Content -Raw -LiteralPath $page) | Should -Match 'SANDBOX MODE until \d{4}-\d{2}-\d{2}'
    }

    It 'is not on the dashboard when off' {
        $script:Mode = 'Green'
        $null = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null
        $data = Get-HLDashboardData -ReportRoot $script:Reports
        $data.SandboxMode.Active | Should -BeFalse
        $page = Join-Path $TestDrive 'dash-off.html'
        $null = Show-HLDashboard -ReportRoot $script:Reports -OutFile $page -NoOpen 6>$null
        (Get-Content -Raw -LiteralPath $page) | Should -Not -Match 'SANDBOX MODE'
    }
}

Describe 'the unusable override store' {
    BeforeEach { Initialize-Case }

    It 'gives one Amber on a result, once per source, and nothing when there is no file' {
        $script:Mode = 'Green'
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
        @($result.Findings | Where-Object { $_.Source -eq 'Overrides' }).Count | Should -Be 0
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:OverrideFile) -Force
        [IO.File]::WriteAllText($script:OverrideFile, 'not a protected file')
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
        $amber = @($result.Findings | Where-Object { $_.Source -eq 'Overrides' })
        $amber.Count | Should -Be 1
        $amber[0].Severity | Should -Be 'Amber'
        $result.Verdict | Should -Be 'Caution'
        $again = InModuleScope HaltLaunch {
            $list = @(New-HLFinding -Severity Green -Source 'x' -Title 'g')
            @(Add-HLSettingFinding -Findings @(Add-HLSettingFinding -Findings $list) | Where-Object { $_.Source -eq 'Overrides' }).Count
        }
        $again | Should -Be 1
    }
}

Describe 'the install gate in sandbox mode' {
    BeforeEach {
        Initialize-Case
        Initialize-TestSandbox
        $script:Root = Initialize-TestRepo -WithPackage
    }

    It 'refuses outright when sandbox mode is off, as before' {
        Remove-Item -LiteralPath $script:SandboxFile -Force
        $script:Answers['yesno'] = $true
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        @($r.Findings | Where-Object Title -match 'not installed because there are red findings').Count | Should -Be 1
    }

    It 'asks ONE question for two Reds, naming both, and installs on yes' {
        $script:Mode = 'TwoReds'
        $script:Answers['yesno'] = $true
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 1
        $script:Asked[0] | Should -Match 'red one'
        $script:Asked[0] | Should -Match 'red two'
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
        @($r.Findings | Where-Object Title -match '^You said yes to installing in SANDBOX MODE despite: red one; red two').Count | Should -Be 1
        $r.Verdict | Should -Be 'Stop'
        @($r.Findings | Where-Object Severity -eq 'Red').Count | Should -Be 2
    }

    It 'installs nothing on no' {
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        @($r.Findings | Where-Object Title -match 'went ahead').Count | Should -Be 0
        @($r.Findings | Where-Object Title -match 'Nothing was installed').Count | Should -Be 1
    }

    It 'installs nothing and asks nothing typed when unattended' {
        $script:Answers['yesno'] = $true
        $script:Answers['install known malware in this sandbox'] = $true
        $script:Mode = 'RedAndMalware'
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 0
        $script:Typed.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0 -Exactly
    }

    It 'asks about known malware separately, with its own phrase, saying Safe Chain still runs' {
        $script:Mode = 'RedAndMalware'
        $script:Answers['yesno'] = $true
        $script:Answers['install known malware in this sandbox'] = $true
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 1
        $script:Asked[0] | Should -Match 'red one'
        $script:Asked[0] | Should -Not -Match 'malware one'
        $script:Typed.Count | Should -Be 1
        $script:Typed[0] | Should -Be 'install known malware in this sandbox'
        $script:TypedText[0] | Should -Match 'malware one'
        $script:TypedText[0] | Should -Match 'KNOWN MALWARE'
        $script:TypedText[0] | Should -Match 'Safe Chain'
        $script:TypedText[0] | Should -Match 'block'
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
        @($r.Findings | Where-Object Title -match '^You said yes to installing in SANDBOX MODE').Count | Should -Be 1
    }

    It 'asks one typed question per known-malware finding' {
        $script:Mode = 'TwoMalware'
        $script:Answers['install known malware in this sandbox'] = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Typed.Count | Should -Be 2
        $script:TypedText[0] | Should -Match 'malware one'
        $script:TypedText[1] | Should -Match 'malware two'
        $script:Asked.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
    }

    It 'stops at the first wrong phrase for known malware and installs nothing' {
        $script:Mode = 'TwoMalware'
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Typed.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
    }

    It 'installs nothing when the Red question is yes but the malware phrase is wrong' {
        $script:Mode = 'RedAndMalware'
        $script:Answers['yesno'] = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
    }

    It 'does not offer known malware on <Machine>, asks nothing, and says why' -ForEach @(
        @{ Machine = 'Physical' }
        @{ Machine = 'Unknown' }
    ) {
        $script:Machine = $Machine
        $script:Mode = 'RedAndMalware'
        $script:Answers['yesno'] = $true
        $script:Answers['install known malware in this sandbox'] = $true
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 0
        $script:Typed.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        $why = @($r.Findings | Where-Object { $_.Severity -eq 'Info' -and $_.Source -eq 'Install dependencies' })
        $why.Count | Should -Be 1
        $why[0].Title | Should -Match 'known malware'
        $why[0].Title | Should -Match 'virtual machine or Windows Sandbox'
        $r.Verdict | Should -Be 'Stop'
    }

    It 'offers known malware in Windows Sandbox' {
        Mock -ModuleName HaltLaunch Get-HLCurrentUserName { 'WDAGUtilityAccount' }
        $script:Mode = 'Malware'
        $script:Answers['install known malware in this sandbox'] = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Typed.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
    }

    It 'still refuses -Override on known malware in sandbox mode, and stores nothing' {
        $script:Mode = 'Malware'
        $out = Invoke-HLRepositoryScan -Path $script:Root -Override test-mal-1 -Reason 'why' -PassThru 3>&1 6>$null
        (@($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { [string]$_.Message }) -join ' ') | Should -Match 'known malware'
        Test-Path -LiteralPath $script:OverrideFile | Should -BeFalse
        $script:Typed.Count | Should -Be 0
    }

    It 'says nothing about going ahead when the STOP answer is yes but the NOT CHECKED answer is no' {
        $script:Mode = 'RedAndGap'
        $script:Answers['yesno'] = $true
        Mock -ModuleName HaltLaunch Confirm-HLInstallAfterNotChecked { $false }
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        @($r.Findings | Where-Object Title -match 'went ahead').Count | Should -Be 0
        @($r.Findings | Where-Object Title -match '^You said yes to installing in SANDBOX MODE').Count | Should -Be 1
        @($r.Findings | Where-Object Title -match 'Nothing was installed').Count | Should -Be 1
    }

    It 'gives the yes note plus the install findings when the install really ran' {
        $script:Mode = 'Red'
        $script:Answers['yesno'] = $true
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
        @($r.Findings | Where-Object Title -match '^You said yes to installing in SANDBOX MODE despite: red one').Count | Should -Be 1
        @($r.Findings | Where-Object Title -eq 'install step ran').Count | Should -Be 1
        @($r.Findings | Where-Object Title -match 'went ahead|Nothing was installed').Count | Should -Be 0
    }

    It 'says you said yes and Safe Chain still blocked the package' {
        $script:Mode = 'Malware'
        $script:Answers['install known malware in this sandbox'] = $true
        Mock -ModuleName HaltLaunch Install-HLRepoDependency {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'Install dependencies' -Title 'Safe Chain BLOCKED evilpkg@1.0.0: it is on the malware feed' | Set-HLKnownMalware }
        }
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        @($r.Findings | Where-Object Title -eq 'You said yes; Safe Chain still blocked evilpkg@1.0.0').Count | Should -Be 1
        @($r.Findings | Where-Object Title -match 'went ahead').Count | Should -Be 0
    }

    It 'says why nothing was installed when the install step throws after a yes' {
        $script:Mode = 'Red'
        $script:Answers['yesno'] = $true
        Mock -ModuleName HaltLaunch Install-HLRepoDependency { throw 'disk full' }
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        @($r.Findings | Where-Object Title -match 'went ahead').Count | Should -Be 0
        @($r.Findings | Where-Object Title -match '^Nothing was installed after your yes').Count | Should -Be 1
    }

    It 'asks the NOT CHECKED question after the STOP question, unchanged' {
        $script:Mode = 'RedAndGap'
        $script:Answers['yesno'] = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 2
        $script:Asked[0] | Should -Match 'red one'
        $script:Asked[1] | Should -Be 'Some checks could not run: a test gap. Install anyway?'
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
    }

    It 'does not ask the NOT CHECKED question after a No to the STOP question' {
        $script:Mode = 'RedAndGap'
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 6>$null)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
    }
}

Describe 'check-pip in sandbox mode' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLPyPiPackage { [pscustomobject]@{ Name = 'demo'; LatestVersion = '1.0.0'; Versions = @{ '1.0.0' = 1 } } }
        Mock -ModuleName HaltLaunch Get-HLPipNameFinding { }
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { }
        Mock -ModuleName HaltLaunch Get-HLPipAgeFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'PyPI' -Title 'a pip red' -Id 'pip-test-red' | Add-HLFindingFingerprint -Parts @('demo==1.0.0') }
        }
        Mock -ModuleName HaltLaunch Install-HLPipPackage {
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'install step ran'; Detail = ''; Advice = ''; Source = 'Install' }
        }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
    }
    BeforeEach { Initialize-Case; Initialize-TestSandbox }

    It 'asks once and installs on yes' {
        $script:Answers['yesno'] = $true
        $r = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 1 -Exactly
        @($r.Findings | Where-Object Title -match '^You said yes to installing in SANDBOX MODE despite: a pip red').Count | Should -Be 1
        $r.Verdict | Should -Be 'Stop'
    }

    It 'says Safe Chain still blocked the package after a yes, and never says it went ahead' {
        $script:Answers['yesno'] = $true
        Mock -ModuleName HaltLaunch Install-HLPipPackage {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'Install' -Title 'Safe Chain blocked the install' -Detail 'demo 1.0.0: MalwareFeed' | Set-HLKnownMalware }
        }
        $r = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru)
        @($r.Findings | Where-Object Title -eq 'You said yes; Safe Chain still blocked demo 1.0.0').Count | Should -Be 1
        @($r.Findings | Where-Object Title -match 'went ahead').Count | Should -Be 0
    }

    It 'installs nothing on no or when unattended' {
        $null = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru)
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        $script:Answers['yesno'] = $true
        $null = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru)
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly
    }
}

Describe 'the wrong-mail-server Amber on a result' {
    BeforeEach { Initialize-Case }

    It 'rides on a command result exactly once, and not when the servers match' {
        $script:Mode = 'Green'
        $secure = New-Object securestring
        foreach ($char in 'abcdefghijklmnop'.ToCharArray()) { $secure.AppendChar($char) }
        InModuleScope HaltLaunch -Parameters @{ Secure = $secure } { param($Secure) Set-HLSecret -Name GmailAppPassword -Value $Secure -Confirm:$false }
        try {
            $r = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
            @($r.Findings | Where-Object Title -match 'Alert emails are OFF').Count | Should -Be 0
            [IO.File]::WriteAllText($script:SettingsFile, '{ "MailServer": "mail.example.org" }')
            $r = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 6>$null)
            $amber = @($r.Findings | Where-Object Title -match 'Alert emails are OFF')
            $amber.Count | Should -Be 1
            $amber[0].Severity | Should -Be 'Amber'
            $r.Verdict | Should -Be 'Caution'
            $again = InModuleScope HaltLaunch {
                $list = @(New-HLFinding -Severity Green -Source 'x' -Title 'g')
                @(Add-HLSettingFinding -Findings @(Add-HLSettingFinding -Findings $list) | Where-Object { $_.Title -match 'Alert emails are OFF' }).Count
            }
            $again | Should -Be 1
        }
        finally {
            InModuleScope HaltLaunch { Remove-HLSecret -Name GmailAppPassword -Confirm:$false }
        }
    }
}
