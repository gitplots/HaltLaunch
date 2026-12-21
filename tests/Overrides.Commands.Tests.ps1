# Task 8 of the settings/overrides plan: -Override, -Reason and -RemoveOverride on the five
# commands, and the install gates. Everything is mocked or built under $TestDrive: the override
# store, the settings file and the reports never touch the real data folder, and nothing is
# installed (Install-HLPipPackage, Install-HLRepoDependency and Invoke-HLSafeChain are mocked).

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
    $script:Mode = 'Red'
    $script:Content = 'one'
    $script:PhraseAnswer = $false
    $script:ContinueAnswer = $false
    $script:Asked = New-Object System.Collections.Generic.List[string]
    $script:Typed = New-Object System.Collections.Generic.List[string]

    Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
    Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:Accepted }
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLOverridePath { $script:OverrideFile }
    Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data' }
    Mock -ModuleName HaltLaunch Get-HLComputerName { 'TESTPC' }
    Mock -ModuleName HaltLaunch Get-HLCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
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
    # The real Confirm-HLContinue and Confirm-HLTypedPhrase run; only the answer comes from this handler.
    # An unattended run never reaches it.
    $script:Handler = {
        param($Question, $GivesUp, $Phrase)
        if ($Phrase) { $script:Typed.Add($Phrase); $script:TypedText.Add("$Question | $GivesUp"); if ($script:PhraseAnswer) { $Phrase } else { 'no' } }
        else { $script:Asked.Add($Question); [bool]$script:ContinueAnswer }
    }
    $script:TypedText = New-Object System.Collections.Generic.List[string]
    Mock -ModuleName HaltLaunch Get-HLReadmeFinding {
        InModuleScope HaltLaunch -Parameters @{ Mode = $script:Mode; Content = $script:Content } {
            param($Mode, $Content)
            $red = { param($id, $content) $f = New-HLFinding -Severity Red -Source 'README' -Title "a test red $id" -Id $id; if ($content) { $f | Add-HLFindingFingerprint -Parts @($content) } else { $f } }
            switch ($Mode) {
                'Red' { & $red 'test-red-1' $Content }
                'NoId' { New-HLFinding -Severity Red -Source 'README' -Title 'a red with no id' }
                'Malware' { & $red 'test-red-1' $Content | Set-HLKnownMalware }
                'Unreadable' { & $red 'test-red-1' 'unreadable' }
                'NoFingerprint' { New-HLFinding -Severity Red -Source 'README' -Title 'a red with no fingerprint' -Id 'test-red-1' }
                'Gap' { New-HLFinding -Severity Gap -Source 'README' -Title 'a test gap' -Id 'test-red-1' }
                'TwoContents' { & $red 'test-red-1' 'one'; & $red 'test-red-1' 'two' }
                'TwoReds' { & $red 'test-red-1' $Content; & $red 'test-red-2' 'other' }
                'RedAndGap' { & $red 'test-red-1' $Content; New-HLFinding -Severity Gap -Source 'README' -Title 'a test gap' -Id 'test-gap-1' }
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
    function Initialize-TestOverride([string]$Id = 'test-red-1', [string]$Content = 'one', [datetime]$Now = (Get-Date)) {
        InModuleScope HaltLaunch -Parameters @{ Id = $Id; Content = $Content; Now = $Now } {
            param($Id, $Content, $Now)
            $f = New-HLFinding -Severity Red -Source 'README' -Title 'a test red' -Id $Id | Add-HLFindingFingerprint -Parts @($Content)
            $null = Set-HLOverride -Finding $f -Command 'scan-repo' -Target 'seed' -Reason 'seeded by a test' -Now $Now
        }
    }
    function Get-TestOverride { InModuleScope HaltLaunch { @(Get-HLOverride -All) } }
    function Get-WarningText($Output) { , @($Output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { [string]$_.Message }) }
    function Get-Result($Output) { $Output | Where-Object { $_ -is [pscustomobject] -and $null -ne $_.PSObject.Properties['Verdict'] } | Select-Object -First 1 }
    function Initialize-Case {
        foreach ($f in $script:Accepted, $script:SettingsFile, $script:OverrideFile) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $script:Mode = 'Red'
        $script:Content = 'one'
        $script:PhraseAnswer = $false
        $script:ContinueAnswer = $false
        $script:Asked.Clear()
        $script:Typed.Clear()
        $script:TypedText.Clear()
        Set-HLConfirmHandler -Handler $script:Handler
    }
}

Describe 'scan-repo -Override refusals (nothing is stored, nothing is asked)' {
    BeforeEach { Initialize-Case }
    It 'refuses when <Name>' -ForEach @(
        @{ Name = 'there is no reason'; Mode = 'Red'; Reason = ''; Unattended = $false; Match = 'reason' }
        @{ Name = 'no STOP finding has that id in this run'; Mode = 'Green'; Reason = 'why'; Unattended = $false; Match = 'No STOP finding' }
        @{ Name = 'the finding is known malware'; Mode = 'Malware'; Reason = 'why'; Unattended = $false; Match = 'known malware' }
        @{ Name = 'the finding is NOT CHECKED'; Mode = 'Gap'; Reason = 'why'; Unattended = $false; Match = 'NOT CHECKED' }
        @{ Name = 'the finding has no fingerprint'; Mode = 'NoFingerprint'; Reason = 'why'; Unattended = $false; Match = 'fingerprint' }
        @{ Name = 'the fingerprint is unreadable'; Mode = 'Unreadable'; Reason = 'why'; Unattended = $false; Match = 'fingerprint' }
        @{ Name = 'one id matches several contents'; Mode = 'TwoContents'; Reason = 'why'; Unattended = $false; Match = 'several' }
        @{ Name = 'the run is unattended'; Mode = 'Red'; Reason = 'why'; Unattended = $true; Match = 'nobody' }
    ) {
        $script:Mode = $Mode
        if ($Unattended) { Mock -ModuleName HaltLaunch Test-HLUnattended { $true } }
        $root = Initialize-TestRepo
        $out = Invoke-HLRepositoryScan -Path $root -Override test-red-1 -Reason $Reason -PassThru 3>&1 6>$null
        (Get-WarningText $out) -join ' ' | Should -Match $Match
        Test-Path -LiteralPath $script:OverrideFile | Should -BeFalse
        $script:Typed.Count | Should -Be 0
        if ($Mode -ne 'Green') { (Get-Result $out).Verdict | Should -Not -Be 'Go' }
        if ($Mode -in 'Red', 'Malware', 'NoFingerprint', 'Unreadable', 'TwoContents') { (Get-Result $out).Verdict | Should -Be 'Stop' }
    }

    It 'refuses -Override without -Reason in plain words and -Reason without -Override' {
        $root = Initialize-TestRepo
        { Invoke-HLRepositoryScan -Path $root -Reason 'x' } | Should -Throw '*-Reason only works together*'
    }
}

Describe 'scan-repo -Override with the typed phrase' {
    BeforeEach { Initialize-Case }
    It 'asks for exactly "I accept the risk" and stores nothing on a wrong answer' {
        $root = Initialize-TestRepo
        $out = Invoke-HLRepositoryScan -Path $root -Override test-red-1 -Reason 'I read it' -PassThru 3>&1 6>$null
        $script:Typed.Count | Should -Be 1
        $script:Typed[0] | Should -Be 'I accept the risk'
        Test-Path -LiteralPath $script:OverrideFile | Should -BeFalse
        (Get-Result $out).Verdict | Should -Be 'Stop'
        @((Get-Result $out).Findings | Where-Object Severity -eq 'Overridden').Count | Should -Be 0
    }

    It 'names the finding and what is given up in the question' {
        $root = Initialize-TestRepo
        $null = Invoke-HLRepositoryScan -Path $root -Override test-red-1 -Reason 'I read it' -PassThru 3>&1 6>$null
        $script:Typed.Count | Should -Be 1
        $script:TypedText[0] | Should -Match 'a test red test-red-1'
        $script:TypedText[0] | Should -Match 'STOP'
    }

    It 'stores the override on the right phrase, and the same run shows it Overridden (CAUTION, never GO)' {
        $script:PhraseAnswer = $true
        $root = Initialize-TestRepo
        $out = Invoke-HLRepositoryScan -Path $root -Override test-red-1 -Reason 'I read it' -PassThru 3>&1 6>$null
        $result = Get-Result $out
        @(Get-TestOverride).Count | Should -Be 1
        (Get-TestOverride)[0].Reason | Should -Be 'I read it'
        $over = @($result.Findings | Where-Object Severity -eq 'Overridden')
        $over.Count | Should -Be 1
        $over[0].Advice | Should -Match 'To end it: scan-repo "[^"]+[\\/]repo" -RemoveOverride test-red-1'
        @($result.Findings | Where-Object Severity -eq 'Red').Count | Should -Be 0
        $result.Verdict | Should -Be 'Caution'
    }

    It 'shows the override again on a later run, with no -Override and unattended' {
        Initialize-TestOverride
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        $root = Initialize-TestRepo
        $result = Get-Result (Invoke-HLRepositoryScan -Path $root -PassThru 3>&1 6>$null)
        @($result.Findings | Where-Object Severity -eq 'Overridden').Count | Should -Be 1
        $result.Verdict | Should -Be 'Caution'
    }

    It 'does not apply an override to different content' {
        Initialize-TestOverride -Content 'one'
        $script:Content = 'changed'
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 3>&1 6>$null)
        @($result.Findings | Where-Object Severity -eq 'Overridden').Count | Should -Be 0
        $result.Verdict | Should -Be 'Stop'
    }

    It 'is not changed by a file in the scanned repo that is named like the store' {
        $root = Initialize-TestRepo
        [IO.File]::WriteAllText((Join-Path $root 'overrides.dpapi'), '{"computer":"TESTPC","entries":[]}')
        $result = Get-Result (Invoke-HLRepositoryScan -Path $root -PassThru 3>&1 6>$null)
        $result.Verdict | Should -Be 'Stop'
        @(Get-TestOverride).Count | Should -Be 0
    }

    It 'gives a Red with an id the -Override advice, and a Red without one "cannot be overridden"' {
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 3>&1 6>$null)
        ($result.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match 'Or, at your own risk: scan-repo "[^"]+[\\/]repo" -Override test-red-1 -Reason "<why>"'
        $script:Mode = 'NoId'
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 3>&1 6>$null)
        ($result.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match 'This finding cannot be overridden\.'
    }

    It 'gives known malware no -Override advice' {
        $script:Mode = 'Malware'
        $result = Get-Result (Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -PassThru 3>&1 6>$null)
        ($result.Findings | Where-Object Severity -eq 'Red').Advice | Should -Not -Match '-Override'
    }
}

Describe 'scan-repo -RemoveOverride' {
    BeforeEach { Initialize-Case }
    It 'removes only the entry for the content in this run' {
        Initialize-TestOverride -Content 'one'
        Initialize-TestOverride -Content 'two'
        @(Get-TestOverride).Count | Should -Be 2
        $out = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -RemoveOverride test-red-1 -PassThru 3>&1 6>$null
        @(Get-TestOverride).Count | Should -Be 1
        (Get-Result $out).Verdict | Should -Be 'Stop'
    }

    It 'removes every entry with the id when the finding is not in this run' {
        Initialize-TestOverride -Content 'one'
        Initialize-TestOverride -Content 'two'
        $script:Mode = 'Green'
        $null = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -RemoveOverride test-red-1 -PassThru 3>&1 6>$null
        @(Get-TestOverride).Count | Should -Be 0
    }

    It 'says so and changes nothing when there is no such override' {
        $out = Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -RemoveOverride test-red-1 -PassThru 3>&1 6>$null
        (Get-WarningText $out) -join ' ' | Should -Match 'Nothing changed'
    }

    It 'cannot be combined with -Override' {
        { Invoke-HLRepositoryScan -Path (Initialize-TestRepo) -Override test-red-1 -Reason x -RemoveOverride test-red-1 } | Should -Throw '*together*'
    }
}

Describe 'scan-repo -InstallDependencies gate' {
    BeforeEach {
        Initialize-Case
        $script:Root = Initialize-TestRepo -WithPackage
    }

    It 'still refuses outright when a Red is not overridden, and asks nothing' {
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        @($r.Findings | Where-Object Title -match 'not installed because there are red findings').Count | Should -Be 1
    }

    It 'asks once, naming the overridden finding, and installs on yes' {
        Initialize-TestOverride
        $script:ContinueAnswer = $true
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 1
        $script:Asked[0] | Should -Match 'overridden'
        $script:Asked[0] | Should -Match 'a test red test-red-1'
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
        @($r.Findings | Where-Object Title -match '^You said yes to installing despite your override of: a test red test-red-1').Count | Should -Be 1
    }

    It 'installs nothing on no' {
        Initialize-TestOverride
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        @($r.Findings | Where-Object Title -match 'Nothing was installed').Count | Should -Be 1
        @($r.Findings | Where-Object Title -match 'went ahead').Count | Should -Be 0
    }

    It 'installs nothing when unattended, even if a handler would say yes' {
        Initialize-TestOverride
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        $script:ContinueAnswer = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0 -Exactly
    }

    It 'refuses when one unoverridden Red sits beside an overridden one, and asks nothing' {
        Initialize-TestOverride
        $script:Mode = 'TwoReds'
        $r = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        $r.Verdict | Should -Be 'Stop'
        @($r.Findings | Where-Object Severity -eq 'Overridden').Count | Should -Be 1
    }

    It 'asks the NOT CHECKED question after the STOP question, and both must be yes' {
        Initialize-TestOverride
        $script:Mode = 'RedAndGap'
        $script:ContinueAnswer = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 2
        $script:Asked[0] | Should -Match 'overridden'
        $script:Asked[1] | Should -Match 'could not run'
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
    }

    It 'does not ask the NOT CHECKED question after a No to the STOP question' {
        Initialize-TestOverride
        $script:Mode = 'RedAndGap'
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
    }

    It 'is unchanged with no override: no Red, no extra question' {
        $script:Mode = 'Green'
        $script:ContinueAnswer = $true
        $null = Get-Result (Invoke-HLRepositoryScan -Path $script:Root -InstallDependencies -PassThru 3>&1 6>$null)
        $script:Asked.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 1 -Exactly
    }
}

Describe 'check-pip -Override and the install gate' {
    BeforeEach { Initialize-Case }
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

    It 'stores an override on the right phrase and shows it Overridden' {
        $script:PhraseAnswer = $true
        $r = Get-Result (Test-HLPipPackage demo -Override pip-test-red -Reason 'known to me' -PassThru 3>&1)
        @(Get-TestOverride).Count | Should -Be 1
        (Get-TestOverride)[0].Command | Should -Be 'check-pip'
        (Get-TestOverride)[0].Target | Should -Be 'demo==1.0.0'
        @($r.Findings | Where-Object Severity -eq 'Overridden').Count | Should -Be 1
        $r.Verdict | Should -Be 'Caution'
    }

    It 'refuses to install with a Red that is not overridden' {
        $r = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru 3>&1)
        $r.Verdict | Should -Be 'Stop'
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly
        $script:Asked.Count | Should -Be 0
        @($r.Findings | Where-Object Title -eq 'Nothing was installed because there are red findings').Count | Should -Be 1
    }

    It 'asks about the overridden finding and installs on yes only' {
        Initialize-TestOverride -Id 'pip-test-red' -Content 'demo==1.0.0'
        $script:ContinueAnswer = $true
        $r = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru 3>&1)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 1 -Exactly
        @($r.Findings | Where-Object Title -match '^You said yes to installing despite your override of: a pip red').Count | Should -Be 1
    }

    It 'installs nothing on no' {
        Initialize-TestOverride -Id 'pip-test-red' -Content 'demo==1.0.0'
        $null = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru 3>&1)
        $script:Asked.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly
    }

    It 'installs nothing when unattended' {
        Initialize-TestOverride -Id 'pip-test-red' -Content 'demo==1.0.0'
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        $script:ContinueAnswer = $true
        $r = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru 3>&1)
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly
        $r.Verdict | Should -Be 'Caution'
    }

    It 'asks the NOT CHECKED question after the STOP question' {
        Initialize-TestOverride -Id 'pip-test-red' -Content 'demo==1.0.0'
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { throw 'boom' }
        $script:ContinueAnswer = $true
        $null = Get-Result (Test-HLPipPackage demo -Install -Venv (Join-Path $TestDrive 'v') -PassThru 3>&1)
        $script:Asked.Count | Should -Be 2
        $script:Asked[0] | Should -Match 'overridden'
        $script:Asked[1] | Should -Match 'could not run'
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 1 -Exactly
    }
}

Describe 'check-repo, check-installer and check-model take -Override' {
    BeforeEach { Initialize-Case }
    It 'check-repo: override stored and shown' {
        Mock -ModuleName HaltLaunch Get-HLGitHubRepoFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'GitHub' -Title 'a repo red' -Id 'repo-test-red' | Add-HLFindingFingerprint -Parts @('o/r') }
        }
        Mock -ModuleName HaltLaunch Get-HLScorecardFinding { }
        Mock -ModuleName HaltLaunch Get-HLRepoNpmFinding { }
        $script:PhraseAnswer = $true
        $r = Get-Result (Test-HLRepository owner/repo -Override repo-test-red -Reason 'mine' -PassThru 3>&1 6>$null)
        @(Get-TestOverride).Count | Should -Be 1
        (Get-TestOverride)[0].Command | Should -Be 'check-repo'
        $r.Verdict | Should -Be 'Caution'
    }

    It 'check-installer: override stored and shown, in the File set' {
        Mock -ModuleName HaltLaunch Get-HLSignatureFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'Signature' -Title 'an installer red' -Id 'installer-test-red' | Add-HLFindingFingerprint -Parts @('hash') }
        }
        Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { }
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding { }
        Mock -ModuleName HaltLaunch Get-HLAntivirusFileFinding { }
        $file = Join-Path $TestDrive 'setup.exe'
        [IO.File]::WriteAllText($file, 'not really an installer')
        $script:PhraseAnswer = $true
        $r = Get-Result (Test-HLInstaller -Path $file -NoSandboxOffer -Override installer-test-red -Reason 'mine' -PassThru 3>&1 6>$null)
        @(Get-TestOverride).Count | Should -Be 1
        $r.Verdict | Should -Be 'Caution'
    }

    It 'check-model: override stored and shown' {
        Mock -ModuleName HaltLaunch Get-HLModelFileFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'Format' -Title 'a model red' -Id 'model-test-red' | Add-HLFindingFingerprint -Parts @('m') }
        }
        $folder = Join-Path $TestDrive 'model'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $script:PhraseAnswer = $true
        $r = Get-Result (Test-HLModel -Path $folder -Override model-test-red -Reason 'mine' -PassThru 3>&1 6>$null)
        @(Get-TestOverride).Count | Should -Be 1
        $r.Verdict | Should -Be 'Caution'
    }
}

Describe 'Resolve-HLOverrideRequest on its own' {
    BeforeEach { Initialize-Case }
    It 'passes findings through when no override exists and no switch is given' {
        $out = InModuleScope HaltLaunch {
            $red = New-HLFinding -Severity Red -Source 's' -Title 'r' -Id 'x-1' | Add-HLFindingFingerprint -Parts @('c')
            $green = New-HLFinding -Severity Green -Source 's' -Title 'g'
            @(Resolve-HLOverrideRequest -Findings @($red, $green) -CommandName 'scan-repo' -Target 't')
        }
        @($out).Count | Should -Be 2
        $out[0].Severity | Should -Be 'Red'
        $out[1].Advice | Should -Be ''
    }
}

Describe 'alerts and the weekly review' {
    BeforeEach { Initialize-Case }
    It 'sends no STOP email for a result whose only Reds are overridden, at AsBuilt' {
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Problem = ''; Recipient = 'me@example.com' } }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        InModuleScope HaltLaunch {
            $over = New-HLFinding -Severity Red -Source 's' -Title 'r' -Id 'x-1' | Add-HLFindingFingerprint -Parts @('c')
            $over.Severity = 'Overridden'
            $verdict = Get-HLVerdict -Findings @($over)
            $result = [pscustomobject]@{ Verdict = $verdict.Verdict; Summary = $verdict.Summary; Findings = @($over); TextPath = '' }
            $null = Send-HLFindingAlert -What 'setup.exe' -Result $result -EmailFrom Red
        }
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly
    }

    It 'the weekly review lists every active override with its expiry and never creates one' {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-weekly' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Problem = ''; Recipient = 'me@example.com' } }
        $quiet = { [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'quiet'; Detail = ''; Advice = ''; Source = 'x' } }
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @(); JsonPath = ''; TextPath = '' } }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @(); JsonPath = ''; TextPath = '' } }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding $quiet
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding $quiet
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding $quiet
        Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding $quiet
        Initialize-TestOverride -Id 'weekly-one' -Content 'a'
        Initialize-TestOverride -Id 'weekly-two' -Content 'b'
        $r = Invoke-HLWeeklyReview -PassThru -NoEmail
        $lines = @($r.Findings | Where-Object { $_.Source -eq 'Overrides' })
        $lines.Count | Should -Be 2
        $lines.Severity | Should -Not -Contain 'Red'
        ($lines.Title -join ' ') | Should -Match 'weekly-one'
        ($lines.Title -join ' ') | Should -Match 'weekly-two'
        ($lines[0].Title) | Should -Match 'until \d{4}-\d{2}-\d{2}'
        @(Get-TestOverride).Count | Should -Be 2
    }
}

AfterAll { Set-HLConfirmHandler }

Describe 'the override advice lines can be pasted' {
    BeforeEach { Initialize-Case }

    It 'scan-repo names the folder, quoted when it has a space' {
        $root = Initialize-TestRepo -Name 'my repo'
        $red = Get-Result (Invoke-HLRepositoryScan -Path $root -PassThru 3>&1 6>$null)
        ($red.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match ([regex]::Escape("Or, at your own risk: scan-repo `"$root`" -Override test-red-1 -Reason `"<why>`""))
        $script:PhraseAnswer = $true
        $over = Get-Result (Invoke-HLRepositoryScan -Path $root -Override test-red-1 -Reason 'mine' -PassThru 3>&1 6>$null)
        ($over.Findings | Where-Object Severity -eq 'Overridden').Advice | Should -Match ([regex]::Escape("To end it: scan-repo `"$root`" -RemoveOverride test-red-1"))
    }

    It 'check-pip names name==version' {
        Mock -ModuleName HaltLaunch Get-HLPyPiPackage { [pscustomobject]@{ Name = 'demo'; LatestVersion = '1.0.0'; Versions = @{ '1.0.0' = 1 } } }
        Mock -ModuleName HaltLaunch Get-HLPipNameFinding { }
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { }
        Mock -ModuleName HaltLaunch Get-HLPipAgeFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'PyPI' -Title 'a pip red' -Id 'pip-test-red' | Add-HLFindingFingerprint -Parts @('demo==1.0.0') }
        }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        $red = Get-Result (Test-HLPipPackage demo -PassThru 3>&1)
        ($red.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match ([regex]::Escape('Or, at your own risk: check-pip demo==1.0.0 -Override pip-test-red -Reason "<why>"'))
        $script:PhraseAnswer = $true
        $over = Get-Result (Test-HLPipPackage demo -Override pip-test-red -Reason 'mine' -PassThru 3>&1)
        ($over.Findings | Where-Object Severity -eq 'Overridden').Advice | Should -Match ([regex]::Escape('To end it: check-pip demo==1.0.0 -RemoveOverride pip-test-red'))
    }

    It 'check-installer names the file, quoted' {
        Mock -ModuleName HaltLaunch Get-HLSignatureFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'Signature' -Title 'an installer red' -Id 'installer-test-red' | Add-HLFindingFingerprint -Parts @('hash') }
        }
        Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { }
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding { }
        Mock -ModuleName HaltLaunch Get-HLAntivirusFileFinding { }
        $file = Join-Path $TestDrive 'setup file.exe'
        [IO.File]::WriteAllText($file, 'not really an installer')
        $red = Get-Result (Test-HLInstaller -Path $file -NoSandboxOffer -PassThru 3>&1 6>$null)
        ($red.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match ([regex]::Escape("Or, at your own risk: check-installer `"$file`" -Override installer-test-red -Reason `"<why>`""))
        $script:PhraseAnswer = $true
        $over = Get-Result (Test-HLInstaller -Path $file -NoSandboxOffer -Override installer-test-red -Reason 'mine' -PassThru 3>&1 6>$null)
        ($over.Findings | Where-Object Severity -eq 'Overridden').Advice | Should -Match ([regex]::Escape("To end it: check-installer `"$file`" -RemoveOverride installer-test-red"))
    }

    It 'check-model names the model path with -Path' {
        Mock -ModuleName HaltLaunch Get-HLModelFileFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'Format' -Title 'a model red' -Id 'model-test-red' | Add-HLFindingFingerprint -Parts @('m') }
        }
        $folder = Join-Path $TestDrive 'my model'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $red = Get-Result (Test-HLModel -Path $folder -PassThru 3>&1 6>$null)
        ($red.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match ([regex]::Escape("Or, at your own risk: check-model -Path `"$folder`" -Override model-test-red -Reason `"<why>`""))
        $script:PhraseAnswer = $true
        $over = Get-Result (Test-HLModel -Path $folder -Override model-test-red -Reason 'mine' -PassThru 3>&1 6>$null)
        ($over.Findings | Where-Object Severity -eq 'Overridden').Advice | Should -Match ([regex]::Escape("To end it: check-model -Path `"$folder`" -RemoveOverride model-test-red"))
    }

    It 'check-repo names the repository' {
        Mock -ModuleName HaltLaunch Get-HLGitHubRepoFinding {
            InModuleScope HaltLaunch { New-HLFinding -Severity Red -Source 'GitHub' -Title 'a repo red' -Id 'repo-test-red' | Add-HLFindingFingerprint -Parts @('o/r') }
        }
        Mock -ModuleName HaltLaunch Get-HLScorecardFinding { }
        Mock -ModuleName HaltLaunch Get-HLRepoNpmFinding { }
        $red = Get-Result (Test-HLRepository owner/repo -PassThru 3>&1 6>$null)
        ($red.Findings | Where-Object Severity -eq 'Red').Advice | Should -Match ([regex]::Escape('Or, at your own risk: check-repo https://github.com/owner/repo -Override repo-test-red -Reason "<why>"'))
        $script:PhraseAnswer = $true
        $over = Get-Result (Test-HLRepository owner/repo -Override repo-test-red -Reason 'mine' -PassThru 3>&1 6>$null)
        ($over.Findings | Where-Object Severity -eq 'Overridden').Advice | Should -Match ([regex]::Escape('To end it: check-repo https://github.com/owner/repo -RemoveOverride repo-test-red'))
    }

    It 'Get-HLOverrideInvocation handles the winget, model name and -All forms' {
        InModuleScope HaltLaunch {
            Get-HLOverrideInvocation -CommandName 'check-installer' -Target 'winget:Git.Git' | Should -Be 'check-installer -WingetId Git.Git'
            Get-HLOverrideInvocation -CommandName 'check-model' -Target 'llama3:8b' | Should -Be 'check-model llama3:8b'
            Get-HLOverrideInvocation -CommandName 'check-model' -Target 'all Ollama models (3)' | Should -Be 'check-model -All'
        }
    }
}
