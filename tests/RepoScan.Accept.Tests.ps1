# Task 3: scan-repo -Accept / -Reason / -Unaccept, modelled on audit-mcp.
# The README check is mocked so these tests do not depend on any one rule: it returns an
# Amber finding with an id and a fingerprint, a Red one, or a NOT CHECKED one, as the test needs.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Reports = Join-Path $TestDrive 'reports'
    $script:AcceptedFile = Join-Path $TestDrive 'accepted.json'
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $script:TestMode = 'Amber'
    $script:TestContent = 'one'
    function Initialize-TestMode([string]$Mode, [string]$Content = 'one') { $script:TestMode = $Mode; $script:TestContent = $Content }
    function Get-ScanMockFinding([string]$Severity, [string]$Title, [string]$Id, [string]$Content) {
        InModuleScope HaltLaunch -Parameters @{ S = $Severity; T = $Title; I = $Id; C = $Content } {
            $f = New-HLFinding -Severity $S -Source 'README' -Title $T -Id $I
            if ($C) { $f | Add-HLFindingFingerprint -Parts @($C) } else { $f }
        }
    }
    function Initialize-ScanRoot {
        $root = Join-Path $TestDrive 'repo'
        $null = New-Item -ItemType Directory -Path $root -Force
        [IO.File]::WriteAllText((Join-Path $root 'a.txt'), 'x')
        $root
    }
}

Describe 'scan-repo -Accept and -Unaccept' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
        Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
        Mock -ModuleName HaltLaunch Get-HLReadmeFinding {
            switch ($script:TestMode) {
                'Amber' { Get-ScanMockFinding Amber 'a test amber' 'test-amber-1' $script:TestContent }
                'Red' { Get-ScanMockFinding Red 'a test red' 'test-red-1' $script:TestContent }
                'Gap' { Get-ScanMockFinding Gap 'a test gap' 'test-gap-1' '' }
            }
        }
    }
    BeforeEach {
        foreach ($f in $script:AcceptedFile, $script:SettingsFile) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        Initialize-TestMode 'Amber'
        $script:Root = Initialize-ScanRoot
    }

    It 'shows the accept hint on an amber finding that has an id' {
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -PassThru 6>$null
        ($r.Findings | Where-Object { $_.Title -eq 'a test amber' }).Advice | Should -Match 'scan-repo -Accept test-amber-1 -Reason'
    }

    It 'accepts an amber finding with a reason, and it is not counted' {
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept test-amber-1 -Reason 'my own file' -PassThru 6>$null
        $f = $r.Findings | Where-Object { $_.Title -eq 'a test amber' }
        $f.Severity | Should -Be 'Accepted'
        $f.AcceptedReason | Should -Be 'my own file'
        $f.Advice | Should -Match 'scan-repo -Unaccept test-amber-1'
        $r.Verdict | Should -Not -Be 'Caution'
        $again = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -PassThru 6>$null
        ($again.Findings | Where-Object { $_.Title -eq 'a test amber' }).Severity | Should -Be 'Accepted'
    }

    It 'brings the finding back when its content changed' {
        $null = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept test-amber-1 -Reason 'my own file' -PassThru 6>$null
        Initialize-TestMode 'Amber' 'two'
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -PassThru 6>$null
        $f = $r.Findings | Where-Object { $_.Title -match 'a test amber' }
        $f.Severity | Should -Be 'Amber'
        $f.Title | Should -Match 'CHANGED SINCE YOU ACCEPTED IT'
    }

    It 'stops accepting with -Unaccept' {
        $null = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept test-amber-1 -Reason 'my own file' -PassThru 6>$null
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Unaccept test-amber-1 -PassThru 6>$null
        ($r.Findings | Where-Object { $_.Title -eq 'a test amber' }).Severity | Should -Be 'Amber'
    }

    It 'refuses -Accept without a reason' {
        { Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept test-amber-1 6>$null } | Should -Throw '*say why*'
    }

    It 'refuses a red finding' {
        Initialize-TestMode 'Red'
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept test-red-1 -Reason 'x' -PassThru -WarningVariable w -WarningAction SilentlyContinue 6>$null
        ($r.Findings | Where-Object { $_.Title -eq 'a test red' }).Severity | Should -Be 'Red'
        $r.Verdict | Should -Be 'Stop'
        "$w" | Should -Match 'cannot be accepted|was not accepted'
    }

    It 'refuses a NOT CHECKED finding' {
        Initialize-TestMode 'Gap'
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept test-gap-1 -Reason 'x' -PassThru -WarningVariable w -WarningAction SilentlyContinue 6>$null
        ($r.Findings | Where-Object { $_.Title -eq 'a test gap' }).Severity | Should -Be 'Gap'
        "$w" | Should -Match 'NOT CHECKED'
    }

    It 'refuses an id that is not in this run' {
        $r = Invoke-HLRepositoryScan -Path $script:Root -SkipOnline -Accept nothing-like-this -Reason 'x' -PassThru -WarningVariable w -WarningAction SilentlyContinue 6>$null
        ($r.Findings | Where-Object { $_.Title -eq 'a test amber' }).Severity | Should -Be 'Amber'
        "$w" | Should -Match 'not an amber finding in this run'
        Test-Path -LiteralPath $script:AcceptedFile | Should -BeFalse
    }
}
