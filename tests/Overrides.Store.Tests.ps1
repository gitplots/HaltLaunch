# Task 6 of the overrides plan: the encrypted override store. The real data folder is never
# touched: Get-HLOverridePath is mocked to a file under $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests are about what is stored and when, not about the system's password store. On Linux
    # and macOS a made-up key stands in for the one HaltLaunch keeps there, for the test only;
    # tests\SecretStore.Tests.ps1 covers the password store itself, and the refusal without one.
    Mock -ModuleName HaltLaunch Test-HLSecretStore { $true }
    Mock -ModuleName HaltLaunch Get-HLStoreKey { , ([byte[]](1..32)) }
    $script:Store = Join-Path $TestDrive 'overrides.dpapi'
    Mock -ModuleName HaltLaunch Get-HLOverridePath { $script:Store }
    Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'no-settings.json' }
    InModuleScope HaltLaunch { $script:SettingsCache = $null }

    function Get-TestRed([string]$Id = 'repo-x-111111111111', [string]$Fingerprint = 'sha256:aaa') {
        [pscustomobject]@{ Severity = 'Red'; Id = $Id; Fingerprint = $Fingerprint; Title = 'Hidden text in an agent file'; Detail = ''; Advice = ''; Source = 'test' }
    }
    # Writes a store file by hand so tests can forge one.
    function Write-TestStore([object]$Content, [switch]$Plain) {
        InModuleScope HaltLaunch -Parameters @{ C = $Content; P = $script:Store; Plain = [bool]$Plain } {
            param($C, $P, $Plain)
            $json = $C | ConvertTo-Json -Depth 6 -Compress
            $text = if ($Plain) { $json } else { Protect-HLText -Text $json }
            [IO.File]::WriteAllText($P, $text)
        }
    }
    function Get-TestEntry([datetime]$Made, [datetime]$Expires, [string]$Id = 'repo-x-111111111111', [string]$Fingerprint = 'sha256:aaa') {
        [ordered]@{ id = $Id; fingerprint = $Fingerprint; command = 'scan-repo'; target = 'C:\x'; title = 't'; reason = 'r'
            made = $Made.ToUniversalTime().ToString('o'); expires = $Expires.ToUniversalTime().ToString('o') }
    }
    function Get-TestIdentity {
        InModuleScope HaltLaunch { [pscustomobject]@{ Computer = (Get-HLComputerName); Sid = (Get-HLCurrentUserSid) } }
    }
    function Write-TestEntry([object[]]$Entries, [string]$Computer, [string]$Sid) {
        $id = Get-TestIdentity
        if (-not $Computer) { $Computer = $id.Computer }
        if (-not $Sid) { $Sid = $id.Sid }
        Write-TestStore ([ordered]@{ computer = $Computer; userSid = $Sid; entries = @($Entries) })
    }
}

Describe 'override store' {
    BeforeEach { if (Test-Path -LiteralPath $script:Store) { Remove-Item -LiteralPath $script:Store -Force } }

    It 'has nothing when no file exists, and no problem' {
        InModuleScope HaltLaunch {
            @(Get-HLOverride).Count | Should -Be 0
            Get-HLOverrideProblem | Should -Be ''
        }
    }

    It 'round-trips an override, encrypted, with the fields the plan names' {
        $now = Get-Date
        InModuleScope HaltLaunch -Parameters @{ F = (Get-TestRed); N = $now } {
            param($F, $N)
            $made = Set-HLOverride -Finding $F -Command 'scan-repo' -Target 'C:\repo' -Reason 'my own test file' -Now $N
            $made.Id | Should -Be 'repo-x-111111111111'
            $got = @(Get-HLOverride -Now $N)
            $got.Count | Should -Be 1
            $got[0].Id | Should -Be 'repo-x-111111111111'
            $got[0].Fingerprint | Should -Be 'sha256:aaa'
            $got[0].Command | Should -Be 'scan-repo'
            $got[0].Target | Should -Be 'C:\repo'
            $got[0].Title | Should -Be 'Hidden text in an agent file'
            $got[0].Reason | Should -Be 'my own test file'
            $got[0].Made | Should -BeOfType [datetime]
            ($got[0].Expires - $got[0].Made).TotalDays | Should -BeGreaterThan 29.9
            ($got[0].Expires - $got[0].Made).TotalDays | Should -BeLessThan 30.1
        }
        $raw = Get-Content -Raw -LiteralPath $script:Store
        $raw | Should -Not -Match 'my own test file|repo-x'
        $raw | Should -Not -Match '^\s*[\{\[]'
    }

    It 'uses OverrideDays from settings to fix the expiry when made' {
        $settings = Join-Path $TestDrive 'settings-7.json'
        [IO.File]::WriteAllText($settings, '{"OverrideDays":7}')
        $script:SettingsForTest = $settings
        InModuleScope HaltLaunch -Parameters @{ F = (Get-TestRed); S = $settings } {
            param($F, $S)
            $null = $S
            Mock Get-HLSettingPath { $S }
            $script:SettingsCache = $null
            $n = Get-Date
            $made = Set-HLOverride -Finding $F -Command 'c' -Target 't' -Reason 'r' -Now $n
            [math]::Round(($made.Expires - $made.Made).TotalDays, 1) | Should -Be 7
            $script:SettingsCache = $null
        }
    }

    It 'refuses to store <Name>' -ForEach @(
        @{ Name = 'a finding with no id'; Finding = ([pscustomobject]@{ Severity = 'Red'; Id = ''; Fingerprint = 'x'; Title = 't' }); Reason = 'r' }
        @{ Name = 'a finding with no fingerprint'; Finding = ([pscustomobject]@{ Severity = 'Red'; Id = 'a'; Fingerprint = ''; Title = 't' }); Reason = 'r' }
        @{ Name = 'an unreadable fingerprint'; Finding = ([pscustomobject]@{ Severity = 'Red'; Id = 'a'; Fingerprint = 'unreadable'; Title = 't' }); Reason = 'r' }
        @{ Name = 'known malware'; Finding = ([pscustomobject]@{ Severity = 'Red'; Id = 'a'; Fingerprint = 'x'; Title = 't'; KnownMalware = $true }); Reason = 'r' }
        @{ Name = 'an Amber finding'; Finding = ([pscustomobject]@{ Severity = 'Amber'; Id = 'a'; Fingerprint = 'x'; Title = 't' }); Reason = 'r' }
        @{ Name = 'a NOT CHECKED finding'; Finding = ([pscustomobject]@{ Severity = 'Gap'; Id = 'a'; Fingerprint = 'x'; Title = 't' }); Reason = 'r' }
        @{ Name = 'an empty reason'; Finding = ([pscustomobject]@{ Severity = 'Red'; Id = 'a'; Fingerprint = 'x'; Title = 't' }); Reason = '   ' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ F = $Finding; R = $Reason } {
            param($F, $R)
            $null = $F, $R
            $failed = $false
            try { $null = Set-HLOverride -Finding $F -Command 'c' -Target 't' -Reason $R } catch { $failed = $true }
            $failed | Should -BeTrue
            @(Get-HLOverride -All).Count | Should -Be 0
        }
    }

    It 'caps title and reason at 300 characters and shows control characters as markers' {
        $red = Get-TestRed
        $red.Title = ('T' * 400)
        InModuleScope HaltLaunch -Parameters @{ F = $red } {
            param($F)
            $null = Set-HLOverride -Finding $F -Command 'c' -Target 't' -Reason ("a" + [char]27 + "[31m" + ('R' * 400))
            $e = @(Get-HLOverride)[0]
            $e.Title.Length | Should -BeLessOrEqual 300
            $e.Reason.Length | Should -BeLessOrEqual 300
            $e.Reason | Should -Not -Match '\x1b'
        }
    }

    It 'replaces an entry with the same id and fingerprint, and keeps one per fingerprint' {
        InModuleScope HaltLaunch -Parameters @{ A = (Get-TestRed -Fingerprint 'sha256:aaa'); B = (Get-TestRed -Fingerprint 'sha256:bbb') } {
            param($A, $B)
            $null = Set-HLOverride -Finding $A -Command 'c' -Target 't' -Reason 'first'
            $null = Set-HLOverride -Finding $B -Command 'c' -Target 't' -Reason 'second'
            $null = Set-HLOverride -Finding $A -Command 'c' -Target 't' -Reason 'third'
            $all = @(Get-HLOverride)
            $all.Count | Should -Be 2
            ($all | Where-Object Fingerprint -eq 'sha256:aaa').Reason | Should -Be 'third'
            ($all | Where-Object Fingerprint -eq 'sha256:bbb').Reason | Should -Be 'second'
        }
    }

    It 'removes by id (all fingerprints) or by id and fingerprint, and says whether it did' {
        InModuleScope HaltLaunch -Parameters @{ A = (Get-TestRed -Fingerprint 'sha256:aaa'); B = (Get-TestRed -Fingerprint 'sha256:bbb') } {
            param($A, $B)
            $null = Set-HLOverride -Finding $A -Command 'c' -Target 't' -Reason 'r'
            $null = Set-HLOverride -Finding $B -Command 'c' -Target 't' -Reason 'r'
            Remove-HLOverride -Id 'repo-x-111111111111' -Fingerprint 'sha256:aaa' | Should -BeTrue
            @(Get-HLOverride).Count | Should -Be 1
            Remove-HLOverride -Id 'repo-x-111111111111' -Fingerprint 'sha256:aaa' | Should -BeFalse
            Remove-HLOverride -Id 'nope' | Should -BeFalse
            Remove-HLOverride -Id 'repo-x-111111111111' | Should -BeTrue
            @(Get-HLOverride -All).Count | Should -Be 0
        }
    }

    It 'stops counting at the expiry instant but still lists it with -All' {
        $made = [datetime]'2026-12-01T10:00:00Z'
        $expires = $made.AddDays(30)
        Write-TestEntry @((Get-TestEntry $made $expires))
        InModuleScope HaltLaunch -Parameters @{ E = $expires } {
            param($E)
            @(Get-HLOverride -Now $E.AddSeconds(-1)).Count | Should -Be 1
            @(Get-HLOverride -Now $E).Count | Should -Be 0
            @(Get-HLOverride -Now $E.AddDays(1)).Count | Should -Be 0
            @(Get-HLOverride -Now $E.AddDays(1) -All).Count | Should -Be 1
        }
    }

    It 'ignores an entry made more than a day in the future (clock set back)' {
        $now = [datetime]'2026-12-17T10:00:00Z'
        Write-TestEntry @((Get-TestEntry $now.AddDays(2) $now.AddDays(10)))
        InModuleScope HaltLaunch -Parameters @{ N = $now } { param($N) @(Get-HLOverride -Now $N).Count | Should -Be 0 }
    }

    It 'accepts an entry made less than a day in the future' {
        $now = [datetime]'2026-12-17T10:00:00Z'
        Write-TestEntry @((Get-TestEntry $now.AddHours(20) $now.AddDays(10)))
        InModuleScope HaltLaunch -Parameters @{ N = $now } { param($N) @(Get-HLOverride -Now $N).Count | Should -Be 1 }
    }

    It 'ignores an entry that lasts more than 90 days, but takes exactly 90' {
        $made = [datetime]'2026-12-01T10:00:00Z'
        Write-TestEntry @((Get-TestEntry $made $made.AddDays(90).AddSeconds(1) 'long'), (Get-TestEntry $made $made.AddDays(90) 'exact'))
        InModuleScope HaltLaunch -Parameters @{ N = $made.AddDays(1) } {
            param($N)
            @(Get-HLOverride -Now $N | ForEach-Object { $_.Id }) | Should -Be @('exact')
        }
    }

    It 'ignores a file made on another computer, and says so' {
        $now = [datetime]'2026-12-17T10:00:00Z'
        Write-TestEntry @((Get-TestEntry $now $now.AddDays(5))) -Computer 'SOME-OTHER-PC'
        InModuleScope HaltLaunch -Parameters @{ N = $now } {
            param($N)
            @(Get-HLOverride -Now $N).Count | Should -Be 0
            Get-HLOverrideProblem | Should -Match 'another computer|different computer'
        }
    }

    It 'ignores a file made for another account, and says so' {
        $now = [datetime]'2026-12-17T10:00:00Z'
        Write-TestEntry @((Get-TestEntry $now $now.AddDays(5))) -Sid 'S-1-5-21-1-2-3-9999'
        InModuleScope HaltLaunch -Parameters @{ N = $now } {
            param($N)
            @(Get-HLOverride -Now $N).Count | Should -Be 0
            Get-HLOverrideProblem | Should -Match 'another account|different account'
        }
    }

    It 'ignores a garbage file without throwing, and says so' {
        [IO.File]::WriteAllText($script:Store, 'not hex not anything')
        InModuleScope HaltLaunch {
            { Get-HLOverride } | Should -Not -Throw
            @(Get-HLOverride).Count | Should -Be 0
            Get-HLOverrideProblem | Should -Not -BeNullOrEmpty
        }
    }

    It 'ignores a hand-written plain JSON file' {
        $id = Get-TestIdentity
        $now = Get-Date
        Write-TestStore ([ordered]@{ computer = $id.Computer; userSid = $id.Sid; entries = @((Get-TestEntry $now $now.AddDays(5))) }) -Plain
        InModuleScope HaltLaunch {
            @(Get-HLOverride).Count | Should -Be 0
            Get-HLOverrideProblem | Should -Not -BeNullOrEmpty
        }
    }

    It 'a problem sentence is one line of safe text' {
        [IO.File]::WriteAllText($script:Store, 'garbage')
        InModuleScope HaltLaunch {
            $p = Get-HLOverrideProblem
            $p | Should -Not -Match '[\r\n]'
        }
    }

    It 'starts a fresh file when asked to store over an unusable one' {
        [IO.File]::WriteAllText($script:Store, 'garbage')
        InModuleScope HaltLaunch -Parameters @{ F = (Get-TestRed) } {
            param($F)
            $null = Set-HLOverride -Finding $F -Command 'c' -Target 't' -Reason 'r'
            @(Get-HLOverride).Count | Should -Be 1
            Get-HLOverrideProblem | Should -Be ''
        }
    }

    It 'drops entries that have no id or no fingerprint when read' {
        $now = Get-Date
        $bad = Get-TestEntry $now $now.AddDays(5) '' 'x'
        $bad2 = Get-TestEntry $now $now.AddDays(5) 'a' 'unreadable'
        Write-TestEntry @($bad, $bad2)
        InModuleScope HaltLaunch { @(Get-HLOverride).Count | Should -Be 0 }
    }
}
