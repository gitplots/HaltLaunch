# Task 2 of the easy-setup plan: the coverage rule. A finding that exists only because an add-on
# is not set up is left out (Info + LeftOut), named in one notice, and gives a "(basic check)"
# verdict label. With every add-on in force nothing changes. The real data folder, settings and
# override files are never touched: every place they live is mocked into $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'no-settings.json' }
    Mock -ModuleName HaltLaunch Get-HLOverridePath { Join-Path $TestDrive 'no-overrides.json' }
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { Join-Path $TestDrive 'no-sandbox-mode.json' }
    Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { Join-Path $TestDrive 'no-accepted.json' }
    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'no-addons.json' }
    Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports' }
    InModuleScope HaltLaunch { $script:SettingsCache = $null }
    # The shared "every add-on is set up" switch is off here: these tests choose each add-on's state.
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    Mock -ModuleName HaltLaunch Get-HLAddonProbe {
        switch ([string]$script:States[$Id]) {
            'NotSetUp' { [pscustomobject]@{ Complete = $false; Trace = $false; Missing = @('nothing found') } }
            'Trace' { [pscustomobject]@{ Complete = $false; Trace = $true; Missing = @('half installed') } }
            'Throw' { throw 'the probe broke' }
            default { [pscustomobject]@{ Complete = $true; Trace = $true; Missing = @() } }
        }
    }

    function Get-FakeKey {
        $key = New-Object System.Security.SecureString
        foreach ($c in 'not-a-real-key'.ToCharArray()) { $key.AppendChar($c) }
        $key
    }
    function Use-Addon([hashtable]$States = @{}) { $script:States = $States }
    function Get-TaggedFinding {
        param([string]$Addon, [string]$Severity = 'Amber', [string]$Title = 'the tool is missing', [switch]$KnownMalware)
        InModuleScope HaltLaunch -Parameters @{ A = $Addon; S = $Severity; T = $Title; M = [bool]$KnownMalware } {
            param($A, $S, $T, $M)
            $f = New-HLFinding -Severity $S -Source 'Test' -Id 'tagged-one' -Title $T -Detail 'its detail' -Advice 'its advice' | Set-HLAddonNeed -Addon $A
            if ($M) { $f | Set-HLKnownMalware | Out-Null }
            $f
        }
    }
    function Get-PlainFinding([string]$Severity = 'Amber', [string]$Title = 'a plain finding') {
        InModuleScope HaltLaunch -Parameters @{ S = $Severity; T = $Title } { param($S, $T) New-HLFinding -Severity $S -Source 'Test' -Title $T }
    }
    function Resolve-Test([object[]]$Findings) {
        , @(InModuleScope HaltLaunch -Parameters @{ F = $Findings } { param($F) Resolve-HLAddonFinding -Findings $F })
    }
}

Describe 'Set-HLAddonNeed' {
    BeforeEach { Use-Addon @{} }
    It 'adds an Addon property and passes the finding on' {
        $f = Get-TaggedFinding -Addon 'package-protection'
        $f.Addon | Should -Be 'package-protection'
        $f.Severity | Should -Be 'Amber'
    }
}

Describe 'Resolve-HLAddonFinding' {
    BeforeEach { Use-Addon @{} }
    It 'leaves out a <Severity> finding of an add-on that is not set up' -ForEach @(
        @{ Severity = 'Red' }, @{ Severity = 'Gap' }, @{ Severity = 'Amber' }, @{ Severity = 'Info' }
    ) {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $in = Get-TaggedFinding -Addon 'package-protection' -Severity $Severity -Title 'Aikido Safe Chain is not installed'
        $out = Resolve-Test @($in)
        $out.Count | Should -Be 1
        $out[0].Severity | Should -Be 'Info'
        $out[0].WasSeverity | Should -Be $Severity
        $out[0].LeftOut | Should -BeTrue
        $out[0].Title | Should -Be 'Not part of this check (Package protection is not set up): Aikido Safe Chain is not installed'
        $out[0].Advice | Should -Match 'Package protection add-on'
        $out[0].Advice | Should -Match 'package-protection'
        $out[0].Detail | Should -Be 'its detail'
        $in.Severity | Should -Be $Severity -Because 'the list the install questions read is not changed'
        @($in.PSObject.Properties.Name) | Should -Not -Contain 'LeftOut'
    }

    It 'changes nothing when the add-on is <State>' -ForEach @(
        @{ State = 'Ready' }, @{ State = 'Trace' }, @{ State = 'Throw' }
    ) {
        Use-Addon @{ 'package-protection' = $State }
        $in = Get-TaggedFinding -Addon 'package-protection' -Severity 'Red'
        $out = Resolve-Test @($in)
        $out[0].Severity | Should -Be 'Red'
        $out[0].Title | Should -Be 'the tool is missing'
        @($out[0].PSObject.Properties.Name) | Should -Not -Contain 'LeftOut'
        $out[0].Advice | Should -Be 'its advice'
    }

    It 'changes nothing for an add-on the catalog does not know (a forged tag)' {
        $out = Resolve-Test @((Get-TaggedFinding -Addon 'no-such-addon' -Severity 'Red'))
        $out[0].Severity | Should -Be 'Red'
    }

    It 'never relaxes known malware, even with a forged add-on tag' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $out = Resolve-Test @((Get-TaggedFinding -Addon 'online-lookups' -Severity 'Red' -KnownMalware))
        $out[0].Severity | Should -Be 'Red'
        @($out[0].PSObject.Properties.Name) | Should -Not -Contain 'LeftOut'
    }

    It 'never changes Green, Overridden or untagged findings' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $green = Get-TaggedFinding -Addon 'package-protection' -Severity 'Green'
        $plain = Get-PlainFinding 'Red'
        $overridden = Get-TaggedFinding -Addon 'package-protection' -Severity 'Red'
        $overridden.Severity = 'Overridden'
        $out = Resolve-Test @($green, $plain, $overridden)
        @($out | ForEach-Object { $_.Severity }) | Should -Be @('Green', 'Red', 'Overridden')
    }

    It 'is safe to call twice' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $once = Resolve-Test @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'x'))
        $twice = Resolve-Test @($once[0])
        $twice[0].Title | Should -Be 'Not part of this check (Package protection is not set up): x'
        $twice[0].WasSeverity | Should -Be 'Red'
    }

    It 'keeps the order of the list' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $out = Resolve-Test @((Get-PlainFinding 'Green' 'first'), (Get-TaggedFinding -Addon 'package-protection' -Title 'second'), (Get-PlainFinding 'Red' 'third'))
        @($out | ForEach-Object { $_.Title }) | Should -Be @('first', 'Not part of this check (Package protection is not set up): second', 'third')
    }
}

Describe 'Get-HLCoverage' {
    BeforeEach { Use-Addon @{} }
    It 'before a run: names the not-set-up add-ons that have an always row for the command' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-Addon @{ 'package-protection' = 'NotSetUp'; 'background-watching' = 'NotSetUp' }
        # A normal window: an administrator window reads the Security log itself, so it is not left out there.
        Mock -ModuleName HaltLaunch Test-HLRunningAsAdmin { $false }
        $c = InModuleScope HaltLaunch { Get-HLCoverage -Command 'lockdown-audit' }
        $c.IsBasic | Should -BeTrue
        $c.Short | Should -Be 'basic check'
        @($c.Addons | ForEach-Object { $_.Id }) | Should -Be @('package-protection', 'background-watching')
        $c.Notice | Should -Be 'BASIC CHECK - these add-ons are not set up: Package protection, Background watching. This check will NOT look at: whether Safe Chain is installed and working, and whether Claude Code''s install hook is in place; the Security log size and the audit policy.'
    }

    It 'before a run: in an ADMIN window the Security log and audit policy are not announced as left out (it can read them)' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-Addon @{ 'background-watching' = 'NotSetUp' }
        Mock -ModuleName HaltLaunch Test-HLRunningAsAdmin { $true }
        foreach ($command in 'lockdown-audit', 'post-run-check') {
            $c = InModuleScope HaltLaunch -Parameters @{ C = $command } { param($C) Get-HLCoverage -Command $C }
            $c.IsBasic | Should -BeFalse
            $c.Notice | Should -Be ''
        }
        # The SYSTEM-only scheduled tasks are not something an admin window can see, so scan-system still says so.
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'scan-system' }).IsBasic | Should -BeTrue
    }

    It 'before a run: in a normal window the Security log and audit policy are announced as left out' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-Addon @{ 'background-watching' = 'NotSetUp' }
        Mock -ModuleName HaltLaunch Test-HLRunningAsAdmin { $false }
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'lockdown-audit' }).Notice | Should -Match 'Security log size and the audit policy'
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'post-run-check' }).Notice | Should -Match 'Security log events'
    }

    It 'before a run: scan-system and weekly-review name the add-ons their nested checks depend on' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Mock -ModuleName HaltLaunch Test-HLRunningAsAdmin { $false }
        Use-Addon @{ 'known-problem-lookups' = 'NotSetUp'; 'background-watching' = 'NotSetUp' }
        $s = InModuleScope HaltLaunch { Get-HLCoverage -Command 'scan-system' }
        $s.IsBasic | Should -BeTrue
        $s.Notice | Should -Match 'Known-problem lookups'
        $s.Notice | Should -Match 'known vulnerabilities in the packages the project''s lockfiles list'
        $w = InModuleScope HaltLaunch { Get-HLCoverage -Command 'weekly-review' }
        $w.IsBasic | Should -BeTrue
        @($w.Addons | ForEach-Object { $_.Id } | Select-Object -Unique) | Should -Contain 'known-problem-lookups'
        @($w.Addons | ForEach-Object { $_.Id } | Select-Object -Unique) | Should -Contain 'background-watching'
        $w.Notice | Should -Match 'Security log size and the audit policy'
        # With every add-on in force, nothing is added.
        Use-Addon @{}
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'weekly-review' }).Notice | Should -Be ''
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'scan-system' }).Notice | Should -Be ''
    }

    It 'Get-HLCoverageCommand: only the two umbrella commands bring others in, and nothing repeats' {
        InModuleScope HaltLaunch {
            @(Get-HLCoverageCommand -Command 'check-installer') | Should -Be @('check-installer')
            @(Get-HLCoverageCommand -Command 'scan-system') | Should -Contain 'scan-repo'
            $weekly = @(Get-HLCoverageCommand -Command 'weekly-review')
            $weekly | Should -Contain 'lockdown-audit'
            $weekly | Should -Contain 'audit-mcp'
            @($weekly | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
        }
    }

    It 'before a run: a sometimes row is a second sentence' {
        Use-Addon @{ 'package-protection' = 'NotSetUp'; 'known-problem-lookups' = 'NotSetUp' }
        $c = InModuleScope HaltLaunch { Get-HLCoverage -Command 'scan-repo' }
        $c.IsBasic | Should -BeTrue
        $c.Notice | Should -Be 'BASIC CHECK - these add-ons are not set up: Known-problem lookups. This check will NOT look at: known vulnerabilities in the packages the project''s lockfiles list. If what you check has them, it will also NOT look at: npm audit on the project''s npm lockfiles (Package protection add-on).'
    }

    It 'before a run: only sometimes rows give a NOTE and not a basic check' {
        Use-Addon @{ 'email-alerts' = 'NotSetUp' }
        $c = InModuleScope HaltLaunch { Get-HLCoverage -Command 'weekly-review' }
        $c.IsBasic | Should -BeFalse
        $c.Notice | Should -Be 'NOTE - Email alerts is not set up, so no alert email will be sent.'
    }

    It 'before a run: a sometimes row without a plain sentence says what this run will not include, and reads properly' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $c = InModuleScope HaltLaunch { Get-HLCoverage -Command 'scan-repo' }
        $c.IsBasic | Should -BeFalse
        $c.Notice | Should -Be 'NOTE - Package protection is not set up, so this run will NOT include, where it applies to what you check: npm audit on the project''s npm lockfiles.'
    }

    It 'before a run: uses the add-on states it is given and does not read them again' {
        Use-Addon @{}
        $given = @([pscustomobject]@{ Id = 'online-lookups'; Name = 'Online lookups'; State = 'NotSetUp'; InForce = $false; Missing = @(); NeedsMissing = $false })
        $c = InModuleScope HaltLaunch -Parameters @{ S = $given } { param($S) Get-HLCoverage -Command 'check-installer' -AddonState $S }
        $c.IsBasic | Should -BeTrue
        @($c.Addons | ForEach-Object { $_.Id }) | Should -Be @('online-lookups')
        Should -Invoke Get-HLAddonProbe -ModuleName HaltLaunch -Times 0 -Exactly
    }

    It 'before a run: a scan-repo notice never names Email alerts, and nothing is said when everything is in force' {
        Use-Addon @{ 'email-alerts' = 'NotSetUp'; 'online-lookups' = 'NotSetUp' }
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'scan-repo' }).Notice | Should -Be ''
        Use-Addon @{}
        $c = InModuleScope HaltLaunch { Get-HLCoverage -Command 'lockdown-audit' }
        $c.IsBasic | Should -BeFalse
        $c.Notice | Should -Be ''
        @($c.Addons).Count | Should -Be 0
    }

    It 'before a run: a trace counts as set up, a probe that throws counts as set up' {
        Use-Addon @{ 'package-protection' = 'Trace'; 'background-watching' = 'Throw' }
        (InModuleScope HaltLaunch { Get-HLCoverage -Command 'lockdown-audit' }).IsBasic | Should -BeFalse
    }

    It 'after a run: names the add-ons of the left-out findings, with the command''s wording' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $left = Resolve-Test @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red'), (Get-PlainFinding 'Green'))
        $c = InModuleScope HaltLaunch -Parameters @{ F = $left } { param($F) Get-HLCoverage -Command 'lockdown-audit' -Findings $F }
        $c.IsBasic | Should -BeTrue
        $c.Notice | Should -Match '^BASIC CHECK - these add-ons are not set up: Package protection\. This check will NOT look at: whether Safe Chain is installed'
        $without = InModuleScope HaltLaunch -Parameters @{ F = $left } { param($F) Get-HLCoverage -Findings $F }
        $without.Notice | Should -Be 'BASIC CHECK - these add-ons are not set up: Package protection. This check will NOT look at: the checks that need the Package protection add-on.'
    }

    It 'after a run: an accepted finding of a not-set-up add-on is still named' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $accepted = Get-TaggedFinding -Addon 'online-lookups' -Severity 'Amber'
        $accepted.Severity = 'Accepted'
        $c = InModuleScope HaltLaunch -Parameters @{ F = @($accepted) } { param($F) Get-HLCoverage -Command 'check-installer' -Findings $F }
        @($c.Addons | ForEach-Object { $_.Id }) | Should -Be @('online-lookups')
        (Resolve-Test @($accepted))[0].Severity | Should -Be 'Accepted'
    }

    It 'after a run: findings that were not left out name nothing' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $c = InModuleScope HaltLaunch -Parameters @{ F = @((Get-PlainFinding 'Red'), (Get-TaggedFinding -Addon 'package-protection')) } { param($F) Get-HLCoverage -Findings $F }
        $c.IsBasic | Should -BeFalse
    }
}

Describe 'Get-HLCoverageFinding' {
    BeforeEach { Use-Addon @{} }
    It 'is null when nothing was left out' {
        InModuleScope HaltLaunch -Parameters @{ F = @((Get-PlainFinding 'Red')) } { param($F) Get-HLCoverageFinding -Findings $F } | Should -BeNullOrEmpty
    }

    It 'is one Info finding named basic-check when something was left out' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $left = Resolve-Test @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red'))
        $f = InModuleScope HaltLaunch -Parameters @{ F = $left } { param($F) Get-HLCoverageFinding -Findings $F }
        $f.Severity | Should -Be 'Info'
        $f.Source | Should -Be 'Coverage'
        $f.Id | Should -Be 'basic-check'
        $f.Title | Should -Match '^BASIC CHECK - these add-ons are not set up: Package protection\.'
        @($f.CoverageAddons) | Should -Be @('package-protection')
    }
}

Describe 'Add-HLSettingFinding, the one place' {
    BeforeEach { Use-Addon @{} }
    It 'resolves the list, adds one notice, and changes nothing when every add-on is in force' {
        $list = @((Get-PlainFinding 'Green' 'fine'), (Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'x'))
        $same = @(InModuleScope HaltLaunch -Parameters @{ F = $list } { param($F) Add-HLSettingFinding -Findings $F })
        @($same | ForEach-Object { $_.Severity }) | Should -Be @('Green', 'Red')
        @($same | Where-Object { $_.Source -eq 'Coverage' }).Count | Should -Be 0

        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $list } { param($F) Add-HLSettingFinding -Findings $F })
        @($out | Where-Object { $_.Source -eq 'Coverage' }).Count | Should -Be 1
        @($out | Where-Object { $null -ne $_.PSObject.Properties['LeftOut'] }).Count | Should -Be 1
        $list[1].Severity | Should -Be 'Red' -Because 'the caller''s list is not changed'
        $out[-1].Source | Should -Be 'Coverage'
    }

    It 'adds one notice when called twice on its own output' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $once = @(InModuleScope HaltLaunch -Parameters @{ F = @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red')) } { param($F) Add-HLSettingFinding -Findings $F })
        $twice = @(InModuleScope HaltLaunch -Parameters @{ F = $once } { param($F) Add-HLSettingFinding -Findings $F })
        @($twice | Where-Object { $_.Source -eq 'Coverage' }).Count | Should -Be 1
        $twice.Count | Should -Be $once.Count
    }

    It 'adds and resolves nothing inside a nested run' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red')) } {
                param($F)
                Invoke-HLNestedCommand -Script { param($X) Add-HLSettingFinding -Findings $X } -ArgumentList @(, $F)
            })
        $out.Count | Should -Be 1
        $out[0].Severity | Should -Be 'Red'
    }
}

Describe 'Get-HLVerdict with a basic check' {
    BeforeEach { Use-Addon @{} }
    It 'keeps the verdict word, adds Basic and Label, and starts the summary with the label' -ForEach @(
        @{ Severity = 'Green'; Verdict = 'Go'; Label = 'GO (basic check)'; Start = '^GO \(basic check\): nothing worrying' }
        @{ Severity = 'Amber'; Verdict = 'Caution'; Label = 'CAUTION (basic check)'; Start = '^CAUTION \(basic check\): 1 thing' }
        @{ Severity = 'Gap'; Verdict = 'Incomplete'; Label = 'INCOMPLETE (basic check)'; Start = '^INCOMPLETE \(basic check\): 1 check' }
        @{ Severity = 'Red'; Verdict = 'Stop'; Label = 'STOP (basic check)'; Start = '^STOP \(basic check\): 1 red' }
    ) {
        $notice = InModuleScope HaltLaunch { New-HLFinding -Severity Info -Source 'Coverage' -Id 'basic-check' -Title 'BASIC CHECK - x' }
        $v = InModuleScope HaltLaunch -Parameters @{ F = @((Get-PlainFinding $Severity), $notice) } { param($F) Get-HLVerdict -Findings $F }
        $v.Verdict | Should -Be $Verdict
        $v.Basic | Should -BeTrue
        $v.Label | Should -Be $Label
        $v.Summary | Should -Match $Start
    }

    It 'has no basic label without the notice, and the summary is exactly what it was' {
        $v = InModuleScope HaltLaunch -Parameters @{ F = @((Get-PlainFinding 'Amber')) } { param($F) Get-HLVerdict -Findings $F }
        $v.Basic | Should -BeFalse
        $v.Label | Should -Be 'CAUTION'
        $v.Summary | Should -Be 'CAUTION: 1 thing(s) to check before you continue.'
        (InModuleScope HaltLaunch { Get-HLVerdict -Findings @() }).Label | Should -Be 'GO'
    }

    It 'a real Red beside a left-out one is still Stop, labelled STOP (basic check)' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $list = @((Get-PlainFinding 'Red' 'a real problem'), (Get-TaggedFinding -Addon 'package-protection' -Severity 'Red'))
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $list } { param($F) Add-HLSettingFinding -Findings $F })
        $v = InModuleScope HaltLaunch -Parameters @{ F = $out } { param($F) Get-HLVerdict -Findings $F }
        $v.Verdict | Should -Be 'Stop'
        $v.Label | Should -Be 'STOP (basic check)'
        $v.Red | Should -Be 1
    }
}

Describe 'Write-HLReport and Show-HLResult use the resolved list' {
    BeforeEach { Use-Addon @{} }
    It 'a basic check gives GO (basic check) in the summary, the report and the stored verdict stays Go' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $list = @((Get-PlainFinding 'Green' 'fine'), (Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'Aikido Safe Chain is not installed'))
        $r = InModuleScope HaltLaunch -Parameters @{ F = $list; R = (Join-Path $TestDrive 'reports') } { param($F, $R) Write-HLReport -Command 'test-cmd' -Target 'x' -Findings $F -ReportRoot $R }
        $r.Verdict | Should -Be 'Go'
        $r.Summary | Should -Match '^GO \(basic check\): '
        $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
        $json.verdict | Should -Be 'Go'
        $json.summary | Should -Match '^GO \(basic check\): '
        (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Match 'Not part of this check \(Package protection is not set up\)'
    }

    It 'with every add-on in force the report is exactly what it was' {
        $list = @((Get-PlainFinding 'Green' 'fine'), (Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'Aikido Safe Chain is not installed'))
        $r = InModuleScope HaltLaunch -Parameters @{ F = $list; R = (Join-Path $TestDrive 'reports2') } { param($F, $R) Write-HLReport -Command 'test-cmd' -Target 'x' -Findings $F -ReportRoot $R }
        $r.Verdict | Should -Be 'Stop'
        $r.Summary | Should -Be 'STOP: 1 red finding(s). Do not run this until you have looked at them.'
        (Get-Content -LiteralPath $r.TextPath -Raw) | Should -Not -Match 'basic check|Not part of this check'
    }
}

Describe 'Copy-HLFinding' {
    BeforeEach { Use-Addon @{} }
    It 'copies Addon, LeftOut and WasSeverity' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $left = (Resolve-Test @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red')))[0]
        $copy = InModuleScope HaltLaunch -Parameters @{ F = $left } { param($F) Copy-HLFinding -Finding $F -Title 'scan: x' }
        $copy.Addon | Should -Be 'package-protection'
        $copy.LeftOut | Should -BeTrue
        $copy.WasSeverity | Should -Be 'Red'
        $copy.Severity | Should -Be 'Info'
    }
}

Describe 'Get-HLNestedFinding' {
    BeforeEach { Use-Addon @{} }
    It 'resolves the inner result, passes the left-out line through and counts it as left out' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $inner = [pscustomobject]@{ Findings = @((Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'Aikido Safe Chain is not installed'), (Get-PlainFinding 'Amber' 'real amber'), (Get-PlainFinding 'Green')) }
        $out = @(InModuleScope HaltLaunch -Parameters @{ R = $inner } {
                param($R)
                Get-HLNestedFinding -Label 'lockdown-audit' -Source 'lockdown-audit' -Script { param($X) $X } -ArgumentList @(, $R)
            })
        $left = @($out | Where-Object { $null -ne $_.PSObject.Properties['LeftOut'] })
        $left.Count | Should -Be 1
        $left[0].Severity | Should -Be 'Info'
        $left[0].Title | Should -Be 'lockdown-audit: Not part of this check (Package protection is not set up): Aikido Safe Chain is not installed'
        @($out | Where-Object { $_.Severity -eq 'Red' }).Count | Should -Be 0
        $summary = $out[-1]
        $summary.Title | Should -Match '0 red, 0 not checked, 1 amber, 1 left out \(add-on not set up\) \(listed above\)'
            }

    It 'says exactly what it said before when nothing is left out' {
        $inner = [pscustomobject]@{ Findings = @((Get-PlainFinding 'Red' 'r'), (Get-PlainFinding 'Amber' 'a'), (Get-PlainFinding 'Green')) }
        $out = @(InModuleScope HaltLaunch -Parameters @{ R = $inner } {
                param($R)
                Get-HLNestedFinding -Label 'x' -Source 'x' -Script { param($X) $X } -ArgumentList @(, $R)
            })
        $out[-1].Title | Should -Be 'x: 1 red, 0 not checked, 1 amber (listed above); 1 other check(s) fine or for information'
    }
}

Describe 'Select-HLSystemScanChange' {
    BeforeEach { Use-Addon @{} }
    It 'always lists a finding of a not-set-up add-on, so the summary line alone cannot give CAUTION' {
        Use-Addon @{ 'background-watching' = 'NotSetUp' }
        $make = {
            $tagged = Get-TaggedFinding -Addon 'background-watching' -Severity 'Amber' -Title 'Scheduled tasks that only SYSTEM can see were NOT checked'
            , @(@{ Part = 'tasks'; Finding = $tagged }, @{ Part = 'tasks'; Finding = (Get-PlainFinding 'Info' 'some info') })
        }
        $state = @{ findings = @{}; lastRun = '' }
        $first = InModuleScope HaltLaunch -Parameters @{ S = $state; E = (& $make) } { param($S, $E) Select-HLSystemScanChange -State $S -Entries $E -PartsRun @('tasks') }
        $first.Shown.Count | Should -Be 2
        $second = InModuleScope HaltLaunch -Parameters @{ S = $state; E = (& $make) } { param($S, $E) Select-HLSystemScanChange -State $S -Entries $E -PartsRun @('tasks') }
        $second.FirstRun | Should -BeFalse
        @($second.Shown | Where-Object { $null -ne $_.PSObject.Properties['Addon'] -and $_.Addon -eq 'background-watching' }).Count | Should -Be 1
        $after = @(InModuleScope HaltLaunch -Parameters @{ F = $second.Shown } { param($F) Add-HLSettingFinding -Findings $F })
        (InModuleScope HaltLaunch -Parameters @{ F = $after } { param($F) Get-HLVerdict -Findings $F }).Verdict | Should -Be 'Go'
    }

    It 'still hides an unchanged amber of an add-on that is in force (as before)' {
        $state = @{ findings = @{}; lastRun = '' }
        $entry = { , @(@{ Part = 'tasks'; Finding = (Get-TaggedFinding -Addon 'background-watching' -Severity 'Amber' -Title 'same thing') }) }
        $null = InModuleScope HaltLaunch -Parameters @{ S = $state; E = (& $entry) } { param($S, $E) Select-HLSystemScanChange -State $S -Entries $E -PartsRun @('tasks') }
        $second = InModuleScope HaltLaunch -Parameters @{ S = $state; E = (& $entry) } { param($S, $E) Select-HLSystemScanChange -State $S -Entries $E -PartsRun @('tasks') }
        $second.UnchangedHidden | Should -Be 1
    }
}

# ---- Every tagged site: the "absent" branch is tagged, the "present but failed" twin never is ----

Describe 'Tagged findings, one per row of the plan' {
    BeforeEach { Use-Addon @{} }
    Context 'package-protection' {
        It 'Test-HLSafeChain: Safe Chain not installed is a tagged Red' {
            Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
            $f = @(Test-HLSafeChain)
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Red'
            $f[0].Title | Should -Be 'Package protection is not working: Aikido Safe Chain is not installed'
            $f[0].Addon | Should -Be 'package-protection'
        }

        It 'Test-HLSafeChain: a Safe Chain that is installed gives no tagged finding' {
            Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\fake\safe-chain.exe' }
            Mock -ModuleName HaltLaunch Get-HLPinnedVersion { [pscustomobject]@{ safeChain = [pscustomobject]@{ version = '9.9.9' } } }
            Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = 'safe-chain 1.0.0'; StdErr = 'bad'; TimedOut = $false } }
            Mock -ModuleName HaltLaunch Get-HLShellStartupFile { [pscustomobject]@{ PowerShell = (Join-Path $TestDrive 'none.ps1'); GitBash = (Join-Path $TestDrive 'none.sh') } }
            Mock -ModuleName HaltLaunch Get-HLSafeChainPythonFinding { }
            $f = @(Test-HLSafeChain)
            @($f | Where-Object { $_.Severity -eq 'Red' }).Count | Should -BeGreaterThan 0
            @($f | Where-Object { $null -ne $_.PSObject.Properties['Addon'] }).Count | Should -Be 0
        }

        It 'Claude Code hook: no settings.json, no hook entry and a settings file that is not an object are tagged Amber on a PC with Claude Code' {
            Mock -ModuleName HaltLaunch Test-HLClaudeCodePresent { $true }
            $path = Join-Path $TestDrive 'claude-settings.json'
            Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { $path }
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
            $a = InModuleScope HaltLaunch { Get-HLClaudeHookFinding }
            $a.Severity | Should -Be 'Amber'
            $a.Title | Should -Be 'Safe Chain hook is not installed in Claude Code (no settings.json)'
            $a.Addon | Should -Be 'package-protection'
            Set-Content -LiteralPath $path -Value '{"theme":"auto"}'
            $b = InModuleScope HaltLaunch { Get-HLClaudeHookFinding }
            $b.Severity | Should -Be 'Amber'
            $b.Title | Should -Be 'Safe Chain hook is not in Claude Code settings.json'
            $b.Addon | Should -Be 'package-protection'
            Set-Content -LiteralPath $path -Value '[1,2]'
            $c = InModuleScope HaltLaunch { Get-HLClaudeHookFinding }
            $c.Title | Should -Be 'Safe Chain hook is not in Claude Code settings.json'
            $c.Addon | Should -Be 'package-protection'
        }

        It 'Claude Code hook: a PC without Claude Code gets an Info line, not an amber (decision 5)' {
            Mock -ModuleName HaltLaunch Test-HLClaudeCodePresent { $false }
            Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { Join-Path $TestDrive 'no-claude\settings.json' }
            $f = InModuleScope HaltLaunch { Get-HLClaudeHookFinding }
            $f.Severity | Should -Be 'Info'
            $f.Title | Should -Be 'Safe Chain hook is not installed in Claude Code (no settings.json)'
        }

        It 'Claude Code hook: a hook entry whose script is missing or changed is never tagged' {
            Mock -ModuleName HaltLaunch Test-HLClaudeCodePresent { $true }
            $path = Join-Path $TestDrive 'claude-settings2.json'
            Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { $path }
            Set-Content -LiteralPath $path -Value ('{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell","hooks":[{"type":"command","command":"node","args":["' + ((Join-Path $TestDrive 'gone\safe-chain-hook.js') -replace '\\', '/') + '"]}]}]}}')
            $f = InModuleScope HaltLaunch { Get-HLClaudeHookFinding }
            $f.Title | Should -Be 'Safe Chain hook script is missing'
            @($f.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }

        It 'npm audit: npm absent gives ONE tagged Gap for all the lockfiles; npm present but failing stays one Gap per lockfile, untagged' {
            $files = @(1, 2) | ForEach-Object { [pscustomobject]@{ Name = 'package-lock.json'; FullName = "C:\p$_\package-lock.json"; DirectoryName = "C:\p$_" } }
            Mock -ModuleName HaltLaunch Invoke-HLNpmAudit { throw 'cannot start npm' }
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
            $none = @(InModuleScope HaltLaunch -Parameters @{ F = $files } { param($F) Get-HLNpmAuditFinding -Root 'C:\' -Files $F })
            $none.Count | Should -Be 1
            $none[0].Severity | Should -Be 'Gap'
            $none[0].Title | Should -Be 'npm is not installed, so npm audit did not run on 2 lockfile(s)'
            $none[0].Addon | Should -Be 'package-protection'
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
            $failed = @(InModuleScope HaltLaunch -Parameters @{ F = $files } { param($F) Get-HLNpmAuditFinding -Root 'C:\' -Files $F })
            $failed.Count | Should -Be 2
            @($failed | Where-Object { $null -ne $_.PSObject.Properties['Addon'] }).Count | Should -Be 0
            $failed[0].Title | Should -Match 'npm audit could not run'
        }

        It 'Install-HLRepoDependency without Safe Chain says so before asking the install question, tagged to nothing' {
            Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
            Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
            Mock -ModuleName HaltLaunch Invoke-HLSafeChain { throw 'must not be called' }
            $root = Join-Path $TestDrive 'repo-nosc'
            $null = New-Item -ItemType Directory -Path $root -Force
            Set-Content -LiteralPath (Join-Path $root 'package.json') -Value '{}'
            $f = InModuleScope HaltLaunch -Parameters @{ R = $root } { param($R) Install-HLRepoDependency -Root $R }
            $f.Severity | Should -Be 'Amber'
            $f.Title | Should -Be 'Dependencies could not be installed'
            @($f.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
            Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly
            Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0 -Exactly
        }
    }

    Context 'known-problem-lookups' {
        It 'OSV-Scanner not installed is a tagged Gap; a scanner that timed out is not tagged' {
            Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { '' }
            $f = InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\x' }
            $f.Severity | Should -Be 'Gap'
            $f.Title | Should -Be 'Known security problems in this project''s packages were NOT looked up (OSV-Scanner is not installed)'
            $f.Addon | Should -Be 'known-problem-lookups'
            Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { 'C:\osv.exe' }
            Mock -ModuleName HaltLaunch Invoke-HLOsvScanner { [pscustomobject]@{ TimedOut = $true; ExitCode = -1; StdOut = ''; StdErr = '' } }
            $g = InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\x' }
            $g.Severity | Should -Be 'Gap'
            @($g.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }
    }

    Context 'python-tools' {
        BeforeAll {
            $script:ReqFiles = @([pscustomobject]@{ Name = 'requirements.txt'; FullName = 'C:\p\requirements.txt'; DirectoryName = 'C:\p' })
        }
        It 'scan-repo pip-audit missing is a tagged Info; present but unable to run is an untagged Gap' {
            Mock -ModuleName HaltLaunch Get-HLPipAuditPath { '' }
            $f = InModuleScope HaltLaunch -Parameters @{ F = $script:ReqFiles } { param($F) Get-HLPipAuditFinding -Root 'C:\p' -Files $F }
            $f.Severity | Should -Be 'Info'
            $f.Title | Should -Be 'Known security problems in this project''s Python packages were not looked up (pip-audit is not installed)'
            $f.Addon | Should -Be 'python-tools'
            Mock -ModuleName HaltLaunch Get-HLPipAuditPath { 'C:\pip-audit.exe' }
            Mock -ModuleName HaltLaunch Invoke-HLPipAudit { throw 'broke' }
            $g = @(InModuleScope HaltLaunch -Parameters @{ F = $script:ReqFiles } { param($F) Get-HLPipAuditFinding -Root 'C:\p' -Files $F })
            $g[0].Severity | Should -Be 'Gap'
            @($g[0].PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }

        It 'check-pip: pip-audit missing is a tagged Amber' {
            Mock -ModuleName HaltLaunch Get-HLPipAuditPath { '' }
            $f = InModuleScope HaltLaunch { Get-HLPipVulnerabilityFinding -Name 'requests' -Version '2.0.0' }
            $f.Severity | Should -Be 'Amber'
            $f.Title | Should -Be 'Known security problems in this Python package were NOT looked up (pip-audit is not installed)'
            $f.Addon | Should -Be 'python-tools'
        }

        It 'check-model: ModelScan missing is a tagged Amber; a run with nothing to scan is not tagged' {
            Mock -ModuleName HaltLaunch Invoke-HLModelScan { [pscustomobject]@{ Installed = $false; ExitCode = -1; Report = $null; Output = '' } }
            $f = InModuleScope HaltLaunch { Get-HLModelScanFinding -Path 'C:\m' }
            $f.Id | Should -Be 'modelscan-not-run'
            $f.Severity | Should -Be 'Amber'
            $f.Addon | Should -Be 'python-tools'
            Mock -ModuleName HaltLaunch Invoke-HLModelScan { [pscustomobject]@{ Installed = $true; ExitCode = 3; Report = $null; Output = '' } }
            $g = InModuleScope HaltLaunch { Get-HLModelScanFinding -Path 'C:\m' }
            @($g.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }
    }

    Context 'online-lookups' {
        BeforeAll { $script:Hash = 'a' * 64 }
        It 'VirusTotal: no key is a tagged Amber (id kept); a stored key whose lookup fails is an untagged Gap' {
            Mock -ModuleName HaltLaunch Get-HLSecret { $null }
            $f = InModuleScope HaltLaunch -Parameters @{ H = $script:Hash } { param($H) Get-HLVirusTotalFinding -Sha256 $H }
            $f.Id | Should -Be 'virustotal-not-checked'
            $f.Severity | Should -Be 'Amber'
            $f.Title | Should -Be 'The known-malware lookup was not done: no VirusTotal key is stored'
            $f.Addon | Should -Be 'online-lookups'
            Mock -ModuleName HaltLaunch Get-HLSecret { Get-FakeKey }
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'connection refused' }
            $g = InModuleScope HaltLaunch -Parameters @{ H = $script:Hash } { param($H) Get-HLVirusTotalFinding -Sha256 $H }
            $g.Severity | Should -Be 'Gap'
            @($g.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }

        It 'VirusTotal: the "no scan results" answer of the same id is never tagged' {
            Mock -ModuleName HaltLaunch Get-HLSecret { Get-FakeKey }
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod { [pscustomobject]@{ data = [pscustomobject]@{ attributes = [pscustomobject]@{ } } } }
            $g = InModuleScope HaltLaunch -Parameters @{ H = $script:Hash } { param($H) Get-HLVirusTotalFinding -Sha256 $H }
            @($g.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }
    }

    Context 'background-watching' {
        It 'scan-system: no admin task list is a tagged Amber; an old list is untagged' {
            Mock -ModuleName HaltLaunch Get-HLAdminTaskList { $null }
            $r = InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }
            $r.Findings[0].Id | Should -Be 'admin-task-list-missing'
            $r.Findings[0].Severity | Should -Be 'Amber'
            $r.Findings[0].Addon | Should -Be 'background-watching'
            Mock -ModuleName HaltLaunch Get-HLAdminTaskList { [pscustomobject]@{ Tasks = @(); Collected = (Get-Date).AddDays(-30); Complete = $true; Problems = @() } }
            $s = InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }
            $s.Findings[0].Id | Should -Be 'admin-task-list-stale'
            @($s.Findings[0].PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }

        It 'weekly admin task: no results is a tagged Amber; stale results are not' {
            $audit = Join-Path $TestDrive 'wk\admin-audit.json'
            Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { $audit }
            $f = InModuleScope HaltLaunch { Get-HLAdminTaskFreshnessFinding }
            $f.Id | Should -Be 'admin-task-missing'
            $f.Addon | Should -Be 'background-watching'
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $audit) -Force
            Set-Content -LiteralPath $audit -Value '{}'
            (Get-Item -LiteralPath $audit).LastWriteTime = (Get-Date).AddDays(-40)
            $g = InModuleScope HaltLaunch { Get-HLAdminTaskFreshnessFinding }
            $g.Id | Should -Be 'admin-task-stale'
            @($g.PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }

        It 'lockdown-audit: Security log size and audit policy "not checked (needs admin)" are tagged Info' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
            Mock -ModuleName HaltLaunch Get-WinEvent { throw 'access denied' }
            Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $TestDrive 'lk\none.json' }
            Mock -ModuleName HaltLaunch Invoke-HLAuditPol { [pscustomobject]@{ ExitCode = 5; StdOut = ''; StdErr = 'Access is denied.'; TimedOut = $false } }
            $log = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
            $size = @($log | Where-Object { $_.Title -eq 'Security log size: not checked (a normal window is not allowed to read it)' })
            $size.Count | Should -Be 1
            $size[0].Severity | Should -Be 'Info'
            $size[0].Addon | Should -Be 'background-watching'
            $needs = @($log | Where-Object { $_.Title -eq 'Audit policy: not checked (a normal window is not allowed to read it)' })
            $needs.Count | Should -Be 1
            $needs[0].Addon | Should -Be 'background-watching'
        }

        It 'post-run-check: the Security log not read is a tagged Amber' {
            Mock -ModuleName HaltLaunch Test-HLEventLogReadable { $false }
            Mock -ModuleName HaltLaunch Get-HLAdminSecurityEvent { $null }
            $f = InModuleScope HaltLaunch { Get-HLPostRunSecurityFinding -Since (Get-Date).AddDays(-1) -Until (Get-Date) }
            $f.Id | Should -Be 'post-run-security-log-not-read'
            $f.Severity | Should -Be 'Amber'
            $f.Addon | Should -Be 'background-watching'
        }

        It 'dashboard: the weekly-review "has not run" note is not added when Background watching is not set up' {
            Use-Addon @{ 'background-watching' = 'NotSetUp' }
            $now = Get-Date
            $report = [pscustomobject]@{ Command = 'lockdown-audit'; Target = ''; Time = $now.AddHours(-1); Verdict = 'Go'; Summary = 'GO'; Findings = @(); Path = 'x.json' }
            $notes = {
                $m = InModuleScope HaltLaunch -Parameters @{ R = $report; N = $now } {
                    param($R, $N)
                    Get-HLDashboardModel -Reports @($R) -Now $N -Days 7
                }
                $m
            }
            $model = & $notes
            @($model.Notes | Where-Object { $_ -match '^weekly-review has not run' }).Count | Should -Be 0
            Use-Addon @{}
            $model2 = & $notes
            @($model2.Notes | Where-Object { $_ -match '^weekly-review has not run' }).Count | Should -Be 1
        }
    }

    Context 'email-alerts' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-weekly' }
            Mock -ModuleName HaltLaunch Show-HLResult { }
            Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
            Mock -ModuleName HaltLaunch Write-Information { }
            Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { Get-PlainFinding 'Green' 'quiet' }
            Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-PlainFinding 'Green' 'quiet' }
            Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { Get-PlainFinding 'Green' 'quiet' }
            Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding { Get-PlainFinding 'Green' 'ran' }
            Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { [pscustomobject]@{ Verdict = 'Stop'; Summary = 's'; Findings = @((Get-PlainFinding 'Red' 'a real red')) } }
            Mock -ModuleName HaltLaunch Invoke-HLSystemScan { [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @() } }
        }
        It 'weekly review: "Not set yet" mail is a tagged Amber (left out only while Email alerts is not set up)' {
            Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $false; Sender = ''; Recipient = ''; Problem = 'Not set yet: a sender. Run .\setup\Set-HaltLaunchSecrets.ps1' } }
            $mail = { @($r.Findings | Where-Object { $_.Source -eq 'Alert' -and $_.Title -match 'could NOT be sent' }) }
            Use-Addon @{ 'email-alerts' = 'NotSetUp' }
            $r = Invoke-HLWeeklyReview -PassThru
            $left = @(& $mail)
            $left.Count | Should -Be 1
            $left[0].Severity | Should -Be 'Info'
            $left[0].WasSeverity | Should -Be 'Amber'
            $left[0].Addon | Should -Be 'email-alerts'
            Use-Addon @{}
            $r = Invoke-HLWeeklyReview -PassThru
            $kept = @(& $mail)
            $kept[0].Severity | Should -Be 'Amber'
        }

        It 'weekly review: a mail problem that is not "not set yet" is never tagged' {
            Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $false; Sender = ''; Recipient = ''; Problem = 'The stored Gmail app password could not be read by this Windows account.' } }
            Use-Addon @{ 'email-alerts' = 'NotSetUp' }
            $r = Invoke-HLWeeklyReview -PassThru
            $f = @($r.Findings | Where-Object { $_.Source -eq 'Alert' -and $_.Title -match 'could NOT be sent' })
            $f[0].Severity | Should -Be 'Amber'
            @($f[0].PSObject.Properties.Name) | Should -Not -Contain 'Addon'
        }
    }
}

Describe 'scan-system stops asking VirusTotal on the tag, not on the title' {
    BeforeEach { Use-Addon @{} }
    It 'the source tests the id and the Addon tag, not the words no API key' {
        $text = Get-Content -LiteralPath (Join-Path $script:Root 'HaltLaunch\Private\SystemScan.ps1') -Raw
        $text | Should -Not -Match "match 'no API key'"
        $text | Should -Match "-eq 'virustotal-not-checked' -and \(Get-HLPropertyText \`$answer 'Addon'\) -eq 'online-lookups'"
    }
}

Describe 'The install questions still read the unrelaxed findings (decision 4)' {
    BeforeEach { Use-Addon @{} }
    It 'Confirm-HLInstallDespiteStop still refuses on a Red that is left out of the result' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $red = Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'Aikido Safe Chain is not installed'
        Mock -ModuleName HaltLaunch Get-HLSandboxMode { [pscustomobject]@{ Active = $false } }
        $gate = InModuleScope HaltLaunch -Parameters @{ F = @($red) } { param($F) Confirm-HLInstallDespiteStop -Findings $F -What 'Install' }
        $gate.Proceed | Should -BeFalse
        $gate.Note.Title | Should -Match 'red findings'
    }

    It 'scan-repo -InstallDependencies still asks the NOT CHECKED question for a Gap that the result leaves out' {
        Use-Addon @{ 'known-problem-lookups' = 'NotSetUp' }
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { '' }
        Mock -ModuleName HaltLaunch Get-HLSandboxMode { [pscustomobject]@{ Active = $false } }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Confirm-HLInstallAfterNotChecked { $false }
        Mock -ModuleName HaltLaunch Install-HLRepoDependency { Get-PlainFinding 'Green' 'ran' }
        $repo = Join-Path $TestDrive 'repo-gate'
        $null = New-Item -ItemType Directory -Path $repo -Force
        Set-Content -LiteralPath (Join-Path $repo 'package.json') -Value '{"name":"x","version":"1.0.0"}'
        $r = Invoke-HLRepositoryScan -Path $repo -InstallDependencies -PassThru
        Should -Invoke -ModuleName HaltLaunch Confirm-HLInstallAfterNotChecked -Times 1 -Exactly -ParameterFilter { @($Gaps | Where-Object { $_.Addon -eq 'known-problem-lookups' -and $_.Severity -eq 'Gap' }).Count -eq 1 }
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        @($r.Findings | Where-Object { $null -ne $_.PSObject.Properties['LeftOut'] -and $_.WasSeverity -eq 'Gap' }).Count | Should -Be 1
        $r.Summary | Should -Match 'basic check'
    }

    It 'check-installer still offers the sandbox for a left-out "VirusTotal was not asked"' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $file = Join-Path $TestDrive 'setup-test.exe'
        Set-Content -LiteralPath $file -Value 'not really a program'
        Mock -ModuleName HaltLaunch Get-HLSignatureFinding { Get-PlainFinding 'Green' 'signed' }
        Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { Get-PlainFinding 'Green' 'origin' }
        Mock -ModuleName HaltLaunch Get-HLAntivirusFileFinding { Get-PlainFinding 'Green' 'clean' }
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer { Get-PlainFinding 'Info' 'offered' }
        $r = Test-HLInstaller -Path $file -PassThru
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 1 -Exactly
        $r.Verdict | Should -Be 'Go'
        $r.Summary | Should -Match '^GO \(basic check\)'
    }
}
