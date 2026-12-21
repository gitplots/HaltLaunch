# Task 7 of the overrides plan: the Overridden severity, and resolving overrides against
# findings. The real data folder, report folder and acknowledged list are never touched.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'no-settings.json' }
    Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { Join-Path $TestDrive 'accepted.json' }
    InModuleScope HaltLaunch { $script:SettingsCache = $null }
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-17T10:00:00'), 'Utc')

    function Get-TestFinding {
        param([string]$Severity = 'Red', [string]$Title = 'a thing', [string]$Id = '', [string]$Fingerprint = '', [switch]$KnownMalware)
        $f = [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = $Title; Detail = 'some detail'; Advice = 'do this'; Source = 'Test' }
        if ($Fingerprint) { $f | Add-Member -NotePropertyName Fingerprint -NotePropertyValue $Fingerprint }
        if ($KnownMalware) { $f | Add-Member -NotePropertyName KnownMalware -NotePropertyValue $true }
        $f
    }
    function Get-TestOverridden {
        param([string]$Title = 'a thing', [string]$Id = 'repo-x-111111111111', [string]$Reason = 'my own file')
        $f = Get-TestFinding -Severity Overridden -Title $Title -Id $Id -Fingerprint 'fp1'
        $f | Add-Member -NotePropertyName OverrideReason -NotePropertyValue $Reason
        $f | Add-Member -NotePropertyName OverrideMade -NotePropertyValue '2026-12-17'
        $f | Add-Member -NotePropertyName OverrideExpires -NotePropertyValue '2027-01-16'
        $f
    }
    function Get-TestEntry {
        param([string]$Id = 'repo-x-111111111111', [string]$Fingerprint = 'fp1', [datetime]$Made = $script:Now.AddDays(-1), [int]$Days = 30)
        [pscustomobject]@{ Id = $Id; Fingerprint = $Fingerprint; Command = 'scan-repo'; Target = 'C:\x'; Title = 't'; Reason = 'my own file'; Made = $Made; Expires = $Made.AddDays($Days) }
    }
    function Resolve-Test([object[]]$Findings, [object[]]$Overrides) {
        , @(InModuleScope HaltLaunch -Parameters @{ F = $Findings; O = $Overrides; N = $script:Now } {
                param($F, $O, $N)
                Resolve-HLOverriddenFinding -Findings $F -Overrides $O -Now $N
            })
    }
}

Describe 'Get-HLVerdict with Overridden' {
    It 'gives <Expected> for <Name>' -ForEach @(
        @{ Name = 'Red + Overridden'; Severities = @('Red', 'Overridden'); Expected = 'Stop' }
        @{ Name = 'Overridden + Gap'; Severities = @('Overridden', 'Gap'); Expected = 'Incomplete' }
        @{ Name = 'Overridden + Gap + Amber'; Severities = @('Overridden', 'Gap', 'Amber'); Expected = 'Incomplete' }
        @{ Name = 'Overridden alone'; Severities = @('Overridden'); Expected = 'Caution' }
        @{ Name = 'Overridden + Green'; Severities = @('Overridden', 'Green', 'Info'); Expected = 'Caution' }
        @{ Name = 'Overridden + Amber'; Severities = @('Overridden', 'Amber'); Expected = 'Caution' }
        @{ Name = 'Overridden + Accepted'; Severities = @('Overridden', 'Accepted'); Expected = 'Caution' }
    ) {
        $findings = @($Severities | ForEach-Object { Get-TestFinding -Severity $_ })
        $v = InModuleScope HaltLaunch -Parameters @{ F = $findings } { param($F) Get-HLVerdict -Findings $F }
        $v.Verdict | Should -Be $Expected
        $v.Verdict | Should -Not -Be 'Go'
    }

    It 'says how many STOP findings are overridden, and counts them' {
        $v = InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestOverridden), (Get-TestOverridden -Id 'b')) } { param($F) Get-HLVerdict -Findings $F }
        $v.Overridden | Should -Be 2
        $v.Summary | Should -Match '2 STOP finding\(s\) are overridden by you, at your own risk'
        $v.Summary | Should -Match '^CAUTION'
    }

    It 'adds the sentence to a STOP and an INCOMPLETE summary too' {
        $stop = InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestFinding Red), (Get-TestOverridden)) } { param($F) Get-HLVerdict -Findings $F }
        $stop.Summary | Should -Match '^STOP'
        $stop.Summary | Should -Match '1 STOP finding\(s\) are overridden by you'
        $gap = InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestFinding Gap), (Get-TestOverridden)) } { param($F) Get-HLVerdict -Findings $F }
        $gap.Summary | Should -Match '^INCOMPLETE'
        $gap.Summary | Should -Match '1 STOP finding\(s\) are overridden by you'
    }

    It 'leaves every summary unchanged when nothing is overridden' {
        (InModuleScope HaltLaunch { Get-HLVerdict -Findings @() }).Summary | Should -Be 'GO: nothing worrying was found by the checks that ran.'
        (InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestFinding Amber)) } { param($F) Get-HLVerdict -Findings $F }).Summary | Should -Be 'CAUTION: 1 thing(s) to check before you continue.'
    }

    It 'still refuses Overridden from New-HLFinding (it is only given late)' {
        { InModuleScope HaltLaunch { New-HLFinding -Severity Overridden -Title 't' } } | Should -Throw
    }
}

Describe 'severity order and label' {
    It 'orders Red, Overridden, Gap, Amber, Accepted, Info, Green' {
        (InModuleScope HaltLaunch { Get-HLSeverityOrder }) -join ',' | Should -Be 'Red,Overridden,Gap,Amber,Accepted,Info,Green'
    }
    It 'labels it STOP - OVERRIDDEN BY YOU' {
        InModuleScope HaltLaunch { Get-HLSeverityLabel -Severity Overridden } | Should -Be 'STOP - OVERRIDDEN BY YOU'
        InModuleScope HaltLaunch { Get-HLSeverityLabel -Severity Gap } | Should -Be 'NOT CHECKED'
        InModuleScope HaltLaunch { Get-HLSeverityLabel -Severity Red } | Should -Be 'RED'
    }
    It 'cleans the override reason of control characters' {
        $f = Get-TestOverridden -Reason ("bad" + [char]27 + "[31m reason`r`nnext")
        $clean = InModuleScope HaltLaunch -Parameters @{ F = $f } { param($F) Get-HLCleanFinding -Finding $F }
        $clean.OverrideReason | Should -Not -Match '\x1b'
        $clean.OverrideReason | Should -Match '<U\+001B>'
    }
}

Describe 'reports and console output' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        function Write-OverrideReport([object[]]$Findings) {
            InModuleScope HaltLaunch -Parameters @{ F = $Findings; R = $script:Reports } {
                param($F, $R)
                Write-HLReport -Command 'scan-repo' -Target 'x' -Findings $F -ReportRoot $R -Now (Get-Date)
            }
        }
    }

    It 'prints the label, the detail, the advice and the override line in the text and json reports' {
        $r = Write-OverrideReport @((Get-TestOverridden -Title 'agent file has hidden text'))
        $r.Verdict | Should -Be 'Caution'
        $text = Get-Content -Raw -LiteralPath $r.TextPath
        $text | Should -Match '\[STOP - OVERRIDDEN BY YOU\] agent file has hidden text'
        $text | Should -Match 'some detail'
        $text | Should -Match 'What to do: do this'
        $text | Should -Match 'Overridden by you on 2026-12-17 until 2027-01-16: my own file'
        $json = Get-Content -Raw -LiteralPath $r.JsonPath | ConvertFrom-Json
        $json.verdict | Should -Be 'Caution'
        $json.findings[0].Severity | Should -Be 'Overridden'
        $json.findings[0].OverrideReason | Should -Be 'my own file'
        $json.findings[0].Fingerprint | Should -Be 'fp1'
    }

    It 'lists an Overridden finding after Red and before Amber in the text report' {
        $r = Write-OverrideReport @((Get-TestFinding Amber 'amber one'), (Get-TestOverridden -Title 'over one'), (Get-TestFinding Red 'red one'))
        $text = Get-Content -Raw -LiteralPath $r.TextPath
        $text.IndexOf('red one') | Should -BeLessThan $text.IndexOf('over one')
        $text.IndexOf('over one') | Should -BeLessThan $text.IndexOf('amber one')
    }

    It 'shows it on the console with the same wording' {
        $out = InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestOverridden -Title 'over one')) } {
            param($F)
            Show-HLResult -Heading 'scan-repo x' -Findings $F 6>&1 | Out-String
        }
        $out | Should -Match 'STOP - OVERRIDDEN BY YOU\] over one'
        $out | Should -Match 'Overridden by you on 2026-12-17 until 2027-01-16: my own file'
        $out | Should -Match 'CAUTION'
    }

    It 'loads an old report (no override fields) and a report with an Overridden finding in the dashboard reader' {
        $root = Join-Path $TestDrive 'dash-old'
        $null = New-Item -ItemType Directory -Path (Join-Path $root '2026-12-16') -Force
        $old = '{"command":"scan-repo","target":"x","time":"2026-12-16T10:00:00","computer":"PC","verdict":"Caution","summary":"s","findings":[{"Severity":"Overridden","Title":"t","Detail":"","Advice":"","Source":"x"}]}'
        [IO.File]::WriteAllText((Join-Path $root '2026-12-16\100000-scan-repo.json'), $old)
        $read = InModuleScope HaltLaunch -Parameters @{ R = $root } { param($R) Get-HLDashboardReport -ReportRoot $R -Since ([datetime]'2026-12-01') }
        @($read.Reports).Count | Should -Be 1
        @($read.Unreadable).Count | Should -Be 0
        $read.Reports[0].Findings[0].Severity | Should -Be 'Overridden'
    }
}

Describe 'the dashboard' {
    BeforeAll {
        function Get-TestReport([object[]]$Findings, [string]$Verdict = 'Caution') {
            [pscustomobject]@{ Command = 'scan-repo'; Target = 'C:\x'; Time = [datetime]'2026-12-16T10:00:00'; Verdict = $Verdict; Summary = 's'
                Findings = $Findings; Folder = '2026-12-16'; TextName = '' }
        }
        function Get-TestModel([object[]]$Findings, [object[]]$Acknowledged = @()) {
            InModuleScope HaltLaunch -Parameters @{ R = (Get-TestReport $Findings); A = $Acknowledged } {
                param($R, $A)
                Get-HLDashboardModel -Reports @($R) -Now ([datetime]'2026-12-17T10:00:00') -Acknowledged $A -StaleDays 365
            }
        }
    }

    It 'lists an overridden finding as open and gives Caution, never Go' {
        $m = Get-TestModel @((Get-TestOverridden))
        $m.Overall | Should -Be 'Caution'
        @($m.Open).Count | Should -Be 1
        $m.Open[0].Severity | Should -Be 'Overridden'
        $m.Overridden | Should -Be 1
        $m.Headline | Should -Match 'overridden by you'
    }

    It 'still gives Stop for a Red beside it, and Incomplete for a Gap' {
        (Get-TestModel @((Get-TestOverridden), (Get-TestFinding Red 'r'))).Overall | Should -Be 'Stop'
        (Get-TestModel @((Get-TestOverridden), (Get-TestFinding Gap 'g'))).Overall | Should -Be 'Incomplete'
    }

    It 'never counts an overridden finding as handled, even with a matching acknowledgement' {
        $first = Get-TestModel @((Get-TestOverridden))
        $ack = [pscustomobject]@{ Key = $first.Open[0].Key; Reason = 'x'; Acknowledged = '2026-12-17'; Severity = 'Overridden'; Title = 't'; From = 'f' }
        $m = Get-TestModel @((Get-TestOverridden)) @($ack)
        @($m.Acknowledged).Count | Should -Be 0
        @($m.Open).Count | Should -Be 1
        $m.Overall | Should -Be 'Caution'
    }

    It 'shows it in the HTML with its own class, label and override line, and no acknowledge hint' {
        $m = Get-TestModel @((Get-TestOverridden -Title 'over one'))
        $html = InModuleScope HaltLaunch -Parameters @{ M = $m; R = $TestDrive } { param($M, $R) ConvertTo-HLDashboardHtml -Model $M -ReportRoot $R -Now ([datetime]'2026-12-17T10:00:00') }
        $html | Should -Match 'class="f overridden"'
        $html | Should -Match 'STOP - OVERRIDDEN BY YOU'
        $html | Should -Match 'Overridden by you on 2026-12-17 until 2027-01-16: my own file'
        $html | Should -Match 'li\.f\.overridden'
        $html | Should -Not -Match 'Show-HLDashboard -Accept'
    }

    It 'refuses to acknowledge it with Show-HLDashboard -Accept' {
        $root = Join-Path $TestDrive 'dash-ack'
        $ackFile = Join-Path $root 'state\ack.json'
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledgedPath { $ackFile }
        Mock -ModuleName HaltLaunch Start-Process { }
        Mock -ModuleName HaltLaunch Write-Information { }
        $over = Get-TestOverridden -Title 'over one'
        InModuleScope HaltLaunch -Parameters @{ F = $over; R = $root } {
            param($F, $R)
            $null = Write-HLReport -Command 'scan-repo' -Target 'x' -Findings @($F) -ReportRoot $R -Now (Get-Date).AddHours(-1)
        }
        $model = Get-HLDashboardData -ReportRoot $root
        $key = @($model.Open)[0].Key
        $warnings = @()
        $null = Show-HLDashboard -ReportRoot $root -NoOpen -Accept $key -Reason 'x' -WarningVariable warnings -WarningAction SilentlyContinue
        ($warnings -join ' ') | Should -Match 'overrode'
        Test-Path -LiteralPath $ackFile | Should -BeFalse
    }
}

Describe 'scan-system' {
    It 'Copy-HLFinding keeps Overridden, the fingerprint, known malware and the override fields' {
        $f = Get-TestOverridden
        $f | Add-Member -NotePropertyName KnownMalware -NotePropertyValue $true
        $copy = InModuleScope HaltLaunch -Parameters @{ F = $f } { param($F) Copy-HLFinding -Finding $F -Title 'nested: a thing' }
        $copy.Severity | Should -Be 'Overridden'
        $copy.Fingerprint | Should -Be 'fp1'
        $copy.KnownMalware | Should -BeTrue
        $copy.OverrideReason | Should -Be 'my own file'
        $copy.OverrideMade | Should -Be '2026-12-17'
        $copy.OverrideExpires | Should -Be '2027-01-16'
        $copy.Id | Should -Be 'repo-x-111111111111'
    }

    It 'Copy-HLFinding keeps the fingerprint of a Red too' {
        $copy = InModuleScope HaltLaunch -Parameters @{ F = (Get-TestFinding Red 'r' 'id-1' 'fpx') } { param($F) Copy-HLFinding -Finding $F -Title 'nested: r' }
        $copy.Severity | Should -Be 'Red'
        $copy.Fingerprint | Should -Be 'fpx'
    }

    It 'Get-HLNestedFinding lists an overridden finding and says so in the summary line' {
        $result = [pscustomobject]@{ Verdict = 'Caution'; Summary = 's'; Findings = @((Get-TestOverridden -Title 'over one'), (Get-TestFinding Amber 'odd')) }
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = $result } {
                param($R)
                Get-HLNestedFinding -Label 'Repo demo' -Source 'Repos' -ArgumentList @($R) -Script { param($x) $x }
            })
        $f.Count | Should -Be 3
        $f[0].Severity | Should -Be 'Overridden'
        $f[0].Title | Should -Be 'Repo demo: over one'
        $f[2].Title | Should -Match '1 overridden by you'
        $f[2].Title | Should -Match '1 amber'
    }

    It 'Get-HLNestedFinding keeps its old summary text when nothing is overridden' {
        $result = [pscustomobject]@{ Verdict = 'Stop'; Summary = 's'; Findings = @((Get-TestFinding Red 'bad'), (Get-TestFinding Amber 'odd')) }
        $f = @(InModuleScope HaltLaunch -Parameters @{ R = $result } {
                param($R)
                Get-HLNestedFinding -Label 'Repo demo' -Source 'Repos' -ArgumentList @($R) -Script { param($x) $x }
            })
        $f[2].Title | Should -Match '^Repo demo: 1 red, 0 not checked, 1 amber \(listed above\)'
    }

    It 'lists an overridden finding again on every later scan, like a red one' {
        $state = @{ findings = @{}; lastRun = '' }
        $entry = @{ Part = 'a'; Finding = (Get-TestOverridden -Title 'over one') }
        $run = { param($S, $E, $N) InModuleScope HaltLaunch -Parameters @{ S = $S; E = $E; N = $N } { param($S, $E, $N) Select-HLSystemScanChange -State $S -Entries @($E) -PartsRun @('a') -Now $N } }
        $null = & $run $state $entry (Get-Date)
        $second = & $run $state $entry (Get-Date)
        @($second.Shown).Count | Should -Be 1
        $second.Shown[0].Title | Should -Match '^STILL THERE: over one'
        $second.Shown[0].Severity | Should -Be 'Overridden'
    }
}

Describe 'alerts' {
    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-alert' }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = '' } }
    }

    It 'lists overridden findings in the email at the Amber level, and not at the Red level' {
        $result = [pscustomobject]@{ Verdict = 'Caution'; Summary = 's'; TextPath = ''; Findings = @((Get-TestOverridden -Title 'over one')) }
        $null = InModuleScope HaltLaunch -Parameters @{ R = $result } { param($R) Send-HLFindingAlert -What 'x' -Result $R -EmailFrom Amber }
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -ParameterFilter { $Body -match 'OVERRIDDEN BY YOU\] over one' }
    }

    It 'follows CAUTION''s rule: no email at the Red level for an overridden-only result' {
        $result = [pscustomobject]@{ Verdict = 'Caution'; Summary = 's'; TextPath = ''; Findings = @((Get-TestOverridden)) }
        $out = InModuleScope HaltLaunch -Parameters @{ R = $result } { param($R) Send-HLFindingAlert -What 'x' -Result $R -EmailFrom Red }
        $out.Email | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly
    }
}

Describe 'Resolve-HLOverriddenFinding' {
    It 'marks a matching Red as Overridden with the reason and dates, without changing the caller''s object' {
        $red = Get-TestFinding Red 'bad' 'repo-x-111111111111' 'fp1'
        $out = Resolve-Test @($red) @((Get-TestEntry))
        $out[0].Severity | Should -Be 'Overridden'
        $out[0].OverrideReason | Should -Be 'my own file'
        $out[0].OverrideMade | Should -Match '^\d{4}-\d{2}-\d{2}$'
        $out[0].OverrideExpires | Should -Match '^\d{4}-\d{2}-\d{2}$'
        $red.Severity | Should -Be 'Red'
    }

    It 'passes through everything that does not match: <Name>' -ForEach @(
        @{ Name = 'a different id'; Sev = 'Red'; Id = 'other-id'; Fp = 'fp1'; Malware = $false }
        @{ Name = 'changed content'; Sev = 'Red'; Id = 'repo-x-111111111111'; Fp = 'fp2'; Malware = $false }
        @{ Name = 'no id'; Sev = 'Red'; Id = ''; Fp = 'fp1'; Malware = $false }
        @{ Name = 'no fingerprint'; Sev = 'Red'; Id = 'repo-x-111111111111'; Fp = ''; Malware = $false }
        @{ Name = 'an unreadable fingerprint'; Sev = 'Red'; Id = 'repo-x-111111111111'; Fp = 'unreadable'; Malware = $false }
        @{ Name = 'known malware'; Sev = 'Red'; Id = 'repo-x-111111111111'; Fp = 'fp1'; Malware = $true }
        @{ Name = 'an Amber with the id'; Sev = 'Amber'; Id = 'repo-x-111111111111'; Fp = 'fp1'; Malware = $false }
        @{ Name = 'a Gap with the id'; Sev = 'Gap'; Id = 'repo-x-111111111111'; Fp = 'fp1'; Malware = $false }
    ) {
        $finding = Get-TestFinding $Sev 'b' $Id $Fp -KnownMalware:$Malware
        $out = Resolve-Test @($finding) @((Get-TestEntry))
        $out[0].Severity | Should -Be $Sev
    }

    It 'never resolves known malware, even with a forged entry for it' {
        $malware = Get-TestFinding Red 'bad' 'repo-osv-malware' 'fp1' -KnownMalware
        $out = Resolve-Test @($malware) @((Get-TestEntry -Id 'repo-osv-malware'))
        $out[0].Severity | Should -Be 'Red'
    }

    It 'never resolves an unreadable fingerprint, even with a forged entry that says unreadable' {
        $red = Get-TestFinding Red 'bad' 'repo-x-111111111111' 'unreadable'
        $out = Resolve-Test @($red) @((Get-TestEntry -Fingerprint 'unreadable'))
        $out[0].Severity | Should -Be 'Red'
    }

    It 'does not resolve with an expired entry or one made in the future' {
        $red = Get-TestFinding Red 'bad' 'repo-x-111111111111' 'fp1'
        (Resolve-Test @($red) @((Get-TestEntry -Made $script:Now.AddDays(-40) -Days 30)))[0].Severity | Should -Be 'Red'
        (Resolve-Test @($red) @((Get-TestEntry -Made $script:Now.AddDays(3))))[0].Severity | Should -Be 'Red'
        (Resolve-Test @($red) @((Get-TestEntry -Made $script:Now.AddDays(-1) -Days 120)))[0].Severity | Should -Be 'Red'
    }

    It 'brings Red back when the content changes (the fingerprint no longer matches)' {
        $entries = @((Get-TestEntry -Fingerprint 'content-a'))
        (Resolve-Test @((Get-TestFinding Red 'bad' 'repo-x-111111111111' 'content-a')) $entries)[0].Severity | Should -Be 'Overridden'
        (Resolve-Test @((Get-TestFinding Red 'bad' 'repo-x-111111111111' 'content-b')) $entries)[0].Severity | Should -Be 'Red'
    }

    It 'overrides one of two contents under the same id and leaves the other Red' {
        $a = Get-TestFinding Red 'copy a' 'repo-x-111111111111' 'content-a'
        $b = Get-TestFinding Red 'copy b' 'repo-x-111111111111' 'content-b'
        $out = Resolve-Test @($a, $b) @((Get-TestEntry -Fingerprint 'content-a'))
        $out.Count | Should -Be 2
        $out[0].Severity | Should -Be 'Overridden'
        $out[1].Severity | Should -Be 'Red'
    }

    It 'returns nothing for no findings and everything unchanged for no overrides' {
        @(InModuleScope HaltLaunch { Resolve-HLOverriddenFinding -Findings @() -Overrides @() }).Count | Should -Be 0
        $out = Resolve-Test @((Get-TestFinding Red 'bad' 'repo-x-111111111111' 'fp1')) @()
        $out[0].Severity | Should -Be 'Red'
    }

    It 'gives an overridden finding to the verdict as Caution, and a Red beside it as Stop' {
        $a = Get-TestFinding Red 'copy a' 'repo-x-111111111111' 'content-a'
        $b = Get-TestFinding Red 'copy b' 'repo-x-111111111111' 'content-b'
        $out = Resolve-Test @($a, $b) @((Get-TestEntry -Fingerprint 'content-a'))
        (InModuleScope HaltLaunch -Parameters @{ F = $out } { param($F) Get-HLVerdict -Findings $F }).Verdict | Should -Be 'Stop'
        $only = Resolve-Test @($a) @((Get-TestEntry -Fingerprint 'content-a'))
        (InModuleScope HaltLaunch -Parameters @{ F = $only } { param($F) Get-HLVerdict -Findings $F }).Verdict | Should -Be 'Caution'
    }
}

Describe 'Set-HLKnownMalware' {
    It 'marks the finding and keeps it in the JSON report' {
        $f = InModuleScope HaltLaunch { New-HLFinding -Severity Red -Title 'bad' | Set-HLKnownMalware }
        $f.KnownMalware | Should -BeTrue
        $json = $f | ConvertTo-Json
        $json | Should -Match '"KnownMalware":\s*true'
    }
}

Describe 'an id, or an override, does not make a finding acceptable' {
    BeforeEach {
        Mock -ModuleName HaltLaunch Set-HLAcceptedFinding { }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFinding { @() }
        Mock -ModuleName HaltLaunch Write-Information { }
    }

    It 'refuses -Accept for a Red with an id and a fingerprint' {
        $red = Get-TestFinding Red 'bad' 'repo-x-111111111111' 'fp1'
        $warnings = @()
        $null = InModuleScope HaltLaunch -Parameters @{ F = $red } {
            param($F)
            Resolve-HLAuditAcceptance -Findings @($F) -CommandName 'scan-repo' -Accept 'repo-x-111111111111' -Reason 'why' -WarningAction SilentlyContinue
        } 3>&1 | ForEach-Object { $warnings += $_ }
        Should -Invoke -ModuleName HaltLaunch Set-HLAcceptedFinding -Times 0 -Exactly
    }

    It 'refuses -Accept for an Overridden finding' {
        $over = Get-TestOverridden
        $null = InModuleScope HaltLaunch -Parameters @{ F = $over } {
            param($F)
            Resolve-HLAuditAcceptance -Findings @($F) -CommandName 'scan-repo' -Accept 'repo-x-111111111111' -Reason 'why' -WarningAction SilentlyContinue
        }
        Should -Invoke -ModuleName HaltLaunch Set-HLAcceptedFinding -Times 0 -Exactly
    }

    It 'does not turn a Red or an Overridden finding into Accepted, even when its id is on the accepted list' {
        $entry = [pscustomobject]@{ Id = 'repo-x-111111111111'; Reason = 'r'; Accepted = '2026-12-01'; Fingerprint = 'fp1'; Version = '' }
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestFinding Red 'bad' 'repo-x-111111111111' 'fp1'), (Get-TestOverridden)); A = $entry } {
                param($F, $A)
                Resolve-HLAcceptedFinding -Findings $F -Accepted @($A)
            })
        $out[0].Severity | Should -Be 'Red'
        $out[1].Severity | Should -Be 'Overridden'
    }

    It 'does not add the "how to accept" advice to a Red or an Overridden finding' {
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = @((Get-TestFinding Red 'bad' 'repo-x-111111111111' 'fp1'), (Get-TestOverridden)) } {
                param($F)
                Resolve-HLAuditAcceptance -Findings $F -CommandName 'scan-repo'
            })
        @($out | Where-Object { $_.Advice -match '-Accept' }).Count | Should -Be 0
    }
}

Describe 'the Green line of scan-repo' {
    It 'does not say nothing was found when an agent file finding is overridden' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Public\Invoke-HLRepositoryScan.ps1')
        $text | Should -Match "Severity -in @\('Amber', 'Red', 'Overridden', 'Gap'\)"
    }
}
