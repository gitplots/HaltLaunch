BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
}

Describe 'Module' {
    It 'imports and exports Get-HLPackageAge' {
        (Get-Command -Module HaltLaunch).Name | Should -Contain 'Get-HLPackageAge'
    }

    It 'has a valid manifest' {
        { Test-ModuleManifest (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -ErrorAction Stop } |
            Should -Not -Throw
    }
}

Describe 'Get-HLVerdict' {
    It 'is Go with no findings' {
        InModuleScope HaltLaunch {
            (Get-HLVerdict -Findings @()).Verdict | Should -Be 'Go'
        }
    }

    It 'is Caution with an amber finding' {
        InModuleScope HaltLaunch {
            $f = @(
                New-HLFinding -Severity Green -Title 'ok'
                New-HLFinding -Severity Amber -Title 'hmm'
            )
            (Get-HLVerdict -Findings $f).Verdict | Should -Be 'Caution'
        }
    }

    It 'is Stop when anything is red' {
        InModuleScope HaltLaunch {
            $f = @(
                New-HLFinding -Severity Amber -Title 'hmm'
                New-HLFinding -Severity Red -Title 'bad'
            )
            $v = Get-HLVerdict -Findings $f
            $v.Verdict | Should -Be 'Stop'
            $v.Red | Should -Be 1
        }
    }
    It 'is Incomplete when a check could not run and nothing is red' {
        InModuleScope HaltLaunch {
            $v = Get-HLVerdict -Findings @(New-HLFinding -Severity Gap -Title 'OSV did not answer')
            $v.Verdict | Should -Be 'Incomplete'
            $v.Gap | Should -Be 1
            $v.Summary | Should -Match '^INCOMPLETE: 1 check\(s\) could not run'
        }
    }
    It 'puts Incomplete above Caution and names both' {
        InModuleScope HaltLaunch {
            $v = Get-HLVerdict -Findings @(
                New-HLFinding -Severity Gap -Title 'g'
                New-HLFinding -Severity Amber -Title 'a')
            $v.Verdict | Should -Be 'Incomplete'
            $v.Summary | Should -Match 'Also 1 thing\(s\) to check'
        }
    }
    It 'is still Stop when something is red, whatever else there is' {
        InModuleScope HaltLaunch {
            (Get-HLVerdict -Findings @(
                New-HLFinding -Severity Gap -Title 'g'
                New-HLFinding -Severity Red -Title 'r')).Verdict | Should -Be 'Stop'
        }
    }
    It 'is still Go with only Info and Green findings' {
        InModuleScope HaltLaunch {
            $v = Get-HLVerdict -Findings @(
                New-HLFinding -Severity Info -Title 'i'
                New-HLFinding -Severity Green -Title 'ok')
            $v.Verdict | Should -Be 'Go'
            $v.Gap | Should -Be 0
        }
    }
}

Describe 'New-HLFinding' {
    It 'cleans the title onto one line and the detail without losing line breaks' {
        InModuleScope HaltLaunch {
            $f = New-HLFinding -Severity Amber -Title ("a`nb" + [char]0x1B) -Detail ("x`ny" + [char]0x202E)
            $f.Title | Should -BeExactly 'a<LF>b<U+001B>'
            $f.Detail | Should -BeExactly "x`ny<U+202E>"
        }
    }
    It 'keeps up to 4000 characters of detail' {
        InModuleScope HaltLaunch {
            (New-HLFinding -Severity Info -Title 't' -Detail ('d' * 3000)).Detail.Length | Should -Be 3000
            (New-HLFinding -Severity Info -Title 't' -Detail ('d' * 5000)).Detail.Length | Should -Be 4000
        }
    }
}

Describe 'Write-HLReport' {
    It 'writes JSON and a plain-English text file under the dated folder' {
        InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'reports') } {
            param($Root)
            $f = @(New-HLFinding -Severity Red -Title 'postinstall script' -Detail 'echo hi' -Advice 'read it')
            $now = Get-Date '2026-12-12T10:11:12'
            $r = Write-HLReport -Command 'scan-repo' -Target 'C:\x' -Findings $f -ReportRoot $Root -Now $now

            $r.Verdict | Should -Be 'Stop'
            $r.JsonPath | Should -Be (Join-Path $Root '2026-12-12\101112-scan-repo.json')
            (Get-Content -Raw $r.JsonPath | ConvertFrom-Json).findings[0].Title | Should -Be 'postinstall script'
            $text = Get-Content -Raw $r.TextPath
            $text | Should -Match 'STOP'
            $text | Should -Match '\[RED\] postinstall script'
            $text | Should -Match 'What to do: read it'
        }
    }

    It 'a Gap finding gives Incomplete and prints as NOT CHECKED in both files' {
        InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'gap') } {
            param($Root)
            $f = @(New-HLFinding -Severity Gap -Title 'scan did not run' -Detail 'it failed' -Advice 'run it again')
            $r = Write-HLReport -Command 'scan-repo' -Target 'C:\x' -Findings $f -ReportRoot $Root -Now (Get-Date '2026-12-12T10:11:12')
            $r.Verdict | Should -Be 'Incomplete'
            $text = Get-Content -Raw $r.TextPath
            $text | Should -Match 'INCOMPLETE'
            $text | Should -Match '\[NOT CHECKED\] scan did not run'
            $text | Should -Match 'What to do: run it again'
            $f2 = @($f + (New-HLFinding -Severity Amber -Title 'amber-title') + (New-HLFinding -Severity Red -Title 'red-title'))
            $r2 = Write-HLReport -Command 'scan-repo' -Findings $f2 -ReportRoot $Root -Now (Get-Date '2026-12-12T10:11:13')
            $t2 = Get-Content -Raw $r2.TextPath
            $t2.IndexOf('red-title') | Should -BeLessThan $t2.IndexOf('scan did not run')
            $t2.IndexOf('scan did not run') | Should -BeLessThan $t2.IndexOf('amber-title')
            $json = Get-Content -Raw $r.JsonPath | ConvertFrom-Json
            $json.verdict | Should -Be 'Incomplete'
            $json.findings[0].Severity | Should -Be 'Gap'
        }
    }

    It 'shows control characters in the target as markers in both files' {
        InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'target-clean') } {
            param($Root)
            $target = 'C:\x' + [char]0x1B + '[2K'
            $r = Write-HLReport -Command 'scan-repo' -Target $target -Findings @() -ReportRoot $Root -Now (Get-Date '2026-12-12T10:11:12')
            $text = Get-Content -Raw $r.TextPath
            $json = Get-Content -Raw $r.JsonPath
            $text.Contains([string][char]0x1B) | Should -BeFalse
            $json.Contains([string][char]0x1B) | Should -BeFalse
            $text | Should -Match ([regex]::Escape('Target: C:\x<U+001B>[2K'))
        }
    }

    It 'cleans AcceptedReason in the json file too' {
        InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'reason') } {
            param($Root)
            $f = New-HLFinding -Severity Amber -Title 'acc'
            $f.Severity = 'Accepted'
            $f | Add-Member -NotePropertyName AcceptedReason -NotePropertyValue ('why' + [char]0x1B)
            $f | Add-Member -NotePropertyName AcceptedOn -NotePropertyValue '2026-12-12'
            $r = Write-HLReport -Command 'scan-repo' -Findings @($f) -ReportRoot $Root -Now (Get-Date '2026-12-12T10:11:12')
            (Get-Content -Raw $r.JsonPath).Contains([string][char]0x1B) | Should -BeFalse
            ((Get-Content -Raw $r.JsonPath | ConvertFrom-Json).findings[0].AcceptedReason) | Should -Be 'why<U+001B>'
        }
    }

    It 'cleans a title changed after creation, and leaves the caller''s finding alone' {
        InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'late-title') } {
            param($Root)
            $bidi = [string][char]0x202E
            $f = New-HLFinding -Severity Amber -Title 'ok' -Detail 'd'
            $f.Title = 'bad' + $bidi
            $f | Add-Member -NotePropertyName Fingerprint -NotePropertyValue 'abc'
            $r = Write-HLReport -Command 'scan-repo' -Findings @($f) -ReportRoot $Root -Now (Get-Date '2026-12-12T10:11:12')
            $text = Get-Content -Raw $r.TextPath
            $json = Get-Content -Raw $r.JsonPath
            $text | Should -Match ([regex]::Escape('bad<U+202E>'))
            (($json | ConvertFrom-Json).findings[0].Title) | Should -Be 'bad<U+202E>'
            $text.Contains($bidi) | Should -BeFalse
            $json.Contains($bidi) | Should -BeFalse
            ($json | ConvertFrom-Json).findings[0].Fingerprint | Should -Be 'abc'
            $f.Title | Should -Be ('bad' + $bidi)
        }
    }

    It 'does not overwrite a report written in the same second' {
        InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'same-second') } {
            param($Root)
            $now = Get-Date '2026-12-12T10:11:12'
            $first = Write-HLReport -Command 'check-installer' -Target 'one' -Findings @() -ReportRoot $Root -Now $now
            $second = Write-HLReport -Command 'check-installer' -Target 'two' -Findings @() -ReportRoot $Root -Now $now
            $second.JsonPath | Should -Be (Join-Path $Root '2026-12-12\101112-check-installer-2.json')
            $second.TextPath | Should -Be (Join-Path $Root '2026-12-12\101112-check-installer-2.txt')
            (Get-Content -Raw $first.JsonPath | ConvertFrom-Json).target | Should -Be 'one'
            (Get-Content -Raw $second.JsonPath | ConvertFrom-Json).target | Should -Be 'two'
        }
    }

    It 'defaults to <profile>\Documents\SecurityReviews' {
        InModuleScope HaltLaunch {
            Get-HLReportRoot | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews')
        }
    }
}

Describe 'Reports of test runs' {
    BeforeAll {
        $script:RealRoot = Join-Path $TestDrive 'Documents\SecurityReviews'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:RealRoot }
    }

    It 'treats "<Target>" as a test run' -ForEach @(
        @{ Target = 'C:\Users\someone\AppData\Local\Temp\claude\s\123\scratchpad\iso-demo' }
        @{ Target = 'C:\Users\someone\AppData\Local\Temp\claude' }
        @{ Target = 'c:/users/someone/appdata/local/temp/CLAUDE/x/notes.zip' }
        @{ Target = 'C:\Users\someone\Projects\HaltLaunch\tests\fixtures\evil-npm' }
        @{ Target = 'tests\fixtures\evil-npm\package.json' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ T = $Target } { Test-HLTestRunTarget -Target $T } | Should -BeTrue
    }

    It 'does not treat "<Target>" as a test run' -ForEach @(
        @{ Target = '' }
        @{ Target = 'MYPC' }
        @{ Target = 'quick' }
        @{ Target = 'requests==2.34.2' }
        @{ Target = 'https://github.com/expressjs/express' }
        @{ Target = 'C:\Users\someone\Downloads\setup.exe' }
        @{ Target = 'C:\Users\someone\AppData\Local\Temp\claude-installer\setup.exe' }
        @{ Target = 'C:\Users\someone\AppData\Local\Temp\setup.exe' }
        @{ Target = 'C:\Projects\app\tests\fixtures-old\x' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ T = $Target } { Test-HLTestRunTarget -Target $T } | Should -BeFalse
    }

    It 'puts the test-run folder beside the report folder, not inside it' {
        InModuleScope HaltLaunch { Get-HLTestRunReportRoot } | Should -Be (Join-Path $TestDrive 'Documents\SecurityReviews_test-runs')
    }

    It 'never writes the report of "<Target>" into the real report folder' -ForEach @(
        @{ Target = 'C:\Users\someone\AppData\Local\Temp\claude\s\1\scratchpad\vuln-sample' }
        @{ Target = 'C:\Users\someone\Projects\HaltLaunch\tests\fixtures\evil-npm' }
    ) {
        $now = Get-Date '2026-12-12T10:11:12'
        $r = InModuleScope HaltLaunch -Parameters @{ T = $Target; N = $now } { Write-HLReport -Command 'scan-repo' -Target $T -Findings @() -Now $N }
        $r.JsonPath | Should -BeLike (Join-Path $TestDrive 'Documents\SecurityReviews_test-runs\2026-12-12\101112-scan-repo*.json')
        Test-Path -LiteralPath $r.JsonPath | Should -BeTrue
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
        @(Get-ChildItem -LiteralPath $script:RealRoot -Recurse -File -ErrorAction SilentlyContinue).Count | Should -Be 0
    }

    It 'still writes an ordinary report into the real report folder' {
        $now = Get-Date '2026-12-12T10:11:12'
        $r = InModuleScope HaltLaunch -Parameters @{ N = $now } { Write-HLReport -Command 'check-installer' -Target 'C:\Users\someone\Downloads\setup.exe' -Findings @() -Now $N }
        $r.JsonPath | Should -Be (Join-Path $script:RealRoot '2026-12-12\101112-check-installer.json')
    }

    It 'leaves a report folder that was named on purpose alone' {
        $now = Get-Date '2026-12-12T10:11:12'
        $other = Join-Path $TestDrive 'named-on-purpose'
        $r = InModuleScope HaltLaunch -Parameters @{ N = $now; R = $other } { Write-HLReport -Command 'scan-repo' -Target 'C:\p\tests\fixtures\evil-npm' -Findings @() -ReportRoot $R -Now $N }
        $r.JsonPath | Should -Be (Join-Path $other '2026-12-12\101112-scan-repo.json')
    }
}

Describe 'Invoke-HLNative' {
    # These four use Windows' own programs; tests\Native.Unix.Tests.ps1 holds the same checks for Linux and macOS.
    It 'captures output and exit code' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        InModuleScope HaltLaunch {
            $r = Invoke-HLNative -FilePath 'cmd.exe' -ArgumentList @('/d', '/c', 'echo hello& exit 3')
            $r.ExitCode | Should -Be 3
            $r.StdOut.Trim() | Should -Be 'hello'
        }
    }

    It 'passes arguments with spaces and quotes intact' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        InModuleScope HaltLaunch -Parameters @{ Dir = $TestDrive } {
            param($Dir)
            $echo = Join-Path $Dir 'echo args.ps1'
            Set-Content -LiteralPath $echo -Value '$args -join ''|''' -Encoding ASCII
            $r = Invoke-HLNative -FilePath 'powershell.exe' -ArgumentList @(
                '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $echo, 'a b', 'c"d', 'e f\')
            $r.StdOut.Trim() | Should -Be 'a b|c"d|e f\'
        }
    }

    It 'refuses cmd metacharacters for .cmd programs' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        InModuleScope HaltLaunch -Parameters @{ Dir = $TestDrive } {
            param($Dir)
            $shim = Join-Path $Dir 'shim.cmd'
            Set-Content -LiteralPath $shim -Value '@echo %*' -Encoding ASCII
            (Invoke-HLNative -FilePath $shim -ArgumentList @('safe')).StdOut.Trim() | Should -Be 'safe'
            { Invoke-HLNative -FilePath $shim -ArgumentList @('x & calc') } | Should -Throw '*cmd.exe would interpret*'
        }
    }

    It 'reports a timeout' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        InModuleScope HaltLaunch {
            $r = Invoke-HLNative -FilePath 'powershell.exe' -TimeoutSeconds 1 -ArgumentList @(
                '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep 20')
            $r.TimedOut | Should -BeTrue
        }
    }

    It 'throws when the program does not exist' {
        InModuleScope HaltLaunch {
            { Invoke-HLNative -FilePath 'no-such-program-xyz' } | Should -Throw 'Program not found*'
        }
    }
}

Describe 'Confirm-HLContinue' {
    It 'answers No when there is no interactive console' {
        # Pester runs are non-interactive here, so the prompt cannot be shown.
        $r = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command "Import-Module '$PSScriptRoot/../HaltLaunch/HaltLaunch.psd1'; & (Get-Module HaltLaunch) { Confirm-HLContinue -Question 'q' -GivesUp 'g' }"
        $r | Should -Be 'False'
    }
}

Describe 'Confirm-HLInstallAfterNotChecked' {
    It 'cleans the Gap titles in the question it asks' {
        $script:asked = $null
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $script:asked = $Question; $false }
        $gap = [pscustomobject]@{ Severity = 'Gap'; Title = ('bad' + [char]0x1B + '[2J' + [char]10 + 'next') }
        $r = InModuleScope HaltLaunch -Parameters @{ G = $gap } { param($G) Confirm-HLInstallAfterNotChecked -Gaps @($G) }
        $r | Should -BeFalse
        $script:asked | Should -Match ([regex]::Escape('<U+001B>'))
        $script:asked | Should -Match 'Install anyway'
        $script:asked | Should -Not -Match '[\x00-\x08\x0A-\x1F\x7F]'
    }
}

Describe 'Set-HLConfirmHandler' {
    AfterEach { Set-HLConfirmHandler }

    It 'uses the handler''s answer when it is exactly $true, and passes it the question and what is given up' {
        $script:seen = $null
        Set-HLConfirmHandler -Handler { param($Question, $GivesUp) $script:seen = "$Question|$GivesUp"; $true }
        InModuleScope HaltLaunch { Confirm-HLContinue -Question 'q' -GivesUp 'g' } | Should -BeTrue
        $script:seen | Should -Be 'q|g'
    }

    It 'treats <Name> as No' -ForEach @(
        @{ Name = 'the text yes'; Handler = { 'yes' } }
        @{ Name = 'the number 1'; Handler = { 1 } }
        @{ Name = 'nothing'; Handler = { } }
        @{ Name = 'two answers'; Handler = { $true; $true } }
        @{ Name = 'an error'; Handler = { throw 'boom' } }
        @{ Name = '$false'; Handler = { $false } }
    ) {
        Set-HLConfirmHandler -Handler $Handler
        InModuleScope HaltLaunch { Confirm-HLContinue -Question 'q' } | Should -BeFalse
    }

    It 'does not call the handler in an unattended run' {
        $script:called = $false
        Set-HLConfirmHandler -Handler { $script:called = $true; $true }
        InModuleScope HaltLaunch { Invoke-HLUnattended -Script { Confirm-HLContinue -Question 'q' } } | Should -BeFalse
        $script:called | Should -BeFalse
    }

    It 'goes back to the normal prompt when called with no handler' {
        Set-HLConfirmHandler -Handler { $true }
        Set-HLConfirmHandler
        InModuleScope HaltLaunch { $null -eq $script:HLConfirmHandler } | Should -BeTrue
    }
}
