#Requires -Version 5.1
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }

    function Get-TestFinding {
        param([string]$Severity, [string]$Title, [string]$Detail = '', [string]$Advice = '')
        [pscustomobject]@{ Id = ''; Severity = $Severity; Title = $Title; Detail = $Detail; Advice = $Advice; Source = 'Test' }
    }
    function Save-TestReport {
        param([string]$Root, [string]$Command, [string]$Target = '', [datetime]$When, [object[]]$Findings = @())
        InModuleScope HaltLaunch -Parameters @{ R = $Root; C = $Command; T = $Target; W = $When; F = $Findings } {
            $null = Write-HLReport -Command $C -Target $T -Findings $F -ReportRoot $R -Now $W
        }
    }
    function Get-TestRoot {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $root
        $root
    }
    $script:Now = Get-Date
}

Describe 'Show-HLDashboard' {
    BeforeEach {
        $script:Root = Get-TestRoot
        Mock -ModuleName HaltLaunch Start-Process { }
        Mock -ModuleName HaltLaunch Write-Information { }
        # Never the real file in %LOCALAPPDATA%\HaltLaunch.
        $script:AckFile = Join-Path $script:Root 'state\dashboard-acknowledged.json'
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledgedPath { $script:AckFile }
    }

    It 'is exported, and has no alias' {
        (Get-Command Show-HLDashboard).Module.Name | Should -Be 'HaltLaunch'
    }

    It 'writes dashboard.html into the report folder and opens it once' {
        Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'all fine')
        $r = Show-HLDashboard -ReportRoot $script:Root -PassThru
        $r.Path | Should -Be (Join-Path $script:Root 'dashboard.html')
        Test-Path -LiteralPath $r.Path | Should -BeTrue
        $r.Opened | Should -BeTrue
        $r.Reports | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Start-Process -Times 1 -Exactly -Scope It -ParameterFilter { $FilePath -eq (Join-Path $script:Root 'dashboard.html') }
    }

    It 'does not open the page with -NoOpen, or when running unattended' {
        $null = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r = InModuleScope HaltLaunch -Parameters @{ R = $script:Root } { Invoke-HLUnattended -Script { param($Root) Show-HLDashboard -ReportRoot $Root -PassThru } -ArgumentList $R }
        $r.Opened | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Start-Process -Times 0 -Exactly -Scope It
    }

    It 'says "no reports" rather than GO when there is nothing to show' {
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'None'
        $r.Headline | Should -Match 'not a clean result'
        (Get-Content -LiteralPath $r.Path -Raw) | Should -Match 'NO REPORTS'
    }

    It 'is STOP while the latest run of a check has a red finding, and lists it' {
        Save-TestReport -Root $script:Root -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-2) -Findings @(
            (Get-TestFinding Red 'Unsigned installer' 'detail text' 'advice text'), (Get-TestFinding Amber 'Downloaded today'))
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'Stop'
        $r.Red | Should -Be 1
        $r.Amber | Should -Be 1
        $html = Get-Content -LiteralPath $r.Path -Raw
        $html | Should -Match 'Open findings \(1 red, 1 amber\)'
        $html | Should -Match 'Unsigned installer'
        $html | Should -Match 'What to do: advice text'
        $html | Should -Match 'href="\d{4}-\d{2}-\d{2}/\d{6}-check-installer\.txt"'
    }

    It 'no longer counts a red finding once a newer run of the same check and target is clean' {
        Save-TestReport -Root $script:Root -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-5) -Findings @(Get-TestFinding Red 'Old red')
        Save-TestReport -Root $script:Root -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'Signed')
        Save-TestReport -Root $script:Root -Command 'check-installer' -Target 'C:\x\other.exe' -When $script:Now.AddHours(-4) -Findings @(Get-TestFinding Amber 'Other amber')
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Red | Should -Be 0
        $r.Amber | Should -Be 1
        $r.Reports | Should -Be 3
        # The old report is still in the history.
        (Get-Content -LiteralPath $r.Path -Raw) | Should -Match 'Old red'
    }

    It 'is CAUTION, not GO, when a regular check has not run or is old' {
        foreach ($command in 'lockdown-audit', 'scan-system') {
            Save-TestReport -Root $script:Root -Command $command -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
        }
        Save-TestReport -Root $script:Root -Command 'weekly-review' -When $script:Now.AddDays(-12) -Findings @(Get-TestFinding Green 'fine')
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'Caution'
        ($r.Notes -join '|') | Should -Match 'weekly-review last ran 12 days ago'
        ($r.Notes -join '|') | Should -Not -Match 'lockdown-audit'
    }

    It 'always names Background watching as not set up when the weekly review is left out for that reason, even with no basic report' {
        Mock -ModuleName HaltLaunch Test-HLAddonInForce { $false }
        foreach ($command in 'lockdown-audit', 'scan-system') {
            Save-TestReport -Root $script:Root -Command $command -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
        }
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Basic | Should -BeFalse
        ($r.Notes -join '|') | Should -Not -Match 'weekly-review has not run'
        @($r.AddonNotices).Count | Should -Be 1
        $r.AddonNotices[0] | Should -Match 'Background watching is not set up'
        (Get-Content -LiteralPath $r.Path -Raw) | Should -Match 'Background watching is not set up'
        # It is information only: it does not turn a GO into a CAUTION.
        $r.Overall | Should -Be 'Go'
    }

    It 'says nothing about Background watching when it is in force (the weekly review then counts as before)' {
        Mock -ModuleName HaltLaunch Test-HLAddonInForce { $true }
        foreach ($command in 'lockdown-audit', 'scan-system') {
            Save-TestReport -Root $script:Root -Command $command -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
        }
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        @($r.AddonNotices).Count | Should -Be 0
        ($r.Notes -join '|') | Should -Match 'weekly-review has not run'
        (Get-Content -LiteralPath $r.Path -Raw) | Should -Not -Match 'Background watching is not set up'
    }

    It 'is GO when the three regular checks ran lately and nothing is open' {
        foreach ($command in 'lockdown-audit', 'scan-system', 'weekly-review') {
            Save-TestReport -Root $script:Root -Command $command -When $script:Now.AddHours(-1) -Findings @((Get-TestFinding Green 'fine'), (Get-TestFinding Info 'note'))
        }
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'Go'
        @($r.Notes).Count | Should -Be 0
    }

    It 'leaves out reports older than -Days' {
        Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddDays(-20) -Findings @(Get-TestFinding Red 'Ancient')
        (Show-HLDashboard -ReportRoot $script:Root -Days 7 -NoOpen -PassThru).Reports | Should -Be 0
        (Show-HLDashboard -ReportRoot $script:Root -Days 30 -NoOpen -PassThru).Reports | Should -Be 1
    }

    It 'says so when a report file cannot be read, and is not GO' {
        foreach ($command in 'lockdown-audit', 'scan-system', 'weekly-review') {
            Save-TestReport -Root $script:Root -Command $command -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
        }
        $folder = Join-Path $script:Root $script:Now.ToString('yyyy-MM-dd')
        $null = New-Item -ItemType Directory -Path $folder -Force
        Set-Content -LiteralPath (Join-Path $folder '000001-broken.json') -Value '{ this is not json'
        Set-Content -LiteralPath (Join-Path $folder '000002-empty.json') -Value '{}'
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Unreadable | Should -Be 2
        $r.Overall | Should -Be 'Caution'
        ($r.Notes -join '|') | Should -Match '2 report file\(s\) could not be read'
    }

    It 'shows hostile report text as plain text: no scripts, no tags, nothing loaded from outside' {
        $open = [string][char]60
        $evilTitle = $open + 'script>alert(1)' + $open + '/script>'
        $evilDetail = '">' + $open + 'img src=x onerror=alert(2)> ' + $open + 'a href="https://example.com/x">go' + $open + '/a>'
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target ('C:\repos\' + $open + 'b>bold') -When $script:Now.AddHours(-1) -Findings @(
            Get-TestFinding Red $evilTitle $evilDetail ($open + 'iframe src="https://example.com">'))
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $html = Get-Content -LiteralPath $r.Path -Raw
        $html | Should -Match ([regex]::Escape('&lt;script&gt;alert(1)&lt;/script&gt;'))
        $html | Should -Match ([regex]::Escape('&lt;img src=x onerror=alert(2)&gt;'))
        $html | Should -Not -Match '(?i)<script'
        $html | Should -Not -Match '(?i)<(img|iframe|link|object|embed|form|base)\b'
        $html | Should -Not -Match '(?i)<b>bold'
        $html | Should -Not -Match '(?i)\son\w+\s*=\s*"'
        # The only links are to HaltLaunch's own text reports.
        foreach ($m in [regex]::Matches($html, '(?i)<a\s+href="([^"]*)"')) { $m.Groups[1].Value | Should -Match '^\d{4}-\d{2}-\d{2}/[\w.-]+\.txt$' }
        $html | Should -Match ([regex]::Escape("default-src 'none'"))
    }

    It 'HTML-encodes the antivirus product name in the footer' {
        Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
        Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Evil <style>body{display:none}</style> AV'; Enabled = $true } }
        InModuleScope HaltLaunch { $script:AntivirusCache = $null }
        try {
            $out = Join-Path $TestDrive 'av.html'
            $null = Show-HLDashboard -ReportRoot $script:Root -OutFile $out -NoOpen -PassThru
            $html = Get-Content -LiteralPath $out -Raw
            $html | Should -Not -Match '<style>body'
            $html | Should -Match 'Evil &lt;style&gt;'
        }
        finally {
            Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
            InModuleScope HaltLaunch { $script:AntivirusCache = $null }
        }
    }

    It 'uses file:/// links when the page is written somewhere else' {
        Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
        $out = Join-Path (Join-Path $TestDrive 'elsewhere') 'page.html'
        $r = Show-HLDashboard -ReportRoot $script:Root -OutFile $out -NoOpen -PassThru
        $r.Path | Should -Be $out
        @([regex]::Matches((Get-Content -LiteralPath $out -Raw), 'href="[^"]*"') | ForEach-Object Value) -join ' ' | Should -Match 'href="file:///[^"]+lockdown-audit\.txt"'
    }

    It 'changes no report file' {
        Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Amber 'x')
        $before = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File | ForEach-Object { $_.FullName + '|' + (Get-FileHash -LiteralPath $_.FullName).Hash })
        $null = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $after = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File | Where-Object Name -ne 'dashboard.html' | ForEach-Object { $_.FullName + '|' + (Get-FileHash -LiteralPath $_.FullName).Hash })
        $after | Should -Be $before
    }

    Context 'reports of test runs' {
        It 'skips a test-run report that is in the report folder, and never reads the test-run folder beside it' {
            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
            Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\Users\someone\Projects\HaltLaunch\tests\fixtures\evil-npm' -When $script:Now.AddHours(-2) -Findings @(Get-TestFinding Red 'fixture red')
            Save-TestReport -Root $script:Root -Command 'run-isolated' -Target 'C:\Users\someone\AppData\Local\Temp\claude\s\1\scratchpad\iso-demo' -When $script:Now.AddHours(-3) -Findings @(Get-TestFinding Red 'scratch red')
            Save-TestReport -Root ($script:Root + '_test-runs') -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Red 'beside red')
            Save-TestReport -Root (Join-Path $script:Root 'SecurityReviews_test-runs') -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Red 'inside red')

            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
            $r.Reports | Should -Be 1
            $r.Red | Should -Be 0
            $r.TestRunsSkipped | Should -Be 2
            $html = Get-Content -LiteralPath $r.Path -Raw
            $html | Should -Not -Match 'fixture red|scratch red|beside red|inside red'
        }

        It 'shows them when it is pointed at the test-run folder on purpose' {
            $testRoot = $script:Root + '_test-runs'
            Save-TestReport -Root $testRoot -Command 'scan-repo' -Target 'C:\p\tests\fixtures\evil-npm' -When $script:Now.AddHours(-2) -Findings @(Get-TestFinding Red 'fixture red')
            $r = Show-HLDashboard -ReportRoot $testRoot -NoOpen -PassThru
            $r.Reports | Should -Be 1
            $r.Red | Should -Be 1
        }
    }

    Context 'acknowledging a finding (-Accept)' {
        BeforeAll {
            function Get-OpenKey {
                param([string]$Html, [string]$Title)
                $m = [regex]::Match($Html, [regex]::Escape($Title) + '</strong>.*?Show-HLDashboard -Accept ([0-9a-f]{8}) -Reason')
                $m.Success | Should -BeTrue
                $m.Groups[1].Value
            }
        }

        It 'shows a key and the command under every open finding' {
            Save-TestReport -Root $script:Root -Command 'check-pip' -Target 'reqeusts' -When $script:Now.AddHours(-2) -Findings @((Get-TestFinding Red 'Looks like a misspelling'), (Get-TestFinding Amber 'Young package'))
            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
            $html = Get-Content -LiteralPath $r.Path -Raw
            @([regex]::Matches($html, 'Show-HLDashboard -Accept [0-9a-f]{8} -Reason &quot;&lt;why&gt;&quot;')).Count | Should -Be 2
            (Get-OpenKey $html 'Looks like a misspelling') | Should -Not -Be (Get-OpenKey $html 'Young package')
        }

        It 'stops an acknowledged finding counting toward the banner, and still shows it with the reason' {
            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
            Save-TestReport -Root $script:Root -Command 'scan-system' -Target 'quick' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
            Save-TestReport -Root $script:Root -Command 'weekly-review' -Target 'last 7 days' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Green 'fine')
            Save-TestReport -Root $script:Root -Command 'check-pip' -Target 'reqeusts' -When $script:Now.AddHours(-2) -Findings @(Get-TestFinding Red 'Looks like a misspelling')
            $first = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
            $first.Overall | Should -Be 'Stop'
            $key = Get-OpenKey (Get-Content -LiteralPath $first.Path -Raw) 'Looks like a misspelling'

            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept $key -Reason 'Typo test on purpose <b>nothing</b> installed'
            $r.Overall | Should -Be 'Go'
            $r.Red | Should -Be 0
            $r.Acknowledged | Should -Be 1
            $r.Headline | Should -Match '1 finding\(s\) you acknowledged are not counted'
            $html = Get-Content -LiteralPath $r.Path -Raw
            $html | Should -Match 'Open findings \(0 red, 0 amber\)'
            $html | Should -Match 'Acknowledged \(1\)'
            $html | Should -Match 'Looks like a misspelling'
            $html | Should -Match ([regex]::Escape('Typo test on purpose &lt;b&gt;nothing&lt;/b&gt; installed'))
            $html | Should -Match "Show-HLDashboard -Unaccept $key"
            $html | Should -Not -Match '(?i)<b>nothing'

            # It is remembered the next time, without -Accept.
            (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Overall | Should -Be 'Go'
        }

        It 'needs a reason, and -Reason needs -Accept' {
            { Show-HLDashboard -ReportRoot $script:Root -NoOpen -Accept 'abcdef12' } | Should -Throw '*say why*'
            { Show-HLDashboard -ReportRoot $script:Root -NoOpen -Accept 'abcdef12' -Reason '   ' } | Should -Throw '*say why*'
            { Show-HLDashboard -ReportRoot $script:Root -NoOpen -Reason 'because' } | Should -Throw '*together with -Accept*'
            Test-Path -LiteralPath $script:AckFile | Should -BeFalse
        }

        It 'changes nothing for a key that is not an open finding' {
            Save-TestReport -Root $script:Root -Command 'check-pip' -Target 'reqeusts' -When $script:Now.AddHours(-2) -Findings @(Get-TestFinding Red 'Looks like a misspelling')
            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept '00000000' -Reason 'guess' -WarningVariable warned -WarningAction SilentlyContinue
            $r.Red | Should -Be 1
            $r.Acknowledged | Should -Be 0
            ($warned -join ' ') | Should -Match 'not the key of an open finding'
            Test-Path -LiteralPath $script:AckFile | Should -BeFalse
        }

        It 'counts a RED finding again when a later run reports it again' {
            Save-TestReport -Root $script:Root -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-5) -Findings @(Get-TestFinding Red 'Unsigned installer')
            $key = Get-OpenKey (Get-Content -LiteralPath (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Path -Raw) 'Unsigned installer'
            (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept $key -Reason 'looked at it').Red | Should -Be 0

            Save-TestReport -Root $script:Root -Command 'check-installer' -Target 'C:\x\setup.exe' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Red 'Unsigned installer')
            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
            $r.Red | Should -Be 1
            $r.Overall | Should -Be 'Stop'
            $r.Acknowledged | Should -Be 0
        }

        It 'keeps an AMBER finding acknowledged while later runs report the same thing, and counts it again when it changes' {
            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-5) -Findings @(Get-TestFinding Amber 'UPnP service can run')
            $key = Get-OpenKey (Get-Content -LiteralPath (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Path -Raw) 'UPnP service can run'
            (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept $key -Reason 'needed for the printer').Amber | Should -Be 0

            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-3) -Findings @(Get-TestFinding Amber 'UPnP service can run')
            $same = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
            $same.Amber | Should -Be 0
            $same.Acknowledged | Should -Be 1

            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Amber 'UPnP and SSDP services can run')
            $changed = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
            $changed.Amber | Should -Be 1
            $changed.Acknowledged | Should -Be 0
        }

        It 'acknowledges only the one finding' {
            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @((Get-TestFinding Amber 'First thing'), (Get-TestFinding Amber 'Second thing'), (Get-TestFinding Red 'Third thing'))
            Save-TestReport -Root $script:Root -Command 'audit-mcp' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Amber 'First thing')
            $html = Get-Content -LiteralPath (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Path -Raw
            $keys = @([regex]::Matches($html, 'Show-HLDashboard -Accept ([0-9a-f]{8})') | ForEach-Object { $_.Groups[1].Value })
            @($keys | Select-Object -Unique).Count | Should -Be 4
            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept $keys[1] -Reason 'handled'
            ($r.Red + $r.Amber) | Should -Be 3
            $r.Acknowledged | Should -Be 1
        }

        It 'counts it again after -Unaccept' {
            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Amber 'UPnP service can run')
            $key = Get-OpenKey (Get-Content -LiteralPath (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Path -Raw) 'UPnP service can run'
            (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept $key -Reason 'ok').Amber | Should -Be 0
            $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Unaccept $key
            $r.Amber | Should -Be 1
            $r.Acknowledged | Should -Be 0
            $again = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Unaccept $key -WarningVariable warned -WarningAction SilentlyContinue
            $again.Amber | Should -Be 1
            ($warned -join ' ') | Should -Match 'not an acknowledged finding'
        }

        It 'ignores an entry without a reason and a damaged file, and changes no report' {
            Save-TestReport -Root $script:Root -Command 'lockdown-audit' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Amber 'UPnP service can run')
            $before = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File | Where-Object Extension -in '.json', '.txt' | ForEach-Object { $_.FullName + '|' + (Get-FileHash -LiteralPath $_.FullName).Hash })
            $key = Get-OpenKey (Get-Content -LiteralPath (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Path -Raw) 'UPnP service can run'
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:AckFile) -Force
            Set-Content -LiteralPath $script:AckFile -Value ('[{"key":"' + $key + '","reason":""}]')
            (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Amber | Should -Be 1
            Set-Content -LiteralPath $script:AckFile -Value '{ not json'
            (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -WarningAction SilentlyContinue).Amber | Should -Be 1
            Remove-Item -LiteralPath $script:AckFile
            $null = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru -Accept $key -Reason 'ok'
            $after = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File | Where-Object { $_.Extension -in '.json', '.txt' -and $_.Name -ne 'dashboard-acknowledged.json' } | ForEach-Object { $_.FullName + '|' + (Get-FileHash -LiteralPath $_.FullName).Hash })
            $after | Should -Be $before
        }
    }
}

Describe 'Dashboard and the Incomplete verdict' {
    BeforeEach {
        $script:Root = Get-TestRoot
        Mock -ModuleName HaltLaunch Start-Process { }
        Mock -ModuleName HaltLaunch Write-Information { }
        $script:AckFile = Join-Path $script:Root 'state\dashboard-acknowledged.json'
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledgedPath { $script:AckFile }
    }

    It 'a latest report with a Gap is Incomplete, and the headline counts the gap' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Gap 'Could not read the lock file')
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'Incomplete'
        $r.Headline | Should -Match '^INCOMPLETE: 1 check\(s\) could not run in the latest reports, so this is not a clean result\.$'
        $r.Headline | Should -Not -Match 'thing\(s\) to check'
        $html = Get-Content -LiteralPath $r.Path -Raw
        $html | Should -Match 'banner incomplete'
        $html | Should -Match 'pill incomplete'
    }

    It 'adds the amber count to the headline when Amber is open too' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @((Get-TestFinding Gap 'Could not read'), (Get-TestFinding Amber 'Young package'))
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'Incomplete'
        $r.Headline | Should -Match 'not a clean result, and 1 thing\(s\) to check\.$'
    }

    It 'a Red finding still wins over a Gap' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @((Get-TestFinding Gap 'Could not read'), (Get-TestFinding Red 'Bad thing'))
        (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Overall | Should -Be 'Stop'
    }

    It 'a Gap is never moved to handled, even when its key is acknowledged' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Gap 'Could not read the lock file')
        $read = InModuleScope HaltLaunch -Parameters @{ R = $script:Root; S = $script:Now.AddDays(-5) } { Get-HLDashboardReport -ReportRoot $R -Since $S }
        $key = InModuleScope HaltLaunch -Parameters @{ Rep = $read.Reports[0] } { Get-HLDashboardFindingKey -Report $Rep -Finding $Rep.Findings[0] }
        $ack = [pscustomobject]@{ Key = $key; Reason = 'ok'; Acknowledged = '2026-12-15'; Severity = 'Gap'; Title = 'x'; From = '' }
        $model = InModuleScope HaltLaunch -Parameters @{ Rep = $read.Reports; A = $ack; N = $script:Now } { Get-HLDashboardModel -Reports $Rep -Now $N -Acknowledged @($A) }
        @($model.Open).Count | Should -Be 1
        @($model.Acknowledged).Count | Should -Be 0
        $model.Overall | Should -Be 'Incomplete'
    }

    It 'shows a Gap in its own Not checked block, labelled NOT CHECKED, before the first Amber finding' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @((Get-TestFinding Amber 'Amber one'), (Get-TestFinding Gap 'Gap one'))
        $html = Get-Content -LiteralPath (Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru).Path -Raw
        $html | Should -Match '<h2>Not checked \(1\)</h2>'
        $html | Should -Match 'NOT CHECKED</span> <strong>Gap one'
        $html.IndexOf('Gap one') | Should -BeLessThan $html.IndexOf('Amber one')
        $html.IndexOf('Not checked (1)') | Should -BeLessThan $html.IndexOf('Amber one')
    }

    It 'a report in today''s older format (Caution, no Gap) gives the same result as before' {
        Save-TestReport -Root $script:Root -Command 'check-pip' -Target 'pkg' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Amber 'Young package')
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $r.Overall | Should -Be 'Caution'
        $r.Headline | Should -Match '^CAUTION: 1 thing\(s\) to check'
        (Get-Content -LiteralPath $r.Path -Raw) | Should -Not -Match 'Not checked'
    }

    It 'loads a hand-written old report file (no Gap, verdict Caution) exactly as before' {
        $folder = Join-Path $script:Root $script:Now.ToString('yyyy-MM-dd')
        $null = New-Item -ItemType Directory -Path $folder -Force
        $json = '{"command":"check-pip","target":"old","time":"' + $script:Now.AddHours(-1).ToString('s') + '","verdict":"Caution","summary":"CAUTION: x","findings":[{"Id":"","Severity":"Amber","Title":"Old amber","Detail":"d","Advice":"a","Source":"t"}]}'
        Set-Content -LiteralPath (Join-Path $folder 'check-pip-old.json') -Value $json -Encoding UTF8
        $r = Get-HLDashboardData -ReportRoot $script:Root
        $r.Overall | Should -Be 'Caution'
        $r.Latest[0].Verdict | Should -Be 'Caution'
        @($r.Open).Count | Should -Be 1
    }

    It 'shows control and direction characters in a saved report as markers, never raw' {
        $esc = [string][char]0x1B
        $bidi = [string][char]0x202E
        $folder = Join-Path $script:Root $script:Now.ToString('yyyy-MM-dd')
        $null = New-Item -ItemType Directory -Path $folder -Force
        $obj = [ordered]@{
            command = 'scan-repo'; target = "C:\p\evil${bidi}name"; time = $script:Now.AddHours(-1).ToString('s'); verdict = 'Caution'; summary = 'CAUTION: x'
            findings = @([ordered]@{ Id = ''; Severity = 'Amber'; Title = "bad${esc}title${bidi}end"; Detail = "d${esc}"; Advice = "a${bidi}"; Source = 't' })
        }
        Set-Content -LiteralPath (Join-Path $folder 'scan-repo-evil.json') -Value (ConvertTo-Json -InputObject $obj -Depth 4) -Encoding UTF8
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $html = Get-Content -LiteralPath $r.Path -Raw -Encoding UTF8
        $html | Should -Match '&lt;U\+001B&gt;'
        $html | Should -Match '&lt;U\+202E&gt;'
        $html.Contains($esc) | Should -BeFalse
        $html.Contains($bidi) | Should -BeFalse
    }

    It 'cleans the summary and command name of a saved report when it is read' {
        $bidi = [string][char]0x202E
        $folder = Join-Path $script:Root $script:Now.ToString('yyyy-MM-dd')
        $null = New-Item -ItemType Directory -Path $folder -Force
        $obj = [ordered]@{
            command = "scan-repo${bidi}x"; target = 'C:\p\one'; time = $script:Now.AddHours(-1).ToString('s'); verdict = 'Caution'; summary = "CAUTION: ${bidi}x"
            findings = @()
        }
        Set-Content -LiteralPath (Join-Path $folder 'scan-repo-bidi.json') -Value (ConvertTo-Json -InputObject $obj -Depth 4) -Encoding UTF8
        $read = InModuleScope HaltLaunch -Parameters @{ R = $script:Root; S = $script:Now.AddDays(-5) } { Get-HLDashboardReport -ReportRoot $R -Since $S }
        $read.Reports[0].Summary | Should -Be 'CAUTION: <U+202E>x'
        $read.Reports[0].Command | Should -Be 'scan-repo<U+202E>x'
    }

    It 'a hostile report (markup in the text, non-string fields) does not inject markup or break the page' {
        $folder = Join-Path $script:Root $script:Now.ToString('yyyy-MM-dd')
        $null = New-Item -ItemType Directory -Path $folder -Force
        $json = '{"command":"scan-repo","target":"<script>alert(1)</script>","time":"' + $script:Now.AddHours(-1).ToString('s') + '","verdict":"Incomplete","summary":"<b>x</b>","findings":[{"Severity":"Gap","Title":"<img src=x onerror=alert(1)>","Detail":{"a":1},"Advice":null}, 5, {"Severity":["Gap"],"Title":"odd"}]}'
        Set-Content -LiteralPath (Join-Path $folder 'scan-repo-hostile.json') -Value $json -Encoding UTF8
        $r = Show-HLDashboard -ReportRoot $script:Root -NoOpen -PassThru
        $html = Get-Content -LiteralPath $r.Path -Raw
        $html | Should -Not -Match '<script>alert|<img src=x'
        $html | Should -Match '&lt;img src=x'
        $r.Reports | Should -Be 1
    }

    It 'knows Incomplete as a verdict, not Unknown' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Gap 'g')
        $r = Get-HLDashboardData -ReportRoot $script:Root
        $r.Latest[0].Verdict | Should -Be 'Incomplete'
        @($r.Notes) -join ' ' | Should -Not -Match 'no verdict that HaltLaunch recognises'
    }

    It 'does not acknowledge a Gap: nothing is stored and the user is told to run the check again' {
        Save-TestReport -Root $script:Root -Command 'scan-repo' -Target 'C:\p\one' -When $script:Now.AddHours(-1) -Findings @(Get-TestFinding Gap 'Could not read the lock file')
        $data = Get-HLDashboardData -ReportRoot $script:Root
        $key = $data.Open[0].Key
        $null = Show-HLDashboard -ReportRoot $script:Root -NoOpen -Accept $key -Reason 'fine' -WarningVariable warn -WarningAction SilentlyContinue
        Test-Path -LiteralPath $script:AckFile | Should -BeFalse
        ($warn -join ' ') | Should -Match 'NOT CHECKED'
        ($warn -join ' ') | Should -Match 'run'
        (Get-HLDashboardData -ReportRoot $script:Root).Overall | Should -Be 'Incomplete'
    }
}
