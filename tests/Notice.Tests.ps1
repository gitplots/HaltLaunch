# Task 3 of the easy-setup plan: the notice, said first and carried everywhere. When a check leaves
# an add-on out, the first thing a command prints is the notice, it is printed again under the
# verdict, and it goes into the .txt, the .json, both alert emails and the dashboard. With every
# add-on in force nothing is added anywhere. The real data folder, settings and override files are
# never touched: every place they live is mocked into $TestDrive. Nothing is installed or sent.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests never ask the real antivirus on the PC that runs them (it would log a warning for
    # HaltLaunch's self-test each time): the scan interface here answers "nobody is listening".
    Mock -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer { [pscustomobject]@{ Hr = -1; Result = 0 } }
    $script:Root = Split-Path -Parent $PSScriptRoot
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'no-settings.json' }
    Mock -ModuleName HaltLaunch Get-HLOverridePath { Join-Path $TestDrive 'no-overrides.json' }
    Mock -ModuleName HaltLaunch Get-HLSandboxModePath { Join-Path $TestDrive 'no-sandbox-mode.json' }
    Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { Join-Path $TestDrive 'no-accepted.json' }
    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'addons-state.json' }
    Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports' }
    InModuleScope HaltLaunch { $script:SettingsCache = $null }
    # The shared "every add-on is set up" switch is off here: these tests choose each add-on's state.
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    Mock -ModuleName HaltLaunch Get-HLAddonProbe {
        switch ([string]$script:States[$Id]) {
            'NotSetUp' { [pscustomobject]@{ Complete = $false; Trace = $false; Missing = @('nothing found') } }
            'Trace' { [pscustomobject]@{ Complete = $false; Trace = $true; Missing = @('half installed') } }
            default { [pscustomobject]@{ Complete = $true; Trace = $true; Missing = @() } }
        }
    }

    function Use-Addon([hashtable]$States = @{}) { $script:States = $States }
    function Get-TaggedFinding {
        param([string]$Addon, [string]$Severity = 'Amber', [string]$Title = 'the tool is missing')
        InModuleScope HaltLaunch -Parameters @{ A = $Addon; S = $Severity; T = $Title } {
            param($A, $S, $T)
            New-HLFinding -Severity $S -Source 'Test' -Id 'tagged-one' -Title $T -Detail 'its detail' -Advice 'its advice' | Set-HLAddonNeed -Addon $A
        }
    }
    function Get-PlainFinding([string]$Severity = 'Green', [string]$Title = 'a plain finding') {
        InModuleScope HaltLaunch -Parameters @{ S = $Severity; T = $Title } { param($S, $T) New-HLFinding -Severity $S -Source 'Test' -Title $T }
    }
    # Everything a command writes to the information stream, as plain lines.
    function ConvertTo-Line($Records) {
        @($Records | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData.ToString() })
    }
    $script:VtNotice = 'BASIC CHECK - these add-ons are not set up: Online lookups. This check will NOT look at: a VirusTotal lookup of the installer''s fingerprint.'
}

Describe 'Write-HLCoverageNotice' {
    BeforeEach {
        Use-Addon @{}
        Remove-Item -LiteralPath (Join-Path $TestDrive 'addons-state.json') -Force -ErrorAction SilentlyContinue
    }

    It 'prints the notice as one yellow line when a check will leave something out' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $records = @(InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'check-installer' 6>&1 })
        $records.Count | Should -Be 1
        $records[0].MessageData.Message | Should -Be $script:VtNotice
        $records[0].MessageData.ForegroundColor | Should -Be ([ConsoleColor]::Yellow)
    }

    It 'prints nothing when every add-on the command uses is in force' {
        $records = @(InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'check-installer' 6>&1 })
        $records.Count | Should -Be 0
    }

    It 'prints nothing inside a nested run' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $records = @(InModuleScope HaltLaunch {
                $script:HLNestedRun = $true
                try { Write-HLCoverageNotice -Command 'check-installer' 6>&1 } finally { $script:HLNestedRun = $false }
            })
        $records.Count | Should -Be 0
    }

    It '-NoNotice prints nothing but still records what it saw working' {
        Use-Addon @{ 'known-problem-lookups' = 'NotSetUp' }
        $records = @(InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'scan-repo' -NoNotice 6>&1 })
        $records.Count | Should -Be 0
        (InModuleScope HaltLaunch { Get-HLAddonChoice })['package-protection'].seen | Should -BeTrue
    }

    It 'records an add-on of the command that is complete as seen, and nothing else' {
        Use-Addon @{ 'known-problem-lookups' = 'NotSetUp' }
        InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'scan-repo' 6>&1 | Out-Null }
        $choice = InModuleScope HaltLaunch { Get-HLAddonChoice }
        $choice['package-protection'].seen | Should -BeTrue
        $choice.ContainsKey('known-problem-lookups') | Should -BeFalse
        $choice.ContainsKey('email-alerts') | Should -BeFalse -Because 'scan-repo has no Email alerts row'
    }

    It 'does not rewrite the record when the add-on is already seen' {
        InModuleScope HaltLaunch { $null = Set-HLAddonSeen -Id 'package-protection' }
        Mock -ModuleName HaltLaunch Set-HLAddonSeen { $true }
        InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'lockdown-audit' 6>&1 | Out-Null }
        Should -Invoke -ModuleName HaltLaunch Set-HLAddonSeen -Times 0 -ParameterFilter { $Id -eq 'package-protection' }
    }

    It 'never throws and never stops a check when the coverage or the record fails' {
        Mock -ModuleName HaltLaunch Get-HLCoverage { throw 'the coverage broke' }
        { InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'check-installer' 6>&1 | Out-Null } } | Should -Not -Throw
    }

    It 'never throws when the record cannot be written' {
        Mock -ModuleName HaltLaunch Set-HLAddonSeen { throw 'the disk is full' }
        { InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'lockdown-audit' 6>&1 | Out-Null } } | Should -Not -Throw
    }

    It 'writes nothing while the test switch makes every add-on read as set up' {
        Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $true }
        Mock -ModuleName HaltLaunch Set-HLAddonSeen { $true }
        InModuleScope HaltLaunch { Write-HLCoverageNotice -Command 'lockdown-audit' 6>&1 | Out-Null }
        Should -Invoke -ModuleName HaltLaunch Set-HLAddonSeen -Times 0
    }
}

Describe 'Every command says the notice first (AST)' {
    BeforeDiscovery {
        $script:Commands = @(
            @{ Command = 'check-repo'; File = 'Public\Test-HLRepository.ps1'; Function = 'Test-HLRepository' }
            @{ Command = 'scan-repo'; File = 'Public\Invoke-HLRepositoryScan.ps1'; Function = 'Invoke-HLRepositoryScan' }
            @{ Command = 'run-isolated'; File = 'Public\Invoke-HLIsolatedRun.ps1'; Function = 'Invoke-HLIsolatedRun' }
            @{ Command = 'check-model'; File = 'Public\Test-HLModel.ps1'; Function = 'Test-HLModel' }
            @{ Command = 'check-installer'; File = 'Public\Test-HLInstaller.ps1'; Function = 'Test-HLInstaller' }
            @{ Command = 'check-pip'; File = 'Public\Test-HLPipPackage.ps1'; Function = 'Test-HLPipPackage' }
            @{ Command = 'audit-extensions'; File = 'Public\Get-HLExtensionAudit.ps1'; Function = 'Get-HLExtensionAudit' }
            @{ Command = 'audit-mcp'; File = 'Public\Get-HLMcpAudit.ps1'; Function = 'Get-HLMcpAudit' }
            @{ Command = 'lockdown-audit'; File = 'Public\Invoke-HLLockdownAudit.ps1'; Function = 'Invoke-HLLockdownAudit' }
            @{ Command = 'baseline'; File = 'Public\New-HLBaseline.ps1'; Function = 'New-HLBaseline' }
            @{ Command = 'post-run-check'; File = 'Public\Invoke-HLPostRunCheck.ps1'; Function = 'Invoke-HLPostRunCheck' }
            @{ Command = 'scan-system'; File = 'Public\Invoke-HLSystemScan.ps1'; Function = 'Invoke-HLSystemScan' }
            @{ Command = 'weekly-review'; File = 'Public\Invoke-HLWeeklyReview.ps1'; Function = 'Invoke-HLWeeklyReview' }
            @{ Command = 'check-download'; File = 'Private\Archive.ps1'; Function = 'Invoke-HLArchiveCheck' }
        )
    }

    It '<Command> calls Write-HLCoverageNotice -Command <Command> before any check runs' -ForEach $script:Commands {
        $path = Join-Path $script:Root "HaltLaunch\$File"
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Function }, $true)
        $fn | Should -Not -BeNullOrEmpty
        $statements = @($fn.Body.EndBlock.Statements)
        $at = -1
        for ($i = 0; $i -lt $statements.Count; $i++) {
            $calls = @($statements[$i].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-HLCoverageNotice' }, $true))
            if ($calls.Count -gt 0) { $at = $i; $call = $calls[0]; break }
        }
        $at | Should -BeGreaterOrEqual 0 -Because 'the command must say the notice'
        $statements[$at] | Should -BeOfType [System.Management.Automation.Language.PipelineAst] -Because 'it is a statement of its own, not inside a branch'
        $elements = @($call.CommandElements)
        $index = -1
        for ($j = 0; $j -lt $elements.Count; $j++) { if ($elements[$j] -is [System.Management.Automation.Language.CommandParameterAst] -and $elements[$j].ParameterName -eq 'Command') { $index = $j + 1 } }
        $index | Should -BeGreaterThan 0
        $elements[$index].Value | Should -Be $Command
        # Nothing before it looks at the PC, runs a check, saves or prints (argument checks and parsing are fine).
        for ($i = 0; $i -lt $at; $i++) {
            $before = @($statements[$i].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
            @($before | Where-Object { $_ -match '^(Get|Test|Invoke|Read|Save|Write|Show|New|Start)-HL' }) | Should -BeNullOrEmpty
        }
    }

    It 'every -PassThru result names its command when it adds the settings findings' {
        $files = Get-ChildItem -LiteralPath (Join-Path $script:Root 'HaltLaunch\Public') -Filter '*.ps1'
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($file in $files) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            foreach ($call in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-HLSettingFinding' }, $true))) {
                $named = @($call.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'Command' })
                if ($named.Count -eq 0) { $bad.Add("$($file.Name): $($call.Extent.Text)") }
            }
        }
        $bad | Should -BeNullOrEmpty
    }
}

Describe 'The notice in the console, under the verdict' {
    BeforeEach { Use-Addon @{} }

    It 'check-installer with Online lookups not set up: the notice is the first line, then again under the verdict, and the label says basic check' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $file = Join-Path $TestDrive 'setup-first.exe'
        Set-Content -LiteralPath $file -Value 'not really a program'
        Mock -ModuleName HaltLaunch Get-HLSignatureFinding { Get-PlainFinding 'Green' 'signed' }
        Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { Get-PlainFinding 'Green' 'origin' }
        Mock -ModuleName HaltLaunch Get-HLAntivirusFileFinding { Get-PlainFinding 'Green' 'clean' }
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        Mock -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer { Get-PlainFinding 'Info' 'offered' }
        $out = @(Test-HLInstaller -Path $file -PassThru 6>&1)
        $lines = ConvertTo-Line $out
        $lines[0] | Should -Be $script:VtNotice
        $text = $lines -join "`n"
        $text | Should -Match ("(?m)^GO \(basic check\): [^\r\n]*\r?\n" + [regex]::Escape($script:VtNotice))
        $result = $out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }
        $result.Verdict | Should -Be 'Go'
        $result.Summary | Should -Match '^GO \(basic check\):'
    }

    It 'prints nothing extra when every add-on is in force' {
        $file = Join-Path $TestDrive 'setup-quiet.exe'
        Set-Content -LiteralPath $file -Value 'not really a program'
        Mock -ModuleName HaltLaunch Get-HLSignatureFinding { Get-PlainFinding 'Green' 'signed' }
        Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { Get-PlainFinding 'Green' 'origin' }
        Mock -ModuleName HaltLaunch Get-HLAntivirusFileFinding { Get-PlainFinding 'Green' 'clean' }
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding { Get-PlainFinding 'Green' 'VirusTotal knows it' }
        $out = @(Test-HLInstaller -Path $file -PassThru 6>&1)
        $lines = ConvertTo-Line $out
        ($lines -join "`n") | Should -Not -Match 'basic check|BASIC CHECK'
        $lines[0] | Should -Match '^\s*$' -Because 'the first line is the blank line above the heading, as before'
    }

    It 'Show-HLResult prints the notice under the verdict, also for the part printed after a question (-Skip)' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $a = Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'Aikido Safe Chain is not installed'
        $b = Get-PlainFinding 'Green' 'something fine'
        $notice = 'BASIC CHECK - these add-ons are not set up: Package protection. This check will NOT look at: whether Safe Chain is installed and working, and whether Claude Code''s install hook is in place.'
        $full = @(InModuleScope HaltLaunch -Parameters @{ F = @($a, $b) } { param($F) Show-HLResult -Heading 'lockdown-audit' -Findings $F 6>&1 })
        $fullText = (ConvertTo-Line $full) -join "`n"
        $fullText | Should -Match ("(?m)^GO \(basic check\): [^\r\n]*\r?\n" + [regex]::Escape($notice))
        $skip = @(InModuleScope HaltLaunch -Parameters @{ F = @($a, $b) } { param($F) Show-HLResult -Heading 'lockdown-audit' -Findings $F -Skip 1 6>&1 })
        $skipText = (ConvertTo-Line $skip) -join "`n"
        $skipText | Should -Match ("(?m)^GO \(basic check\): [^\r\n]*\r?\n" + [regex]::Escape($notice))
        $skipText | Should -Not -Match '== lockdown-audit =='
    }

    It 'Show-HLResult takes the command from -Command when the heading does not start with it' {
        Use-Addon @{ 'email-alerts' = 'NotSetUp' }
        $f = Get-TaggedFinding -Addon 'email-alerts' -Severity 'Amber' -Title 'the alert email could NOT be sent'
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = @($f) } { param($F) Show-HLResult -Heading 'weekly review (last 7 days)' -Command 'weekly-review' -Findings $F 6>&1 })
        ((ConvertTo-Line $out) -join "`n") | Should -Match 'BASIC CHECK - these add-ons are not set up: Email alerts. This check will NOT look at: an alert email when the weekly review finds something red'
    }

    It 'a nested run prints nothing' {
        Use-Addon @{ 'package-protection' = 'NotSetUp' }
        $a = Get-TaggedFinding -Addon 'package-protection' -Severity 'Red' -Title 'x'
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = @($a) } {
                param($F)
                $script:HLNestedRun = $true
                try { Show-HLResult -Heading 'lockdown-audit' -Findings $F 6>&1 } finally { $script:HLNestedRun = $false }
            })
        $out.Count | Should -Be 0
    }
}

Describe 'The notice in the .txt and the .json report' {
    BeforeEach { Use-Addon @{} }

    It 'a basic check: .txt line 2 is the notice, again under the summary; .json has verdictLabel and coverage before findings' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $f = Get-TaggedFinding -Addon 'online-lookups' -Severity 'Amber' -Title 'VirusTotal was not asked'
        $root = Join-Path $TestDrive 'rep-basic'
        $r = InModuleScope HaltLaunch -Parameters @{ F = @($f); R = $root } { param($F, $R) Write-HLReport -Command 'check-installer' -Target 'C:\x\setup.exe' -Findings $F -ReportRoot $R }
        $txt = @(Get-Content -LiteralPath $r.TextPath)
        $txt[0] | Should -Be 'HaltLaunch check-installer'
        $txt[1] | Should -Be $script:VtNotice
        $summary = [array]::IndexOf($txt, $r.Summary)
        $summary | Should -BeGreaterThan 1
        $txt[$summary + 1] | Should -Be $script:VtNotice
        $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
        $json.verdict | Should -Be 'Go'
        $json.verdictLabel | Should -Be 'GO (basic check)'
        $json.coverage.basic | Should -BeTrue
        $json.coverage.notice | Should -Be $script:VtNotice
        @($json.coverage.addons).Count | Should -Be 1
        $json.coverage.addons[0].id | Should -Be 'online-lookups'
        $json.coverage.addons[0].name | Should -Be 'Online lookups'
        $json.coverage.addons[0].adds | Should -Be 'a VirusTotal lookup of the installer''s fingerprint'
        $names = @($json.PSObject.Properties.Name)
        [array]::IndexOf($names, 'coverage') | Should -BeLessThan ([array]::IndexOf($names, 'findings'))
        [array]::IndexOf($names, 'verdictLabel') | Should -BeLessThan ([array]::IndexOf($names, 'findings'))
        $left = @($json.findings | Where-Object { $_.Id -eq 'tagged-one' })
        $left[0].Addon | Should -Be 'online-lookups'
        $left[0].LeftOut | Should -BeTrue
    }

    It 'every add-on in force: the files are what they always were (no notice, no new property)' {
        $f = Get-TaggedFinding -Addon 'online-lookups' -Severity 'Amber' -Title 'VirusTotal was not asked'
        $root = Join-Path $TestDrive 'rep-quiet'
        $r = InModuleScope HaltLaunch -Parameters @{ F = @($f); R = $root } { param($F, $R) Write-HLReport -Command 'check-installer' -Target 'C:\x\setup.exe' -Findings $F -ReportRoot $R }
        $json = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
        (@($json.PSObject.Properties.Name) -join ',') | Should -Be 'command,target,time,computer,verdict,summary,findings'
        (@($json.findings[0].PSObject.Properties.Name) -join ',') | Should -Be 'Id,Severity,Title,Detail,Advice,Source' -Because 'the Addon tag is written only on a finding that was left out'
        $txt = @(Get-Content -LiteralPath $r.TextPath)
        $txt[1] | Should -Match '^Target: '
        ($txt -join "`n") | Should -Not -Match 'basic check|BASIC CHECK'
        $r.Summary | Should -Match '^CAUTION: '
    }

    It 'a nested run writes no file and adds no notice' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $f = Get-TaggedFinding -Addon 'online-lookups' -Severity 'Amber' -Title 'VirusTotal was not asked'
        $r = InModuleScope HaltLaunch -Parameters @{ F = @($f) } {
            param($F)
            $script:HLNestedRun = $true
            try { Write-HLReport -Command 'check-installer' -Findings $F } finally { $script:HLNestedRun = $false }
        }
        $r.TextPath | Should -Be ''
    }
}

Describe 'The notice in the two alert emails' {
    BeforeEach {
        Use-Addon @{}
        $script:Sent = $null
        Mock -ModuleName HaltLaunch Send-HLAlert { $script:Sent = @{ Subject = $Subject; Body = $Body }; [pscustomobject]@{ Sent = $true; Recipient = 'me@example.test'; Problem = '' } }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { $script:Desktop = @{ Title = $Title; Text = $Text } }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { $script:Log = $Message }
    }

    It 'Send-HLFindingAlert: subject, first line and log use the label; the notice is the second line of the body' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        $red = Get-PlainFinding 'Red' 'a real red'
        $left = Get-TaggedFinding -Addon 'online-lookups' -Severity 'Amber' -Title 'VirusTotal was not asked'
        $result = InModuleScope HaltLaunch -Parameters @{ R = $red; L = $left } {
            param($R, $L)
            $all = @(Add-HLSettingFinding -Findings @($R, $L) -Command 'check-installer')
            $v = Get-HLVerdict -Findings $all
            [pscustomobject]@{ Verdict = $v.Verdict; Summary = $v.Summary; Findings = $all; TextPath = 'C:\r\x.txt' }
        }
        $result.Summary | Should -Match '^STOP \(basic check\):'
        $null = InModuleScope HaltLaunch -Parameters @{ R = $result } { param($R) Send-HLFindingAlert -What 'new download setup.exe' -Result $R }
        $script:Sent.Subject | Should -Match '^HaltLaunch STOP \(basic check\): new download setup.exe'
        $body = $script:Sent.Body -split "`r`n"
        $body[0] | Should -Match '^HaltLaunch on '
        $body[1] | Should -Be $script:VtNotice
        $body[2] | Should -Be ''
        $body[3] | Should -Match '^STOP \(basic check\): new download setup.exe'
        $script:Desktop.Title | Should -Match 'STOP \(basic check\)'
        $script:Log | Should -Match '^ALERT STOP \(basic check\) for'
    }

    It 'Send-HLFindingAlert: nothing changes when every add-on is in force' {
        $red = Get-PlainFinding 'Red' 'a real red'
        $result = InModuleScope HaltLaunch -Parameters @{ R = $red } {
            param($R)
            $all = @(Add-HLSettingFinding -Findings @($R) -Command 'check-installer')
            $v = Get-HLVerdict -Findings $all
            [pscustomobject]@{ Verdict = $v.Verdict; Summary = $v.Summary; Findings = $all; TextPath = 'C:\r\x.txt' }
        }
        $null = InModuleScope HaltLaunch -Parameters @{ R = $result } { param($R) Send-HLFindingAlert -What 'new download setup.exe' -Result $R }
        $script:Sent.Subject | Should -Match '^HaltLaunch STOP: new download'
        $body = $script:Sent.Body -split "`r`n"
        $body[1] | Should -Be ''
        $body[2] | Should -Match '^STOP: new download'
        $script:Sent.Body | Should -Not -Match 'basic check|BASIC CHECK'
    }

    Context 'the weekly review' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-notice' }
            Mock -ModuleName HaltLaunch Show-HLResult { }
            Mock -ModuleName HaltLaunch Write-Information { }
            Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { Get-PlainFinding 'Green' 'quiet' }
            Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { Get-PlainFinding 'Green' 'quiet' }
            Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding { Get-PlainFinding 'Green' 'ran' }
            Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { [pscustomobject]@{ Verdict = 'Stop'; Summary = 's'; Findings = @((Get-PlainFinding 'Red' 'a real red')) } }
            Mock -ModuleName HaltLaunch Invoke-HLSystemScan { [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @() } }
        }

        It 'line 2 of the email is the notice, and a left-out finding is never listed or counted as red' {
            Use-Addon @{ 'background-watching' = 'NotSetUp' }
            Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-TaggedFinding -Addon 'background-watching' -Severity 'Red' -Title 'the security log was not read' }
            $null = Invoke-HLWeeklyReview -PassThru
            $body = $script:Sent.Body -split "`r`n"
            $body[0] | Should -Match '^HaltLaunch weekly review on '
            $body[1] | Should -Match '^BASIC CHECK - these add-ons are not set up: Background watching\. This check will NOT look at: '
            $script:Sent.Body | Should -Not -Match 'the security log was not read'
            $script:Sent.Body | Should -Match 'STOP: 1 red finding\(s\)\.'
        }

        It 'a left-out red alone sends no email at all' {
            Use-Addon @{ 'background-watching' = 'NotSetUp' }
            Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @() } }
            Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-TaggedFinding -Addon 'background-watching' -Severity 'Red' -Title 'the security log was not read' }
            $r = Invoke-HLWeeklyReview -PassThru
            $script:Sent | Should -BeNullOrEmpty
            $r.Summary | Should -Match 'basic check'
        }

        It 'every add-on in force: line 2 of the email is blank, as before' {
            Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-PlainFinding 'Green' 'quiet' }
            $null = Invoke-HLWeeklyReview -PassThru
            $body = $script:Sent.Body -split "`r`n"
            $body[1] | Should -Be ''
            $script:Sent.Body | Should -Not -Match 'basic check|BASIC CHECK'
        }
    }
}

Describe 'The notice in the dashboard' {
    BeforeAll {
        $script:Now = Get-Date
        function Add-ReportFile([string]$Root, [string]$Name, [hashtable]$Extra = @{}, [string]$Command = 'check-installer') {
            $folder = Join-Path $Root $script:Now.ToString('yyyy-MM-dd')
            $null = New-Item -ItemType Directory -Path $folder -Force
            $doc = [ordered]@{ command = $Command; target = "C:\x\$Name.exe"; time = $script:Now.AddMinutes(-5).ToString('s'); computer = 'PC'; verdict = 'Go'; summary = 'GO: nothing worrying was found by the checks that ran.' }
            foreach ($key in $Extra.Keys) { $doc[$key] = $Extra[$key] }
            $doc['findings'] = @()
            $doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $folder "$Name.json") -Encoding UTF8
        }
        $script:Coverage = @{
            verdictLabel = 'GO (basic check)'
            coverage     = [ordered]@{ basic = $true; notice = $script:VtNotice; addons = @([ordered]@{ id = 'online-lookups'; name = 'Online lookups'; adds = 'a VirusTotal lookup of the installer''s fingerprint' }) }
        }
        $script:Coverage['summary'] = 'GO (basic check): nothing worrying was found by the checks that ran.'
    }
    BeforeEach { Use-Addon @{} }

    It 'an old report with no coverage still loads and is not basic' {
        $root = Join-Path $TestDrive 'dash-old'
        Add-ReportFile -Root $root -Name 'old'
        $read = InModuleScope HaltLaunch -Parameters @{ R = $root; S = $script:Now.Date.AddDays(-1) } { param($R, $S) Get-HLDashboardReport -ReportRoot $R -Since $S }
        $read.Reports.Count | Should -Be 1
        $read.Reports[0].Basic | Should -BeFalse
        @($read.Reports[0].CoverageAddons).Count | Should -Be 0
    }

    It 'a report with coverage is read into Basic and CoverageAddons; the verdict is still the stored word' {
        $root = Join-Path $TestDrive 'dash-new'
        Add-ReportFile -Root $root -Name 'new' -Extra $script:Coverage
        $read = InModuleScope HaltLaunch -Parameters @{ R = $root; S = $script:Now.Date.AddDays(-1) } { param($R, $S) Get-HLDashboardReport -ReportRoot $R -Since $S }
        $read.Reports[0].Basic | Should -BeTrue
        $read.Reports[0].Verdict | Should -Be 'Go'
        @($read.Reports[0].CoverageAddons)[0].Id | Should -Be 'online-lookups'
        @($read.Reports[0].CoverageAddons)[0].Name | Should -Be 'Online lookups'
    }

    It 'a garbled coverage property is not basic and does not stop the report loading' {
        $root = Join-Path $TestDrive 'dash-garbled'
        Add-ReportFile -Root $root -Name 'garbled' -Extra @{ coverage = 'yes please' }
        $read = InModuleScope HaltLaunch -Parameters @{ R = $root; S = $script:Now.Date.AddDays(-1) } { param($R, $S) Get-HLDashboardReport -ReportRoot $R -Since $S }
        $read.Reports.Count | Should -Be 1
        $read.Reports[0].Basic | Should -BeFalse
    }

    It 'the data says Basic and names the add-ons; the headline uses the label; the HTML has a banner and a basic-check mark on each row' {
        $root = Join-Path $TestDrive 'dash-html'
        Add-ReportFile -Root $root -Name 'new' -Extra $script:Coverage
        $data = Get-HLDashboardData -ReportRoot $root -Now $script:Now
        $data.Basic | Should -BeTrue
        $data.Headline | Should -Match ('^' + $data.Overall.ToUpperInvariant() + ' \(basic check\): ')
        @($data.CoverageAddons | ForEach-Object { $_.Name }) | Should -Be @('Online lookups')
        $html = InModuleScope HaltLaunch -Parameters @{ M = $data; R = $root; N = $script:Now } { param($M, $R, $N) ConvertTo-HLDashboardHtml -Model $M -ReportRoot $R -Now $N -Days 30 }
        $html.IndexOf('class="banner basic"') | Should -BeGreaterThan 0
        $html | Should -Match 'basic check[^<]*</div>'
        $html | Should -Match 'Online lookups'
        $html.IndexOf('Online lookups') | Should -BeLessThan $html.IndexOf('<h2>')
        ([regex]::Matches($html, 'class="bc"')).Count | Should -Be 2 -Because 'one mark in the latest table and one in the history'
    }

    It 'the banner text is HTML-encoded' {
        $root = Join-Path $TestDrive 'dash-encoded'
        $extra = @{ coverage = [ordered]@{ basic = $true; notice = 'x'; addons = @([ordered]@{ id = 'a'; name = '<script>alert(1)</script>'; adds = 'b' }) } }
        Add-ReportFile -Root $root -Name 'enc' -Extra $extra
        $data = Get-HLDashboardData -ReportRoot $root -Now $script:Now
        $html = InModuleScope HaltLaunch -Parameters @{ M = $data; R = $root; N = $script:Now } { param($M, $R, $N) ConvertTo-HLDashboardHtml -Model $M -ReportRoot $R -Now $N -Days 30 }
        $html | Should -Not -Match '<script>alert'
        $html | Should -Match '&lt;script&gt;'
    }

    It 'with no basic report there is no banner, no mark and the headline is as before' {
        $root = Join-Path $TestDrive 'dash-plain'
        Add-ReportFile -Root $root -Name 'plain'
        $data = Get-HLDashboardData -ReportRoot $root -Now $script:Now
        $data.Basic | Should -BeFalse
        $data.Headline | Should -Not -Match 'basic check'
        $html = InModuleScope HaltLaunch -Parameters @{ M = $data; R = $root; N = $script:Now } { param($M, $R, $N) ConvertTo-HLDashboardHtml -Model $M -ReportRoot $R -Now $N -Days 30 }
        $html | Should -Not -Match 'basic check|BASIC CHECK|class="bc"'
    }
}

Describe 'A before-run add-on is in the after-run notice (default parameters)' {
    BeforeEach { Use-Addon @{} }

    It 'lockdown-audit: the first information record is the notice, and the notice under the verdict names the same add-ons' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-Addon @{ 'package-protection' = 'NotSetUp'; 'background-watching' = 'NotSetUp' }
        foreach ($name in 'Get-HLNpmIgnoreScriptsFinding', 'Get-HLMcpPinFinding', 'Get-HLGlobalNpmFinding', 'Get-HLWorkspaceTrustFinding', 'Get-HLDiscoveryServiceFinding',
            'Get-HLClaudeHookFinding', 'Get-HLPackageManagerFinding', 'Get-HLProgramsFolderFinding', 'Get-HLOllamaListenerFinding') {
            Mock -ModuleName HaltLaunch $name { Get-PlainFinding 'Green' 'fine' }
        }
        foreach ($extra in 'Get-HLDiskEncryptionFinding', 'Get-HLFirewallFinding', 'Get-HLMalwareProtectionFinding', 'Get-HLRemoteAccessFinding') { Mock -ModuleName HaltLaunch $extra { } }
        Mock -ModuleName HaltLaunch Get-HLSettingFinding { }
        Mock -ModuleName HaltLaunch Get-HLSecurityLogFinding {
            Get-TaggedFinding -Addon 'background-watching' -Severity 'Info' -Title 'Security log size: not checked (needs admin)'
        }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { '' }
        # A normal window: an administrator window reads the Security log itself, so it is not left out there.
        Mock -ModuleName HaltLaunch Test-HLRunningAsAdmin { $false }
        $out = @(Invoke-HLLockdownAudit -PassThru 6>&1)
        $lines = ConvertTo-Line $out
        $lines[0] | Should -Match '^BASIC CHECK - these add-ons are not set up: Package protection, Background watching\. This check will NOT look at: whether Safe Chain is installed and working, and whether Claude Code''s install hook is in place; the Security log size and the audit policy\.$'
        $after = $lines | Where-Object { $_ -match '(?m)^(GO|CAUTION|INCOMPLETE|STOP) \(basic check\)' } | Select-Object -First 1
        $after | Should -Match ('(?m)\r?\n' + [regex]::Escape($lines[0]))
        $result = $out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }
        $result.Summary | Should -Match '^GO \(basic check\):'
        $coverage = @($result.Findings | Where-Object { $_.Source -eq 'Coverage' })
        $coverage.Count | Should -Be 1
        $coverage[0].Title | Should -Be $lines[0]
    }

    It 'check-download: the notice is first, and the result carries the notice and the left-out finding' {
        Use-Addon @{ 'online-lookups' = 'NotSetUp' }
        Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { Get-PlainFinding 'Green' 'origin' }
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        $zip = Join-Path $TestDrive 'pack.zip'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [System.IO.Compression.ZipFile]::Open($zip, 'Create')
        $entry = $archive.CreateEntry('readme.txt')
        $writer = New-Object System.IO.StreamWriter($entry.Open()); $writer.Write('hello'); $writer.Dispose()
        $archive.Dispose()
        $out = @(InModuleScope HaltLaunch -Parameters @{ Z = $zip } { param($Z) Invoke-HLArchiveCheck -Path $Z 6>&1 })
        $lines = ConvertTo-Line $out
        $lines[0] | Should -Be 'BASIC CHECK - these add-ons are not set up: Online lookups. This check will NOT look at: a VirusTotal lookup of the archive''s fingerprint.'
        $result = $out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }
        $result.Summary | Should -Match 'basic check'
        @($result.Findings | Where-Object { $_.Source -eq 'Coverage' }).Count | Should -Be 1
        @($result.Findings | Where-Object { (Get-Member -InputObject $_ -Name LeftOut) }).Count | Should -BeGreaterThan 0
    }

    It 'scan-repo -SkipOnline: the notice before and the result after agree (nothing is announced as left out that you skipped yourself)' {
        Use-Addon @{ 'known-problem-lookups' = 'NotSetUp'; 'package-protection' = 'NotSetUp' }
        Mock -ModuleName HaltLaunch Get-HLAntivirusScanFinding { Get-PlainFinding 'Green' 'clean' }
        $repo = Join-Path $TestDrive 'repo-skip'
        $null = New-Item -ItemType Directory -Path $repo -Force
        Set-Content -LiteralPath (Join-Path $repo 'package.json') -Value '{"name":"x","version":"1.0.0"}'
        $out = @(Invoke-HLRepositoryScan -Path $repo -SkipOnline -PassThru 6>&1)
        $lines = ConvertTo-Line $out
        @($lines | Where-Object { $_ -match 'BASIC CHECK' }).Count | Should -Be 0
        $result = $out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }
        $result.Summary | Should -Not -Match 'basic check'
        @($result.Findings | Where-Object { $_.Source -eq 'Coverage' }).Count | Should -Be 0
        @($result.Findings | Where-Object { $_.Title -match 'Online lookups were skipped' }).Count | Should -Be 1
    }

    It 'scan-repo: the notice is first and never names Email alerts' {
        Use-Addon @{ 'known-problem-lookups' = 'NotSetUp'; 'email-alerts' = 'NotSetUp' }
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { '' }
        Mock -ModuleName HaltLaunch Get-HLAntivirusScanFinding { Get-PlainFinding 'Green' 'clean' }
        $repo = Join-Path $TestDrive 'repo-notice'
        $null = New-Item -ItemType Directory -Path $repo -Force
        Set-Content -LiteralPath (Join-Path $repo 'package.json') -Value '{"name":"x","version":"1.0.0"}'
        $out = @(Invoke-HLRepositoryScan -Path $repo -SkipOnline:$false -PassThru 6>&1)
        $lines = ConvertTo-Line $out
        $lines[0] | Should -Match '^BASIC CHECK - these add-ons are not set up: Known-problem lookups\. This check will NOT look at: known vulnerabilities in the packages the project''s lockfiles list'
        $lines[0] | Should -Not -Match 'Email alerts'
    }
}
