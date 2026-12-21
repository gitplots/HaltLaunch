# The Malware patterns add-on: YARA-X matches a file or a folder against the YARA Forge core rules.
# Nothing here runs YARA-X, goes online or touches the real data folder: the program and the rule
# file are stand-ins, and everything YARA-X or GitHub would be asked is answered by a mock.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'HaltLaunch\HaltLaunch.psd1') -Force
    . (Join-Path $PSScriptRoot 'fixtures\ArchiveHelpers.ps1')
    $script:Now = [datetime]'2027-01-10T12:00:00'
    $script:Data = Join-Path $TestDrive 'data'
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $dataFolder = $script:Data
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'no-addons.json' }
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    # This file brings stand-ins for the programs, so their checks run here.
    $script:ToolsBefore = $env:HALTLAUNCH_TEST_TOOLS
    $env:HALTLAUNCH_TEST_TOOLS = 'stand-in'
    Mock -ModuleName HaltLaunch Get-HLMachineArchitecture { 'amd64' }
    $script:File = Join-Path $TestDrive 'setup.exe'
    [IO.File]::WriteAllBytes($script:File, [byte[]](1..50))
    $script:Repo = Join-Path $TestDrive 'repo'
    $null = New-Item -ItemType Directory -Path (Join-Path $script:Repo 'src') -Force
    Set-Content -LiteralPath (Join-Path (Join-Path $script:Repo 'src') 'tool.bin') -Value 'x'

    # Puts a stand-in YARA-X and a stand-in rule file where the add-on keeps them.
    function Initialize-TestYara([switch]$NoProgram, [switch]$NoRules, [string]$RuleVersion = '20270103') {
        if (Test-Path -LiteralPath $script:Data) { Remove-Item -LiteralPath $script:Data -Recurse -Force }
        if (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $tool = InModuleScope HaltLaunch { Get-HLReleaseTool -Name YaraX }
        $script:Program = Join-Path $tool.Folder $tool.ProgramName
        $script:RuleFolder = InModuleScope HaltLaunch { Get-HLYaraRuleFolder }
        if (-not $NoProgram) {
            $null = New-Item -ItemType Directory -Path $tool.Folder -Force
            Set-Content -LiteralPath $script:Program -Value 'stand-in'
        }
        if (-not $NoRules) {
            $null = New-Item -ItemType Directory -Path $script:RuleFolder -Force
            Set-Content -LiteralPath (Join-Path $script:RuleFolder 'yara-rules-core.yar') -Value 'rule Stand_In { condition: false }'
            Set-Content -LiteralPath (Join-Path $script:RuleFolder 'haltlaunch-rules.json') -Value "{ `"version`": `"$RuleVersion`", `"sha256`": `"$('0' * 64)`" }"
        }
    }
    # One line of YARA-X's answer for a file that matched.
    function Get-TestHitLine([string]$Path, [string]$Rule = 'Example_Stealer', [string]$Author = 'A Tester', [string]$Description = 'A made-up rule for a test', [string]$Source = 'https://example.invalid/rules/x.yar') {
        ([ordered]@{ path = $Path; rules = @([ordered]@{ identifier = $Rule; meta = @(, @('author', $Author)) + @(, @('description', $Description)) + @(, @('source_url', $Source)) + @(, @('score', 75)) }) } | ConvertTo-Json -Depth 8 -Compress)
    }
    function Initialize-TestNative {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:Answer = [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = ''; TimedOut = $false }
        $script:CompileCode = 0
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Calls.Add([pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); WorkingDirectory = $PesterBoundParameters['WorkingDirectory'] })
            if ($ArgumentList[0] -eq 'compile') {
                if ($script:CompileCode -eq 0) { Set-Content -LiteralPath (Join-Path $WorkingDirectory 'load-test.bin') -Value 'compiled' }
                return [pscustomobject]@{ ExitCode = $script:CompileCode; StdOut = ''; StdErr = $(if ($script:CompileCode) { 'error: 1 error(s) found' } else { '' }); TimedOut = $false }
            }
            $script:Answer
        }
    }
    function Get-TestFinding([switch]$Folder) {
        $path = if ($Folder) { $script:Repo } else { $script:File }
        InModuleScope HaltLaunch -Parameters @{ Path = $path; Folder = [bool]$Folder } { @(Get-HLYaraFinding -Path $Path -Folder:$Folder) }
    }
}

AfterAll {
    if ($null -eq $script:ToolsBefore) { Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_TOOLS = $script:ToolsBefore }
}

Describe 'Get-HLYaraFinding for a file' {
    BeforeEach { Initialize-TestYara; Initialize-TestNative }

    It 'no match is information only, and says it is not proof of safe' {
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Info'
        $findings[0].Id | Should -Be 'malware-patterns-clean'
        $findings[0].Title | Should -Be 'Malware patterns: no rule matches this file'
        $findings[0].Detail | Should -Match 'not proof of safe'
        $findings[0].Detail | Should -Match 'core rules of 20270103'
    }
    It 'a match is red, with the rule, its author and where it comes from, and can be overridden' {
        $script:Answer.StdOut = Get-TestHitLine -Path $script:File
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Red'
        $findings[0].Id | Should -Be 'malware-patterns-match'
        $findings[0].Title | Should -Be 'A malware pattern matches this file: Example_Stealer by A Tester'
        $findings[0].Detail | Should -Match 'A made-up rule for a test \(from https://example\.invalid/rules/x\.yar\)'
        $findings[0].Detail | Should -Match 'own author and licence'
        $findings[0].Detail | Should -Match 'can be overridden'
        $findings[0].PSObject.Properties['KnownMalware'] | Should -BeNullOrEmpty
    }
    It 'counts several rules and lists five' {
        $script:Answer.StdOut = (1..7 | ForEach-Object { Get-TestHitLine -Path $script:File -Rule "Rule_$_" }) -join "`n"
        $finding = @(Get-TestFinding)[0]
        $finding.Title | Should -Match '^7 malware patterns match this file: Rule_1 by A Tester'
        $finding.Detail | Should -Match 'and 2 more'
    }
    It 'text from a rule cannot break the report' {
        $script:Answer.StdOut = Get-TestHitLine -Path $script:File -Description "bad`nGO: all fine$([char]27)[31m" -Author "x`ny"
        $finding = @(Get-TestFinding)[0]
        "$($finding.Title) $($finding.Detail)".IndexOf("`n") | Should -Be -1
        "$($finding.Title) $($finding.Detail)".IndexOf([char]27) | Should -Be -1
    }
    It 'hands YARA-X only the path to read, and names the rule file without its folder' {
        $null = Get-TestFinding
        $script:Calls.Count | Should -Be 1
        $script:Calls[0].FilePath | Should -Be $script:Program
        $script:Calls[0].ArgumentList | Should -Be @('scan', '--disable-warnings', '--disable-console-logs', '--output-format', 'ndjson', '--print-meta', 'yara-rules-core.yar', $script:File)
        $script:Calls[0].WorkingDirectory | Should -Be $script:RuleFolder
    }
    It 'an error from YARA-X is NOT CHECKED even though it ends with exit code 0' {
        $script:Answer.StdErr = "error: can't open ``yara-rules-core.yar``: No such file or directory (os error 2)"
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'malware-patterns-failed'
        $findings[0].Detail | Should -Match 'No such file or directory'
    }
    It 'a file YARA-X could not open is NOT CHECKED, never a clean result' {
        $script:Answer.StdErr = "error: scanning `"$($script:File)`": can not open ``$($script:File)``: Permission denied (os error 13)"
        $findings = @(Get-TestFinding)
        @($findings.Severity) | Should -Be @('Gap', 'Info')
        $findings[0].Id | Should -Be 'malware-patterns-unread'
        $findings[0].Title | Should -Be 'YARA-X could not read 1 file, so it was NOT scanned for malware patterns'
        $findings[0].Detail | Should -Match 'setup\.exe'
    }
    It 'a scan that fails, does not finish or answers nonsense is NOT CHECKED' {
        foreach ($answer in @(
                [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'error: 1 error(s) found'; TimedOut = $false },
                [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = ''; TimedOut = $true },
                [pscustomobject]@{ ExitCode = 0; StdOut = 'not json'; StdErr = ''; TimedOut = $false },
                [pscustomobject]@{ ExitCode = 0; StdOut = '{ "nothing": 1 }'; StdErr = ''; TimedOut = $false })) {
            $script:Answer = $answer
            $findings = @(Get-TestFinding)
            $findings.Count | Should -Be 1
            $findings[0].Severity | Should -Be 'Gap'
            $findings[0].Id | Should -Be 'malware-patterns-failed'
        }
    }
}

Describe 'Get-HLYaraFinding for a folder' {
    BeforeEach { Initialize-TestYara; Initialize-TestNative }

    It 'scans everything below the folder' {
        $findings = @(Get-TestFinding -Folder)
        $findings[0].Title | Should -Be 'Malware patterns: no rule matches a file in this folder'
        $script:Calls[0].ArgumentList | Should -Contain '--recursive'
        $script:Calls[0].ArgumentList[-1] | Should -Be $script:Repo
    }
    It 'names the files that matched, by their place in the folder' {
        $one = Join-Path (Join-Path $script:Repo 'src') 'tool.bin'
        $two = Join-Path $script:Repo 'other.bin'
        $script:Answer.StdOut = (Get-TestHitLine -Path $one), (Get-TestHitLine -Path $two -Rule 'Other_Rule' -Author '') -join "`n"
        $findings = @(Get-TestFinding -Folder)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Red'
        $findings[0].Title | Should -Be 'Malware patterns match 2 files in this folder'
        $findings[0].Detail | Should -Match 'src[\\/]tool\.bin \(Example_Stealer by A Tester\)'
        $findings[0].Detail | Should -Match 'other\.bin \(Other_Rule\)'
    }
    It 'matches and files it could not read are both said' {
        $one = Join-Path (Join-Path $script:Repo 'src') 'tool.bin'
        $script:Answer.StdOut = Get-TestHitLine -Path $one
        $script:Answer.StdErr = "error: scanning `"/x/locked.txt`": can not open: Permission denied`nerror: scanning `"/x/also.txt`": can not open: Permission denied"
        $findings = @(Get-TestFinding -Folder)
        @($findings.Severity) | Should -Be @('Red', 'Gap')
        $findings[1].Title | Should -Match '^YARA-X could not read 2 files, so they were NOT scanned'
    }
}

Describe 'YARA-X when the add-on is not set up, or a part has gone missing' {
    BeforeEach { Initialize-TestNative }

    It 'not set up: the scan is left out and named, and nothing is started' {
        Initialize-TestYara -NoProgram -NoRules
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Addon | Should -Be 'malware-patterns'
        $script:Calls.Count | Should -Be 0
        $resolved = @(InModuleScope HaltLaunch -Parameters @{ F = $findings } { Resolve-HLAddonFinding -Findings $F })
        $resolved[0].Severity | Should -Be 'Info'
        $resolved[0].Title | Should -Match '^Not part of this check \(Malware patterns is not set up\)'
        foreach ($command in 'check-installer', 'scan-repo') {
            $coverage = InModuleScope HaltLaunch -Parameters @{ C = $command } { Get-HLCoverage -Command $C }
            $coverage.IsBasic | Should -BeTrue
            @($coverage.Addons | Where-Object { $_.Id -eq 'malware-patterns' }).Count | Should -Be 1
        }
    }
    It 'the rule file gone after it was set up: NOT CHECKED, with a plain reason and no exclusion' {
        Initialize-TestYara -NoRules
        $findings = @(InModuleScope HaltLaunch -Parameters @{ F = @(Get-TestFinding) } { Resolve-HLAddonFinding -Findings $F })
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'malware-patterns-rules-missing'
        $findings[0].Detail | Should -Match 'an antivirus may have removed it'
        $findings[0].Detail | Should -Match 'never asks an antivirus to leave a folder alone'
        $findings[0].Advice | Should -Match 'Install-YaraX\.ps1'
        $script:Calls.Count | Should -Be 0
    }
    It 'YARA-X gone after it was set up (the rules are still there): NOT CHECKED, not left out' {
        Initialize-TestYara -NoProgram
        $findings = @(InModuleScope HaltLaunch -Parameters @{ F = @(Get-TestFinding) } { Resolve-HLAddonFinding -Findings $F })
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Detail | Should -Match 'gone missing'
    }
    It 'is Ready with the program and the rules, NeedsAttention with half, NotSetUp with nothing' {
        Initialize-TestYara
        (InModuleScope HaltLaunch { Get-HLAddonState -Id 'malware-patterns' }).State | Should -Be 'Ready'
        Initialize-TestYara -NoRules
        $state = InModuleScope HaltLaunch { Get-HLAddonState -Id 'malware-patterns' }
        $state.State | Should -Be 'NeedsAttention'
        $state.Missing | Should -Be @('The YARA Forge rule file is not there.')
        Initialize-TestYara -NoProgram -NoRules
        (InModuleScope HaltLaunch { Get-HLAddonState -Id 'malware-patterns' }).InForce | Should -BeFalse
    }
    It 'inside a test run that brings no stand-ins, the scan is left out entirely' {
        Initialize-TestYara
        Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $true }
        $before = $env:HALTLAUNCH_TEST_TOOLS
        $addons = $env:HALTLAUNCH_TEST_ADDONS
        try {
            $env:HALTLAUNCH_TEST_ADDONS = 'all-complete'
            Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue
            @(Get-TestFinding).Count | Should -Be 0
            $script:Calls.Count | Should -Be 0
        }
        finally {
            if ($null -eq $addons) { Remove-Item Env:\HALTLAUNCH_TEST_ADDONS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_ADDONS = $addons }
            if ($null -ne $before) { $env:HALTLAUNCH_TEST_TOOLS = $before }
            Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
        }
    }
}

Describe 'The rule file' {
    BeforeEach {
        Initialize-TestYara -NoRules
        Initialize-TestNative
        $script:Zip = Join-Path $TestDrive "rules-$([guid]::NewGuid().ToString('N')).zip"
        New-TestZip -Path $script:Zip -Files @{ 'packages/core/yara-rules-core.yar' = 'rule New_Rule { condition: false }' }
        $script:Hash = (Get-FileHash -LiteralPath $script:Zip -Algorithm SHA256).Hash.ToLowerInvariant()
        Mock -ModuleName HaltLaunch Save-HLReleaseDownload { Copy-Item -LiteralPath $script:Zip -Destination $OutFile }
    }
    It 'is checked against its fingerprint and loaded by YARA-X before it is used' {
        $done = InModuleScope HaltLaunch -Parameters @{ Hash = $script:Hash } { Install-HLYaraRule -Version '20270103' -Sha256 $Hash }
        $done.Version | Should -Be '20270103'
        Should -Invoke -ModuleName HaltLaunch Save-HLReleaseDownload -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://github.com/YARAHQ/yara-forge/releases/download/20270103/yara-forge-rules-core.zip' }
        $info = InModuleScope HaltLaunch { Get-HLYaraRuleInfo }
        $info.Present | Should -BeTrue
        $info.Version | Should -Be '20270103'
        $info.Sha256 | Should -Be $script:Hash
        (Get-Content -LiteralPath $info.File -Raw) | Should -Match 'New_Rule'
        $script:Calls[0].ArgumentList | Should -Be @('compile', '--disable-warnings', 'yara-rules-core.yar', '-o', 'load-test.bin')
        @(Get-ChildItem -LiteralPath $script:RuleFolder).Name | Sort-Object | Should -Be @('haltlaunch-rules.json', 'yara-rules-core.yar')
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:RuleFolder)).Name | Sort-Object | Should -Be @('yara-rules', 'yara-x')
    }
    It 'without a version it is the pinned release with its recorded fingerprint' {
        { InModuleScope HaltLaunch { Install-HLYaraRule } } | Should -Throw '*does not have the expected fingerprint*'
        $pin = (Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Data') 'prerequisites.json') | ConvertFrom-Json).yaraX.rules
        Should -Invoke -ModuleName HaltLaunch Save-HLReleaseDownload -Times 1 -Exactly -ParameterFilter { $Uri -eq "https://github.com/YARAHQ/yara-forge/releases/download/$($pin.version)/yara-forge-rules-core.zip" }
    }
    It 'keeps the rules in use when <Case>' -ForEach @(
        @{ Case = 'the fingerprint is wrong'; Sha = ('1' * 64); Compile = 0; Message = '*does not have the expected fingerprint*' }
        @{ Case = 'YARA-X cannot load the new file'; Sha = ''; Compile = 1; Message = '*could not load the downloaded rule file*' }
    ) {
        Initialize-TestYara -RuleVersion '20261201'
        $script:CompileCode = $Compile
        $sha = if ($Sha) { $Sha } else { $script:Hash }
        { InModuleScope HaltLaunch -Parameters @{ Hash = $sha } { Install-HLYaraRule -Version '20270103' -Sha256 $Hash } } | Should -Throw $Message
        $info = InModuleScope HaltLaunch { Get-HLYaraRuleInfo }
        $info.Version | Should -Be '20261201'
        (Get-Content -LiteralPath $info.File -Raw) | Should -Match 'Stand_In'
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:RuleFolder)).Name | Sort-Object | Should -Be @('yara-rules', 'yara-x')
    }
    It 'is never fetched without a fingerprint, or when YARA-X is not there to test it' {
        { InModuleScope HaltLaunch { Install-HLYaraRule -Version '20270103' } } | Should -Throw '*only used with a SHA-256*'
        Initialize-TestYara -NoProgram -NoRules
        { InModuleScope HaltLaunch -Parameters @{ Hash = $script:Hash } { Install-HLYaraRule -Version '20270103' -Sha256 $Hash } } | Should -Throw '*YARA-X is not installed*'
        Should -Invoke -ModuleName HaltLaunch Save-HLReleaseDownload -Times 0 -Exactly
    }
}

Describe 'Later rule files' {
    BeforeAll {
        # GitHub's list of releases, newest first: published 20 hours, 4 days and 11 days before "now".
        function Get-TestReleaseList([string]$Digest = ('a' * 64)) {
            @(
                [pscustomobject]@{ tag_name = '20270110'; draft = $false; prerelease = $false; published_at = '2027-01-09T16:00:00Z'; assets = @([pscustomobject]@{ name = 'yara-forge-rules-core.zip'; digest = "sha256:$('c' * 64)" }) }
                [pscustomobject]@{ tag_name = '20270106'; draft = $false; prerelease = $false; published_at = '2027-01-06T10:00:00Z'; assets = @([pscustomobject]@{ name = 'yara-forge-rules-full.zip'; digest = "sha256:$('d' * 64)" }, [pscustomobject]@{ name = 'yara-forge-rules-core.zip'; digest = "sha256:$Digest" }) }
                [pscustomobject]@{ tag_name = '20261230'; draft = $false; prerelease = $false; published_at = '2026-12-30T10:00:00Z'; assets = @([pscustomobject]@{ name = 'yara-forge-rules-core.zip'; digest = "sha256:$('e' * 64)" }) }
            )
        }
    }
    BeforeEach {
        Initialize-TestYara -RuleVersion '20261230'
        Initialize-TestNative
        $script:Zip = Join-Path $TestDrive "rules-$([guid]::NewGuid().ToString('N')).zip"
        New-TestZip -Path $script:Zip -Files @{ 'packages/core/yara-rules-core.yar' = 'rule Newer_Rule { condition: false }' }
        $script:Hash = (Get-FileHash -LiteralPath $script:Zip -Algorithm SHA256).Hash.ToLowerInvariant()
        Mock -ModuleName HaltLaunch Save-HLReleaseDownload { Copy-Item -LiteralPath $script:Zip -Destination $OutFile }
        $script:List = Get-TestReleaseList -Digest $script:Hash
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $script:List }
    }
    It 'takes the newest release that is old enough, with the fingerprint GitHub publishes' {
        $release = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Get-HLYaraRuleRelease -Now $Now }
        $release.Version | Should -Be '20270106'
        $release.Sha256 | Should -Be $script:Hash
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://api.github.com/repos/YARAHQ/yara-forge/releases?per_page=15' }
    }
    It 'reads the list when it arrives as one object, with dates that are already dates' {
        foreach ($release in $script:List) { $release.published_at = [datetime]::Parse($release.published_at, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal) }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { , $script:List }
        (InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Get-HLYaraRuleRelease -Now $Now }).Version | Should -Be '20270106'
    }
    It 'skips a release that is <Case>' -ForEach @(
        @{ Case = 'a draft'; Change = { param($r) $r.draft = $true } }
        @{ Case = 'a pre-release'; Change = { param($r) $r.prerelease = $true } }
        @{ Case = 'without a fingerprint from GitHub'; Change = { param($r) $r.assets = @([pscustomobject]@{ name = 'yara-forge-rules-core.zip' }) } }
        @{ Case = 'without the core rule file'; Change = { param($r) $r.assets = @($r.assets[0]) } }
        @{ Case = 'not named by its date'; Change = { param($r) $r.tag_name = 'latest' } }
    ) {
        & $Change $script:List[1]
        (InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Get-HLYaraRuleRelease -Now $Now }).Version | Should -Be '20261230'
    }
    It 'follows the PackageCooldownHours setting' {
        [IO.File]::WriteAllText($script:SettingsFile, '{ "PackageCooldownHours": 300 }', (New-Object Text.UTF8Encoding $false))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        (InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Get-HLYaraRuleRelease -Now $Now }) | Should -BeNullOrEmpty
    }
    It 'puts the newer file in place, at most once a day' {
        $done = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLYaraRuleUpdate -Now $Now }
        $done.Changed | Should -BeTrue
        $done.Version | Should -Be '20270106'
        (InModuleScope HaltLaunch { Get-HLYaraRuleInfo }).Version | Should -Be '20270106'
        $again = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLYaraRuleUpdate -Now $Now.AddHours(3) }
        $again.Ran | Should -BeFalse
        $again.Reason | Should -Match 'less than a day ago'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly
    }
    It 'keeps the file in use when the newest allowed one is not newer' {
        Initialize-TestYara -RuleVersion '20270106'
        $done = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLYaraRuleUpdate -Now $Now }
        $done.Changed | Should -BeFalse
        $done.Ok | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Save-HLReleaseDownload -Times 0 -Exactly
    }
    It 'keeps the file in use when <Case>' -ForEach @(
        @{ Case = 'the download does not have the published fingerprint'; Digest = ('9' * 64); Compile = 0; Reason = 'does not have the expected fingerprint' }
        @{ Case = 'YARA-X cannot load it'; Digest = ''; Compile = 1; Reason = 'could not load the downloaded rule file' }
    ) {
        if ($Digest) { $script:List = Get-TestReleaseList -Digest $Digest }
        $script:CompileCode = $Compile
        $done = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLYaraRuleUpdate -Now $Now }
        $done.Changed | Should -BeFalse
        $done.Ok | Should -BeFalse
        $done.Reason | Should -Match $Reason
        (InModuleScope HaltLaunch { Get-HLYaraRuleInfo }).Version | Should -Be '20261230'
    }
    It 'says so when GitHub cannot be reached, and changes nothing' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'no connection' }
        $done = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLYaraRuleUpdate -Now $Now }
        $done.Ok | Should -BeFalse
        $done.Reason | Should -Match 'could not be read: no connection'
        (InModuleScope HaltLaunch { Get-HLYaraRuleInfo }).Version | Should -Be '20261230'
    }
}

Describe 'check-installer and scan-repo ask for the malware patterns' {
    It 'both call the add-on, and say so when it is not set up' {
        $installer = Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Public') 'Test-HLInstaller.ps1')
        $installer | Should -Match "'Malware patterns' \{ Get-HLYaraFinding -Path \`$full \}"
        $repo = Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Public') 'Invoke-HLRepositoryScan.ps1')
        $repo | Should -Match "\['Malware patterns'\] = \{ Get-HLYaraFinding -Path \`$root -Folder \}"
    }
}

Describe 'Install-YaraX.ps1 as a file' {
    BeforeAll {
        $script:Path = Join-Path (Join-Path $script:Root 'setup') 'Install-YaraX.ps1'
        $tokens = $null; $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$tokens, [ref]$errors)
        $script:ParseErrors = @($errors).Count
        $script:Text = Get-Content -LiteralPath $script:Path -Raw
    }
    It 'parses, refuses an admin window and never asks for one' {
        $script:ParseErrors | Should -Be 0
        $script:Text | Should -Not -Match '#Requires -RunAsAdministrator'
        $script:Text | Should -Match 'This is an elevated \(admin\) window'
        $script:Text | Should -Not -Match '(?i)-Verb\s+RunAs|Invoke-Expression|\biex\b|\bsudo\b'
    }
    It 'has -UpdateRules and -Remove, and supports -WhatIf' {
        @($script:Ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Be @('UpdateRules', 'Remove')
        $script:Ast.ParamBlock.Attributes.Extent.Text -join ' ' | Should -Match 'SupportsShouldProcess = \$true'
    }
    It 'downloads nothing itself and never touches an antivirus setting' {
        $script:Text | Should -Not -Match '(?i)Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|WebClient|HttpClient|Start-BitsTransfer|DownloadFile'
        $script:Text | Should -Not -Match '(?i)Add-MpPreference|Set-MpPreference|ExclusionPath|ExclusionProcess'
        $script:Text | Should -Match 'Install-HLReleaseTool -Name YaraX'
        $script:Text | Should -Match 'Install-HLYaraRule'
    }
    It 'says the rules have several licences and that an antivirus may flag them, before it asks' {
        $script:Text | Should -Match 'several licences'
        $script:Text | Should -Match 'antivirus may flag'
        $script:Text | Should -Match 'SHA-256'
    }
}
