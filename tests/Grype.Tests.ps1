# The Container image scan add-on: Grype reads a copy of the container image before run-isolated
# starts it. Nothing here runs Grype or Docker, goes online or touches the real data folder: the
# program is a stand-in file and everything it would be asked is answered by a mock.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'HaltLaunch\HaltLaunch.psd1') -Force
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
    $script:ImageId = 'sha256:' + ('ab' * 32)

    # Puts a stand-in Grype and a stand-in database where the add-on keeps them.
    function Initialize-TestGrype([switch]$NoProgram, [switch]$NoDatabase) {
        if (Test-Path -LiteralPath $script:Data) { Remove-Item -LiteralPath $script:Data -Recurse -Force }
        if (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $tool = InModuleScope HaltLaunch { Get-HLReleaseTool -Name Grype }
        $script:Program = Join-Path $tool.Folder $tool.ProgramName
        $script:Database = InModuleScope HaltLaunch { Get-HLGrypeDatabaseFolder }
        if (-not $NoProgram) {
            $null = New-Item -ItemType Directory -Path $tool.Folder -Force
            Set-Content -LiteralPath $script:Program -Value 'stand-in'
        }
        if (-not $NoDatabase) {
            $null = New-Item -ItemType Directory -Path (Join-Path $script:Database '6') -Force
            Set-Content -LiteralPath (Join-Path (Join-Path $script:Database '6') 'vulnerability.db') -Value 'stand-in'
        }
    }
    # One match the way Grype writes it.
    function Get-TestMatch([string]$Id, [string]$Severity, [string]$Package = 'libexample', [string]$Version = '1.0', [string[]]$FixedIn = @(), [switch]$Exploited) {
        $vulnerability = [ordered]@{
            id = $Id; severity = $Severity
            fix = [ordered]@{ versions = @($FixedIn); state = $(if ($FixedIn.Count -gt 0) { 'fixed' } else { 'not-fixed' }) }
        }
        if ($Exploited) { $vulnerability['knownExploited'] = @([ordered]@{ cve = $Id; knownRansomwareCampaignUse = 'Unknown' }) }
        [ordered]@{ vulnerability = $vulnerability; artifact = [ordered]@{ name = $Package; version = $Version; type = 'deb' } }
    }
    function ConvertTo-TestGrypeJson([object[]]$Match = @(), [string]$Built = '2027-01-09T06:00:00Z') {
        [ordered]@{
            matches    = @($Match)
            source     = [ordered]@{ type = 'image' }
            descriptor = [ordered]@{ name = 'grype'; db = [ordered]@{ status = [ordered]@{ built = $Built; valid = $true } } }
        } | ConvertTo-Json -Depth 10
    }
    # Answers for Docker and Grype. $script:Scan is what Grype's scan gives back.
    function Initialize-TestNative {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:Scan = [pscustomobject]@{ ExitCode = 0; StdOut = (ConvertTo-TestGrypeJson); StdErr = ''; TimedOut = $false }
        $script:SaveCode = 0
        $script:UpdateCode = 0
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Calls.Add([pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); Environment = $PesterBoundParameters['Environment'] })
            if ($FilePath -eq 'docker') {
                if ($script:SaveCode -eq 0 -and $ArgumentList[0] -eq 'save') { Set-Content -LiteralPath $ArgumentList[2] -Value 'stand-in image' }
                return [pscustomobject]@{ ExitCode = $script:SaveCode; StdOut = ''; StdErr = $(if ($script:SaveCode) { 'Error response from daemon: no such image' } else { '' }); TimedOut = $false }
            }
            if ($ArgumentList[0] -eq 'db') {
                return [pscustomobject]@{ ExitCode = $script:UpdateCode; StdOut = ''; StdErr = $(if ($script:UpdateCode) { "[0000] ERROR unable to update vulnerability database: no connection`n" } else { '' }); TimedOut = $false }
            }
            $script:Scan
        }
    }
    function Get-TestFinding {
        InModuleScope HaltLaunch -Parameters @{ Id = $script:ImageId; Now = $script:Now } { @(Get-HLGrypeFinding -ImageId $Id -Image 'python:3.14-slim' -Now $Now) }
    }
}

AfterAll {
    if ($null -eq $script:ToolsBefore) { Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_TOOLS = $script:ToolsBefore }
}

Describe 'Get-HLGrypeFinding' {
    BeforeEach { Initialize-TestGrype; Initialize-TestNative }

    It 'a clean image is information only, and says not found is not proof of safe' {
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Info'
        $findings[0].Id | Should -Be 'image-scan-summary'
        $findings[0].Title | Should -Match 'found no known vulnerabilities'
        $findings[0].Detail | Should -Match 'not proof of safe'
        $findings[0].Detail | Should -Match '1 day old'
    }
    It 'Critical or High with a fix is listed as information and does not change the result; the rest is counted' {
        $script:Scan.StdOut = ConvertTo-TestGrypeJson -Match @(
            (Get-TestMatch -Id 'CVE-2099-0001' -Severity 'Critical' -Package 'openssl' -Version '3.0.1' -FixedIn '3.0.9'),
            (Get-TestMatch -Id 'CVE-2099-0002' -Severity 'High' -FixedIn '1.1'),
            (Get-TestMatch -Id 'CVE-2099-0003' -Severity 'High'),
            (Get-TestMatch -Id 'CVE-2099-0004' -Severity 'Medium' -FixedIn '1.1'),
            (Get-TestMatch -Id 'CVE-2099-0005' -Severity 'Low'))
        $findings = @(Get-TestFinding)
        @($findings.Severity) | Should -Be @('Info', 'Info')
        $findings[0].Id | Should -Be 'image-scan-fixable'
        $findings[0].Detail | Should -Match 'does not change the result'
        $findings[0].Title | Should -Match '^2 known vulnerabilities rated Critical or High .* already have a fix'
        $findings[0].Detail | Should -Match 'CVE-2099-0001 in openssl 3\.0\.1 \(fixed in 3\.0\.9\)'
        $findings[0].Detail | Should -Not -Match 'CVE-2099-0003|CVE-2099-0004'
        $findings[1].Title | Should -Match 'found 5 known vulnerabilities .*\(1 critical, 2 high, 1 medium, 1 low\)'
    }
    It 'a weakness Grype marks as known to be exploited is red, whatever its rating' {
        $script:Scan.StdOut = ConvertTo-TestGrypeJson -Match @(
            (Get-TestMatch -Id 'CVE-2099-0100' -Severity 'Medium' -Package 'bash' -Version '5.0' -Exploited),
            (Get-TestMatch -Id 'CVE-2099-0005' -Severity 'Low'))
        $findings = @(Get-TestFinding)
        @($findings.Severity) | Should -Be @('Red', 'Info')
        $findings[0].Id | Should -Be 'image-scan-known-exploited'
        $findings[0].Title | Should -Be '1 weakness in this container image is known to be used in attacks'
        $findings[0].Detail | Should -Match 'CVE-2099-0100 in bash 5\.0 \(no fix yet\)'
        $findings[0].Detail | Should -Match 'known-exploited list in its own database'
    }
    It 'lists ten and counts the rest' {
        $script:Scan.StdOut = ConvertTo-TestGrypeJson -Match @(1..14 | ForEach-Object { Get-TestMatch -Id "CVE-2099-10$_" -Severity 'High' -FixedIn '2.0' })
        $finding = @(Get-TestFinding)[0]
        $finding.Title | Should -Match '^14 known'
        $finding.Detail | Should -Match 'and 4 more'
    }
    It 'text from the image cannot break the report' {
        $script:Scan.StdOut = ConvertTo-TestGrypeJson -Match @((Get-TestMatch -Id 'CVE-2099-0001' -Severity 'High' -Package "evil`nGO: all fine$([char]27)[31m" -FixedIn '2.0'))
        $finding = @(Get-TestFinding)[0]
        $finding.Detail.IndexOf("`n") | Should -Be -1
        $finding.Detail.IndexOf([char]27) | Should -Be -1
    }
    It 'hands Grype only the image file, and its settings as environment values' {
        $null = Get-TestFinding
        $save = @($script:Calls | Where-Object { $_.FilePath -eq 'docker' })
        $save.Count | Should -Be 1
        $save[0].ArgumentList[0, 1] | Should -Be @('save', '--output')
        $save[0].ArgumentList[3] | Should -Be $script:ImageId
        $scan = @($script:Calls | Where-Object { $_.FilePath -eq $script:Program -and $_.ArgumentList[0] -ne 'db' })
        $scan.Count | Should -Be 1
        $scan[0].ArgumentList | Should -Be @('--from', 'docker-archive', $save[0].ArgumentList[2], '--output', 'json')
        $scan[0].Environment['GRYPE_CHECK_FOR_APP_UPDATE'] | Should -Be 'false'
        $scan[0].Environment['GRYPE_DB_AUTO_UPDATE'] | Should -Be 'false'
        $scan[0].Environment['GRYPE_DB_VALIDATE_AGE'] | Should -Be 'true'
        $scan[0].Environment['GRYPE_DB_MAX_ALLOWED_BUILT_AGE'] | Should -Be '120h'
        $scan[0].Environment['GRYPE_DB_CACHE_DIR'] | Should -Be $script:Database
    }
    It 'deletes the copy of the image afterwards, also when the scan fails' {
        $null = Get-TestFinding
        $file = @($script:Calls | Where-Object { $_.FilePath -eq 'docker' })[0].ArgumentList[2]
        Test-Path -LiteralPath $file | Should -BeFalse
        $script:Scan = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = '[0001] ERROR failed to catalog: boom'; TimedOut = $false }
        $null = Get-TestFinding
        $file = @($script:Calls | Where-Object { $_.FilePath -eq 'docker' })[-1].ArgumentList[2]
        Test-Path -LiteralPath $file | Should -BeFalse
    }
    It 'uses the ImageScanDatabaseMaxAgeDays setting as the limit' {
        [IO.File]::WriteAllText($script:SettingsFile, '{ "ImageScanDatabaseMaxAgeDays": 2 }', (New-Object Text.UTF8Encoding $false))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $null = Get-TestFinding
        @($script:Calls | Where-Object { $_.FilePath -eq $script:Program -and $_.ArgumentList[0] -ne 'db' })[0].Environment['GRYPE_DB_MAX_ALLOWED_BUILT_AGE'] | Should -Be '48h'
    }
    It 'a database Grype calls too old is NOT CHECKED, with how to fetch a new one' {
        $script:Scan = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = '[0000] ERROR failed to load vulnerability db: the vulnerability database was built 9 days ago (max allowed age is 5 days)'; TimedOut = $false }
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'image-scan-database-stale'
        $findings[0].Title | Should -Match 'NOT scanned .* more than 5 days old'
        $findings[0].Advice | Should -Match 'Install-Grype\.ps1.* -UpdateDatabase'
    }
    It 'says "1 day" for a limit of one day' {
        [IO.File]::WriteAllText($script:SettingsFile, '{ "ImageScanDatabaseMaxAgeDays": 1 }', (New-Object Text.UTF8Encoding $false))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $script:Scan = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = '[0000] ERROR failed to load vulnerability db: the vulnerability database was built 25 hours ago (max allowed age is 1 day)'; TimedOut = $false }
        @(Get-TestFinding)[0].Title | Should -Match 'more than 1 day old$'
    }
    It 'no database is NOT CHECKED' {
        Initialize-TestGrype -NoDatabase
        $script:Scan = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = '[0000] ERROR failed to load vulnerability db: database does not exist'; TimedOut = $false }
        $findings = @(Get-TestFinding)
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'image-scan-database-missing'
    }
    It 'a scan that fails is NOT CHECKED and says why' {
        $script:Scan = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = "[0000]  WARN something`n[0001] ERROR failed to catalog: unable to read the image"; TimedOut = $false }
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'image-scan-failed'
        $findings[0].Detail | Should -Match 'exit code 1.*unable to read the image'
    }
    It 'a scan that does not finish is NOT CHECKED' {
        $script:Scan = [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = ''; TimedOut = $true }
        $findings = @(Get-TestFinding)
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Detail | Should -Match 'did not finish'
    }
    It 'an answer that is not Grype''s JSON is NOT CHECKED, never a clean result' {
        foreach ($text in '', 'not json', '{ "nothing": true }') {
            $script:Scan = [pscustomobject]@{ ExitCode = 0; StdOut = $text; StdErr = ''; TimedOut = $false }
            $findings = @(Get-TestFinding)
            $findings.Count | Should -Be 1
            $findings[0].Severity | Should -Be 'Gap' -Because "answer '$text'"
        }
    }
    It 'an image Docker cannot hand over is NOT CHECKED, and Grype is not started' {
        $script:SaveCode = 1
        $findings = @(Get-TestFinding)
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Title | Should -Match 'Docker could not hand the image over'
        @($script:Calls | Where-Object { $_.FilePath -eq $script:Program -and $_.ArgumentList[0] -ne 'db' }).Count | Should -Be 0
    }
}

Describe 'Grype when the add-on is not set up, or has gone missing' {
    BeforeEach { Initialize-TestNative }

    It 'not set up: the scan is left out and named, and nothing is started' {
        Initialize-TestGrype -NoProgram -NoDatabase
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Addon | Should -Be 'image-scan'
        $script:Calls.Count | Should -Be 0
        $resolved = @(InModuleScope HaltLaunch -Parameters @{ F = $findings } { Resolve-HLAddonFinding -Findings $F })
        $resolved[0].Severity | Should -Be 'Info'
        $resolved[0].LeftOut | Should -BeTrue
        $resolved[0].Title | Should -Match '^Not part of this check \(Container image scan is not set up\)'
        (InModuleScope HaltLaunch -Parameters @{ F = $resolved } { Get-HLCoverage -Command 'run-isolated' -Findings $F }).Addons.Id | Should -Be @('image-scan')
    }
    It 'Grype gone after it was set up (its database is still there): NOT CHECKED, not left out' {
        Initialize-TestGrype -NoProgram
        $findings = @(Get-TestFinding)
        $resolved = @(InModuleScope HaltLaunch -Parameters @{ F = $findings } { Resolve-HLAddonFinding -Findings $F })
        $resolved[0].Severity | Should -Be 'Gap'
        $resolved[0].Title | Should -Match 'NOT scanned .* Grype is not installed'
        $resolved[0].Detail | Should -Match 'gone missing'
        $resolved[0].Detail | Should -Match 'never asks an antivirus to leave a folder alone'
    }
    It 'before a run, run-isolated says what it will leave out' {
        Initialize-TestGrype -NoProgram -NoDatabase
        $coverage = InModuleScope HaltLaunch { Get-HLCoverage -Command 'run-isolated' }
        @($coverage.Addons | Where-Object { $_.Id -eq 'image-scan' }).Count | Should -Be 1
        $coverage.Notice | Should -Match 'known vulnerabilities in the container image'
    }
    It 'inside a test run that brings no stand-ins, the scan is left out entirely' {
        Initialize-TestGrype
        Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $true }
        $before = $env:HALTLAUNCH_TEST_TOOLS
        $addons = $env:HALTLAUNCH_TEST_ADDONS
        try {
            $env:HALTLAUNCH_TEST_ADDONS = 'all-complete'
            Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue
            @(Get-TestFinding).Count | Should -Be 0
            $script:Calls.Count | Should -Be 0
            $env:HALTLAUNCH_TEST_TOOLS = 'stand-in'
            @(Get-TestFinding).Count | Should -Be 1
        }
        finally {
            if ($null -eq $addons) { Remove-Item Env:\HALTLAUNCH_TEST_ADDONS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_ADDONS = $addons }
            if ($null -eq $before) { Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_TOOLS = $before }
            Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
        }
    }
}

Describe 'Grype''s database' {
    BeforeEach { Initialize-TestGrype; Initialize-TestNative }

    It 'is fetched by Grype''s own updater, at most once a day' {
        InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } {
            $first = Invoke-HLGrypeDatabaseUpdate -Now $Now
            $first.Ran | Should -BeTrue
            $first.Ok | Should -BeTrue
            $again = Invoke-HLGrypeDatabaseUpdate -Now $Now.AddHours(23)
            $again.Ran | Should -BeFalse
            $again.Ok | Should -BeTrue
            (Invoke-HLGrypeDatabaseUpdate -Now $Now.AddHours(25)).Ran | Should -BeTrue
        }
        $updates = @($script:Calls | Where-Object { $_.ArgumentList[0] -eq 'db' })
        $updates.Count | Should -Be 2
        $updates[0].FilePath | Should -Be $script:Program
        $updates[0].ArgumentList | Should -Be @('db', 'update')
        $updates[0].Environment['GRYPE_CHECK_FOR_APP_UPDATE'] | Should -Be 'false'
    }
    It 'is fetched again at once when there is none, whatever the last time was' {
        InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { $null = Invoke-HLGrypeDatabaseUpdate -Now $Now }
        Remove-Item -LiteralPath (Join-Path $script:Database '6') -Recurse -Force
        (InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLGrypeDatabaseUpdate -Now $Now.AddHours(1) }).Ran | Should -BeTrue
    }
    It 'a failed fetch is tried again next time, and the scan still runs with the database it has' {
        $script:UpdateCode = 1
        $result = InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } { Invoke-HLGrypeDatabaseUpdate -Now $Now }
        $result.Ok | Should -BeFalse
        $result.Reason | Should -Match 'could not fetch its database .*no connection'
        $findings = @(Get-TestFinding)
        $findings[0].Severity | Should -Be 'Info'
        $findings[0].Detail | Should -Match 'could not fetch its database'
        @($script:Calls | Where-Object { $_.ArgumentList[0] -eq 'db' }).Count | Should -Be 2
    }
    It 'nothing is fetched when Grype is not installed' {
        Initialize-TestGrype -NoProgram
        (InModuleScope HaltLaunch { Invoke-HLGrypeDatabaseUpdate }).Ran | Should -BeFalse
        $script:Calls.Count | Should -Be 0
    }
}

Describe 'The Container image scan add-on in the list of add-ons' {
    It 'is in the catalog, pinned, removable, and needs no administrator' {
        $addon = InModuleScope HaltLaunch { Get-HLAddon -Id 'image-scan' }
        $addon.name | Should -Be 'Container image scan'
        $addon.partOfBasic | Should -BeFalse
        $addon.admin | Should -BeFalse
        $addon.installs.what | Should -Be 'Grype'
        $addon.installs.version | Should -Match '^\d+\.\d+\.\d+$'
        $addon.setup[0].command | Should -Match 'Install-Grype\.ps1$'
        $addon.remove[0].command | Should -Match 'Install-Grype\.ps1 -Remove$'
        $addon.givesUp | Should -Match '4\.3 GB'
        Test-Path -LiteralPath (Join-Path $script:Root $addon.page.Replace('\', [IO.Path]::DirectorySeparatorChar)) | Should -BeTrue
    }
    It 'is Ready with the program and a database, NeedsAttention with half, NotSetUp with nothing' {
        Initialize-TestGrype
        (InModuleScope HaltLaunch { Get-HLAddonState -Id 'image-scan' }).State | Should -Be 'Ready'
        Initialize-TestGrype -NoDatabase
        $state = InModuleScope HaltLaunch { Get-HLAddonState -Id 'image-scan' }
        $state.State | Should -Be 'NeedsAttention'
        $state.Missing | Should -Be @('Grype has no vulnerability database yet.')
        Initialize-TestGrype -NoProgram -NoDatabase
        $state = InModuleScope HaltLaunch { Get-HLAddonState -Id 'image-scan' }
        $state.State | Should -Be 'NotSetUp'
        $state.InForce | Should -BeFalse
    }
}

Describe 'run-isolated with the image scan' {
    BeforeEach {
        Initialize-TestNative
        $script:Folder = Join-Path $TestDrive "repo-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $script:Folder
        Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $true } }
        Mock -ModuleName HaltLaunch Get-HLIsolationImage { [pscustomobject]@{ Image = 'python:3.14-slim@sha256:' + ('cd' * 32); Why = 'test'; Note = $null } }
        Mock -ModuleName HaltLaunch Resolve-HLImagePolicy { [pscustomobject]@{ Allowed = $true; Text = 'A Docker Official Image.'; Finding = $null } }
        Mock -ModuleName HaltLaunch Get-HLDockerImageId { 'sha256:' + ('ab' * 32) }
        $script:Stand = InModuleScope HaltLaunch {
            @{
                Info  = New-HLFinding -Severity Info -Source 'Image scan' -Id 'image-scan-summary' -Title 'Image scan: stand-in'
                Red   = New-HLFinding -Severity Red -Source 'Image scan' -Id 'image-scan-known-exploited' -Title 'stand-in red'
                Fixable = New-HLFinding -Severity Info -Source 'Image scan' -Id 'image-scan-fixable' -Title 'stand-in fixable'
            }
        }
    }
    It 'scans the image that is about to run, before anything runs in it' {
        Mock -ModuleName HaltLaunch Get-HLGrypeFinding { $script:Stand.Info }
        $findings = @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:Folder } { Invoke-HLDockerIsolatedRun -Folder $Folder -Command 'true' })
        Should -Invoke -ModuleName HaltLaunch Get-HLGrypeFinding -Times 1 -Exactly -ParameterFilter { $ImageId -eq ('sha256:' + ('ab' * 32)) -and $Image -like 'python:3.14-slim@sha256:*' }
        $findings[0].Title | Should -Be 'Image scan: stand-in'
        @($findings | Where-Object { $_.Title -like 'Ran in a throwaway container*' }).Count | Should -Be 1
    }
    It 'a red image scan asks first, and a No runs nothing' {
        Mock -ModuleName HaltLaunch Get-HLGrypeFinding { $script:Stand.Red }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $findings = @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:Folder } { Invoke-HLDockerIsolatedRun -Folder $Folder -Command 'true' })
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -ParameterFilter { $Question -like '*known to be used in attacks*' }
        @($findings.Severity) | Should -Be @('Red', 'Amber')
        $findings[1].Title | Should -Match '^Nothing was run'
        @($script:Calls | Where-Object { $_.FilePath -eq 'docker' }).Count | Should -Be 0
    }
    It 'a red image scan and a Yes runs, and the red finding stays' {
        Mock -ModuleName HaltLaunch Get-HLGrypeFinding { $script:Stand.Red }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $findings = @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:Folder } { Invoke-HLDockerIsolatedRun -Folder $Folder -Command 'true' })
        $findings[0].Severity | Should -Be 'Red'
        @($findings | Where-Object { $_.Title -like 'Ran in a throwaway container*' }).Count | Should -Be 1
    }
    It 'fixable weaknesses in the image do not ask' {
        Mock -ModuleName HaltLaunch Get-HLGrypeFinding { $script:Stand.Fixable }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $findings = @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:Folder } { Invoke-HLDockerIsolatedRun -Folder $Folder -Command 'true' })
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly
        @($findings | Where-Object { $_.Title -like 'Ran in a throwaway container*' }).Count | Should -Be 1
    }
}

Describe 'Install-Grype.ps1 as a file' {
    BeforeAll {
        $script:Path = Join-Path (Join-Path $script:Root 'setup') 'Install-Grype.ps1'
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
    It 'has -UpdateDatabase and -Remove, and supports -WhatIf' {
        @($script:Ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Be @('UpdateDatabase', 'Remove')
        $script:Ast.ParamBlock.Attributes.Extent.Text -join ' ' | Should -Match 'SupportsShouldProcess = \$true'
    }
    It 'downloads nothing itself: the module''s one download place and Grype''s own updater do' {
        $script:Text | Should -Not -Match '(?i)Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|WebClient|HttpClient|Start-BitsTransfer|DownloadFile'
        $script:Text | Should -Match 'Install-HLReleaseTool -Name Grype'
        $script:Text | Should -Match 'Invoke-HLGrypeDatabaseUpdate'
    }
    It 'the step that fetches the database gives back only whether it worked, so nothing it says is lost' {
        $function = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Update-GrypeDatabase' }, $false)
        @($function).Count | Should -Be 1
        $function[0].Extent.Text | Should -Not -Match 'Write-Output'
    }
    It 'never touches an antivirus setting' {
        $script:Text | Should -Not -Match '(?i)Add-MpPreference|Set-MpPreference|ExclusionPath|ExclusionProcess'
    }
    It 'says what it downloads, from where and how big, before it asks' {
        $script:Text | Should -Match 'SHA-256'
        $script:Text | Should -Match '245 MB'
        $script:Text | Should -Match '4\.3 GB'
    }
}
