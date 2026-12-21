# The ClamAV add-on: HaltLaunch runs ClamAV's command-line scanner on a file or a folder when
# the user chose it (the AntivirusScan setting) and set it up. Nothing here runs ClamAV, goes
# online or touches the real data folder: the program, its folders and its output are mocked.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Now = [datetime]'2027-01-10T12:00:00'
    $script:Data = Join-Path $TestDrive 'data'
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $dataFolder = $script:Data
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'no-addons.json' }
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Some Antivirus'; Enabled = $true } }
    Mock -ModuleName HaltLaunch Get-HLClamAvSystemFolder { Join-Path $TestDrive 'no-system-clamav' }
    Mock -ModuleName HaltLaunch Get-HLClamAvPathProgram { }
    # The programs carry .exe on Windows only.
    $script:Exe = if ([IO.Path]::DirectorySeparatorChar -eq '\') { '.exe' } else { '' }
    $script:File = Join-Path $TestDrive 'setup.exe'
    [IO.File]::WriteAllBytes($script:File, [byte[]](1..50))

    function Write-TestSetting([string]$Json) {
        if ($Json) { [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false)) }
        elseif (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null; $script:AntivirusCache = $null }
    }
    # Puts a stand-in clamscan.exe and definition files where the add-on keeps them.
    function Initialize-TestClam([switch]$NoProgram, [switch]$NoDefinitions, [int]$DefinitionAgeDays = 1) {
        if (Test-Path -LiteralPath $script:Data) { Remove-Item -LiteralPath $script:Data -Recurse -Force }
        InModuleScope HaltLaunch { $script:ClamAvVersionCache = @{} }
        $bin = Join-Path $script:Data 'clamav\bin'
        $db = Join-Path $script:Data 'clamav\database'
        if (-not $NoProgram) {
            $null = New-Item -ItemType Directory -Path $bin -Force
            Set-Content -LiteralPath (Join-Path $bin "clamscan$script:Exe") -Value 'stand-in'
            Set-Content -LiteralPath (Join-Path $bin "freshclam$script:Exe") -Value 'stand-in'
        }
        if (-not $NoDefinitions) {
            $null = New-Item -ItemType Directory -Path $db -Force
            foreach ($name in 'main.cvd', 'daily.cvd') {
                $path = Join-Path $db $name
                Set-Content -LiteralPath $path -Value 'stand-in'
                (Get-Item -LiteralPath $path).LastWriteTime = $script:Now.AddDays(-$DefinitionAgeDays)
            }
        }
    }
    function Initialize-TestOutput([int]$ExitCode = 0, [string]$StdOut = '', [switch]$TimedOut) {
        $script:Answer = [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = ''; TimedOut = [bool]$TimedOut }
        Mock -ModuleName HaltLaunch Invoke-HLNative { $script:Answer }
    }
    function Get-Scan([string]$Path = $script:File, [switch]$Folder) {
        InModuleScope HaltLaunch -Parameters @{ P = $Path; F = [bool]$Folder } { param($P, $F) Invoke-HLClamAvScan -Path $P -Folder:$F }
    }
    function Get-ClamFinding([string]$Path = $script:File, [switch]$Folder) {
        , @(InModuleScope HaltLaunch -Parameters @{ P = $Path; F = [bool]$Folder; N = $script:Now } { param($P, $F, $N) Get-HLClamAvFinding -Path $P -Folder:$F -Now $N })
    }
}

Describe 'Where ClamAV is' {
    It 'is found in HaltLaunch''s own folder for it' {
        Initialize-TestClam
        InModuleScope HaltLaunch { Get-HLClamAvProgram -Name clamscan } | Should -Be (Join-Path (Join-Path (Join-Path $script:Data 'clamav') 'bin') "clamscan$script:Exe")
    }
    It 'is found where the user installed it themselves' {
        Initialize-TestClam -NoProgram
        $system = Join-Path $TestDrive 'system-clamav'
        $null = New-Item -ItemType Directory -Path $system -Force
        Set-Content -LiteralPath (Join-Path $system "clamscan$script:Exe") -Value 'stand-in'
        Mock -ModuleName HaltLaunch Get-HLClamAvSystemFolder { $system }.GetNewClosure()
        InModuleScope HaltLaunch { Get-HLClamAvProgram -Name clamscan } | Should -Be (Join-Path $system "clamscan$script:Exe")
    }
    It 'is nothing when it is not there' {
        Initialize-TestClam -NoProgram
        InModuleScope HaltLaunch { Get-HLClamAvProgram -Name clamscan } | Should -BeNullOrEmpty
    }
    It 'is found on PATH when it is in neither folder' {
        Initialize-TestClam -NoProgram
        Mock -ModuleName HaltLaunch Get-HLClamAvPathProgram { "C:\Tools\clam\$Name.exe" }
        InModuleScope HaltLaunch { Get-HLClamAvProgram -Name clamscan } | Should -Be 'C:\Tools\clam\clamscan.exe'
        InModuleScope HaltLaunch { Get-HLClamAvProgram -Name freshclam } | Should -Be 'C:\Tools\clam\freshclam.exe'
    }
    It 'reads the version from what clamscan prints' {
        Initialize-TestClam
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = "ClamAV 1.4.3/27850/Sat Dec 19 09:41:12 2026`r`n"; StdErr = ''; TimedOut = $false } }
        InModuleScope HaltLaunch { $script:ClamAvVersionCache = @{}; Get-HLClamAvVersion } | Should -Be ([version]'1.4.3')
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -ParameterFilter { ($ArgumentList -join ' ') -eq '--version' }
    }
    It 'gives no version, and does not throw, when clamscan prints something else or fails' {
        Initialize-TestClam
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = 'hello'; StdErr = ''; TimedOut = $false } }
        InModuleScope HaltLaunch { $script:ClamAvVersionCache = @{}; Get-HLClamAvVersion } | Should -BeNullOrEmpty
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no' }
        InModuleScope HaltLaunch { $script:ClamAvVersionCache = @{}; Get-HLClamAvVersion } | Should -BeNullOrEmpty
    }
    It 'knows whether the definitions are there, and how old they are' {
        Initialize-TestClam -DefinitionAgeDays 3
        $d = InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { param($N) Get-HLClamAvDefinition -Now $N }
        $d.Present | Should -BeTrue
        $d.AgeDays | Should -Be 3
        Initialize-TestClam -NoDefinitions
        (InModuleScope HaltLaunch { Get-HLClamAvDefinition }).Present | Should -BeFalse
    }
}

Describe 'Invoke-HLClamAvScan' {
    BeforeEach { Initialize-TestClam }

    It 'runs clamscan on the file with HaltLaunch''s own definitions, and nothing that changes a file' {
        Initialize-TestOutput -ExitCode 0 -StdOut "$($script:File): OK"
        (Get-Scan).Status | Should -Be 'NotFlagged'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq (Join-Path (Join-Path (Join-Path $script:Data 'clamav') 'bin') "clamscan$script:Exe") -and
            $ArgumentList -contains "--database=$(Join-Path $script:Data 'clamav\database')" -and
            $ArgumentList -contains '--no-summary' -and $ArgumentList[-1] -eq $script:File -and
            @($ArgumentList | Where-Object { $_ -match '^--(remove|move|copy)' }).Count -eq 0
        }
    }
    It 'says Flagged with the name ClamAV gave' {
        Initialize-TestOutput -ExitCode 1 -StdOut "$($script:File): Win.Test.Sample-1 FOUND"
        $r = Get-Scan
        $r.Status | Should -Be 'Flagged'
        @($r.Detections).Count | Should -Be 1
        $r.Detections[0].Name | Should -Be 'Win.Test.Sample-1'
        $r.Detections[0].File | Should -Be $script:File
    }
    It 'scans a folder with every file inside it and lists only what was flagged' {
        Initialize-TestOutput -ExitCode 1 -StdOut "C:\repo\a\bad.js: Js.Trojan.Thing-9 FOUND`r`nC:\repo\b\worse.exe: Win.Malware.Other-2 FOUND"
        $r = Get-Scan -Path $TestDrive -Folder
        @($r.Detections).Count | Should -Be 2
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -ParameterFilter { $ArgumentList -contains '--recursive' -and $ArgumentList -contains '--infected' }
    }
    It 'cleans a name that is not a plain signature name' {
        Initialize-TestOutput -ExitCode 1 -StdOut "$($script:File): Evil<script>`e[31m FOUND"
        (Get-Scan).Detections[0].Name | Should -Be 'a name ClamAV gave that is not plain text'
    }
    It 'says NotScanned when ClamAV reports an error (exit code 2)' {
        Initialize-TestOutput -ExitCode 2 -StdOut 'ERROR: something'
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Be 'ClamAV reported an error'
    }
    It 'says NotScanned when ClamAV says FOUND with exit code 0, or exit code 1 with nothing found' {
        Initialize-TestOutput -ExitCode 1 -StdOut ''
        (Get-Scan).Status | Should -Be 'NotScanned'
    }
    It 'says NotScanned when the scan runs out of time' {
        Initialize-TestOutput -TimedOut
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Be 'the scan took too long and was stopped'
    }
    It 'says NotScanned, and runs nothing, when the program or the definitions are missing' {
        Initialize-TestOutput
        Initialize-TestClam -NoProgram
        (Get-Scan).Reason | Should -Be 'ClamAV is not installed'
        Initialize-TestClam -NoDefinitions
        (Get-Scan).Reason | Should -Be 'ClamAV has no virus definitions yet'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly
    }
    It 'never throws when the program cannot be started' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'it broke' }
        (Get-Scan).Status | Should -Be 'NotScanned'
    }
}

Describe 'Get-HLClamAvFinding' {
    BeforeEach { Initialize-TestClam }

    It 'is Red when ClamAV flags the file, and can be overridden (one engine can be wrong)' {
        Initialize-TestOutput -ExitCode 1 -StdOut "$($script:File): Win.Test.Sample-1 FOUND"
        $f = Get-ClamFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Red'
        $f[0].Id | Should -Be 'clamav-detection'
        $f[0].Source | Should -Be 'ClamAV'
        $f[0].Title | Should -Be 'ClamAV calls this file malicious: Win.Test.Sample-1'
        $f[0].Advice | Should -Be 'Do not run it. Delete the file, or ask a second antivirus about it.'
        @($f[0].PSObject.Properties.Name) | Should -Not -Contain 'KnownMalware'
    }
    It 'is information only when ClamAV does not flag the file' {
        Initialize-TestOutput -ExitCode 0 -StdOut "$($script:File): OK"
        $f = Get-ClamFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Id | Should -Be 'clamav-not-flagged'
        $f[0].Title | Should -Be 'ClamAV scan: ClamAV did not flag this file'
        $f[0].Detail | Should -Be 'ClamAV scanned the file on this PC with definitions that are 1 day old. Nothing left the PC. Not flagged is not proof of safe: brand-new malware is often not known yet.'
    }
    It 'lists what was flagged in a folder, ten at most' {
        $lines = 1..12 | ForEach-Object { "C:\repo\f$_.js: Js.Bad.Thing-$_ FOUND" }
        Initialize-TestOutput -ExitCode 1 -StdOut ($lines -join "`r`n")
        $f = Get-ClamFinding -Path $TestDrive -Folder
        $f[0].Severity | Should -Be 'Red'
        $f[0].Title | Should -Be 'ClamAV calls 12 files in this folder malicious'
        $f[0].Detail | Should -Match 'f1\.js \(Js\.Bad\.Thing-1\)'
        $f[0].Detail | Should -Match 'and 2 more'
    }
    It 'is NOT CHECKED when the scan failed' {
        Initialize-TestOutput -ExitCode 2
        $f = Get-ClamFinding
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Be 'The ClamAV scan failed, so the file was NOT scanned'
        $f[0].Detail | Should -Match 'ClamAV reported an error'
    }
    It 'is NOT CHECKED as well when the definitions are more than 7 days old' {
        Initialize-TestClam -DefinitionAgeDays 9
        Initialize-TestOutput -ExitCode 0
        $f = Get-ClamFinding
        $f.Count | Should -Be 2
        $old = $f | Where-Object Id -eq 'clamav-definitions-old'
        $old.Severity | Should -Be 'Gap'
        $old.Title | Should -Be 'ClamAV''s virus definitions are 9 days old'
        $old.Advice | Should -Match 'Install-ClamAv\.ps1''? -UpdateDefinitions'
    }
    It 'definitions of 7 days are not old yet' {
        Initialize-TestClam -DefinitionAgeDays 7
        Initialize-TestOutput -ExitCode 0
        (Get-ClamFinding).Count | Should -Be 1
    }
    It 'is NOT CHECKED when ClamAV is there but has no definitions' {
        Initialize-TestClam -NoDefinitions
        Initialize-TestOutput
        $f = Get-ClamFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Id | Should -Be 'clamav-database-missing'
        $f[0].Title | Should -Be 'The ClamAV scan was not done: ClamAV has no virus definitions yet'
        $f[0].Advice | Should -Match 'Install-ClamAv\.ps1''? -UpdateDefinitions'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly
    }
    It 'is left out, naming the add-on and where to get ClamAV, when ClamAV is not installed' {
        Initialize-TestClam -NoProgram
        Initialize-TestOutput
        $f = Get-ClamFinding
        $f.Count | Should -Be 1
        $f[0].Id | Should -Be 'clamav-not-set-up'
        $f[0].Addon | Should -Be 'clamav'
        $f[0].Title | Should -Be 'The ClamAV scan was not done: ClamAV is not installed'
        $f[0].Detail | Should -Match 'https://www\.clamav\.net/downloads'
        $f[0].Advice | Should -Be (InModuleScope HaltLaunch { Get-HLAddonAdvice -Id 'clamav' })
    }
    It 'adds a caution when the ClamAV version is older than the supported releases' {
        Initialize-TestOutput -ExitCode 0
        Mock -ModuleName HaltLaunch Get-HLClamAvVersion { [version]'1.0.9' }
        $f = Get-ClamFinding
        $old = $f | Where-Object Id -eq 'clamav-version-old'
        $old.Severity | Should -Be 'Amber'
        $old.Title | Should -Be 'This ClamAV (1.0.9) is older than the releases ClamAV still supports'
        $old.Detail | Should -Match 'signature updates may be blocked'
        $old.Advice | Should -Match 'Update ClamAV'
        $old.Advice | Should -Match 'https://www\.clamav\.net/downloads'
        ($f | Where-Object Id -eq 'clamav-not-flagged').Severity | Should -Be 'Info'
    }
    It 'adds no version caution for a supported release (<V>) or when the version is not known' -ForEach @(@{ V = '1.4.0' }, @{ V = '1.5.5' }, @{ V = '2.0' }, @{ V = '' }) {
        Initialize-TestOutput -ExitCode 0
        $v = $V
        Mock -ModuleName HaltLaunch Get-HLClamAvVersion { if ($v) { [version]$v } }.GetNewClosure()
        @(Get-ClamFinding | Where-Object Id -eq 'clamav-version-old').Count | Should -Be 0
    }
    It 'takes the oldest supported release from the pinned list' {
        $pin = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Data\prerequisites.json') | ConvertFrom-Json).clamAv
        $pin.oldestSupported | Should -Be '1.4'
    }
}

Describe 'The AntivirusScan setting chooses who is asked' {
    BeforeEach {
        Initialize-TestClam
        Initialize-TestOutput -ExitCode 0
        Mock -ModuleName HaltLaunch Invoke-HLAntivirusFileScan { [pscustomobject]@{ Status = 'NotFlagged'; Reason = '' } }
    }

    It 'lists ClamAV first, and the installed antivirus is the default' {
        InModuleScope HaltLaunch {
            $d = Get-HLSettingDefinition -Name AntivirusScan
            $d.Type | Should -Be 'choice'
            $d.Choices | Should -Be @('ClamAV', 'Installed', 'None')
            $d.Default | Should -Be 'Installed'
            $d.Weaker | Should -Be 'None'
            $d.Group | Should -Be 'This PC'
        }
    }
    It 'Installed (the default): asks the antivirus on the PC, not ClamAV' {
        Write-TestSetting ''
        $f = InModuleScope HaltLaunch -Parameters @{ P = $script:File } { param($P) Get-HLAntivirusFileFinding -Path $P }
        $f.Id | Should -Be 'antivirus-not-flagged'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly
    }
    It 'ClamAV: runs ClamAV, not the installed antivirus' {
        Write-TestSetting '{ "AntivirusScan": "ClamAV" }'
        $f = @(InModuleScope HaltLaunch -Parameters @{ P = $script:File } { param($P) Get-HLAntivirusFileFinding -Path $P })
        $f[0].Id | Should -Be 'clamav-not-flagged'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAntivirusFileScan -Times 0 -Exactly
    }
    It 'ClamAV: scans the whole folder for scan-repo' {
        Write-TestSetting '{ "AntivirusScan": "ClamAV" }'
        $f = @(InModuleScope HaltLaunch -Parameters @{ P = [string]$TestDrive } { param($P) Get-HLAntivirusScanFinding -Path $P })
        $f[0].Source | Should -Be 'ClamAV'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '--recursive' }
    }
    It 'None: asks nobody and says so' {
        Write-TestSetting '{ "AntivirusScan": "None" }'
        $f = InModuleScope HaltLaunch -Parameters @{ P = $script:File } { param($P) Get-HLAntivirusFileFinding -Path $P }
        $f.Severity | Should -Be 'Info'
        $f.Id | Should -Be 'antivirus-scan-off'
        $f.Title | Should -Be 'Antivirus scan: switched off (the AntivirusScan setting)'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAntivirusFileScan -Times 0 -Exactly
    }
}

Describe 'ClamAV rules in the code' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Code = @(foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') {
                Get-ChildItem -LiteralPath (Join-Path $script:Root $folder) -Recurse -File -Include *.ps1, *.psm1, *.cmd
            })
    }
    It 'no code path downloads database files directly: only freshclam talks to ClamAV''s server' {
        $download = '(?i)Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|WebClient|HttpClient|HttpWebRequest|Start-BitsTransfer|bitsadmin|DownloadFile|DownloadString'
        foreach ($file in $script:Code) {
            $text = [IO.File]::ReadAllText($file.FullName)
            if ($file.Name -in 'ClamAv.ps1', 'Install-ClamAv.ps1') { $text | Should -Not -Match $download -Because $file.Name }
            # Anywhere else, a line that fetches something must not name a definition file or ClamAV's server.
            foreach ($line in ($text -split "`r?`n")) {
                if ($line -match $download) { $line | Should -Not -Match '(?i)\.cvd|\.cld|database\.clamav\.net|clamav' -Because $file.Name }
            }
        }
    }
    It 'ClamAV''s server is named only where freshclam is given its settings' {
        $named = @($script:Code | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'database\.clamav\.net' } | ForEach-Object { $_.Name })
        $named | Should -Be @('Install-ClamAv.ps1')
    }
    It 'the scanner is started as a separate process and never elevated' {
        $text = [IO.File]::ReadAllText((Join-Path $script:Root 'HaltLaunch\Private\ClamAv.ps1'))
        $text | Should -Match 'Invoke-HLNative -FilePath \$program'
        $text | Should -Not -Match '(?i)-Verb\s+RunAs|freshclam\.exe''?\s+-|Start-Process'
    }
    It 'nothing of ClamAV is in the project: no program, no definition file, no logo' {
        $hits = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File | Where-Object { $_.FullName -notmatch '\\\.git\\|\\dist\\' } |
                Where-Object { $_.Name -match '(?i)^(clamscan|freshclam|clamd|libclam.*)\.(exe|dll)$|\.(cvd|cld|cdiff)$|clam.*\.(png|jpg|jpeg|gif|svg|ico)$' } | ForEach-Object { $_.Name })
        $hits | Should -BeNullOrEmpty
    }
}
