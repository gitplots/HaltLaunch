# check-installer asks the antivirus on this PC about a file, through Windows' own scan
# interface. Nothing here calls the real interface or depends on this PC's antivirus: the two
# calls into Windows (Invoke-HLAmsiScanBuffer and Get-HLAmsiProviderCount) are mocked.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'no-settings.json' }
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Some Antivirus'; Enabled = $true } }
    Mock -ModuleName HaltLaunch Get-HLAmsiProviderCount { 1 }
    InModuleScope HaltLaunch { $script:SettingsCache = $null; $script:AntivirusCache = $null }
    $script:File = Join-Path $TestDrive 'setup.exe'
    [IO.File]::WriteAllBytes($script:File, [byte[]](1..200))

    # The stand-in antivirus: flags the test text always, and a file only when told to.
    function Initialize-TestScanner([string]$Mode = 'Clean') {
        $script:Mode = $Mode
        InModuleScope HaltLaunch { $script:AmsiAnswering = $null }
        Mock -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer {
            $isTestText = ($Name -eq 'haltlaunch-self-test')
            switch ($script:Mode) {
                'Deaf' { [pscustomobject]@{ Hr = 0; Result = 0 } }
                'Broken' { [pscustomobject]@{ Hr = -2147024891; Result = 0 } }
                'Throws' { throw 'the scan interface is missing' }
                'Flags' { [pscustomobject]@{ Hr = 0; Result = 32768 } }
                'Policy' { [pscustomobject]@{ Hr = 0; Result = $(if ($isTestText) { 32768 } else { 16384 }) } }
                default { [pscustomobject]@{ Hr = 0; Result = $(if ($isTestText) { 32768 } else { 1 }) } }
            }
        }
    }
    function Get-Scan([string]$Path = $script:File, [long]$MaxBytes = 268435456) {
        InModuleScope HaltLaunch -Parameters @{ P = $Path; M = $MaxBytes } { param($P, $M) Invoke-HLAntivirusFileScan -Path $P -MaxBytes $M }
    }
    function Get-Finding([string]$Path = $script:File) {
        InModuleScope HaltLaunch -Parameters @{ P = $Path } { param($P) Get-HLAntivirusFileFinding -Path $P }
    }
}

Describe 'Invoke-HLAntivirusFileScan' {
    It 'says NotFlagged when the antivirus passes the file' {
        Initialize-TestScanner 'Clean'
        (Get-Scan).Status | Should -Be 'NotFlagged'
    }
    It 'says Flagged when the antivirus calls the file malicious' {
        Initialize-TestScanner 'Flags'
        (Get-Scan).Status | Should -Be 'Flagged'
    }
    It 'hands over the bytes of the file' {
        Initialize-TestScanner 'Clean'
        $null = Get-Scan
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 1 -Exactly -ParameterFilter { $Name -eq 'setup.exe' -and $Bytes.Length -eq 200 -and $Bytes[0] -eq 1 }
    }
    It 'claims nothing when the antivirus does not flag the standard test text' {
        Initialize-TestScanner 'Deaf'
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Be 'no antivirus on this PC answered a test question'
    }
    It 'asks the test question once per session, not per file' {
        Initialize-TestScanner 'Clean'
        $null = Get-Scan; $null = Get-Scan
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 1 -Exactly -ParameterFilter { $Name -eq 'haltlaunch-self-test' }
    }
    It 'claims nothing when no antivirus is registered with the scan interface' {
        Initialize-TestScanner 'Clean'
        Mock -ModuleName HaltLaunch Get-HLAmsiProviderCount { 0 }
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Be 'no antivirus on this PC is registered with Windows'' scan interface'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 0 -Exactly
    }
    It 'claims nothing when the interface fails (<Mode>)' -ForEach @(@{ Mode = 'Broken' }, @{ Mode = 'Throws' }) {
        Initialize-TestScanner $Mode
        (Get-Scan).Status | Should -Be 'NotScanned'
    }
    It 'claims nothing when a policy on this PC blocked the question' {
        Initialize-TestScanner 'Policy'
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Be 'a policy on this PC blocked the question'
    }
    It 'does not read a file over the size limit' {
        Initialize-TestScanner 'Clean'
        $r = Get-Scan -MaxBytes 100
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Be 'the file is bigger than 0 MB'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 0 -Exactly -ParameterFilter { $Name -eq 'setup.exe' }
    }
    It 'says NotScanned for a file that is not there, or is empty' {
        Initialize-TestScanner 'Clean'
        (Get-Scan -Path (Join-Path $TestDrive 'nope.exe')).Status | Should -Be 'NotScanned'
        $empty = Join-Path $TestDrive 'empty.exe'
        [IO.File]::WriteAllBytes($empty, [byte[]]@())
        (Get-Scan -Path $empty).Status | Should -Be 'NotScanned'
    }
}

Describe 'Get-HLAntivirusFileFinding' {
    It 'is Red and known malware when the antivirus flags the file' {
        Initialize-TestScanner 'Flags'
        $f = Get-Finding
        $f.Severity | Should -Be 'Red'
        $f.Id | Should -Be 'antivirus-flagged'
        $f.Title | Should -Be 'Some Antivirus calls this file malicious'
        $f.Advice | Should -Be 'Do not run it. Delete the file, or let your antivirus remove it.'
        $f.KnownMalware | Should -BeTrue
    }
    It 'is information only, and says what that does not prove, when the antivirus passes the file' {
        Initialize-TestScanner 'Clean'
        $f = Get-Finding
        $f.Severity | Should -Be 'Info'
        $f.Id | Should -Be 'antivirus-not-flagged'
        $f.Title | Should -Be 'Some Antivirus scan: the antivirus on this PC did not flag this file'
        $f.Detail | Should -Be 'HaltLaunch handed the file to the antivirus on this PC. Nothing left the PC and no account was needed. Not flagged is not proof of safe: brand-new malware is often not known yet.'
        @($f.PSObject.Properties.Name) | Should -Not -Contain 'KnownMalware'
    }
    It 'falls back to the by-hand advice, with the reason, when the antivirus could not be asked' {
        Initialize-TestScanner 'Deaf'
        $f = Get-Finding
        $f.Severity | Should -Be 'Info'
        $f.Title | Should -Be 'Some Antivirus scan: do this by hand before you run the file'
        $f.Detail | Should -Match '^HaltLaunch could not ask the antivirus on this PC about this file \(no antivirus on this PC answered a test question\)\.'
        $f.Detail | Should -Match 'Microsoft Defender'
        $f.Advice | Should -Match 'Scan the file'
    }
    It 'never throws: a scan that breaks is the by-hand advice' {
        Initialize-TestScanner 'Clean'
        Mock -ModuleName HaltLaunch Invoke-HLAntivirusFileScan { throw 'it broke' }
        (Get-Finding).Severity | Should -Be 'Info'
    }
}

Describe 'No file holds the standard antivirus test text in one piece' {
    # An antivirus blocks a file that does: it would remove parts of HaltLaunch itself.
    It 'in the module, the app, the setup scripts, the tools and the tests' {
        $root = Split-Path -Parent $PSScriptRoot
        $needle = 'STANDARD-ANTI' + 'VIRUS-TEST-FILE'
        $hits = foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools', 'tests', 'docs') {
            Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File | Where-Object { $_.Length -lt 5MB } |
                Where-Object { try { [IO.File]::ReadAllText($_.FullName).Contains($needle) } catch { $false } } | ForEach-Object { $_.Name }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}
