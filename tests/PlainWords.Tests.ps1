# Task 10 of the easy-setup plan: results in plain words. Titles and advice say what was not done and
# where to set it up, in one wording (Get-HLAddonAdvice). Verdict words, ids and severities do not change.
# Nothing here reads the real data folder, starts a program or installs anything.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot
    Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'no-settings.json' }
    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'no-addons.json' }
    InModuleScope HaltLaunch { $script:SettingsCache = $null }
    # Every file (never a folder) under a root that holds finding text, with the lines that send anyone to README.md.
    function Get-ReadmeReference([string]$Root) {
        $files = @(Get-ChildItem -LiteralPath $Root -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.json' })
        $hits = foreach ($file in $files) {
            $n = 0
            foreach ($line in Get-Content -LiteralPath $file.FullName) {
                $n++
                if ($line -match 'README\.md') { "$($file.Name):$n" }
            }
        }
        [pscustomobject]@{ Scanned = $files.Count; Hits = @($hits) }
    }
}

Describe 'Advice that points at a script says it the one way' {
    It 'Safe Chain not installed: a Red with the add-on advice and the new title, ids and severity as before' {
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
        $f = @(Test-HLSafeChain)
        $f[0].Severity | Should -Be 'Red'
        $f[0].Title | Should -Be 'Package protection is not working: Aikido Safe Chain is not installed'
        $f[0].Advice | Should -Be (InModuleScope HaltLaunch { Get-HLAddonAdvice -Id 'package-protection' })
    }

    It 'the VirusTotal skip and the empty-file skip keep their ids and severities, with the new words' {
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        $none = InModuleScope HaltLaunch { Get-HLVirusTotalFinding -Sha256 ('a' * 64) }
        $none.Id | Should -Be 'virustotal-not-checked'
        $none.Severity | Should -Be 'Amber'
        $none.Title | Should -Be 'The known-malware lookup was not done: no VirusTotal key is stored'
        $none.Advice | Should -Be (InModuleScope HaltLaunch { Get-HLAddonAdvice -Id 'online-lookups' })
        $empty = InModuleScope HaltLaunch { Get-HLVirusTotalFinding -Sha256 (Get-HLEmptyFileHash) }
        $empty.Id | Should -Be 'virustotal-empty-file'
        $empty.Severity | Should -Be 'Info'
        $empty.Title | Should -Be 'The known-malware lookup was skipped: the file is empty'
        $empty.Detail | Should -Be 'Every empty file has the same fingerprint (SHA-256), so a lookup would say nothing.'
    }

    It 'no finding text in HaltLaunch\ sends anyone to README.md' {
        $found = Get-ReadmeReference -Root (Join-Path $script:Root 'HaltLaunch')
        # The scan must really have read files (an empty scan would pass for the wrong reason).
        $found.Scanned | Should -BeGreaterThan 20
        $found.Hits | Should -BeNullOrEmpty
    }

    It 'the README.md scan catches a planted reference in a copy, reads only files and counts them' {
        $copy = Join-Path $TestDrive 'scan-copy'
        $null = New-Item -ItemType Directory -Path (Join-Path $copy 'Private\folder.json') -Force
        Set-Content -LiteralPath (Join-Path $copy 'Private\ok.ps1') -Value '-Advice ''fine'''
        Set-Content -LiteralPath (Join-Path $copy 'Private\inner.psm1') -Value '# nothing here'
        Set-Content -LiteralPath (Join-Path $copy 'Private\folder.json\data.json') -Value '{}'
        $clean = Get-ReadmeReference -Root $copy
        $clean.Scanned | Should -Be 3
        $clean.Hits | Should -BeNullOrEmpty
        Set-Content -LiteralPath (Join-Path $copy 'Private\bad.ps1') -Value "-Advice 'See README.md for the steps'"
        $bad = Get-ReadmeReference -Root $copy
        $bad.Scanned | Should -Be 4
        $bad.Hits | Should -Be @('bad.ps1:1')
    }

    It 'the Claude Code hook advice names the reference page' {
        Mock -ModuleName HaltLaunch Test-HLClaudeCodePresent { $true }
        Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { Join-Path $TestDrive 'none\settings.json' }
        $f = InModuleScope HaltLaunch { Get-HLClaudeHookFinding }
        $f.Advice | Should -Match 'docs\\reference\\claude-code-hook\.md'
    }

    It 'no advice or error text in HaltLaunch\ names a setup script that the add-on advice replaces' {
        $hits = foreach ($file in Get-ChildItem -LiteralPath (Join-Path $script:Root 'HaltLaunch\Private'), (Join-Path $script:Root 'HaltLaunch\Public') -Filter *.ps1) {
            $n = 0
            foreach ($line in Get-Content -LiteralPath $file.FullName) {
                $n++
                if ($line -match '(-Advice|throw)\s.*(Install-Prerequisites|Enable-Isolation|Set-HaltLaunchSecrets)') { "$($file.Name):$n" }
            }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}

Describe 'Decision 5: no Claude Code on this PC' {
    BeforeAll { $script:Profile = Join-Path $TestDrive 'profile' }
    BeforeEach {
        $null = New-Item -ItemType Directory -Path $script:Profile -Force
        if (Test-Path -LiteralPath (Join-Path $script:Profile '.claude')) { Remove-Item -LiteralPath (Join-Path $script:Profile '.claude') -Recurse -Force }
        # The home folder is asked of the platform layer, so the stand-in works on every system.
        Mock -ModuleName HaltLaunch Get-HLHomeFolder { $script:Profile }
    }

    It 'is absent only when both the .claude folder and the claude command are missing' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        InModuleScope HaltLaunch { Test-HLClaudeCodePresent } | Should -BeFalse
    }

    It 'is present when only the folder exists' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Profile '.claude')
        InModuleScope HaltLaunch { Test-HLClaudeCodePresent } | Should -BeTrue
    }

    It 'is present when only the command exists' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
        InModuleScope HaltLaunch { Test-HLClaudeCodePresent } | Should -BeTrue
    }

    It 'the hook finding is Info with neither, and Amber with either' {
        Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { Join-Path $TestDrive 'none\settings.json' }
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        (InModuleScope HaltLaunch { Get-HLClaudeHookFinding }).Severity | Should -Be 'Info'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
        (InModuleScope HaltLaunch { Get-HLClaudeHookFinding }).Severity | Should -Be 'Amber'
    }
}
