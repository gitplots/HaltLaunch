BeforeAll {
    $script:ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    . (Join-Path $script:ProjectRoot 'tools\New-HaltLaunchIso.ps1')
}

Describe 'Get-HLIsoFileList' {
    BeforeAll { $script:List = @(Get-HLIsoFileList -SourceRoot $script:ProjectRoot) }

    It 'has the three trees, the documentation pages, the .cmd and the two text files' {
        $relative = @($script:List | ForEach-Object { $_.Relative })
        $relative | Should -Contain 'HaltLaunch\HaltLaunch.psd1'
        $relative | Should -Contain 'app\Start-HaltLaunchApp.ps1'
        $relative | Should -Contain 'app\Assets\haltlaunch.ico'
        $relative | Should -Contain 'setup\Install-HaltLaunchApp.ps1'
        $relative | Should -Contain 'README-VM.txt'
        $relative | Should -Not -Contain 'SHA256SUMS.txt'
        $relative | Should -Contain 'Start HaltLaunch.cmd'
        $relative | Should -Contain 'Open HaltLaunch.cmd'
        $relative | Should -Contain 'README.md'
        @($relative | Where-Object { $_ -notmatch '^(HaltLaunch|app|setup|docs\\addons|docs\\reference)\\' -and $_ -notin @('README-VM.txt', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'SECURITY.md', 'THREAT_MODEL.md', 'CONTRIBUTING.md', 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd', 'docs\glossary.md') }).Count | Should -Be 0
    }

    It 'has no git data, no dist, no tests, no reports and nothing twice' {
        $relative = @($script:List | ForEach-Object { $_.Relative })
        @($relative | Where-Object { $_ -match '(^|\\)(\.git|dist|tests|reports|\.superpowers|superpowers)(\\|$)' }).Count | Should -Be 0
        @($relative | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
        foreach ($item in $script:List) { Test-Path -LiteralPath $item.Source -PathType Leaf | Should -BeTrue }
    }
}

Describe 'New-HLIsoStaging' {
    BeforeAll {
        $script:Stage = Join-Path $TestDrive 'stage'
        New-HLIsoStaging -Files (Get-HLIsoFileList -SourceRoot $script:ProjectRoot) -Staging $script:Stage
    }

    It 'ships no accepted-findings list at all (it is the person''s own, in their data folder)' {
        Test-Path -LiteralPath (Join-Path $script:Stage 'HaltLaunch\Data\accepted-findings.json') | Should -BeFalse
        (Get-Content -LiteralPath (Join-Path $script:Stage 'SHA256SUMS.txt') -Raw) | Should -Not -Match 'Data\\accepted-findings\.json'
    }

    It 'writes SHA256SUMS.txt with a matching hash for every other file' {
        $lines = @(Get-Content -LiteralPath (Join-Path $script:Stage 'SHA256SUMS.txt') | Where-Object { $_ })
        $files = @(Get-ChildItem -LiteralPath $script:Stage -Recurse -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' })
        $lines.Count | Should -Be $files.Count
        foreach ($line in $lines) {
            $line | Should -Match '^[0-9a-f]{64}  \S'
            $hash, $relative = $line -split '  ', 2
            (Get-FileHash -LiteralPath (Join-Path $script:Stage $relative) -Algorithm SHA256).Hash.ToLowerInvariant() | Should -Be $hash
        }
    }

    It 'refuses a staging folder that already has something in it' {
        { New-HLIsoStaging -Files (Get-HLIsoFileList -SourceRoot $script:ProjectRoot) -Staging $script:Stage } | Should -Throw '*not empty*'
    }
}

Describe 'README-VM.txt' {
    It 'tells the VM steps with pinned versions and no piped installers' {
        $text = Get-Content -LiteralPath (Join-Path $script:ProjectRoot 'setup\vm\README-VM.txt') -Raw
        $text | Should -Match 'winget install --id OpenJS\.NodeJS\.LTS --version \d+\.\d+\.\d+ --source winget --exact'
        $text | Should -Match 'winget install --id Python\.Python\.3\.12 --version 3\.12\.\d+ --source winget --exact'
        $text | Should -Match 'Set-ExecutionPolicy -Scope CurrentUser RemoteSigned'
        $text | Should -Match 'double-click Start HaltLaunch\.cmd'
        $text | Should -Match 'SHA256SUMS\.txt'
        $text | Should -Match 'Install-HaltLaunchApp\.ps1'
        $text | Should -Match 'Install-Prerequisites\.ps1'
        $text | Should -Match 'standard'
        $text | Should -Not -Match '(?i)\biex\b|\birm\b|Invoke-Expression|Bypass'
    }
}

Describe 'tools\New-HaltLaunchIso.ps1' {
    It 'does not build anything when it is only loaded, and writes only under dist\ by default' {
        $text = Get-Content -LiteralPath (Join-Path $script:ProjectRoot 'tools\New-HaltLaunchIso.ps1') -Raw
        $text | Should -Match "VolumeName = 'HALTLAUNCH'"
        $text | Should -Match 'IMAPI2FS\.MsftFileSystemImage'
        $text | Should -Not -Match '(?i)-Verb\s+RunAs|Invoke-Expression'
        Test-Path -LiteralPath (Join-Path $script:ProjectRoot 'dist\iso-staging') | Should -BeFalse
    }
}
