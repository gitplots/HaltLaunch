# Review fix A5: the accepted-findings list belongs to the person, not to the project folder. It is stored
# at <data root>\accepted-findings.json. A list that an older version kept in HaltLaunch\Data is copied
# there once (never deleted), and a fresh copy of HaltLaunch starts with nothing accepted.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Legacy = Join-Path $TestDrive 'module\Data\accepted-findings.json'
    $script:Data = Join-Path $TestDrive 'userdata'
    $script:PerUser = Join-Path $script:Data 'accepted-findings.json'
    $script:LegacyText = '[{"id":"mcp-unpinned-files","reason":"my own server","accepted":"2026-12-01"},{"id":"npm-ignore-scripts-off","reason":"needed for Electron","accepted":"2026-12-02","version":"1","fingerprint":"abc"}]'
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
    Mock -ModuleName HaltLaunch Get-HLLegacyAcceptedFindingPath { $script:Legacy }
    Mock -ModuleName HaltLaunch Write-Information { }
    function Initialize-Store {
        foreach ($path in $script:PerUser, $script:Legacy) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } }
        if (Test-Path -LiteralPath $script:Data) { Remove-Item -LiteralPath $script:Data -Recurse -Force }
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Legacy) -Force
    }
    function Get-Accepted { ,@(InModuleScope HaltLaunch { Get-HLAcceptedFinding }) }
}

Describe 'where the list is kept' {
    BeforeEach { Initialize-Store }

    It 'is in the data root, and the old place is a separate function' {
        InModuleScope HaltLaunch -Parameters @{ Data = $script:Data } { param($Data) Get-HLAcceptedFindingPath | Should -Be (Join-Path $Data 'accepted-findings.json') }
        $real = InModuleScope HaltLaunch { Get-HLLegacyAcceptedFindingPath }
        $real | Should -Be $script:Legacy   # the mock
    }

    It 'the real legacy path is HaltLaunch\Data\accepted-findings.json of the module folder' {
        $path = & (Get-Module HaltLaunch) { Join-Path $script:ModuleRoot 'Data\accepted-findings.json' }
        $path | Should -Be (Join-Path $script:Root 'HaltLaunch\Data\accepted-findings.json')
    }

    It 'a missing file, and a missing folder, is an empty list and creates nothing' {
        (Get-Accepted).Count | Should -Be 0
        $script:PerUser | Should -Not -Exist
        $script:Data | Should -Not -Exist
    }
}

Describe 'the one-time move from the old place' {
    BeforeEach { Initialize-Store }

    It 'copies the entries to the per-user file once, leaves the old file exactly as it was, and says so once' {
        [IO.File]::WriteAllText($script:Legacy, $script:LegacyText)
        $before = (Get-FileHash -LiteralPath $script:Legacy).Hash
        $a = Get-Accepted
        $a.Count | Should -Be 2
        $a.Id | Should -Contain 'mcp-unpinned-files'
        ($a | Where-Object Id -eq 'npm-ignore-scripts-off').Fingerprint | Should -Be 'abc'
        $script:PerUser | Should -Exist
        (Get-FileHash -LiteralPath $script:Legacy).Hash | Should -Be $before
        $null = Get-Accepted
        Should -Invoke -ModuleName HaltLaunch Write-Information -Times 1 -Exactly -ParameterFilter { "$MessageData" -match 'accepted finding' }
    }

    It 'does not move again once the per-user file exists: an entry that was removed does not come back' {
        [IO.File]::WriteAllText($script:Legacy, $script:LegacyText)
        $null = Get-Accepted
        InModuleScope HaltLaunch { Remove-HLAcceptedFinding -Id 'mcp-unpinned-files' -Confirm:$false | Should -BeTrue }
        $after = Get-Accepted
        $after.Id | Should -Not -Contain 'mcp-unpinned-files'
        $after.Count | Should -Be 1
        InModuleScope HaltLaunch { Remove-HLAcceptedFinding -Id 'npm-ignore-scripts-off' -Confirm:$false | Should -BeTrue }
        (Get-Accepted).Count | Should -Be 0
        (Get-Content -LiteralPath $script:PerUser -Raw).Trim() | Should -Be '[]'
    }

    It '-Accept writes only the per-user file' {
        [IO.File]::WriteAllText($script:Legacy, $script:LegacyText)
        $before = (Get-FileHash -LiteralPath $script:Legacy).Hash
        InModuleScope HaltLaunch { Set-HLAcceptedFinding -Id 'new-one' -Reason 'because' -Confirm:$false }
        (Get-FileHash -LiteralPath $script:Legacy).Hash | Should -Be $before
        (Get-Accepted).Id | Should -Contain 'new-one'
        (Get-Content -LiteralPath $script:PerUser -Raw) | Should -Match 'new-one'
    }

    It '-Accept with no old file at all creates the folder and the file' {
        InModuleScope HaltLaunch { Set-HLAcceptedFinding -Id 'first-one' -Reason 'because' -Confirm:$false }
        $script:PerUser | Should -Exist
        $script:Legacy | Should -Not -Exist
        (Get-Accepted).Count | Should -Be 1
    }

    It 'moves nothing from an old file that has no entries, or is not valid JSON, and creates no per-user file' -ForEach @(
        @{ Text = '[]' }, @{ Text = 'this is {{ not json' }, @{ Text = '[{"id":"x"}]' }
    ) {
        [IO.File]::WriteAllText($script:Legacy, $Text)
        (Get-Accepted 3>$null).Count | Should -Be 0
        $script:PerUser | Should -Not -Exist
    }

    It 'a legacy entry without a reason is moved as it was but does not count (as before)' {
        [IO.File]::WriteAllText($script:Legacy, '[{"id":"a-one","reason":"ok","accepted":"2026-12-01"},{"id":"b-two","accepted":"2026-12-01"}]')
        (Get-Accepted).Id | Should -Be @('a-one')
    }
}

Describe 'a fresh copy of HaltLaunch starts with nothing accepted' {
    It 'the file is git-ignored and no longer tracked' {
        (Get-Content -LiteralPath (Join-Path $script:Root '.gitignore')) | Should -Contain 'HaltLaunch/Data/accepted-findings.json'
        if (Test-Path -LiteralPath (Join-Path $script:Root '.git')) {
            $tracked = @(& git -C $script:Root ls-files -- 'HaltLaunch/Data/accepted-findings.json')
            $tracked.Count | Should -Be 0
        }
    }

    It 'the ZIP and ISO file lists leave the file out, even when it is on disk' {
        $source = Join-Path $TestDrive 'plain-copy'
        foreach ($p in 'HaltLaunch\Data\accepted-findings.json', 'HaltLaunch\HaltLaunch.psd1', 'app\x.ps1', 'setup\y.ps1', 'README.md', 'Start HaltLaunch.cmd') {
            $full = Join-Path $source $p
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force
            Set-Content -LiteralPath $full -Value 'x'
        }
        . (Join-Path $script:Root 'tools\New-HaltLaunchZip.ps1')
        $zip = @(Get-HLZipFileList -SourceRoot $source | ForEach-Object { $_.Relative })
        $zip | Should -Contain 'HaltLaunch\HaltLaunch.psd1'
        $zip | Should -Not -Contain 'HaltLaunch\Data\accepted-findings.json'
        . (Join-Path $script:Root 'tools\New-HaltLaunchIso.ps1')
        $iso = @(Get-HLIsoFileList -SourceRoot $source | ForEach-Object { $_.Relative })
        $iso | Should -Not -Contain 'HaltLaunch\Data\accepted-findings.json'
    }
}
