BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    # A pretend .claude folder with one hook plugin, built inside $TestDrive.
    function Add-HookPlugin {
        param([string]$Root, [string]$Version = '1.0.0')
        $folder = Join-Path $Root 'plugins\cache\somewhere\hooky\current'
        $null = New-Item -ItemType Directory -Path (Join-Path $folder '.claude-plugin'), (Join-Path $folder 'hooks') -Force
        @{ name = 'hooky'; version = $Version } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $folder '.claude-plugin\plugin.json')
        Set-Content -LiteralPath (Join-Path $folder 'hooks\hooks.json') -Value '{"hooks":{}}'
        $folder
    }
}

Describe 'Get-HLFolderFingerprint' {
    BeforeEach {
        $script:Folder = Join-Path $TestDrive ("fp-{0}" -f [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Folder 'sub') -Force
        Set-Content -LiteralPath (Join-Path $script:Folder 'a.txt') -Value 'one'
        Set-Content -LiteralPath (Join-Path $script:Folder 'sub\b.txt') -Value 'two'
        function Get-Print { InModuleScope HaltLaunch -Parameters @{ P = $script:Folder } { Get-HLFolderFingerprint -Path $P } }
        $script:Before = Get-Print
    }

    It 'is a SHA-256 and the same every time for the same files' {
        $script:Before | Should -Match '^[0-9a-f]{64}$'
        Get-Print | Should -Be $script:Before
    }

    It 'changes when a file changes' {
        Set-Content -LiteralPath (Join-Path $script:Folder 'sub\b.txt') -Value 'two!'
        Get-Print | Should -Not -Be $script:Before
    }

    It 'changes when a file is added, removed or renamed' {
        Set-Content -LiteralPath (Join-Path $script:Folder 'new.sh') -Value 'x'
        $added = Get-Print
        $added | Should -Not -Be $script:Before
        Remove-Item -LiteralPath (Join-Path $script:Folder 'new.sh')
        Get-Print | Should -Be $script:Before
        Rename-Item -LiteralPath (Join-Path $script:Folder 'a.txt') -NewName 'c.txt'
        Get-Print | Should -Not -Be $script:Before
    }

    It 'ignores the session markers Claude Code rewrites (.in_use) and .git' {
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Folder '.in_use'), (Join-Path $script:Folder '.git') -Force
        Set-Content -LiteralPath (Join-Path $script:Folder '.in_use\1234') -Value 'pid'
        Set-Content -LiteralPath (Join-Path $script:Folder '.git\HEAD') -Value 'ref'
        Get-Print | Should -Be $script:Before
    }

    It 'says unreadable, never a hash, for a folder it cannot read' {
        InModuleScope HaltLaunch -Parameters @{ P = (Join-Path $TestDrive 'no-such-folder') } { Get-HLFolderFingerprint -Path $P } | Should -Be 'unreadable'
    }
}

Describe 'Resolve-HLAcceptedFinding with fingerprints' {
    BeforeAll {
        function Get-Resolved {
            param([string]$FindingPrint, [string]$FindingVersion = '1.0.0', [string]$EntryPrint, [string]$EntryVersion = '1.0.0')
            InModuleScope HaltLaunch -Parameters @{ FP = $FindingPrint; FV = $FindingVersion; EP = $EntryPrint; EV = $EntryVersion } {
                $finding = New-HLFinding -Severity Amber -Id 'claude-plugin-demo' -Title 'Plugin demo' -Detail 'detail' -Source 'x'
                if ($FP) {
                    $finding | Add-Member -NotePropertyName Fingerprint -NotePropertyValue $FP
                    $finding | Add-Member -NotePropertyName Version -NotePropertyValue $FV
                }
                $entry = [pscustomobject]@{ Id = 'claude-plugin-demo'; Reason = 'mine'; Accepted = '2026-12-01'; Version = $EV; Fingerprint = $EP }
                @(Resolve-HLAcceptedFinding -Findings @($finding) -Accepted @($entry))[0]
            }
        }
    }

    It 'accepts while the fingerprint is the same' {
        (Get-Resolved -FindingPrint 'aaa' -EntryPrint 'aaa').Severity | Should -Be 'Accepted'
    }

    It 'flags it again when the version changed, naming both versions' {
        $f = Get-Resolved -FindingPrint 'bbb' -FindingVersion '2.0.0' -EntryPrint 'aaa'
        $f.Severity | Should -Be 'Amber'
        $f.Title | Should -Match '^CHANGED SINCE YOU ACCEPTED IT'
        $f.Detail | Should -Match 'version 1\.0\.0 then, 2\.0\.0 now'
        $f.AcceptanceStale | Should -BeTrue
    }

    It 'flags it again when files changed under the same version number' {
        $f = Get-Resolved -FindingPrint 'bbb' -EntryPrint 'aaa'
        $f.Severity | Should -Be 'Amber'
        $f.Detail | Should -Match 'same version number, but its files or settings are different'
    }

    It 'flags an old acceptance that has no fingerprint on record' {
        $f = Get-Resolved -FindingPrint 'bbb' -EntryPrint ''
        $f.Severity | Should -Be 'Amber'
        $f.Detail | Should -Match 'before HaltLaunch recorded'
        $f.Title | Should -Match '^ACCEPT AGAIN TO RECORD ITS FILES'
    }

    It 'flags it when the files could not be read this time' {
        (Get-Resolved -FindingPrint 'unreadable' -EntryPrint 'aaa').Severity | Should -Be 'Amber'
    }

    It 'still accepts by id alone for findings that have nothing to fingerprint' {
        (Get-Resolved -FindingPrint '' -EntryPrint '').Severity | Should -Be 'Accepted'
    }
}

Describe 'audit-mcp acceptance follows the plugin files' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:AcceptedFile = Join-Path $TestDrive 'accepted-fp.json'
        $script:Root = Join-Path $TestDrive 'claude-fp'
        $script:Plugin = Add-HookPlugin -Root $script:Root
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
        Mock -ModuleName HaltLaunch Get-HLClaudeRoot { $script:Root }
        Mock -ModuleName HaltLaunch Get-HLMcpConfigFile { }
        # The online lookup is answered here (nothing is skipped), so Go means "everything was checked".
        Mock -ModuleName HaltLaunch Get-HLPackageAge { [pscustomobject]@{ PublishedUtc = $null; Note = ''; IsTooNew = $false } }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Write-Warning { }
    }

    It 'records the version and a fingerprint when a plugin is accepted' {
        (Get-HLMcpAudit -Accept claude-plugin-hooky -Reason 'mine' -PassThru).Verdict | Should -Be 'Go'
        $saved = @(Get-Content -LiteralPath $script:AcceptedFile -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        $saved[0].version | Should -Be '1.0.0'
        $saved[0].fingerprint | Should -Match '^[0-9a-f]{64}$'
        (Get-HLMcpAudit -PassThru).Verdict | Should -Be 'Go'
    }

    It 'flags the plugin again when a script is added' {
        Set-Content -LiteralPath (Join-Path $script:Plugin 'hooks\extra') -Value "#!/bin/sh`necho hi"
        $r = Get-HLMcpAudit -PassThru
        $r.Verdict | Should -Be 'Caution'
        $hit = @($r.Findings | Where-Object { $_.Severity -eq 'Amber' })
        $hit[0].Title | Should -Match '^CHANGED SINCE YOU ACCEPTED IT'
        $hit[0].Detail | Should -Match '1 script or program file'
        $hit[0].Advice | Should -Match 'audit-mcp -Accept claude-plugin-hooky'
    }

    It 'is accepted again only after a new -Accept, and flags a hook edit after that' {
        (Get-HLMcpAudit -Accept claude-plugin-hooky -Reason 'looked at the new script' -PassThru).Verdict | Should -Be 'Go'
        Set-Content -LiteralPath (Join-Path $script:Plugin 'hooks\hooks.json') -Value '{"hooks":{"SessionStart":[]}}'
        (Get-HLMcpAudit -PassThru).Verdict | Should -Be 'Caution'
    }

    It 'flags a version change' {
        $null = Get-HLMcpAudit -Accept claude-plugin-hooky -Reason 'ok'
        @{ name = 'hooky'; version = '1.1.0' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $script:Plugin '.claude-plugin\plugin.json')
        $r = Get-HLMcpAudit -PassThru
        @($r.Findings | Where-Object { $_.Severity -eq 'Amber' })[0].Detail | Should -Match 'version 1\.0\.0 then, 1\.1\.0 now'
    }

    It 'counts an extensionless script that starts with #! as a script' {
        $folder = Join-Path $TestDrive 'count-me'
        $null = New-Item -ItemType Directory -Path $folder -Force
        Set-Content -LiteralPath (Join-Path $folder 'session-start') -Value "#!/bin/sh`necho hi"
        Set-Content -LiteralPath (Join-Path $folder 'LICENSE') -Value 'MIT'
        Set-Content -LiteralPath (Join-Path $folder 'notes.md') -Value '#! not a script'
        InModuleScope HaltLaunch -Parameters @{ P = $folder } { Get-HLRunnableFileCount -Path $P } | Should -Be 1
    }
}

Describe 'audit-extensions acceptance follows the extension' {
    It 'flags a Brave extension again when its permissions grow' {
        $make = {
            param([string[]]$Permissions)
            [pscustomobject]@{ Id = ('a' * 32); Profile = 'Default'; Name = 'Demo'; Version = '1.0'; Author = ''; FromStore = $true
                Enabled = $true; Permissions = $Permissions; Sites = @('<all_urls>'); RunsInBackground = $false }
        }
        $first = InModuleScope HaltLaunch -Parameters @{ E = (& $make @('storage')) } { @(Get-HLBraveExtensionFinding -Extensions @($E) -BraveInstalled $true)[0] }
        $same = InModuleScope HaltLaunch -Parameters @{ E = (& $make @('storage')) } { @(Get-HLBraveExtensionFinding -Extensions @($E) -BraveInstalled $true)[0] }
        $more = InModuleScope HaltLaunch -Parameters @{ E = (& $make @('storage', 'cookies')) } { @(Get-HLBraveExtensionFinding -Extensions @($E) -BraveInstalled $true)[0] }
        $first.Fingerprint | Should -Match '^[0-9a-f]{64}$'
        $same.Fingerprint | Should -Be $first.Fingerprint
        $more.Fingerprint | Should -Not -Be $first.Fingerprint
    }
}
