BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot

    # Builds a settings.json, a hook script and a hash file in TestDrive, and points the module at them.
    function Initialize-HookTest {
        param(
            [string]$Matcher = 'Bash|PowerShell',
            [switch]$NoHook,
            [switch]$NoScript,
            [switch]$NoHashFile,
            [switch]$WrongHash,
            [switch]$DisableAllHooks,
            [string]$RawSettings
        )
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $dir
        $script:TestSettings = Join-Path $dir 'settings.json'
        $script:TestHashFile = Join-Path $dir 'hook-hash.json'
        $script:TestHookScript = Join-Path $dir 'safe-chain-hook.js'

        if (-not $NoScript) { Set-Content -LiteralPath $script:TestHookScript -Value '// test hook' -Encoding Ascii }
        if (-not $NoHashFile) {
            $hash = if ($WrongHash -or $NoScript) { '0' * 64 } else { (Get-FileHash -LiteralPath $script:TestHookScript -Algorithm SHA256).Hash }
            Set-Content -LiteralPath $script:TestHashFile -Value (@{ file = 'tools/safe-chain-hook.js'; sha256 = $hash } | ConvertTo-Json)
        }

        if ($RawSettings) {
            Set-Content -LiteralPath $script:TestSettings -Value $RawSettings
        }
        else {
            $settings = [ordered]@{ theme = 'auto' }
            if ($DisableAllHooks) { $settings['disableAllHooks'] = $true }
            if (-not $NoHook) {
                $settings['hooks'] = @{
                    PreToolUse = @(
                        @{
                            matcher = $Matcher
                            hooks   = @(@{ type = 'command'; command = 'C:\Program Files\nodejs\node.exe'; args = @($script:TestHookScript); timeout = 10 })
                        }
                    )
                }
            }
            Set-Content -LiteralPath $script:TestSettings -Value ($settings | ConvertTo-Json -Depth 8)
        }

        Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { $script:TestSettings }
        Mock -ModuleName HaltLaunch Get-HLHookHashPath { $script:TestHashFile }
        # These tests are about a PC that has Claude Code; the PC without it is tested in Coverage.Tests.ps1.
        Mock -ModuleName HaltLaunch Test-HLClaudeCodePresent { $true }
    }

    function Get-HookFinding { , @(InModuleScope HaltLaunch { Get-HLClaudeHookFinding }) }
}

Describe 'Get-HLClaudeHookFinding' {
    It 'is green when the hook is present, the script exists and the hash matches' {
        Initialize-HookTest
        $f = Get-HookFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
    }

    It 'is amber when settings.json does not exist' {
        Initialize-HookTest
        Remove-Item -LiteralPath $script:TestSettings
        $f = Get-HookFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'not installed'
    }

    It 'is amber when the hook is not in settings.json' {
        Initialize-HookTest -NoHook
        $f = Get-HookFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'not in Claude Code settings'
        $f[0].Advice | Should -Match 'claude-code-hook\.md'
    }

    It 'is amber when another hook is there but not ours' {
        Initialize-HookTest -RawSettings '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo hi"}]}]}}'
        (Get-HookFinding)[0].Severity | Should -Be 'Amber'
    }

    It 'is amber when settings.json is broken' {
        Initialize-HookTest -RawSettings '{ "hooks": '
        $f = Get-HookFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'could not be read'
    }

    It 'is amber when the script file is missing' {
        Initialize-HookTest -NoScript
        $f = Get-HookFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'script is missing'
    }

    It 'is amber when the matcher leaves out the <Missing> tool' -ForEach @(
        @{ Matcher = 'Bash'; Missing = 'PowerShell' }
        @{ Matcher = 'PowerShell'; Missing = 'Bash' }
    ) {
        Initialize-HookTest -Matcher $Matcher
        $f = Get-HookFinding
        ($f | Where-Object Severity -eq 'Amber').Title | Should -Match $Missing
        @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
    }

    It 'is amber when all hooks are disabled' {
        Initialize-HookTest -DisableAllHooks
        $f = Get-HookFinding
        ($f | Where-Object Severity -eq 'Amber').Title | Should -Match 'switched off'
    }

    It 'is RED when the script no longer matches the recorded hash' {
        Initialize-HookTest
        Add-Content -LiteralPath $script:TestHookScript -Value '// tampered'
        $f = Get-HookFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Red'
        $f[0].Title | Should -Match 'its fingerprint no longer matches'
        $f[0].Detail | Should -Match 'Recorded: [0-9A-F]{64}'
    }

    It 'is NOT CHECKED (gap) when there is no recorded hash to compare with' {
        Initialize-HookTest -NoHashFile
        $f = Get-HookFinding
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'cannot be verified'
    }

    It 'finds the script path when it is written inside the command string' {
        Initialize-HookTest
        $raw = '{"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell","hooks":[{"type":"command","command":"node \"' +
            ($script:TestHookScript -replace '\\', '\\') + '\""}]}]}}'
        Set-Content -LiteralPath $script:TestSettings -Value $raw
        (Get-HookFinding)[0].Severity | Should -Be 'Green'
    }
}

Describe 'Recorded hook hash in the project' {
    It 'matches tools\safe-chain-hook.js (run tools\Update-HookHash.ps1 after changing the hook)' {
        $recorded = (Get-Content (Join-Path $script:RepoRoot 'HaltLaunch\Data\hook-hash.json') -Raw | ConvertFrom-Json).sha256
        $actual = (Get-FileHash (Join-Path $script:RepoRoot 'tools\safe-chain-hook.js') -Algorithm SHA256).Hash
        $recorded | Should -Be $actual
    }

    It 'git is told not to change the hook script''s line endings' {
        (Get-Content (Join-Path $script:RepoRoot '.gitattributes') -Raw) | Should -Match 'tools/safe-chain-hook\.js\s+-text'
    }
}
