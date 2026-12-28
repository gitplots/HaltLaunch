# .github/workflows/checks.yml, the checks GitHub runs on a push. The file is only read here.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:File = Join-Path (Join-Path (Join-Path $script:Root '.github') 'workflows') 'checks.yml'
    $script:Text = Get-Content -LiteralPath $script:File -Raw
    $script:Code = @($script:Text -split "`r?`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
}

Describe 'The checks GitHub runs' {
    It 'is the only workflow' {
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:File) -File | ForEach-Object { $_.Name }) | Should -Be @('checks.yml')
    }
    It 'pins every action by its full commit, with the version beside it' {
        $uses = @([regex]::Matches($script:Code, '(?m)^\s*(?:- )?uses:\s*(.+)$') | ForEach-Object { $_.Groups[1].Value.Trim() })
        $uses.Count | Should -BeGreaterThan 0
        foreach ($use in $uses) { $use | Should -Match '^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$' }
    }
    It 'uses only GitHub''s own checkout action' {
        @([regex]::Matches($script:Code, '(?m)uses:\s*([^@\s]+)@') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) | Should -Be @('actions/checkout')
    }
    It 'may only read the code, uses no secret and keeps no sign-in' {
        $script:Code | Should -Match '(?m)^permissions:\r?\n  contents: read$'
        $script:Code | Should -Not -Match '(?m)^\s*[a-z-]+:\s*write\b'
        $script:Code | Should -Not -Match 'secrets\.|GITHUB_TOKEN|pull_request_target|workflow_run'
        @([regex]::Matches($script:Code, 'persist-credentials: false')).Count | Should -Be @([regex]::Matches($script:Code, 'actions/checkout@')).Count
    }
    It 'runs the tests and the lint on all four systems' {
        foreach ($name in 'Windows PowerShell 5\.1', 'Windows, PowerShell 7', 'Ubuntu, PowerShell 7', 'macOS, PowerShell 7') { $script:Code | Should -Match "name: $name" }
        $script:Code | Should -Match "Invoke-Checks\.ps1"
        $script:Code | Should -Match 'exit \$LASTEXITCODE'
        $script:Code | Should -Match 'fail-fast: false'
    }
    It 'names each system''s image by its version, not "latest"' {
        $script:Code | Should -Not -Match '-latest\b'
        foreach ($image in 'windows-2025', 'ubuntu-24.04', 'macos-15-intel') { $script:Code | Should -Match ([regex]::Escape($image)) }
    }
    It 'installs the test tools at the versions the checks expect' {
        $script:Code | Should -Match 'Install-Module Pester -RequiredVersion 5\.9\.2 '
        $script:Code | Should -Match 'Install-Module PSScriptAnalyzer -RequiredVersion 1\.25\.0 '
    }
    It 'starts HaltLaunch from a freshly built download on Linux and macOS, after checking its SHA-256' {
        $build = $script:Code.IndexOf('New-HaltLaunchZip.ps1')
        $check = $script:Code.IndexOf('SHA256SUMS does not match')
        $start = $script:Code.IndexOf('./start-haltlaunch.sh -Status')
        $build | Should -BeGreaterThan 0
        $check | Should -BeGreaterThan $build
        $start | Should -BeGreaterThan $check
        $script:Code | Should -Match 'os: \[ubuntu-24\.04, macos-15-intel\]'
        $script:Code | Should -Match '(?m)^\s+lockdown-audit$'
    }
    It 'downloads and runs nothing from the internet, and publishes nothing' {
        $script:Code | Should -Not -Match '\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|iex|Invoke-Expression)\b'
        $script:Code | Should -Not -Match 'upload-artifact|gh release|git push|npm publish|Publish-Module'
        $script:Code | Should -Not -Match '\bsudo\b'
    }
}
