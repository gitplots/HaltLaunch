# Starting other programs on Linux and macOS. These tests need a real Unix system, so they are
# skipped on Windows (tests\Native*.Tests.ps1 cover Windows) and run in the Linux container and in CI.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:OnUnix = [IO.Path]::DirectorySeparatorChar -eq '/'
}

Describe 'Invoke-HLNative on Linux and macOS' {
    It 'finds a program on PATH and returns its output and exit code' {
        if (-not $script:OnUnix) { Set-ItResult -Skipped -Because 'this is Windows'; return }
        $r = InModuleScope HaltLaunch { Invoke-HLNative -FilePath 'id' -ArgumentList @('-u') }
        $r.ExitCode | Should -Be 0
        $r.StdOut.Trim() | Should -Match '^\d+$'
        $r.TimedOut | Should -BeFalse
    }
    It 'passes each argument whole: spaces, quotes, and shell characters are not interpreted' {
        if (-not $script:OnUnix) { Set-ItResult -Skipped -Because 'this is Windows'; return }
        $r = InModuleScope HaltLaunch { Invoke-HLNative -FilePath 'printf' -ArgumentList @('%s|%s|%s|%s', 'a b', 'c"d', '$(id); echo x', '') }
        $r.StdOut | Should -BeExactly 'a b|c"d|$(id); echo x|'
    }
    It 'returns a failing exit code and the error text' {
        if (-not $script:OnUnix) { Set-ItResult -Skipped -Because 'this is Windows'; return }
        $r = InModuleScope HaltLaunch { Invoke-HLNative -FilePath 'ls' -ArgumentList @('/no-such-folder-here') }
        $r.ExitCode | Should -Not -Be 0
        $r.StdErr | Should -Not -BeNullOrEmpty
    }
    It 'throws for a program that is not on PATH, and never takes one from the current folder' {
        if (-not $script:OnUnix) { Set-ItResult -Skipped -Because 'this is Windows'; return }
        { InModuleScope HaltLaunch { Invoke-HLNative -FilePath 'no-such-program-here' } } | Should -Throw '*not found*'
        $folder = Join-Path $TestDrive 'cwd'; $null = New-Item -ItemType Directory $folder
        Set-Content -LiteralPath (Join-Path $folder 'planted') -Value "#!/bin/sh`necho planted"
        & chmod 755 (Join-Path $folder 'planted')
        Push-Location $folder
        try { { InModuleScope HaltLaunch { Invoke-HLNative -FilePath 'planted' } } | Should -Throw '*not found*' }
        finally { Pop-Location }
    }
    It 'stops a program that runs past its time limit' {
        if (-not $script:OnUnix) { Set-ItResult -Skipped -Because 'this is Windows'; return }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = InModuleScope HaltLaunch { Invoke-HLNative -FilePath 'sleep' -ArgumentList @('30') -TimeoutSeconds 1 }
        $r.TimedOut | Should -BeTrue
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 15
    }
    It 'uses the working folder it is given' {
        if (-not $script:OnUnix) { Set-ItResult -Skipped -Because 'this is Windows'; return }
        $folder = Join-Path $TestDrive 'wd'; $null = New-Item -ItemType Directory $folder
        $r = InModuleScope HaltLaunch -Parameters @{ F = $folder } { param($F) Invoke-HLNative -FilePath 'pwd' -WorkingDirectory $F }
        $r.StdOut.Trim() | Should -Be ((Resolve-Path $folder).Path)
    }
}
