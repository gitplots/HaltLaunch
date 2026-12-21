BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:ModulePath = Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1'

    # A .cmd file (like npm.cmd or safe-chain.cmd) that starts a real program underneath cmd.exe.
    # The odd -w value is only there so the test can find exactly its own ping.
    function Get-TestShim {
        param([int]$Mark)
        $path = Join-Path $TestDrive "shim-$Mark.cmd"
        Set-Content -LiteralPath $path -Value "@echo off`r`nping -n 60 -w $Mark 127.0.0.1 > nul" -Encoding Ascii
        $path
    }
    function Get-MarkedPing {
        param([int]$Mark)
        @(Get-CimInstance Win32_Process -Filter "Name = 'PING.EXE'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match "-w $Mark " })
    }
    function Clear-MarkedPing {
        param([int]$Mark)
        foreach ($p in Get-MarkedPing -Mark $Mark) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Invoke-HLNative and a program started through a .cmd file' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'ends the program under cmd.exe when the time limit is reached' {
        $mark = 1873
        try {
            $shim = Get-TestShim -Mark $mark
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $r = InModuleScope HaltLaunch -Parameters @{ S = $shim } { Invoke-HLNative -FilePath $S -TimeoutSeconds 3 }
            $r.TimedOut | Should -BeTrue
            # Without ending the whole tree this waited for ping itself to finish (a minute).
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 20
            Start-Sleep -Milliseconds 800
            @(Get-MarkedPing -Mark $mark).Count | Should -Be 0
        }
        finally { Clear-MarkedPing -Mark $mark }
    }

    It 'ends the program under cmd.exe when the task is stopped' {
        $mark = 1874
        $ps = [powershell]::Create()
        try {
            $shim = Get-TestShim -Mark $mark
            $null = $ps.AddScript({
                    param($Module, $Shim)
                    Import-Module $Module -Force
                    & (Get-Module HaltLaunch) { param($s) Invoke-HLNative -FilePath $s -TimeoutSeconds 120 } $Shim
                }).AddArgument($script:ModulePath).AddArgument($shim)
            $null = $ps.BeginInvoke()
            $deadline = (Get-Date).AddSeconds(30)
            while (@(Get-MarkedPing -Mark $mark).Count -eq 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
            @(Get-MarkedPing -Mark $mark).Count | Should -Be 1
            $ps.Stop()
            Start-Sleep -Milliseconds 800
            @(Get-MarkedPing -Mark $mark).Count | Should -Be 0
        }
        finally {
            $ps.Dispose()
            Clear-MarkedPing -Mark $mark
        }
    }
}

Describe 'Get-HLDashboardData for another machine''s reports' {
    It 'does not apply this PC''s acknowledged list when asked not to' {
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { @() }
        $root = Join-Path $TestDrive 'SecurityReviews_VM1'
        $null = New-Item -ItemType Directory -Path $root -Force
        $null = Get-HLDashboardData -ReportRoot $root -IgnoreAcknowledged
        Should -Invoke -ModuleName HaltLaunch Get-HLDashboardAcknowledged -Times 0 -Exactly -Scope It
        $null = Get-HLDashboardData -ReportRoot $root
        Should -Invoke -ModuleName HaltLaunch Get-HLDashboardAcknowledged -Times 1 -Exactly -Scope It
    }
}
