BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures\safe-chain'
    function Get-Fixture([string]$Name) {
        [System.IO.File]::ReadAllText((Join-Path $script:Fixtures $Name), [System.Text.Encoding]::UTF8)
    }
}

Describe 'ConvertFrom-HLSafeChainOutput' {
    It 'reads a real malware block (captured from safe-chain 1.5.31)' {
        $text = Get-Fixture 'block-malware-real.txt'
        $r = @(InModuleScope HaltLaunch -Parameters @{ Text = $text } { param($Text) ConvertFrom-HLSafeChainOutput -Text $Text })
        $r.Count | Should -Be 1
        $r[0].Package | Should -Be 'safe-chain-test'
        $r[0].Version | Should -Be '0.0.1-security'
        $r[0].Reason | Should -Be 'MalwareFeed'
        $r[0].Explanation | Should -Match 'Malware feed'
    }

    It 'reads proxy malware blocks, including scoped names and URLs' {
        $text = Get-Fixture 'block-malware-proxy.txt'
        $r = @(InModuleScope HaltLaunch -Parameters @{ Text = $text } { param($Text) ConvertFrom-HLSafeChainOutput -Text $Text })
        $r.Count | Should -Be 2
        $r[0].Package | Should -Be '@evil/scoped-pkg'
        $r[0].Version | Should -Be '1.2.3'
        $r[0].Url | Should -Match 'scoped-pkg-1\.2\.3\.tgz'
        $r[1].Package | Should -Be 'left-padd'
        $r.Reason | Sort-Object -Unique | Should -Be 'MalwareFeed'
    }

    It 'tells an age block apart from malware' {
        $text = Get-Fixture 'block-age.txt'
        $r = @(InModuleScope HaltLaunch -Parameters @{ Text = $text } { param($Text) ConvertFrom-HLSafeChainOutput -Text $Text })
        $r.Count | Should -Be 1
        $r[0].Package | Should -Be 'brandnew'
        $r[0].Version | Should -Be '4.0.0'
        $r[0].Reason | Should -Be 'AgeBlock'
        $r[0].Explanation | Should -Match 'too new'
    }

    It 'reports suppressed too-new versions' {
        $text = Get-Fixture 'suppressed-age.txt'
        $r = @(InModuleScope HaltLaunch -Parameters @{ Text = $text } { param($Text) ConvertFrom-HLSafeChainOutput -Text $Text })
        $r.Count | Should -Be 1
        $r[0].Reason | Should -Be 'AgeSuppressed'
    }

    It 'returns nothing for ordinary output' {
        $r = @(InModuleScope HaltLaunch {
                ConvertFrom-HLSafeChainOutput -Text "added 3 packages in 2s`n - not-a-block@1.0.0`n"
            })
        $r.Count | Should -Be 0
    }
}

Describe 'Invoke-HLSafeChain' {
    It 'runs the tool through safe-chain and attaches parsed blocks' {
        $text = Get-Fixture 'block-malware-real.txt'
        InModuleScope HaltLaunch -Parameters @{ Text = $text } {
            param($Text)
            Mock Get-HLSafeChainPath { 'C:\fake\safe-chain.cmd' }
            $native = [pscustomobject]@{ ExitCode = 1; StdOut = $Text; StdErr = ''; TimedOut = $false }
            Mock Invoke-HLNative { $native }

            $r = Invoke-HLSafeChain -Tool npm -ArgumentList @('install', 'safe-chain-test', '--ignore-scripts')
            $r.ExitCode | Should -Be 1
            $r.Blocks[0].Package | Should -Be 'safe-chain-test'
            Should -Invoke Invoke-HLNative -ParameterFilter {
                $FilePath -eq 'C:\fake\safe-chain.cmd' -and ($ArgumentList -join ' ') -eq 'npm install safe-chain-test --ignore-scripts'
            }
        }
    }

    It 'throws a clear error when Safe Chain is missing' {
        InModuleScope HaltLaunch {
            Mock Get-HLSafeChainPath { $null }
            { Invoke-HLSafeChain -Tool npm -ArgumentList @('install') } | Should -Throw '*not installed*'
        }
    }
}

Describe 'Test-HLSafeChain' {
    BeforeAll {
        $script:Ps = Join-Path $TestDrive 'profile.ps1'
        $script:Rc = Join-Path $TestDrive '.bashrc'
        Mock -ModuleName HaltLaunch Get-HLShellStartupFile {
            [pscustomobject]@{ PowerShell = $script:Ps; GitBash = $script:Rc }
        }
        Mock -ModuleName HaltLaunch Get-HLPinnedVersion { [pscustomobject]@{ safeChain = [pscustomobject]@{ version = '1.5.31' } } }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPythonFinding { }
        Mock -ModuleName HaltLaunch Get-HLSafeChainWrapperFinding { }
    }

    BeforeEach {
        Remove-Item $script:Ps, $script:Rc -ErrorAction SilentlyContinue
    }

    It 'is red when Safe Chain is not installed' {
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
        $r = @(Test-HLSafeChain)
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'Red'
    }

    Context 'installed' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\fake\safe-chain.cmd' }
            Mock -ModuleName HaltLaunch Invoke-HLNative {
                if ($ArgumentList -contains '--version') {
                    [pscustomobject]@{ ExitCode = 0; StdOut = 'Current safe-chain version: 1.5.31'; StdErr = ''; TimedOut = $false }
                }
                else {
                    [pscustomobject]@{ ExitCode = 0; StdOut = 'OK: Safe-chain works!'; StdErr = ''; TimedOut = $false }
                }
            }
        }

        It 'is amber (not red) when installed and working but not switched on in the shells' {
            $r = @(Test-HLSafeChain)
            @($r | Where-Object Severity -eq 'Red').Count | Should -Be 0
            $amber = @($r | Where-Object Severity -eq 'Amber')
            $amber.Count | Should -Be 2
            $amber.Title -join ';' | Should -Match 'PowerShell'
            $amber.Title -join ';' | Should -Match 'Git Bash'
        }

        It 'is all green when the startup lines are present' {
            Set-Content $script:Ps '. "C:\Users\x\.safe-chain\scripts\init-pwsh.ps1" # Safe-chain PowerShell initialization script'
            Set-Content $script:Rc 'source /c/Users/x/.safe-chain/scripts/init-posix.sh # Safe-chain bash initialization script'
            $r = @(Test-HLSafeChain)
            @($r | Where-Object Severity -ne 'Green').Count | Should -Be 0
            $r.Count | Should -Be 5
        }

        It 'is amber when the installed version differs from the pin' {
            Mock -ModuleName HaltLaunch Get-HLPinnedVersion { [pscustomobject]@{ safeChain = [pscustomobject]@{ version = '9.9.9' } } }
            $r = @(Test-HLSafeChain -SkipVerify)
            ($r | Where-Object Title -match 'pins 9\.9\.9').Severity | Should -Be 'Amber'
        }
    }

    It 'is red when verify fails' {
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\fake\safe-chain.cmd' }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            if ($ArgumentList -contains '--version') {
                [pscustomobject]@{ ExitCode = 0; StdOut = 'Current safe-chain version: 1.5.31'; StdErr = ''; TimedOut = $false }
            }
            else {
                [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'Unknown command: "safe-chain-verify"'; TimedOut = $false }
            }
        }
        $r = @(Test-HLSafeChain)
        @($r | Where-Object Severity -eq 'Red').Count | Should -Be 2
    }
}

Describe 'Safe Chain and python -m pip' {
    BeforeAll {
        $script:Init = Join-Path $TestDrive 'init-pwsh.ps1'
        Set-Content -LiteralPath $script:Init -Value '# stand-in; the wrapper is never loaded in tests'
        Mock -ModuleName HaltLaunch Get-HLSafeChainWrapperScriptPath { $script:Init }
        Mock -ModuleName HaltLaunch Get-Command { [pscustomobject]@{ Name = 'python' } } -ParameterFilter { $Name -eq 'python' }
        function Get-Native { param([string]$StdOut, [int]$ExitCode = 0, [string]$StdErr = '') [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false } }
    }

    It 'is green when python -m pip answers through Safe Chain, and only asks for the version' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut 'pip 26.3.1 from C:\x\pip (python 3.12)' }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainPythonFinding -Path 'C:\fake\safe-chain.cmd' })
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be 'Safe Chain works for python -m pip'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -Scope It -ParameterFilter {
            $FilePath -eq 'C:\fake\safe-chain.cmd' -and ($ArgumentList -join ' ') -eq 'python -m pip --version'
        }
    }

    It 'is red when python -m pip fails through Safe Chain' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode 2 -StdErr 'no such option: -m' }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainPythonFinding -Path 'C:\fake\safe-chain.cmd' })
        $f[0].Severity | Should -Be 'Red'
        $f[0].Detail | Should -Match 'no such option: -m'
    }

    It 'is amber when the wrapper passes the rest of the line on (Safe Chain 1.5.31)' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut "PYTHON=True`r`nARGS=-m pip --version ; Write-Output HLPROBE`r`n" }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding })
        $f.Count | Should -Be 2
        $f[0].Severity | Should -Be 'Green'
        $f[1].Severity | Should -Be 'Amber'
        $f[1].Id | Should -Be 'safe-chain-wrapper-rest-of-line'
        $f[1].Advice | Should -Match 'line of its own'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -Scope It -ParameterFilter {
            ($FilePath -like '*powershell.exe' -or $FilePath -match '[\\/]pwsh[^\\/]*$') -and $ArgumentList -contains '-NoProfile' -and ($ArgumentList -join ' ') -notmatch '(?i)bypass|install'
        }
    }

    It 'is green when the wrapper stops at the end of its own command' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut "PYTHON=True`r`nARGS=-m pip --version`r`n" }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding })
        @($f | Where-Object Severity -ne 'Green').Count | Should -Be 0
    }

    It 'is amber when python is not wrapped (a real finding, with an id)' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut "PYTHON=False`r`nARGS=-m pip --version`r`n" }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding })
        $f[0].Id | Should -Be 'safe-chain-python-not-wrapped'
        $f[0].Severity | Should -Be 'Amber'
    }

    It 'is NOT CHECKED (gap) when the wrapper cannot be tested or its script is missing' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode 1 -StdErr 'cannot be loaded because running scripts is disabled' }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding })
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could NOT be tested'
        Remove-Item -LiteralPath $script:Init
        $g = @(InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding })
        $g[0].Severity | Should -Be 'Gap'
        $g[0].Title | Should -Match 'script is missing'
        Set-Content -LiteralPath $script:Init -Value '# stand-in'
    }

    It 'is NOT CHECKED (gap) when the wrapper has changed inside so the ; test could not be run' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut "PYTHON=True`r`n" }
        $f = @(InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding })
        $f[-1].Severity | Should -Be 'Gap'
        $f[-1].Title | Should -Match 'could not be run'
    }

    It 'Test-HLSafeChain includes both checks, and skips them with -SkipVerify' {
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\fake\safe-chain.cmd' }
        Mock -ModuleName HaltLaunch Get-HLPinnedVersion { [pscustomobject]@{ safeChain = [pscustomobject]@{ version = '1.5.31' } } }
        $profileFile = Join-Path $TestDrive 'profile-python.ps1'
        Set-Content -LiteralPath $profileFile -Value '. "C:\Users\x\.safe-chain\scripts\init-pwsh.ps1"'
        Mock -ModuleName HaltLaunch Get-HLShellStartupFile { [pscustomobject]@{ PowerShell = $profileFile; GitBash = (Join-Path $TestDrive 'none.bashrc') } }
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut 'Current safe-chain version: 1.5.31 OK: Safe-chain works!' }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPythonFinding { [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'python route'; Detail = ''; Advice = ''; Source = 'Safe Chain' } }
        Mock -ModuleName HaltLaunch Get-HLSafeChainWrapperFinding { [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'wrapper'; Detail = ''; Advice = ''; Source = 'Safe Chain' } }
        $titles = @(Test-HLSafeChain | ForEach-Object Title)
        $titles | Should -Contain 'python route'
        $titles | Should -Contain 'wrapper'
        $quick = @(Test-HLSafeChain -SkipVerify | ForEach-Object Title)
        $quick | Should -Not -Contain 'python route'
        $quick | Should -Not -Contain 'wrapper'
    }

    It 'Test-HLSafeChain says as a gap that -SkipVerify left the live tests out, and gives no gap without it' {
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\fake\safe-chain.cmd' }
        Mock -ModuleName HaltLaunch Get-HLPinnedVersion { [pscustomobject]@{ safeChain = [pscustomobject]@{ version = '1.5.31' } } }
        $profileFile = Join-Path $TestDrive 'profile-skip.ps1'
        Set-Content -LiteralPath $profileFile -Value '. "C:\Users\x\.safe-chain\scripts\init-pwsh.ps1"'
        $bashFile = Join-Path $TestDrive 'skip.bashrc'
        Set-Content -LiteralPath $bashFile -Value 'source /c/Users/x/.safe-chain/scripts/init-posix.sh'
        Mock -ModuleName HaltLaunch Get-HLShellStartupFile { [pscustomobject]@{ PowerShell = $profileFile; GitBash = $bashFile } }
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -StdOut 'Current safe-chain version: 1.5.31 OK: Safe-chain works!' }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPythonFinding { [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'python route'; Detail = ''; Advice = ''; Source = 'Safe Chain' } }
        Mock -ModuleName HaltLaunch Get-HLSafeChainWrapperFinding { [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'wrapper'; Detail = ''; Advice = ''; Source = 'Safe Chain' } }
        $quick = @(Test-HLSafeChain -SkipVerify)
        $gap = @($quick | Where-Object Severity -eq 'Gap')
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'SkipVerify|skipped'
        @((Test-HLSafeChain) | Where-Object Severity -eq 'Gap').Count | Should -Be 0
        @((Test-HLSafeChain) | Where-Object Severity -ne 'Green').Count | Should -Be 0
    }
}
