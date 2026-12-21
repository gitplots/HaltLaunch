BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    # A stand-in for python.exe: the function only checks that the file exists, pip is mocked.
    $script:Python = Join-Path $TestDrive 'python.exe'
    Set-Content -LiteralPath $script:Python -Value 'not a real program'

    $script:PipList = '[{"name": "certifi", "version": "2026.11.12"}, {"name": "modelscan", "version": "0.8.8"}, {"name": "pip", "version": "25.0.1"}, {"name": "pip_audit", "version": "2.10.1"}, {"name": "requests", "version": "2.32.5"}]'
}

Describe 'Get-HLPipPackageVersion' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = $script:PipList; StdErr = ''; TimedOut = $false } }
    }

    It 'returns only the version of the package asked for, not the whole pip list' {
        $v = Get-HLPipPackageVersion -PythonPath $script:Python -Name 'modelscan'
        $v | Should -BeOfType [string]
        @($v).Count | Should -Be 1
        $v | Should -BeExactly '0.8.8'
    }

    It 'treats -, _ and case the same, as pip does' {
        Get-HLPipPackageVersion -PythonPath $script:Python -Name 'pip-audit' | Should -BeExactly '2.10.1'
        Get-HLPipPackageVersion -PythonPath $script:Python -Name 'ModelScan' | Should -BeExactly '0.8.8'
    }

    It 'returns nothing for a package that is not installed' {
        Get-HLPipPackageVersion -PythonPath $script:Python -Name 'not-there' | Should -BeNullOrEmpty
    }

    It 'only reads: it runs pip list and nothing else' {
        $null = Get-HLPipPackageVersion -PythonPath $script:Python -Name 'modelscan'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq $script:Python -and ($ArgumentList -join ' ') -eq '-m pip list --format=json --disable-pip-version-check'
        }
    }

    It 'returns nothing when that Python does not exist, without running anything' {
        Get-HLPipPackageVersion -PythonPath (Join-Path $TestDrive 'missing\python.exe') -Name 'modelscan' | Should -BeNullOrEmpty
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0
    }

    It 'returns nothing when pip fails or prints something that is not JSON' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'No module named pip'; TimedOut = $false } }
        Get-HLPipPackageVersion -PythonPath $script:Python -Name 'modelscan' | Should -BeNullOrEmpty
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = 'WARNING: not json'; StdErr = ''; TimedOut = $false } }
        Get-HLPipPackageVersion -PythonPath $script:Python -Name 'modelscan' | Should -BeNullOrEmpty
    }
}

Describe 'Install-Prerequisites.ps1' {
    It 'uses Get-HLPipPackageVersion for the Installed column, not its own pip list parsing' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\setup\Install-Prerequisites.ps1')
        $text | Should -Match 'Get-HLPipPackageVersion -PythonPath \$venvPython -Name'
        $text | Should -Not -Match 'pip list'
    }
}
