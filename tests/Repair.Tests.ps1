# Review fix A1: advice on a finding where the tool IS present but broken names the exact repair, in
# one line that works from any PowerShell window (Get-HLSetupCommandLine); the guided setup and the
# app offer a repair for an add-on that already shows as set up.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot
    # What starts a setup script: Windows PowerShell on Windows, the running PowerShell 7 elsewhere.
    $script:Shell = if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'powershell.exe -NoProfile -ExecutionPolicy RemoteSigned' } else { 'pwsh -NoProfile' }
    $script:ShellPattern = [regex]::Escape($script:Shell)
}

Describe 'Get-HLSetupCommandLine' {
    It 'builds one line from the module''s own location, never a fixed path' {
        $line = InModuleScope HaltLaunch { Get-HLSetupCommandLine -Script 'Install-Prerequisites.ps1' -Arguments '-Only SafeChain -SetupShell' }
        $expected = Join-Path (Join-Path $script:Root 'setup') 'Install-Prerequisites.ps1'
        $line | Should -Be "$($script:Shell) -File '$expected' -Only SafeChain -SetupShell"
    }

    It 'accepts the name without .ps1, and has no arguments part when there are none' {
        $line = InModuleScope HaltLaunch { Get-HLSetupCommandLine -Script 'Start-HaltLaunchSetup' }
        $line | Should -Be ("$($script:Shell) -File '" + (Join-Path (Join-Path $script:Root 'setup') 'Start-HaltLaunchSetup.ps1') + "'")
    }

    It 'starts an administrator step with the ADMIN sentence' {
        $line = InModuleScope HaltLaunch { Get-HLSetupCommandLine -Script 'Register-HaltLaunchTasks.ps1' -Admin }
        $line | Should -Match "^In an ADMIN window you open yourself: $($script:ShellPattern) -File '"
        $line | Should -Match 'Register-HaltLaunchTasks\.ps1''$'
    }

    It 'follows the module folder when it lives somewhere else' {
        InModuleScope HaltLaunch -Parameters @{ Other = (Join-Path $TestDrive 'Other') } {
            param($Other)
            $saved = $script:ModuleRoot
            try {
                $script:ModuleRoot = Join-Path $Other 'HaltLaunch'
                Get-HLSetupCommandLine -Script 'Install-Prerequisites' | Should -Match ([regex]::Escape("'" + (Join-Path (Join-Path $Other 'setup') 'Install-Prerequisites.ps1') + "'"))
            }
            finally { $script:ModuleRoot = $saved }
        }
    }

    It 'refuses a name that is not a script of the setup folder' {
        foreach ($bad in '..\x.ps1', 'a b.ps1', 'C:\x.ps1', 'x.exe', '') {
            { InModuleScope HaltLaunch -Parameters @{ Bad = $bad } { param($Bad) Get-HLSetupCommandLine -Script $Bad } } | Should -Throw
        }
    }
}

Describe 'Get-HLAddonAdvice works from any window' {
    It 'gives a full command line, not a path relative to the current folder' {
        $text = InModuleScope HaltLaunch { Get-HLAddonAdvice -Id 'package-protection' }
        $text | Should -Match 'HaltLaunch > Set up'
        $text | Should -Match "$($script:ShellPattern) -File '[^']*Start-HaltLaunchSetup\.ps1' -Addon package-protection"
        $text | Should -Not -Match '\.\\setup\\'
        $text | Should -Match 'docs\\addons\\package-protection\.md'
    }
}

Describe 'present-but-failing findings name the repair' {
    Context 'Safe Chain' {
        BeforeAll {
            $script:Ps = Join-Path $TestDrive 'profile.ps1'
            $script:Rc = Join-Path $TestDrive '.bashrc'
            Mock -ModuleName HaltLaunch Get-HLShellStartupFile { [pscustomobject]@{ PowerShell = $script:Ps; GitBash = $script:Rc } }
            Mock -ModuleName HaltLaunch Get-HLPinnedVersion { [pscustomobject]@{ safeChain = [pscustomobject]@{ version = '9.9.9' } } }
            Mock -ModuleName HaltLaunch Get-HLSafeChainPythonFinding { }
            Mock -ModuleName HaltLaunch Get-HLSafeChainWrapperFinding { }
            Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\fake\safe-chain.cmd' }
            Mock -ModuleName HaltLaunch Invoke-HLNative {
                if ($ArgumentList -contains '--version') { [pscustomobject]@{ ExitCode = 0; StdOut = 'Current safe-chain version: 1.5.31'; StdErr = ''; TimedOut = $false } }
                else { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'broken'; TimedOut = $false } }
            }
        }

        It 'a version mismatch, a failed verify and a missing shell line each say which setup script repairs it' {
            $r = @(Test-HLSafeChain)
            $install = [regex]::Escape((Join-Path $script:Root 'setup\Install-Prerequisites.ps1'))
            $mismatch = @($r | Where-Object Title -match 'pins 9\.9\.9')
            $mismatch.Advice | Should -Match "-File '$install' -Only SafeChain"
            $failed = @($r | Where-Object Title -match 'verify FAILED')
            $failed.Count | Should -Be 2
            foreach ($f in $failed) { $f.Advice | Should -Match "-File '$install' -Only SafeChain" }
            $off = @($r | Where-Object Title -match 'NOT switched on')
            $off.Count | Should -Be 2
            foreach ($f in $off) { $f.Advice | Should -Match "-File '$install' -Only SafeChain -SetupShell" }
            foreach ($f in $mismatch + $failed + $off) {
                $f.Advice | Should -Not -Match 'Start-HaltLaunchSetup'
                $f.Advice | Should -Not -Match '\.\\setup\\'
            }
        }

        It 'a Safe Chain that is not there at all still points to the guided setup' {
            Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
            $f = @(Test-HLSafeChain)
            $f[0].Advice | Should -Match 'Start-HaltLaunchSetup\.ps1'' -Addon package-protection'
        }
    }

    Context 'the Safe Chain wrapper script' {
        It 'a missing wrapper script says to switch it on again' {
            Mock -ModuleName HaltLaunch Get-HLSafeChainWrapperScriptPath { Join-Path $TestDrive 'nowhere\init-pwsh.ps1' }
            $f = InModuleScope HaltLaunch { Get-HLSafeChainWrapperFinding }
            $f.Advice | Should -Match 'Install-Prerequisites\.ps1'' -Only SafeChain -SetupShell'
        }
    }

    Context 'the weekly admin task' {
        It 'older audit-policy results say to run the admin step again, as a full ADMIN line' {
            Mock -ModuleName HaltLaunch Invoke-HLAuditPol { [pscustomobject]@{ ExitCode = 5; StdOut = ''; StdErr = 'Access is denied.'; TimedOut = $false } }
            $f = @(InModuleScope HaltLaunch { Get-HLAuditPolicyFinding -AdminTaskNoAuditing @('File System') })
            $f[0].Id | Should -Be 'audit-policy-admin-task-old'
            $f[0].Advice | Should -Match "In an ADMIN window you open yourself: $($script:ShellPattern) .*Register-HaltLaunchTasks\.ps1'"
            $f[0].Advice | Should -Not -Match 'Start-HaltLaunchSetup'
        }

        It 'a task list that could not be read or is old says to run the admin step again' {
            Mock -ModuleName HaltLaunch Get-HLAdminTaskList {
                [pscustomobject]@{ Collected = (Get-Date); Complete = $false; Problems = @('x'); Tasks = @() }
            }
            $f = @((InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }).Findings)
            $f[0].Id | Should -Be 'admin-task-list-incomplete'
            $f[0].Advice | Should -Match "In an ADMIN window you open yourself: $($script:ShellPattern) .*Register-HaltLaunchTasks\.ps1'"
            Mock -ModuleName HaltLaunch Get-HLAdminTaskList {
                [pscustomobject]@{ Collected = (Get-Date).AddDays(-30); Complete = $true; Problems = @(); Tasks = @() }
            }
            $f = @((InModuleScope HaltLaunch { Get-HLSystemScanTaskList -Live @() }).Findings)
            $f[0].Id | Should -Be 'admin-task-list-stale'
            $f[0].Advice | Should -Match 'Register-HaltLaunchTasks\.ps1'''
        }
    }
}
