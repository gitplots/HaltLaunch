# The add-ons on Linux and macOS: what the catalog says there, how each one is looked for, and
# where its programs are. The system is a stand-in (Get-HLPlatform), so this runs everywhere.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Data = Join-Path $TestDrive 'data'
    $null = New-Item -ItemType Directory -Path $script:Data -Force
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }

    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
    function Get-Addon([string]$Id) { InModuleScope HaltLaunch -Parameters @{ I = $Id } { param($I) Get-HLAddon -Id $I } }
}

Describe 'The add-on catalog on <System>' -ForEach @(@{ System = 'Linux' }, @{ System = 'MacOS' }) {
    BeforeEach { Use-TestPlatform $System }

    It 'has every add-on but one: Virtual machines is for Windows only (it uses Hyper-V)' {
        $ids = @(InModuleScope HaltLaunch { Get-HLAddon } | ForEach-Object { $_.id })
        $ids | Should -Be @('basic', 'known-problem-lookups', 'package-protection', 'python-tools', 'online-lookups', 'clamav', 'malware-patterns', 'program-abilities', 'safe-box', 'image-scan', 'email-alerts', 'background-watching')
        { Get-Addon 'virtual-machines' } | Should -Throw "*Unknown add-on*"
    }
    It 'never shows the parts that are only notes for the loader' {
        foreach ($addon in @(InModuleScope HaltLaunch { Get-HLAddon })) {
            $addon.PSObject.Properties['unix'] | Should -BeNullOrEmpty
            $addon.PSObject.Properties['systems'] | Should -BeNullOrEmpty
        }
    }
    It 'speaks of this system, not of Windows, in every text a person reads' {
        foreach ($addon in @(InModuleScope HaltLaunch { Get-HLAddon })) {
            $ways = if ($addon.PSObject.Properties['ways']) { @($addon.ways | ForEach-Object { "$($_.name) $($_.gives)" }) } else { @() }
            $text = @([string]$addon.lets, [string]$addon.givesUp) + $ways + @($addon.setup | ForEach-Object { [string]$_.command }) + @($addon.checks | ForEach-Object { [string]$_.adds })
            ($text -join ' ') | Should -Not -MatchExactly 'Windows|Start menu|\bthis PC\b|the PC\b|SYSTEM|winget|Git Bash|Hyper-V|Security log|administrator window' -Because "$($addon.id) is read on $System"
        }
    }
    It 'Background watching is your own tasks, with no administrator step; the admin audit is a separate choice' {
        $a = Get-Addon 'background-watching'
        $a.admin | Should -BeFalse
        @($a.setup).Count | Should -Be 1
        $a.setup[0].command | Should -Be '.\setup\Register-HaltLaunchUserTasks.ps1'
        $a.setup[0].admin | Should -BeFalse
        $a.remove[0].command | Should -Be '.\setup\Register-HaltLaunchUserTasks.ps1 -Unregister'
        $a.givesUp | Should -Match 'which you start yourself with sudo'
    }
    It 'Safe box is Docker only, a program the person installs, with no step of HaltLaunch''s own' {
        $a = Get-Addon 'safe-box'
        @($a.ways).Count | Should -Be 1
        $a.ways[0].command | Should -Be 'docker'
        $a.ways[0].link | Should -Match '^https://docs\.docker\.com/'
        @($a.setup).Count | Should -Be 0
        $a.admin | Should -BeFalse
        $a.restart | Should -BeFalse
    }
    It 'Python tools need python3, and the pinned versions are still filled in' {
        (Get-Addon 'python-tools').needs.command | Should -Be 'python3'
        (Get-Addon 'python-tools').installs.version | Should -Match 'pip-audit \d'
        (Get-Addon 'known-problem-lookups').installs.from | Should -Be "its maker's GitHub releases"
        (Get-Addon 'known-problem-lookups').installs.version | Should -Match '^\d+\.\d+'
    }
}

Describe 'The catalog on Windows is unchanged by the Linux and macOS texts' {
    It 'still has every add-on with the Windows steps' {
        Use-TestPlatform 'Windows'
        @(InModuleScope HaltLaunch { Get-HLAddon }).Count | Should -Be 13
        (Get-Addon 'background-watching').setup[0].command | Should -Be '.\setup\Register-HaltLaunchTasks.ps1'
        (Get-Addon 'safe-box').ways.Count | Should -Be 2
        (Get-Addon 'python-tools').needs.command | Should -Be 'python'
        (Get-Addon 'basic').PSObject.Properties['unix'] | Should -BeNullOrEmpty
    }
    It 'keeps one catalog per system apart in the same session' {
        Use-TestPlatform 'Linux'
        @(InModuleScope HaltLaunch { Get-HLAddon }).Count | Should -Be 12
        Use-TestPlatform 'Windows'
        @(InModuleScope HaltLaunch { Get-HLAddon }).Count | Should -Be 13
        Use-TestPlatform 'Linux'
        (Get-Addon 'safe-box').ways.Count | Should -Be 1
    }
}

Describe 'Where the add-ons'' programs are on Linux and macOS' {
    BeforeEach { Use-TestPlatform 'Linux' }

    It 'the private Python folder uses bin and no .exe' {
        $sep = [IO.Path]::DirectorySeparatorChar
        (InModuleScope HaltLaunch { Get-HLModelScanPath }) | Should -Be (@($script:Data, 'venv', 'bin', 'modelscan') -join $sep)
        InModuleScope HaltLaunch { Get-HLPipAuditPath } | Should -BeNullOrEmpty
        $bin = Join-Path (Join-Path $script:Data 'venv') 'bin'
        $null = New-Item -ItemType Directory -Path $bin -Force
        Set-Content -LiteralPath (Join-Path $bin 'pip-audit') -Value 'x'
        (InModuleScope HaltLaunch { Get-HLPipAuditPath }) | Should -Be (Join-Path $bin 'pip-audit')
    }
    It 'on Windows it is still Scripts and .exe' {
        Use-TestPlatform 'Windows'
        (InModuleScope HaltLaunch { Get-HLModelScanPath }) | Should -Match 'venv.Scripts.modelscan\.exe$'
    }
    It 'OSV-Scanner is the copy in HaltLaunch''s data folder when it is not on PATH' {
        Mock -ModuleName HaltLaunch Get-Command { } -ParameterFilter { $Name -eq 'osv-scanner' }
        InModuleScope HaltLaunch { Get-HLOsvScannerPath } | Should -BeNullOrEmpty
        $tools = Join-Path $script:Data 'tools'
        $null = New-Item -ItemType Directory -Path $tools -Force
        Set-Content -LiteralPath (Join-Path $tools 'osv-scanner') -Value 'x'
        (InModuleScope HaltLaunch { Get-HLOsvScannerPath }) | Should -Be (Join-Path $tools 'osv-scanner')
    }
    It 'ClamAV is looked for without .exe, in HaltLaunch''s folder and then on PATH, and never in a Windows folder' {
        Mock -ModuleName HaltLaunch Get-Command { [pscustomobject]@{ Source = '/usr/bin/clamscan' } } -ParameterFilter { $Name -eq 'clamscan' }
        Mock -ModuleName HaltLaunch Get-Command { } -ParameterFilter { $Name -eq 'freshclam' }
        (InModuleScope HaltLaunch { Get-HLClamAvProgram -Name clamscan }) | Should -Be '/usr/bin/clamscan'
        InModuleScope HaltLaunch { Get-HLClamAvProgram -Name freshclam } | Should -BeNullOrEmpty
        InModuleScope HaltLaunch { Get-HLClamAvSystemFolder } | Should -BeNullOrEmpty
        $bin = Join-Path (Join-Path $script:Data 'clamav') 'bin'
        $null = New-Item -ItemType Directory -Path $bin -Force
        Set-Content -LiteralPath (Join-Path $bin 'clamscan') -Value 'x'
        (InModuleScope HaltLaunch { Get-HLClamAvProgram -Name clamscan }) | Should -Be (Join-Path $bin 'clamscan')
    }
}

Describe 'Looking for an add-on on Linux and macOS' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        function Get-Probe([string]$Id) { InModuleScope HaltLaunch -Parameters @{ I = $Id } { param($I) Get-HLAddonProbe -Id $I } }
    }

    It 'Background watching is complete when every task file is in place, and a trace when some are' {
        $script:Tasks = @([pscustomobject]@{ Name = 'a'; State = 'in place' }, [pscustomobject]@{ Name = 'b'; State = 'in place' })
        Mock -ModuleName HaltLaunch Get-HLUserTaskState { $script:Tasks }
        (Get-Probe 'background-watching').Complete | Should -BeTrue
        $script:Tasks = @([pscustomobject]@{ Name = 'a'; State = 'in place' }, [pscustomobject]@{ Name = 'b'; State = 'missing' })
        $p = Get-Probe 'background-watching'
        $p.Complete | Should -BeFalse
        $p.Trace | Should -BeTrue
        $p.Missing[0] | Should -Be '1 of the 2 background task file(s) are not in place.'
        $script:Tasks = @([pscustomobject]@{ Name = 'a'; State = 'missing' })
        (Get-Probe 'background-watching').Trace | Should -BeFalse
    }
    It 'Background watching does not depend on the admin audit, which is a separate choice' {
        Mock -ModuleName HaltLaunch Get-HLUserTaskState { [pscustomobject]@{ Name = 'a'; State = 'in place' } }
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { throw 'must not be asked' }
        (Get-Probe 'background-watching').Complete | Should -BeTrue
    }
    It 'Safe box is Docker, and the missing line does not name Windows Sandbox' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false } -ParameterFilter { $Name -eq 'docker' }
        $p = Get-Probe 'safe-box'
        $p.Complete | Should -BeFalse
        $p.Missing | Should -Be @('Docker was not found.')
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -eq 'docker' }
        (Get-Probe 'safe-box').Complete | Should -BeTrue
    }
    It 'ClamAV can be looked for without an error, and needs the program and its definitions' {
        Mock -ModuleName HaltLaunch Get-Command { } -ParameterFilter { $Name -in 'clamscan', 'freshclam' }
        $p = Get-Probe 'clamav'
        $p.Complete | Should -BeFalse
        $p.Missing.Count | Should -Be 2
    }
    It 'every add-on of the catalog can be looked for' {
        Mock -ModuleName HaltLaunch Get-HLUserTaskState { }
        Mock -ModuleName HaltLaunch Test-HLSecret { $false }
        foreach ($id in @(InModuleScope HaltLaunch { Get-HLAddon } | ForEach-Object { $_.id })) {
            { Get-Probe $id } | Should -Not -Throw -Because $id
        }
    }
}

Describe 'The line a person types to install a program with their package manager' {
    BeforeAll {
        function Get-Line([string]$System, [string[]]$Found, [hashtable]$Package = @{ Default = 'clamav'; apt = 'clamav clamav-freshclam' }) {
            $script:TestPlatform = $System; $script:Found = $Found
            Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $Name -in $script:Found }
            InModuleScope HaltLaunch -Parameters @{ P = $Package } { param($P) Get-HLSystemPackageLine -Package $P }
        }
    }
    It 'on <System> with <Found> it is: <Line>' -ForEach @(
        @{ System = 'Linux'; Found = @('apt-get'); Line = 'sudo apt-get install clamav clamav-freshclam' }
        @{ System = 'Linux'; Found = @('dnf'); Line = 'sudo dnf install clamav' }
        @{ System = 'Linux'; Found = @('pacman'); Line = 'sudo pacman -S clamav' }
        @{ System = 'Linux'; Found = @('zypper'); Line = 'sudo zypper install clamav' }
        @{ System = 'Linux'; Found = @('brew', 'apt-get'); Line = 'sudo apt-get install clamav clamav-freshclam' }
        @{ System = 'MacOS'; Found = @('brew'); Line = 'brew install clamav' }
    ) {
        (Get-Line $System $Found).Line | Should -Be $Line
    }
    It 'gives nothing when no known package manager is there' {
        Get-Line 'Linux' @() | Should -BeNullOrEmpty
    }
    It 'never builds a line from a name that is more than a package name' {
        Get-Line 'Linux' @('apt-get') @{ Default = 'clamav; rm -rf ~' } | Should -BeNullOrEmpty
    }
}
