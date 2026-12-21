BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    function Get-TestDefinition([string]$Id, [string]$Name, [string[]]$Folders, [string[]]$Commands, [string]$AppPattern) {
        [pscustomobject]@{ Id = $Id; Name = $Name; Folders = @($Folders); Commands = @($Commands); AppPattern = $AppPattern }
    }

    function Get-TestProgram([string]$Name, [string]$InstallLocation = '', [string]$UninstallString = '', [string]$DisplayIcon = '') {
        [pscustomobject]@{ Name = $Name; InstallLocation = $InstallLocation; UninstallString = $UninstallString; DisplayIcon = $DisplayIcon; InstallDate = '' }
    }
}

Describe 'Get-HLPackageManagerDefinition' {
    It 'covers Zero Install, Scoop, Chocolatey and pipx, and not winget, npm or pip' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $d = InModuleScope HaltLaunch { @(Get-HLPackageManagerDefinition) }
        @($d.Id) | Should -Be @('zero-install', 'scoop', 'chocolatey', 'pipx')
        foreach ($one in $d) {
            @($one.Folders).Count | Should -BeGreaterThan 0
            @($one.Commands).Count | Should -BeGreaterThan 0
            @($one.Folders | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count | Should -Be 0
        }
        @($d.Commands) | Should -Not -Contain 'winget.exe'
        @($d.Commands) | Should -Not -Contain 'npm.cmd'
        @($d.Commands) | Should -Not -Contain 'pip.exe'
    }

    It 'looks for the Zero Install cache in ProgramData and the user profile' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $zero = InModuleScope HaltLaunch { @(Get-HLPackageManagerDefinition) | Where-Object Id -eq 'zero-install' }
        @($zero.Folders) | Should -Contain (Join-Path $env:ProgramData '0install.net')
        @($zero.Folders) | Should -Contain (Join-Path $env:APPDATA '0install.net')
    }
}

Describe 'Get-HLPathDirectory' {
    It 'returns existing folders once each' {
        $dirs = InModuleScope HaltLaunch { @(Get-HLPathDirectory) }
        $dirs.Count | Should -BeGreaterThan 0
        foreach ($dir in $dirs) { Test-Path -LiteralPath $dir -PathType Container | Should -BeTrue }
        @($dirs | ForEach-Object { $_.TrimEnd('\', '/') } | Group-Object -CaseSensitive | Where-Object Count -gt 1).Count | Should -Be 0
    }
}

Describe 'Get-HLPackageManagerFinding' {
    BeforeAll {
        $script:Root = Join-Path $TestDrive 'pm'
        $script:PathDir = Join-Path $script:Root 'bin'
        $null = New-Item -ItemType Directory -Path $script:PathDir -Force
        Mock -ModuleName HaltLaunch Get-HLPathDirectory { @($script:PathDir) }
        Mock -ModuleName HaltLaunch Get-HLPackageManagerDefinition { $script:Definitions }
    }

    It 'is green when nothing is found, and says what is expected' {
        $script:Definitions = @(
            Get-TestDefinition 'scoop' 'Scoop' @((Join-Path $script:Root 'no-scoop')) @('scoop.cmd') 'apps\*'
            Get-TestDefinition 'pipx' 'pipx' @((Join-Path $script:Root 'no-pipx')) @('pipx.exe') 'venvs\*'
        )
        $f = @(InModuleScope HaltLaunch { Get-HLPackageManagerFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'Scoop, pipx'
        $f[0].Detail | Should -BeLike "*Expected and not flagged: $(InModuleScope HaltLaunch { Get-HLExpectedInstallerText })."
    }

    It 'is amber for a folder that exists, listing what was installed and when' {
        $zero = Join-Path $script:Root '0install.net'
        $impl = Join-Path $zero 'implementations\sha256new_ABC'
        $null = New-Item -ItemType Directory -Path $impl -Force
        Set-Content -LiteralPath (Join-Path $impl 'SomeApp.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $impl 'helper.dll') -Value 'x'
        (Get-Item -LiteralPath $zero).CreationTime = [datetime]'2026-12-13 10:45:51'

        $script:Definitions = @(
            Get-TestDefinition 'zero-install' 'Zero Install (0install)' @($zero) @('0install.exe') 'implementations\*\*.exe'
            Get-TestDefinition 'scoop' 'Scoop' @((Join-Path $script:Root 'no-scoop')) @('scoop.cmd') 'apps\*'
        )
        $f = @(InModuleScope HaltLaunch { Get-HLPackageManagerFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'package-manager-zero-install'
        $f[0].Title | Should -Match 'Zero Install'
        $f[0].Title | Should -Match '2026-12-13 10:45'
        $f[0].Detail | Should -Match ([regex]::Escape($zero))
        $f[0].Detail | Should -Match 'created 2026-12-13 10:45'
        $f[0].Detail | Should -Match 'SomeApp\.exe \(\d{4}-\d\d-\d\d \d\d:\d\d\)'
        $f[0].Detail | Should -Not -Match 'helper\.dll'
    }

    It 'is amber for a command found on PATH even with no folder' {
        Set-Content -LiteralPath (Join-Path $script:PathDir 'choco.exe') -Value 'x'
        $script:Definitions = @(
            Get-TestDefinition 'chocolatey' 'Chocolatey' @((Join-Path $script:Root 'no-choco')) @('choco.exe') 'lib\*'
        )
        $f = @(InModuleScope HaltLaunch { Get-HLPackageManagerFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'package-manager-chocolatey'
        $f[0].Detail | Should -Match 'on PATH: .*choco\.exe \(created \d{4}-\d\d-\d\d'
        $f[0].Detail | Should -Match 'installed through it: nothing found'
    }

    It 'gives one amber finding per manager and lists app folders' {
        $scoop = Join-Path $script:Root 'scoop'
        $pipx = Join-Path $script:Root 'pipx'
        $null = New-Item -ItemType Directory -Path (Join-Path $scoop 'apps\7zip'), (Join-Path $scoop 'apps\jq'), (Join-Path $pipx 'venvs\black') -Force
        $script:Definitions = @(
            Get-TestDefinition 'scoop' 'Scoop' @($scoop) @('scoop.cmd') 'apps\*'
            Get-TestDefinition 'pipx' 'pipx' @($pipx) @('pipx.exe') 'venvs\*'
        )
        $f = @(InModuleScope HaltLaunch { Get-HLPackageManagerFinding })
        @($f.Id) | Should -Be @('package-manager-scoop', 'package-manager-pipx')
        @($f | Where-Object Severity -ne 'Amber').Count | Should -Be 0
        $f[0].Detail | Should -Match '7zip \('
        $f[0].Detail | Should -Match 'jq \('
        $f[1].Detail | Should -Match 'black \('
    }

    It 'uses ids that lockdown-audit -Accept takes' {
        $script:Definitions = @(Get-TestDefinition 'scoop' 'Scoop' @((Join-Path $script:Root 'scoop')) @('scoop.cmd') 'apps\*')
        $f = @(InModuleScope HaltLaunch { Get-HLPackageManagerFinding })
        $f[0].Id | Should -Match '^[a-z0-9][a-z0-9-]*$'
    }
}

Describe 'Get-HLProgramsFolderFinding' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Programs = Join-Path $TestDrive 'AppData\Local\Programs'
        $script:Missing = Join-Path $TestDrive 'AppData\Roaming\Programs'
        Mock -ModuleName HaltLaunch Get-HLUserProgramsRoot { @($script:Programs, $script:Missing) }
        Mock -ModuleName HaltLaunch Get-HLInstalledProgram { $script:Installed }

        foreach ($name in 'Ollama', 'Microsoft VS Code', 'Python\Python312', 'Tool By Icon') {
            $dir = Join-Path $script:Programs $name
            $null = New-Item -ItemType Directory -Path $dir -Force
            Set-Content -LiteralPath (Join-Path $dir 'app.exe') -Value 'x'
        }
        $script:Installed = @(
            Get-TestProgram 'Ollama version 0.40.22' -InstallLocation "$script:Programs\Ollama\"
            Get-TestProgram 'Microsoft Visual Studio Code (User)' -UninstallString """$script:Programs\Microsoft VS Code\unins000.exe"""
            Get-TestProgram 'Python 3.12.10 (64-bit)' -UninstallString '"C:\Users\x\AppData\Local\Package Cache\{b6ce}\python-3.12.10-amd64.exe"  /uninstall'
            Get-TestProgram 'Something Else' -DisplayIcon "$script:Programs\Tool By Icon\app.exe,0"
            Get-TestProgram ''
        )
    }

    It 'is green when every folder matches by path or by name' {
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match '4 of 4 folder'
        $f[0].Detail | Should -Match 'Ollama \(path\)'
        $f[0].Detail | Should -Match 'Microsoft VS Code \(path\)'
        $f[0].Detail | Should -Match 'Tool By Icon \(path\)'
        $f[0].Detail | Should -Match 'Python \(name only: Python 3\.12\.10 \(64-bit\)\)'
    }

    It 'is amber for a folder with files and no entry, with its dates and programs' {
        $orphan = Join-Path $script:Programs 'Mystery App!'
        $null = New-Item -ItemType Directory -Path (Join-Path $orphan 'bin') -Force
        Set-Content -LiteralPath (Join-Path $orphan 'bin\mystery.exe') -Value 'x'
        (Get-Item -LiteralPath $orphan).CreationTime = [datetime]'2026-11-02 08:30:00'

        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $amber = @($f | Where-Object Severity -eq 'Amber')
        $amber.Count | Should -Be 1
        $amber[0].Id | Should -Be 'programs-folder-mystery-app'
        $amber[0].Title | Should -Match 'Mystery App!'
        $amber[0].Detail | Should -Match ([regex]::Escape($orphan))
        $amber[0].Detail | Should -Match 'created 2026-11-02 08:30'
        $amber[0].Detail | Should -Match 'mystery\.exe'
        @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
        Remove-Item -LiteralPath $orphan -Recurse -Force
    }

    It 'does not match a folder to an entry for a sibling with a longer name' {
        $orphan = Join-Path $script:Programs 'Oll'
        $null = New-Item -ItemType Directory -Path $orphan -Force
        Set-Content -LiteralPath (Join-Path $orphan 'x.exe') -Value 'x'
        $script:Installed = @(Get-TestProgram 'Unrelated' -InstallLocation "$script:Programs\Ollama\")

        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        @($f | Where-Object Severity -eq 'Amber' | ForEach-Object Id) | Should -Contain 'programs-folder-oll'
        Remove-Item -LiteralPath $orphan -Recurse -Force
    }

    It 'is NOT CHECKED (gap) when the Programs folder cannot be listed, not "every folder matches"' {
        $f = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Programs } {
                Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq $Root }
                Get-HLProgramsFolderFinding
            })
        $gap = @($f | Where-Object Severity -eq 'Gap')
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'could not be listed'
    }

    It 'is NOT CHECKED (gap), not "empty", when a folder inside Programs cannot be listed' {
        $folder = Join-Path $script:Programs 'Locked App'
        $null = New-Item -ItemType Directory -Path $folder -Force
        try {
            $f = @(InModuleScope HaltLaunch -Parameters @{ LockedPath = $folder } {
                    Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq $LockedPath }
                    Get-HLProgramsFolderFinding
                })
            @($f | Where-Object { $_.Severity -eq 'Gap' -and $_.Detail -match 'Locked App' }).Count | Should -Be 1
            @($f | Where-Object { $_.Title -match 'empty folder' }).Count | Should -Be 0
        }
        finally { Remove-Item -LiteralPath $folder -Recurse -Force }
    }

    It 'gives no gap when every folder can be listed' {
        @((InModuleScope HaltLaunch { Get-HLProgramsFolderFinding }) | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'reports empty leftover folders as info, not amber' {
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Programs 'Common'), (Join-Path $script:Programs 'gone-app\sub') -Force
        $script:Installed = @(
            Get-TestProgram 'Ollama' -InstallLocation "$script:Programs\Ollama"
            Get-TestProgram 'VS Code' -InstallLocation "$script:Programs\Microsoft VS Code\"
            Get-TestProgram 'Python 3.12' -InstallLocation ''
            Get-TestProgram 'Tool' -InstallLocation "$script:Programs\Tool By Icon"
        )
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 0
        $info = @($f | Where-Object Severity -eq 'Info')
        $info.Count | Should -Be 1
        $info[0].Title | Should -Match '^2 empty folder'
        $info[0].Detail | Should -Match 'Common'
        $info[0].Detail | Should -Match 'gone-app'
        @($f | Where-Object Severity -eq 'Green').Count | Should -Be 1
    }

    It 'is green when there is no Programs folder at all' {
        Mock -ModuleName HaltLaunch Get-HLUserProgramsRoot { @($script:Missing) }
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
    }
}
