# setup/Install-HaltLaunchApp.ps1 on Linux and macOS: the haltlaunch command, the menu entry and the
# record. The script is told which system to describe (-System) and every folder is under $TestDrive,
# so the same tests run on Windows too. Nothing outside $TestDrive is written.

BeforeDiscovery {
    # The install script refuses an administrator window (and root), so the tests that run it need a normal one.
    $script:Elevated = if ([IO.Path]::DirectorySeparatorChar -eq '\') { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } else { [Environment]::UserName -eq 'root' }
}

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Script = Join-Path $script:Root (Join-Path 'setup' 'Install-HaltLaunchApp.ps1')
    $script:Launcher = Join-Path $script:Root 'start-haltlaunch.sh'

    function Get-TestArgument {
        param([string]$System = 'Linux', [string]$Source = $script:Source)
        @{
            System = $System; SourceRoot = $Source
            InstallRoot = (Join-Path $TestDrive 'opt'); BinPath = (Join-Path $TestDrive 'bin')
            MenuPath = (Join-Path $TestDrive 'menu'); RecordPath = (Join-Path $TestDrive (Join-Path 'data' 'install.json'))
            Confirm = $false
        }
    }
    function Add-TestSource {
        # A small stand-in for an unpacked download: the files the script needs, and no .git folder.
        param([string]$Path)
        foreach ($file in 'HaltLaunch/HaltLaunch.psd1', 'app/Start-HaltLaunchMenu.ps1', 'setup/Start-HaltLaunchSetup.ps1', 'docs/addons/a.md', 'docs/reference/b.md', 'docs/glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'start-haltlaunch.sh') {
            $full = Join-Path $Path $file
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force
            Set-Content -LiteralPath $full -Value 'x'
        }
        Copy-Item -LiteralPath (Join-Path $script:Root (Join-Path 'app' 'HaltLaunchApp.psd1')) -Destination (Join-Path $Path 'app')
    }
}

Describe 'the app install script on Linux and macOS' {
    BeforeEach {
        foreach ($name in 'opt', 'bin', 'menu', 'data', 'src') { $path = Join-Path $TestDrive $name; if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force } }
        $script:Source = Join-Path $TestDrive 'src'
        Add-TestSource -Path $script:Source
    }

    It 'with -WhatIf it lists what it would write and writes nothing' -Skip:$script:Elevated {
        $arguments = Get-TestArgument; $arguments.Remove('Confirm'); $arguments['WhatIf'] = $true
        $out = @(& $script:Script @arguments) -join "`n"
        $out | Should -Match '(?m)^  command    .*haltlaunch'
        $out | Should -Match '(?m)^  menu entry .*haltlaunch\.desktop'
        $out | Should -Match 'Not changed: your shell start-up files, your PATH'
        $out | Should -Match 'Nothing was changed\.'
        foreach ($name in 'opt', 'bin', 'menu', 'data') { Test-Path -LiteralPath (Join-Path $TestDrive $name) | Should -BeFalse }
    }

    It 'copies the program, and writes the command, the menu entry and the record' -Skip:$script:Elevated {
        $arguments = Get-TestArgument
        $out = @(& $script:Script @arguments) -join "`n"
        $out | Should -Match 'is installed\. Type haltlaunch in a terminal'
        foreach ($file in 'HaltLaunch/HaltLaunch.psd1', 'app/Start-HaltLaunchMenu.ps1', 'docs/addons/a.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'start-haltlaunch.sh') {
            Test-Path -LiteralPath (Join-Path $arguments.InstallRoot $file) -PathType Leaf | Should -BeTrue
        }
        $command = Get-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Raw
        $command | Should -Not -Match "`r"
        @($command -split "`n")[0] | Should -Be '#!/bin/sh'
        $command | Should -Match 'Written by HaltLaunch'
        $command | Should -Match "(?m)^exec '[^']+' -NoProfile -File '[^']*Start-HaltLaunchMenu\.ps1' `"\`$@`"$"
        $command | Should -Not -Match 'sudo|curl|wget'
        $entry = Get-Content -LiteralPath (Join-Path $arguments.MenuPath 'haltlaunch.desktop') -Raw
        $entry | Should -Match '(?m)^\[Desktop Entry\]$'
        $entry | Should -Match '(?m)^Name=HaltLaunch$'
        $entry | Should -Match '(?m)^Terminal=true$'
        $entry | Should -Match '(?m)^Exec=".*haltlaunch"$'
        $record = Get-Content -LiteralPath $arguments.RecordPath -Raw | ConvertFrom-Json
        $record.mode | Should -Be 'Copy'
        $record.root | Should -Be ([IO.Path]::GetFullPath($arguments.InstallRoot))
    }

    It 'on macOS the entry is HaltLaunch.command, the same three lines as the command' -Skip:$script:Elevated {
        $arguments = Get-TestArgument -System 'MacOS'
        $null = & $script:Script @arguments
        $entry = Join-Path $arguments.MenuPath 'HaltLaunch.command'
        (Get-Content -LiteralPath $entry -Raw) | Should -Be (Get-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Raw)
        Test-Path -LiteralPath (Join-Path $arguments.MenuPath 'haltlaunch.desktop') | Should -BeFalse
    }

    It 'a git checkout is used in place: nothing is copied' -Skip:$script:Elevated {
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Source '.git')
        $arguments = Get-TestArgument
        $out = @(& $script:Script @arguments) -join "`n"
        $out | Should -Match 'in place: nothing is copied'
        Test-Path -LiteralPath $arguments.InstallRoot | Should -BeFalse
        (Get-Content -LiteralPath $arguments.RecordPath -Raw | ConvertFrom-Json).mode | Should -Be 'InPlace'
        (Get-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Raw) | Should -Match ([regex]::Escape((Join-Path $script:Source (Join-Path 'app' 'Start-HaltLaunchMenu.ps1'))))
    }

    It 'a path with an apostrophe cannot break out of the quotes in the command' -Skip:$script:Elevated {
        $odd = Join-Path $TestDrive "sr'c"
        Add-TestSource -Path $odd
        $null = New-Item -ItemType Directory -Path (Join-Path $odd '.git')
        $arguments = Get-TestArgument -Source $odd
        $null = & $script:Script @arguments
        (Get-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Raw) | Should -Match "sr'\\''c"
        Remove-Item -LiteralPath $odd -Recurse -Force
    }

    It 'refuses to replace a haltlaunch file it did not write, and changes nothing' -Skip:$script:Elevated {
        $arguments = Get-TestArgument
        $null = New-Item -ItemType Directory -Path $arguments.BinPath -Force
        Set-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Value 'my own script'
        { & $script:Script @arguments } | Should -Throw '*HaltLaunch did not write it*'
        (Get-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Raw).Trim() | Should -Be 'my own script'
        Test-Path -LiteralPath $arguments.InstallRoot | Should -BeFalse
        Test-Path -LiteralPath $arguments.RecordPath | Should -BeFalse
    }

    It 'says so when the command folder is not on the PATH, and does not touch a shell file' -Skip:$script:Elevated {
        $arguments = Get-TestArgument
        $out = @(& $script:Script @arguments) -join "`n"
        $out | Should -Match 'is not on your PATH'
        $out | Should -Match 'HaltLaunch does not change your shell''s files'
    }

    It 'refuses a folder that is not HaltLaunch' -Skip:$script:Elevated {
        $arguments = Get-TestArgument -Source (Join-Path $TestDrive 'menu')
        $null = New-Item -ItemType Directory -Path $arguments.SourceRoot -Force
        { & $script:Script @arguments } | Should -Throw '*is not a HaltLaunch folder*'
    }

    Context 'removal' {
        It 'removes what it wrote and leaves a file it did not write' -Skip:$script:Elevated {
            $arguments = Get-TestArgument
            $null = & $script:Script @arguments
            $mine = Join-Path $arguments.InstallRoot 'my-notes.txt'
            Set-Content -LiteralPath $mine -Value 'keep'
            $out = @(& $script:Script @arguments -Uninstall) -join "`n"
            $out | Should -Match 'were removed'
            Test-Path -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $arguments.MenuPath 'haltlaunch.desktop') | Should -BeFalse
            Test-Path -LiteralPath $arguments.RecordPath | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $arguments.InstallRoot 'HaltLaunch') | Should -BeFalse
            Test-Path -LiteralPath $mine | Should -BeTrue -Because 'the person''s own file in that folder is not HaltLaunch''s to delete'
        }
        It 'run from inside the copied folder, it removes everything in it and says the empty folder was left' -Skip:$script:Elevated {
            $arguments = Get-TestArgument
            $null = & $script:Script @arguments
            Push-Location -LiteralPath $arguments.InstallRoot
            try { $out = @(& $script:Script @arguments -Uninstall) -join "`n" } finally { Pop-Location }
            $out | Should -Match 'were removed'
            Test-Path -LiteralPath (Join-Path $arguments.InstallRoot 'HaltLaunch') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') | Should -BeFalse
            if (Test-Path -LiteralPath $arguments.InstallRoot) { $out | Should -Match 'The empty folder .* was left, because a window is open in it' }
        }
        It 'never removes a haltlaunch file that somebody else wrote' -Skip:$script:Elevated {
            $arguments = Get-TestArgument
            $null = & $script:Script @arguments
            Set-Content -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') -Value 'replaced by the person'
            $out = @(& $script:Script @arguments -Uninstall) -join "`n"
            $out | Should -Match 'left alone .*haltlaunch\s+\(HaltLaunch did not write it\)'
            Test-Path -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') | Should -BeTrue
        }
        It 'in place, removal leaves the project folder alone' -Skip:$script:Elevated {
            $null = New-Item -ItemType Directory -Path (Join-Path $script:Source '.git')
            $arguments = Get-TestArgument
            $null = & $script:Script @arguments
            $null = & $script:Script @arguments -Uninstall
            Test-Path -LiteralPath (Join-Path $script:Source (Join-Path 'HaltLaunch' 'HaltLaunch.psd1')) | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $arguments.BinPath 'haltlaunch') | Should -BeFalse
        }
        It 'says there is nothing to remove when nothing is installed' -Skip:$script:Elevated {
            $arguments = Get-TestArgument
            (@(& $script:Script @arguments -Uninstall) -join "`n") | Should -Match 'nothing: HaltLaunch is not installed for this account'
        }
    }
}

Describe 'start-haltlaunch.sh' {
    BeforeAll { $script:Text = [IO.File]::ReadAllText($script:Launcher) }

    It 'is a shell script with Unix line endings' {
        $script:Text | Should -Not -Match "`r"
        @($script:Text -split "`n")[0] | Should -Be '#!/bin/sh'
    }
    It 'is marked executable in git' {
        $git = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $git -or -not (Test-Path -LiteralPath (Join-Path $script:Root '.git'))) { Set-ItResult -Skipped -Because 'this is not a git checkout'; return }
        $line = [string](& $git.Source -C $script:Root ls-files -s -- start-haltlaunch.sh)
        if (-not $line) { Set-ItResult -Skipped -Because 'git does not list the file here'; return }
        $line | Should -Match '^100755 '
    }
    It 'downloads nothing, never uses sudo, and refuses root' {
        $code = @($script:Text -split "`n" | Where-Object { $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*echo ' }) -join "`n"
        $code | Should -Not -Match '\b(curl|wget|sudo|su|eval|apt|dnf|brew)\b'
        $script:Text | Should -Match 'id -u\)" = "0"'
    }
    It 'says where to get PowerShell when it is missing, and changes nothing' {
        $script:Text | Should -Match 'command -v pwsh'
        $script:Text | Should -Match 'https://learn\.microsoft\.com/powershell/scripting/install/installing-powershell'
        $script:Text | Should -Match 'Nothing was changed\.'
    }
    It 'starts only HaltLaunch''s own two scripts' {
        @([regex]::Matches($script:Text, '(?m)^\s*exec pwsh -NoProfile -File "\$here/([^"]+)"') | ForEach-Object { $_.Groups[1].Value }) | Should -Be @('app/Start-HaltLaunchMenu.ps1', 'setup/Start-HaltLaunchSetup.ps1')
    }
}
