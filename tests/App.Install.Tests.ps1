BeforeDiscovery {
    # The install script refuses an administrator window (and root), so the tests that run it need a normal one.
    $script:Elevated = if ([IO.Path]::DirectorySeparatorChar -eq '\') { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } else { [Environment]::UserName -eq 'root' }
}

BeforeAll {
    $script:Installer = Join-Path $PSScriptRoot '..\setup\Install-HaltLaunchApp.ps1'
    $script:ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

    # A small stand-in for the project (or for the ISO when -Git is left out).
    function Get-TestSource {
        param([string]$Name, [switch]$Git, [switch]$Mark)
        $root = Join-Path $TestDrive $Name
        foreach ($folder in 'HaltLaunch', 'app\Assets', 'setup') { $null = New-Item -ItemType Directory -Path (Join-Path $root $folder) -Force }
        Set-Content -LiteralPath (Join-Path $root 'HaltLaunch\HaltLaunch.psd1') -Value "@{ ModuleVersion = '0.1.0' }"
        Set-Content -LiteralPath (Join-Path $root 'app\HaltLaunchApp.psd1') -Value "@{ ModuleVersion = '9.8.7' }"
        Set-Content -LiteralPath (Join-Path $root 'app\Start-HaltLaunchApp.ps1') -Value '# entry'
        Copy-Item -LiteralPath (Join-Path $script:ProjectRoot 'app\Assets\haltlaunch.ico') -Destination (Join-Path $root 'app\Assets\haltlaunch.ico')
        Copy-Item -LiteralPath $script:Installer -Destination (Join-Path $root 'setup\Install-HaltLaunchApp.ps1')
        foreach ($folder in 'docs\addons', 'docs\reference') { $null = New-Item -ItemType Directory -Path (Join-Path $root $folder) -Force }
        Set-Content -LiteralPath (Join-Path $root 'docs\addons\one.md') -Value 'one'
        Set-Content -LiteralPath (Join-Path $root 'docs\reference\two.md') -Value 'two'
        Set-Content -LiteralPath (Join-Path $root 'docs\glossary.md') -Value 'words'
        Set-Content -LiteralPath (Join-Path $root 'README.md') -Value 'readme'
        Set-Content -LiteralPath (Join-Path $root 'Start HaltLaunch.cmd') -Value '@echo off'
        Set-Content -LiteralPath (Join-Path $root 'Open HaltLaunch.cmd') -Value '@echo off'
        foreach ($name in 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md') { Set-Content -LiteralPath (Join-Path $root $name) -Value 'text' }
        if ($Mark) {
            foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File) { Set-Content -LiteralPath $file.FullName -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3" }
        }
        if ($Git) { $null = New-Item -ItemType Directory -Path (Join-Path $root '.git') -Force }
        $root
    }

    function Get-TestPlace {
        param([string]$Name)
        $base = Join-Path $TestDrive $Name
        $place = @{
            InstallRoot   = Join-Path $base 'Programs\HaltLaunch'
            DesktopPath   = Join-Path $base 'Desktop'
            StartMenuPath = Join-Path $base 'StartMenu'
            RegistryPath  = "HKCU:\Software\HaltLaunchTest-$([guid]::NewGuid().ToString('N'))"
        }
        $null = New-Item -ItemType Directory -Path $place.DesktopPath, $place.StartMenuPath -Force
        $script:Keys.Add($place.RegistryPath)
        $place
    }

    function Test-Marked {
        param([string]$Path)
        [bool](Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
    }

    function Get-Shortcut {
        param([string]$Path)
        $shell = New-Object -ComObject WScript.Shell
        $shell.CreateShortcut($Path)
    }

    $script:Keys = New-Object System.Collections.Generic.List[string]
}

AfterAll {
    foreach ($key in $script:Keys) {
        if ($key -like 'HKCU:\Software\HaltLaunchTest-*' -and (Test-Path -LiteralPath $key)) { Remove-Item -LiteralPath $key -Recurse -Force }
    }
}

Describe 'setup\Install-HaltLaunchApp.ps1' {
    It 'refuses an administrator window, and says to use a normal one' -Skip:(-not $script:Elevated) {
        { & $script:Installer -WhatIf } | Should -Throw '*administrator window*normal PowerShell window*'
    }
    It 'parses, is for a normal user, and only ever allows local scripts (RemoteSigned) for the window it starts' {
        $text = Get-Content -LiteralPath $script:Installer -Raw
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors)
        @($errors).Count | Should -Be 0
        $text | Should -Not -Match '(?m)^#Requires -RunAsAdministrator'
        $text | Should -Not -Match '(?i)Bypass|Unrestricted|Set-ExecutionPolicy|-Verb\s+RunAs|Invoke-Expression|HKLM:'
        $flags = @([regex]::Matches($text, '(?i)-ExecutionPolicy\s+(\S+)'))
        $flags.Count | Should -BeGreaterThan 0
        foreach ($flag in $flags) { $flag.Groups[1].Value | Should -Be 'RemoteSigned' }
        $text | Should -Match 'Not changed: the PC''''s execution policy \(the shortcut allows local scripts for its own window only\), startup, services'
        $text | Should -Match 'SupportsShouldProcess'
    }

    It 'with -WhatIf lists what it would do and creates no file and no registry key' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-whatif'
        $place = Get-TestPlace -Name 'whatif'
        $out = & $script:Installer -SourceRoot $source @place -WhatIf
        ($out -join "`n") | Should -Match 'HaltLaunch\.lnk'
        ($out -join "`n") | Should -Match ([regex]::Escape($place.InstallRoot))
        Test-Path -LiteralPath $place.InstallRoot | Should -BeFalse
        @(Get-ChildItem -LiteralPath $place.DesktopPath -Force).Count | Should -Be 0
        @(Get-ChildItem -LiteralPath $place.StartMenuPath -Force).Count | Should -Be 0
        Test-Path -LiteralPath $place.RegistryPath | Should -BeFalse
    }

    It 'in a git checkout installs in place: two shortcuts to the project entry script, nothing copied' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-inplace' -Git
        $place = Get-TestPlace -Name 'inplace'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Test-Path -LiteralPath $place.InstallRoot | Should -BeFalse
        foreach ($folder in $place.DesktopPath, $place.StartMenuPath) {
            $link = Get-Shortcut (Join-Path $folder 'HaltLaunch.lnk')
            $link.TargetPath | Should -Match '\\WindowsPowerShell\\v1\.0\\powershell\.exe$'
            $link.Arguments | Should -Be ('-NoProfile -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File "{0}"' -f (Join-Path $source 'app\Start-HaltLaunchApp.ps1'))
            $link.Arguments | Should -Not -Match '(?i)bypass|runas'
            $link.IconLocation | Should -Match 'haltlaunch\.ico'
        }
        $key = Get-ItemProperty -LiteralPath $place.RegistryPath
        $key.DisplayName | Should -Be 'HaltLaunch'
        $key.DisplayVersion | Should -Be '9.8.7'
        $key.InstallLocation | Should -Be $source
        $key.UninstallString | Should -Match 'setup\\Uninstall-HaltLaunch\.ps1" -Pause$'
        $key.UninstallString | Should -Not -Match '(?i)bypass'
        $key.NoModify | Should -Be 1
        $key.NoRepair | Should -Be 1
        $key.Publisher | Should -Not -BeNullOrEmpty
        $key.DisplayIcon | Should -Match 'haltlaunch\.ico$'
    }

    It 'uninstall after an in-place install removes shortcuts and key but never the project folder' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-inplace2' -Git
        $place = Get-TestPlace -Name 'inplace2'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $null = & $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false
        Test-Path -LiteralPath (Join-Path $place.DesktopPath 'HaltLaunch.lnk') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $place.StartMenuPath 'HaltLaunch.lnk') | Should -BeFalse
        Test-Path -LiteralPath $place.RegistryPath | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $source 'app\Start-HaltLaunchApp.ps1') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $source '.git') | Should -BeTrue
    }

    It 'without git (the ISO) copies the three folders, and uninstall leaves the places empty' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-copy'
        $place = Get-TestPlace -Name 'copy'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $entry = Join-Path $place.InstallRoot 'app\Start-HaltLaunchApp.ps1'
        Test-Path -LiteralPath $entry | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'HaltLaunch\HaltLaunch.psd1') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'setup\Install-HaltLaunchApp.ps1') | Should -BeTrue
        (Get-Shortcut (Join-Path $place.DesktopPath 'HaltLaunch.lnk')).Arguments | Should -Be ('-NoProfile -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File "{0}"' -f $entry)
        (Get-ItemProperty -LiteralPath $place.RegistryPath).InstallLocation | Should -Be $place.InstallRoot

        # Something of the user's own beside it must survive.
        $null = & $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false
        Test-Path -LiteralPath $place.InstallRoot | Should -BeFalse
        @(Get-ChildItem -LiteralPath $place.DesktopPath -Force).Count | Should -Be 0
        @(Get-ChildItem -LiteralPath $place.StartMenuPath -Force).Count | Should -Be 0
        Test-Path -LiteralPath $place.RegistryPath | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $source 'app\Start-HaltLaunchApp.ps1') | Should -BeTrue
    }

    It 'uninstall keeps files in the install folder that HaltLaunch did not put there' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-copy2'
        $place = Get-TestPlace -Name 'copy2'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Set-Content -LiteralPath (Join-Path $place.InstallRoot 'mine.txt') -Value 'keep'
        $null = & $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'mine.txt') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'app') | Should -BeFalse
    }

    It 'uninstall run from inside the install folder removes what is in it and does not stop on the folder itself' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-copy-in'
        $place = Get-TestPlace -Name 'copy-in'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Push-Location -LiteralPath $place.InstallRoot
        try { $out = @(& $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false) -join "`n" } finally { Pop-Location }
        $out | Should -Match 'HaltLaunch app removed'
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'app') | Should -BeFalse
        if (Test-Path -LiteralPath $place.InstallRoot) { $out | Should -Match 'The empty folder .* was left, because a window is open in it' }
    }

    It 'stops when the source is not a HaltLaunch folder' -Skip:$script:Elevated {
        $place = Get-TestPlace -Name 'bad'
        $empty = Join-Path $TestDrive 'not-haltlaunch'
        $null = New-Item -ItemType Directory -Path $empty -Force
        { & $script:Installer -SourceRoot $empty @place -Confirm:$false } | Should -Throw '*not a HaltLaunch folder*'
        Test-Path -LiteralPath $place.RegistryPath | Should -BeFalse
    }

    It 'adds a third shortcut, in the Start menu only, that opens a window with the commands loaded' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-cmds' -Git
        $place = Get-TestPlace -Name 'cmds'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Test-Path -LiteralPath (Join-Path $place.DesktopPath 'HaltLaunch commands.lnk') | Should -BeFalse
        @(Get-ChildItem -LiteralPath $place.DesktopPath -Force).Count | Should -Be 1
        $link = Get-Shortcut (Join-Path $place.StartMenuPath 'HaltLaunch commands.lnk')
        $link.TargetPath | Should -Match '\\WindowsPowerShell\\v1\.0\\powershell\.exe$'
        $link.Arguments | Should -Be ('-NoProfile -NoExit -ExecutionPolicy RemoteSigned -Command "Import-Module ''{0}''"' -f (Join-Path $source 'HaltLaunch\HaltLaunch.psd1'))
    }

    It 'doubles an apostrophe in the folder name in the commands shortcut' -Skip:$script:Elevated {
        $source = Get-TestSource -Name "o'neil's copy" -Git
        $place = Get-TestPlace -Name 'cmds2'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $link = Get-Shortcut (Join-Path $place.StartMenuPath 'HaltLaunch commands.lnk')
        $module = Join-Path $source 'HaltLaunch\HaltLaunch.psd1'
        $link.Arguments | Should -Be ('-NoProfile -NoExit -ExecutionPolicy RemoteSigned -Command "Import-Module ''{0}''"' -f $module.Replace("'", "''"))
        $link.Arguments | Should -Match "o''neil''s copy"
    }

    It 'the uninstall line and every shortcut use RemoteSigned and nothing else' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-pol' -Git
        $place = Get-TestPlace -Name 'pol'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        (Get-ItemProperty -LiteralPath $place.RegistryPath).UninstallString | Should -Match '-NoProfile -ExecutionPolicy RemoteSigned -File ".*Uninstall-HaltLaunch\.ps1" -Pause$'
        foreach ($path in (Get-ChildItem -LiteralPath $place.DesktopPath, $place.StartMenuPath -Filter *.lnk)) {
            $arguments = (Get-Shortcut $path.FullName).Arguments
            $arguments | Should -Match '-ExecutionPolicy RemoteSigned'
            $arguments | Should -Not -Match '(?i)bypass|unrestricted|runas'
        }
    }

    It 'in a git checkout leaves every file of the project as it is, marks included' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-inplace-mark' -Git -Mark
        $place = Get-TestPlace -Name 'inplace-mark'
        $before = Test-Marked (Join-Path $source 'app\Start-HaltLaunchApp.ps1')
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Test-Marked (Join-Path $source 'app\Start-HaltLaunchApp.ps1') | Should -Be $before
        Test-Marked (Join-Path $source 'Start HaltLaunch.cmd') | Should -Be $before
    }

    It 'in copy mode also copies the documentation and the .cmd, unmarks only the copies, and leaves the source marked' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-copy-mark' -Mark
        $place = Get-TestPlace -Name 'copy-mark'
        $marked = Test-Marked (Join-Path $source 'README.md')
        if (-not $marked) { Set-ItResult -Skipped -Because 'this test drive cannot hold a Zone.Identifier stream'; return }
        # A file of someone else's, already in the install folder and marked: it must stay marked.
        $null = New-Item -ItemType Directory -Path $place.InstallRoot -Force
        $stranger = Join-Path $place.InstallRoot 'mine.txt'
        Set-Content -LiteralPath $stranger -Value 'keep'
        Set-Content -LiteralPath $stranger -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"

        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $copies = @('HaltLaunch\HaltLaunch.psd1', 'app\Start-HaltLaunchApp.ps1', 'setup\Install-HaltLaunchApp.ps1', 'docs\addons\one.md', 'docs\reference\two.md', 'docs\glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd')
        foreach ($relative in $copies) {
            Test-Path -LiteralPath (Join-Path $place.InstallRoot $relative) -PathType Leaf | Should -BeTrue -Because "$relative should be copied"
            Test-Marked (Join-Path $place.InstallRoot $relative) | Should -BeFalse -Because "the copy of $relative should be unmarked"
            Test-Marked (Join-Path $source $relative) | Should -BeTrue -Because "the source $relative must stay marked"
        }
        Test-Marked $stranger | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'tools') | Should -BeFalse
    }

    It 'uninstall after a copy removes exactly the copied folders and files, and leaves a stranger''s file' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-copy-un'
        $place = Get-TestPlace -Name 'copy-un'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Set-Content -LiteralPath (Join-Path $place.InstallRoot 'mine.txt') -Value 'keep'
        Set-Content -LiteralPath (Join-Path $place.InstallRoot 'docs\my-notes.md') -Value 'keep'
        $null = & $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false
        foreach ($gone in 'HaltLaunch', 'app', 'setup', 'docs\addons', 'docs\reference', 'docs\glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd') {
            Test-Path -LiteralPath (Join-Path $place.InstallRoot $gone) | Should -BeFalse -Because "$gone should be removed"
        }
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'mine.txt') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $place.InstallRoot 'docs\my-notes.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $source 'README.md') | Should -BeTrue
    }

    It 'uninstall removes the commands shortcut too' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-cmds-un' -Git
        $place = Get-TestPlace -Name 'cmds-un'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $null = & $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false
        @(Get-ChildItem -LiteralPath $place.StartMenuPath -Force).Count | Should -Be 0
    }

    It 'installing over a copy that is open stops before it removes anything, and says to close HaltLaunch' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-open'
        $place = Get-TestPlace -Name 'open'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $before = @(Get-ChildItem -LiteralPath $place.InstallRoot -Recurse -File -Force | ForEach-Object { $_.FullName } | Sort-Object)
        # The open app holds its icon file, as a window does.
        $icon = Join-Path $place.InstallRoot 'app\Assets\haltlaunch.ico'
        $held = [System.IO.File]::Open($icon, 'Open', 'Read', 'Read')
        try {
            { & $script:Installer -SourceRoot $source @place -Confirm:$false } | Should -Throw -ExpectedMessage '*haltlaunch.ico is open in another program*Close HaltLaunch*Nothing was changed*'
        }
        finally { $held.Dispose() }
        @(Get-ChildItem -LiteralPath $place.InstallRoot -Recurse -File -Force | ForEach-Object { $_.FullName } | Sort-Object) | Should -Be $before
        # Once it is closed the same line works.
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        Test-Path -LiteralPath $icon | Should -BeTrue
    }

    It 'uninstalling a copy that is open stops before it removes anything, shortcuts and key included' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-open-un'
        $place = Get-TestPlace -Name 'open-un'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $before = @(Get-ChildItem -LiteralPath $place.InstallRoot -Recurse -File -Force | ForEach-Object { $_.FullName } | Sort-Object)
        $held = [System.IO.File]::Open((Join-Path $place.InstallRoot 'app\Assets\haltlaunch.ico'), 'Open', 'Read', 'Read')
        try {
            { & $script:Installer -SourceRoot $source @place -Uninstall -Confirm:$false } | Should -Throw -ExpectedMessage '*is open in another program*Close HaltLaunch*Nothing was changed*'
        }
        finally { $held.Dispose() }
        @(Get-ChildItem -LiteralPath $place.InstallRoot -Recurse -File -Force | ForEach-Object { $_.FullName } | Sort-Object) | Should -Be $before
        Test-Path -LiteralPath (Join-Path $place.DesktopPath 'HaltLaunch.lnk') | Should -BeTrue
        Test-Path -LiteralPath $place.RegistryPath | Should -BeTrue
    }

    It 'with -WhatIf an open copy is no error: nothing would be removed' -Skip:$script:Elevated {
        $source = Get-TestSource -Name 'src-open-wi'
        $place = Get-TestPlace -Name 'open-wi'
        $null = & $script:Installer -SourceRoot $source @place -Confirm:$false
        $held = [System.IO.File]::Open((Join-Path $place.InstallRoot 'app\Assets\haltlaunch.ico'), 'Open', 'Read', 'Read')
        try { $out = @(& $script:Installer -SourceRoot $source @place -WhatIf) -join "`n" } finally { $held.Dispose() }
        $out | Should -Match 'Nothing was changed'
    }
}

Describe 'The app icon' {
    It 'is a real .ico file with several sizes' {
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path $script:ProjectRoot 'app\Assets\haltlaunch.ico'))
        $bytes[0], $bytes[1], $bytes[2], $bytes[3] | Should -Be @(0, 0, 1, 0)
        [System.BitConverter]::ToUInt16($bytes, 4) | Should -BeGreaterOrEqual 4
        $bytes.Length | Should -BeLessThan 200000
    }
}

Describe 'Windows the app opens for a HaltLaunch script' {
    It 'allow local scripts for that window only, and nothing else' {
        Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
        $arguments = InModuleScope HaltLaunchApp { Get-HLASecretsWindowArgument -Script 'C:\x y\Set-HaltLaunchSecrets.ps1' }
        ($arguments -join ' ') | Should -Be '-NoProfile -NoExit -ExecutionPolicy RemoteSigned -File "C:\x y\Set-HaltLaunchSecrets.ps1"'
        ($arguments -join ' ') | Should -Not -Match '(?i)bypass|unrestricted|runas'
    }
}
