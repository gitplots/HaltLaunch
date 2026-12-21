# lockdown-audit: other package managers and per-user app folders.
# Everything here only reads (folders, PATH, the "installed programs" registry keys).
# Expected on this PC and therefore not looked for: winget, npm, pip.

function Get-HLPackageManagerDefinition {
    <#
    .SYNOPSIS
        The package managers / app installers lockdown-audit looks for, and where.
        Folders: places the tool keeps itself or its apps. Commands: file names looked for on PATH.
        AppPattern: wildcard (relative to a folder) that lists what the tool has installed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $at = {
        param([string]$Base, [string]$Child)
        if (-not [string]::IsNullOrWhiteSpace($Base)) { Join-Path $Base $Child }
    }
    $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')

    $platform = Get-HLPlatform
    $pipxHome = Get-HLEnvironmentValue -Name 'PIPX_HOME'
    if ($platform -eq 'Linux') {
        # Expected on Linux and so not looked for: the system's own package manager, Snap, Flatpak, npm, pip.
        $definitions = @(
            @{ Id = 'homebrew'; Name = 'Homebrew'; Commands = @('brew'); AppPattern = 'Cellar/*'
                Folders = @('/home/linuxbrew/.linuxbrew', (Join-HLHomePath -ChildPath '.linuxbrew'))
            },
            @{ Id = 'nix'; Name = 'Nix'; Commands = @('nix', 'nix-env'); AppPattern = ''
                Folders = @('/nix', (Join-HLHomePath -ChildPath '.nix-profile'))
            },
            @{ Id = 'pipx'; Name = 'pipx'; Commands = @('pipx'); AppPattern = 'venvs/*'
                Folders = @($pipxHome, (Join-HLHomePath -ChildPath '.local/share/pipx'), (Join-HLHomePath -ChildPath '.local/pipx'))
            }
        )
    }
    elseif ($platform -eq 'MacOS') {
        # Expected on macOS and so not looked for: the App Store, npm, pip.
        $definitions = @(
            @{ Id = 'homebrew'; Name = 'Homebrew'; Commands = @('brew'); AppPattern = 'Cellar/*'
                Folders = @('/opt/homebrew', '/usr/local/Homebrew', '/usr/local/Cellar')
            },
            @{ Id = 'macports'; Name = 'MacPorts'; Commands = @('port'); AppPattern = 'var/macports/software/*'
                Folders = @('/opt/local')
            },
            @{ Id = 'nix'; Name = 'Nix'; Commands = @('nix', 'nix-env'); AppPattern = ''
                Folders = @('/nix', (Join-HLHomePath -ChildPath '.nix-profile'))
            },
            @{ Id = 'pipx'; Name = 'pipx'; Commands = @('pipx'); AppPattern = 'venvs/*'
                Folders = @($pipxHome, (Join-HLHomePath -ChildPath '.local/pipx'), (Join-HLHomePath -ChildPath 'Library/Application Support/pipx'))
            }
        )
    }
    else {
    $definitions = @(
        @{
            Id         = 'zero-install'
            Name       = 'Zero Install (0install)'
            Folders    = @(
                (& $at $env:APPDATA '0install.net'),
                (& $at $env:LOCALAPPDATA '0install.net'),
                (& $at $env:ProgramData '0install.net'),
                (& $at $env:LOCALAPPDATA 'Programs\Zero Install'),
                (& $at $env:ProgramFiles 'Zero Install'),
                (& $at $programFilesX86 'Zero Install')
            )
            Commands   = @('0install.exe', '0install-win.exe', '0launch.exe', '0alias.exe')
            AppPattern = 'implementations\*\*.exe'
        },
        @{
            Id         = 'scoop'
            Name       = 'Scoop'
            Folders    = @(
                (& $at $env:USERPROFILE 'scoop'),
                $env:SCOOP,
                (& $at $env:ProgramData 'scoop'),
                $env:SCOOP_GLOBAL
            )
            Commands   = @('scoop.cmd', 'scoop.ps1', 'scoop')
            AppPattern = 'apps\*'
        },
        @{
            Id         = 'chocolatey'
            Name       = 'Chocolatey'
            Folders    = @(
                $env:ChocolateyInstall,
                (& $at $env:ProgramData 'chocolatey')
            )
            Commands   = @('choco.exe', 'chocolatey.exe', 'cinst.exe')
            AppPattern = 'lib\*'
        },
        @{
            Id         = 'pipx'
            Name       = 'pipx'
            Folders    = @(
                $env:PIPX_HOME,
                (& $at $env:USERPROFILE 'pipx'),
                (& $at $env:USERPROFILE '.local\pipx'),
                (& $at $env:LOCALAPPDATA 'pipx')
            )
            Commands   = @('pipx.exe')
            AppPattern = 'venvs\*'
        }
    )
    }

    foreach ($definition in $definitions) {
        $seen = @{}
        $folders = @($definition.Folders | Where-Object {
                -not [string]::IsNullOrWhiteSpace($_) -and -not $seen.ContainsKey($_.TrimEnd('\', '/'))
            } | ForEach-Object { $seen[$_.TrimEnd('\', '/')] = $true; $_ })
        [pscustomobject]@{
            Id         = $definition.Id
            Name       = $definition.Name
            Folders    = $folders
            Commands   = @($definition.Commands)
            AppPattern = $definition.AppPattern
        }
    }
}

function Get-HLExpectedInstallerText {
    <#
    .SYNOPSIS
        The ways of installing programs HaltLaunch expects on this system and does not flag,
        as they read in a sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    switch (Get-HLPlatform) {
        'Linux' { return 'the system''s own package manager, Snap, Flatpak, npm, pip' }
        'MacOS' { return 'the App Store, npm, pip' }
    }
    'winget, npm, pip'
}

function Get-HLPathDirectory {
    <#
    .SYNOPSIS
        Every existing folder on PATH: this session's PATH plus the saved user and machine PATH
        (a long-running session can have an out-of-date PATH).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLWindows) {
        $separator = ';'
        $all = @(
            (Get-HLEnvironmentValue -Name 'Path'),
            [Environment]::GetEnvironmentVariable('Path', 'User'),
            [Environment]::GetEnvironmentVariable('Path', 'Machine')
        ) -join $separator
    }
    else {
        # Linux and macOS keep one PATH, the one this session has, with ":" between the folders.
        $separator = ':'
        $all = Get-HLEnvironmentValue -Name 'PATH'
    }

    $seen = @{}
    foreach ($entry in ($all -split $separator)) {
        $directory = [Environment]::ExpandEnvironmentVariables($entry.Trim().Trim('"'))
        if ([string]::IsNullOrWhiteSpace($directory)) { continue }
        $key = $directory.TrimEnd('\', '/')
        if (-not $key) { $key = $directory }
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if (Test-Path -LiteralPath $directory -PathType Container) { $directory }
    }
}

function Format-HLDate {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][datetime]$Date)

    $Date.ToString('yyyy-MM-dd HH:mm')
}

function Get-HLPackageManagerFinding {
    <#
    .SYNOPSIS
        Amber for each package manager / app installer other than winget, npm and pip that is
        present in the user profile, ProgramData or on PATH, with what it has installed and when.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Package managers'
    $expected = Get-HLExpectedInstallerText
    $definitions = @(Get-HLPackageManagerDefinition)
    $pathDirectories = @(Get-HLPathDirectory)
    $foundCount = 0

    foreach ($definition in $definitions) {
        $evidence = New-Object System.Collections.Generic.List[object]

        foreach ($folder in @($definition.Folders)) {
            if (Test-Path -LiteralPath $folder -PathType Container) {
                $item = Get-Item -LiteralPath $folder -Force
                $evidence.Add([pscustomobject]@{ Kind = 'folder'; Path = $item.FullName; Created = $item.CreationTime })
            }
        }
        foreach ($directory in $pathDirectories) {
            foreach ($command in @($definition.Commands)) {
                $file = Join-Path $directory $command
                if (Test-Path -LiteralPath $file -PathType Leaf) {
                    $item = Get-Item -LiteralPath $file -Force
                    $evidence.Add([pscustomobject]@{ Kind = 'on PATH'; Path = $item.FullName; Created = $item.CreationTime })
                }
            }
        }
        if ($evidence.Count -eq 0) { continue }
        $foundCount++

        # What it has installed (app folders or programs kept inside its own folders).
        $apps = @()
        if ($definition.AppPattern) {
            $seen = @{}
            $apps = @($evidence | Where-Object { $_.Kind -eq 'folder' } | ForEach-Object {
                    Get-ChildItem -Path (Join-Path $_.Path $definition.AppPattern) -Force -ErrorAction SilentlyContinue
                } | Where-Object { -not $seen.ContainsKey($_.Name) } | ForEach-Object {
                    $seen[$_.Name] = $true
                    [pscustomobject]@{ Name = $_.Name; Created = $_.CreationTime }
                } | Sort-Object Created)
        }

        $first = @(@($evidence | ForEach-Object { $_.Created }) + @($apps | ForEach-Object { $_.Created }) | Sort-Object)[0]
        $parts = @($evidence | ForEach-Object { '{0}: {1} (created {2})' -f $_.Kind, $_.Path, (Format-HLDate $_.Created) })
        if ($apps.Count -gt 0) {
            $shown = @($apps | Select-Object -First 15 | ForEach-Object { '{0} ({1})' -f $_.Name, (Format-HLDate $_.Created) })
            $more = if ($apps.Count -gt 15) { " and $($apps.Count - 15) more" } else { '' }
            $parts += "installed through it: $($shown -join ', ')$more"
        }
        else {
            $parts += 'installed through it: nothing found'
        }

        New-HLFinding -Severity Amber -Id "package-manager-$($definition.Id)" -Source $source `
            -Title "$($definition.Name) is on this PC (earliest trace $(Format-HLDate $first))" `
            -Detail ($parts -join '; ') `
            -Advice "Expected here: $expected. Programs that arrive through $($definition.Name) skip $(if (Test-HLWindows) { 'winget, ' })Safe Chain and check-installer, and it can update them by itself. Some apps bring it along as their own installer. If you did not expect it, find out which program put it there before removing anything."
    }

    if ($foundCount -eq 0) {
        $names = ($definitions | ForEach-Object { $_.Name }) -join ', '
        New-HLFinding -Severity Green -Source $source -Title 'No other package managers or app installers found' `
            -Detail "Looked for: $names ($(if (Test-HLWindows) { 'in your profile, ProgramData and on PATH' } else { 'in your home folder, their usual folders and on PATH' })). Expected and not flagged: $expected."
    }
}

function Get-HLUserProgramsRoot {
    <#
    .SYNOPSIS
        The per-user "Programs" folders in AppData, where apps install without admin rights.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Programs' }
    if ($env:APPDATA) { Join-Path $env:APPDATA 'Programs' }
    if ($env:USERPROFILE) { Join-Path $env:USERPROFILE 'AppData\LocalLow\Programs' }
}

function Get-HLInstalledProgram {
    <#
    .SYNOPSIS
        The "installed programs" list (the Uninstall registry keys for this user and the PC).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($key in $keys) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{
                Name            = [string]$entry.GetValue('DisplayName')
                InstallLocation = [string]$entry.GetValue('InstallLocation')
                UninstallString = [string]$entry.GetValue('UninstallString')
                DisplayIcon     = [string]$entry.GetValue('DisplayIcon')
                InstallDate     = [string]$entry.GetValue('InstallDate')
            }
        }
    }
}

function Get-HLProgramsFolderFinding {
    <#
    .SYNOPSIS
        Amber for each folder in AppData\...\Programs that holds files but has no matching entry
        in installed programs. A folder matches when an entry's install location, uninstall
        command or icon points into it, or (weaker) when an entry's name starts with the folder name.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'AppData Programs'
    if (-not (Test-HLWindows)) {
        Get-HLUnixAppFolderFinding
        return
    }
    $programs = @(Get-HLInstalledProgram)
    $normalize = { param([string]$Text) ($Text -replace '[^A-Za-z0-9]', '').ToLowerInvariant() }

    $matched = New-Object System.Collections.Generic.List[string]
    $empty = New-Object System.Collections.Generic.List[string]
    $orphanCount = 0
    $total = 0
    $unreadable = New-Object System.Collections.Generic.List[string]

    foreach ($root in @(Get-HLUserProgramsRoot)) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }

        $listFailed = $null
        $folders = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed)
        if ($listFailed) { $unreadable.Add($root) }
        foreach ($folder in $folders) {
            $total++
            $path = $folder.FullName.TrimEnd('\')
            $inside = "$path\"

            $byPath = @($programs | Where-Object {
                    $_.InstallLocation.Trim().Trim('"').TrimEnd('\') -eq $path -or
                    @($_.InstallLocation, $_.UninstallString, $_.DisplayIcon | Where-Object {
                            $_.IndexOf($inside, [StringComparison]::OrdinalIgnoreCase) -ge 0
                        }).Count -gt 0
                })
            if ($byPath.Count -gt 0) {
                $matched.Add("$($folder.Name) (path)")
                continue
            }

            $key = & $normalize $folder.Name
            $byName = @()
            if ($key.Length -ge 3) {
                $byName = @($programs | Where-Object { $_.Name -and (& $normalize $_.Name).StartsWith($key) })
            }
            if ($byName.Count -gt 0) {
                $matched.Add("$($folder.Name) (name only: $($byName[0].Name))")
                continue
            }

            $listFailed = $null
            $anyFile = Get-ChildItem -LiteralPath $folder.FullName -File -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed | Select-Object -First 1
            if ($null -eq $anyFile -and $listFailed) {
                # Not empty, not known: it could not be looked into.
                $unreadable.Add($folder.FullName)
                continue
            }
            if ($null -eq $anyFile) {
                $empty.Add("$($folder.FullName) (created $(Format-HLDate $folder.CreationTime))")
                continue
            }

            $orphanCount++
            $exes = @(Get-ChildItem -LiteralPath $folder.FullName -Filter '*.exe' -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue |
                    Select-Object -First 10 | ForEach-Object { $_.Name })
            $exeText = if ($exes.Count -gt 0) { $exes -join ', ' } else { 'none in the top levels' }
            $slug = ($folder.Name.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
            if (-not $slug) { $slug = 'unnamed' }

            New-HLFinding -Severity Amber -Id "programs-folder-$slug" -Source $source `
                -Title "App folder with no entry in installed programs: $($folder.Name)" `
                -Detail "$($folder.FullName); created $(Format-HLDate $folder.CreationTime), last changed $(Format-HLDate $folder.LastWriteTime); programs inside: $exeText" `
                -Advice 'Something put a program here without registering it with Windows (a portable app, a self-updating installer, or a package manager). If you know what it is, accept it. If not, run check-installer on the program inside before starting it.'
        }
    }

    if ($unreadable.Count -gt 0) {
        $shown = @($unreadable | Select-Object -First 5)
        $more = if ($unreadable.Count -gt 5) { " and $($unreadable.Count - 5) more" } else { '' }
        New-HLFinding -Severity Gap -Source $source -Title "$($unreadable.Count) folder(s) in AppData Programs could not be listed, so they were NOT checked" `
            -Detail "$($shown -join ' | ')$more" -Advice 'Check the folder permissions, or look at those folders yourself.'
    }
    if ($empty.Count -gt 0) {
        New-HLFinding -Severity Info -Source $source `
            -Title "$($empty.Count) empty folder(s) in AppData Programs with no installed-program entry" `
            -Detail "$($empty -join '; '). They hold no files, so nothing is installed in them (usually left over from an uninstall)."
    }
    if ($orphanCount -eq 0 -and $unreadable.Count -eq 0) {
        $detail = if ($matched.Count -gt 0) { "Matched: $($matched -join '; ')" } else { '' }
        New-HLFinding -Severity Green -Source $source `
            -Title "Every app folder in AppData Programs matches an installed program ($($matched.Count) of $total folder(s); $($empty.Count) empty)" `
            -Detail $detail
    }
}
