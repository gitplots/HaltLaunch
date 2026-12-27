#Requires -Version 5.1
<#
.SYNOPSIS
    Puts the HaltLaunch app on your Desktop and Start menu (or takes it off again).

.DESCRIPTION
    Run this yourself as your NORMAL user, not in an admin window. It changes only things
    that belong to your own Windows account, lists them first and asks before writing.

    Two ways, picked automatically:
      - In place: this folder is the project (it has a .git folder). Nothing is copied; the
        shortcuts point at the project's own app\Start-HaltLaunchApp.ps1.
      - Copy: this folder is not a git checkout (for example the extracted ZIP, or the
        HaltLaunch ISO in a VM). The folders HaltLaunch\, app\ and setup\, the documentation
        (docs\addons, docs\reference, docs\glossary.md), README.md, the licence files (LICENSE,
        NOTICE, THIRD-PARTY-NOTICES.md), Start HaltLaunch.cmd and Open HaltLaunch.cmd are
        copied to %LOCALAPPDATA%\Programs\HaltLaunch and the shortcuts point there. The
        "downloaded from the internet" mark is taken off the copies only, never off the
        folder you copied from.

    What it writes:
      - HaltLaunch.lnk on your Desktop and in your Start menu (Programs)
      - HaltLaunch commands.lnk in your Start menu only: a PowerShell window with the
        HaltLaunch commands loaded, for typing a command from the documentation
      - the registry key HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HaltLaunch,
        so Windows lists HaltLaunch under Settings > Apps > Installed apps
      - in copy mode only: the folder %LOCALAPPDATA%\Programs\HaltLaunch

    What you give up: the PC's execution policy is not changed. Each shortcut starts PowerShell
    with -ExecutionPolicy RemoteSigned for its own window only, so in that window an unsigned
    script file that is not marked as downloaded can run. Nothing runs at sign-in, nothing
    runs elevated, no service is added.

    -Uninstall removes the three shortcuts, the registry key and, in copy mode only, the
    copied folders and files. It never touches the project folder, your reports
    (Documents\SecurityReviews) or HaltLaunch's data (%LOCALAPPDATA%\HaltLaunch).

    ON LINUX AND MACOS there is no desktop app; HaltLaunch is a menu in the terminal. The script
    writes, for your own account only:
      - the command "haltlaunch" in ~/.local/bin (a three-line shell script that opens the menu)
      - Linux: an entry in your applications menu (~/.local/share/applications/haltlaunch.desktop)
        macOS: HaltLaunch.command in ~/Applications, which opens the menu in Terminal
      - a small record of what was installed, in HaltLaunch's data folder (install.json)
      - in copy mode only: the folder ~/.local/opt/haltlaunch
    Nothing is added to a shell start-up file: if ~/.local/bin is not on your PATH the script says
    so and leaves it to you. A file of the same name that HaltLaunch did not write is never
    replaced and never removed. Nothing runs at sign-in and nothing runs as root.

.PARAMETER Uninstall
    Remove what the install added.

.PARAMETER InstallRoot
    Where copy mode puts the files. Default: %LOCALAPPDATA%\Programs\HaltLaunch.

.PARAMETER DesktopPath
    Folder for the desktop shortcut. Default: your Desktop.

.PARAMETER StartMenuPath
    Folder for the Start menu shortcut. Default: your Start menu Programs folder.

.PARAMETER RegistryPath
    The uninstall key. Default: the per-user key named above.

.PARAMETER SourceRoot
    The folder that holds HaltLaunch\, app\ and setup\. Default: the folder above this script.

.PARAMETER BinPath
    Linux and macOS: the folder for the haltlaunch command. Default: ~/.local/bin.
.PARAMETER MenuPath
    Linux: the folder for the applications-menu entry (default ~/.local/share/applications).
    macOS: the folder for HaltLaunch.command (default ~/Applications).
.PARAMETER RecordPath
    Linux and macOS: the record of what was installed. Default: install.json in HaltLaunch's data folder.
.PARAMETER System
    Windows, Linux or MacOS. Default: this system. It is here so the tests can describe another one.
.EXAMPLE
    .\setup\Install-HaltLaunchApp.ps1 -WhatIf

.EXAMPLE
    .\setup\Install-HaltLaunchApp.ps1

.EXAMPLE
    .\setup\Install-HaltLaunchApp.ps1 -Uninstall
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Uninstall,

    [string]$InstallRoot = '',

    [string]$DesktopPath = '',

    [string]$StartMenuPath = '',

    [string]$RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HaltLaunch',
    [string]$SourceRoot = '',
    [string]$BinPath = '',
    [string]$MenuPath = '',
    [string]$RecordPath = '',
    [ValidateSet('', 'Windows', 'Linux', 'MacOS')]
    [string]$System = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an administrator window. Close it and run this script in a normal PowerShell window: the app is installed for your own account and never runs elevated.'
}

if (-not $SourceRoot) { $SourceRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$SourceRoot = [System.IO.Path]::GetFullPath($SourceRoot).TrimEnd('\')

if (-not $System -and [System.IO.Path]::DirectorySeparatorChar -eq '\') { $System = 'Windows' }
if ($System -ne 'Windows') {
    # ---- Linux and macOS: the haltlaunch command and the menu entry -------------------------
    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module -and (-not $System -or -not $RecordPath)) {
        Import-Module (Join-Path -Path $SourceRoot -ChildPath (Join-Path -Path 'HaltLaunch' -ChildPath 'HaltLaunch.psd1'))
        $module = Get-Module -Name HaltLaunch
    }
    if (-not $System) { $System = [string](& $module { Get-HLPlatform }) }
    $userHome = [Environment]::GetFolderPath('UserProfile')
    if (-not $InstallRoot) { $InstallRoot = Join-Path -Path $userHome -ChildPath '.local/opt/haltlaunch' }
    if (-not $BinPath) { $BinPath = Join-Path -Path $userHome -ChildPath '.local/bin' }
    if (-not $MenuPath) {
        $MenuPath = if ($System -eq 'MacOS') { Join-Path -Path $userHome -ChildPath 'Applications' } else { Join-Path -Path $userHome -ChildPath '.local/share/applications' }
    }
    if (-not $RecordPath) { $RecordPath = Join-Path -Path ([string](& $module { Get-HLDataRoot })) -ChildPath 'install.json' }
    $InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\', '/')
    $unixFolders = @('HaltLaunch', 'app', 'setup', 'docs/addons', 'docs/reference')
    $unixFiles = @('docs/glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'start-haltlaunch.sh')
    $commandFile = Join-Path -Path $BinPath -ChildPath 'haltlaunch'
    $entryFile = Join-Path -Path $MenuPath -ChildPath $(if ($System -eq 'MacOS') { 'HaltLaunch.command' } else { 'haltlaunch.desktop' })
    $mark = 'Written by HaltLaunch (setup/Install-HaltLaunchApp.ps1)'
    # Is this file one this script wrote? Anything else of the same name is somebody's own and is left alone.
    $isOurs = {
        param([string]$Path)
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
        [bool](@(Get-Content -LiteralPath $Path -TotalCount 4 -ErrorAction SilentlyContinue) -match [regex]::Escape($mark))
    }
    $unixRecord = $null
    if (Test-Path -LiteralPath $RecordPath -PathType Leaf) {
        try { $unixRecord = Get-Content -LiteralPath $RecordPath -Raw | ConvertFrom-Json } catch { $unixRecord = $null }
    }
    $unixMode = if ($null -ne $unixRecord -and $null -ne $unixRecord.PSObject.Properties['mode']) { [string]$unixRecord.mode } else { '' }
    $ProgressPreference = 'SilentlyContinue'

    if ($Uninstall) {
        $inPlace = if ($unixMode) { $unixMode -eq 'InPlace' } else { Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath '.git') }
        $copied = @()
        $copiedFiles = @()
        if (-not $inPlace -and -not (Test-Path -LiteralPath (Join-Path -Path $InstallRoot -ChildPath '.git'))) {
            $copied = @($unixFolders | ForEach-Object { Join-Path -Path $InstallRoot -ChildPath $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
            $copiedFiles = @($unixFiles | ForEach-Object { Join-Path -Path $InstallRoot -ChildPath $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        }
        $own = @(@($commandFile, $entryFile) | Where-Object { & $isOurs $_ })
        $foreign = @(@($commandFile, $entryFile) | Where-Object { (Test-Path -LiteralPath $_ -PathType Leaf) -and $own -notcontains $_ })
        $hasRecord = Test-Path -LiteralPath $RecordPath -PathType Leaf
        Write-Output 'Uninstall HaltLaunch (the menu entry and the haltlaunch command) - this would be removed:'
        foreach ($file in $own) { Write-Output "  file       $file" }
        if ($hasRecord) { Write-Output "  record     $RecordPath" }
        foreach ($folder in $copied) { Write-Output "  folder     $folder  (and everything in it)" }
        foreach ($file in $copiedFiles) { Write-Output "  file       $file" }
        foreach ($file in $foreign) { Write-Output "  left alone $file  (HaltLaunch did not write it)" }
        if ($own.Count -eq 0 -and -not $hasRecord -and $copied.Count -eq 0 -and $copiedFiles.Count -eq 0) {
            Write-Output '  nothing: HaltLaunch is not installed for this account.'
            return
        }
        Write-Output 'Kept: the project folder, your reports (Documents/SecurityReviews) and HaltLaunch''s data folder.'
        if (-not $PSCmdlet.ShouldProcess('the items listed above', 'Remove the HaltLaunch menu entry and command')) {
            Write-Output 'Nothing was changed.'
            return
        }
        foreach ($file in $own) { Remove-Item -LiteralPath $file -Force }
        if ($hasRecord) { Remove-Item -LiteralPath $RecordPath -Force }
        foreach ($folder in $copied) { Remove-Item -LiteralPath $folder -Recurse -Force }
        foreach ($file in $copiedFiles) { Remove-Item -LiteralPath $file -Force }
        $docs = Join-Path -Path $InstallRoot -ChildPath 'docs'
        if ($copied.Count -gt 0 -and (Test-Path -LiteralPath $docs -PathType Container) -and @(Get-ChildItem -LiteralPath $docs -Force).Count -eq 0) { Remove-Item -LiteralPath $docs -Force }
        if (($copied.Count -gt 0 -or $copiedFiles.Count -gt 0) -and (Test-Path -LiteralPath $InstallRoot) -and @(Get-ChildItem -LiteralPath $InstallRoot -Force).Count -eq 0) {
            # The folder itself cannot go while a terminal is standing in it. Everything in it is gone already.
            try { Remove-Item -LiteralPath $InstallRoot -Force -ErrorAction Stop }
            catch { Write-Output "The empty folder $InstallRoot was left, because a window is open in it. Delete it yourself when you have left it." }
        }
        Write-Output 'The HaltLaunch menu entry and command were removed.'
        return
    }

    foreach ($needed in @('HaltLaunch/HaltLaunch.psd1', 'app/Start-HaltLaunchMenu.ps1', 'app/HaltLaunchApp.psd1', 'setup/Start-HaltLaunchSetup.ps1')) {
        if (-not (Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath $needed) -PathType Leaf)) {
            throw "$SourceRoot is not a HaltLaunch folder: $needed is missing. Nothing was changed."
        }
    }
    foreach ($file in @($commandFile, $entryFile)) {
        if ((Test-Path -LiteralPath $file) -and -not (& $isOurs $file)) {
            throw "$file is already there and HaltLaunch did not write it. Move it away or pick another folder (-BinPath, -MenuPath). Nothing was changed."
        }
    }
    $inPlace = Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath '.git')
    $alreadyThere = $SourceRoot -eq $InstallRoot
    $root = if ($inPlace) { $SourceRoot } else { $InstallRoot }
    $copy = -not $inPlace -and -not $alreadyThere
    $menuScript = Join-Path -Path $root -ChildPath (Join-Path -Path 'app' -ChildPath 'Start-HaltLaunchMenu.ps1')
    # This PowerShell by its full path: a menu entry does not always get the PATH a terminal has.
    $pwsh = [string](Get-Process -Id $PID).Path
    if (-not $pwsh) { $pwsh = 'pwsh' }
    $quote = { param([string]$Text) "'" + $Text.Replace("'", "'\''") + "'" }
    $version = [string](Import-PowerShellDataFile -LiteralPath (Join-Path -Path $SourceRoot -ChildPath (Join-Path -Path 'app' -ChildPath 'HaltLaunchApp.psd1'))).ModuleVersion
    $commandText = @(
        '#!/bin/sh'
        "# HaltLaunch: opens the menu. $mark."
        '# Remove it with: setup/Install-HaltLaunchApp.ps1 -Uninstall'
        ('exec {0} -NoProfile -File {1} "$@"' -f (& $quote $pwsh), (& $quote $menuScript))
    ) -join "`n"
    if ($System -eq 'MacOS') { $entryText = $commandText }
    else {
        # The Exec line of a desktop entry: in double quotes, with \ " ` and $ escaped, and % doubled.
        $exec = $commandFile -replace '([\\"`$])', '\$1' -replace '%', '%%'
        $entryText = @(
            '[Desktop Entry]'
            "# $mark."
            'Type=Application'
            'Name=HaltLaunch'
            'Comment=Checks it before you run it'
            "Exec=`"$exec`""
            'Terminal=true'
            'Categories=Utility;Security;'
        ) -join "`n"
    }

    Write-Output "Install HaltLaunch $version for your account - this would be written:"
    if ($inPlace) { Write-Output "  mode       in place: nothing is copied, HaltLaunch runs from $SourceRoot" }
    elseif ($copy) {
        Write-Output '  mode       copy'
        foreach ($folder in $unixFolders) {
            $to = Join-Path -Path $InstallRoot -ChildPath $folder
            Write-Output "  folder     $to$(if (Test-Path -LiteralPath $to) { '  (replaces the copy that is there)' })"
        }
        foreach ($file in $unixFiles) {
            if (Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath $file) -PathType Leaf) { Write-Output "  file       $(Join-Path -Path $InstallRoot -ChildPath $file)" }
        }
    }
    else { Write-Output "  mode       already in ${InstallRoot}: nothing is copied" }
    Write-Output "  command    $commandFile   (opens the menu: $pwsh -NoProfile -File $menuScript)"
    Write-Output "  menu entry $entryFile"
    Write-Output "  record     $RecordPath"
    Write-Output 'Not changed: your shell start-up files, your PATH, anything that starts by itself, anything outside your own account.'
    Write-Output 'To undo:     pwsh -NoProfile -File ./setup/Install-HaltLaunchApp.ps1 -Uninstall   (everything, guided: ./setup/Uninstall-HaltLaunch.ps1)'
    if (-not $PSCmdlet.ShouldProcess('the items listed above', 'Install the HaltLaunch menu entry and command')) {
        Write-Output 'Nothing was changed.'
        return
    }
    $chmod = Get-Command -Name 'chmod' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($copy) {
        $null = New-Item -ItemType Directory -Path $InstallRoot -Force
        foreach ($folder in $unixFolders) {
            $from = Join-Path -Path $SourceRoot -ChildPath $folder
            $to = Join-Path -Path $InstallRoot -ChildPath $folder
            if (-not (Test-Path -LiteralPath $from -PathType Container)) { continue }
            if (Test-Path -LiteralPath $to) { Remove-Item -LiteralPath $to -Recurse -Force }
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force
            Copy-Item -LiteralPath $from -Destination $to -Recurse -Force
        }
        foreach ($file in $unixFiles) {
            $from = Join-Path -Path $SourceRoot -ChildPath $file
            $to = Join-Path -Path $InstallRoot -ChildPath $file
            if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { continue }
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force
            Copy-Item -LiteralPath $from -Destination $to -Force
        }
        $launcher = Join-Path -Path $InstallRoot -ChildPath 'start-haltlaunch.sh'
        if ($null -ne $chmod -and (Test-Path -LiteralPath $launcher -PathType Leaf)) { & $chmod.Source 755 $launcher }
    }
    $plain = New-Object System.Text.UTF8Encoding($false)
    foreach ($pair in @(@($commandFile, $commandText, $true), @($entryFile, $entryText, ($System -eq 'MacOS')))) {
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $pair[0]) -Force
        [System.IO.File]::WriteAllText($pair[0], ($pair[1] + "`n"), $plain)
        if ($pair[2] -and $null -ne $chmod) { & $chmod.Source 755 $pair[0] }
    }
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $RecordPath) -Force
    $recordText = [ordered]@{ root = $root; mode = $(if ($inPlace) { 'InPlace' } else { 'Copy' }); version = $version; command = $commandFile; entry = $entryFile } | ConvertTo-Json
    [System.IO.File]::WriteAllText($RecordPath, ($recordText + "`n"), $plain)
    Write-Output "HaltLaunch $version is installed. Type haltlaunch in a terminal, or pick HaltLaunch in your applications."
    $onPath = @(([string]$env:PATH) -split [regex]::Escape([string][System.IO.Path]::PathSeparator) | Where-Object { $_ -and $_.TrimEnd('/', '\') -eq $BinPath.TrimEnd('/', '\') }).Count -gt 0
    if (-not $onPath) {
        Write-Output "Note: $BinPath is not on your PATH, so the short name haltlaunch will not be found. Start it with the full path ($commandFile), or add that folder to your PATH yourself. HaltLaunch does not change your shell's files."
    }
    return
}

if (-not $InstallRoot) { $InstallRoot = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Programs\HaltLaunch' }
if (-not $DesktopPath) { $DesktopPath = [Environment]::GetFolderPath('DesktopDirectory') }
if (-not $StartMenuPath) { $StartMenuPath = [Environment]::GetFolderPath('Programs') }
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
# What copy mode puts in the install folder (and what uninstall takes out again): these, nothing else.
$folders = @('HaltLaunch', 'app', 'setup', 'docs\addons', 'docs\reference')
$files = @('docs\glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd')
$commandsLink = Join-Path -Path $StartMenuPath -ChildPath 'HaltLaunch commands.lnk'
$links = @(
    (Join-Path -Path $DesktopPath -ChildPath 'HaltLaunch.lnk')
    (Join-Path -Path $StartMenuPath -ChildPath 'HaltLaunch.lnk')
    $commandsLink
)

# A file that another program holds open cannot be removed, and a removal that stops halfway
# leaves a broken copy. So before anything is removed, every file that would go is tried: the
# first one that is open is returned (nothing is returned when none is).
$findOpenFile = {
    param([string[]]$Paths)
    foreach ($path in $Paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        foreach ($item in @(Get-ChildItem -LiteralPath $path -Recurse -File -Force)) {
            try { ([System.IO.File]::Open($item.FullName, 'Open', 'Read', 'None')).Dispose() }
            catch [System.IO.IOException] { return $item.FullName }
            catch [System.UnauthorizedAccessException] { continue }
        }
    }
}
$openMessage = '{0} is open in another program, most likely HaltLaunch itself. Close HaltLaunch (every HaltLaunch window) and run this again. Nothing was changed.'

# What was installed last time, if anything.
$recorded = $null
if (Test-Path -LiteralPath $RegistryPath) { $recorded = Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction SilentlyContinue }
$recordedMode = if ($null -ne $recorded -and $null -ne $recorded.PSObject.Properties['InstallMode']) { [string]$recorded.InstallMode } else { '' }

if ($Uninstall) {
    $inPlace = if ($recordedMode) { $recordedMode -eq 'InPlace' } else { Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath '.git') }
    $copied = @()
    $copiedFiles = @()
    # Only the folders and files this script copies, and only in a folder that is not a git checkout.
    if (-not $inPlace -and -not (Test-Path -LiteralPath (Join-Path -Path $InstallRoot -ChildPath '.git'))) {
        $copied = @($folders | ForEach-Object { Join-Path -Path $InstallRoot -ChildPath $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
        $copiedFiles = @($files | ForEach-Object { Join-Path -Path $InstallRoot -ChildPath $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    }
    $presentLinks = @($links | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    $hasKey = Test-Path -LiteralPath $RegistryPath

    Write-Output 'Uninstall HaltLaunch app - this would be removed:'
    foreach ($link in $presentLinks) { Write-Output "  shortcut   $link" }
    if ($hasKey) { Write-Output "  registry   $RegistryPath" }
    foreach ($folder in $copied) { Write-Output "  folder     $folder  (and everything in it)" }
    foreach ($file in $copiedFiles) { Write-Output "  file       $file" }
    if ($presentLinks.Count -eq 0 -and -not $hasKey -and $copied.Count -eq 0 -and $copiedFiles.Count -eq 0) {
        Write-Output '  nothing: the app is not installed for this account.'
        return
    }
    Write-Output 'Kept: the project folder, your reports (Documents\SecurityReviews) and %LOCALAPPDATA%\HaltLaunch.'

    if (-not $PSCmdlet.ShouldProcess('the items listed above', 'Remove the HaltLaunch app')) {
        Write-Output 'Nothing was changed.'
        return
    }
    $open = & $findOpenFile @($copied + $copiedFiles)
    if ($open) { throw ($openMessage -f $open) }
    foreach ($link in $presentLinks) { Remove-Item -LiteralPath $link -Force }
    if ($hasKey) { Remove-Item -LiteralPath $RegistryPath -Recurse -Force }
    foreach ($folder in $copied) { Remove-Item -LiteralPath $folder -Recurse -Force }
    foreach ($file in $copiedFiles) { Remove-Item -LiteralPath $file -Force }
    # docs\ is left only if it is empty now (it may hold the user's own notes).
    $docs = Join-Path -Path $InstallRoot -ChildPath 'docs'
    if ($copied.Count -gt 0 -and (Test-Path -LiteralPath $docs -PathType Container) -and @(Get-ChildItem -LiteralPath $docs -Force).Count -eq 0) {
        Remove-Item -LiteralPath $docs -Force
    }
    if (($copied.Count -gt 0 -or $copiedFiles.Count -gt 0) -and (Test-Path -LiteralPath $InstallRoot) -and @(Get-ChildItem -LiteralPath $InstallRoot -Force).Count -eq 0) {
        # The folder itself cannot go while a window is open in it. Everything in it is gone already.
        try { Remove-Item -LiteralPath $InstallRoot -Force -ErrorAction Stop }
        catch { Write-Output "The empty folder $InstallRoot was left, because a window is open in it. Delete it yourself when you have left it." }
    }
    Write-Output 'HaltLaunch app removed.'
    return
}

foreach ($needed in @('HaltLaunch\HaltLaunch.psd1', 'app\Start-HaltLaunchApp.ps1', 'app\HaltLaunchApp.psd1', 'app\Assets\haltlaunch.ico')) {
    if (-not (Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath $needed) -PathType Leaf)) {
        throw "$SourceRoot is not a HaltLaunch folder: $needed is missing. Nothing was changed."
    }
}

$inPlace = Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath '.git')
$alreadyThere = $SourceRoot -ieq $InstallRoot
$root = if ($inPlace) { $SourceRoot } else { $InstallRoot }
$copy = -not $inPlace -and -not $alreadyThere
$entry = Join-Path -Path $root -ChildPath 'app\Start-HaltLaunchApp.ps1'
$icon = Join-Path -Path $root -ChildPath 'app\Assets\haltlaunch.ico'
$powershell = Join-Path -Path $env:WINDIR -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File "{0}"' -f $entry
# The commands window: the module path sits inside single quotes, so an apostrophe in it is doubled.
$moduleFile = Join-Path -Path $root -ChildPath 'HaltLaunch\HaltLaunch.psd1'
$commandsArguments = '-NoProfile -NoExit -ExecutionPolicy RemoteSigned -Command "Import-Module ''{0}''"' -f $moduleFile.Replace("'", "''")
$version = [string](Import-PowerShellDataFile -LiteralPath (Join-Path -Path $SourceRoot -ChildPath 'app\HaltLaunchApp.psd1')).ModuleVersion
# Windows' Installed apps starts the guided uninstaller, which asks about each part and uses this script's -Uninstall for the app.
$uninstallCommand = '"{0}" -NoProfile -ExecutionPolicy RemoteSigned -File "{1}" -Pause' -f $powershell, (Join-Path -Path $root -ChildPath 'setup\Uninstall-HaltLaunch.ps1')

Write-Output "Install HaltLaunch app $version for $env:USERNAME - this would be written:"
if ($inPlace) {
    Write-Output "  mode       in place: nothing is copied, the app runs from $SourceRoot"
}
elseif ($copy) {
    Write-Output "  mode       copy"
    foreach ($folder in $folders) {
        $to = Join-Path -Path $InstallRoot -ChildPath $folder
        $note = if (Test-Path -LiteralPath $to) { '  (replaces the copy that is there)' } else { '' }
        Write-Output "  folder     $to$note"
    }
    foreach ($file in $files) {
        if (Test-Path -LiteralPath (Join-Path -Path $SourceRoot -ChildPath $file) -PathType Leaf) { Write-Output "  file       $(Join-Path -Path $InstallRoot -ChildPath $file)" }
    }
    Write-Output '  unmarked   the copies lose the "downloaded from the internet" mark; the files you copied from keep theirs'
}
else {
    Write-Output "  mode       already in ${InstallRoot}: nothing is copied"
}
foreach ($link in $links) { Write-Output "  shortcut   $link" }
Write-Output "             target: $powershell $arguments"
Write-Output "             ($commandsLink opens: $commandsArguments)"
Write-Output "  registry   $RegistryPath  (so Windows lists the app under Installed apps)"
Write-Output 'Not changed: the PC''s execution policy (the shortcut allows local scripts for its own window only), startup, services, anything outside your own account.'
Write-Output 'To undo:     .\setup\Install-HaltLaunchApp.ps1 -Uninstall   (everything, guided: .\setup\Uninstall-HaltLaunch.ps1)'

if (-not $PSCmdlet.ShouldProcess('the items listed above', 'Install the HaltLaunch app')) {
    Write-Output 'Nothing was changed.'
    return
}

if ($copy) {
    # The copy that is there is replaced: stop here if one of its files cannot be removed.
    $open = & $findOpenFile @(@($folders + $files) | ForEach-Object { Join-Path -Path $InstallRoot -ChildPath $_ })
    if ($open) { throw ($openMessage -f $open) }
    $null = New-Item -ItemType Directory -Path $InstallRoot -Force
    # Everything that was copied, so the marks below reach the copies and nothing else.
    $copies = New-Object System.Collections.Generic.List[string]
    foreach ($folder in $folders) {
        $from = Join-Path -Path $SourceRoot -ChildPath $folder
        $to = Join-Path -Path $InstallRoot -ChildPath $folder
        if (-not (Test-Path -LiteralPath $from -PathType Container)) { continue }
        if (Test-Path -LiteralPath $to) { Remove-Item -LiteralPath $to -Recurse -Force }
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force
        Copy-Item -LiteralPath $from -Destination $to -Recurse -Force
        foreach ($item in @(Get-ChildItem -LiteralPath $to -Recurse -File -Force)) { $copies.Add($item.FullName) }
    }
    foreach ($file in $files) {
        $from = Join-Path -Path $SourceRoot -ChildPath $file
        $to = Join-Path -Path $InstallRoot -ChildPath $file
        if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { continue }
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force
        Copy-Item -LiteralPath $from -Destination $to -Force
        $copies.Add($to)
    }
    foreach ($path in $copies) {
        # Files copied from read-only media (an ISO) keep the read-only mark; take it off the copies.
        $item = Get-Item -LiteralPath $path -Force
        if ($item.IsReadOnly) { $item.IsReadOnly = $false }
        # The copies of a downloaded ZIP carry its "from the internet" mark too; the source files keep theirs.
        Unblock-File -LiteralPath $path
    }
}

$shell = New-Object -ComObject WScript.Shell
foreach ($link in $links) {
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $link) -Force
    $shortcut = $shell.CreateShortcut($link)
    $shortcut.TargetPath = $powershell
    $shortcut.Arguments = $arguments
    $shortcut.WorkingDirectory = $root
    $shortcut.IconLocation = "$icon,0"
    $shortcut.Description = 'HaltLaunch - check before you run it'
    if ($link -eq $commandsLink) {
        $shortcut.Arguments = $commandsArguments
        $shortcut.Description = 'HaltLaunch - a PowerShell window with the HaltLaunch commands loaded'
    }
    $shortcut.Save()
}

$null = New-Item -Path $RegistryPath -Force
$values = [ordered]@{
    DisplayName     = 'HaltLaunch'
    DisplayVersion  = $version
    Publisher       = 'HaltLaunch (built on this PC)'
    InstallLocation = $root
    DisplayIcon     = $icon
    UninstallString = $uninstallCommand
    InstallMode     = $(if ($inPlace) { 'InPlace' } else { 'Copy' })
}
foreach ($name in $values.Keys) { Set-ItemProperty -LiteralPath $RegistryPath -Name $name -Value ([string]$values[$name]) -Type String }
Set-ItemProperty -LiteralPath $RegistryPath -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -LiteralPath $RegistryPath -Name 'NoRepair' -Value 1 -Type DWord

Write-Output ''
Write-Output 'HaltLaunch app installed. Open it from the Desktop icon or the Start menu (type HaltLaunch).'
if ($copy) { Write-Output 'Next: double-click Start HaltLaunch.cmd in the installed folder, or run .\setup\Start-HaltLaunchSetup.ps1' }
