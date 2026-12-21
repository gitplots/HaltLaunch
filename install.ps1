<#
.SYNOPSIS
    Gets HaltLaunch from its GitHub releases and starts the guided setup. Normal window; it
    never asks for administrator rights.

.DESCRIPTION
    What it does, in this order:
      1. Asks GitHub which release is the latest (or the one named with -Version).
      2. Shows what it will download and where it will put it, and asks for a yes.
      3. Downloads the release ZIP and the SHA256SUMS file from that release.
      4. Compares the ZIP's SHA-256 with the line in SHA256SUMS. If they differ it stops.
      5. Unpacks the ZIP to %LOCALAPPDATA%\Programs\HaltLaunch (or -Destination).
      6. Starts the guided setup from that folder, which offers the Desktop and Start menu icons.

    It changes nothing else: no setting, no policy, nothing outside that folder.

    Two ways to run it:
      a) Download it, read it, run it:
           irm https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.ps1 -OutFile install.ps1
           powershell -ExecutionPolicy RemoteSigned -File .\install.ps1
      b) In one line, without reading it first (this runs a script straight from the internet).
         The README shows that line; it is not repeated here.

    To remove HaltLaunch again: setup\Uninstall-HaltLaunch.ps1 in the installed folder.

.PARAMETER Version
    A release to install, such as 0.4.0. Default: the latest release.

.PARAMETER Destination
    The folder to unpack into. Default: %LOCALAPPDATA%\Programs\HaltLaunch.

.PARAMETER DryRun
    Show what would be done. Nothing is downloaded and nothing is changed.

.PARAMETER NoStart
    Do not start the guided setup afterwards.
#>
param(
    [string]$Version = '',

    [string]$Destination = '',

    [switch]$DryRun,

    [switch]$NoStart
)

function Test-ElevatedWindow {
    [OutputType([bool])]
    param()

    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        return [bool](New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Read-YesNo {
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)] [string]$Question)

    (Read-Host "$Question (y/N)") -match '^\s*(y|yes)\s*$'
}

function Invoke-GitHubApi {
    param([Parameter(Mandatory = $true)] [string]$Url)

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-RestMethod -Uri $Url -Headers @{ 'User-Agent' = 'HaltLaunch-install'; 'Accept' = 'application/vnd.github+json' } -TimeoutSec 30
}

function Save-ReleaseFile {
    param(
        [Parameter(Mandatory = $true)] [string]$Url,
        [Parameter(Mandatory = $true)] [string]$OutFile
    )

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -Headers @{ 'User-Agent' = 'HaltLaunch-install' } -TimeoutSec 300
}

function Start-GuidedSetup {
    param([Parameter(Mandatory = $true)] [string]$Folder)

    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $Folder 'setup\Start-HaltLaunchSetup.ps1'
    # A new window, with scripts allowed for that window only. The PC's policy is not changed.
    Start-Process -FilePath $shell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', ('"' + $script + '"'))
}

function Get-ExpectedHash {
    <#
    .SYNOPSIS
        The SHA-256 (64 hex characters, lower case) that a SHA256SUMS text lists for one file
        name, or nothing when the file is not listed.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$SumsText,
        [Parameter(Mandatory = $true)] [string]$FileName
    )

    foreach ($line in ($SumsText -split "`r?`n")) {
        if ($line -match '^\s*([0-9A-Fa-f]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -ceq $FileName) {
            return $Matches[1].ToLowerInvariant()
        }
    }
}

function Get-HaltLaunchRelease {
    <#
    .SYNOPSIS
        Asks GitHub for a release and returns Version, Tag, ZipName, ZipUrl and SumsUrl. Only a
        version number and file names of the expected shape are taken from the answer; the
        download addresses are built here, never copied from it.
    #>
    [OutputType([pscustomobject])]
    param([string]$Version = '')

    $owner = 'gitplots'
    $repository = 'haltlaunch'
    $api = "https://api.github.com/repos/$owner/$repository/releases"
    if ($Version) {
        if ($Version -notmatch '^\d{1,6}(\.\d{1,6}){1,3}$') { throw "Not a version number: $Version" }
        $api = "$api/tags/v$Version"
    }
    else { $api = "$api/latest" }

    try { $release = Invoke-GitHubApi -Url $api }
    catch { throw "GitHub has no such release yet, or could not be reached ($($_.Exception.Message)). Nothing was downloaded. You can still get the ZIP from https://github.com/$owner/$repository/releases" }
    $tag = [string]$release.tag_name
    if ($tag -notmatch '^[vV]?(\d{1,6}(\.\d{1,6}){1,3})$') { throw 'GitHub did not name a release with a version number.' }
    $number = $Matches[1]
    $zipName = "HaltLaunch-$number.zip"
    $names = @($release.assets | ForEach-Object { [string]$_.name })
    if ($names -cnotcontains $zipName) { throw "Release $tag has no ZIP named $zipName." }
    if ($names -cnotcontains 'SHA256SUMS') { throw "Release $tag has no SHA256SUMS file, so the download cannot be checked." }
    $base = "https://github.com/$owner/$repository/releases/download/$tag"
    [pscustomobject]@{
        Version = $number
        Tag     = $tag
        ZipName = $zipName
        ZipUrl  = "$base/$zipName"
        SumsUrl = "$base/SHA256SUMS"
    }
}

function Expand-ReleaseZip {
    <#
    .SYNOPSIS
        Unpacks the release ZIP into a folder. Every entry is checked first: one that would land
        outside the folder stops everything before a single file is written.
    #>
    param(
        [Parameter(Mandatory = $true)] [string]$ZipFile,
        [Parameter(Mandatory = $true)] [string]$Destination
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $root = [IO.Path]::GetFullPath($Destination).TrimEnd('\', '/')
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipFile)
    try {
        $plan = New-Object System.Collections.Generic.List[object]
        foreach ($entry in $zip.Entries) {
            $name = [string]$entry.FullName
            if ($name -match '^[\\/]' -or $name -match '^[A-Za-z]:' -or $name -match '(^|[\\/])\.\.([\\/]|$)') { throw "The ZIP holds a file that would land outside the folder: $name" }
            $full = [IO.Path]::GetFullPath((Join-Path $root $name))
            if (-not $full.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw "The ZIP holds a file that would land outside the folder: $name" }
            if ($name -notmatch '[\\/]$') { $plan.Add([pscustomobject]@{ Entry = $entry; Full = $full }) }
        }
        foreach ($item in $plan) {
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $item.Full) -Force
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($item.Entry, $item.Full, $true)
        }
    }
    finally { $zip.Dispose() }
}

function Install-HaltLaunchRelease {
    <#
    .SYNOPSIS
        The whole install: plan, one question, download, hash check, unpack, start the setup.
        Returns Installed, Version and Folder.
    #>
    [OutputType([pscustomobject])]
    param(
        [string]$Version = '',
        [string]$Destination = '',
        [switch]$DryRun,
        [switch]$NoStart
    )

    $ErrorActionPreference = 'Stop'
    if (Test-ElevatedWindow) { throw 'This is an administrator window. HaltLaunch installs for one person without administrator rights: run this in a normal PowerShell window.' }
    if (-not $Destination) { $Destination = Join-Path $env:LOCALAPPDATA 'Programs\HaltLaunch' }
    $target = [IO.Path]::GetFullPath($Destination)

    # Only an empty folder, or a folder that already holds HaltLaunch, is written to.
    $replacing = $false
    if (Test-Path -LiteralPath $target) {
        if (-not (Test-Path -LiteralPath $target -PathType Container)) { throw "$target is a file, not a folder." }
        if (@(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
            if (-not (Test-Path -LiteralPath (Join-Path $target 'HaltLaunch\HaltLaunch.psd1') -PathType Leaf)) {
                throw "$target is not empty and does not hold HaltLaunch. Choose another folder with -Destination."
            }
            $replacing = $true
        }
    }

    $release = Get-HaltLaunchRelease -Version $Version
    $done = [pscustomobject]@{ Installed = $false; Version = $release.Version; Folder = $target }

    Write-Host ''
    Write-Host "HaltLaunch $($release.Version)"
    Write-Host "  Download:  $($release.ZipUrl)"
    Write-Host "  Check:     its SHA-256 against $($release.SumsUrl)"
    Write-Host "  Unpack to: $target"
    if ($replacing) { Write-Host '  The HaltLaunch already in that folder is replaced. Your settings, secrets and reports are kept elsewhere and are not touched.' }
    if (-not $NoStart) { Write-Host '  Then:      the guided setup opens. It asks before each step.' }
    Write-Host '  Not changed: any setting or policy of this PC, or anything outside that folder.'
    Write-Host ''
    if ($DryRun) { Write-Host 'Dry run: nothing was downloaded or changed.'; return $done }
    if (-not (Read-YesNo -Question 'Download and unpack HaltLaunch now?')) { Write-Host 'Nothing was downloaded or changed.'; return $done }

    $work = Join-Path ([IO.Path]::GetTempPath()) ('haltlaunch-install-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $work
    try {
        $zipFile = Join-Path $work $release.ZipName
        $sumsFile = Join-Path $work 'SHA256SUMS'
        Save-ReleaseFile -Url $release.SumsUrl -OutFile $sumsFile
        Save-ReleaseFile -Url $release.ZipUrl -OutFile $zipFile
        $expected = Get-ExpectedHash -SumsText ([IO.File]::ReadAllText($sumsFile)) -FileName $release.ZipName
        if (-not $expected) { throw "SHA256SUMS does not list $($release.ZipName), so the download cannot be checked. Nothing was unpacked." }
        $actual = (Get-FileHash -LiteralPath $zipFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -cne $expected) { throw "The download does not match its published SHA-256 (expected $expected, got $actual). Nothing was unpacked." }
        Write-Host "SHA-256 matches: $actual"

        if ($replacing) {
            # Only HaltLaunch's own program folders are removed; anything else in the folder stays.
            foreach ($part in 'HaltLaunch', 'app', 'setup', 'docs') {
                $old = Join-Path $target $part
                if (Test-Path -LiteralPath $old -PathType Container) { Remove-Item -LiteralPath $old -Recurse -Force }
            }
        }
        Expand-ReleaseZip -ZipFile $zipFile -Destination $target
    }
    finally {
        if ((Split-Path -Leaf $work) -match '^haltlaunch-install-[0-9a-f]{32}$' -and (Test-Path -LiteralPath $work -PathType Container)) {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $done.Installed = $true
    Write-Host "HaltLaunch $($release.Version) is in $target"
    if (-not $NoStart) { Start-GuidedSetup -Folder $target }
    else { Write-Host "Start it with: `"$target\Start HaltLaunch.cmd`"" }
    $done
}

# Loaded with a dot (by the tests): only the functions above are wanted.
if ($MyInvocation.InvocationName -eq '.') { return }

try { $null = Install-HaltLaunchRelease -Version $Version -Destination $Destination -DryRun:$DryRun -NoStart:$NoStart }
catch { Write-Host ''; Write-Host "HaltLaunch was not installed: $($_.Exception.Message)" }
