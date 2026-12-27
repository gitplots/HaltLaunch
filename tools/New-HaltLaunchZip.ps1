#Requires -Version 5.1
<#
.SYNOPSIS
    Builds dist\HaltLaunch-<version>.zip: what a user downloads, extracts and starts with
    "Start HaltLaunch.cmd".

.DESCRIPTION
    Run as your normal user. Writes only inside the project's dist\ folder (git-ignored)
    unless you name another -OutFile. Nothing is downloaded or installed.

    In the ZIP (top level, no wrapping folder): HaltLaunch\, app\, setup\, docs\addons\,
    docs\reference\, docs\glossary.md, README.md, LICENSE, NOTICE, THIRD-PARTY-NOTICES.md, SECURITY.md, THREAT_MODEL.md, CONTRIBUTING.md, Start HaltLaunch.cmd and Open HaltLaunch.cmd. Only files that
    are in git go in, so no reports, secrets or scratch files. The list of findings you
    accepted is NOT shipped (it is kept in your own data folder, and the ZIP has no such file). tools\ is not in
    the ZIP (the Claude Code hook stays a git-checkout feature).

.PARAMETER OutFile
    Default: dist\HaltLaunch-<app version>.zip in the project folder.

.PARAMETER SourceRoot
    The project folder. Default: the folder above this script.

.EXAMPLE
    .\tools\New-HaltLaunchZip.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OutFile = '',

    [string]$SourceRoot = ''
)

Set-StrictMode -Version Latest

function Get-HLZipFileList {
    <#
    .SYNOPSIS
        The files that go in the ZIP, as Source (full path) and Relative (path in the ZIP,
        with backslashes). The same files as the ISO has, without README-VM.txt.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$SourceRoot,
        # Zip: the Windows download, started with Start HaltLaunch.cmd. Tar: the Linux and macOS
        # download, the same files with start-haltlaunch.sh in place of the .cmd.
        [ValidateSet('Zip', 'Tar')] [string]$For = 'Zip'
    )

    $root = [System.IO.Path]::GetFullPath($SourceRoot).TrimEnd('\', '/')
    $trees = @('HaltLaunch', 'app', 'setup', 'docs/addons', 'docs/reference', 'docs/glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'SECURITY.md', 'THREAT_MODEL.md', 'CONTRIBUTING.md') + @(if ($For -eq 'Tar') { 'start-haltlaunch.sh' } else { 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd' })
    $relative = @()
    if (Test-Path -LiteralPath (Join-Path -Path $root -ChildPath '.git')) {
        # Only what git tracks: git-ignored and scratch files can never get in the ZIP.
        $relative = @(& git -C $root ls-files -- @trees | ForEach-Object { $_ -replace '/', '\' })
        if ($LASTEXITCODE -ne 0) { throw 'git could not list the project files.' }
    }
    else {
        foreach ($tree in $trees) {
            $path = Join-Path -Path $root -ChildPath $tree
            if (Test-Path -LiteralPath $path -PathType Container) {
                $relative += @(Get-ChildItem -LiteralPath $path -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($root.Length + 1) -replace '/', '\' })
            }
            elseif (Test-Path -LiteralPath $path -PathType Leaf) { $relative += ($tree -replace '/', '\') }
        }
    }
    # The list of findings a person accepted is theirs (it lives in their own data folder): never shipped.
    foreach ($path in ($relative | Where-Object { $_ -ine 'HaltLaunch\Data\accepted-findings.json' } | Sort-Object -Unique)) {
        $source = Join-Path -Path $root -ChildPath $path.Replace('\', [string][System.IO.Path]::DirectorySeparatorChar)
        if (Test-Path -LiteralPath $source -PathType Leaf) { [pscustomobject]@{ Relative = $path; Source = $source } }
    }
}

function New-HLZipArchive {
    <#
    .SYNOPSIS
        Writes the listed files into a new ZIP file (the accepted-findings list is never among them).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject[]]$Files,
        [Parameter(Mandatory = $true)] [string]$OutFile
    )

    if (-not $PSCmdlet.ShouldProcess($OutFile, 'Write the ZIP file (replaces an older file of the same name)')) { return }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force
    if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($OutFile, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in ($Files | Sort-Object Relative)) {
            $name = $file.Relative -replace '\\', '/'
            $null = [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file.Source, $name, [System.IO.Compression.CompressionLevel]::Optimal)
        }
    }
    finally { $zip.Dispose() }
}

function New-HLTarArchive {
    <#
    .SYNOPSIS
        Writes the listed files into a new .tar.gz file, the download for Linux and macOS. Every
        file sits under one top folder (HaltLaunch-<version>/). Shell scripts are marked
        executable (755), everything else is 644; no owner name is recorded. The tar is written
        here, byte by byte, so it is the same on Windows PowerShell 5.1 and PowerShell 7 and needs
        no other program.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject[]]$Files,
        [Parameter(Mandatory = $true)] [string]$OutFile,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9._-]+$')] [string]$TopFolder
    )

    if (-not $PSCmdlet.ShouldProcess($OutFile, 'Write the tar.gz file (replaces an older file of the same name)')) { return }
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force
    if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
    $ascii = [System.Text.Encoding]::ASCII
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $epoch = [datetime]::new(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
    $out = [System.IO.File]::Create($OutFile)
    try {
        $gzip = New-Object System.IO.Compression.GZipStream($out, [System.IO.Compression.CompressionLevel]::Optimal)
        try {
            foreach ($file in ($Files | Sort-Object Relative)) {
                $name = $TopFolder + '/' + ($file.Relative -replace '\\', '/')
                $prefix = ''
                if ($utf8.GetByteCount($name) -gt 100) {
                    # A long path is split at a slash: the first part goes in the header's prefix field.
                    $cut = -1
                    for ($i = $name.Length - 1; $i -gt 0; $i--) {
                        if ($name[$i] -eq '/' -and $utf8.GetByteCount($name.Substring($i + 1)) -le 100 -and $utf8.GetByteCount($name.Substring(0, $i)) -le 155) { $cut = $i; break }
                    }
                    if ($cut -lt 0) { throw "The path is too long for the tar file: $name" }
                    $prefix = $name.Substring(0, $cut)
                    $name = $name.Substring($cut + 1)
                }
                $bytes = [System.IO.File]::ReadAllBytes($file.Source)
                $mode = if ($file.Relative -like '*.sh') { '0000755' } else { '0000644' }
                $seconds = [long][math]::Floor(((Get-Item -LiteralPath $file.Source).LastWriteTimeUtc - $epoch).TotalSeconds)
                $header = New-Object byte[] 512
                $put = {
                    param([int]$At, [string]$Text, [System.Text.Encoding]$Encoding)
                    $raw = $Encoding.GetBytes($Text)
                    [System.Array]::Copy($raw, 0, $header, $At, $raw.Length)
                }
                & $put 0 $name $utf8
                & $put 100 $mode $ascii
                & $put 108 '0000000' $ascii
                & $put 116 '0000000' $ascii
                & $put 124 ([Convert]::ToString([long]$bytes.Length, 8).PadLeft(11, '0')) $ascii
                & $put 136 ([Convert]::ToString($seconds, 8).PadLeft(11, '0')) $ascii
                & $put 148 '        ' $ascii
                & $put 156 '0' $ascii
                & $put 257 'ustar' $ascii
                & $put 263 '00' $ascii
                & $put 345 $prefix $utf8
                $sum = 0
                foreach ($b in $header) { $sum += $b }
                & $put 148 ([Convert]::ToString($sum, 8).PadLeft(6, '0')) $ascii
                $header[154] = 0
                $header[155] = 32
                $gzip.Write($header, 0, 512)
                $gzip.Write($bytes, 0, $bytes.Length)
                $pad = (512 - ($bytes.Length % 512)) % 512
                if ($pad -gt 0) { $gzip.Write((New-Object byte[] $pad), 0, $pad) }
            }
            $gzip.Write((New-Object byte[] 1024), 0, 1024)
        }
        finally { $gzip.Dispose() }
    }
    finally { $out.Dispose() }
}

function Write-HLChecksumFile {
    <#
    .SYNOPSIS
        Writes SHA256SUMS next to the release files: one line per file, "<sha-256>  <file name>",
        the form install.ps1 and sha256sum read. Publish it with the release.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [string[]]$Files,
        [Parameter(Mandatory = $true)] [string]$OutFile
    )

    if (-not $PSCmdlet.ShouldProcess($OutFile, 'Write the checksum file (replaces an older one)')) { return }
    $lines = foreach ($file in ($Files | Sort-Object)) {
        (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + (Split-Path -Leaf $file)
    }
    # Unix line endings and no byte-order mark, so sha256sum -c reads it too.
    [System.IO.File]::WriteAllText($OutFile, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
}

# Loaded with a dot (by the tests): only the functions above are wanted.
if ($MyInvocation.InvocationName -eq '.') { return }

$ErrorActionPreference = 'Stop'
if (-not $SourceRoot) { $SourceRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$root = [System.IO.Path]::GetFullPath($SourceRoot).TrimEnd('\', '/')
$version = [string](Import-PowerShellDataFile -LiteralPath (Join-Path -Path $root -ChildPath 'app\HaltLaunchApp.psd1')).ModuleVersion
if (-not $OutFile) { $OutFile = Join-Path -Path $root -ChildPath "dist\HaltLaunch-$version.zip" }
$OutFile = [System.IO.Path]::GetFullPath($OutFile)

$files = @(Get-HLZipFileList -SourceRoot $root)
Write-Output "HaltLaunch ZIP: $($files.Count) files -> $OutFile"
if (-not $PSCmdlet.ShouldProcess($OutFile, 'Build the HaltLaunch ZIP (replaces an older file of the same name)')) { return }
New-HLZipArchive -Files $files -OutFile $OutFile -Confirm:$false
$item = Get-Item -LiteralPath $OutFile
Write-Output ("Written: {0} ({1:N1} MB)" -f $item.FullName, ($item.Length / 1MB))
Write-Output ("SHA-256: {0}" -f (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLowerInvariant())
# The same files as a .tar.gz, for Linux and macOS (the launcher there is start-haltlaunch.sh).
$tarFile = Join-Path -Path (Split-Path -Parent $OutFile) -ChildPath "HaltLaunch-$version.tar.gz"
$tarFiles = @(Get-HLZipFileList -SourceRoot $root -For Tar)
New-HLTarArchive -Files $tarFiles -OutFile $tarFile -TopFolder "HaltLaunch-$version" -Confirm:$false
$tarItem = Get-Item -LiteralPath $tarFile
Write-Output ("Written: {0} ({1:N1} MB)" -f $tarItem.FullName, ($tarItem.Length / 1MB))
Write-Output ("SHA-256: {0}" -f (Get-FileHash -LiteralPath $tarFile -Algorithm SHA256).Hash.ToLowerInvariant())
$sums = Join-Path -Path (Split-Path -Parent $OutFile) -ChildPath 'SHA256SUMS'
Write-HLChecksumFile -Files @($OutFile, $tarFile) -OutFile $sums -Confirm:$false
Write-Output "Written: $sums (publish it with the release: install.ps1 and install.sh refuse a release without it)"
Write-Output 'Share the ZIP. The user right-clicks it, picks Extract All, then double-clicks Start HaltLaunch.cmd in the new folder.'
Write-Output 'Linux and macOS: share the tar.gz. The user unpacks it (tar -xzf) and runs ./start-haltlaunch.sh in the new folder.'
