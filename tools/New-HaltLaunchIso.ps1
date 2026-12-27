#Requires -Version 5.1
<#
.SYNOPSIS
    Builds dist\HaltLaunch-<version>.iso: the app, the module and the setup scripts, to
    attach to a Hyper-V virtual machine and install there.

.DESCRIPTION
    Run as your normal user. Writes only inside the project's dist\ folder (git-ignored).
    Uses the ISO writer that is part of Windows (IMAPI2); nothing is downloaded or installed.

    On the ISO: HaltLaunch\, app\, setup\, docs\addons\, docs\reference\, docs\glossary.md,
    README.md, LICENSE, NOTICE, THIRD-PARTY-NOTICES.md, SECURITY.md, THREAT_MODEL.md, CONTRIBUTING.md, Start HaltLaunch.cmd and Open HaltLaunch.cmd (only files that are in git, so no reports,
    secrets or scratch files), README-VM.txt and SHA256SUMS.txt. The list of findings you
    accepted is NOT shipped (it is kept in the person's own data folder), so the VM starts with nothing accepted.

.PARAMETER OutFile
    Default: dist\HaltLaunch-<app version>.iso in the project folder.

.EXAMPLE
    .\tools\New-HaltLaunchIso.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OutFile = '',

    [string]$SourceRoot = ''
)

Set-StrictMode -Version Latest

# The folders and files that go on the ISO (the same ones go in the ZIP, tools\New-HaltLaunchZip.ps1).
$script:HLIsoTrees = @('HaltLaunch', 'app', 'setup', 'docs/addons', 'docs/reference', 'docs/glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'SECURITY.md', 'THREAT_MODEL.md', 'CONTRIBUTING.md', 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd')

function Get-HLIsoFileList {
    <#
    .SYNOPSIS
        The files that go on the ISO, as Source (full path) and Relative (path on the ISO).
        SHA256SUMS.txt is not in the list: it is written when the files are staged.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$SourceRoot
    )

    $root = [System.IO.Path]::GetFullPath($SourceRoot).TrimEnd('\', '/')
    $relative = @()
    if (Test-Path -LiteralPath (Join-Path -Path $root -ChildPath '.git')) {
        # Only what git tracks: git-ignored and scratch files can never get on the ISO.
        $relative = @(& git -C $root ls-files -- @($script:HLIsoTrees) | ForEach-Object { $_ -replace '/', '\' })
        if ($LASTEXITCODE -ne 0) { throw 'git could not list the project files.' }
    }
    else {
        foreach ($tree in $script:HLIsoTrees) {
            $path = Join-Path -Path $root -ChildPath $tree
            if (Test-Path -LiteralPath $path -PathType Container) {
                $relative += @(Get-ChildItem -LiteralPath $path -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($root.Length + 1) -replace '/', '\' })
            }
            elseif (Test-Path -LiteralPath $path -PathType Leaf) { $relative += ($tree -replace '/', '\') }
        }
    }
    # The list of findings a person accepted is theirs (it lives in their own data folder): never shipped.
    $items = foreach ($path in ($relative | Where-Object { $_ -ine 'HaltLaunch\Data\accepted-findings.json' } | Sort-Object -Unique)) {
        $source = Join-Path -Path $root -ChildPath $path.Replace('\', [string][System.IO.Path]::DirectorySeparatorChar)
        if (Test-Path -LiteralPath $source -PathType Leaf) { [pscustomobject]@{ Relative = $path; Source = $source } }
    }
    @($items) + [pscustomobject]@{ Relative = 'README-VM.txt'; Source = (Join-Path -Path $root -ChildPath 'setup\vm\README-VM.txt') }
}

function New-HLIsoStaging {
    <#
    .SYNOPSIS
        Copies the listed files into an empty folder laid out like the ISO and writes
        SHA256SUMS.txt (the accepted-findings list is never among the files).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject[]]$Files,
        [Parameter(Mandatory = $true)] [string]$Staging
    )

    if ((Test-Path -LiteralPath $Staging) -and @(Get-ChildItem -LiteralPath $Staging -Force).Count -gt 0) {
        throw "The staging folder is not empty: $Staging"
    }
    if (-not $PSCmdlet.ShouldProcess($Staging, 'Copy the ISO files into the staging folder')) { return }
    $null = New-Item -ItemType Directory -Path $Staging -Force
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $sums = New-Object System.Collections.Generic.List[string]
    foreach ($file in ($Files | Sort-Object Relative)) {
        $target = Join-Path -Path $Staging -ChildPath $file.Relative
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
        Copy-Item -LiteralPath $file.Source -Destination $target
        $sums.Add(('{0}  {1}' -f (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant(), $file.Relative))
    }
    [System.IO.File]::WriteAllText((Join-Path -Path $Staging -ChildPath 'SHA256SUMS.txt'), (($sums -join "`r`n") + "`r`n"), $utf8)
}

function Write-HLIsoImage {
    <#
    .SYNOPSIS
        Writes a folder as an ISO file with the Windows image writer (IMAPI2).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [Parameter(Mandatory = $true)] [string]$OutFile
    )

    if (-not $PSCmdlet.ShouldProcess($OutFile, 'Write the ISO file')) { return }
    if (-not ('HLIsoWriter' -as [type])) {
        # A COM stream can only be read from compiled code; this small helper copies it to a file.
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class HLIsoWriter
{
    public static long Save(object stream, string path)
    {
        IStream source = (IStream)stream;
        byte[] buffer = new byte[1048576];
        IntPtr read = Marshal.AllocHGlobal(sizeof(int));
        long total = 0;
        try
        {
            using (FileStream file = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
            {
                while (true)
                {
                    source.Read(buffer, buffer.Length, read);
                    int count = Marshal.ReadInt32(read);
                    if (count <= 0) { break; }
                    file.Write(buffer, 0, count);
                    total += count;
                }
            }
        }
        finally { Marshal.FreeHGlobal(read); }
        return total;
    }
}
'@
    }
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $image.FileSystemsToCreate = 7      # ISO 9660 + Joliet + UDF
    $image.VolumeName = 'HALTLAUNCH'
    $image.Root.AddTree($Folder, $false)
    $result = $image.CreateResultImage()
    $bytes = [HLIsoWriter]::Save($result.ImageStream, $OutFile)
    Write-Verbose "ISO bytes written: $bytes"
}

# Loaded with a dot (by the tests): only the functions above are wanted.
if ($MyInvocation.InvocationName -eq '.') { return }

$ErrorActionPreference = 'Stop'
if (-not $SourceRoot) { $SourceRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$root = [System.IO.Path]::GetFullPath($SourceRoot).TrimEnd('\', '/')
$version = [string](Import-PowerShellDataFile -LiteralPath (Join-Path -Path $root -ChildPath 'app\HaltLaunchApp.psd1')).ModuleVersion
if (-not $OutFile) { $OutFile = Join-Path -Path $root -ChildPath "dist\HaltLaunch-$version.iso" }
$OutFile = [System.IO.Path]::GetFullPath($OutFile)
$staging = Join-Path -Path $root -ChildPath 'dist\iso-staging'

$files = @(Get-HLIsoFileList -SourceRoot $root)
Write-Output "HaltLaunch ISO: $($files.Count) files -> $OutFile"

if (-not $PSCmdlet.ShouldProcess($OutFile, 'Build the HaltLaunch ISO (replaces an older file of the same name)')) { return }
$null = New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force
if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
try {
    New-HLIsoStaging -Files $files -Staging $staging -Confirm:$false
    if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
    Write-HLIsoImage -Folder $staging -OutFile $OutFile -Confirm:$false
}
finally {
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
}
$item = Get-Item -LiteralPath $OutFile
Write-Output ("Written: {0} ({1:N1} MB)" -f $item.FullName, ($item.Length / 1MB))
Write-Output ("SHA-256: {0}" -f (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLowerInvariant())
Write-Output 'Attach it to the VM as a DVD drive (Hyper-V Manager > the VM > Settings > DVD Drive > Image file), then read README-VM.txt on it.'
