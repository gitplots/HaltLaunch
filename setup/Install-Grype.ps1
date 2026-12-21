#Requires -Version 5.1
<#
.SYNOPSIS
    Sets up the optional "Container image scan" add-on for your account, updates its vulnerability
    database, or removes it again.

.DESCRIPTION
    Run as your NORMAL user. Never run this in an admin window: nothing here needs one.

    Grype is a free vulnerability scanner for container images, made by Anchore. HaltLaunch does
    not ship it. This script lists what it would download and asks before each step:

      1. Grype itself: the version pinned in HaltLaunch\Data\prerequisites.json, from Grype's own
         releases on GitHub. The download is checked against the SHA-256 recorded in that file
         before it is unpacked into your HaltLaunch data folder (tools\grype). About 30 MB. It
         is not installed for the whole computer.
      2. Its vulnerability database: Grype's own updater (grype db update) fetches it from
         grype.anchore.io into tools\grype-db in the same folder. A download of about 245 MB
         that takes about 4.3 GB of disk space.

    What you give up: that disk space, and your computer asks Grype's server for a newer
    database at most once a day when you run something in a container. Nothing about your
    images or files is sent. Your own antivirus may look at the downloaded program; HaltLaunch
    never asks it to leave a folder alone.

.PARAMETER UpdateDatabase
    Only have Grype fetch a newer database. It is started at most once a day.

.PARAMETER Remove
    Delete Grype and its database from your HaltLaunch data folder.

.EXAMPLE
    .\setup\Install-Grype.ps1 -WhatIf
    Shows the plan and changes nothing.

.EXAMPLE
    .\setup\Install-Grype.ps1 -UpdateDatabase
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Update', Mandatory = $true)]
    [switch]$UpdateDatabase,

    [Parameter(ParameterSetName = 'Remove', Mandatory = $true)]
    [switch]$Remove
)

Set-StrictMode -Version Latest

function Update-GrypeDatabase {
    # Grype's own updater is the only thing that ever fetches the database.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller has asked.')]
    param($Module)
    # What it says goes to the information stream: its one output is whether it worked.
    Write-Information 'Grype looks for a newer vulnerability database (a download of about 245 MB when there is one). This can take a few minutes.' -InformationAction Continue
    $done = & $Module { Invoke-HLGrypeDatabaseUpdate }
    if (-not $done.Ran -and $done.Ok) { Write-Information "Nothing was fetched: $($done.Reason)." -InformationAction Continue; return $true }
    if (-not $done.Ok) { Write-Warning "$($done.Reason). Check your connection and run this again: .\setup\Install-Grype.ps1 -UpdateDatabase"; return $false }
    Write-Information "Grype's vulnerability database is up to date." -InformationAction Continue
    $true
}

# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user.'
}

# Only a clear yes goes on. A question that cannot be asked (no console) is a no.
$ask = {
    param([string]$Target, [string]$Action)
    try { return [bool]$PSCmdlet.ShouldProcess($Target, $Action) }
    catch {
        Write-Information 'The question could not be asked in this window, so nothing was changed.' -InformationAction Continue
        return $false
    }
}

$projectRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path (Join-Path $projectRoot 'HaltLaunch') 'HaltLaunch.psd1') -Force
$module = Get-Module HaltLaunch
$tool = & $module { Get-HLReleaseTool -Name Grype }
$database = & $module { Get-HLGrypeDatabaseFolder }

if ($Remove) {
    Write-Output 'This removes Grype and its vulnerability database from your HaltLaunch data folder:'
    Write-Output "  $($tool.Folder)"
    Write-Output "  $database"
    if (-not (Test-Path -LiteralPath $tool.Folder) -and -not (Test-Path -LiteralPath $database)) {
        Write-Output 'There are no such folders, so nothing was removed.'
    }
    elseif (& $ask -Target "$($tool.Folder) and $database" -Action 'Delete Grype and its vulnerability database') {
        $null = & $module { Clear-HLToolFolder -Folder 'grype' }
        $null = & $module { Clear-HLToolFolder -Folder 'grype-db' }
        # An explicit removal: nothing left behind brings the add-on back until it is set up again.
        $null = & $module { Set-HLAddonChoice -Id 'image-scan' -TurnedOn $false -Confirm:$false }
        Write-Output 'Removed.'
    }
    return
}

if ($UpdateDatabase) {
    if (-not (& $module { Get-HLReleaseToolProgram -Name Grype })) {
        Write-Output 'Grype is not installed, so there is nothing to update. Set the add-on up first: .\setup\Install-Grype.ps1'
        return
    }
    $null = Update-GrypeDatabase -Module $module
    return
}

Write-Output 'Grype, a free vulnerability scanner for container images by Anchore.'
if (-not $tool.Available) {
    Write-Output "Grype's maker publishes no program for this kind of computer ($($tool.Key)), so this add-on cannot be set up here. Nothing was changed."
    return
}
Write-Output "  Program:   Grype $($tool.Version), about $($tool.SizeMB) MB"
Write-Output "             from     $($tool.Uri)"
Write-Output "             SHA-256  $($tool.Sha256)"
Write-Output "             to       $($tool.Folder)"
Write-Output "  Database:  about 245 MB from grype.anchore.io, about 4.3 GB on disk, in $database"
Write-Output ''
if (-not (& $module { Test-HLCommandFound -Name 'docker' })) {
    Write-Output 'Docker was not found on this computer. Grype only has something to look at when run-isolated uses a container (the Safe box add-on with Docker).'
    Write-Output ''
}

$installed = [string](& $module { Get-HLReleaseToolInstalledVersion -Name Grype })
$program = [string](& $module { Get-HLReleaseToolProgram -Name Grype })
if ($program -and $installed -eq $tool.Version) {
    Write-Output "Grype $installed is already there."
}
elseif (& $ask -Target $tool.Folder -Action "Download Grype $($tool.Version) from its maker and check its fingerprint") {
    try {
        $null = & $module { Install-HLReleaseTool -Name Grype }
        Write-Output "Installed Grype $($tool.Version): the fingerprint matched."
    }
    catch {
        Write-Warning "Grype was not installed: $($_.Exception.Message)"
        return
    }
}
else {
    Write-Output 'Grype was not downloaded.'
    return
}

if (& $module { Test-HLGrypeDatabase }) {
    Write-Output 'Grype already has a vulnerability database. Grype looks for a newer one at most once a day.'
}
elseif (& $ask -Target $database -Action 'Have Grype fetch its vulnerability database (about 245 MB, about 4.3 GB on disk)') {
    if (-not (Update-GrypeDatabase -Module $module)) { return }
}
else {
    Write-Output 'The database was not fetched. Until it is, a container image scan says NOT CHECKED.'
    return
}

Write-Output ''
Write-Output 'The Container image scan add-on is set up. run-isolated now has Grype look at the container image first.'
