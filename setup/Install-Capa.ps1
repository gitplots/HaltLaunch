#Requires -Version 5.1
<#
.SYNOPSIS
    Sets up the optional "What a program can do" add-on for your account, or removes it again.

.DESCRIPTION
    Run as your NORMAL user. Never run this in an admin window: nothing here needs one.

    capa is a free program by Mandiant's FLARE team. It reads the code of a program without
    running it and names what the program is able to do: write files, use the network, record
    keystrokes and so on. HaltLaunch does not ship it. This script lists what it would download
    and asks first:

      capa itself: the version pinned in HaltLaunch\Data\prerequisites.json, from capa's own
      releases on GitHub. The download is checked against the SHA-256 recorded in that file
      before it is unpacked into your HaltLaunch data folder (tools\capa). About 35 to 46 MB.
      Its rules come inside the program; nothing else is downloaded.

    What you give up: that disk space, and a check of a program takes longer (seconds for a small
    program, minutes for a large one, up to the ProgramAbilitiesSeconds setting). Your own
    antivirus may look at the downloaded program; HaltLaunch never asks it to leave a folder
    alone.

.PARAMETER Remove
    Delete capa from your HaltLaunch data folder.

.EXAMPLE
    .\setup\Install-Capa.ps1 -WhatIf
    Shows the plan and changes nothing.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Remove', Mandatory = $true)]
    [switch]$Remove
)

Set-StrictMode -Version Latest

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
$tool = & $module { Get-HLReleaseTool -Name Capa }

if ($Remove) {
    Write-Output 'This removes capa from your HaltLaunch data folder:'
    Write-Output "  $($tool.Folder)"
    if (-not (Test-Path -LiteralPath $tool.Folder)) {
        Write-Output 'There is no such folder, so nothing was removed.'
    }
    elseif (& $ask -Target $tool.Folder -Action 'Delete capa') {
        $null = & $module { Clear-HLToolFolder -Folder 'capa' }
        # An explicit removal: nothing left behind brings the add-on back until it is set up again.
        $null = & $module { Set-HLAddonChoice -Id 'program-abilities' -TurnedOn $false -Confirm:$false }
        Write-Output 'Removed.'
    }
    return
}

Write-Output 'capa, a free program by Mandiant''s FLARE team that reads a program''s code without running it and names what the program can do.'
if (-not $tool.Available) {
    Write-Output "capa's maker publishes no program for this kind of computer ($($tool.Key)), so this add-on cannot be set up here. Nothing was changed."
    return
}
Write-Output "  Program:  capa $($tool.Version), about $($tool.SizeMB) MB (its rules are inside it)"
Write-Output "            from     $($tool.Uri)"
Write-Output "            SHA-256  $($tool.Sha256)"
Write-Output "            to       $($tool.Folder)"
Write-Output ''

$installed = [string](& $module { Get-HLReleaseToolInstalledVersion -Name Capa })
$program = [string](& $module { Get-HLReleaseToolProgram -Name Capa })
if ($program -and $installed -eq $tool.Version) {
    Write-Output "capa $installed is already there."
}
elseif (& $ask -Target $tool.Folder -Action "Download capa $($tool.Version) from its maker and check its fingerprint") {
    try {
        $null = & $module { Install-HLReleaseTool -Name Capa }
        Write-Output "Installed capa $($tool.Version): the fingerprint matched."
    }
    catch {
        Write-Warning "capa was not installed: $($_.Exception.Message)"
        return
    }
}
else {
    Write-Output 'capa was not downloaded.'
    return
}

Write-Output ''
Write-Output 'The What a program can do add-on is set up. check-installer now has capa read a program''s code.'
