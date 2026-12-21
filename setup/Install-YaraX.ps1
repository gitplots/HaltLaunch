#Requires -Version 5.1
<#
.SYNOPSIS
    Sets up the optional "Malware patterns" add-on for your account, fetches a newer rule file,
    or removes it again.

.DESCRIPTION
    Run as your NORMAL user. Never run this in an admin window: nothing here needs one.

    YARA-X is a free program by VirusTotal that reads a file and says which YARA rules match it.
    A YARA rule is a written-down pattern of one known piece of malware. The rules are the "core"
    set of the YARA Forge project, which collects rules from many authors. HaltLaunch ships
    neither. This script lists what it would download and asks before each step:

      1. YARA-X itself: the version pinned in HaltLaunch\Data\prerequisites.json, from YARA-X's
         own releases on GitHub. The download is checked against the SHA-256 recorded in that
         file before it is unpacked into your HaltLaunch data folder (tools\yara-x). About 10 MB.
      2. The rule file: the release of YARA Forge pinned in the same file, checked the same
         way, into tools\yara-rules. About 2 MB to download, about 8 MB on disk.

    What you give up: a little disk space. Your own antivirus may flag or remove the rule file,
    because it holds the patterns of known malware. HaltLaunch never asks an antivirus to leave
    a folder alone; if the rule file goes missing, a check says NOT CHECKED and why.

    The rule file holds rules under several licences, each named in the rule itself. Some limit
    what you may do with the rules (for example offering them as a paid service). HaltLaunch
    uses them unchanged, on your PC only, and never passes them on.

.PARAMETER UpdateRules
    Look for a newer rule file. HaltLaunch looks at most once a day. A newer file is used only
    when it comes from a release of the YARA Forge project on GitHub that is at least as old as
    the PackageCooldownHours setting, its SHA-256 equals the one GitHub publishes for it, and
    YARA-X can load it. Until then the rule file in use stays.

.PARAMETER Remove
    Delete YARA-X and the rule file from your HaltLaunch data folder.

.EXAMPLE
    .\setup\Install-YaraX.ps1 -WhatIf
    Shows the plan and changes nothing.

.EXAMPLE
    .\setup\Install-YaraX.ps1 -UpdateRules
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Update', Mandatory = $true)]
    [switch]$UpdateRules,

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
$tool = & $module { Get-HLReleaseTool -Name YaraX }
$rules = & $module { Get-HLYaraRuleInfo }
$pinnedRules = (& $module { Get-HLPinnedVersion }).yaraX.rules
$stamp = Join-Path (Split-Path -Parent $tool.Folder) 'yara-rules-last-check.txt'

if ($Remove) {
    Write-Output 'This removes YARA-X and the rule file from your HaltLaunch data folder:'
    Write-Output "  $($tool.Folder)"
    Write-Output "  $($rules.Folder)"
    if (-not (Test-Path -LiteralPath $tool.Folder) -and -not (Test-Path -LiteralPath $rules.Folder)) {
        Write-Output 'There are no such folders, so nothing was removed.'
    }
    elseif (& $ask -Target "$($tool.Folder) and $($rules.Folder)" -Action 'Delete YARA-X and the rule file') {
        $null = & $module { Clear-HLToolFolder -Folder 'yara-x' }
        $null = & $module { Clear-HLToolFolder -Folder 'yara-rules' }
        if (Test-Path -LiteralPath $stamp -PathType Leaf) { Remove-Item -LiteralPath $stamp -Force }
        # An explicit removal: nothing left behind brings the add-on back until it is set up again.
        $null = & $module { Set-HLAddonChoice -Id 'malware-patterns' -TurnedOn $false -Confirm:$false }
        Write-Output 'Removed.'
    }
    return
}

if ($UpdateRules) {
    if (-not (& $module { Get-HLReleaseToolProgram -Name YaraX })) {
        Write-Output 'YARA-X is not installed, so there is nothing to update. Set the add-on up first: .\setup\Install-YaraX.ps1'
        return
    }
    Write-Output 'Looking for a newer rule file among the releases of the YARA Forge project on GitHub.'
    $done = & $module { Invoke-HLYaraRuleUpdate }
    if ($done.Changed) { Write-Output "The rule file is now the one of $($done.Version): its fingerprint matched the one GitHub publishes, and YARA-X can load it." }
    elseif ($done.Ok) { Write-Output "Nothing was changed: $($done.Reason)." }
    else { Write-Warning "The rule file in use was not changed: $($done.Reason)" }
    return
}

Write-Output 'YARA-X, a free program by VirusTotal that matches files against written-down patterns of known malware (YARA rules).'
if (-not $tool.Available) {
    Write-Output "YARA-X's maker publishes no program for this kind of computer ($($tool.Key)), so this add-on cannot be set up here. Nothing was changed."
    return
}
$rulesUri = ([string]$pinnedRules.url).Replace('{version}', [string]$pinnedRules.version).Replace('{file}', [string]$pinnedRules.file)
Write-Output "  Program:  YARA-X $($tool.Version), about $($tool.SizeMB) MB"
Write-Output "            from     $($tool.Uri)"
Write-Output "            SHA-256  $($tool.Sha256)"
Write-Output "            to       $($tool.Folder)"
Write-Output "  Rules:    the YARA Forge core rules of $($pinnedRules.version), about $($pinnedRules.mb) MB"
Write-Output "            from     $rulesUri"
Write-Output "            SHA-256  $($pinnedRules.sha256)"
Write-Output "            to       $($rules.Folder)"
Write-Output '  The rule file holds rules under several licences, each named in the rule itself. Your antivirus may flag it.'
Write-Output ''

$installed = [string](& $module { Get-HLReleaseToolInstalledVersion -Name YaraX })
$program = [string](& $module { Get-HLReleaseToolProgram -Name YaraX })
if ($program -and $installed -eq $tool.Version) {
    Write-Output "YARA-X $installed is already there."
}
elseif (& $ask -Target $tool.Folder -Action "Download YARA-X $($tool.Version) from its maker and check its fingerprint") {
    try {
        $null = & $module { Install-HLReleaseTool -Name YaraX }
        Write-Output "Installed YARA-X $($tool.Version): the fingerprint matched."
    }
    catch {
        Write-Warning "YARA-X was not installed: $($_.Exception.Message)"
        return
    }
}
else {
    Write-Output 'YARA-X was not downloaded.'
    return
}

if ($rules.Present) {
    Write-Output "The rule file is already there (the YARA Forge core rules of $($rules.Version)). For a newer one: .\setup\Install-YaraX.ps1 -UpdateRules"
}
elseif (& $ask -Target $rules.Folder -Action "Download the YARA Forge core rules of $($pinnedRules.version) and check their fingerprint") {
    try {
        $null = & $module { Install-HLYaraRule }
        Write-Output "Installed the rule file of $($pinnedRules.version): the fingerprint matched and YARA-X can load it."
    }
    catch {
        Write-Warning "The rule file was not installed: $($_.Exception.Message)"
        return
    }
}
else {
    Write-Output 'The rule file was not downloaded. Until it is, a check says NOT CHECKED for the malware patterns.'
    return
}

Write-Output ''
Write-Output 'The Malware patterns add-on is set up. check-installer and scan-repo now have YARA-X look for malware patterns.'
