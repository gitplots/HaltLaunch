#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Turns Windows Sandbox (and, if you ask, Hyper-V) on or off, so HaltLaunch can test-run risky
    files in a throwaway VM.

.DESCRIPTION
    Run this yourself in an ADMIN PowerShell window. HaltLaunch never runs it for you.

    Enables the Windows optional feature Containers-DisposableClientVM (Windows Sandbox).
    With -IncludeHyperV it also enables Microsoft-Hyper-V (all sub-features). With -HyperVOnly it
    acts on Hyper-V alone and never touches Windows Sandbox.

    With -Remove it switches the same features off again (-NoRestart). Say first, before any change:
    a restart is needed before it counts; virtual machines are not deleted but will not start while
    Hyper-V is off; Docker Desktop on WSL2 is not affected.

    What it changes: Windows optional features only. Nothing is enabled or disabled until you restart.
    What it gives up: a little disk space and the hypervisor staying on. Hyper-V can
    conflict with some other virtualisation software (older VirtualBox/VMware versions).

    To undo by hand:
        Disable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM
        Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All

.PARAMETER IncludeHyperV
    Also act on Hyper-V (with -Remove: also turn it off). Not needed for Windows Sandbox or for
    Docker Desktop on WSL2.

.PARAMETER HyperVOnly
    Act on Hyper-V (Microsoft-Hyper-V-All) only, for turning on and for -Remove. Cannot be
    combined with -IncludeHyperV.

.PARAMETER Remove
    Turn the features off instead of on. Asks first, like turning them on.

.EXAMPLE
    .\setup\Enable-Isolation.ps1

.EXAMPLE
    .\setup\Enable-Isolation.ps1 -IncludeHyperV

.EXAMPLE
    .\setup\Enable-Isolation.ps1 -Remove -HyperVOnly
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$IncludeHyperV,

    [switch]$HyperVOnly,

    [switch]$Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-IsolationFeature {
    # The Windows features this run acts on. -HyperVOnly never includes the Sandbox feature.
    param([switch]$IncludeHyperV, [switch]$HyperVOnly, [switch]$Remove)
    $null = $Remove # Removing acts on the same features as enabling.
    if ($HyperVOnly -and $IncludeHyperV) { throw 'Use -HyperVOnly (Hyper-V alone) or -IncludeHyperV (Windows Sandbox and Hyper-V), not both.' }
    if ($HyperVOnly) { return @('Microsoft-Hyper-V-All') }
    $features = @('Containers-DisposableClientVM')
    if ($IncludeHyperV) { $features += 'Microsoft-Hyper-V-All' }
    $features
}

function Get-EnableRestartNotice {
    # The restart line after switching features on: it names only what this run switched on.
    param([string[]]$Feature)
    $names = @()
    if ($Feature -contains 'Containers-DisposableClientVM') { $names += 'Windows Sandbox' }
    if ($Feature -contains 'Microsoft-Hyper-V-All') { $names += 'Hyper-V' }
    $what = if ($names.Count -gt 1) { "$($names -join ' and ') work" } elseif ($names.Count -eq 1) { "$($names[0]) works" } else { 'the change counts' }
    "A RESTART IS NEEDED before $what. This script does not restart the PC."
}

function Get-RemoveNotice {
    # What to say before a removal, in plain words.
    param([string[]]$Feature)
    $lines = @('A restart is needed before the change counts. This script does not restart the PC.')
    if ($Feature -contains 'Microsoft-Hyper-V-All') {
        $lines += 'Your virtual machines are not deleted, but they will not start while Hyper-V is off.'
    }
    $lines += 'Docker Desktop on WSL2 is not affected.'
    $lines
}

$features = @(Get-IsolationFeature -IncludeHyperV:$IncludeHyperV -HyperVOnly:$HyperVOnly -Remove:$Remove)

if ($Remove) {
    Write-Output ("Turning off: " + ($features -join ', '))
    foreach ($line in (Get-RemoveNotice -Feature $features)) { Write-Output $line }
    Write-Output ''
}

$restartNeeded = $false

foreach ($name in $features) {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName $name
    if ($null -eq $feature) {
        Write-Warning "Feature '$name' is not available on this edition of Windows. Skipped."
        continue
    }

    if ($Remove) {
        if ($feature.State -ne 'Enabled') {
            Write-Output "$name is already off. No change."
            continue
        }
        if ($PSCmdlet.ShouldProcess($name, 'Disable Windows optional feature')) {
            $result = Disable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart
            Write-Output "$name turned off."
            if ($result.RestartNeeded) {
                $restartNeeded = $true
            }
        }
        else {
            Write-Output "$name skipped (you answered no)."
        }
        continue
    }

    if ($feature.State -eq 'Enabled') {
        Write-Output "$name is already enabled. No change."
        continue
    }

    if ($PSCmdlet.ShouldProcess($name, 'Enable Windows optional feature')) {
        $result = Enable-WindowsOptionalFeature -Online -FeatureName $name -All -NoRestart
        Write-Output "$name enabled."
        if ($result.RestartNeeded) {
            $restartNeeded = $true
        }
    }
    else {
        Write-Output "$name skipped (you answered no)."
    }
}

if ($restartNeeded) {
    Write-Output ''
    if ($Remove) { Write-Output 'A RESTART IS NEEDED before the change counts. This script does not restart the PC.' }
    else { Write-Output (Get-EnableRestartNotice -Feature $features) }
    Write-Output 'Save your work and restart when you are ready.'
}
else {
    Write-Output ''
    Write-Output 'No restart needed.'
}
