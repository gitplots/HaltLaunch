#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Lets one Windows account use Hyper-V virtual machines without an admin window, so the
    HaltLaunch app can run its checks inside a VM.

.DESCRIPTION
    Run this yourself in an ADMIN PowerShell window. HaltLaunch never runs it for you.

    Adds the account to the local group "Hyper-V Administrators" (SID S-1-5-32-578).
    With -Remove it takes the account out of that group again.

    What it changes: the members of that one local group. Nothing else.
    The change counts the next time the account signs in (sign out and in again).

    What it gives up: a member of Hyper-V Administrators can control every virtual machine
    on this PC without an admin prompt - start, stop, change, delete, and connect to them,
    and attach disks to them. So can any program that runs as that account. Treat it as
    close to administrator rights on this PC itself: whoever controls the virtual machines
    can reach this PC's disks through them.

    To undo:
        .\setup\Enable-VMAccess.ps1 -Remove

.PARAMETER UserName
    The account to add, as PC\name. Default: the account this window runs as. If your admin
    window runs as a different account than the one you normally use, give your normal one.

.PARAMETER Remove
    Take the account out of the group instead.

.EXAMPLE
    .\setup\Enable-VMAccess.ps1 -WhatIf

.EXAMPLE
    .\setup\Enable-VMAccess.ps1 -UserName '<computer>\<user>'

.EXAMPLE
    .\setup\Enable-VMAccess.ps1 -Remove
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$UserName = "$env:USERDOMAIN\$env:USERNAME",

    [switch]$Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$sid = 'S-1-5-32-578'   # Hyper-V Administrators

$group = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue
if ($null -eq $group) {
    Write-Warning 'The group "Hyper-V Administrators" does not exist, so Hyper-V is not installed on this PC. Nothing was changed.'
    Write-Warning 'To install Hyper-V first, read and run: .\setup\Enable-Isolation.ps1 -IncludeHyperV   (then restart).'
    return
}

$isMember = $false
try {
    $isMember = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop | Where-Object { $_.Name -eq $UserName }).Count -gt 0
}
catch {
    Write-Warning "The members of the group could not be listed ($($_.Exception.Message)). Carrying on."
}

if ($Remove) {
    if (-not $isMember) {
        Write-Output "$UserName is not in Hyper-V Administrators. No change."
        return
    }
    if ($PSCmdlet.ShouldProcess($UserName, 'Remove from the local group Hyper-V Administrators')) {
        Remove-LocalGroupMember -SID $sid -Member $UserName
        Write-Output "$UserName was removed from Hyper-V Administrators."
        Write-Output 'It counts after that account signs out and in again. The HaltLaunch app can then no longer reach a VM.'
    }
    else {
        Write-Output 'Nothing was changed.'
    }
    return
}

if ($isMember) {
    Write-Output "$UserName is already in Hyper-V Administrators. No change."
    return
}

Write-Output "Account to add: $UserName"
Write-Output 'What you give up: this account, and every program running as it, can then control every'
Write-Output 'virtual machine on this PC without an admin prompt (start, stop, change, delete, connect, attach disks).'
Write-Output 'Treat that as close to administrator rights on this PC itself.'
if ($PSCmdlet.ShouldProcess($UserName, 'Add to the local group Hyper-V Administrators')) {
    Add-LocalGroupMember -SID $sid -Member $UserName
    Write-Output "$UserName was added to Hyper-V Administrators."
    Write-Output 'Now sign out of Windows and sign in again; the change does not count before that.'
    Write-Output 'To undo: .\setup\Enable-VMAccess.ps1 -Remove'
}
else {
    Write-Output 'Nothing was changed.'
}
