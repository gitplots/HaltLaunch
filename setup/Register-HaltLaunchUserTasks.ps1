#Requires -Version 7.0
<#
.SYNOPSIS
    Linux and macOS: registers HaltLaunch's two background tasks for your own account, the
    watcher and the weekly review. Run as your NORMAL user. Needs no administrator.

.DESCRIPTION
    With no parameters it shows what it will write and asks before changing anything.

    What it changes:

      Linux   writes three small files into ~/.config/systemd/user and switches them on with
              "systemctl --user": the watcher (starts when you sign in) and the weekly review
              with its timer (Sundays 10:00). Needs systemd running for your account; without
              it nothing is set up, and there is no cron fallback.
      macOS   writes two files into ~/Library/LaunchAgents and loads them with launchctl:
              the watcher (starts when you sign in) and the weekly review (Sundays 10:00).

    Both tasks run as you, load the module from this project folder, and are never elevated.
    The weekly admin audit of Windows is not part of this.

    What it gives up:
      * A PowerShell process runs in the background while you are signed in (the watcher).
      * For each new installer, script or archive in Downloads, its SHA-256 hash (never the
        file) is sent to VirusTotal: one lookup each, when a VirusTotal key is stored.

    To undo everything:
        pwsh -NoProfile -File ./setup/Register-HaltLaunchUserTasks.ps1 -Unregister

    On Windows use setup\Register-HaltLaunchTasks.ps1 in an administrator window instead.

.PARAMETER Unregister
    Switches the two tasks off and deletes their files.

.PARAMETER Status
    Only shows whether the files are in place. Changes nothing.

.EXAMPLE
    pwsh -NoProfile -File ./setup/Register-HaltLaunchUserTasks.ps1

.EXAMPLE
    pwsh -NoProfile -File ./setup/Register-HaltLaunchUserTasks.ps1 -Status
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Unregister,

    [switch]$Status
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path -Path (Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'HaltLaunch') -ChildPath 'HaltLaunch.psd1'
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { throw "HaltLaunch module not found: $modulePath" }
Import-Module $modulePath -Force
$module = Get-Module -Name HaltLaunch

if (& $module { Test-HLWindows }) {
    Write-Output 'This script is for Linux and macOS. On Windows, open an administrator window and run setup\Register-HaltLaunchTasks.ps1.'
    return
}
if ([Environment]::UserName -eq 'root') {
    Write-Output 'Run this as your normal user, not as root: the tasks belong to the account that uses HaltLaunch. Nothing was changed.'
    return
}

$items = @(& $module { Get-HLUserTaskDefinition })
$state = @(& $module { Get-HLUserTaskState })

if ($Status) {
    foreach ($row in $state) { Write-Output ('{0,-14} {1,-9} {2}' -f $row.Task, $row.State, $row.Path) }
    return
}

if ($Unregister) {
    Write-Output 'This will switch off and remove:'
    foreach ($item in $items) { Write-Output "  $($item.Path)" }
    Write-Output 'Your reports, settings and secrets are not touched.'
    if (-not $PSCmdlet.ShouldProcess('the HaltLaunch background tasks for your account', 'Remove')) {
        Write-Output 'Nothing was changed (you answered no).'
        return
    }
    & $module { Unregister-HLUserTask -Confirm:$false } | ForEach-Object { Write-Output $_ }
    Write-Output 'Done.'
    return
}

Write-Output 'HaltLaunch background tasks for your account (no administrator needed)'
Write-Output ''
Write-Output "Module they load: $modulePath"
Write-Output ''
Write-Output 'Files to write:'
foreach ($item in $items) { Write-Output ('  {0}   ({1}, {2})' -f $item.Path, $item.Task, $item.When) }
Write-Output ''
Write-Output 'What you give up: a PowerShell process in the background while you are signed in; one'
Write-Output 'VirusTotal hash lookup (never the file) per new installer or archive in Downloads.'
Write-Output 'To undo: run this script again with -Unregister'
Write-Output ''

try { & $module { Assert-HLUserTaskSupport } }
catch {
    Write-Output $_.Exception.Message
    Write-Output 'Nothing was changed.'
    return
}
if (-not $PSCmdlet.ShouldProcess('two background tasks for your account', 'Register')) {
    Write-Output 'Nothing was changed (you answered no).'
    return
}
& $module { Register-HLUserTask -Confirm:$false } | ForEach-Object { Write-Output $_ }
Write-Output 'Done. The watcher is running now; the weekly review runs on Sundays at 10:00.'
