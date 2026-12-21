#Requires -Version 7.0
<#
.SYNOPSIS
    Linux and macOS: sets up HaltLaunch's admin audit, the one small read-only script that runs
    as root. YOU run this with sudo; HaltLaunch never runs it for you and never asks for a
    password.

.DESCRIPTION
    It shows what it will do and asks before changing anything.

    What it changes:

      1. Creates the folder /var/lib/haltlaunch (Linux) or /Library/Application Support/HaltLaunch
         (macOS). Only root can write there. Its "out" folder can be read by your account's
         group and by root, by nobody else.
      2. Copies setup/system/Write-HaltLaunchUnixAdminAudit.ps1 into that folder. Root owns the
         copy, so a normal account cannot change what runs as root.
      3. Runs that copy once. It reads every account's cron table and the system log for a
         short list of programs, and writes one file: out/admin-audit.json. It changes nothing.
      4. Only with -KeepUpdated: registers a weekly run (Sundays 09:30): a systemd timer on
         Linux, a LaunchDaemon on macOS.

    The copy that runs as root is started with the PowerShell this script runs in. If that
    PowerShell, or a folder it sits in, can be changed by a normal account, this script stops:
    root must never run a program a normal account can replace.

    What it gives up:
      * Entries of the system log (account names, addresses sign-ins came from, which programs
        ran with sudo) and other accounts' cron jobs are copied into the out folder, readable by
        your account's group.
      * With -KeepUpdated a root task runs every week.

    To undo everything:
        sudo pwsh -NoProfile -File ./setup/Register-HaltLaunchAdminAudit.ps1 -Unregister

.PARAMETER Once
    Copy the script and run it once. This is also what happens with no parameter.

.PARAMETER KeepUpdated
    Also register the weekly run.

.PARAMETER Unregister
    Removes the weekly run and the whole folder, report included.

.PARAMETER ReaderGroup
    The group that may read the report. Default: the primary group of the account that typed sudo.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Once,

    [switch]$KeepUpdated,

    [switch]$Unregister,

    [string]$ReaderGroup = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# This script runs as root, so it loads nothing from the project: it asks the system itself, here and only here.
$onMac = [bool]$IsMacOS; $onWindows = [bool]$IsWindows
if ($Once -and $KeepUpdated) { throw 'Use -Once or -KeepUpdated, not both.' }

if ($onWindows) {
    Write-Output 'This script is for Linux and macOS. On Windows, open an administrator window and run setup\Register-HaltLaunchTasks.ps1.'
    return
}
if ([Environment]::UserName -ne 'root') {
    Write-Output 'This script has to run as root. Read it first, then run it yourself with:'
    Write-Output "  sudo pwsh -NoProfile -File '$PSCommandPath'"
    Write-Output 'Nothing was changed.'
    return
}

$systemRoot = if ($onMac) { '/Library/Application Support/HaltLaunch' } else { '/var/lib/haltlaunch' }
$outFolder = "$systemRoot/out"
$sourceScript = Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath 'system') -ChildPath 'Write-HaltLaunchUnixAdminAudit.ps1'
$systemScript = "$systemRoot/Write-HaltLaunchUnixAdminAudit.ps1"
$shell = [string](Get-Process -Id $PID).Path
$unitFolder = '/etc/systemd/system'
$daemonFile = '/Library/LaunchDaemons/com.haltlaunch.admin-audit.plist'

function Invoke-Tool {
    param([string]$Program, [string[]]$Arguments)
    $said = @(& $Program @Arguments 2>&1 | ForEach-Object { [string]$_ })
    if ($LASTEXITCODE -ne 0) { throw "$Program $($Arguments -join ' ') ended with ${LASTEXITCODE}: $($said -join ' ')" }
    $said
}

function Test-RootOnlyPath {
    # True when the file and every folder above it belong to root and cannot be written by group or others.
    param([string]$Path)
    $current = $Path
    while ($current) {
        $answer = @(if ($onMac) { Invoke-Tool '/usr/bin/stat' @('-f', '%u %Lp', $current) } else { Invoke-Tool 'stat' @('-c', '%u %a', '--', $current) })
        if ($answer.Count -ne 1 -or ([string]$answer[0]) -notmatch '^(\d+) (\d+)$') { return $false }
        $owner = [int]$Matches[1]
        $mode = [Convert]::ToInt32($Matches[2], 8)
        # A sticky folder such as /tmp is still writable by anyone: not accepted either.
        if ($owner -ne 0 -or ($mode -band 0x12) -ne 0) { return $false }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
    $true
}

if ($Unregister) {
    Write-Output 'This will remove:'
    Write-Output "  the weekly run, if it was registered"
    Write-Output "  the folder $systemRoot and everything in it, the report included"
    if (-not $PSCmdlet.ShouldProcess("the HaltLaunch admin audit and $systemRoot", 'Remove')) {
        Write-Output 'Nothing was changed (you answered no).'
        return
    }
    if ($onMac) {
        if (Test-Path -LiteralPath $daemonFile) {
            & /bin/launchctl bootout 'system/com.haltlaunch.admin-audit' 2>$null | Out-Null
            Remove-Item -LiteralPath $daemonFile -Force
            Write-Output "Removed $daemonFile"
        }
    }
    else {
        $any = $false
        foreach ($name in 'haltlaunch-admin-audit.timer', 'haltlaunch-admin-audit.service') { if (Test-Path -LiteralPath "$unitFolder/$name") { $any = $true } }
        if ($any) {
            & systemctl disable --now haltlaunch-admin-audit.timer 2>$null | Out-Null
            foreach ($name in 'haltlaunch-admin-audit.timer', 'haltlaunch-admin-audit.service') {
                if (Test-Path -LiteralPath "$unitFolder/$name") { Remove-Item -LiteralPath "$unitFolder/$name" -Force; Write-Output "Removed $unitFolder/$name" }
            }
            & systemctl daemon-reload 2>$null | Out-Null
        }
    }
    if (Test-Path -LiteralPath $systemRoot) {
        Remove-Item -LiteralPath $systemRoot -Recurse -Force
        Write-Output "Removed folder: $systemRoot"
    }
    Write-Output 'Done.'
    return
}

# ---- Checks before anything is changed -----------------------------------------------------
if (-not (Test-Path -LiteralPath $sourceScript -PathType Leaf)) { throw "Admin audit script not found: $sourceScript" }
$realShell = [string](Get-Item -LiteralPath $shell).ResolvedTarget
if (-not $realShell) { $realShell = $shell }
if (-not (Test-RootOnlyPath -Path $realShell)) {
    Write-Output "Stopped: $realShell, or a folder it sits in, can be changed by an account other than root."
    Write-Output 'Root must never run a program a normal account can replace. Install PowerShell for the whole computer (your package manager, or the installer from Microsoft) and run this script with that one.'
    Write-Output 'Nothing was changed.'
    return
}
if (-not $ReaderGroup) {
    $sudoGroup = [string]$env:SUDO_GID
    if ($sudoGroup -match '^\d+$' -and $sudoGroup -ne '0') { $ReaderGroup = $sudoGroup }
}
if ($ReaderGroup -and $ReaderGroup -notmatch '^[A-Za-z0-9._-]+$') { throw "That is not a group name or number: $ReaderGroup" }
$sourceHash = (Get-FileHash -LiteralPath $sourceScript -Algorithm SHA256).Hash
$weekly = if (-not $KeepUpdated) { 'no (run this script again whenever you want a fresh report)' } elseif ($onMac) { "yes: $daemonFile, Sundays 09:30" } else { "yes: $unitFolder/haltlaunch-admin-audit.timer, Sundays 09:30" }

Write-Output 'HaltLaunch admin audit'
Write-Output ''
Write-Output "Script that will run as root: $systemScript"
Write-Output "  copied from $sourceScript"
Write-Output "  SHA-256 $sourceHash"
Write-Output "Started with:                 $realShell"
Write-Output "Report:                       $outFolder/admin-audit.json"
Write-Output "Readable by:                  root$(if ($ReaderGroup) { " and the group $ReaderGroup" } else { ' only (no group was given)' })"
Write-Output "Weekly run:                   $weekly"
Write-Output ''
Write-Output 'It only reads: every account''s cron table, and the system log for account tools, sudo, sshd, su and login.'
Write-Output 'What you give up: those log entries and cron jobs are copied into the report, readable as shown above.'
Write-Output "To undo: sudo pwsh -NoProfile -File '$PSCommandPath' -Unregister"
Write-Output ''

if (-not $PSCmdlet.ShouldProcess("the admin audit in $systemRoot", 'Set up')) {
    Write-Output 'Nothing was changed (you answered no).'
    return
}

# ---- 1. Folders only root can write to -------------------------------------------------------
foreach ($folder in $systemRoot, $outFolder) {
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $null = Invoke-Tool 'chown' @('0:0', $folder)
}
$null = Invoke-Tool 'chmod' @('755', $systemRoot)
if ($ReaderGroup) { $null = Invoke-Tool 'chown' @("0:$ReaderGroup", $outFolder); $null = Invoke-Tool 'chmod' @('750', $outFolder) }
else { $null = Invoke-Tool 'chmod' @('700', $outFolder) }

# ---- 2. The copy that runs as root -----------------------------------------------------------
Copy-Item -LiteralPath $sourceScript -Destination $systemScript -Force
$null = Invoke-Tool 'chown' @('0:0', $systemScript)
$null = Invoke-Tool 'chmod' @('644', $systemScript)
if ((Get-FileHash -LiteralPath $systemScript -Algorithm SHA256).Hash -ne $sourceHash) { throw 'The copy does not match the script it was copied from. Nothing was run.' }
Write-Output "Copied the audit script to $systemScript"

# ---- 3. Run it once --------------------------------------------------------------------------
& $realShell -NoProfile -NonInteractive -File $systemScript | ForEach-Object { Write-Output $_ }
if ($LASTEXITCODE -ne 0) { throw "The audit script ended with $LASTEXITCODE." }
$report = "$outFolder/admin-audit.json"
if (Test-Path -LiteralPath $report -PathType Leaf) {
    $null = Invoke-Tool 'chmod' @($(if ($ReaderGroup) { '640' } else { '600' }), $report)
    if ($ReaderGroup) { $null = Invoke-Tool 'chown' @("0:$ReaderGroup", $report) }
}

# ---- 4. The weekly run -----------------------------------------------------------------------
if (-not $KeepUpdated) {
    Write-Output 'Done. No weekly run was registered.'
    return
}
# The same quoting rule as for the user-level tasks: one word per pair of quotes; $ and % doubled.
$word = { param([string]$Text) '"' + $Text.Replace('\', '\\').Replace('"', '\"').Replace('$', '$$').Replace('%', '%%') + '"' }
if ($onMac) {
    $xml = { param([string]$Text) $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;') }
    $plist = @(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        '<plist version="1.0">'
        '<dict>'
        '  <key>Label</key>'
        '  <string>com.haltlaunch.admin-audit</string>'
        '  <key>ProgramArguments</key>'
        '  <array>'
        "    <string>$(& $xml $realShell)</string>"
        '    <string>-NoProfile</string>'
        '    <string>-NonInteractive</string>'
        '    <string>-File</string>'
        "    <string>$(& $xml $systemScript)</string>"
        '  </array>'
        '  <key>StartCalendarInterval</key>'
        '  <dict>'
        '    <key>Weekday</key>'
        '    <integer>0</integer>'
        '    <key>Hour</key>'
        '    <integer>9</integer>'
        '    <key>Minute</key>'
        '    <integer>30</integer>'
        '  </dict>'
        '  <key>Umask</key>'
        "  <integer>$(if ($ReaderGroup) { 23 } else { 63 })</integer>"
        '</dict>'
        '</plist>'
        ''
    ) -join "`n"
    [System.IO.File]::WriteAllText($daemonFile, $plist, (New-Object System.Text.UTF8Encoding($false)))
    $null = Invoke-Tool 'chown' @('0:0', $daemonFile)
    $null = Invoke-Tool 'chmod' @('644', $daemonFile)
    & /bin/launchctl bootout 'system/com.haltlaunch.admin-audit' 2>$null | Out-Null
    $null = Invoke-Tool '/bin/launchctl' @('bootstrap', 'system', $daemonFile)
    Write-Output "Registered the weekly run: $daemonFile"
}
else {
    if (-not (Get-Command -Name systemctl -CommandType Application -ErrorAction SilentlyContinue) -or -not (Test-Path -LiteralPath '/run/systemd/system' -PathType Container)) {
        Write-Output 'The weekly run was NOT registered: this computer does not run systemd, and HaltLaunch does not fall back to cron. The report above was still written; run this script again whenever you want a fresh one.'
        return
    }
    $service = @(
        '[Unit]', 'Description=HaltLaunch admin audit (read-only)', '', '[Service]', 'Type=oneshot'
        "ExecStart=$(& $word $realShell) `"-NoProfile`" `"-NonInteractive`" `"-File`" $(& $word $systemScript)"
        # The report is made readable by root and the reader group only, never by everyone.
        $(if ($ReaderGroup) { "Group=$ReaderGroup" } else { 'Group=0' })
        $(if ($ReaderGroup) { 'UMask=0027' } else { 'UMask=0077' })
        ''
    ) -join "`n"
    $timer = @('[Unit]', 'Description=HaltLaunch admin audit, Sundays 09:30', '', '[Timer]', 'OnCalendar=Sun *-*-* 09:30:00', 'Persistent=true', '', '[Install]', 'WantedBy=timers.target', '') -join "`n"
    [System.IO.File]::WriteAllText("$unitFolder/haltlaunch-admin-audit.service", $service, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText("$unitFolder/haltlaunch-admin-audit.timer", $timer, (New-Object System.Text.UTF8Encoding($false)))
    foreach ($name in 'haltlaunch-admin-audit.service', 'haltlaunch-admin-audit.timer') { $null = Invoke-Tool 'chown' @('0:0', "$unitFolder/$name"); $null = Invoke-Tool 'chmod' @('644', "$unitFolder/$name") }
    $null = Invoke-Tool 'systemctl' @('daemon-reload')
    $null = Invoke-Tool 'systemctl' @('enable', '--now', 'haltlaunch-admin-audit.timer')
    Write-Output "Registered the weekly run: $unitFolder/haltlaunch-admin-audit.timer"
}
Write-Output 'Done.'
