#Requires -Version 7.0
<#
.SYNOPSIS
    Linux and macOS: writes down the few things HaltLaunch cannot see from a normal account.
    Run as root (through sudo), by you or by the weekly timer. It only reads.

.DESCRIPTION
    What it reads:
      * the cron tables of every account (the folders cron keeps them in);
      * the system log of the last days, for a short list of programs only: account tools
        (useradd, usermod, gpasswd, passwd ...), sudo, sshd, su and login. For sudo only the
        program that was run is kept, never its arguments.

    What it writes: one file, admin-audit.json, in the output folder, and nothing anywhere
    else. The folder must exist already (setup/Register-HaltLaunchAdminAudit.ps1 makes it).

    It loads no module, runs nothing from a user's folders, changes no setting and goes
    nowhere on the network.

.PARAMETER Days
    How many days of the system log to read. Default 8.

.PARAMETER OutFolder
    Where admin-audit.json is written.

.PARAMETER CronFolder
    The folders that hold one cron table per account.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 31)]
    [int]$Days = 8,

    # Default: /var/lib/haltlaunch/out on Linux, /Library/Application Support/HaltLaunch/out on macOS.
    [string]$OutFolder = '',

    [string[]]$CronFolder = @('/var/spool/cron/crontabs', '/var/spool/cron', '/var/at/tabs', '/usr/lib/cron/tabs'),

    [ValidateRange(100, 200000)]
    [int]$MaxEvents = 20000,

    # The journal program, by full path. Never looked up on PATH: this runs as root.
    [string[]]$JournalProgram = @('/usr/bin/journalctl', '/bin/journalctl'),

    # Where the journal keeps its files. With no journal file in any of them there is nothing to read.
    [string[]]$JournalFolder = @('/var/log/journal', '/run/log/journal')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# This script runs as root, so it loads nothing from the project: it asks the system itself, here and only here.
$onMac = [bool]$IsMacOS
if (-not $OutFolder) { $OutFolder = if ($onMac) { '/Library/Application Support/HaltLaunch/out' } else { '/var/lib/haltlaunch/out' } }

if (-not (Test-Path -LiteralPath $OutFolder -PathType Container)) {
    throw "The output folder $OutFolder does not exist. Run setup/Register-HaltLaunchAdminAudit.ps1 first."
}

$now = Get-Date
$from = $now.AddDays(-$Days)
$problems = New-Object System.Collections.Generic.List[string]

# 1. Every account's cron table.
$jobs = New-Object System.Collections.Generic.List[object]
$seenFiles = @{}
foreach ($folder in $CronFolder) {
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
    try { $files = @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop) }
    catch { $problems.Add("Cron tables in ${folder}: $($_.Exception.Message)"); continue }
    foreach ($file in $files) {
        if ($seenFiles.ContainsKey($file.FullName)) { continue }
        $seenFiles[$file.FullName] = $true
        try { $lines = @(Get-Content -LiteralPath $file.FullName -ErrorAction Stop) }
        catch { $problems.Add("Cron table $($file.FullName): $($_.Exception.Message)"); continue }
        foreach ($line in $lines) {
            $text = ([string]$line).Trim()
            if (-not $text -or $text.StartsWith('#') -or $text -match '^[A-Za-z_][A-Za-z0-9_]*\s*=') { continue }
            if ($text -match '^(@[a-z]+)\s+(.+)$' -or $text -match '^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$') {
                $jobs.Add([ordered]@{ account = $file.Name; file = $file.FullName; schedule = $Matches[1]; command = $Matches[2] })
            }
        }
    }
}

# 2. The system log, for a short list of programs.
$programs = @('useradd', 'adduser', 'usermod', 'gpasswd', 'groupmod', 'passwd', 'chpasswd', 'sudo', 'sshd', 'sshd-session', 'su', 'login', 'sysadminctl')
$events = New-Object System.Collections.Generic.List[object]
$logRead = $false
$logLimited = $false
$format = 'yyyy-MM-dd HH:mm:ss'
# Only the program sudo ran is kept: what came after it can hold a password or a key.
$tidy = { param([string]$Program, [string]$Message) if ($Program -eq 'sudo') { $Message -replace '(COMMAND=\S+).*$', '$1' } else { $Message } }
try {
    if ($onMac) {
        $predicate = 'process IN {' + ((@($programs | ForEach-Object { '"' + $_ + '"' })) -join ', ') + '}'
        $out = @(& '/usr/bin/log' show --style ndjson --start $from.ToString($format) --end $now.ToString($format) --predicate $predicate 2>$null)
        if ($LASTEXITCODE -ne 0) { throw "log show ended with $LASTEXITCODE" }
        foreach ($line in $out) {
            if (-not ([string]$line).StartsWith('{')) { continue }
            try { $entry = [string]$line | ConvertFrom-Json } catch { continue }
            if ($entry.eventMessage -isnot [string]) { continue }
            $program = @(([string]$entry.processImagePath) -split '/')[-1]
            $events.Add([ordered]@{ when = ([datetime]::Parse([string]$entry.timestamp, [cultureinfo]::InvariantCulture)).ToUniversalTime().ToString('o'); program = $program; message = (& $tidy $program $entry.eventMessage) })
        }
        $logRead = $true
    }
    else {
        $journalctl = $JournalProgram | Where-Object { [System.IO.Path]::IsPathRooted($_) -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
        if (-not $journalctl) { throw 'journalctl was not found, so there is no journal to read.' }
        $journalFiles = @($JournalFolder | Where-Object { Test-Path -LiteralPath $_ -PathType Container } |
                ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Filter '*.journal' -ErrorAction SilentlyContinue } | Select-Object -First 1)
        if ($journalFiles.Count -eq 0) { throw 'this computer keeps no journal, so there is nothing to read.' }
        $arguments = @('--no-pager', '--output=json', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM', "--since=$($from.ToString($format))", "--until=$($now.ToString($format))", "--lines=$($MaxEvents + 1)")
        foreach ($program in $programs) { $arguments += "--identifier=$program" }
        $out = @(& $journalctl @arguments 2>$null)
        if ($LASTEXITCODE -ne 0) { throw "journalctl ended with $LASTEXITCODE" }
        $epoch = ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime()
        foreach ($line in $out) {
            if (-not ([string]$line).StartsWith('{')) { continue }
            try { $entry = [string]$line | ConvertFrom-Json } catch { continue }
            if ($entry.MESSAGE -isnot [string]) { continue }
            $program = if ($entry.PSObject.Properties['SYSLOG_IDENTIFIER']) { [string]$entry.SYSLOG_IDENTIFIER } else { [string]$entry._COMM }
            $events.Add([ordered]@{ when = $epoch.AddTicks([long]$entry.__REALTIME_TIMESTAMP * 10).ToString('o'); program = $program; message = (& $tidy $program $entry.MESSAGE) })
        }
        $logRead = $true
    }
    if ($events.Count -gt $MaxEvents) { $logLimited = $true }
}
catch { $problems.Add("System log: $($_.Exception.Message)") }

$report = [ordered]@{
    time       = $now.ToString('yyyy-MM-dd HH:mm')
    collected  = $now.ToUniversalTime().ToString('o')
    from       = $from.ToUniversalTime().ToString('o')
    cronJobs   = $jobs.ToArray()
    logRead    = $logRead
    logLimited = $logLimited
    events     = @($events.ToArray() | Select-Object -Last $MaxEvents)
    problems   = $problems.ToArray()
}

$path = Join-Path -Path $OutFolder -ChildPath 'admin-audit.json'
$temp = "$path.tmp"
[System.IO.File]::WriteAllText($temp, ($report | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -LiteralPath $temp -Destination $path -Force
Write-Output "Wrote $path ($($jobs.Count) cron job(s), $($events.Count) log entr(ies), $($problems.Count) problem(s))."
