Set-StrictMode -Version Latest

# post-run-check on Linux and macOS: what the system's own log recorded in the time window.
# Linux: the journal (journalctl) plus the package manager's own record of installs.
# macOS: the unified log (log show), limited to the few programs looked at here.
# Both give the same simple records (When, Program, Message), and one function judges them.
# A normal account is often shown only its own part of the log; that is said plainly, as a
# caution, and never read as "nothing happened".

function Test-HLJournalPresent {
    <#
    .SYNOPSIS
        Linux: does this computer keep a journal? True when a journal file is there, and also
        when the folders cannot be looked into (then journalctl itself says what it may read).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string[]]$Folder = @('/var/log/journal', '/run/log/journal')
    )

    foreach ($place in $Folder) {
        if (-not (Test-Path -LiteralPath $place -PathType Container)) { continue }
        try {
            if (@(Get-ChildItem -LiteralPath $place -Recurse -Depth 2 -File -Filter '*.journal' -ErrorAction Stop | Select-Object -First 1).Count -gt 0) { return $true }
        }
        catch { return $true }
    }
    $false
}

function Get-HLJournalRecord {
    <#
    .SYNOPSIS
        Linux: the journal's entries in a time window as simple objects (When, Program, Message),
        with Partial = $true when this account was shown only its own entries, and Limited =
        $true when there were more entries than MaxEvents.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until,
        [int]$MaxEvents = 20000
    )

    # journalctl prints nothing at all, and ends with 0, on a computer that keeps no journal.
    if (-not (Test-HLJournalPresent)) { return [pscustomobject]@{ Records = @(); Partial = $false; Limited = $false; NoJournal = $true } }
    $format = 'yyyy-MM-dd HH:mm:ss'
    $answer = Invoke-HLNative -FilePath 'journalctl' -TimeoutSeconds 180 -ArgumentList @(
        '--no-pager', '--output=json', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM',
        "--since=$($Since.ToString($format))", "--until=$($Until.ToString($format))", "--lines=$($MaxEvents + 1)")
    if ($answer.TimedOut) { throw 'The journal did not answer in time.' }
    $said = [string]$answer.StdErr
    # No journal files at all: this computer keeps no journal, so nothing was looked at. Never "nothing happened".
    $noJournal = ($said -match 'No journal files were (found|opened)')
    if ($noJournal) { return [pscustomobject]@{ Records = @(); Partial = $false; Limited = $false; NoJournal = $true } }
    if ($answer.ExitCode -ne 0) {
        throw "The journal could not be read (journalctl ended with $($answer.ExitCode)): $(ConvertTo-HLShortText -Text $said.Trim() -Length 200)"
    }
    $records = New-Object System.Collections.Generic.List[object]
    foreach ($line in @(([string]$answer.StdOut) -split "`r?`n")) {
        if (-not $line.StartsWith('{')) { continue }
        try { $entry = ConvertFrom-HLJson -InputObject $line } catch { continue }
        $message = Get-HLJsonValue $entry 'MESSAGE'
        # Text that is not plain text comes as a list of numbers; there is nothing here to read in it.
        if ($message -isnot [string]) { continue }
        $program = [string](Get-HLJsonValue $entry 'SYSLOG_IDENTIFIER')
        if (-not $program) { $program = [string](Get-HLJsonValue $entry '_COMM') }
        $stamp = [string](Get-HLJsonValue $entry '__REALTIME_TIMESTAMP')
        $when = $Since
        if ($stamp -match '^\d+$') { $when = ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime().AddTicks([long]$stamp * 10).ToLocalTime() }
        $records.Add([pscustomobject]@{ When = $when; Program = $program; Message = $message })
    }
    $limited = ($records.Count -gt $MaxEvents)
    [pscustomobject]@{
        Records = @($records | Select-Object -Last $MaxEvents)
        Partial = ($said -match 'not seeing messages from other users and the system')
        Limited = $limited
        NoJournal = $false
    }
}

function Get-HLMacLogRecord {
    <#
    .SYNOPSIS
        macOS: the unified log's entries of sudo, sshd, the account tools and the installer in a
        time window, in the same shape as Get-HLJournalRecord.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until,
        [int]$MaxEvents = 20000
    )

    $format = 'yyyy-MM-dd HH:mm:ss'
    $answer = Invoke-HLNative -FilePath 'log' -TimeoutSeconds 300 -ArgumentList @(
        'show', '--style', 'ndjson', '--start', $Since.ToString($format), '--end', $Until.ToString($format),
        '--predicate', 'process IN {"sudo", "sshd", "sysadminctl", "passwd", "installer", "Installer"}')
    if ($answer.TimedOut) { throw 'The system log did not answer in time.' }
    $said = [string]$answer.StdErr
    if ($answer.ExitCode -ne 0) {
        if ($said -match '(?i)must be (run as )?(root|admin)|not permitted|permission') {
            return [pscustomobject]@{ Records = @(); Partial = $true; Limited = $false }
        }
        throw "The system log could not be read (log ended with $($answer.ExitCode)): $(ConvertTo-HLShortText -Text $said.Trim() -Length 200)"
    }
    $records = New-Object System.Collections.Generic.List[object]
    foreach ($line in @(([string]$answer.StdOut) -split "`r?`n")) {
        if (-not $line.StartsWith('{')) { continue }
        try { $entry = ConvertFrom-HLJson -InputObject $line } catch { continue }
        $message = Get-HLJsonValue $entry 'eventMessage'
        if ($message -isnot [string]) { continue }
        $path = [string](Get-HLJsonValue $entry 'processImagePath')
        $when = $Since
        try { $when = [datetime]::Parse([string](Get-HLJsonValue $entry 'timestamp'), [System.Globalization.CultureInfo]::InvariantCulture) } catch { $when = $Since }
        $records.Add([pscustomobject]@{ When = $when; Program = @($path -split '/')[-1]; Message = $message })
    }
    [pscustomobject]@{ Records = @($records | Select-Object -Last $MaxEvents); Partial = $false; Limited = ($records.Count -gt $MaxEvents) }
}

function Get-HLPackageLogEvent {
    <#
    .SYNOPSIS
        Linux: packages installed or removed in a time window, from the package manager's own
        record (dpkg's and pacman's logs, or rpm's install times). One line of text each.
        Gives nothing when there is no such record here.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until,
        [string]$DpkgLog = '/var/log/dpkg.log',
        [string]$PacmanLog = '/var/log/pacman.log'
    )

    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    if (Test-Path -LiteralPath $DpkgLog -PathType Leaf) {
        foreach ($line in @(Get-Content -LiteralPath $DpkgLog -ErrorAction Stop)) {
            if ($line -notmatch '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|remove|purge|upgrade) (\S+)') { continue }
            $when = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $culture)
            if ($when -ge $Since -and $when -le $Until) { "$($Matches[2]) $($Matches[3] -replace ':[a-z0-9]+$', '')" }
        }
        return
    }
    if (Test-Path -LiteralPath $PacmanLog -PathType Leaf) {
        foreach ($line in @(Get-Content -LiteralPath $PacmanLog -ErrorAction Stop)) {
            if ($line -notmatch '^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})[^\]]*\] \[ALPM\] (installed|removed|upgraded) (\S+)') { continue }
            # The time zone part is left out: an hour either way does not matter for "since the baseline".
            $when = [datetime]::ParseExact($Matches[1], "yyyy-MM-dd'T'HH:mm:ss", $culture)
            if ($when -ge $Since.AddHours(-14) -and $when -le $Until.AddHours(14)) { "$($Matches[2]) $($Matches[3])" }
        }
        return
    }
    if (Test-HLCommandFound -Name 'rpm') {
        $answer = Invoke-HLNative -FilePath 'rpm' -ArgumentList @('-qa', '--queryformat', '%{INSTALLTIME} %{NAME}\n') -TimeoutSeconds 120
        if ($answer.ExitCode -ne 0) { throw 'rpm did not list its packages.' }
        $epoch = [datetime]'1970-01-01T00:00:00Z'
        foreach ($line in @(([string]$answer.StdOut) -split "`r?`n")) {
            if ($line -notmatch '^(\d+) (\S+)$') { continue }
            $when = $epoch.ToUniversalTime().AddSeconds([long]$Matches[1]).ToLocalTime()
            if ($when -ge $Since -and $when -le $Until) { "install $($Matches[2])" }
        }
    }
}

function Get-HLUnixLogFinding {
    <#
    .SYNOPSIS
        Judges the log records of a time window: new accounts, group and password changes,
        sign-ins from another device, failed sign-ins, and use of sudo.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]]$Record = @(),
        [switch]$Partial,
        [switch]$Limited,
        # Add the line that runs the admin audit once to the "only partly read" advice.
        [switch]$AdminCommand
    )

    $source = 'System log'
    $adminGroups = @('sudo', 'wheel', 'admin', 'root', 'adm')
    $newAccounts = New-Object System.Collections.Generic.List[object]
    $groupAdds = New-Object System.Collections.Generic.List[object]
    $passwords = New-Object System.Collections.Generic.List[string]
    $failed = New-Object System.Collections.Generic.List[string]
    $remote = New-Object System.Collections.Generic.List[string]
    $sudoCommands = New-Object System.Collections.Generic.List[string]
    foreach ($r in $Record) {
        $program = [string]$r.Program
        $message = [string]$r.Message
        switch -Regex ($program) {
            '^(useradd|adduser|sysadminctl)$' {
                if ($message -match 'new user: name=([^,\s]+)' -or $message -match '(?i)creating user (?:record for )?["'']?([A-Za-z0-9._-]+)') { $newAccounts.Add([pscustomobject]@{ Name = $Matches[1]; When = $r.When }) }
                if ($message -match "add '([^']+)' to (?:shadow )?group '([^']+)'") { $groupAdds.Add([pscustomobject]@{ Name = $Matches[1]; Group = $Matches[2]; When = $r.When }) }
            }
            '^(usermod|gpasswd|groupmod)$' {
                if ($message -match "add '([^']+)' to (?:shadow )?group '([^']+)'" -or $message -match 'user (\S+) added by \S+ to group (\S+)') {
                    $groupAdds.Add([pscustomobject]@{ Name = $Matches[1]; Group = $Matches[2]; When = $r.When })
                }
            }
            '^(passwd|chpasswd)$' {
                if ($message -match 'password changed for (\S+)' -or $message -match "password for '?([^' ]+)'? changed") { $passwords.Add($Matches[1]) }
            }
            '^sudo$' {
                if ($message -match 'COMMAND=(\S+)') {
                    # Only the program, never its arguments: those can hold a password or a key.
                    if ($message -match 'incorrect password attempts|command not allowed|user NOT in sudoers') { $failed.Add('sudo') }
                    else { $sudoCommands.Add($Matches[1]) }
                }
                elseif ($message -match 'authentication failure') { $failed.Add('sudo') }
            }
            '^sshd(-session)?$' {
                if ($message -match '^Accepted \S+ for (\S+) from (\S+)') { $remote.Add("$($Matches[1]) from $($Matches[2])") }
                elseif ($message -match '^Failed \S+ for (?:invalid user )?(\S+) from (\S+)' -or $message -match '^Invalid user (\S+) from (\S+)') { $failed.Add("$($Matches[1]) from $($Matches[2])") }
            }
            '^(su|login|gdm-password|sddm-helper|lightdm)$' {
                if ($message -match '(?i)authentication failure|FAILED (su|LOGIN)') { $failed.Add($program) }
            }
        }
    }

    if ($Partial) {
        New-HLFinding -Severity Amber -Id 'post-run-system-log-partly-read' -Source $source -Title "Only your own part of the system's log was read" `
            -Detail 'This account is not shown what other accounts and the system itself wrote, so new accounts, sign-ins from another device and failed sign-ins may be missing below.' `
            -Advice ($(if (Test-HLMacOS) { 'Run post-run-check from an administrator account to have the whole log read.' } else { 'An administrator can add your account to the group systemd-journal (or adm); after signing in again, post-run-check reads the whole log. HaltLaunch never does this for you.' }) +
                $(if ($AdminCommand) { " Or have the admin audit copy the log once, then run post-run-check again; read the script first, it only reads:  $(Get-HLUnixAdminAuditCommand) -Once" }))
    }
    if ($Limited) {
        New-HLFinding -Severity Gap -Source $source -Title 'The limit of log entries was reached, so older entries in this time window were NOT looked at' `
            -Advice 'Run post-run-check sooner after an install, or with a later -Since.'
    }
    $notable = 0
    foreach ($e in @($newAccounts | Select-Object -First 10)) {
        $notable++
        New-HLFinding -Severity Amber -Source $source -Title "An account was created: $($e.Name)" -Detail "At $($e.When.ToString('yyyy-MM-dd HH:mm:ss'))." `
            -Advice 'Installers sometimes add an account for their own service. If you did not expect it, find out which program made it before you keep it.'
    }
    if ($newAccounts.Count -gt 10) { New-HLFinding -Severity Gap -Source $source -Title "$($newAccounts.Count - 10) more new accounts were NOT listed" }
    foreach ($e in @($groupAdds | Select-Object -First 10)) {
        $notable++
        $isAdmin = ($e.Group -in $adminGroups)
        New-HLFinding -Severity $(if ($isAdmin) { 'Red' } else { 'Amber' }) -Source $source -Title "An account was added to the group '$($e.Group)'" `
            -Detail "At $($e.When.ToString('yyyy-MM-dd HH:mm:ss')). Added: $($e.Name)$(if ($isAdmin) { '. Members of that group can act as administrator or read what administrators read.' })"
    }
    if ($groupAdds.Count -gt 10) { New-HLFinding -Severity Gap -Source $source -Title "$($groupAdds.Count - 10) more group additions were NOT listed" }
    if ($passwords.Count -gt 0) {
        $notable++
        New-HLFinding -Severity Amber -Source $source -Title "A password was changed ($($passwords.Count) time(s))" -Detail "Accounts: $(@($passwords | Select-Object -Unique) -join ', ')"
    }
    if ($failed.Count -gt 0) {
        $notable++
        $who = @($failed | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        New-HLFinding -Severity $(if ($failed.Count -ge 5) { 'Amber' } else { 'Info' }) -Source $source -Title "$($failed.Count) failed sign-in(s) or refused administrator request(s)" `
            -Detail "Most common: $who" -Advice 'A few are normal (a mistyped password). Many, or from another device, means something is guessing passwords.'
    }
    if ($remote.Count -gt 0) {
        $notable++
        $who = @($remote | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        New-HLFinding -Severity Amber -Source $source -Title "$($remote.Count) sign-in(s) from another device (ssh)" -Detail "Most common: $who" `
            -Advice 'If you did not sign in from another device yourself, change that account''s password and look at who may sign in over ssh.'
    }
    if ($sudoCommands.Count -gt 0) {
        $what = @($sudoCommands | Group-Object | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        New-HLFinding -Severity Info -Source $source -Title "Administrator rights were used $($sudoCommands.Count) time(s) (sudo)" `
            -Detail "Programs run that way (arguments are not shown): $what" -Advice 'Expected when you installed something yourself. Unexpected programs here are worth a look.'
    }
    if ($notable -eq 0 -and -not $Limited) {
        New-HLFinding -Severity $(if ($Partial) { 'Info' } else { 'Green' }) -Source $source `
            -Title "System log: no new accounts, group or password changes, failed sign-ins or sign-ins from another device$(if ($Partial) { ' in the part that was read' })" `
            -Detail "$(@($Record).Count) log entr(ies) looked at."
    }
}

function Join-HLAdminLogCopy {
    <#
    .SYNOPSIS
        When this account was shown only its own part of the log, uses the copy the admin audit
        made instead, but only if that copy covers the whole time window and is recent. Says so
        with an information line. Otherwise the log is passed on unchanged.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [object]$Log,
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until
    )

    if (-not [bool]$Log.Partial) { return $Log }
    $copy = Get-HLUnixAdminReport
    if ($null -eq $copy -or -not $copy.LogRead -or $copy.Collected -lt $Until.AddHours(-26) -or $copy.From -gt $Since.AddMinutes(5)) { return $Log }
    New-HLFinding -Severity Info -Source 'System log' -Title "System log: read from the copy the admin audit made at $($copy.Collected.ToString('yyyy-MM-dd HH:mm'))" `
        -Detail 'Entries after that time are not included.' | Write-Output
    [pscustomobject]@{
        Records = @($copy.Records | Where-Object { $_.When -ge $Since -and $_.When -le $Until })
        Partial = $false
        Limited = [bool]$copy.LogLimited
    }
}

function Get-HLPostRunUnixLogFinding {
    <#
    .SYNOPSIS
        post-run-check's log part on Linux and macOS, for one time window.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until
    )

    if (Test-HLMacOS) {
        $log = Get-HLMacLogRecord -Since $Since -Until $Until
        $log = Join-HLAdminLogCopy -Log $log -Since $Since -Until $Until
        Get-HLUnixLogFinding -Record @($log.Records) -Partial:([bool]$log.Partial) -Limited:([bool]$log.Limited) -AdminCommand
        return
    }
    if (-not (Test-HLCommandFound -Name 'journalctl')) {
        New-HLFinding -Severity Gap -Source 'System log' -Title "The system's log was NOT read: this computer has no journal (journalctl was not found)" `
            -Detail 'HaltLaunch reads the systemd journal. Other log files, such as /var/log/auth.log, usually need an administrator to read and are not read here.'
    }
    else {
        $log = Get-HLJournalRecord -Since $Since -Until $Until
        if ((Get-HLPropertyText $log 'NoJournal') -eq 'True') {
            New-HLFinding -Severity Gap -Source 'System log' -Title "The system's log was NOT read: this computer keeps no journal" `
                -Detail 'journalctl is here but found no journal files, so nothing was recorded that HaltLaunch could look at.'
        }
        else {
            $log = Join-HLAdminLogCopy -Log $log -Since $Since -Until $Until
            Get-HLUnixLogFinding -Record @($log.Records) -Partial:([bool]$log.Partial) -Limited:([bool]$log.Limited) -AdminCommand
        }
    }
    try {
        $packages = @(Get-HLPackageLogEvent -Since $Since -Until $Until)
        if ($packages.Count -gt 0) {
            New-HLFinding -Severity Info -Source 'Package log' -Title "The package manager installed, changed or removed $($packages.Count) package(s)" `
                -Detail ((@($packages | Select-Object -First 30) -join '; ') + $(if ($packages.Count -gt 30) { "; and $($packages.Count - 30) more" }))
        }
        else { New-HLFinding -Severity Info -Source 'Package log' -Title 'The package manager recorded no installs or removals in this time window' }
    }
    catch {
        New-HLFinding -Severity Gap -Source 'Package log' -Title "The package manager's record of installs could not be read" -Detail $_.Exception.Message
    }
}
