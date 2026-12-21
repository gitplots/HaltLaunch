Set-StrictMode -Version Latest

# post-run-check: what the Windows event logs recorded in a time window. Read-only.

function Test-HLEventLogReadable {
    <#
    .SYNOPSIS
        $true when this user can read the log. A normal user asking the Security log gets
        "no events" rather than "access denied", so an empty answer must not be trusted
        until this says the log can be read at all.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$LogName
    )

    Assert-HLWindowsOnly -What 'The Windows event logs'
    try {
        $one = @(Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop)
        return ($one.Count -gt 0)
    }
    catch {
        Write-Verbose "Log $LogName is not readable: $($_.Exception.Message)"
        return $false
    }
}

function Test-HLEventLogEmpty {
    <#
    .SYNOPSIS
        $true when the log opens fine but holds no events at all. Test-HLEventLogReadable
        answers $false for an empty log as well as an unreadable one; this tells them apart,
        so an empty log on a fresh PC is not reported as "could not be read".
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$LogName
    )

    Assert-HLWindowsOnly -What 'The Windows event logs'
    try {
        $null = Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop
        return $false
    }
    catch {
        return ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')
    }
}

function Get-HLEventRecord {
    <#
    .SYNOPSIS
        Events with the given ids in a time window, newest first, as simple objects:
        Time, Id, Level and Data (the event's named values). No events gives nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$LogName,
        [Parameter(Mandatory = $true)] [int[]]$Id,
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until,
        [string]$ProviderName = '',
        [int]$Level = 0,
        [int]$MaxEvents = 2000,
        # When more events matched than MaxEvents, a note is added here so the caller can say so.
        [System.Collections.Generic.List[string]]$LimitNote,
        # Only logons (event 4624) of these types. Asked of Windows itself, so MaxEvents counts
        # only the wanted ones and a busy PC's local logons cannot push remote ones out.
        [string[]]$LogonType = @()
    )

    Assert-HLWindowsOnly -What 'The Windows event logs'
    $filter = @{ LogName = $LogName; Id = $Id; StartTime = $Since; EndTime = $Until }
    if ($ProviderName) { $filter['ProviderName'] = $ProviderName }
    if ($Level -gt 0) { $filter['Level'] = $Level }
    try {
        if ($LogonType.Count -gt 0) {
            $esc = { param([string]$Text) [System.Security.SecurityElement]::Escape($Text) }
            $stamp = 'yyyy-MM-dd''T''HH:mm:ss.fff''Z'''
            $ids = (@($Id | ForEach-Object { "EventID=$([int]$_)" }) -join ' or ')
            $types = (@($LogonType | ForEach-Object { "Data[@Name='LogonType']='$(& $esc $_)'" }) -join ' or ')
            # Invariant: in a custom format ":" is the culture's time separator, which is not always ":".
            $invariant = [cultureinfo]::InvariantCulture
            $system = "($ids) and TimeCreated[@SystemTime&gt;='$($Since.ToUniversalTime().ToString($stamp, $invariant))' and @SystemTime&lt;='$($Until.ToUniversalTime().ToString($stamp, $invariant))']"
            if ($ProviderName) { $system += " and Provider[@Name='$(& $esc $ProviderName)']" }
            if ($Level -gt 0) { $system += " and Level=$Level" }
            $xml = "<QueryList><Query Id=""0"" Path=""$(& $esc $LogName)""><Select Path=""$(& $esc $LogName)"">*[System[$system]] and *[EventData[$types]]</Select></Query></QueryList>"
            $events = @(Get-WinEvent -FilterXml $xml -MaxEvents $MaxEvents -ErrorAction Stop)
        }
        else {
            $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop)
        }
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
    if ($null -ne $LimitNote -and $events.Count -ge $MaxEvents) { $LimitNote.Add("$LogName log, event id(s) $($Id -join '/'): the limit of $MaxEvents events") }
    foreach ($e in $events) {
        $data = @{}
        try {
            $xml = [xml]$e.ToXml()
            $index = 0
            foreach ($node in @($xml.GetElementsByTagName('Data'))) {
                $name = $node.GetAttribute('Name')
                if (-not $name) { $name = "Data$index" }
                $data[$name] = [string]$node.InnerText
                $index++
            }
        }
        catch {
            Write-Verbose "Event $($e.Id) details could not be read: $($_.Exception.Message)"
        }
        [pscustomobject]@{ Time = $e.TimeCreated; Id = [int]$e.Id; Level = [int]$e.Level; Data = $data }
    }
}

function Get-HLEventValue {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)] [pscustomobject]$Record,
        [Parameter(Mandatory = $true, Position = 1)] [string]$Name
    )

    if ($Record.Data.ContainsKey($Name)) { return [string]$Record.Data[$Name] }
    return ''
}

function Get-HLPostRunSystemFinding {
    <#
    .SYNOPSIS
        System log: services installed (7045) and event logs cleared (104).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until
    )

    $source = 'System log'
    if (-not (Test-HLEventLogReadable -LogName 'System')) {
        if (Test-HLEventLogEmpty -LogName 'System') {
            return New-HLFinding -Severity Info -Source $source -Title 'The System log is empty, so there was nothing to check'
        }
        return New-HLFinding -Severity Gap -Source $source -Title 'The System log could not be read' `
            -Detail 'Service installs (7045) and cleared logs (104) in this time window were NOT checked.'
    }
    $limits = New-Object System.Collections.Generic.List[string]
    # Event ids are only unique per source: 7045 and 104 from other sources (a smart-card
    # reader driver also logs a 104) mean something else, so the source is always named.
    $installed = @(Get-HLEventRecord -LogName 'System' -Id 7045 -ProviderName 'Service Control Manager' -Since $Since -Until $Until -LimitNote $limits)
    # Drivers that load on demand are logged again every time; list each service once.
    $groups = @($installed | Group-Object { "$(Get-HLEventValue $_ 'ServiceName')|$(Get-HLEventValue $_ 'ImagePath')" })
    $listed = [int](Get-HLSetting -Name NewItemsListed)
    foreach ($group in @($groups | Select-Object -First $listed)) {
        $e = $group.Group[0]
        $image = Get-HLEventValue $e 'ImagePath'
        $risk = Get-HLCommandRisk -Command $image
        $severity = if ($risk.Severity -eq 'Red') { 'Red' } else { 'Amber' }
        $when = "At $($e.Time.ToString('yyyy-MM-dd HH:mm:ss'))"
        if ($group.Count -gt 1) { $when = "Logged $($group.Count) times, last at $($e.Time.ToString('yyyy-MM-dd HH:mm:ss')), first at $($group.Group[-1].Time.ToString('yyyy-MM-dd HH:mm:ss'))" }
        $detail = "$when. Runs: $(ConvertTo-HLShortText -Text $image -Length 300) As: $(Get-HLEventValue $e 'AccountName'). Start: $(Get-HLEventValue $e 'StartType')."
        if ($risk.Why) { $detail += " Note: $($risk.Why)." }
        New-HLFinding -Severity $severity -Source $source -Title "Windows logged a new service: $(Get-HLEventValue $e 'ServiceName')" -Detail $detail `
            -Advice 'Expected if what you just installed says it adds a service (drivers and updaters do). If you do not recognise it, treat it as unwanted.'
    }
    if ($groups.Count -gt $listed) {
        New-HLFinding -Severity Gap -Source $source -Title "...and $($groups.Count - $listed) more new services logged were NOT checked one by one" `
            -Detail ((@($groups | Select-Object -Skip $listed -First 12 | ForEach-Object { Get-HLEventValue $_.Group[0] 'ServiceName' }) -join ', ')) `
            -Advice ('Look at these in Event Viewer: Windows Logs > System, event 7045.' + (Get-HLSettingLimitNote -Name NewItemsListed))
    }
    if ($installed.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title 'No service installs logged (7045)'
    }

    $cleared = @(Get-HLEventRecord -LogName 'System' -Id 104 -ProviderName 'Microsoft-Windows-Eventlog' -Since $Since -Until $Until -LimitNote $limits)
    if ($cleared.Count -gt 0) {
        $which = @($cleared | ForEach-Object { $c = Get-HLEventValue $_ 'Channel'; if ($c) { $c } else { 'a log' } } | Select-Object -Unique) -join ', '
        New-HLFinding -Severity Red -Source $source -Title "An event log was cleared ($($cleared.Count) time(s))" `
            -Detail "Cleared: $which. First at $($cleared[-1].Time.ToString('yyyy-MM-dd HH:mm:ss')). Installers have no reason to clear logs; hiding tracks is the usual reason." `
            -Advice "If you did not clear it yourself, assume something did not want to be seen: run a full $(Get-HLAntivirusLabel) scan and review the other findings here."
    }
    else {
        New-HLFinding -Severity Green -Source $source -Title 'No event log was cleared (104)'
    }
    if ($limits.Count -gt 0) {
        New-HLFinding -Severity Gap -Source $source -Title 'The event limit was reached, so older events in this time window were NOT looked at' `
            -Detail ($limits -join '; ') -Advice 'Run post-run-check with a shorter time window.'
    }
}

function Get-HLOwnTaskState {
    <#
    .SYNOPSIS
        Whether one of HaltLaunch's own tasks is, right now, exactly what the registration
        script creates: 'match', 'changed' or 'not found' (it could not be looked at).
    .DESCRIPTION
        Looks at the task this window can see; for the SYSTEM task, at the list the weekly
        admin task exports. The judging is Get-HLOwnTaskFinding, the same as scan-system.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Key
    )

    $item = $null
    try { $item = @(Get-HLSnapshotTask | Where-Object { $_.Key -ieq $Key }) | Select-Object -First 1 }
    catch { Write-Verbose "Scheduled tasks could not be read: $($_.Exception.Message)" }
    if ($null -eq $item) {
        $list = Get-HLAdminTaskList
        if ($null -ne $list) { $item = @($list.Tasks | Where-Object { $_.Key -ieq $Key }) | Select-Object -First 1 }
    }
    if ($null -eq $item) { return 'not found' }
    if ((Get-HLOwnTaskFinding -Item $item).Severity -eq 'Info') { return 'match' }
    'changed'
}

function Get-HLTaskEventFinding {
    <#
    .SYNOPSIS
        Turns "scheduled task created" (4698) and "changed" (4702) events into a few findings
        instead of one per event.
    .DESCRIPTION
          * Tasks under \Microsoft\Windows\: ONE information line with a count. Windows
            creates and changes these itself all week.
          * HaltLaunch's own three tasks: information, but only while the task is right now
            exactly what setup\Register-HaltLaunchTasks.ps1 creates. Otherwise amber.
          * Everything else: amber, one finding per vendor (the task's top folder; for a
            task without a folder, the first word of its name).
        The tasks themselves are judged by scan-system; this only reports what the log says.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]]$Events,
        [string]$Source = 'Security log',
        [int]$MaxGroups = 10
    )

    $all = @($Events | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) { return }
    $ownKeys = @(Get-HLOwnTaskDefinition | ForEach-Object { $_.Key })
    $describe = {
        param($group)
        $created = @($group | Where-Object { $_.Id -eq 4698 }).Count
        $changed = @($group | Where-Object { $_.Id -ne 4698 }).Count
        $last = @($group | Sort-Object Time -Descending)[0]
        $by = @($group | ForEach-Object { Get-HLEventValue $_ 'SubjectUserName' } | Where-Object { $_ } | Select-Object -Unique) -join ', '
        $what = @()
        if ($created) { $what += "created x$created" }
        if ($changed) { $what += "changed x$changed" }
        "$($what -join ', '), last at $($last.Time.ToString('yyyy-MM-dd HH:mm:ss'))$(if ($by) { ", by $by" })"
    }

    $windows = New-Object System.Collections.Generic.List[object]
    $own = New-Object System.Collections.Generic.List[object]
    $other = New-Object System.Collections.Generic.List[object]
    foreach ($e in $all) {
        $name = (Get-HLEventValue $e 'TaskName').Trim()
        if ($name -like '\Microsoft\Windows\?*') { $windows.Add($e) }
        elseif ($ownKeys -contains $name) { $own.Add($e) }
        else { $other.Add($e) }
    }

    if ($windows.Count -gt 0) {
        $byTask = @($windows | Group-Object { Get-HLEventValue $_ 'TaskName' } | Sort-Object Count -Descending)
        $top = @($byTask | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        New-HLFinding -Severity Info -Source $Source -Title "$($windows.Count) scheduled-task event(s) for Windows' own tasks under \Microsoft\Windows\ ($($byTask.Count) task(s))" `
            -Detail "Windows creates and changes these itself during updates and maintenance. Most often: $top$(if ($byTask.Count -gt 5) { '; ...' }). What each of these tasks runs is still judged by scan-system."
    }

    foreach ($group in @($own | Group-Object { Get-HLEventValue $_ 'TaskName' })) {
        $short = ($group.Name -replace '^.*\\', '')
        $state = Get-HLOwnTaskState -Key $group.Name
        if ($state -eq 'match') {
            New-HLFinding -Severity Info -Source $Source -Title "HaltLaunch's own task was registered again: $short ($($group.Count) event(s))" `
                -Detail "$(& $describe $group.Group). The task is, right now, exactly what setup\Register-HaltLaunchTasks.ps1 creates (folder, name, account, run level and command)."
        }
        else {
            $why = if ($state -eq 'changed') { 'the task does NOT match what setup\Register-HaltLaunchTasks.ps1 creates' } else { 'the task could not be looked at from this window, so it could not be compared with what setup\Register-HaltLaunchTasks.ps1 creates' }
            New-HLFinding -Severity Amber -Source $Source -Id (ConvertTo-HLFindingId -Prefix 'task-events-haltlaunch' -Name $short) `
                -Title "HaltLaunch's task was created or changed and is NOT confirmed as its own: $short ($($group.Count) event(s))" `
                -Detail "$(& $describe $group.Group). It stays amber because $why." `
                -Advice ('Run scan-system -Quick: it judges the task itself. If the list from the admin task is missing: ' + (Get-HLAddonAdvice -Id 'background-watching') + ' The admin step is run in an ADMIN window you open yourself.')
        }
    }

    $vendorOf = {
        param([string]$name)
        $parts = @($name.Trim('\') -split '\\' | Where-Object { $_ })
        if ($parts.Count -eq 0) { return '(no name)' }
        if ($parts.Count -eq 1) {
            # A task in the top folder has no vendor folder: use the first word of its name
            # ("MSI Task Host - X" and "MSI_LAN_Manager_Tool" are both MSI).
            $word = @($parts[0] -split '[ _.\-{]' | Where-Object { $_ })
            return $(if ($word.Count -gt 0 -and $word[0].Length -ge 2) { $word[0] } else { $parts[0] })
        }
        if ($parts[0] -ieq 'Microsoft') { return "Microsoft\$($parts[1])" }
        $parts[0]
    }
    $groups = @($other | Group-Object { & $vendorOf (Get-HLEventValue $_ 'TaskName') } | Sort-Object Count -Descending)
    foreach ($group in @($groups | Select-Object -First $MaxGroups)) {
        $byTask = @($group.Group | Group-Object { Get-HLEventValue $_ 'TaskName' } | Sort-Object Count -Descending)
        $lines = @($byTask | Select-Object -First 8 | ForEach-Object { "$($_.Name): $(& $describe $_.Group)" })
        if ($byTask.Count -gt 8) { $lines += "...and $($byTask.Count - 8) more task(s)" }
        New-HLFinding -Severity Amber -Source $Source -Id (ConvertTo-HLFindingId -Prefix 'task-events' -Name $group.Name) `
            -Title "Scheduled tasks created or changed: $($group.Name) ($($group.Count) event(s), $($byTask.Count) task(s))" `
            -Detail ($lines -join '; ') `
            -Advice "Expected when you installed or updated $($group.Name) in this time. If you did not, open Task Scheduler and look at what the task runs; scan-system also judges it."
    }
    if ($groups.Count -gt $MaxGroups) {
        $rest = @($groups | Select-Object -Skip $MaxGroups)
        New-HLFinding -Severity Amber -Source $Source -Id 'task-events-more' -Title "...and scheduled-task changes for $($rest.Count) more vendor(s)" `
            -Detail ((@($rest | ForEach-Object { "$($_.Name) x$($_.Count)" })) -join '; ')
    }
}

function Get-HLPostRunSecurityFinding {
    <#
    .SYNOPSIS
        Security log: needs admin. As a normal user this is one amber finding that says what
        was not checked. When readable: services, tasks, accounts, groups, cleared log,
        failed logons and network / Remote Desktop logons.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until
    )

    $source = 'Security log'
    $limits = New-Object System.Collections.Generic.List[string]
    $ids = @(1102, 4697, 4698, 4702, 4720, 4722, 4724, 4728, 4732, 4756, 4625)
    $copied = $null
    if (-not (Test-HLEventLogReadable -LogName 'Security')) {
        # This user cannot read the log. Use the copy the weekly SYSTEM task made, but only
        # if it covers the whole time window and is recent.
        $copy = Get-HLAdminSecurityEvent
        if ($null -ne $copy -and $copy.Collected -ge $Until.AddHours(-26) -and $copy.From -le $Since.AddMinutes(5)) {
            $copied = @($copy.Records | Where-Object { $_.Time -ge $Since -and $_.Time -le $Until })
            New-HLFinding -Severity Info -Source $source -Title "Security log: read from the copy the weekly admin task made at $($copy.Collected.ToString('yyyy-MM-dd HH:mm'))" `
                -Detail 'Events after that time are not included.'
        }
    }
    if ($null -eq $copied -and -not (Test-HLEventLogReadable -LogName 'Security')) {
        return New-HLFinding -Severity Amber -Id 'post-run-security-log-not-read' -Source $source -Title 'The Security log was NOT checked (it needs an admin window)' `
            -Detail 'Not checked: failed logons (4625), network and Remote Desktop logons (4624), a cleared Security log (1102), and the Security log''s own record of new services, tasks, accounts and group changes. New services, tasks, accounts and administrators are still caught by the comparison with your baseline.' `
            -Advice ("To include it, open PowerShell with 'Run as administrator' yourself and run:  post-run-check '{0}'  (it only reads)." -f $Since.ToString('yyyy-MM-dd HH:mm')) |
            Set-HLAddonNeed -Addon 'background-watching'
    }

    if ($null -ne $copied) { $all = @($copied | Where-Object { $ids -contains $_.Id }) }
    else { $all = @(Get-HLEventRecord -LogName 'Security' -Since $Since -Until $Until -MaxEvents 5000 -Id $ids -LimitNote $limits) }
    $byId = @{}
    foreach ($e in $all) {
        if (-not $byId.ContainsKey($e.Id)) { $byId[$e.Id] = New-Object System.Collections.Generic.List[object] }
        $byId[$e.Id].Add($e)
    }
    $pick = { param($id) if ($byId.ContainsKey($id)) { $byId[$id].ToArray() } }

    $cleared = @(& $pick 1102)
    if ($cleared.Count -gt 0) {
        New-HLFinding -Severity Red -Source $source -Title 'The Security log was cleared' `
            -Detail "At $($cleared[-1].Time.ToString('yyyy-MM-dd HH:mm:ss')). Hiding tracks is the usual reason to clear it." `
            -Advice "If you did not clear it yourself, run a full $(Get-HLAntivirusLabel) scan and review the other findings here."
    }

    # Only the first 10 of a kind are listed; say so when there were more, so a red one cannot be dropped silently.
    $notListed = {
        param($events, $what)
        if (@($events).Count -gt 10) {
            New-HLFinding -Severity Gap -Source $source -Title "$(@($events).Count - 10) more $what were NOT listed" `
                -Detail "Only the first 10 of $(@($events).Count) were looked at." -Advice 'Open Event Viewer > Windows Logs > Security and look at the rest.'
        }
    }
    $installs = @(& $pick 4697)
    & $notListed $installs 'service installs'
    foreach ($e in @($installs | Select-Object -First 10)) {
        $file = Get-HLEventValue $e 'ServiceFileName'
        $risk = Get-HLCommandRisk -Command $file
        New-HLFinding -Severity $(if ($risk.Severity -eq 'Red') { 'Red' } else { 'Amber' }) -Source $source `
            -Title "A service was installed: $(Get-HLEventValue $e 'ServiceName')" `
            -Detail "At $($e.Time.ToString('yyyy-MM-dd HH:mm:ss')), by $(Get-HLEventValue $e 'SubjectUserName'). Runs: $(ConvertTo-HLShortText -Text $file -Length 300)"
    }
    $tasks = @(& $pick 4698) + @(& $pick 4702)
    # Grouped: Windows' own tasks and HaltLaunch's own are information, the rest amber per vendor.
    $taskFindings = @(Get-HLTaskEventFinding -Events $tasks -Source $source)
    $taskFindings
    $taskAmber = @($taskFindings | Where-Object { $_.Severity -ne 'Info' }).Count

    $newAccounts = @(& $pick 4720)
    & $notListed $newAccounts 'new accounts'
    foreach ($e in @($newAccounts | Select-Object -First 10)) {
        New-HLFinding -Severity Amber -Source $source -Title "A local account was created: $(Get-HLEventValue $e 'TargetUserName')" `
            -Detail "At $($e.Time.ToString('yyyy-MM-dd HH:mm:ss')), by $(Get-HLEventValue $e 'SubjectUserName')." `
            -Advice 'Installers rarely need a new account. If you did not create it, remove it in Settings > Accounts > Other users.'
    }
    $accountChanges = @(& $pick 4722) + @(& $pick 4724)
    if ($accountChanges.Count -gt 0) {
        $names = @($accountChanges | ForEach-Object { Get-HLEventValue $_ 'TargetUserName' } | Select-Object -Unique) -join ', '
        New-HLFinding -Severity Amber -Source $source -Title "An account was switched on or had its password reset ($($accountChanges.Count) event(s))" -Detail "Accounts: $names"
    }
    $groupAdds = @(& $pick 4728) + @(& $pick 4732) + @(& $pick 4756)
    & $notListed $groupAdds 'group additions'
    foreach ($e in @($groupAdds | Select-Object -First 10)) {
        $isAdmins = (Get-HLEventValue $e 'TargetSid') -eq 'S-1-5-32-544'
        New-HLFinding -Severity $(if ($isAdmins) { 'Red' } else { 'Amber' }) -Source $source `
            -Title "An account was added to the group '$(Get-HLEventValue $e 'TargetUserName')'" `
            -Detail "At $($e.Time.ToString('yyyy-MM-dd HH:mm:ss')), by $(Get-HLEventValue $e 'SubjectUserName'). Added: $(Get-HLEventValue $e 'MemberSid')$(if ($isAdmins) { '. That is the Administrators group.' })"
    }

    $failed = @(& $pick 4625)
    if ($failed.Count -gt 0) {
        $who = @($failed | ForEach-Object { "$(Get-HLEventValue $_ 'TargetUserName') from $(Get-HLEventValue $_ 'IpAddress')" } | Group-Object | Sort-Object Count -Descending |
                Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        New-HLFinding -Severity $(if ($failed.Count -ge 5) { 'Amber' } else { 'Info' }) -Source $source -Title "$($failed.Count) failed logon(s)" `
            -Detail "Most common: $who" -Advice 'A few are normal (a mistyped PIN). Many, or from another device, means something is guessing passwords.'
    }

    # Logons from another device: type 3 (network, such as file sharing) and type 10 (Remote Desktop).
    if ($null -ne $copied) { $logonRecords = @($copied | Where-Object { $_.Id -eq 4624 }) }
    else { $logonRecords = @(Get-HLEventRecord -LogName 'Security' -Id 4624 -Since $Since -Until $Until -MaxEvents 5000 -LogonType '3', '10' -LimitNote $limits) }
    $logons = @($logonRecords | Where-Object {
            $type = Get-HLEventValue $_ 'LogonType'
            $ip = Get-HLEventValue $_ 'IpAddress'
            ($type -eq '10') -or ($type -eq '3' -and $ip -and $ip -notmatch '^(-|::1|127\.|fe80::|0\.0\.0\.0$)')
        })
    if ($logons.Count -gt 0) {
        $rdp = @($logons | Where-Object { (Get-HLEventValue $_ 'LogonType') -eq '10' }).Count
        $who = @($logons | ForEach-Object { "$(Get-HLEventValue $_ 'TargetUserName') from $(Get-HLEventValue $_ 'IpAddress')" } | Group-Object | Sort-Object Count -Descending |
                Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        New-HLFinding -Severity Amber -Source $source -Title "$($logons.Count) logon(s) from another device ($rdp by Remote Desktop)" `
            -Detail "Most common: $who" -Advice 'Expected only if you use file sharing or Remote Desktop to this PC. Otherwise find out which device that address is.'
    }

    if ($limits.Count -gt 0) {
        New-HLFinding -Severity Gap -Source $source -Title 'The Security log event limit was reached, so older events in this time window were NOT looked at' `
            -Detail ($limits -join '; ') -Advice 'Run post-run-check with a shorter time window.'
    }
    $quiet = ($cleared.Count + @(& $pick 4697).Count + $taskAmber + @(& $pick 4720).Count + $accountChanges.Count + $groupAdds.Count + $logons.Count)
    if ($quiet -eq 0 -and $failed.Count -lt 5 -and $limits.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title 'Security log: nothing of note in this time window'
    }
}

function Get-HLPostRunOtherLogFinding {
    <#
    .SYNOPSIS
        Application log (what Windows Installer installed or removed) and the PowerShell log
        (script blocks PowerShell itself marked as worth a look). Information, not verdicts.
        Script text is never copied into the report: it can hold secrets.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Since,
        [Parameter(Mandatory = $true)] [datetime]$Until
    )

    if (Test-HLEventLogReadable -LogName 'Application') {
        $msiLimits = New-Object System.Collections.Generic.List[string]
        $msi = @(Get-HLEventRecord -LogName 'Application' -ProviderName 'MsiInstaller' -Id 1033, 1034 -Since $Since -Until $Until -MaxEvents 200 -LimitNote $msiLimits)
        if ($msiLimits.Count -gt 0) {
            New-HLFinding -Severity Gap -Source 'Application log' -Title 'The event limit was reached, so older Windows Installer events were NOT looked at' `
                -Detail ($msiLimits -join '; ') -Advice 'Run post-run-check with a shorter time window.'
        }
        if ($msi.Count -gt 0) {
            $lines = @($msi | Sort-Object Time | Select-Object -First 15 | ForEach-Object {
                    $verb = if ($_.Id -eq 1033) { 'installed' } else { 'removed' }
                    "$($_.Time.ToString('HH:mm:ss')) $verb $(Get-HLEventValue $_ 'Data0') $(Get-HLEventValue $_ 'Data1')".Trim()
                })
            New-HLFinding -Severity Info -Source 'Application log' -Title "Windows Installer installed or removed $($msi.Count) product(s)" -Detail ($lines -join '; ')
        }
        else {
            New-HLFinding -Severity Info -Source 'Application log' -Title 'Windows Installer recorded no installs or removals' `
                -Detail 'Many installers do not use Windows Installer, so this alone does not mean nothing was installed.'
        }
    }
    elseif (Test-HLEventLogEmpty -LogName 'Application') {
        New-HLFinding -Severity Info -Source 'Application log' -Title 'The Application log is empty, so there was nothing to check'
    }
    else {
        New-HLFinding -Severity Gap -Source 'Application log' -Title 'The Application log could not be read'
    }

    $psLog = 'Microsoft-Windows-PowerShell/Operational'
    if (Test-HLEventLogReadable -LogName $psLog) {
        # HaltLaunch's own files are marked too (they read event logs and the registry); leave them out.
        $own = (Split-Path -Parent $PSScriptRoot).TrimEnd('\') + '\'
        $psLimits = New-Object System.Collections.Generic.List[string]
        $blocks = @(Get-HLEventRecord -LogName $psLog -Id 4104 -Level 3 -Since $Since -Until $Until -MaxEvents 500 -LimitNote $psLimits | Where-Object {
                $p = Get-HLEventValue $_ 'Path'
                -not ($p -and $p.StartsWith($own, [System.StringComparison]::OrdinalIgnoreCase))
            })
        if ($blocks.Count -gt 0) {
            $paths = @($blocks | ForEach-Object { $p = Get-HLEventValue $_ 'Path'; if ($p) { $p } else { '(typed or passed on the command line)' } } |
                    Group-Object | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name) x$($_.Count)" })
            New-HLFinding -Severity Info -Source 'PowerShell log' -Title "PowerShell marked $(if ($psLimits.Count -gt 0) { 'at least ' })$($blocks.Count) script block(s) as worth a look" `
                -Detail "Where they came from: $($paths -join '; '). PowerShell marks any script that uses certain powerful commands, so this is common (HaltLaunch's own files are left out). The script text is not copied here." `
                -Advice 'If a path here is one you do not recognise, open Event Viewer > Applications and Services Logs > Microsoft > Windows > PowerShell > Operational and read event 4104.'
        }
        elseif ($psLimits.Count -gt 0) {
            # Every block in the limit was HaltLaunch's own, so older ones were never looked at.
            New-HLFinding -Severity Gap -Source 'PowerShell log' -Title 'The event limit was reached, so older PowerShell script blocks were NOT looked at' `
                -Detail ($psLimits -join '; ') -Advice 'Run post-run-check with a shorter time window.'
        }
        else {
            New-HLFinding -Severity Green -Source 'PowerShell log' -Title 'PowerShell marked no script blocks as suspicious'
        }
    }
    elseif (Test-HLEventLogEmpty -LogName $psLog) {
        New-HLFinding -Severity Info -Source 'PowerShell log' -Title 'The PowerShell log is empty, so there was nothing to check'
    }
    else {
        New-HLFinding -Severity Gap -Source 'PowerShell log' -Title 'The PowerShell log could not be read'
    }
}

function ConvertTo-HLSinceTime {
    <#
    .SYNOPSIS
        Turns what the user typed for "since" into a time: 90m, 2h, 3d, or a date and time.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [Parameter(Mandatory = $true)] [string]$Text,
        [datetime]$Now = (Get-Date)
    )

    $t = $Text.Trim()
    if ($t -match '^(\d{1,5})\s*(m|min|h|d)$') {
        $n = [int]$Matches[1]
        switch ($Matches[2]) {
            'h' { return $Now.AddHours(-$n) }
            'd' { return $Now.AddDays(-$n) }
            default { return $Now.AddMinutes(-$n) }
        }
    }
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse($t, [cultureinfo]::CurrentCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$parsed)) { return $parsed }
    if ([datetime]::TryParse($t, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$parsed)) { return $parsed }
    throw "Could not read '$Text' as a time. Use for example 90m, 2h, 3d or '2026-12-13 20:00'."
}
