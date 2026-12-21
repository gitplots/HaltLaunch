Set-StrictMode -Version Latest

# baseline / post-run-check: a snapshot of the things an installer can leave behind
# (services, scheduled tasks, startup items, listening ports, local accounts and admins),
# and the comparison of two snapshots. Everything here only reads.

function Get-HLBaselineFolder {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'baselines'
}

function Get-HLSnapshotService {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Test-HLWindows)) { Get-HLUnixServiceRow; return }
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
        [pscustomobject]@{
            Key     = [string]$s.Name
            Name    = [string]$s.DisplayName
            Command = [string]$s.PathName
            Start   = [string]$s.StartMode
            Account = [string]$s.StartName
        }
    }
}

function ConvertTo-HLTaskCommand {
    <#
    .SYNOPSIS
        One line of text for what a scheduled task runs. The same wording whether the actions
        come from Task Scheduler directly or from the admin task's exported list.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]]$Action
    )

    $actions = @(foreach ($a in @($Action | Where-Object { $null -ne $_ })) {
            $exe = Get-HLPropertyText $a 'Execute'
            if ($exe) { ("$exe " + (Get-HLPropertyText $a 'Arguments')).Trim() }
            else { '(' + (Get-HLPropertyText $a 'ClassId') + ' handler)' }
        })
    $actions -join ' ; '
}

function Get-HLSnapshotTask {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Test-HLWindows)) { Get-HLUnixTaskRow; return }
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        [pscustomobject]@{
            Key     = [string]$t.TaskPath + [string]$t.TaskName
            Name    = [string]$t.TaskName
            Command = ConvertTo-HLTaskCommand -Action @($t.Actions)
            Start   = [string]$t.State
            Account = Get-HLPropertyText $t.Principal 'UserId'
        }
    }
}

function Get-HLSnapshotStartup {
    <#
    .SYNOPSIS
        Programs that start at sign-in: the Run / RunOnce registry keys and the Startup folders.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Test-HLWindows)) { Get-HLUnixStartupRow; return }
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $item = Get-Item -LiteralPath $key -ErrorAction Stop
        foreach ($valueName in @($item.GetValueNames())) {
            if (-not $valueName) { continue }
            [pscustomobject]@{
                Key     = "$key|$valueName"
                Name    = $valueName
                Command = [string]$item.GetValue($valueName, '', 'DoNotExpandEnvironmentNames')
                Start   = ($key -replace '^(HK..):.*\\', '$1 ')
                Account = ''
            }
        }
    }

    $folders = @(
        [Environment]::GetFolderPath('Startup')
        [Environment]::GetFolderPath('CommonStartup')
    )
    foreach ($folder in $folders) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop)) {
            if ($file.Name -ieq 'desktop.ini') { continue }
            [pscustomobject]@{
                Key     = $file.FullName
                Name    = $file.Name
                Command = $file.FullName
                Start   = 'Startup folder'
                Account = ''
            }
        }
    }
}

function Get-HLSnapshotListener {
    <#
    .SYNOPSIS
        Ports this PC is listening on. UDP ports in the short-lived range (49152 and up) are
        left out: programs open and close those all the time.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $names = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $names[[int]$p.Id] = [string]$p.ProcessName }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in @(Get-HLNetworkListener)) {
        if ($c.Protocol -eq 'UDP' -and [int]$c.LocalPort -ge 49152) { continue }
        $rows.Add(@([string]$c.Protocol, [string]$c.LocalAddress, [int]$c.LocalPort, [int]$c.OwningProcess))
    }
    $seen = @{}
    foreach ($row in $rows) {
        $process = if ($names.ContainsKey($row[3])) { $names[$row[3]] } else { 'unknown' }
        $key = '{0}|{1}|{2}|{3}' -f $row[0], $row[1], $row[2], $process
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [pscustomobject]@{
            Key     = $key
            Name    = "$($row[0]) port $($row[2])"
            Command = $process
            Start   = $row[1]
            Account = ''
        }
    }
}

function Get-HLSnapshotUser {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Test-HLWindows)) { Get-HLUnixUserRow; return }
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        [pscustomobject]@{
            Key     = [string]$u.SID
            Name    = [string]$u.Name
            Command = ''
            Start   = if ($u.Enabled) { 'enabled' } else { 'disabled' }
            Account = ''
        }
    }
}

function Get-HLSnapshotAdmin {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Test-HLWindows)) { Get-HLUnixAdminRow; return }
    # S-1-5-32-544 is the Administrators group whatever language Windows is in.
    $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    foreach ($m in @(Get-LocalGroupMember -Group $group -ErrorAction Stop)) {
        [pscustomobject]@{
            Key     = [string]$m.SID
            Name    = [string]$m.Name
            Command = ''
            Start   = [string]$m.ObjectClass
            Account = ''
        }
    }
}

function Get-HLSnapshotSectionName {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    'services', 'tasks', 'startup', 'listeners', 'users', 'admins'
}

function Get-HLSystemSnapshot {
    <#
    .SYNOPSIS
        Takes the snapshot. A part that cannot be read is listed in Unreadable instead of
        being saved as empty, so a later comparison never mistakes "could not look" for "nothing there".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $sections = [ordered]@{}
    $unreadable = New-Object System.Collections.Generic.List[string]
    foreach ($name in Get-HLSnapshotSectionName) {
        try {
            $items = switch ($name) {
                'services' { @(Get-HLSnapshotService) }
                'tasks' { @(Get-HLSnapshotTask) }
                'startup' { @(Get-HLSnapshotStartup) }
                'listeners' { @(Get-HLSnapshotListener) }
                'users' { @(Get-HLSnapshotUser) }
                'admins' { @(Get-HLSnapshotAdmin) }
            }
            $sections[$name] = @($items | Where-Object { $null -ne $_ } | Sort-Object Key)
        }
        catch {
            Write-Verbose "Snapshot part '$name' could not be read: $($_.Exception.Message)"
            $sections[$name] = @()
            $unreadable.Add($name)
        }
    }
    [pscustomobject]@{
        Schema     = 1
        Time       = $Now.ToUniversalTime().ToString('o')
        Sections   = $sections
        Unreadable = $unreadable.ToArray()
    }
}

function Save-HLSnapshotFile {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Writes one file in the HaltLaunch data folder.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Snapshot,
        [string]$Label = '',
        [datetime]$Now = (Get-Date)
    )

    $folder = Get-HLBaselineFolder
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $stem = $Now.ToString('yyyyMMdd-HHmmss')
    $clean = ($Label -replace '[^A-Za-z0-9_-]', '-').Trim('-')
    if ($clean) { $stem = "$stem-$clean" }
    $path = Join-Path -Path $folder -ChildPath "$stem.json"
    $record = [ordered]@{
        schema     = $Snapshot.Schema
        time       = $Snapshot.Time
        label      = $Label
        unreadable = @($Snapshot.Unreadable)
        sections   = [ordered]@{}
    }
    foreach ($name in $Snapshot.Sections.Keys) { $record.sections[$name] = @($Snapshot.Sections[$name]) }
    [System.IO.File]::WriteAllText($path, ($record | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    return $path
}

function Get-HLLatestBaselinePath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $folder = Get-HLBaselineFolder
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { return '' }
    $newest = Get-ChildItem -LiteralPath $folder -Filter '*.json' -File | Sort-Object Name -Descending | Select-Object -First 1
    if ($newest) { return $newest.FullName }
    return ''
}

function Read-HLSnapshotFile {
    <#
    .SYNOPSIS
        Loads a saved snapshot back into the shape Get-HLSystemSnapshot returns.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $doc = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-HLJson
    $time = Get-HLPropertyText $doc 'time'
    if (-not $time -or $null -eq $doc.PSObject.Properties['sections']) { throw "Not a HaltLaunch baseline file: $Path" }
    $sections = [ordered]@{}
    foreach ($name in Get-HLSnapshotSectionName) {
        $property = $doc.sections.PSObject.Properties[$name]
        $sections[$name] = if ($null -ne $property) { @($property.Value | Where-Object { $null -ne $_ }) } else { @() }
    }
    $unreadable = @()
    if ($null -ne $doc.PSObject.Properties['unreadable']) { $unreadable = @($doc.unreadable | Where-Object { $_ }) }
    [pscustomobject]@{
        Schema     = 1
        Time       = $time
        Sections   = $sections
        Unreadable = $unreadable
    }
}

function Compare-HLSnapshotSection {
    <#
    .SYNOPSIS
        Items that are new, gone or changed (command, start setting or account) between two lists.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]]$Before,
        [AllowEmptyCollection()] [AllowNull()] [object[]]$After
    )

    $old = @{}
    foreach ($item in @($Before | Where-Object { $null -ne $_ })) { $old[[string]$item.Key] = $item }
    $new = @{}
    foreach ($item in @($After | Where-Object { $null -ne $_ })) { $new[[string]$item.Key] = $item }

    $added = New-Object System.Collections.Generic.List[object]
    $changed = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[object]
    foreach ($key in @($new.Keys | Sort-Object)) {
        if (-not $old.ContainsKey($key)) { $added.Add($new[$key]); continue }
        $a = $old[$key]
        $b = $new[$key]
        $differs = @(foreach ($field in 'Command', 'Start', 'Account') {
                $x = Get-HLPropertyText $a $field
                $y = Get-HLPropertyText $b $field
                if ($x -cne $y) { "$($field.ToLowerInvariant()) was '$x', now '$y'" }
            })
        if ($differs.Count -gt 0) {
            $changed.Add([pscustomobject]@{ Item = $b; What = ($differs -join '; ') })
        }
    }
    foreach ($key in @($old.Keys | Sort-Object)) {
        if (-not $new.ContainsKey($key)) { $removed.Add($old[$key]) }
    }
    [pscustomobject]@{ Added = $added.ToArray(); Changed = $changed.ToArray(); Removed = $removed.ToArray() }
}

function Get-HLCommandRisk {
    <#
    .SYNOPSIS
        Why a command line looks risky for something that starts by itself, or '' when it does not.
        'Red' reasons are tricks installers have no honest use for; 'Amber' is a user-writable folder.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$Command
    )

    $red = @(
        @{ Why = 'it runs from a temporary or download folder'; Regex = '(?i)\\(Temp|Tmp|Downloads)\\|%TE?MP%|\\Users\\Public\\' }
        @{ Why = 'it hides or encodes what it runs'; Regex = '(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hidden|FromBase64String' }
        @{ Why = 'it downloads and runs code'; Regex = '(?i)DownloadString|DownloadFile|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b.*\b(iex|Invoke-Expression)\b|\bmshta(\.exe)?\b|scrobj\.dll|-urlcache|\bbitsadmin\b' }
    )
    # The same three tricks as they are written on Linux and macOS.
    $red += @(
        @{ Why = 'it runs from a temporary or download folder'; Regex = '(^|[\s"''=;|&(])(/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|(~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+)/Downloads/)' }
        @{ Why = 'it hides or encodes what it runs'; Regex = '\bbase64\s+(-d|-D|--decode)\b|\bxxd\s+-r\b' }
        @{ Why = 'it downloads and runs code'; Regex = '\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(ba|z|da|k)?sh\s+(-c\s+)?["'']?\$\(\s*(curl|wget)\b|\bosascript\s+-e\b' }
    )
    foreach ($rule in $red) {
        if ($Command -match $rule.Regex) { return [pscustomobject]@{ Severity = 'Red'; Why = $rule.Why } }
    }
    if ($Command -match '(?i)\\AppData\\|%(LOCAL)?APPDATA%|\\ProgramData\\' -or $Command -cmatch '(^|[\s"''=;|&(])(~/|\$HOME/|/home/[^/\s]+/|/Users/[^/\s]+/)') {
        return [pscustomobject]@{ Severity = 'Amber'; Why = 'it runs from a folder that any program can write to without admin rights' }
    }
    [pscustomobject]@{ Severity = ''; Why = '' }
}

function Get-HLSnapshotDiffFinding {
    <#
    .SYNOPSIS
        Compares two snapshots and returns findings in plain words.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Before,
        [Parameter(Mandatory = $true)] [pscustomobject]$After,
        # The NewItemsListed setting (default 15).
        [int]$MaxPerKind = (Get-HLSetting -Name NewItemsListed)
    )

    $system = if (Test-HLWindows) { 'Windows' } else { 'the computer' }
    $labels = @{
        services  = @{ One = 'service'; Source = 'Services'; Why = "A service runs in the background, usually with full rights, every time $system starts." }
        tasks     = @{ One = 'scheduled task'; Source = 'Scheduled tasks'; Why = 'A scheduled task runs a program by itself, at a set time or at sign-in.' }
        startup   = @{ One = 'startup item'; Source = 'Startup items'; Why = 'A startup item runs every time you sign in.' }
        listeners = @{ One = 'listening port'; Source = 'Listening ports'; Why = 'A listening port accepts connections from other programs.' }
        users     = @{ One = 'local account'; Source = 'Accounts'; Why = 'A local account can sign in to this PC.' }
        admins    = @{ One = 'administrator'; Source = 'Accounts'; Why = 'An administrator can change anything on this PC.' }
    }
    $limitNote = Get-HLSettingLimitNote -Name NewItemsListed
    $expected = 'Expected if what you just installed says it adds this. If you do not recognise it, treat it as unwanted.'

    foreach ($name in Get-HLSnapshotSectionName) {
        $label = $labels[$name]
        if (@($Before.Unreadable) -contains $name -or @($After.Unreadable) -contains $name) {
            New-HLFinding -Severity Gap -Source $label.Source -Title "Not compared: the list of $($label.One)s could not be read" `
                -Detail 'It could not be read when the baseline was taken, or now, so changes there would not show up.'
            continue
        }
        $diff = Compare-HLSnapshotSection -Before @($Before.Sections[$name]) -After @($After.Sections[$name])

        if ($name -eq 'listeners') {
            # Device-discovery ports (mDNS 5353, SSDP 1900, LLMNR 5355, WS-Discovery 3702) are opened
            # and closed by browsers and Windows all the time; they are listed as information.
            $discovery = '^UDP port (5353|1900|5355|3702)$'
            $found = @($diff.Added | Where-Object { $_.Name -match $discovery })
            $rest = @($diff.Added | Where-Object { $_.Name -notmatch $discovery })
            $open = @($rest | Where-Object { $_.Start -notmatch '^(127\.|::1$)' })
            $local = @($rest | Where-Object { $_.Start -match '^(127\.|::1$)' })
            if ($found.Count -gt 0) {
                $list = @($found | ForEach-Object { "$($_.Name) ($($_.Command))" } | Select-Object -Unique -First 12) -join ', '
                New-HLFinding -Severity Info -Source $label.Source -Title "$($found.Count) new device-discovery listener(s)" `
                    -Detail "$list. Browsers and Windows open these to find printers, TVs and other devices; they come and go."
            }
            foreach ($item in @($open | Select-Object -First $MaxPerKind)) {
                New-HLFinding -Severity Amber -Source $label.Source -Title "New listening port: $($item.Name) opened by $($item.Command)" `
                    -Detail "Address $($item.Start), so other devices on your network may be able to reach it ($(Get-HLAntivirusText -Topic Firewall)). $($label.Why)" -Advice $expected
            }
            if ($open.Count -gt $MaxPerKind) {
                New-HLFinding -Severity Gap -Source $label.Source -Title "...and $($open.Count - $MaxPerKind) more new listening ports reachable from the network were NOT checked one by one" `
                    -Detail ((@($open | Select-Object -Skip $MaxPerKind -First 12 | ForEach-Object { "$($_.Name) ($($_.Command))" }) -join ', ')) `
                    -Advice ('Run post-run-check again, or list them yourself with: Get-NetTCPConnection -State Listen' + $limitNote)
            }
            if ($local.Count -gt 0) {
                $list = @($local | Select-Object -First 12 | ForEach-Object { "$($_.Name) ($($_.Command))" }) -join ', '
                New-HLFinding -Severity Info -Source $label.Source -Title "$($local.Count) new listening port(s) reachable from this PC only" -Detail $list
            }
            if ($diff.Added.Count -eq 0) {
                New-HLFinding -Severity Green -Source $label.Source -Title 'No new listening ports'
            }
            continue
        }

        foreach ($item in @($diff.Added | Select-Object -First $MaxPerKind)) {
            $severity = 'Amber'
            $detail = $label.Why
            if ($name -eq 'admins') {
                $severity = 'Red'
            }
            elseif ($name -ne 'users') {
                $risk = Get-HLCommandRisk -Command $item.Command
                if ($risk.Severity -eq 'Red') { $severity = 'Red' }
                $detail = "Runs: $(ConvertTo-HLShortText -Text $item.Command -Length 300)"
                if ($item.Account) { $detail += " As: $($item.Account)." }
                if ($risk.Why) { $detail += " Note: $($risk.Why)." }
                $detail += " $($label.Why)"
            }
            $advice = if ($name -eq 'admins') { 'If you did not add this yourself, remove it: Settings > Accounts > Other users, or in an ADMIN window: net localgroup Administrators "<name>" /delete' } else { $expected }
            New-HLFinding -Severity $severity -Source $label.Source -Title "New $($label.One): $($item.Name)" -Detail $detail -Advice $advice
        }
        if ($diff.Added.Count -gt $MaxPerKind) {
            # Past the limit nothing is rated (not even the red-flag check), so this is a gap.
            New-HLFinding -Severity Gap -Source $label.Source -Title "...and $($diff.Added.Count - $MaxPerKind) more new $($label.One)s were NOT checked one by one" `
                -Detail ((@($diff.Added | Select-Object -Skip $MaxPerKind | ForEach-Object { $_.Name }) -join ', ')) `
                -Advice ('Run post-run-check again, or look at these in the Services / Task Scheduler window.' + $limitNote)
        }

        foreach ($change in @($diff.Changed | Select-Object -First $MaxPerKind)) {
            $onlyState = ($name -eq 'tasks' -and $change.What -match '^start was ' -and $change.What -notmatch ';')
            if ($onlyState) { continue }
            $risk = Get-HLCommandRisk -Command (Get-HLPropertyText $change.Item 'Command')
            $severity = if ($risk.Severity -eq 'Red') { 'Red' } else { 'Amber' }
            New-HLFinding -Severity $severity -Source $label.Source -Title "Changed $($label.One): $($change.Item.Name)" `
                -Detail (ConvertTo-HLShortText -Text $change.What -Length 500) -Advice $expected
        }

        if ($diff.Removed.Count -gt 0) {
            New-HLFinding -Severity Info -Source $label.Source -Title "$($diff.Removed.Count) $($label.One)(s) no longer there" `
                -Detail ((@($diff.Removed | Select-Object -First 12 | ForEach-Object { $_.Name }) -join ', '))
        }
        $unlisted = @($diff.Changed | Select-Object -Skip $MaxPerKind | Where-Object { -not ($name -eq 'tasks' -and $_.What -match '^start was ' -and $_.What -notmatch ';') })
        if ($unlisted.Count -gt 0) {
            New-HLFinding -Severity Gap -Source $label.Source -Title "$($unlisted.Count) more changed $($label.One)s were NOT listed" `
                -Detail ((@($unlisted | Select-Object -First 12 | ForEach-Object { $_.Item.Name }) -join ', ')) `
                -Advice ('Run post-run-check again, or look at these in the Services / Task Scheduler window.' + $limitNote)
        }
        $realChanges = @($diff.Changed | Where-Object { -not ($name -eq 'tasks' -and $_.What -match '^start was ' -and $_.What -notmatch ';') })
        if ($diff.Added.Count -eq 0 -and $realChanges.Count -eq 0) {
            New-HLFinding -Severity Green -Source $label.Source -Title "No new or changed $($label.One)s"
        }
    }
}
