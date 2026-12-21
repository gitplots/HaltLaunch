Set-StrictMode -Version Latest

# scan-system: looks at what is ALREADY on the PC. Everything here only reads: nothing is
# installed, nothing it finds is run, and nothing is uploaded (VirusTotal gets hashes only).

$script:HLNestedRun = $false

function Invoke-HLNestedCommand {
    <#
    .SYNOPSIS
        Runs another HaltLaunch command quietly: it returns its result but neither prints
        nor writes its own report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [scriptblock]$Script,
        [object[]]$ArgumentList = @()
    )

    $before = $script:HLNestedRun
    $script:HLNestedRun = $true
    try { & $Script @ArgumentList }
    finally { $script:HLNestedRun = $before }
}

function Copy-HLFinding {
    <#
    .SYNOPSIS
        A copy of a finding with a new title (and optionally severity), keeping id, detail and advice,
        and what an override needs: the fingerprint, the known-malware mark, and the override fields,
        and the coverage marks (Addon, LeftOut, WasSeverity).
        An Overridden finding is built as Red (New-HLFinding does not take the severity) and then
        given its severity back.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Finding,
        [Parameter(Mandatory = $true)] [string]$Title,
        [string]$Severity = ''
    )

    $level = if ($Severity) { $Severity } else { [string]$Finding.Severity }
    $p = @{ Severity = $(if ($level -eq 'Overridden') { 'Red' } else { $level }); Title = $Title; Source = [string]$Finding.Source }
    foreach ($name in 'Detail', 'Advice', 'Id') {
        $value = Get-HLPropertyText $Finding $name
        if ($value) { $p[$name] = $value }
    }
    $copy = New-HLFinding @p
    if ($level -eq 'Overridden') { $copy.Severity = 'Overridden' }
    foreach ($name in 'Fingerprint', 'Version', 'OverrideReason', 'OverrideMade', 'OverrideExpires') {
        $value = Get-HLPropertyText $Finding $name
        if ($value) { $copy | Add-Member -NotePropertyName $name -NotePropertyValue $value -Force }
    }
    if ($null -ne $Finding.PSObject.Properties['KnownMalware'] -and [bool]$Finding.KnownMalware) { $copy | Set-HLKnownMalware | Out-Null }
    # What a finding about a thing says about the thing ("about this item"): shown, never part of the finding's identity.
    if ($null -ne $Finding.PSObject.Properties['About'] -and $null -ne $Finding.About) { $copy | Add-Member -NotePropertyName About -NotePropertyValue @($Finding.About) -Force }
    # The add-on a finding depends on, and whether the coverage rule has left it out.
    $addon = Get-HLPropertyText $Finding 'Addon'
    if ($addon) { $copy | Add-Member -NotePropertyName Addon -NotePropertyValue $addon -Force }
    if ((Get-HLPropertyText $Finding 'LeftOut') -eq 'True') {
        $copy | Add-Member -NotePropertyName LeftOut -NotePropertyValue $true -Force
        $copy | Add-Member -NotePropertyName WasSeverity -NotePropertyValue (Get-HLPropertyText $Finding 'WasSeverity') -Force
    }
    $copy
}

function Get-HLNestedFinding {
    <#
    .SYNOPSIS
        Runs a HaltLaunch command quietly and returns only what needs attention (red, not
        checked and amber), plus one summary line. A command that fails is NOT CHECKED (a gap),
        never "nothing found".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Label,
        [Parameter(Mandatory = $true)] [string]$Source,
        [Parameter(Mandatory = $true)] [scriptblock]$Script,
        [object[]]$ArgumentList = @(),
        [switch]$NoPrefix,
        # Let the command write and print its own full report as usual.
        [switch]$KeepReports
    )

    try {
        if ($KeepReports) { $result = & $Script @ArgumentList }
        else { $result = Invoke-HLNestedCommand -Script $Script -ArgumentList $ArgumentList }
    }
    catch {
        return New-HLFinding -Severity Gap -Source $Source -Title "${Label}: could NOT be checked" -Detail $_.Exception.Message
    }
    if ($null -eq $result) {
        return New-HLFinding -Severity Gap -Source $Source -Title "${Label}: could NOT be checked" -Detail 'The check returned no result.'
    }
    # The coverage rule is applied to what the inner command found (a nested run adds nothing itself).
    $all = @(Resolve-HLAddonFinding -Findings @($result.Findings | Where-Object { $null -ne $_ }))
    $notable = @($all | Where-Object { $_.Severity -eq 'Red' -or $_.Severity -eq 'Overridden' -or $_.Severity -eq 'Gap' -or $_.Severity -eq 'Amber' -or (Get-HLPropertyText $_ 'LeftOut') -eq 'True' })
    foreach ($finding in $notable) {
        $title = if ($NoPrefix) { [string]$finding.Title } else { "${Label}: $($finding.Title)" }
        Copy-HLFinding -Finding $finding -Title $title
    }
    $red = @($notable | Where-Object { $_.Severity -eq 'Red' }).Count
    $gap = @($notable | Where-Object { $_.Severity -eq 'Gap' }).Count
    $overridden = @($notable | Where-Object { $_.Severity -eq 'Overridden' }).Count
    $leftOut = @($notable | Where-Object { (Get-HLPropertyText $_ 'LeftOut') -eq 'True' }).Count
    $amber = $notable.Count - $red - $gap - $overridden - $leftOut
    $accepted = @($all | Where-Object { $_.Severity -eq 'Accepted' }).Count
    $rest = $all.Count - $notable.Count - $accepted
    $severity = if ($notable.Count -eq 0) { 'Green' } else { 'Info' }
    $overriddenText = if ($overridden -gt 0) { ", $overridden overridden by you" } else { '' }
    $leftOutText = if ($leftOut -gt 0) { ", $leftOut left out (add-on not set up)" } else { '' }
    $text = if ($notable.Count -eq 0) { 'nothing needs attention' } else { "$red red$overriddenText, $gap not checked, $amber amber$leftOutText (listed above)" }
    $extra = if ($accepted -gt 0) { ", $accepted accepted by you" } else { '' }
    New-HLFinding -Severity $severity -Source $Source -Title "${Label}: $text; $rest other check(s) fine or for information$extra"
}

# ---- Part 1 and 2: models ----------------------------------------------------------------

function Get-HLSystemScanModelFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $models = @(Get-HLOllamaModel | ForEach-Object { $_.Name } | Sort-Object -Unique)
    if ($models.Count -eq 0) {
        return New-HLFinding -Severity Info -Source 'Ollama models' -Title 'No Ollama models on this PC' -Detail "Looked in $(Get-HLOllamaModelRoot)."
    }
    $label = if ($models.Count -eq 1) { "Ollama model $($models[0])" } else { "Ollama models ($($models.Count))" }
    Get-HLNestedFinding -Label $label -Source 'Ollama models' -NoPrefix:($models.Count -gt 1) -Script { Test-HLModel -All -PassThru }
}

function Get-HLHuggingFaceCachePath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($env:HF_HOME) { return $env:HF_HOME }
    Join-HLHomePath -ChildPath '.cache\huggingface'
}

function Get-HLSystemScanHuggingFaceFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Hugging Face cache'
    $path = Get-HLHuggingFaceCachePath
    if (-not (Test-Path -LiteralPath $path -PathType Container)) {
        return New-HLFinding -Severity Info -Source $source -Title 'No Hugging Face cache on this PC' -Detail "Looked for $path."
    }
    $any = Get-ChildItem -LiteralPath $path -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $any) {
        return New-HLFinding -Severity Info -Source $source -Title 'The Hugging Face cache is empty' -Detail $path
    }
    foreach ($finding in @(Get-HLModelFileFinding -Path $path)) {
        if ($null -eq $finding) { continue }
        $finding.Title = "Hugging Face cache: $($finding.Title)"
        $finding.Source = $source
        $finding
    }
}

# ---- Part 3: repos -----------------------------------------------------------------------

function Get-HLProjectRepository {
    <#
    .SYNOPSIS
        Folders under the projects folder that look like code: a .git folder or a package /
        requirements file, at the top level or one level down.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        # Folders that could not be listed are added here, so the caller can say they were not looked at.
        [System.Collections.Generic.List[string]]$Unreadable
    )

    $marks = @('.git', 'package.json', 'pyproject.toml', 'requirements.txt', 'setup.py')
    $isRepo = {
        param($Folder)
        foreach ($mark in $marks) { if (Test-Path -LiteralPath (Join-Path $Folder $mark)) { return $true } }
        return $false
    }
    $listFailed = $null
    $tops = @(Get-ChildItem -LiteralPath $Root -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed | Sort-Object Name)
    if ($listFailed -and $null -ne $Unreadable) { $Unreadable.Add($Root) }
    foreach ($top in $tops) {
        if (& $isRepo $top.FullName) { $top.FullName; continue }
        $listFailed = $null
        $children = @(Get-ChildItem -LiteralPath $top.FullName -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed | Sort-Object Name)
        if ($listFailed -and $null -ne $Unreadable) { $Unreadable.Add($top.FullName) }
        foreach ($child in $children) {
            if ($child.Name -eq 'node_modules') { continue }
            if (& $isRepo $child.FullName) { $child.FullName }
        }
    }
}

function Get-HLSystemScanRepoFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [switch]$SkipOnline
    )

    $source = 'Repos'
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        return New-HLFinding -Severity Info -Source $source -Title 'No projects folder to scan' -Detail "Looked for $Root."
    }
    $unreadable = New-Object System.Collections.Generic.List[string]
    $repos = @(Get-HLProjectRepository -Root $Root -Unreadable $unreadable)
    if ($unreadable.Count -gt 0) {
        $shown = @($unreadable | Select-Object -First 5)
        $more = if ($unreadable.Count -gt 5) { " and $($unreadable.Count - 5) more" } else { '' }
        New-HLFinding -Severity Gap -Source $source -Title "$($unreadable.Count) project folder(s) could not be listed, so the code in them was NOT checked" `
            -Detail "$($shown -join ' | ')$more" -Advice 'Check the folder permissions, or look at those folders yourself.'
    }
    if ($repos.Count -eq 0) {
        return New-HLFinding -Severity Info -Source $source -Title 'No code folders found in the projects folder' -Detail $Root
    }
    foreach ($repo in $repos) {
        $label = 'Repo ' + $repo.Substring($Root.TrimEnd('\', '/').Length).Trim('\', '/')
        Get-HLNestedFinding -Label $label -Source $source -ArgumentList @($repo, [bool]$SkipOnline) -Script {
            param($RepoPath, $Offline)
            Invoke-HLRepositoryScan -Path $RepoPath -SkipOnline:$Offline -PassThru
        }
    }
}

# ---- Part 5: things that start by themselves ----------------------------------------------

function Get-HLCommandExecutable {
    <#
    .SYNOPSIS
        The program file a command line starts, or '' when it cannot be told.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string]$Command
    )

    $text = [Environment]::ExpandEnvironmentVariables([string]$Command).Trim()
    if (-not $text -or $text.StartsWith('(')) { return '' }
    if (-not (Test-HLWindows)) {
        # Linux and macOS: the first word, or the first quoted part; a name without a folder is
        # left as it is, because which file it means depends on that account's PATH.
        if ($text -match '^"([^"]+)"' -or $text -match "^'([^']+)'") { return $Matches[1] }
        return @($text -split '\s+')[0]
    }
    $systemRoot = Get-HLEnvironmentValue -Name 'SystemRoot'
    $text = $text -replace '^\\\?\?\\', ''
    $text = $text -replace '^\\SystemRoot\\', "$systemRoot\"
    $path = ''
    if ($text -match '^"([^"]+)"') { $path = $Matches[1] }
    elseif ($text -match '(?i)^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|msi|scr))(\s|$)') { $path = $Matches[1] }
    else { $path = @($text -split '\s+')[0] }
    if ($path -match '(?i)^system32\\') { $path = Join-Path $systemRoot $path }
    if (-not [System.IO.Path]::IsPathRooted($path)) {
        if ($path -notmatch '\.[A-Za-z0-9]{2,4}$') { $path = "$path.exe" }
        $path = Join-Path (Join-Path $systemRoot 'System32') (Split-Path -Leaf $path)
    }
    return $path
}

function Get-HLOwnTaskDefinition {
    <#
    .SYNOPSIS
        The three scheduled tasks exactly as setup\Register-HaltLaunchTasks.ps1 creates them:
        folder and name, account, run level and full command. Used to recognise HaltLaunch's
        own tasks, and to notice when one of them has been changed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    # Windows scheduled tasks only. The timers and agents of Linux and macOS are listed by their own code.
    if (-not (Test-HLWindows)) { return }
    $shell = Get-HLShellProgram
    $module = (Join-Path -Path $script:ModuleRoot -ChildPath 'HaltLaunch.psd1').Replace("'", "''")
    $systemScript = Join-Path -Path (Get-HLSystemDataRoot) -ChildPath 'Write-HaltLaunchAdminAudit.ps1'
    $account = Get-HLEnvironmentValue -Name 'USERNAME'
    [pscustomobject]@{
        Key = '\HaltLaunch\HaltLaunch Admin Audit'; Account = 'SYSTEM'; RunLevel = 'Highest'
        Command = "$shell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$systemScript`""
    }
    [pscustomobject]@{
        Key = '\HaltLaunch\HaltLaunch Weekly Review'; Account = $account; RunLevel = 'Limited'
        Command = "$shell -NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -Command `"Import-Module '$module'; Invoke-HLWeeklyReview`""
    }
    [pscustomobject]@{
        Key = '\HaltLaunch\HaltLaunch Watcher'; Account = $account; RunLevel = 'Limited'
        Command = "$shell -NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -Command `"Import-Module '$module'; Start-HLWatcher`""
    }
}

function Get-HLTaskRunLevel {
    <#
    .SYNOPSIS
        'Limited' or 'Highest' for one scheduled task ('' when it cannot be read).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Key
    )

    try {
        $index = $Key.LastIndexOf('\')
        $task = Get-ScheduledTask -TaskPath $Key.Substring(0, $index + 1) -TaskName $Key.Substring($index + 1) -ErrorAction Stop
        return [string]$task.Principal.RunLevel
    }
    catch {
        Write-Verbose "Run level of $Key could not be read: $($_.Exception.Message)"
        return ''
    }
}

function Get-HLOwnTaskFinding {
    <#
    .SYNOPSIS
        Judges a task in the \HaltLaunch\ folder. It is "HaltLaunch's own task" (information)
        only when name, folder, account, run level and the exact command all match what the
        registration script creates. Anything else in that folder is red, with what differs.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Item
    )

    $source = 'Scheduled tasks'
    $fix = 'If you did not change it yourself, treat it as tampering: look at it in Task Scheduler, then in an ADMIN window run  .\setup\Register-HaltLaunchTasks.ps1 -Unregister  and register again.'
    $expected = @(Get-HLOwnTaskDefinition | Where-Object { $_.Key -ieq [string]$Item.Key }) | Select-Object -First 1
    if ($null -eq $expected) {
        return New-HLFinding -Severity Red -Source $source -Id 'haltlaunch-task-unknown' -Title "A task in HaltLaunch's folder is NOT one of HaltLaunch's: $($Item.Name)" `
            -Detail "HaltLaunch registers only: HaltLaunch Admin Audit, HaltLaunch Weekly Review, HaltLaunch Watcher. This one runs: $(ConvertTo-HLShortText -Text ([string]$Item.Command) -Length 300) As: $($Item.Account)." `
            -Advice $fix
    }

    $differs = New-Object System.Collections.Generic.List[string]
    $account = ([string]$Item.Account -replace '^.*\\', '')
    if ($account -eq 'S-1-5-18') { $account = 'SYSTEM' }
    if ($account -ine $expected.Account) { $differs.Add("the account is '$($Item.Account)', expected '$($expected.Account)'") }
    if ([string]$Item.Command -ine $expected.Command) {
        $differs.Add("the command is not the one HaltLaunch registers (this includes the path of the module or script it loads). Found: $(ConvertTo-HLShortText -Text ([string]$Item.Command) -Length 300) Expected: $($expected.Command)")
    }
    # A task read from the admin task's list carries its run level; a live one is asked.
    $level = Get-HLPropertyText $Item 'RunLevel'
    if (-not $level) { $level = Get-HLTaskRunLevel -Key ([string]$Item.Key) }
    if ($level -ine $expected.RunLevel) {
        $differs.Add("the run level is '$(if ($level) { $level } else { 'unreadable' })', expected '$($expected.RunLevel)'")
    }

    if ($differs.Count -eq 0) {
        return New-HLFinding -Severity Info -Source $source -Title "HaltLaunch's own task: $($Item.Name)" `
            -Detail "Folder, name, account ($($expected.Account)), run level ($($expected.RunLevel)) and the full command match what setup\Register-HaltLaunchTasks.ps1 creates."
    }
    New-HLFinding -Severity Red -Source $source -Id 'haltlaunch-task-changed' -Title "HaltLaunch's task was CHANGED: $($Item.Name)" `
        -Detail "It no longer matches what setup\Register-HaltLaunchTasks.ps1 creates: $($differs -join '; ')." -Advice $fix
}

function Get-HLSystemScanTaskList {
    <#
    .SYNOPSIS
        The scheduled tasks to judge: the ones this window can see, plus the ones only the
        weekly admin task (SYSTEM) can see, taken from its exported list.
    .DESCRIPTION
        Tasks that only SYSTEM or administrators may read are invisible to a normal window, so
        without the exported list a task hidden that way would never be looked at. When the
        list is missing, old or incomplete, that is said as an amber finding - never silence.
    .OUTPUTS
        Items (tasks; the hidden ones have FromAdminList = $true) and Findings.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]]$Live = @(),
        [datetime]$Now = (Get-Date),
        [int]$StaleDays = (Get-HLSetting -Name OverdueDays)
    )

    $source = 'Scheduled tasks'
    $advice = (Get-HLAddonAdvice -Id 'background-watching') + ' The admin step is run in an ADMIN window you open yourself; it installs the current admin-task script and runs it once.'
    $repair = Get-HLAdminTaskRepairAdvice
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($one in $Live) { $items.Add($one) }
    $findings = New-Object System.Collections.Generic.List[object]

    $list = Get-HLAdminTaskList
    if ($null -eq $list) {
        $findings.Add((New-HLFinding -Severity Amber -Source $source -Id 'admin-task-list-missing' `
                    -Title 'Scheduled tasks that are hidden from a normal window were NOT checked' `
                    -Detail "A normal window is not shown every scheduled task. The weekly admin task exports the full list, but there is no readable list at $(Get-HLAdminTaskListPath)." `
                    -Advice $advice | Set-HLAddonNeed -Addon 'background-watching'))
        return [pscustomobject]@{ Items = $items.ToArray(); Findings = $findings.ToArray() }
    }

    $seen = @{}
    foreach ($one in $Live) { $seen[([string]$one.Key).ToLowerInvariant()] = $true }
    $hidden = 0
    foreach ($task in $list.Tasks) {
        if ($seen.ContainsKey(([string]$task.Key).ToLowerInvariant())) { continue }
        $hidden++
        $task | Add-Member -NotePropertyName FromAdminList -NotePropertyValue $true -Force
        $items.Add($task)
    }

    $when = $list.Collected.ToString('yyyy-MM-dd HH:mm')
    $age = $Now - $list.Collected
    if (-not $list.Complete) {
        $findings.Add((New-HLFinding -Severity Amber -Source $source -Id 'admin-task-list-incomplete' `
                    -Title "The admin task could NOT read the full scheduled-task list ($when)" `
                    -Detail (ConvertTo-HLShortText -Text ((@($list.Problems) -join ' ')) -Length 300) -Advice $repair))
    }
    elseif ($age.TotalDays -gt $StaleDays) {
        $findings.Add((New-HLFinding -Severity Amber -Source $source -Id 'admin-task-list-stale' `
                    -Title "The list of SYSTEM-only scheduled tasks is $([int][math]::Floor($age.TotalDays)) days old" `
                    -Detail "It was exported on $when. $hidden task(s) from it were still judged, but a task added since then would be missed." `
                    -Advice "Open Task Scheduler > HaltLaunch and look at 'HaltLaunch Admin Audit'. To register it again: $repair"))
    }
    else {
        $problems = @($list.Problems).Count
        $findings.Add((New-HLFinding -Severity $(if ($problems -gt 0) { 'Gap' } else { 'Info' }) -Source $source `
                    -Title "$hidden scheduled task(s) that a normal window cannot see were judged from the admin task's list of $when$(if ($problems -gt 0) { "; $problems task(s) could NOT be read" })" `
                    -Detail $(if ($problems -gt 0) { ConvertTo-HLShortText -Text ((@($list.Problems) -join ' ')) -Length 300 } else { "The list holds $(@($list.Tasks).Count) task(s) in all. The file can only be written by administrators and SYSTEM." })))
    }
    [pscustomobject]@{ Items = $items.ToArray(); Findings = $findings.ToArray() }
}

function Get-HLShortcutTarget {
    <#
    .SYNOPSIS
        The command a .lnk shortcut starts ('' when it cannot be read). Only reads the shortcut.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($Path)
        $target = [string]$link.TargetPath
        if (-not $target) { return '' }
        return ('"{0}" {1}' -f $target, [string]$link.Arguments).Trim()
    }
    catch {
        Write-Verbose "Shortcut $Path could not be read: $($_.Exception.Message)"
        return ''
    }
}

function Get-HLSystemScanAutostartFinding {
    <#
    .SYNOPSIS
        Services, scheduled tasks and startup items that are not Microsoft's: flags unsigned
        programs and anything that runs from AppData, ProgramData or a temporary folder.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [int]$MaxListed = 40
    )

    if (-not (Test-HLWindows)) {
        Get-HLUnixAutostartFinding -MaxListed $MaxListed
        return
    }
    $kinds = @(
        @{ Name = 'service'; Source = 'Services'; Get = { Get-HLSnapshotService } }
        @{ Name = 'scheduled task'; Source = 'Scheduled tasks'; Get = { Get-HLSnapshotTask } }
        @{ Name = 'startup item'; Source = 'Startup items'; Get = { Get-HLSnapshotStartup } }
    )
    $signatures = @{}
    foreach ($kind in $kinds) {
        try { $items = @(& $kind.Get) }
        catch {
            New-HLFinding -Severity Gap -Source $kind.Source -Title "The list of $($kind.Name)s could NOT be read" -Detail $_.Exception.Message
            continue
        }
        if ($kind.Name -eq 'scheduled task') {
            # Add the tasks only SYSTEM can see, from the weekly admin task's exported list.
            $merged = Get-HLSystemScanTaskList -Live $items
            $items = @($merged.Items)
            $merged.Findings
        }
        $microsoft = 0
        $unknown = 0
        $listed = 0
        $fine = New-Object System.Collections.Generic.List[string]
        $own = 0
        foreach ($item in $items) {
            if ($kind.Name -eq 'scheduled task' -and ([string]$item.Key) -like '\HaltLaunch\*') {
                # HaltLaunch's own folder: recognised only on an exact match, red otherwise.
                $finding = Get-HLOwnTaskFinding -Item $item
                if ($finding.Severity -eq 'Info') { $own++ } else { $listed++ }
                $finding
                continue
            }
            $command = [string]$item.Command
            if ($command.Trim('"') -match '(?i)\.lnk$') {
                # A shortcut in the Startup folder: judge the program it points to, not the shortcut.
                $target = Get-HLShortcutTarget -Path $command.Trim('"')
                if (-not $target) {
                    $listed++
                    if ($listed -le $MaxListed) {
                        New-HLFinding -Severity Gap -Source $kind.Source -Title "Starts by itself ($($kind.Name)): $($item.Name)" `
                            -Detail "$command is a shortcut, and what it starts could NOT be read." `
                            -Advice 'Right-click the shortcut > Properties to see its target.'
                    }
                    continue
                }
                $command = $target
            }
            $risk = Get-HLCommandRisk -Command $command
            $exe = Get-HLCommandExecutable -Command $command
            if (-not $exe) { $unknown++; continue }
            $exists = Test-Path -LiteralPath $exe -PathType Leaf
            $info = $null
            if ($exists) {
                $cacheKey = $exe.ToLowerInvariant()
                if (-not $signatures.ContainsKey($cacheKey)) {
                    try { $signatures[$cacheKey] = Get-HLAuthenticodeInfo -Path $exe }
                    catch { $signatures[$cacheKey] = [pscustomobject]@{ Status = 'UnknownError'; StatusMessage = $_.Exception.Message; Subject = ''; Issuer = ''; Timestamped = $false } }
                }
                $info = $signatures[$cacheKey]
            }
            $signed = ($null -ne $info -and $info.Status -eq 'Valid')
            $publisher = if ($signed) { Get-HLCertificateName -Subject $info.Subject } else { '' }
            if ($signed -and $info.Subject -match 'O=Microsoft Corporation' -and $risk.Severity -ne 'Red') { $microsoft++; continue }

            $reasons = New-Object System.Collections.Generic.List[string]
            $severity = ''
            if ($risk.Severity -eq 'Red') { $severity = 'Red'; $reasons.Add($risk.Why) }
            elseif ($risk.Severity -eq 'Amber') { $severity = 'Amber'; $reasons.Add($risk.Why) }
            if ($exists -and -not $signed) {
                if (-not $severity) { $severity = 'Amber' }
                $reasons.Add($(if ($info.Status -eq 'NotSigned') { 'the program is not signed, so nothing says who made it' } else { "its signature is not valid ($($info.Status))" }))
            }
            if (-not $exists -and -not $severity) { $unknown++; continue }

            if (-not $severity) {
                $fine.Add("$($item.Name) ($publisher)")
                continue
            }
            $listed++
            if ($listed -gt $MaxListed) { continue }
            $who = if ($publisher) { " Signed by: $($publisher.TrimEnd('.'))." } elseif (-not $exists) { ' The program file is not there.' } else { '' }
            if (Get-HLPropertyText $item 'FromAdminList') { $who += " Runs as: $($item.Account). A normal window cannot see this task; it was read from the admin task's list." }
            New-HLFinding -Severity $severity -Source $kind.Source -Title "Starts by itself ($($kind.Name)): $($item.Name)" `
                -Detail "Runs: $(ConvertTo-HLShortText -Text $command -Length 260)$who Why it is listed: $($reasons -join '; ')." `
                -Advice 'If you know the program and installed it yourself, this is expected. If not, look it up before the next restart; check-installer <path> looks at the file.' |
                Add-HLItemFact -Fact @(if ($kind.Name -ne 'service' -and $exists) { Get-HLFileFact -Path $exe -Signer $publisher })
        }
        if ($listed -gt $MaxListed) {
            New-HLFinding -Severity Amber -Source $kind.Source -Title "...and $($listed - $MaxListed) more $($kind.Name)s of the same kind"
        }
        $detail = "Microsoft's own: $microsoft. $(if ($own -gt 0) { "HaltLaunch's own: $own. " })Signed by others and running from a normal program folder: $($fine.Count)"
        if ($fine.Count -gt 0) { $detail += " ($(@($fine | Select-Object -First 25) -join ', ')$(if ($fine.Count -gt 25) { ', ...' }))" }
        $detail += ". Windows built-in handlers and entries without a program file: $unknown."
        New-HLFinding -Severity $(if ($listed -eq 0) { 'Green' } else { 'Info' }) -Source $kind.Source `
            -Title "$($items.Count) $($kind.Name)(s) looked at; $listed listed for attention" -Detail $detail
    }
}

function Get-HLUnixAutostartFinding {
    <#
    .SYNOPSIS
        Linux and macOS: services, scheduled jobs and startup items, judged by what they run.
        Listed: anything that runs from a temporary, download or home folder, anything that
        downloads and runs, and any program nothing vouches for (the package manager on Linux,
        the code signature on macOS). HaltLaunch's own background tasks are recognised only on
        an exact match.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [int]$MaxListed = 40
    )

    $words = Get-HLVouchWording
    $kinds = @(
        @{ Name = 'service'; Source = 'Services'; Get = { Get-HLSnapshotService } }
        @{ Name = 'scheduled job'; Source = 'Scheduled tasks'; Get = { Get-HLSnapshotTask } }
        @{ Name = 'startup item'; Source = 'Startup items'; Get = { Get-HLSnapshotStartup } }
    )
    $own = @{}
    try { foreach ($row in @(Get-HLUserTaskState)) { $own[[string]$row.Path] = $row } } catch { Write-Verbose "HaltLaunch's own background tasks could not be looked at: $($_.Exception.Message)" }
    $vouches = @{}
    foreach ($kind in $kinds) {
        try { $items = @(& $kind.Get) }
        catch {
            New-HLFinding -Severity Gap -Source $kind.Source -Title "The list of $($kind.Name)s could NOT be read" -Detail $_.Exception.Message
            continue
        }
        $adminNote = ''
        if ($kind.Name -eq 'scheduled job') {
            # Add the cron jobs of other accounts, which only an administrator can read, from the admin audit's report.
            $adminReport = $null
            try { $adminReport = Get-HLUnixAdminReport } catch { $adminReport = $null }
            if ($null -ne $adminReport) {
                $extra = @(Get-HLUnixAdminCronRow -Report $adminReport)
                $items = @($items) + $extra
                $adminNote = " The cron tables of other accounts were read from the admin audit's report of $($adminReport.Collected.ToString('yyyy-MM-dd HH:mm')): $($extra.Count) job(s)."
            }
            else { $adminNote = ' Not seen from a normal window: the cron tables of other accounts.' }
        }
        $listed = 0
        $fine = 0
        $unknown = 0
        $ownCount = 0
        $shellFiles = 0
        foreach ($item in $items) {
            $command = [string]$item.Command
            if ($own.ContainsKey([string]$item.Key)) {
                # HaltLaunch's own file: recognised only when it is exactly what HaltLaunch writes.
                if ($own[[string]$item.Key].State -eq 'in place') { $ownCount++; continue }
                $listed++
                New-HLFinding -Severity Red -Source $kind.Source -Title "HaltLaunch's own background task was changed: $($item.Name)" `
                    -Detail "$($item.Key) no longer matches what setup/Register-HaltLaunchUserTasks.ps1 writes. It runs: $(ConvertTo-HLShortText -Text $command -Length 260)" `
                    -Advice 'If you did not change it yourself, treat it as tampering: read the file, then run setup/Register-HaltLaunchUserTasks.ps1 -Unregister and register again.'
                continue
            }
            # A shell start-up file is text, not one program: baseline and post-run-check watch it for changes.
            if ($command -like 'its text has the fingerprint *') { $shellFiles++; continue }
            $risk = Get-HLCommandRisk -Command $command
            $exe = Get-HLCommandExecutable -Command $command
            if ($kind.Name -eq 'service' -and $exe -match '^[A-Za-z0-9._+-]+$' -and (Test-HLLinux)) {
                # systemd looks a bare name up in these four folders, in this order, whatever anyone's PATH says.
                foreach ($folder in '/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin') {
                    if (Test-Path -LiteralPath "$folder/$exe" -PathType Leaf) { $exe = "$folder/$exe"; break }
                }
            }
            $rooted = ($exe -and $exe.StartsWith('/', [System.StringComparison]::Ordinal))
            $exists = ($rooted -and (Test-Path -LiteralPath $exe -PathType Leaf))
            $vouch = $null
            if ($exists) {
                if (-not $vouches.ContainsKey($exe)) {
                    try { $vouches[$exe] = Get-HLFileVouch -Path $exe }
                    catch { $vouches[$exe] = [pscustomobject]@{ Status = 'UnknownError'; Name = ''; Kind = '' } }
                }
                $vouch = $vouches[$exe]
            }
            $vouched = ($null -ne $vouch -and $vouch.Status -eq 'Valid')
            $reasons = New-Object System.Collections.Generic.List[string]
            $severity = ''
            if ($risk.Severity -in 'Red', 'Amber') { $severity = $risk.Severity; $reasons.Add($risk.Why) }
            if ($exists -and -not $vouched) {
                if (-not $severity) { $severity = 'Amber' }
                $reasons.Add($(if ($vouch.Status -eq 'NotSigned') { $words.Why } elseif ($vouch.Status -eq 'HashMismatch') { 'the program was changed after it was signed' } else { $words.WhyUnknown }))
                if ($vouch.Status -eq 'HashMismatch') { $severity = 'Red' }
            }
            if (-not $severity) {
                if ($vouched) { $fine++ } else { $unknown++ }
                continue
            }
            $listed++
            if ($listed -gt $MaxListed) { continue }
            $who = if ($vouched) { " Vouched for by: $($vouch.Name)." } elseif ($rooted -and -not $exists) { ' The program file is not there.' } else { '' }
            $account = if ([string]$item.Account) { " Runs as: $($item.Account)." } else { '' }
            if (Get-HLPropertyText $item 'FromAdminList') { $account += " A normal window cannot see this job; it was read from the admin audit's report." }
            New-HLFinding -Severity $severity -Source $kind.Source -Title "Starts by itself ($($kind.Name)): $($item.Name)" `
                -Detail "Runs: $(ConvertTo-HLShortText -Text $command -Length 260) ($($item.Start)).$account$who Set in: $($item.Key). Why it is listed: $($reasons -join '; ')." `
                -Advice 'If you know the program and installed it yourself, this is expected. If not, look it up before the next restart; check-installer <path> looks at the file.' |
                Add-HLItemFact -Fact @(if ($exists) { Get-HLFileFact -Path $exe -Signer $(if ($vouched) { [string]$vouch.Name } else { '' }) })
        }
        if ($listed -gt $MaxListed) {
            New-HLFinding -Severity Amber -Source $kind.Source -Title "...and $($listed - $MaxListed) more $($kind.Name)s of the same kind"
        }
        $detail = "$(if ($ownCount -gt 0) { "HaltLaunch's own: $ownCount. " })$($words.Fine): $fine. Shell commands and entries without a program file to look at: $unknown."
        if ($shellFiles -gt 0) { $detail += " Shell start-up files: $shellFiles; these are text, so baseline and post-run-check watch them for changes instead." }
        $detail += $adminNote
        New-HLFinding -Severity $(if ($listed -eq 0) { 'Green' } else { 'Info' }) -Source $kind.Source `
            -Title "$($items.Count) $($kind.Name)(s) looked at; $listed listed for attention" -Detail $detail
    }
}

# ---- Part 4: programs on disk -------------------------------------------------------------

function Get-HLProgramScanRoot {
    <#
    .SYNOPSIS
        Where scan-system looks for programs, most exposed first (that order is also the order
        for VirusTotal lookups). The real Downloads folder is always included; the WatchFolder
        setting adds its folder when that is a different one, so a setting never makes
        scan-system look at less.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $downloads = Join-HLHomePath -ChildPath 'Downloads'
    $watch = [string](Get-HLSetting -Name WatchFolder)
    $extra = @()
    if ($watch.TrimEnd('\', '/') -ine $downloads.TrimEnd('\', '/')) { $extra = @($watch) }
    $places = if (Test-HLWindows) {
        $local = Get-HLEnvironmentValue -Name 'LOCALAPPDATA'
        @(
            (Get-HLEnvironmentValue -Name 'APPDATA')
            $(if ($local) { Join-Path -Path $local -ChildPath 'Programs' })
            (Get-HLEnvironmentValue -Name 'ProgramFiles(x86)')
            (Get-HLEnvironmentValue -Name 'ProgramFiles')
        )
    }
    else {
        # Where programs land on Linux and macOS without the system's own installer.
        @((Join-HLHomePath -ChildPath '.local/bin'), (Join-HLHomePath -ChildPath 'Applications'), '/usr/local/bin', '/opt')
    }
    @(
        $downloads
        $extra
        $places
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }
}

function Get-HLExactNameMark {
    <#
    .SYNOPSIS
        A short fingerprint of text exactly as written, so two names that differ only by upper
        and lower case get different marks.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Text
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
    (-join @($bytes[0..7] | ForEach-Object { $_.ToString('x2') }))
}

function Get-HLProgramFile {
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root
    )

    # Filtered here, not with -Include: Windows PowerShell 5.1 ignores -Include together with -LiteralPath.
    if (-not (Test-HLWindows)) {
        Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { Test-HLProgramFile -File $_ }
        return
    }
    Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -ieq '.exe' -or $_.Extension -ieq '.msi' }
}

function Get-HLSystemScanProgramFinding {
    <#
    .SYNOPSIS
        Signature check of every program in the scan folders. Only unsigned or badly signed
        ones are looked up on VirusTotal (hash only), a limited number per run; results are
        remembered so the next run carries on where this one stopped.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$State,
        [switch]$SkipOnline,
        [int]$MaxVirusTotalLookups = (Get-HLSetting -Name VirusTotalPerScan),
        # scan-system's own ceiling per calendar day, well under VirusTotal's free 500 a day,
        # so check-installer and the other commands always have lookups left.
        [int]$DailyVirusTotalLimit = (Get-HLSetting -Name VirusTotalPerDay),
        # An answer is asked for again after this many days (a changed file is always asked at once).
        [int]$UnknownRecheckDays = 7,
        [int]$CleanRecheckDays = 90,
        [datetime]$Now = (Get-Date)
    )

    $source = 'Programs on disk'
    # "signed" on Windows and macOS; "installed by the package manager" on Linux.
    $words = Get-HLVouchWording
    $onWindows = Test-HLWindows
    if (-not $State.Contains('signatures') -or $State['signatures'] -isnot [System.Collections.IDictionary]) { $State['signatures'] = @{} }
    if (-not $State.Contains('virustotal') -or $State['virustotal'] -isnot [System.Collections.IDictionary]) { $State['virustotal'] = @{} }
    $cache = $State['signatures']
    $vt = $State['virustotal']
    $today = $Now.ToString('yyyy-MM-dd')
    if (-not $State.Contains('virustotalDay') -or $State['virustotalDay'] -isnot [System.Collections.IDictionary] -or [string]$State['virustotalDay']['day'] -ne $today) {
        $State['virustotalDay'] = @{ day = $today; count = 0 }
    }
    $daily = $State['virustotalDay']

    $total = 0
    $signedCount = 0
    $checkedNow = 0
    $problem = New-Object System.Collections.Generic.List[object]
    $empty = New-Object System.Collections.Generic.List[string]
    $seenPaths = @{}
    $roots = @(Get-HLProgramScanRoot)
    foreach ($root in $roots) {
        Write-Information "      looking through $root ..." -InformationAction Continue
        foreach ($file in @(Get-HLProgramFile -Root $root)) {
            # Windows file names ignore upper and lower case; on Linux and macOS two names may differ only by case.
            # There the key ends in a fingerprint of the exact name, because the tables that remember answers ignore case.
            $key = if ($onWindows) { $file.FullName.ToLowerInvariant() } else { "$($file.FullName)|$(Get-HLExactNameMark -Text $file.FullName)" }
            if ($seenPaths.ContainsKey($key)) { continue }
            $seenPaths[$key] = $true
            $total++
            if ($file.Length -eq 0) {
                # An empty file cannot run: no signature check, and never a VirusTotal lookup.
                $empty.Add($file.FullName)
                $cache.Remove($key)
                continue
            }
            $stamp = '{0}|{1}' -f $file.Length, $file.LastWriteTimeUtc.Ticks
            $entry = $null
            if ($cache.Contains($key)) {
                $entry = $cache[$key]
                if ($entry -isnot [System.Collections.IDictionary] -or [string]$entry['stamp'] -ne $stamp) { $entry = $null }
            }
            if ($null -eq $entry) {
                $status = 'UnknownError'
                $signer = ''
                try {
                    $info = Get-HLFileVouch -Path $file.FullName
                    $status = [string]$info.Status
                    $signer = [string]$info.Name
                }
                catch { Write-Verbose "Signature of $($file.FullName) could not be read: $($_.Exception.Message)" }
                $entry = @{ stamp = $stamp; status = $status; signer = $signer }
                $cache[$key] = $entry
                $checkedNow++
                if ($checkedNow % 500 -eq 0) { Save-HLSystemScanState -State $State }
            }
            if ([string]$entry['status'] -eq 'Valid') { $signedCount++ }
            else { $problem.Add([pscustomobject]@{ Path = $file.FullName; Status = [string]$entry['status']; Entry = $entry; Hash = '' }) }
        }
    }
    # Forget files that are gone.
    foreach ($old in @($cache.Keys)) { if (-not $seenPaths.ContainsKey($old)) { $cache.Remove($old) } }
    Save-HLSystemScanState -State $State

    if ($empty.Count -gt 0) {
        New-HLFinding -Severity Info -Source $source -Id 'empty-file' -Title "$($empty.Count) empty file(s), cannot run" `
            -Detail "0 bytes each, so there is nothing to run, sign or look up; $(if ($words.Some -eq 'unsigned programs') { 'the signature check' } else { 'the package manager question' }) and the VirusTotal lookup were skipped: $((@($empty | Select-Object -First 15) -join '; '))$(if ($empty.Count -gt 15) { "; and $($empty.Count - 15) more" }). Some programs leave such placeholders."
    }

    $tampered = @($problem | Where-Object { $_.Status -eq 'HashMismatch' })
    foreach ($item in @($tampered | Select-Object -First 20)) {
        New-HLFinding -Severity Red -Source $source -Title "A signed program was changed after it was signed: $(Split-Path -Leaf $item.Path)" `
            -Detail "$($item.Path). Its signature no longer matches the file, which means the file was altered or damaged." `
            -Advice "Do not run it. Reinstall the program from its official source, and run a full $(Get-HLAntivirusLabel) scan."
    }
    $otherBad = @($problem | Where-Object { $_.Status -ne 'NotSigned' -and $_.Status -ne 'HashMismatch' })
    if ($otherBad.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Title ($words.NotAccept -f $otherBad.Count) `
            -Detail ((@($otherBad | Select-Object -First 15 | ForEach-Object { "$($_.Path) ($($_.Status))" }) -join '; ') + $(if ($otherBad.Count -gt 15) { '; ...' })) `
            -Advice $words.NotAcceptAdvice
    }

    # VirusTotal: unsigned and badly signed files only, hash only.
    # Order: files never looked up (new, or changed so their hash is new) first; then answers
    # that are due for a re-check, oldest first. All within the per-run and per-day limits.
    $unreadable = New-Object System.Collections.Generic.List[string]
    $fresh = New-Object System.Collections.Generic.List[object]
    $due = New-Object System.Collections.Generic.List[object]
    foreach ($item in $problem) {
        # The hash is remembered with the signature, so an unchanged file is not read again.
        $hash = [string]$item.Entry['sha256']
        if ($hash -notmatch '^[0-9a-f]{64}$') {
            try { $hash = (Get-FileHash -LiteralPath $item.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
            catch { $unreadable.Add($item.Path); continue }
            $item.Entry['sha256'] = $hash
        }
        $item.Hash = $hash
        if (-not $vt.Contains($hash) -or $vt[$hash] -isnot [System.Collections.IDictionary]) { $fresh.Add($item); continue }
        $age = ($Now - [datetime][string]$vt[$hash]['when']).TotalDays
        $id = [string]$vt[$hash]['id']
        if (($id -eq 'virustotal-unknown' -and $age -ge $UnknownRecheckDays) -or ($id -eq 'virustotal-clean' -and $age -ge $CleanRecheckDays)) { $due.Add($item) }
    }
    $queue = @($fresh.ToArray()) + @($due.ToArray() | Sort-Object { [string]$vt[$_.Hash]['when'] })

    $lookedUp = 0
    $rechecked = 0
    $stopped = ''
    # Why the lookups stopped: 'failed' (VirusTotal did not answer: a gap) or 'no-key' (the user's choice: amber).
    $stoppedKind = ''
    $limitWhy = ''
    $limitName = ''
    $asked = @{}
    $waiting = New-Object System.Collections.Generic.List[string]
    $dueWaiting = New-Object System.Collections.Generic.List[string]
    foreach ($item in $queue) {
        $hash = $item.Hash
        if ($asked.ContainsKey($hash)) { continue }
        $isRecheck = $vt.Contains($hash)
        $skipText = if ($isRecheck) { "$($item.Path) (last checked $(([string]$vt[$hash]['when']).Substring(0, 10)))" } else { $item.Path }
        if (-not $limitWhy) {
            if ($SkipOnline) { $limitWhy = 'online lookups were switched off (-SkipOnline)' }
            elseif ($lookedUp -ge $MaxVirusTotalLookups) { $limitWhy = "this run's limit of $MaxVirusTotalLookups lookups was reached"; $limitName = 'VirusTotalPerScan' }
            elseif ([int]$daily['count'] -ge $DailyVirusTotalLimit) { $limitWhy = "scan-system's limit of $DailyVirusTotalLimit lookups a day was reached (VirusTotal's free allowance is 500 a day, shared with check-installer); it carries on tomorrow"; $limitName = 'VirusTotalPerDay' }
        }
        if ($limitWhy -or $stopped) { if ($isRecheck) { $dueWaiting.Add($skipText) } else { $waiting.Add($skipText) }; continue }
        $answer = @(Get-HLVirusTotalFinding -Sha256 $hash -Now $Now) | Select-Object -First 1
        $answerId = Get-HLPropertyText $answer 'Id'
        $answerFailed = ($null -eq $answer -or [string]$answer.Severity -eq 'Gap')
        # Only the real "no key" answer stops the lookups: it is tagged with the Online lookups add-on.
        # "The answer had no scan results" has the same id but belongs to one file, so the other
        # programs are still asked. (The wording of the title is not tested, so it can change.)
        $noKey = ($answerId -eq 'virustotal-not-checked' -and (Get-HLPropertyText $answer 'Addon') -eq 'online-lookups')
        if ($answerFailed -or $noKey) {
            # No key or no connection: stop asking.
            $stopped = if ($null -ne $answer) { "$($answer.Title). $($answer.Detail)" } else { 'VirusTotal gave no answer.' }
            $stoppedKind = if ($answerFailed) { 'failed' } else { 'no-key' }
            if ($isRecheck) { $dueWaiting.Add($skipText) } else { $waiting.Add($skipText) }
            continue
        }
        $asked[$hash] = $true
        $lookedUp++
        if ($isRecheck) { $rechecked++ }
        $daily['count'] = [int]$daily['count'] + 1
        $vt[$hash] = @{ when = $Now.ToString('s'); id = $answerId; severity = [string]$answer.Severity; title = [string]$answer.Title; detail = [string]$answer.Detail }
        Save-HLSystemScanState -State $State
        Write-Information "      VirusTotal lookup $lookedUp of at most ${MaxVirusTotalLookups}: $(Split-Path -Leaf $item.Path)$(if ($isRecheck) { ' (re-check)' })" -InformationAction Continue
    }
    foreach ($path in $unreadable) { $waiting.Add($path) }

    # Report every answer with the date it was last checked.
    $unknown = New-Object System.Collections.Generic.List[string]
    $unknownItems = New-Object System.Collections.Generic.List[object]
    $clean = 0
    $cleanOldest = ''
    $cleanNewest = ''
    foreach ($item in $problem) {
        if (-not $item.Hash -or -not $vt.Contains($item.Hash)) { continue }
        $known = $vt[$item.Hash]
        $checked = ([string]$known['when']).Substring(0, 10)
        switch ([string]$known['id']) {
            'virustotal-clean' {
                $clean++
                if (-not $cleanOldest -or $checked -lt $cleanOldest) { $cleanOldest = $checked }
                if (-not $cleanNewest -or $checked -gt $cleanNewest) { $cleanNewest = $checked }
            }
            'virustotal-unknown' { $unknown.Add("$($item.Path) (last checked $checked)"); $unknownItems.Add($item) }
            default {
                $answerFinding = New-HLFinding -Severity ([string]$known['severity']) -Source $source -Title "$(Split-Path -Leaf $item.Path): $([string]$known['title'])" `
                    -Detail "$($item.Path). $([string]$known['detail']) ($($words.Status -f $item.Status)) Last checked on VirusTotal: $checked." `
                    -Advice "Details: https://www.virustotal.com/gui/file/$($item.Hash) - never upload the file itself." |
                    Add-HLItemFact -Fact @(Get-HLFileFact -Path $item.Path -Signer ([string]$item.Entry['signer']))
                # Red VirusTotal detections (3 or more engines) are known malware, also when read back from the cache.
                if ([string]$known['id'] -eq 'virustotal-detections' -and [string]$known['severity'] -eq 'Red') { $answerFinding | Set-HLKnownMalware }
                else { $answerFinding }
            }
        }
    }
    if ($unknown.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Title "$($words.Count -f $unknown.Count) that VirusTotal has never seen" `
            -Detail ((@($unknown | Select-Object -First 25) -join '; ') + $(if ($unknown.Count -gt 25) { '; ...' }) + ". These are asked again after $UnknownRecheckDays days.") `
            -Advice 'Unknown is not the same as bad: small tools and programs built on this PC are often unknown. Make sure you know where each came from. Do not upload them.' |
            Add-HLItemFact -Fact @(Get-HLFileFactList -Item @($unknownItems | ForEach-Object { [pscustomobject]@{ Path = $_.Path; Signer = [string]$_.Entry['signer'] } }))
    }
    if ($stopped) {
        $stoppedFinding = New-HLFinding -Severity $(if ($stoppedKind -eq 'failed') { 'Gap' } else { 'Amber' }) -Source $source -Title "VirusTotal lookups stopped, so some $($words.Some) were NOT checked" -Detail $stopped
        # No key stored is "Online lookups is not set up"; a lookup that failed is never tagged.
        if ($stoppedKind -eq 'no-key') { $stoppedFinding | Set-HLAddonNeed -Addon 'online-lookups' } else { $stoppedFinding }
    }
    Save-HLSystemScanState -State $State
    $why = if ($limitWhy) { $limitWhy } elseif ($stopped) { 'the lookups stopped (see above)' } else { 'the files could not be read' }
    # Name the setting only when the limit that stopped the lookups came from it (not from a command parameter).
    $limitNote = ''
    if ($limitName -eq 'VirusTotalPerScan' -and $MaxVirusTotalLookups -eq [int](Get-HLSetting -Name VirusTotalPerScan)) { $limitNote = Get-HLSettingLimitNote -Name VirusTotalPerScan }
    elseif ($limitName -eq 'VirusTotalPerDay' -and $DailyVirusTotalLimit -eq [int](Get-HLSetting -Name VirusTotalPerDay)) { $limitNote = Get-HLSettingLimitNote -Name VirusTotalPerDay }
    if ($waiting.Count -gt 0) {
        # No key is the user's choice and already has its own amber line above; every other reason is a check that did not finish.
        $waitingSeverity = if ($stoppedKind -eq 'no-key' -and -not $limitWhy) { 'Amber' } else { 'Gap' }
        $waitingFinding = New-HLFinding -Severity $waitingSeverity -Source $source -Title "$($words.Count -f $waiting.Count) were skipped and are still waiting for a VirusTotal lookup" `
            -Detail "Reason: $why. Skipped: $((@($waiting | Select-Object -First 15) -join '; '))$(if ($waiting.Count -gt 15) { "; and $($waiting.Count - 15) more" })." `
            -Advice ('Run  scan-system -Full  again to carry on where this run stopped. -MaxVirusTotalLookups <n> allows more per run.' + $limitNote)
        # With no key stored (and no limit reached) this is only the other half of "Online lookups is not set up".
        if ($waitingSeverity -eq 'Amber') { $waitingFinding | Set-HLAddonNeed -Addon 'online-lookups' } else { $waitingFinding }
    }
    if ($dueWaiting.Count -gt 0) {
        New-HLFinding -Severity Info -Source $source -Title "$($dueWaiting.Count) VirusTotal re-check(s) are due and waiting" `
            -Detail "Reason: $why. Their earlier answers still stand and are shown with their dates. Oldest first: $((@($dueWaiting | Select-Object -First 15) -join '; '))$(if ($dueWaiting.Count -gt 15) { "; and $($dueWaiting.Count - 15) more" })." `
            -Advice 'Run  scan-system -Full  again; never-checked files go first, then re-checks, oldest first.'
    }
    $cleanDates = if ($clean -eq 0) { '' } elseif ($cleanOldest -eq $cleanNewest) { " (last checked $cleanNewest)" } else { " (last checked between $cleanOldest and $cleanNewest)" }
    New-HLFinding -Severity $(if ($problem.Count -eq 0) { 'Green' } else { 'Info' }) -Source $source `
        -Title "$total program(s) looked at in $($roots.Count) folder(s): $($words.Summary -f $signedCount, $problem.Count)$(if ($empty.Count -gt 0) { ", $($empty.Count) empty" })" `
        -Detail "Folders: $($roots -join '; '). $($words.Those) VirusTotal knows $clean as clean$cleanDates; clean answers are asked again after $CleanRecheckDays days, unknown ones after $UnknownRecheckDays. VirusTotal lookups this run: $lookedUp, of which re-checks: $rechecked (today, by scan-system: $([int]$daily['count']) of at most $DailyVirusTotalLimit). $(if ($words.Some -eq 'unsigned programs') { 'Signatures checked' } else { 'Programs looked up in the package manager' }) this run: $checkedNow (the rest were unchanged since the last scan)."
}

# ---- Part 6: packages ---------------------------------------------------------------------

function Get-HLGlobalPipFinding {
    <#
    .SYNOPSIS
        pip-audit on the Python packages installed outside any virtual environment.
        Reads the package list with "pip list"; installs nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Global Python packages'
    if ($null -eq (Get-Command -Name python -CommandType Application -ErrorAction SilentlyContinue)) {
        return New-HLFinding -Severity Info -Source $source -Title 'Python is not on PATH, so there are no global Python packages to check'
    }
    $list = Invoke-HLNative -FilePath python -ArgumentList @('-m', 'pip', 'list', '--format=freeze', '--disable-pip-version-check') -TimeoutSeconds 120
    $pinned = @($list.StdOut -split "`r?`n" | Where-Object { $_ -match '^[A-Za-z0-9._-]+==[A-Za-z0-9.!+_-]+$' })
    if ($list.ExitCode -ne 0) {
        return New-HLFinding -Severity Gap -Source $source -Title 'The global Python packages could NOT be listed' -Detail (ConvertTo-HLShortText $list.StdErr 300)
    }
    if ($pinned.Count -eq 0) {
        return New-HLFinding -Severity Green -Source $source -Title 'No global Python packages besides pip itself'
    }
    $folder = Join-Path ([System.IO.Path]::GetTempPath()) ('haltlaunch-pip-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $folder -Force
    try {
        $file = Join-Path $folder 'requirements-global.txt'
        [System.IO.File]::WriteAllLines($file, [string[]]$pinned)
        foreach ($finding in @(Get-HLPipAuditFinding -Root $folder -Files @(Get-Item -LiteralPath $file) -AllPinned)) {
            if ($null -eq $finding) { continue }
            $finding.Title = ($finding.Title -replace '^requirements-global\.txt', "$($pinned.Count) global Python package(s)")
            $finding.Source = $source
            $finding
        }
    }
    finally { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}

function Get-HLSystemScanPackageFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($check in @(
            @{ Name = 'Global npm packages'; Run = { Get-HLGlobalNpmFinding } }
            @{ Name = 'Global Python packages'; Run = { Get-HLGlobalPipFinding } }
            @{ Name = 'Package managers'; Run = { Get-HLPackageManagerFinding } }
            @{ Name = 'AppData Programs'; Run = { Get-HLProgramsFolderFinding } }
        )) {
        try { & $check.Run }
        catch { New-HLFinding -Severity Gap -Source $check.Name -Title "$($check.Name): could NOT be checked" -Detail $_.Exception.Message }
    }
}

# ---- Part 8: Docker images ----------------------------------------------------------------

function Get-HLSystemScanDockerFinding {
    <#
    .SYNOPSIS
        Lists the container images on this PC with their age and who published them.
        Never starts Docker: if it is not running, that is reported as not checked.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$SkipOnline,
        [datetime]$Now = (Get-Date)
    )

    $source = 'Docker images'
    $state = Get-HLDockerState
    if (-not $state.Installed) {
        return New-HLFinding -Severity Info -Source $source -Title 'Docker is not installed, so there are no images to check'
    }
    if (-not $state.Running) {
        return New-HLFinding -Severity Gap -Source $source -Title 'Docker images were NOT checked: Docker Desktop is not running' `
            -Detail 'scan-system never starts Docker by itself.' -Advice 'To include them, start Docker Desktop and run  scan-system -Full  again.'
    }
    $list = Invoke-HLNative -FilePath docker -ArgumentList @('image', 'ls', '--digests', '--format', '{{json .}}') -TimeoutSeconds 60
    if ($list.ExitCode -ne 0) {
        return New-HLFinding -Severity Gap -Source $source -Title 'Docker images could NOT be listed' -Detail (ConvertTo-HLShortText $list.StdErr 300)
    }
    $badRows = 0
    $rows = @($list.StdOut -split "`r?`n" | Where-Object { $_.Trim().StartsWith('{') } | ForEach-Object {
            try { $_ | ConvertFrom-HLJson } catch { $badRows++; $null } } | Where-Object { $null -ne $_ })
    if ($badRows -gt 0) {
        New-HLFinding -Severity Gap -Source $source -Title "$badRows line(s) of the Docker image list could not be read, so those images were NOT checked" `
            -Detail 'The rest of the list was checked.'
    }
    if ($rows.Count -eq 0 -and $badRows -eq 0) {
        return New-HLFinding -Severity Green -Source $source -Title 'No Docker images on this PC'
    }
    $accepted = @(Get-HLAcceptedFinding)
    foreach ($row in $rows) {
        $repository = Get-HLPropertyText $row 'Repository'
        $tag = Get-HLPropertyText $row 'Tag'
        $digest = Get-HLPropertyText $row 'Digest'
        $created = Get-HLPropertyText $row 'CreatedAt'
        $built = 'unknown date'
        $ageNote = ''
        if ($created.Length -ge 19) {
            $when = [datetime]::MinValue
            if ([datetime]::TryParse($created.Substring(0, 19), [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$when)) {
                $built = $when.ToString('yyyy-MM-dd')
                if (($Now - $when).TotalDays -gt 180) { $ageNote = ' It is over 6 months old, so it may be missing security fixes.' }
            }
        }
        $name = if ($tag -and $tag -ne '<none>') { "${repository}:$tag" } else { $repository }
        $detail = "Built $built, size $(Get-HLPropertyText $row 'Size'), digest $digest.$ageNote"
        if (-not $repository -or $repository -eq '<none>') {
            New-HLFinding -Severity Info -Source $source -Title "Docker image without a name ($((Get-HLPropertyText $row 'ID')))" -Detail "$detail Usually a leftover from a build."
            continue
        }
        $reference = ConvertTo-HLImageReference -Image $repository
        if ($SkipOnline -and $reference.IsDockerHub -and $reference.Namespace -ne 'library') {
            New-HLFinding -Severity Gap -Source $source -Title "Docker image ${name}: publisher NOT checked (-SkipOnline)" -Detail $detail
            continue
        }
        $publisher = Get-HLImagePublisher -Reference $reference
        if (@('Official', 'Verified') -contains $publisher.Kind) {
            New-HLFinding -Severity Info -Source $source -Title "Docker image ${name}: $($publisher.Text)" -Detail $detail
            continue
        }
        $id = ConvertTo-HLFindingId -Prefix 'isolation-image' -Name $reference.FullName
        $ok = @($accepted | Where-Object { $_.Id -eq $id -and $_.Fingerprint -and $_.Fingerprint -eq $digest }) | Select-Object -First 1
        if ($ok) {
            New-HLFinding -Severity Info -Source $source -Title "Docker image ${name}: not Official or Verified, accepted by you on $($ok.Accepted)" -Detail $detail
        }
        elseif ($publisher.Kind -eq 'Unknown') {
            New-HLFinding -Severity Gap -Source $source -Title "Docker image ${name}: publisher NOT checked (Docker Hub could not be asked)" `
                -Detail "$detail Why: $($publisher.Text)." -Advice 'Run scan-system -Full again when you are online.'
        }
        else {
            New-HLFinding -Severity Amber -Source $source -Title "Docker image ${name}: not a Docker Official Image or from a Verified Publisher" `
                -Detail "$detail Why: $($publisher.Text)." -Advice "If you do not use it, remove it:  docker rmi $name"
        }
    }
}

# ---- State: what the last scan saw ---------------------------------------------------------

function Get-HLSystemScanStatePath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Join-Path -Path (Get-HLDataRoot) -ChildPath 'scan-system') -ChildPath 'state.json'
}

function ConvertTo-HLHashtable {
    <#
    .SYNOPSIS
        Turns nested dictionaries (as read from JSON) into plain hashtables.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $Value
    )

    if ($Value -is [System.Collections.IDictionary]) {
        $table = @{}
        foreach ($key in @($Value.Keys)) { $table[[string]$key] = ConvertTo-HLHashtable -Value $Value[$key] }
        return $table
    }
    return $Value
}

function Read-HLSystemScanState {
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param()

    $path = Get-HLSystemScanStatePath
    $state = $null
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try { $state = ConvertTo-HLHashtable -Value (ConvertFrom-HLJsonText -Text ([System.IO.File]::ReadAllText($path))) }
        catch { Write-Warning "The scan-system state file could not be read and is started afresh: $($_.Exception.Message)" }
    }
    if ($state -isnot [System.Collections.IDictionary]) { $state = @{} }
    foreach ($name in 'findings', 'signatures', 'virustotal') {
        if (-not $state.Contains($name) -or $state[$name] -isnot [System.Collections.IDictionary]) { $state[$name] = @{} }
    }
    if (-not $state.Contains('lastRun')) { $state['lastRun'] = '' }
    return $state
}

function Save-HLSystemScanState {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Writes its own state file in the HaltLaunch data folder.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$State
    )

    $path = Get-HLSystemScanStatePath
    $folder = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $temp = "$path.tmp"
    [System.IO.File]::WriteAllText($temp, (ConvertTo-HLJsonText -Value $State), (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temp -Destination $path -Force
}

function Get-HLSystemScanKey {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Part,
        [Parameter(Mandatory = $true)] [pscustomobject]$Finding
    )

    '{0}|{1}|{2}' -f $Part, [string]$Finding.Source, [string]$Finding.Title
}

function Select-HLSystemScanChange {
    <#
    .SYNOPSIS
        Compares this scan's findings with what the last scan saw. Returns the findings to
        show (new, changed, and anything red or not checked) and updates the state. On the first scan
        everything is shown.
    .OUTPUTS
        Object with Shown (findings), NewCount, UnchangedHidden, FirstRun.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$State,
        # Each entry: @{ Part = 'models'; Finding = <finding> }
        [AllowEmptyCollection()] [object[]]$Entries = @(),
        [Parameter(Mandatory = $true)] [string[]]$PartsRun,
        [switch]$ShowAll,
        [datetime]$Now = (Get-Date)
    )

    $previous = $State['findings']
    $firstRun = (-not $State['lastRun'])
    $lastRun = [string]$State['lastRun']
    $shown = New-Object System.Collections.Generic.List[object]
    # Red, Overridden and Gap are never hidden: they are listed again as STILL THERE / STILL NOT CHECKED.
    $hidden = @{ Amber = 0; Info = 0; Green = 0; Accepted = 0 }
    $newCount = 0
    $current = @{}
    foreach ($entry in $Entries) {
        $finding = $entry.Finding
        if ($null -eq $finding) { continue }
        $key = Get-HLSystemScanKey -Part $entry.Part -Finding $finding
        $severity = [string]$finding.Severity
        $current[$key] = $severity
        $partKnown = $false
        foreach ($k in $previous.Keys) { if ($k.StartsWith("$($entry.Part)|")) { $partKnown = $true; break } }
        $status = 'same'
        if (-not $previous.Contains($key)) { $status = 'new' }
        elseif ([string]$previous[$key] -ne $severity) { $status = 'changed' }
        $isNew = ($status -ne 'same')
        if ($isNew) { $newCount++ }
        $finding | Add-Member -NotePropertyName IsNew -NotePropertyValue $isNew -Force

        if ($firstRun -or -not $partKnown) { $shown.Add($finding); continue }
        # A finding that belongs to an add-on that is not set up (or was already left out) is always
        # listed, never counted inside "unchanged": the coverage rule has to see it to leave it out,
        # and the summary line alone must not turn a basic check into CAUTION.
        $addonTag = Get-HLPropertyText $finding 'Addon'
        $dependsOnMissingAddon = ((Get-HLPropertyText $finding 'LeftOut') -eq 'True') -or ($addonTag -and -not (Test-HLAddonInForce -Id $addonTag))
        $copy = $null
        if ($status -eq 'new') { $copy = Copy-HLFinding -Finding $finding -Title "NEW: $($finding.Title)" }
        elseif ($status -eq 'changed') { $copy = Copy-HLFinding -Finding $finding -Title "CHANGED (was $([string]$previous[$key])): $($finding.Title)" }
        elseif ($severity -eq 'Red' -or $severity -eq 'Overridden') { $copy = Copy-HLFinding -Finding $finding -Title "STILL THERE: $($finding.Title)" }
        elseif ($severity -eq 'Gap') { $copy = Copy-HLFinding -Finding $finding -Title "STILL NOT CHECKED: $($finding.Title)" }
        elseif ($ShowAll -or $dependsOnMissingAddon) { $shown.Add($finding) }
        elseif ($hidden.ContainsKey($severity)) { $hidden[$severity]++ }
        else { $hidden['Info']++ }
        if ($null -ne $copy) {
            $copy | Add-Member -NotePropertyName IsNew -NotePropertyValue $isNew -Force
            $shown.Add($copy)
        }
    }

    $hiddenTotal = $hidden['Amber'] + $hidden['Info'] + $hidden['Green'] + $hidden['Accepted']
    if ($hiddenTotal -gt 0) {
        $summarySeverity = if ($hidden['Amber'] -gt 0) { 'Amber' } else { 'Info' }
        $summary = New-HLFinding -Severity $summarySeverity -Source 'scan-system' `
            -Title "Unchanged since the last scan ($lastRun): $($hidden['Amber']) amber, $($hidden['Info'] + $hidden['Accepted']) for information, $($hidden['Green']) fine - not listed again" `
            -Detail 'Only what is new or changed is listed (red and not-checked findings are always listed again). Amber findings you have not dealt with still count towards the verdict.' `
            -Advice 'To list everything again:  scan-system -ShowAll  (add -Full for the full scan).'
        $summary | Add-Member -NotePropertyName IsNew -NotePropertyValue $false -Force
        $shown.Add($summary)
    }

    # Keep what parts that did not run this time saw earlier; replace the rest.
    $merged = @{}
    foreach ($k in $previous.Keys) {
        $part = @($k -split '\|')[0]
        if ($PartsRun -notcontains $part) { $merged[$k] = [string]$previous[$k] }
    }
    foreach ($k in $current.Keys) { $merged[$k] = $current[$k] }
    $State['findings'] = $merged
    $State['lastRun'] = $Now.ToString('yyyy-MM-dd HH:mm')

    [pscustomobject]@{ Shown = $shown.ToArray(); NewCount = $newCount; UnchangedHidden = $hiddenTotal; FirstRun = $firstRun }
}
