Set-StrictMode -Version Latest

# Stage 11: the watcher (Downloads folder and Ollama models) and the weekly review.
# Everything here runs as the signed-in user, never elevated. It only reads what it checks.

$script:HLUnattended = $false

function Test-HLUnattended {
    <#
    .SYNOPSIS
        $true while HaltLaunch runs with nobody there to answer (watcher, weekly task).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $flag = Get-Variable -Name HLUnattended -Scope Script -ErrorAction SilentlyContinue
    return ($null -ne $flag -and [bool]$flag.Value)
}

function Invoke-HLUnattended {
    <#
    .SYNOPSIS
        Runs a script block with every yes/no question answered No, without asking.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [scriptblock]$Script,
        [object[]]$ArgumentList = @()
    )

    $before = $script:HLUnattended
    $script:HLUnattended = $true
    try { & $Script @ArgumentList }
    finally { $script:HLUnattended = $before }
}

function Get-HLAutomationFolder {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'automation'
}

function Write-HLAutomationLog {
    <#
    .SYNOPSIS
        Adds one line to %LOCALAPPDATA%\HaltLaunch\automation\automation.log. Never throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Message,
        [datetime]$Now = (Get-Date)
    )

    try {
        $folder = Get-HLAutomationFolder
        if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $path = Join-Path $folder 'automation.log'
        $existing = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
        if ($null -ne $existing -and $existing.Length -gt 2MB) {
            Move-Item -LiteralPath $path -Destination "$path.old" -Force
        }
        Add-Content -LiteralPath $path -Value ('{0}  {1}' -f $Now.ToString('yyyy-MM-dd HH:mm:ss'), ($Message -replace '\s+', ' ')) -Encoding UTF8
    }
    catch {
        Write-Verbose "Could not write the automation log: $($_.Exception.Message)"
    }
}

function Get-HLAlertEmailFrom {
    <#
    .SYNOPSIS
        The lowest severity that sends an alert email for one kind of result ('Red' or
        'Amber'), from the AlertEmailLevel setting. AsBuilt: downloads Red, new models Amber,
        the weekly review Red. Caution: Amber for all. Stop: Red for all.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Download', 'Model', 'WeeklyReview')]
        [string]$Kind
    )

    switch ([string](Get-HLSetting -Name AlertEmailLevel)) {
        'Caution' { return 'Amber' }
        'Stop' { return 'Red' }
    }
    if ($Kind -eq 'Model') { return 'Amber' }
    'Red'
}

function Show-HLDesktopNotice {
    <#
    .SYNOPSIS
        Shows a Windows notification near the clock, unless the DesktopNotices setting is
        off. Never throws; a notice that cannot be shown is only logged.
    .PARAMETER Always
        Show the notice whatever the DesktopNotices setting says. Used only for the two
        "HaltLaunch could not tell you" notices: a check that failed, and an alert email that
        could not be sent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Title,
        [Parameter(Mandatory = $true)] [string]$Text,
        [switch]$Always
    )

    if (-not $Always -and -not [bool](Get-HLSetting -Name DesktopNotices)) {
        Write-HLAutomationLog -Message "notice not shown (DesktopNotices is off): $(ConvertTo-HLSafeText -Text $Title -MaxLength 120 -SingleLine)"
        return
    }

    if (-not (Test-HLWindows)) {
        # Linux: the desktop's own notice program, when it is there. macOS: the system's script
        # runner, with the words handed over as arguments so nothing in them is read as script.
        try {
            $short = ConvertTo-HLShortText -Text $Title -Length 60
            $body = ConvertTo-HLShortText -Text $Text -Length 240
            if (Test-HLMacOS) {
                $null = Invoke-HLNative -FilePath 'osascript' -TimeoutSeconds 20 -ArgumentList @('-e', 'on run argv', '-e', 'display notification (item 2 of argv) with title (item 1 of argv)', '-e', 'end run', '--', $short, $body)
            }
            else {
                $null = Invoke-HLNative -FilePath 'notify-send' -TimeoutSeconds 20 -ArgumentList @('--app-name=HaltLaunch', '--urgency=critical', '--', $short, $body)
            }
        }
        catch {
            Write-HLAutomationLog -Message "Desktop notice could not be shown: $($_.Exception.Message)"
        }
        return
    }

    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $icon = New-Object System.Windows.Forms.NotifyIcon
        try {
            $icon.Icon = [System.Drawing.SystemIcons]::Warning
            $icon.Visible = $true
            $icon.ShowBalloonTip(15000, (ConvertTo-HLShortText -Text $Title -Length 60), (ConvertTo-HLShortText -Text $Text -Length 240), [System.Windows.Forms.ToolTipIcon]::Warning)
            Start-Sleep -Seconds 6
        }
        finally { $icon.Dispose() }
    }
    catch {
        Write-HLAutomationLog -Message "Desktop notice could not be shown: $($_.Exception.Message)"
    }
}

function Read-HLStateFile {
    <#
    .SYNOPSIS
        Reads a JSON state file as nested hashtables; an unreadable or missing file gives @{}.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $state = $null
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try { $state = ConvertTo-HLHashtable -Value (ConvertFrom-HLJsonText -Text ([System.IO.File]::ReadAllText($Path))) }
        catch { Write-HLAutomationLog -Message "State file $Path could not be read and is started afresh: $($_.Exception.Message)" }
    }
    if ($state -isnot [System.Collections.IDictionary]) { $state = @{} }
    return $state
}

function Save-HLStateFile {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Writes its own state file in the HaltLaunch data folder.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$State
    )

    $folder = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $temp = "$Path.tmp"
    [System.IO.File]::WriteAllText($temp, (ConvertTo-HLJsonText -Value $State), (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temp -Destination $Path -Force
}

function Get-HLWatcherMutexName {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    'Local\HaltLaunchWatcher'
}

function Get-HLWatchStatePath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLAutomationFolder) -ChildPath 'watch-state.json'
}

# ---- What arrived? -------------------------------------------------------------------------

function Get-HLDownloadKind {
    <#
    .SYNOPSIS
        What a new item in Downloads is: installer, archive, model, repo, partial (still
        downloading) or '' (not something HaltLaunch checks, such as a picture or a PDF).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [System.IO.FileSystemInfo]$Item
    )

    if ($Item -is [System.IO.DirectoryInfo]) {
        foreach ($mark in '.git', 'package.json', 'pyproject.toml', 'requirements.txt', 'setup.py') {
            if (Test-Path -LiteralPath (Join-Path $Item.FullName $mark)) { return 'repo' }
        }
        $model = Get-ChildItem -LiteralPath $Item.FullName -File -Force -ErrorAction SilentlyContinue |
            Where-Object { @('.gguf', '.safetensors', '.pt', '.pth', '.ckpt', '.pkl', '.pickle') -contains $_.Extension.ToLowerInvariant() } | Select-Object -First 1
        if ($null -ne $model) { return 'model' }
        return ''
    }

    $extension = $Item.Extension.ToLowerInvariant()
    if (@('.crdownload', '.part', '.partial', '.download', '.opdownload', '.tmp') -contains $extension -or $Item.Name -like 'Unconfirmed *') { return 'partial' }
    if (@('.exe', '.msi', '.msix', '.msixbundle', '.appx', '.appxbundle', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.jar') -contains $extension) { return 'installer' }
    if (@('.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.iso', '.img', '.cab') -contains $extension) { return 'archive' }
    if (@('.gguf', '.safetensors', '.pt', '.pth', '.ckpt', '.pkl', '.pickle', '.joblib', '.dill', '.onnx', '.h5') -contains $extension) { return 'model' }
    return ''
}

function Get-HLWatchStamp {
    <#
    .SYNOPSIS
        A cheap fingerprint that changes while an item is still being written.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [System.IO.FileSystemInfo]$Item
    )

    if ($Item -is [System.IO.DirectoryInfo]) {
        $children = @(Get-ChildItem -LiteralPath $Item.FullName -Force -ErrorAction SilentlyContinue)
        $newest = 0
        foreach ($child in $children) { if ($child.LastWriteTimeUtc.Ticks -gt $newest) { $newest = $child.LastWriteTimeUtc.Ticks } }
        return 'dir|{0}|{1}|{2}' -f $children.Count, $newest, $Item.LastWriteTimeUtc.Ticks
    }
    return '{0}|{1}' -f $Item.Length, $Item.LastWriteTimeUtc.Ticks
}

function Test-HLWatchItemReady {
    <#
    .SYNOPSIS
        Decides whether an item should be checked now. An item is checked once it is new (or
        changed) AND looked the same on two passes in a row, so half-written downloads wait.
        On the very first pass everything already there is only remembered, not checked.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Seen,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Pending,
        [Parameter(Mandatory = $true)] [string]$Key,
        [Parameter(Mandatory = $true)] [string]$Stamp,
        [switch]$FirstPass
    )

    if ($FirstPass) { $Seen[$Key] = $Stamp; return $false }
    if ($Seen.Contains($Key) -and [string]$Seen[$Key] -eq $Stamp) { return $false }
    if (-not $Pending.Contains($Key) -or [string]$Pending[$Key] -ne $Stamp) { $Pending[$Key] = $Stamp; return $false }
    $Pending.Remove($Key)
    $Seen[$Key] = $Stamp
    return $true
}

function Invoke-HLDownloadCheck {
    <#
    .SYNOPSIS
        Runs the right HaltLaunch command for one new download. Static checks only: nothing
        is run, extracted or installed, and the sandbox is never offered.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [ValidateSet('installer', 'archive', 'model', 'repo')] [string]$Kind
    )

    switch ($Kind) {
        'installer' { Test-HLInstaller -Path $Path -NoSandboxOffer -PassThru }
        'archive' { Invoke-HLArchiveCheck -Path $Path }
        'model' { Test-HLModel -Path $Path -PassThru }
        'repo' { Invoke-HLRepositoryScan -Path $Path -PassThru }
    }
}

# ---- Alerts --------------------------------------------------------------------------------

function Send-HLFindingAlert {
    <#
    .SYNOPSIS
        Tells the user about a result: a desktop notice when it is not Go, and an email when
        it reaches -EmailFrom (Red for downloads and the weekly review, Amber for new models).
        Returns what was done. Never throws.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$What,
        [Parameter(Mandatory = $true)] [pscustomobject]$Result,
        [ValidateSet('Red', 'Amber')] [string]$EmailFrom = 'Red',
        [switch]$NoEmail,
        [datetime]$Now = (Get-Date)
    )

    $outcome = [pscustomobject]@{ Notice = $false; Email = $false; Problem = '' }
    $safeWhat = ConvertTo-HLSafeText -Text $What -MaxLength 300 -SingleLine
    $verdict = [string]$Result.Verdict
    if ($verdict -eq 'Go') { return $outcome }

    $wanted = if ($EmailFrom -eq 'Amber') { @('Red', 'Overridden', 'Gap', 'Amber') } else { @('Red') }
    $listed = @($Result.Findings | Where-Object { $null -ne $_ -and $wanted -contains [string]$_.Severity })
    $needsEmail = ($verdict -eq 'Stop') -or ($EmailFrom -eq 'Amber')
    $word = switch ($verdict) { 'Stop' { 'STOP' } 'Incomplete' { 'INCOMPLETE' } default { 'CAUTION' } }
    # A basic check says so in the word the person reads (the stored verdict stays Stop / Incomplete / Caution).
    $noticeText = ''
    $coverageFinding = @($Result.Findings | Where-Object { $null -ne $_ -and (Get-HLPropertyText $_ 'Source') -eq 'Coverage' -and (Get-HLPropertyText $_ 'Id') -eq 'basic-check' }) | Select-Object -First 1
    if ($null -ne $coverageFinding) {
        $noticeText = ConvertTo-HLSafeText -Text ([string]$coverageFinding.Title) -MaxLength 2000 -SingleLine
        $word = "$word (basic check)"
    }

    if ($needsEmail -and -not $NoEmail) {
        $lines = New-Object System.Collections.Generic.List[string]
        $lines.Add("HaltLaunch on $(Get-HLComputerName), $($Now.ToString('yyyy-MM-dd HH:mm'))")
        if ($noticeText) { $lines.Add($noticeText) }
        $lines.Add('')
        $lines.Add("${word}: $safeWhat")
        $lines.Add([string]$Result.Summary)
        $sandboxLine = Get-HLSandboxLine
        if ($sandboxLine) { $lines.Add($sandboxLine) }
        $lines.Add('')
        foreach ($finding in @($listed | Select-Object -First 15)) {
            $lines.Add(('[{0}] {1}' -f (Get-HLSeverityLabel -Severity ([string]$finding.Severity)), (ConvertTo-HLShortText -Text ([string]$finding.Title) -Length 300)))
        }
        if ($listed.Count -gt 15) { $lines.Add("...and $($listed.Count - 15) more.") }
        $lines.Add('')
        $report = Get-HLPropertyText $Result 'TextPath'
        if ($report) { $lines.Add("Full report on the PC: $report") }
        $lines.Add('Nothing was run, changed or removed. Look at the report before you use the item.')
        $mail = Send-HLAlert -Subject "HaltLaunch ${word}: $(ConvertTo-HLShortText -Text $safeWhat -Length 80) ($(Get-HLComputerName))" -Body ($lines -join "`r`n")
        $outcome.Email = [bool]$mail.Sent
        if (-not $mail.Sent) { $outcome.Problem = "The alert email could NOT be sent: $($mail.Problem)" }
    }

    $text = "$($Result.Summary)"
    if ($outcome.Problem) { $text = "$text $($outcome.Problem)" }
    # A STOP is never silent: when the email could not be sent, the notice is shown whatever DesktopNotices says.
    Show-HLDesktopNotice -Title "HaltLaunch ${word}: $safeWhat" -Text $text -Always:([bool]$outcome.Problem)
    $outcome.Notice = $true
    Write-HLAutomationLog -Now $Now -Message "ALERT $word for $safeWhat. Email sent: $($outcome.Email). $($outcome.Problem)"
    return $outcome
}

# ---- One pass of the watcher ---------------------------------------------------------------

function Invoke-HLWatchPass {
    <#
    .SYNOPSIS
        Looks once at the Downloads folder (top level) and at the Ollama model manifests, and
        checks whatever is new or changed and has stopped changing. Updates $State.
    .OUTPUTS
        One object per item checked: Path, Kind, Verdict, Email, Problem.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$State,
        [Parameter(Mandatory = $true)] [string]$DownloadsPath,
        [datetime]$Now = (Get-Date)
    )

    foreach ($name in 'downloads', 'downloadsPending', 'models', 'modelsPending') {
        if (-not $State.Contains($name) -or $State[$name] -isnot [System.Collections.IDictionary]) { $State[$name] = @{} }
    }
    $first = -not ($State.Contains('initialised') -and [bool]$State['initialised'])

    # A different watched folder (the WatchFolder setting) is a first pass for the downloads
    # half: what is already in it is remembered, not checked, so old files are not all
    # alerted at once. A state with no folder recorded counts as the default folder.
    $recordedFolder = [string](Get-HLSettingDefinition -Name WatchFolder).Default
    if ($State.Contains('downloadsFolder') -and -not [string]::IsNullOrWhiteSpace([string]$State['downloadsFolder'])) { $recordedFolder = [string]$State['downloadsFolder'] }
    $firstDownloads = $first
    if (-not $first -and $recordedFolder.TrimEnd('\', '/') -ine $DownloadsPath.TrimEnd('\', '/')) {
        $firstDownloads = $true
        Write-HLAutomationLog -Now $Now -Message "The watched folder changed to $(ConvertTo-HLSafeText -Text $DownloadsPath -MaxLength 200 -SingleLine): what is already in it is remembered, not checked."
    }
    $State['downloadsFolder'] = $DownloadsPath

    # Downloads: files and folders directly in the folder.
    $present = @{}
    if (Test-Path -LiteralPath $DownloadsPath -PathType Container) {
        foreach ($item in @(Get-ChildItem -LiteralPath $DownloadsPath -Force -ErrorAction SilentlyContinue)) {
            $kind = Get-HLDownloadKind -Item $item
            if (-not $kind -or $kind -eq 'partial') { continue }
            $key = $item.FullName.ToLowerInvariant()
            $present[$key] = $true
            $stamp = Get-HLWatchStamp -Item $item
            if (-not (Test-HLWatchItemReady -Seen $State['downloads'] -Pending $State['downloadsPending'] -Key $key -Stamp $stamp -FirstPass:$firstDownloads)) { continue }
            Invoke-HLWatchItem -What "new download $($item.Name)" -Path $item.FullName -Kind $kind -EmailFrom (Get-HLAlertEmailFrom -Kind Download) -Now $Now -Check {
                param($CheckPath, $CheckKind)
                Invoke-HLDownloadCheck -Path $CheckPath -Kind $CheckKind
            }
        }
    }
    foreach ($name in 'downloads', 'downloadsPending') {
        foreach ($old in @($State[$name].Keys)) { if (-not $present.ContainsKey($old)) { $State[$name].Remove($old) } }
    }

    # Ollama models: a new or changed manifest means a model was pulled, created or updated.
    $present = @{}
    $models = @()
    try { $models = @(Get-HLOllamaModel) }
    catch { Write-HLAutomationLog -Now $Now -Message "The Ollama model list could not be read: $($_.Exception.Message)" }
    foreach ($model in $models) {
        $file = Get-Item -LiteralPath $model.ManifestPath -ErrorAction SilentlyContinue
        if ($null -eq $file) { continue }
        $key = $file.FullName.ToLowerInvariant()
        $present[$key] = $true
        $stamp = Get-HLWatchStamp -Item $file
        if (-not (Test-HLWatchItemReady -Seen $State['models'] -Pending $State['modelsPending'] -Key $key -Stamp $stamp -FirstPass:$first)) { continue }
        # A new model alerts on anything that is not Go (amber or red): it only reads the model.
        Invoke-HLWatchItem -What "Ollama model $($model.Name)" -Path $model.Name -Kind 'ollama-model' -EmailFrom (Get-HLAlertEmailFrom -Kind Model) -Now $Now -Check {
            param($ModelName)
            Test-HLModel -Name $ModelName -PassThru
        }
    }
    foreach ($name in 'models', 'modelsPending') {
        foreach ($old in @($State[$name].Keys)) { if (-not $present.ContainsKey($old)) { $State[$name].Remove($old) } }
    }

    $State['initialised'] = $true
    $State['lastPass'] = $Now.ToString('s')
}

function Invoke-HLWatchItem {
    <#
    .SYNOPSIS
        Checks one item for the watcher, alerts if needed, logs the outcome. A check that
        fails is logged and shown as a notice: it must not look like "nothing found".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$What,
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string]$Kind,
        [Parameter(Mandatory = $true)] [scriptblock]$Check,
        [ValidateSet('Red', 'Amber')] [string]$EmailFrom = 'Red',
        [datetime]$Now = (Get-Date)
    )

    $row = [pscustomobject]@{ Path = $Path; Kind = $Kind; Verdict = ''; Email = $false; Problem = '' }
    # A download's name is chosen by whoever made the file: clean it before it is logged or shown.
    $safeWhat = ConvertTo-HLSafeText -Text $What -MaxLength 300 -SingleLine
    try {
        $result = Invoke-HLUnattended -Script $Check -ArgumentList @($Path, $Kind)
        if ($null -eq $result) { throw 'The check returned no result.' }
        $row.Verdict = [string]$result.Verdict
        Write-HLAutomationLog -Now $Now -Message "Checked $safeWhat ($Kind): $($result.Verdict). Report: $(Get-HLPropertyText $result 'TextPath')"
        $alert = Send-HLFindingAlert -What $What -Result $result -EmailFrom $EmailFrom -Now $Now
        $row.Email = [bool]$alert.Email
        $row.Problem = [string]$alert.Problem
    }
    catch {
        $row.Verdict = 'NotChecked'
        $row.Problem = $_.Exception.Message
        Write-HLAutomationLog -Now $Now -Message "COULD NOT CHECK $safeWhat ($Kind): $($_.Exception.Message)"
        Show-HLDesktopNotice -Title "HaltLaunch could not check $safeWhat"-Text "$($_.Exception.Message) Check it yourself before you use it." -Always
    }
    $row
}

# ---- Security-log events collected by the weekly SYSTEM task --------------------------------

function Get-HLAdminSecurityEventPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Split-Path -Parent (Get-HLAdminAuditPath)) -ChildPath 'security-events.json'
}

function Get-HLAdminTaskListPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Split-Path -Parent (Get-HLAdminAuditPath)) -ChildPath 'scheduled-tasks.json'
}

function Get-HLAdminTaskList {
    <#
    .SYNOPSIS
        Reads the full scheduled-task list the SYSTEM task exported. A normal window is not
        shown tasks that only SYSTEM or administrators may read; this copy has them all.
    .OUTPUTS
        $null when there is no usable file; otherwise Collected (datetime), Complete (bool),
        Problems and Tasks (Key, Name, Command, Start, Account, RunLevel - the same shape as
        Get-HLSnapshotTask plus the run level).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Get-HLAdminTaskListPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    try {
        $file = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-HLJson -ErrorAction Stop
        if ($null -eq $file.PSObject.Properties['tasks']) { throw 'no task list in the file' }
        $tasks = New-Object System.Collections.Generic.List[object]
        foreach ($t in @($file.tasks)) {
            if ($null -eq $t) { continue }
            $name = Get-HLPropertyText $t 'name'
            if (-not $name) { continue }
            $tasks.Add([pscustomobject]@{
                    Key      = (Get-HLPropertyText $t 'path') + $name
                    Name     = $name
                    Command  = ConvertTo-HLTaskCommand -Action @($t.actions)
                    Start    = Get-HLPropertyText $t 'state'
                    Account  = Get-HLPropertyText $t 'account'
                    RunLevel = Get-HLPropertyText $t 'runLevel'
                })
        }
        $complete = $true
        if ($null -ne $file.PSObject.Properties['complete']) { $complete = [bool]$file.complete }
        [pscustomobject]@{
            Collected = ([datetime]$file.collected).ToLocalTime()
            Complete  = $complete
            Problems  = @($file.problems | Where-Object { $_ })
            Tasks     = $tasks.ToArray()
        }
    }
    catch {
        Write-Verbose "Could not read ${path}: $($_.Exception.Message)"
        return $null
    }
}

function Get-HLAdminSecurityEvent {
    <#
    .SYNOPSIS
        Reads the Security-log events the SYSTEM task copied out, for use when this user
        cannot read the Security log directly.
    .OUTPUTS
        $null when there is no usable file; otherwise an object with Collected (datetime),
        From (datetime) and Records (Time, Id, Level, Data), newest first.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Get-HLAdminSecurityEventPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    try {
        $file = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-HLJson
        $records = New-Object System.Collections.Generic.List[object]
        foreach ($e in @($file.events)) {
            if ($null -eq $e) { continue }
            $data = @{}
            if ($null -ne $e.data) { foreach ($p in $e.data.PSObject.Properties) { $data[$p.Name] = [string]$p.Value } }
            $records.Add([pscustomobject]@{ Time = ([datetime]$e.time).ToLocalTime(); Id = [int]$e.id; Level = 0; Data = $data })
        }
        [pscustomobject]@{
            Collected = ([datetime]$file.collected).ToLocalTime()
            From      = ([datetime]$file.from).ToLocalTime()
            Records   = @($records.ToArray() | Sort-Object Time -Descending)
        }
    }
    catch {
        Write-Verbose "Could not read ${path}: $($_.Exception.Message)"
        return $null
    }
}

function Get-HLAdminTaskFreshnessFinding {
    <#
    .SYNOPSIS
        Has the weekly SYSTEM task left its results lately? Without it the Security log and
        the audit policy are not part of the weekly review.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $source = 'Weekly admin task'
    $path = Get-HLAdminAuditPath
    if (-not (Test-HLWindows)) {
        # Linux and macOS: the admin audit is its own small script, run with sudo by the person.
        $keep = "Read the script first, it only reads and says what it gives up, then run it yourself:  $(Get-HLUnixAdminAuditCommand) -KeepUpdated"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            return New-HLFinding -Severity Amber -Source $source -Id 'admin-task-missing' -Title 'The admin audit has left no report, so other accounts'' scheduled jobs and the whole system log were NOT reviewed' `
                -Detail "Expected file: $path. The admin audit has never run, or your account may not read its report." -Advice $keep | Set-HLAddonNeed -Addon 'background-watching'
        }
        $when = (Get-Item -LiteralPath $path).LastWriteTime
        $age = $Now - $when
        if ($age.TotalDays -gt (Get-HLSetting -Name OverdueDays)) {
            return New-HLFinding -Severity Amber -Source $source -Id 'admin-task-stale' -Title "The admin audit last ran $([int]$age.TotalDays) days ago" `
                -Detail "Its report ($path) is from $($when.ToString('yyyy-MM-dd HH:mm')). What it says about other accounts' scheduled jobs and the system log may be out of date." -Advice $keep
        }
        return New-HLFinding -Severity Green -Source $source -Title "The admin audit ran on $($when.ToString('yyyy-MM-dd HH:mm'))"
    }
    $advice = (Get-HLAddonAdvice -Id 'background-watching') + ' The admin step is run in an ADMIN window you open yourself; read it first, it says what it changes.'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return New-HLFinding -Severity Amber -Source $source -Id 'admin-task-missing' -Title 'The weekly admin task has left no results, so the Security log and audit policy were NOT reviewed' `
            -Detail "Expected file: $path. The task is not registered yet, or has never run." -Advice $advice | Set-HLAddonNeed -Addon 'background-watching'
    }
    $when = (Get-Item -LiteralPath $path).LastWriteTime
    $age = $Now - $when
    if ($age.TotalDays -gt (Get-HLSetting -Name OverdueDays)) {
        return New-HLFinding -Severity Amber -Source $source -Id 'admin-task-stale' -Title "The weekly admin task last ran $([int]$age.TotalDays) days ago" `
            -Detail "Its results ($path) are from $($when.ToString('yyyy-MM-dd HH:mm')). The Security log review may be out of date or missing." `
            -Advice "Open Task Scheduler > HaltLaunch and look at 'HaltLaunch Admin Audit'. To register it again: $(Get-HLAdminTaskRepairAdvice)"
    }
    New-HLFinding -Severity Green -Source $source -Title "The weekly admin task ran on $($when.ToString('yyyy-MM-dd HH:mm'))"
}
