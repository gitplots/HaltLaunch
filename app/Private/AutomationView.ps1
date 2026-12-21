# The Automation screen: the state of the watcher and the scheduled tasks, one-off runs, and
# the admin scripts the user runs to switch the tasks on or off. The app registers nothing.

function Get-HLAProjectRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Split-Path -Parent $script:AppRoot
}

function Get-HLASetupLine {
    <#
    .SYNOPSIS
        The full line that runs one script of the setup folder from any PowerShell window, built from
        a catalog line (the script name and its switches). The folder is where the module (or,
        without it, the app) really is, so it is right for an installed copy and for the extracted folder.
        Nothing is run.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Command
    )

    if ($Command -notmatch '^\.\\setup\\(?<name>[A-Za-z0-9-]+\.ps1)(?<rest>(\s.*)?)$') { throw "That is not a script of HaltLaunch's setup folder: $Command" }
    $name = $Matches['name']
    $rest = $Matches['rest'].Trim()
    $module = Get-Module -Name HaltLaunch
    if ($null -ne $module) { return [string](& $module { param($n, $a) Get-HLSetupCommandLine -Script $n -Arguments $a } $name $rest) }
    $path = Join-Path -Path (Join-Path -Path (Get-HLAProjectRoot) -ChildPath 'setup') -ChildPath $name
    $line = "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$($path.Replace("'", "''"))'"
    if ($rest) { $line += " $rest" }
    $line
}

function Get-HLACatalog {
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    if ($null -ne $script:HLAState -and $script:HLAState.Catalog) { return @($script:HLAState.Catalog) }
    @(Get-HLATaskCatalog)
}

function Get-HLAAutomationLogPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { return '' }
    Join-Path -Path (& $module { Get-HLAutomationFolder }) -ChildPath 'automation.log'
}

function Test-HLAWatcherRunning {
    <#
    .SYNOPSIS
        True when a HaltLaunch watcher holds its lock in this sign-in session. Only looks.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $name = 'Local\HaltLaunchWatcher'
    $module = Get-Module -Name HaltLaunch
    if ($null -ne $module) { $name = & $module { Get-HLWatcherMutexName } }
    $mutex = $null
    try {
        if ([System.Threading.Mutex]::TryOpenExisting($name, [ref]$mutex)) { return $true }
        return $false
    }
    catch { return $false }
    finally { if ($null -ne $mutex) { $mutex.Dispose() } }
}

function Get-HLAScheduledTaskRow {
    <#
    .SYNOPSIS
        One HaltLaunch scheduled task as a normal user can see it. Found is $true, $false,
        or 'unknown' (the SYSTEM task is hidden from a normal user; its output file shows it ran).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $task = $null
    try { $task = Get-ScheduledTask -TaskPath '\HaltLaunch\' -TaskName $Name -ErrorAction Stop }
    catch {
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) { throw }
    }
    if ($null -eq $task) {
        if ($Name -eq 'HaltLaunch Admin Audit') {
            # It runs as SYSTEM, so Windows does not show it to a normal user. What it wrote does.
            $module = Get-Module -Name HaltLaunch
            $out = if ($null -ne $module) { & $module { Get-HLAdminTaskListPath } } else { '' }
            if ($out -and (Test-Path -LiteralPath $out -PathType Leaf)) {
                $written = (Get-Item -LiteralPath $out).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                return [pscustomobject]@{ Found = 'unknown'; State = 'Runs as SYSTEM, so it cannot be seen from here'; LastRun = $written; LastResult = 'It wrote its output' }
            }
        }
        return [pscustomobject]@{ Found = $false; State = ''; LastRun = ''; LastResult = '' }
    }

    $info = $task | Get-ScheduledTaskInfo -ErrorAction Stop
    $lastRun = if ($null -eq $info.LastRunTime -or $info.LastRunTime.Year -lt 2000) { 'never' } else { $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') }
    $code = [int64]$info.LastTaskResult
    $result = switch ($code) {
        0 { 'OK'; break }
        267009 { 'Running now'; break }
        267011 { 'Has not run yet'; break }
        default { 'Ended with code 0x{0:X}' -f $code }
    }
    [pscustomobject]@{ Found = $true; State = [string]$task.State; LastRun = $lastRun; LastResult = $result }
}

function Get-HLAAutomationState {
    <#
    .SYNOPSIS
        The state the Automation screen shows. Read-only.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $tasks = foreach ($name in @('HaltLaunch Watcher', 'HaltLaunch Weekly Review', 'HaltLaunch Admin Audit')) {
        try {
            $row = Get-HLAScheduledTaskRow -Name $name
            [pscustomobject]@{ Name = $name; Registered = $row.Found; State = [string]$row.State; LastRun = [string]$row.LastRun; LastResult = [string]$row.LastResult }
        }
        catch {
            [pscustomobject]@{ Name = $name; Registered = 'unknown'; State = "Could not be looked at: $($_.Exception.Message)"; LastRun = ''; LastResult = '' }
        }
    }

    $running = [bool](Test-HLAWatcherRunning)
    $watchNow = if ($running) { [pscustomobject]@{ Enabled = $false; Text = 'The watcher is running and looks every 30 seconds.' } }
    else { [pscustomobject]@{ Enabled = $true; Text = '' } }

    $tail = @()
    $log = Get-HLAAutomationLogPath
    if ($log -and (Test-Path -LiteralPath $log -PathType Leaf)) {
        try { $tail = @(Get-Content -LiteralPath $log -Tail 30 -Encoding UTF8 -ErrorAction Stop | ForEach-Object { [string]$_ }) }
        catch { $tail = @("The log could not be read: $($_.Exception.Message)") }
    }

    $missing = @($tasks | Where-Object { $_.Registered -is [bool] -and -not $_.Registered }).Count
    [pscustomobject]@{
        Tasks          = @($tasks)
        WatcherRunning = $running
        WatchNow       = $watchNow
        LogTail        = $tail
        SetupCommand   = $(if ($missing -gt 0) { Get-HLASetupLine -Command '.\setup\Register-HaltLaunchTasks.ps1' } else { '' })
    }
}

function Get-HLAAdminStep {
    <#
    .SYNOPSIS
        The admin scripts the user may run, with what each changes and gives up. The app only
        shows them: it never runs one and never asks for elevation.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateSet('All', 'Automation', 'Isolation', 'Machines')] [string]$Area = 'All'
    )

    $steps = @(
        [pscustomobject]@{
            Area    = 'Automation'
            Title   = 'Switch on the watcher and the two weekly tasks'
            What    = 'Creates C:\ProgramData\HaltLaunch (admin-only), copies the admin audit script there, and registers three tasks in Task Scheduler, folder \HaltLaunch\: the watcher (as you, at sign-in), the weekly review (as you, Sundays 10:00) and the admin audit (as SYSTEM, Sundays 09:30). It shows what it will do and asks first.'
            GivesUp = 'A hidden PowerShell process runs while you are signed in. For each new installer, script or archive in Downloads, its SHA-256 hash (never the file) goes to VirusTotal. Selected Security-log events are copied weekly to C:\ProgramData\HaltLaunch\out. A window may flash at sign-in and on Sunday morning.'
            Command = '.\setup\Register-HaltLaunchTasks.ps1'
        }
        [pscustomobject]@{
            Area    = 'Automation'
            Title   = 'Switch the watcher and the weekly tasks off again'
            What    = 'Removes the three tasks and the folder C:\ProgramData\HaltLaunch.'
            GivesUp = 'New downloads and models are no longer checked on their own, and there is no weekly review or alert email. You can still run every check by hand.'
            Command = '.\setup\Register-HaltLaunchTasks.ps1 -Unregister'
        }
        [pscustomobject]@{
            Area    = 'Isolation'
            Title   = 'Turn on Windows Sandbox'
            What    = 'Enables the Windows optional feature Containers-DisposableClientVM. Nothing is enabled until you restart.'
            GivesUp = 'A little disk space, and the hypervisor stays on.'
            Command = '.\setup\Enable-Isolation.ps1'
        }
        [pscustomobject]@{
            Area    = 'Isolation'
            Title   = 'Turn on Windows Sandbox and Hyper-V'
            What    = 'As above, and also enables Microsoft-Hyper-V (all sub-features). Not needed for Windows Sandbox or Docker Desktop; needed only for your own Hyper-V machines.'
            GivesUp = 'A little disk space, the hypervisor stays on, and Hyper-V can conflict with some other virtualisation software (older VirtualBox or VMware versions).'
            Command = '.\setup\Enable-Isolation.ps1 -IncludeHyperV'
        }
        [pscustomobject]@{
            Area    = 'Isolation'
            Title   = 'Turn Windows Sandbox off again'
            What    = 'Disables the Windows optional feature Containers-DisposableClientVM. It shows what it will do and asks first. A restart is needed before it counts; the script does not restart the PC.'
            GivesUp = 'Windows Sandbox is no longer there for HaltLaunch to test-run risky files in. Docker Desktop on WSL2 is not affected.'
            Command = '.\setup\Enable-Isolation.ps1 -Remove'
        }
        [pscustomobject]@{
            Area    = 'Isolation'
            Title   = 'Turn Hyper-V off again (Windows Sandbox stays)'
            What    = 'Disables the Windows optional feature Microsoft-Hyper-V-All and nothing else. It shows what it will do and asks first. A restart is needed before it counts; the script does not restart the PC.'
            GivesUp = 'Your virtual machines are not deleted, but they will not start while Hyper-V is off, and the app cannot run tasks inside them. Docker Desktop on WSL2 is not affected.'
            Command = '.\setup\Enable-Isolation.ps1 -Remove -HyperVOnly'
        }
        [pscustomobject]@{
            Area    = 'Isolation'
            Title   = 'Turn Windows Sandbox and Hyper-V off again'
            What    = 'Disables Containers-DisposableClientVM and Microsoft-Hyper-V-All. It shows what it will do and asks first. A restart is needed before it counts; the script does not restart the PC.'
            GivesUp = 'No Windows Sandbox, and your virtual machines are not deleted but will not start while Hyper-V is off. Docker Desktop on WSL2 is not affected.'
            Command = '.\setup\Enable-Isolation.ps1 -Remove -IncludeHyperV'
        }
        [pscustomobject]@{
            Area    = 'Machines'
            Title   = 'Let your account use Hyper-V virtual machines'
            What    = 'Adds your account to the local group "Hyper-V Administrators", so the app (which never runs as administrator) can reach a virtual machine. It shows the account and asks first. It counts after you sign out and in again. Try it first with -WhatIf.'
            GivesUp = 'Your account, and every program running as you, can then control every virtual machine on this PC without an admin prompt: start, stop, change, delete, connect to them and attach disks. Treat it as close to administrator rights on this PC itself: whoever controls the virtual machines can reach this PC''s disks through them.'
            Command = '.\setup\Enable-VMAccess.ps1'
        }
        [pscustomobject]@{
            Area    = 'Machines'
            Title   = 'Take that access away again'
            What    = 'Removes your account from the group "Hyper-V Administrators". It counts after you sign out and in again.'
            GivesUp = 'The app can no longer run tasks inside a virtual machine. Everything on this PC still works.'
            Command = '.\setup\Enable-VMAccess.ps1 -Remove'
        }
    )
    # What is shown and copied is the full line; Script keeps the bare script name.
    foreach ($step in $steps) {
        $step | Add-Member -NotePropertyName Script -NotePropertyValue (($step.Command -split ' ')[0] -replace '^\.\\setup\\', '')
        $step.Command = Get-HLASetupLine -Command $step.Command
    }
    if ($Area -eq 'All') { return $steps }
    @($steps | Where-Object { $_.Area -eq $Area })
}

function Open-HLASetupFolder {
    [CmdletBinding()]
    param()

    $folder = Join-Path -Path (Get-HLAProjectRoot) -ChildPath 'setup'
    try {
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "The folder $folder does not exist." }
        Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList ('"{0}"' -f $folder)
    }
    catch { Set-HLAStatus -Text "The setup folder could not be opened: $($_.Exception.Message)" }
}

function New-HLAAdminStepCard {
    <#
    .SYNOPSIS
        One admin step as a card: what it does, what it gives up, the command to copy, and a
        button that opens the setup folder so the script can be read first.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Step
    )

    $card = New-Object System.Windows.Controls.Border
    $card.Style = [System.Windows.Application]::Current.FindResource('Card')
    $panel = New-Object System.Windows.Controls.StackPanel
    $card.Child = $panel
    $null = $panel.Children.Add((New-HLAText -Text $Step.Title -Style 'CardTitle'))
    $what = New-HLAText -Text $Step.What -Style 'Body'
    $what.Margin = '0,4,0,0'
    $null = $panel.Children.Add($what)

    $box = New-Object System.Windows.Controls.Border
    $box.Background = Get-HLABrush -Name 'CautionSoft'
    $box.CornerRadius = '4'
    $box.Padding = '10'
    $box.Margin = '0,8,0,0'
    $inner = New-Object System.Windows.Controls.StackPanel
    $box.Child = $inner
    $label = New-HLAText -Text 'What you give up' -Style 'Muted'
    $label.FontWeight = 'SemiBold'
    $label.Foreground = Get-HLABrush -Name 'CautionBrush'
    $null = $inner.Children.Add($label)
    $null = $inner.Children.Add((New-HLAText -Text $Step.GivesUp -Style 'Body'))
    $null = $panel.Children.Add($box)

    $how = New-HLAText -Style 'Muted' -Text 'The app does not run this. Read the script first (Open setup folder). Then open the Start menu, type PowerShell, right-click "Windows PowerShell", choose "Run as administrator", paste the line and press Enter.'
    $how.Margin = '0,10,0,4'
    $null = $panel.Children.Add($how)
    $null = $panel.Children.Add((New-HLAReadOnlyText -Text $Step.Command -Monospace))

    $bar = New-Object System.Windows.Controls.StackPanel
    $bar.Orientation = 'Horizontal'
    $bar.Margin = '0,8,0,0'
    $copy = New-HLAPlainButton -Text 'Copy' -Tag $Step.Command
    [System.Windows.Automation.AutomationProperties]::SetName($copy, "Copy the command: $($Step.Command)")
    $copy.Margin = '0,0,8,0'
    $copy.Add_Click({
            try {
                [System.Windows.Clipboard]::SetText([string]$this.Tag)
                Set-HLAStatus -Text 'Copied. Paste it into an administrator PowerShell window.'
            }
            catch { Set-HLAStatus -Text "Could not copy: $($_.Exception.Message)" }
        })
    $open = New-HLAPlainButton -Text 'Open setup folder'
    $open.Add_Click({ Open-HLASetupFolder })
    $null = $bar.Children.Add($copy)
    $null = $bar.Children.Add($open)
    $null = $panel.Children.Add($bar)
    $card
}

function Update-HLAAutomationScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View
    )

    $state = Get-HLAAutomationState

    $tasks = Get-HLAControl -Root $View -Name 'TasksPanel'
    $tasks.Children.Clear()
    foreach ($task in $state.Tasks) {
        $row = New-Object System.Windows.Controls.DockPanel
        $row.Margin = '0,0,0,6'
        $name = New-HLAText -Text $task.Name -Style 'Body'
        $name.FontWeight = 'SemiBold'
        $name.Width = 210
        $null = $row.Children.Add($name)
        if ($task.Registered -is [bool] -and $task.Registered) { $word = 'Registered'; $brush = 'GoBrush' }
        elseif ($task.Registered -is [bool]) { $word = 'Not registered'; $brush = 'CautionBrush' }
        else { $word = 'Unknown'; $brush = 'NeutralBrush' }
        $status = New-HLAText -Text $word -Style 'Body'
        $status.FontWeight = 'SemiBold'
        $status.Width = 120
        $status.Foreground = Get-HLABrush -Name $brush
        $null = $row.Children.Add($status)
        $parts = @($task.State, $(if ($task.LastRun) { "last run $($task.LastRun)" }), $task.LastResult) | Where-Object { $_ }
        $null = $row.Children.Add((New-HLAText -Text ($parts -join '  -  ') -Style 'Muted'))
        $null = $tasks.Children.Add($row)
    }

    $watcher = Get-HLAControl -Root $View -Name 'WatcherText'
    $watcher.Text = if ($state.WatcherRunning) { 'Watcher: running now.' } else { 'Watcher: not running in this sign-in session.' }

    $setup = Get-HLAControl -Root $View -Name 'SetupPanel'
    $setup.Children.Clear()
    if ($state.SetupCommand) {
        $null = $setup.Children.Add((New-HLAText -Style 'Body' -Text 'Not everything is registered. To switch it on, read and run this yourself in an administrator PowerShell window (details under "Admin steps" below):'))
        $null = $setup.Children.Add((New-HLAReadOnlyText -Text $state.SetupCommand -Monospace))
    }

    $logBox = Get-HLAControl -Root $View -Name 'LogBox'
    $logBox.Text = if (@($state.LogTail).Count -gt 0) { @($state.LogTail) -join "`r`n" } else { 'Nothing has been written yet.' }

    # "Check Downloads now" makes no sense while the watcher itself is looking.
    $watch = $View.Tag
    if ($null -ne $watch) {
        $watch.Run.Visibility = if ($state.WatchNow.Enabled) { 'Visible' } else { 'Collapsed' }
        $watch.Note.Text = $state.WatchNow.Text
        $watch.Note.Visibility = if ($state.WatchNow.Text) { 'Visible' } else { 'Collapsed' }
    }
}

function New-HLAAutomationScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param()

    $view = Import-HLAXaml -Name 'Automation'
    $cards = Get-HLAControl -Root $view -Name 'CardsPanel'
    foreach ($task in @(Get-HLACatalog | Where-Object { $_.Screen -eq 'Automation' })) {
        $card = New-HLATaskCard -Task $task
        if ($task.Id -eq 'watch-once') {
            $note = New-HLAText -Text '' -Style 'Body'
            $note.Margin = '0,10,0,0'
            $note.Visibility = 'Collapsed'
            $panel = $card.Child
            $panel.Children.Insert($panel.Children.IndexOf($card.Tag.Run), $note)
            $view.Tag = @{ Run = $card.Tag.Run; Note = $note }
        }
        $null = $cards.Children.Add($card)
    }

    $admin = Get-HLAControl -Root $view -Name 'AdminPanel'
    foreach ($step in Get-HLAAdminStep -Area Automation) { $null = $admin.Children.Add((New-HLAAdminStepCard -Step $step)) }

    $refresh = Get-HLAControl -Root $view -Name 'RefreshButton'
    $refresh.Tag = $view
    $refresh.Add_Click({
            try {
                Update-HLAAutomationScreen -View $this.Tag
                Set-HLAStatus -Text 'Automation state refreshed.'
            }
            catch { Set-HLAStatus -Text "The state could not be read: $($_.Exception.Message)" }
        })

    Update-HLAAutomationScreen -View $view
    $view
}
