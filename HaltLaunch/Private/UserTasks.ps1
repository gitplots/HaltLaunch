Set-StrictMode -Version Latest

# HaltLaunch's two background tasks on Linux and macOS: the watcher (starts when you sign in)
# and the weekly review (Sundays 10:00). Both run as you, never as an administrator: Linux uses
# units of your own systemd (~/.config/systemd/user), macOS uses launchd agents
# (~/Library/LaunchAgents). Windows keeps its Task Scheduler tasks (setup\Register-HaltLaunchTasks.ps1).
# Nothing here asks for, or needs, administrator rights. Without systemd on Linux there are no
# background tasks: HaltLaunch says so and does not fall back to cron.

function Get-HLShellPath {
    <#
    .SYNOPSIS
        The full path of the PowerShell that is running now; the background tasks start the same one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    [string](Get-Process -Id $PID).Path
}

function Get-HLUserTaskFolder {
    <#
    .SYNOPSIS
        Where this account's own background-task files live on this system.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLMacOS) { return ((Get-HLHomeFolder).TrimEnd('/') + '/Library/LaunchAgents') }
    (Get-HLAppSettingRoot).TrimEnd('/') + '/systemd/user'
}

function ConvertTo-HLSystemdWord {
    <#
    .SYNOPSIS
        One word of a systemd command line, quoted so systemd passes it on unchanged.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    if ($Text -match '[\r\n]') { throw 'A background task cannot be written: a path on this computer has a line break in it.' }
    # Inside double quotes systemd reads \ and " as special; $ and % are special everywhere.
    '"' + $Text.Replace('\', '\\').Replace('"', '\"').Replace('$', '$$').Replace('%', '%%') + '"'
}

function ConvertTo-HLXmlText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    if ($Text -match '[\x00-\x08\x0B\x0C\x0E-\x1F\r\n]') { throw 'A background task cannot be written: a path on this computer has a control character in it.' }
    $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;')
}

function Get-HLUserTaskCommandWord {
    <#
    .SYNOPSIS
        The program and arguments a background task starts: this PowerShell, loading this
        module by its full path, running one command of HaltLaunch.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('Start-HLWatcher', 'Invoke-HLWeeklyReview')] [string]$Command
    )

    $module = Join-Path -Path $script:ModuleRoot -ChildPath 'HaltLaunch.psd1'
    @((Get-HLShellPath), '-NoProfile', '-NonInteractive', '-Command', "Import-Module '$($module.Replace("'", "''"))'; $Command")
}

function Get-HLUserTaskDefinition {
    <#
    .SYNOPSIS
        The files HaltLaunch's background tasks consist of on this system, each with its full
        path and exact text, plus the names the system knows them by. Changes nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param()

    if (Test-HLWindows) { return @() }
    $folder = Get-HLUserTaskFolder
    $watcher = @(Get-HLUserTaskCommandWord -Command 'Start-HLWatcher')
    $review = @(Get-HLUserTaskCommandWord -Command 'Invoke-HLWeeklyReview')

    if (Test-HLMacOS) {
        $plist = {
            param([string]$Label, [string[]]$Word, [string]$When)
            $lines = @(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
                '<plist version="1.0">'
                '<dict>'
                '  <key>Label</key>'
                "  <string>$Label</string>"
                '  <key>ProgramArguments</key>'
                '  <array>'
            )
            $lines += @($Word | ForEach-Object { "    <string>$(ConvertTo-HLXmlText -Text $_)</string>" })
            $lines += @('  </array>', $When, '  <key>ProcessType</key>', '  <string>Background</string>', '</dict>', '</plist>', '')
            $lines -join "`n"
        }
        $atSignIn = "  <key>RunAtLoad</key>`n  <true/>"
        $sundays = "  <key>StartCalendarInterval</key>`n  <dict>`n    <key>Weekday</key>`n    <integer>0</integer>`n    <key>Hour</key>`n    <integer>10</integer>`n    <key>Minute</key>`n    <integer>0</integer>`n  </dict>"
        return @(
            [pscustomobject]@{ Task = 'Watcher'; When = 'when you sign in'; Unit = 'com.haltlaunch.watcher'; Start = $true
                Path = "$folder/com.haltlaunch.watcher.plist"; Text = (& $plist 'com.haltlaunch.watcher' $watcher $atSignIn) }
            [pscustomobject]@{ Task = 'Weekly Review'; When = 'Sundays 10:00'; Unit = 'com.haltlaunch.weekly-review'; Start = $true
                Path = "$folder/com.haltlaunch.weekly-review.plist"; Text = (& $plist 'com.haltlaunch.weekly-review' $review $sundays) }
        )
    }

    $line = { param([string[]]$Word) (@($Word | ForEach-Object { ConvertTo-HLSystemdWord -Text $_ }) -join ' ') }
    @(
        [pscustomobject]@{ Task = 'Watcher'; When = 'when you sign in'; Unit = 'haltlaunch-watcher.service'; Start = $true
            Path = "$folder/haltlaunch-watcher.service"
            Text = (@('[Unit]', 'Description=HaltLaunch watcher: checks new downloads and new Ollama models', '', '[Service]', 'Type=simple',
                    "ExecStart=$(& $line $watcher)", 'Restart=no', '', '[Install]', 'WantedBy=default.target', '') -join "`n") }
        [pscustomobject]@{ Task = 'Weekly Review'; When = 'Sundays 10:00'; Unit = 'haltlaunch-weekly-review.service'; Start = $false
            Path = "$folder/haltlaunch-weekly-review.service"
            Text = (@('[Unit]', 'Description=HaltLaunch weekly review', '', '[Service]', 'Type=oneshot', "ExecStart=$(& $line $review)", '') -join "`n") }
        [pscustomobject]@{ Task = 'Weekly Review'; When = 'Sundays 10:00'; Unit = 'haltlaunch-weekly-review.timer'; Start = $true
            Path = "$folder/haltlaunch-weekly-review.timer"
            Text = (@('[Unit]', 'Description=HaltLaunch weekly review, Sundays 10:00', '', '[Timer]', 'OnCalendar=Sun *-*-* 10:00:00', 'Persistent=true', '',
                    '[Install]', 'WantedBy=timers.target', '') -join "`n") }
    )
}

function Assert-HLUserTaskSupport {
    <#
    .SYNOPSIS
        Stops, saying why, when this system cannot run background tasks for this account.
    #>
    [CmdletBinding()]
    param()

    if (Test-HLWindows) { throw 'On Windows the background tasks are set up with setup\Register-HaltLaunchTasks.ps1 in an administrator window.' }
    if (Test-HLMacOS) {
        if (-not (Test-HLCommandFound -Name 'launchctl')) { throw 'Background tasks are not available here: the program launchctl was not found.' }
        return
    }
    $notHere = 'Background tasks are not available here: they need systemd running for your account, and HaltLaunch does not fall back to cron. You can still run  Start-HLWatcher  and  Invoke-HLWeeklyReview  yourself.'
    if (-not (Test-HLCommandFound -Name 'systemctl')) { throw $notHere }
    $answer = Invoke-HLNative -FilePath 'systemctl' -ArgumentList @('--user', 'show-environment') -TimeoutSeconds 30
    if ($answer.TimedOut -or $answer.ExitCode -ne 0) { throw $notHere }
}

function Get-HLUserNumber {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $answer = Invoke-HLNative -FilePath 'id' -ArgumentList @('-u') -TimeoutSeconds 30
    $number = ([string]$answer.StdOut).Trim()
    if ($answer.ExitCode -ne 0 -or $number -notmatch '^\d+$') { throw 'Your account''s number could not be read (id -u).' }
    $number
}

function Get-HLUserTaskState {
    <#
    .SYNOPSIS
        For each background-task file: is it there, and is it exactly what HaltLaunch writes?
        State is 'in place', 'missing' or 'changed'. Reads only.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param()

    foreach ($item in @(Get-HLUserTaskDefinition)) {
        $state = 'missing'
        if (Test-Path -LiteralPath $item.Path -PathType Leaf) {
            $text = [System.IO.File]::ReadAllText($item.Path)
            $state = if ($text -ceq $item.Text) { 'in place' } else { 'changed' }
        }
        [pscustomobject]@{ Task = $item.Task; Unit = $item.Unit; Path = $item.Path; State = $state }
    }
}

function Register-HLUserTask {
    <#
    .SYNOPSIS
        Writes the background-task files for this account and switches them on. Returns one
        line per thing it did. Needs no administrator and asks for none.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string[]])]
    param()

    Assert-HLUserTaskSupport
    $items = @(Get-HLUserTaskDefinition)
    if (-not $PSCmdlet.ShouldProcess('the HaltLaunch background tasks for your account', 'Register')) { return }
    $folder = Get-HLUserTaskFolder
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    foreach ($item in $items) {
        [System.IO.File]::WriteAllText($item.Path, $item.Text, (New-Object System.Text.UTF8Encoding $false))
        # Only your account may change what runs for you; others may read it.
        $null = Invoke-HLNative -FilePath 'chmod' -ArgumentList @('644', $item.Path) -TimeoutSeconds 30
        "Wrote $($item.Path)"
    }
    $start = @($items | Where-Object { $_.Start })
    if (Test-HLMacOS) {
        $domain = "gui/$(Get-HLUserNumber)"
        foreach ($item in $start) {
            # An older copy is unloaded first, so the new file is the one that runs.
            $null = Invoke-HLNative -FilePath 'launchctl' -ArgumentList @('bootout', "$domain/$($item.Unit)") -TimeoutSeconds 60
            $answer = Invoke-HLNative -FilePath 'launchctl' -ArgumentList @('bootstrap', $domain, $item.Path) -TimeoutSeconds 60
            if ($answer.ExitCode -ne 0) { throw "The files were written, but launchd did not take $($item.Unit): $(ConvertTo-HLShortText -Text ([string]$answer.StdErr).Trim() -Length 200)" }
            "Switched on $($item.Unit)"
        }
        return
    }
    $answer = Invoke-HLNative -FilePath 'systemctl' -ArgumentList @('--user', 'daemon-reload') -TimeoutSeconds 60
    if ($answer.ExitCode -ne 0) { throw "The files were written, but systemd did not read them: $(ConvertTo-HLShortText -Text ([string]$answer.StdErr).Trim() -Length 200)" }
    $answer = Invoke-HLNative -FilePath 'systemctl' -ArgumentList (@('--user', 'enable', '--now') + @($start | ForEach-Object { $_.Unit })) -TimeoutSeconds 120
    if ($answer.ExitCode -ne 0) { throw "The files were written, but systemd did not switch them on: $(ConvertTo-HLShortText -Text ([string]$answer.StdErr).Trim() -Length 200)" }
    foreach ($item in $start) { "Switched on $($item.Unit)" }
}

function Unregister-HLUserTask {
    <#
    .SYNOPSIS
        Switches the background tasks off and deletes their files. Returns one line per thing
        it did. Reports, settings and secrets are not touched.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string[]])]
    param()

    if (Test-HLWindows) { throw 'On Windows the background tasks are removed with setup\Register-HaltLaunchTasks.ps1 -Unregister in an administrator window.' }
    $items = @(Get-HLUserTaskDefinition)
    if (-not $PSCmdlet.ShouldProcess('the HaltLaunch background tasks for your account', 'Remove')) { return }
    $start = @($items | Where-Object { $_.Start })
    # Switching off is tried even when the system's own tool does not answer: the files go either way.
    try {
        if (Test-HLMacOS) {
            $domain = "gui/$(Get-HLUserNumber)"
            foreach ($item in $start) { $null = Invoke-HLNative -FilePath 'launchctl' -ArgumentList @('bootout', "$domain/$($item.Unit)") -TimeoutSeconds 60 }
        }
        else {
            $null = Invoke-HLNative -FilePath 'systemctl' -ArgumentList (@('--user', 'disable', '--now') + @($start | ForEach-Object { $_.Unit })) -TimeoutSeconds 120
        }
        'Switched the background tasks off'
    }
    catch { "The background tasks could not be switched off ($($_.Exception.Message)); their files are removed, so they do not start again." }
    foreach ($item in $items) {
        if (Test-Path -LiteralPath $item.Path -PathType Leaf) {
            Remove-Item -LiteralPath $item.Path -Force
            "Removed $($item.Path)"
        }
        else { "Not there (nothing to remove): $($item.Path)" }
    }
    if (-not (Test-HLMacOS)) {
        try { $null = Invoke-HLNative -FilePath 'systemctl' -ArgumentList @('--user', 'daemon-reload') -TimeoutSeconds 60 } catch { $null = $_ }
    }
}
