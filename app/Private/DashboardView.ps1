# The Dashboard screen. It shows what Get-HLDashboardData says - the same data and rules as
# the HTML page - and checks nothing itself.

function Get-HLAAgeText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Time,
        [Parameter(Mandatory = $true)] [datetime]$Now
    )

    $days = [int][math]::Floor(($Now.Date - $Time.Date).TotalDays)
    if ($days -le 0) { return 'today' }
    if ($days -eq 1) { return '1 day ago' }
    "$days days ago"
}

function Get-HLADashboardRow {
    <#
    .SYNOPSIS
        Turns the dashboard data into what the screen shows: the banner, the three tiles,
        open and acknowledged findings, notes and recent reports.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Data,
        [datetime]$Now = (Get-Date),
        # Ids of the add-ons that are not set up (the Weekly review tile says so instead of "never run").
        [AllowEmptyCollection()] [string[]]$NotSetUp = @()
    )

    $word = switch ($Data.Overall) { 'Go' { 'GO' } 'Caution' { 'CAUTION' } 'Incomplete' { 'INCOMPLETE' } 'Stop' { 'STOP' } default { 'NO REPORTS' } }
    $level = if (@('Go', 'Caution', 'Incomplete', 'Stop') -contains $Data.Overall) { [string]$Data.Overall } else { 'None' }
    # A basic check says so in the word people read; the level (and so the colour) stays the verdict's.
    if ($level -ne 'None' -and (Get-HLAProperty $Data 'Basic') -eq 'True') { $word = "$word (basic check)" }

    $tiles = foreach ($check in @(
            @{ Command = 'lockdown-audit'; Title = 'Lockdown audit' }
            @{ Command = 'scan-system'; Title = 'System scan' }
            @{ Command = 'weekly-review'; Title = 'Weekly review' }
        )) {
        $last = @($Data.History | Where-Object { $_.Command -eq $check.Command }) | Select-Object -First 1
        if ($null -eq $last) {
            $notSet = ($check.Command -eq 'weekly-review' -and $NotSetUp -contains 'background-watching')
            [pscustomobject]@{
                Command = $check.Command; Title = $check.Title
                LastRun = $(if ($notSet) { 'not set up (Background watching)' } else { 'never run' })
                AgeText = ''; Verdict = ''; Level = 'None'; NotSetUp = $notSet
            }
        }
        else {
            $look = Get-HLAVerdictLook -Name ([string]$last.Verdict)
            [pscustomobject]@{
                Command = $check.Command
                Title   = $check.Title
                LastRun = $last.Time.ToString('yyyy-MM-dd HH:mm')
                AgeText = Get-HLAAgeText -Time $last.Time -Now $Now
                Verdict = $(if ($look.Word) { $look.Word } else { 'UNKNOWN' })
                Level   = $(if ($look.Word) { [string]$last.Verdict } else { 'None' })
                NotSetUp = $false
            }
        }
    }

    $open = foreach ($item in @($Data.Open)) {
        [pscustomobject]@{
            Level  = [string]$item.Severity
            Title  = Get-HLAProperty $item.Finding 'Title'
            Detail = Get-HLAProperty $item.Finding 'Detail'
            Advice = Get-HLAProperty $item.Finding 'Advice'
            Override = $(if ([string]$item.Severity -eq 'Overridden') {
                    "Overridden by you on $(Get-HLAProperty $item.Finding 'OverrideMade') until $(Get-HLAProperty $item.Finding 'OverrideExpires'): $(Get-HLAProperty $item.Finding 'OverrideReason')"
                } else { '' })
            From   = ("$($item.Report.Command) $($item.Report.Target)".Trim() + ', ' + $item.Report.Time.ToString('yyyy-MM-dd HH:mm'))
            Key    = [string]$item.Key
        }
    }

    $acknowledged = foreach ($item in @($Data.Acknowledged)) {
        [pscustomobject]@{
            Level  = [string]$item.Severity
            Title  = Get-HLAProperty $item.Finding 'Title'
            From   = ("$($item.Report.Command) $($item.Report.Target)".Trim())
            Reason = Get-HLAProperty $item.Entry 'Reason'
            When   = Get-HLAProperty $item.Entry 'Acknowledged'
            Key    = [string]$item.Key
        }
    }

    $recent = foreach ($report in @($Data.History | Select-Object -First 25)) {
        $look = Get-HLAVerdictLook -Name ([string]$report.Verdict)
        [pscustomobject]@{
            When     = $report.Time.ToString('yyyy-MM-dd HH:mm')
            Command  = [string]$report.Command
            Target   = [string]$report.Target
            Verdict  = $(if ($look.Word) { if ((Get-HLAProperty $report 'Basic') -eq 'True') { "$($look.Word) (basic check)" } else { $look.Word } } else { 'UNKNOWN' })
            Level    = $(if ($look.Word) { [string]$report.Verdict } else { 'None' })
            Summary  = [string]$report.Summary
            TextPath = $(if ($report.TextName) { Join-Path -Path (Join-Path -Path $Data.ReportRoot -ChildPath $report.Folder) -ChildPath $report.TextName } else { '' })
        }
    }

    [pscustomobject]@{
        Banner       = [pscustomobject]@{ Word = $word; Headline = [string]$Data.Headline; Level = $level }
        Tiles        = @($tiles)
        Open         = @($open)
        Acknowledged = @($acknowledged)
        Notes        = @($Data.Notes | ForEach-Object { [string]$_ })
        Recent       = @($recent)
    }
}

function ConvertTo-HLAAcknowledgeCall {
    <#
    .SYNOPSIS
        The call that acknowledges one open dashboard finding (or undoes it). It is
        Show-HLDashboard's own -Accept / -Unaccept; the browser is not opened.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[0-9a-fA-F]{8}$')] [string]$Key,
        [AllowEmptyString()] [string]$Reason = '',
        [switch]$Undo
    )

    $parameters = @{ NoOpen = $true; PassThru = $true }
    if ($Undo) { $parameters['Unaccept'] = $Key }
    else {
        $text = $Reason.Trim()
        if (-not $text) { throw 'A reason is needed.' }
        if ($text -match '[\r\n]') { throw 'The reason must be one line.' }
        $parameters['Accept'] = $Key
        $parameters['Reason'] = $text
    }
    [pscustomobject]@{ TaskId = 'dashboard'; Function = 'Show-HLDashboard'; Parameters = $parameters }
}

function Test-HLAFirstRun {
    <#
    .SYNOPSIS
        Is this the first run: no report exists yet, or no add-on beyond Basic is in force? When the
        add-ons cannot be read and reports exist, it is not (nothing is claimed).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [int]$ReportCount,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    if ($ReportCount -le 0) { return $true }
    $states = @($AddonState | Where-Object { $null -ne $_ })
    if ($states.Count -eq 0) { return $false }
    @($states | Where-Object { [string]$_.Id -ne 'basic' -and [bool]$_.InForce }).Count -eq 0
}

function New-HLADashboardItem {
    <#
    .SYNOPSIS
        One row on the dashboard: a coloured edge, a small label in words, a title, and
        optional lines and buttons under it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Level,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Label,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Title,
        [AllowEmptyCollection()] [string[]]$Lines = @(),
        [AllowEmptyCollection()] [System.Windows.Controls.Button[]]$Buttons = @()
    )

    $look = Get-HLAVerdictLook -Name $Level
    $row = New-Object System.Windows.Controls.Border
    $row.BorderThickness = '4,0,0,0'
    $row.BorderBrush = Get-HLABrush -Name $look.Strong
    $row.Background = Get-HLABrush -Name 'CardBackground'
    $row.Padding = '12,8,12,8'
    $row.Margin = '0,0,0,6'
    $panel = New-Object System.Windows.Controls.StackPanel
    $row.Child = $panel
    $tag = New-HLAText -Text $Label -Style 'Muted'
    $tag.FontWeight = 'Bold'
    $tag.Foreground = Get-HLABrush -Name $look.Strong
    $null = $panel.Children.Add($tag)
    $head = New-HLAReadOnlyText -Text $Title
    $head.FontWeight = 'SemiBold'
    $head.FontSize = 13.5
    $null = $panel.Children.Add($head)
    foreach ($line in @($Lines | Where-Object { $_ })) { $null = $panel.Children.Add((New-HLAReadOnlyText -Text $line)) }
    if (@($Buttons).Count -gt 0) {
        $bar = New-Object System.Windows.Controls.StackPanel
        $bar.Orientation = 'Horizontal'
        $bar.Margin = '0,6,0,0'
        foreach ($button in $Buttons) { $button.Margin = '0,0,8,0'; $null = $bar.Children.Add($button) }
        $null = $panel.Children.Add($bar)
    }
    $row
}

function New-HLAPlainButton {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory control only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Button])]
    param(
        [Parameter(Mandatory = $true)] [string]$Text,
        $Tag
    )

    $button = New-Object System.Windows.Controls.Button
    $button.Content = $Text
    $button.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
    $button.Tag = $Tag
    $button
}

function Update-HLADashboardScreen {
    <#
    .SYNOPSIS
        Reads the saved reports again and fills the Dashboard screen.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only; the reports are only read.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View,
        [string]$ReportRoot = '',
        # The add-on states, when the caller has just read them.
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $target = Get-HLATarget
    if (-not $ReportRoot) { $ReportRoot = Get-HLACurrentReportRoot }
    $arguments = @{}
    if ($ReportRoot) { $arguments['ReportRoot'] = $ReportRoot }
    # What was acknowledged on this PC must not hide a finding in a virtual machine.
    if ($target) { $arguments['IgnoreAcknowledged'] = $true }
    $now = Get-Date
    $addons = if ($null -ne $AddonState) { @($AddonState) } else { @(Get-HLAAddonStateSafe) }
    $notSetUp = @($addons | Where-Object { $_.State -eq 'NotSetUp' } | ForEach-Object { [string]$_.Id })
    $data = Get-HLDashboardData @arguments -Now $now
    $row = Get-HLADashboardRow -Data $data -Now $now -NotSetUp $notSetUp
    # The first-run buttons are about this PC, so they are not shown while looking at a virtual machine.
    $first = Get-HLAControl -Root $View -Name 'FirstRunPanel'
    $first.Visibility = if (-not $target -and (Test-HLAFirstRun -ReportCount @($data.History).Count -AddonState $addons)) { 'Visible' } else { 'Collapsed' }
    if ($target) { $row.Banner.Headline = "Virtual machine ${target}: $($row.Banner.Headline) (from the reports copied to $ReportRoot)" }

    Set-HLAUpdateCard -View $View -Result $script:HLAUpdateResult

    $look = Get-HLAVerdictLook -Name $row.Banner.Level
    (Get-HLAControl -Root $View -Name 'BannerBand').Background = Get-HLABrush -Name $look.Strong
    (Get-HLAControl -Root $View -Name 'BannerWord').Text = $row.Banner.Word
    (Get-HLAControl -Root $View -Name 'BannerHeadline').Text = $row.Banner.Headline

    $tiles = Get-HLAControl -Root $View -Name 'TilesPanel'
    $tiles.Children.Clear()
    foreach ($tile in $row.Tiles) {
        $tileLook = Get-HLAVerdictLook -Name $tile.Level
        $card = New-Object System.Windows.Controls.Border
        $card.Style = [System.Windows.Application]::Current.FindResource('Card')
        $card.Margin = '6,0,6,12'
        $card.BorderThickness = '1,4,1,1'
        $card.BorderBrush = Get-HLABrush -Name $tileLook.Strong
        $panel = New-Object System.Windows.Controls.StackPanel
        $card.Child = $panel
        $null = $panel.Children.Add((New-HLAText -Text $tile.Title -Style 'CardTitle'))
        $state = New-HLAText -Text $(if ($tile.Verdict) { $tile.Verdict } elseif ($tile.NotSetUp) { 'NOT SET UP' } else { 'NOT RUN' }) -Style 'Body'
        $state.FontWeight = 'Bold'
        $state.FontSize = 15
        $state.Foreground = Get-HLABrush -Name $tileLook.Strong
        $state.Margin = '0,4,0,0'
        $null = $panel.Children.Add($state)
        $when = if ($tile.AgeText) { "Last run $($tile.AgeText) ($($tile.LastRun))" } elseif ($tile.NotSetUp) { [string]$tile.LastRun } else { 'Never run in this period' }
        $null = $panel.Children.Add((New-HLAText -Text $when -Style 'Muted'))
        $null = $tiles.Children.Add($card)
    }

    $notes = Get-HLAControl -Root $View -Name 'NotesPanel'
    $notes.Children.Clear()
    foreach ($note in $row.Notes) {
        $null = $notes.Children.Add((New-HLADashboardItem -Level 'Caution' -Label 'NOTE' -Title $note))
    }

    $openPanel = Get-HLAControl -Root $View -Name 'OpenPanel'
    $openPanel.Children.Clear()
    (Get-HLAControl -Root $View -Name 'OpenHeading').Text = "Open findings ($(@($row.Open).Count))"
    if (@($row.Open).Count -eq 0) { $null = $openPanel.Children.Add((New-HLAText -Text 'None in the latest run of each check.' -Style 'Muted')) }
    foreach ($item in $row.Open) {
        # A check that could not run, or a STOP finding you overrode, cannot be acknowledged.
        $buttons = @()
        if ($item.Level -notin 'Gap', 'Overridden') {
            $button = New-HLAPlainButton -Text 'Acknowledge...' -Tag @{ Key = $item.Key; Title = $item.Title; View = $View }
            $button.Add_Click({ Invoke-HLAAcknowledgeButton -Target $this.Tag })
            Register-HLARunButton -Button $button -LocalOnly
            if ($target) { $button.Visibility = 'Collapsed' }
            $buttons = @($button)
        }
        $label = switch ($item.Level) { 'Red' { 'RED' } 'Overridden' { 'STOP - OVERRIDDEN BY YOU' } 'Gap' { 'NOT CHECKED' } default { 'AMBER' } }
        $lines = @($item.Detail, $(if ($item.Advice) { "What to do: $($item.Advice)" }), $item.Override, "From: $($item.From)")
        $null = $openPanel.Children.Add((New-HLADashboardItem -Level $item.Level -Label $label -Title $item.Title -Lines $lines -Buttons $buttons))
    }

    $ackPanel = Get-HLAControl -Root $View -Name 'AckPanel'
    $ackPanel.Children.Clear()
    $ackVisible = if (@($row.Acknowledged).Count -gt 0) { 'Visible' } else { 'Collapsed' }
    (Get-HLAControl -Root $View -Name 'AckHeading').Visibility = $ackVisible
    foreach ($item in $row.Acknowledged) {
        $button = New-HLAPlainButton -Text 'Count it again' -Tag @{ Key = $item.Key; Undo = $true; View = $View }
        $button.Add_Click({ Invoke-HLAAcknowledgeButton -Target $this.Tag })
        Register-HLARunButton -Button $button -LocalOnly
        if ($target) { $button.Visibility = 'Collapsed' }
        $lines = @("Acknowledged $($item.When): $($item.Reason)", "From: $($item.From)")
        $null = $ackPanel.Children.Add((New-HLADashboardItem -Level 'None' -Label 'ACKNOWLEDGED' -Title $item.Title -Lines $lines -Buttons $button))
    }

    $recentPanel = Get-HLAControl -Root $View -Name 'RecentPanel'
    $recentPanel.Children.Clear()
    if (@($row.Recent).Count -eq 0) { $null = $recentPanel.Children.Add((New-HLAText -Text 'No reports in this period.' -Style 'Muted')) }
    foreach ($report in $row.Recent) {
        $buttons = @()
        if ($report.TextPath) {
            $button = New-HLAPlainButton -Text 'Open text report' -Tag $report.TextPath
            $button.Add_Click({ Open-HLAReport -Path ([string]$this.Tag) })
            $buttons = @($button)
        }
        $title = "$($report.When)   $($report.Command)   $($report.Target)".TrimEnd()
        $null = $recentPanel.Children.Add((New-HLADashboardItem -Level $report.Level -Label $report.Verdict -Title $title -Lines @($report.Summary) -Buttons $buttons))
    }
}

function Invoke-HLAAcknowledgeButton {
    <#
    .SYNOPSIS
        Acknowledge an open finding (after asking why), or count it again.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Target
    )

    try {
        if ($Target['Undo']) { $call = ConvertTo-HLAAcknowledgeCall -Key $Target.Key -Undo }
        else {
            $owner = if ($null -ne $script:HLAState) { $script:HLAState.Window } else { $null }
            $reason = Show-HLAReasonDialog -Heading 'Acknowledge this finding?' -Subject $Target.Title -Owner $owner `
                -GivesUp 'The dashboard banner no longer reminds you of it. The reports are not changed, and the checks, the weekly review and its alert email ignore this. A red finding is acknowledged for that one report only.'
            if (-not $reason) { return }
            $call = ConvertTo-HLAAcknowledgeCall -Key $Target.Key -Reason $reason
        }
        Invoke-HLAUiTask -Call $call -Title 'Dashboard'
    }
    catch { Set-HLAStatus -Text $_.Exception.Message }
}

function New-HLADashboardScreen {
    <#
    .SYNOPSIS
        Builds the Dashboard screen and wires its three buttons.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param()

    $view = Import-HLAXaml -Name 'Dashboard'
    $refresh = Get-HLAControl -Root $view -Name 'RefreshButton'
    $refresh.Tag = $view
    $refresh.Add_Click({
            try { Update-HLADashboardScreen -View $this.Tag; Set-HLAStatus -Text 'Dashboard refreshed.' }
            catch { Set-HLAStatus -Text "The dashboard could not be refreshed: $($_.Exception.Message)" }
        })

    foreach ($pair in @(@('FirstRepoButton', 'check-repo'), @('FirstInstallerButton', 'check-installer'), @('FirstPcButton', 'scan-system'))) {
        $first = Get-HLAControl -Root $view -Name $pair[0]
        $first.Tag = $pair[1]
        $first.Add_Click({
                try { $null = Show-HLATask -TaskId ([string]$this.Tag) }
                catch { Set-HLAStatus -Text "That could not be opened: $($_.Exception.Message)" }
            })
    }

    $scan = Get-HLAControl -Root $view -Name 'QuickScanButton'
    $scan.Tag = Get-HLAControl -Root $view -Name 'ScanResultHost'
    $scan.Add_Click({
            try {
                $task = $script:HLAState.Catalog | Where-Object { $_.Id -eq 'scan-system' }
                $call = ConvertTo-HLATaskCall -Task $task -Values @{ Depth = 'Quick' }
                $this.Tag.Tag = @{ Task = $task; Call = $call }
                Invoke-HLAUiTask -Call $call -Title 'Quick scan' -ResultHost $this.Tag
            }
            catch { Set-HLAStatus -Text $_.Exception.Message }
        })
    Register-HLARunButton -Button $scan

    $html = Get-HLAControl -Root $view -Name 'HtmlButton'
    $html.Add_Click({
            try {
                Invoke-HLAUiTask -Title 'Open HTML dashboard' -Call ([pscustomobject]@{ TaskId = 'dashboard'; Function = 'Show-HLDashboard'; Parameters = @{ PassThru = $true } })
            }
            catch { Set-HLAStatus -Text $_.Exception.Message }
        })
    Register-HLARunButton -Button $html -LocalOnly

    Update-HLADashboardScreen -View $view
    $view
}
