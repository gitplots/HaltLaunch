# Showing what a task found. Everything here comes from a run or a saved report and may hold
# text written by strangers (file names, README quotes, command lines), so it is only ever
# put into Text properties, never parsed, linked or run.

function Get-HLAVerdictLook {
    <#
    .SYNOPSIS
        The word and the colour for a verdict or a finding's severity.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$Name
    )

    switch ($Name) {
        { $_ -in 'Go', 'Green' } { return [pscustomobject]@{ Word = 'GO'; Strong = 'GoBrush'; Soft = 'GoSoft' } }
        { $_ -in 'Caution', 'Amber' } { return [pscustomobject]@{ Word = 'CAUTION'; Strong = 'CautionBrush'; Soft = 'CautionSoft' } }
        { $_ -in 'Incomplete', 'Gap' } { return [pscustomobject]@{ Word = 'INCOMPLETE'; Strong = 'IncompleteBrush'; Soft = 'IncompleteSoft' } }
        { $_ -in 'Stop', 'Red', 'Overridden' } { return [pscustomobject]@{ Word = 'STOP'; Strong = 'StopBrush'; Soft = 'StopSoft' } }
        default { return [pscustomobject]@{ Word = ''; Strong = 'NeutralBrush'; Soft = 'NeutralSoft' } }
    }
}

function ConvertTo-HLASafeText {
    <#
    .SYNOPSIS
        The module's own ConvertTo-HLSafeText (private to the module, reached the way the
        app reaches its other internals), so the cleaning rules live in one place.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Text,
        [int]$MaxLength = 2000,
        [switch]$SingleLine
    )

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { throw 'The HaltLaunch module is not loaded.' }
    & $module { param($t, $m, $s) ConvertTo-HLSafeText -Text $t -MaxLength $m -SingleLine:$s } $Text $MaxLength ([bool]$SingleLine)
}

function ConvertTo-HLACleanRemoteItem {
    <#
    .SYNOPSIS
        A copy of a result (from a VM or from this PC) whose findings have clean Title, Detail and Advice.
        Anything that is not a finding or a result with findings is returned unchanged.
    #>
    [CmdletBinding()]
    param(
        $Item
    )

    if ($null -eq $Item) { return $null }
    $clean = {
        param($f)
        $copy = [ordered]@{}
        foreach ($p in $f.PSObject.Properties) { $copy[$p.Name] = $p.Value }
        if ($copy.Contains('Title')) { $copy['Title'] = ConvertTo-HLASafeText -Text ([string]$copy['Title']) -SingleLine }
        if ($copy.Contains('Detail')) { $copy['Detail'] = ConvertTo-HLASafeText -Text ([string]$copy['Detail']) -MaxLength 4000 }
        if ($copy.Contains('Advice')) { $copy['Advice'] = ConvertTo-HLASafeText -Text ([string]$copy['Advice']) }
        foreach ($name in 'AcceptedOn', 'AcceptedReason', 'OverrideReason', 'OverrideMade', 'OverrideExpires') {
            if ($copy.Contains($name)) { $copy[$name] = ConvertTo-HLASafeText -Text ([string]$copy[$name]) -SingleLine }
        }
        # The facts "about this item" are text written by the item (and may come from another PC): cleaned again, known labels only.
        foreach ($name in @($copy.Keys | Where-Object { $_ -ieq 'about' })) {
            $facts = @(Get-HLAAboutLine -Finding $f)
            $copy.Remove($name)
            if ($facts.Count -gt 0) { $copy['About'] = $facts }
        }
        [pscustomobject]$copy
    }
    if ($null -ne $Item.PSObject.Properties['Findings']) {
        $copy = [ordered]@{}
        foreach ($p in $Item.PSObject.Properties) { $copy[$p.Name] = $p.Value }
        foreach ($name in 'Verdict', 'Summary', 'Target') {
            if ($copy.Contains($name)) { $copy[$name] = ConvertTo-HLASafeText -Text ([string]$copy[$name]) -SingleLine }
        }
        $copy['Findings'] = @(@($Item.Findings) | Where-Object { $null -ne $_ } | ForEach-Object { & $clean $_ })
        return [pscustomobject]$copy
    }
    if ($null -ne $Item.PSObject.Properties['Severity'] -and $null -ne $Item.PSObject.Properties['Title']) { return (& $clean $Item) }
    $Item
}

function Get-HLAAboutLine {
    <#
    .SYNOPSIS
        The facts "about this item" of a finding as clean Label and Text pairs (the module decides which
        labels are allowed and cleans the text again). Nothing for a Green finding or a finding without facts.
    #>
    [CmdletBinding()]
    param(
        $Finding
    )

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module -or $null -eq $Finding) { return }
    & $module { param($f) Get-HLAboutLine -Finding $f } $Finding
}

function New-HLAReadOnlyText {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory control only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.TextBox])]
    param(
        [AllowEmptyString()] [string]$Text = '',
        [switch]$Monospace
    )

    $box = New-Object System.Windows.Controls.TextBox
    $box.Style = [System.Windows.Application]::Current.FindResource('ReadOnlyText')
    $box.Text = $Text
    if ($Monospace) { $box.FontFamily = 'Consolas'; $box.FontSize = 12 }
    $box
}

function New-HLAFindingRow {
    <#
    .SYNOPSIS
        One finding: its level in words, the title, the detail and what to do.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] $Finding,
        # The task the finding came from; with it, findings that can be accepted get a button.
        [pscustomobject]$Task,
        [System.Windows.Controls.ContentControl]$ResultHost
    )

    $severity = Get-HLAProperty $Finding 'Severity'
    $look = Get-HLAVerdictLook -Name $severity
    $word = switch ($severity) { 'Red' { 'RED' } 'Gap' { 'NOT CHECKED' } 'Amber' { 'AMBER' } 'Green' { 'OK' } 'Accepted' { 'ACCEPTED' } 'Overridden' { 'STOP - OVERRIDDEN BY YOU' } default { 'INFO' } }

    $row = New-Object System.Windows.Controls.Border
    $row.BorderThickness = '4,0,0,0'
    $row.BorderBrush = Get-HLABrush -Name $look.Strong
    $row.Background = Get-HLABrush -Name $look.Soft
    $row.Padding = '10,7,10,7'
    $row.Margin = '0,0,0,6'
    $panel = New-Object System.Windows.Controls.StackPanel
    $row.Child = $panel

    $tag = New-HLAText -Text $word -Style 'Muted'
    $tag.FontWeight = 'Bold'
    $tag.Foreground = Get-HLABrush -Name $look.Strong
    $null = $panel.Children.Add($tag)

    $title = New-HLAReadOnlyText -Text (Get-HLAProperty $Finding 'Title')
    $title.FontWeight = 'SemiBold'
    $title.FontSize = 13.5
    $null = $panel.Children.Add($title)

    $detail = Get-HLAProperty $Finding 'Detail'
    if ($detail) { $null = $panel.Children.Add((New-HLAReadOnlyText -Text $detail)) }
    foreach ($fact in @(Get-HLAAboutLine -Finding $Finding)) { $null = $panel.Children.Add((New-HLAReadOnlyText -Text "$($fact.Label): $($fact.Text)")) }
    if ($severity -eq 'Accepted') {
        $null = $panel.Children.Add((New-HLAReadOnlyText -Text "Accepted $(Get-HLAProperty $Finding 'AcceptedOn'): $(Get-HLAProperty $Finding 'AcceptedReason')"))
    }
    else {
        $advice = Get-HLAProperty $Finding 'Advice'
        if ($advice) { $null = $panel.Children.Add((New-HLAReadOnlyText -Text "What to do: $advice")) }
        if ($severity -eq 'Overridden') {
            $until = Get-HLAProperty $Finding 'OverrideExpires'
            $null = $panel.Children.Add((New-HLAReadOnlyText -Text "Overridden by you on $(Get-HLAProperty $Finding 'OverrideMade')$(if ($until) { " until $until" }): $(Get-HLAProperty $Finding 'OverrideReason')"))
        }
    }
    # Accepting is kept on this PC only, so it is not offered for a run inside a VM.
    $action = if ($null -ne $Task -and -not (Get-HLATarget)) { Get-HLAFindingAction -Task $Task -Finding $Finding } else { '' }
    # Override and its removal repeat the call that made this result; without that call there is nothing to repeat.
    if ($action -in 'Override', 'RemoveOverride') {
        $lastCall = if ($null -ne $ResultHost -and $ResultHost.Tag -is [hashtable] -and $ResultHost.Tag.ContainsKey('Call')) { $ResultHost.Tag.Call } else { $null }
        if ($null -eq $lastCall) { $action = '' }
    }
    if ($action) {
        $button = New-Object System.Windows.Controls.Button
        $button.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
        $button.Content = switch ($action) { 'Accept' { 'Accept this finding...' } 'Override' { 'Override at my own risk...' } 'RemoveOverride' { 'Remove the override' } default { 'Stop accepting' } }
        $button.HorizontalAlignment = 'Left'
        $button.Margin = '0,6,0,0'
        $button.Tag = @{ Task = $Task; Finding = $Finding; Action = $action; ResultHost = $ResultHost }
        $button.Add_Click({ Invoke-HLAFindingButton -Target $this.Tag })
        Register-HLARunButton -Button $button -LocalOnly
        $null = $panel.Children.Add($button)
    }
    # A finding about a file on this PC that is to be scanned by hand: show the file, selected, in File Explorer.
    $show = Get-HLAProperty $Finding 'ShowInExplorer'
    if ($show -and -not (Get-HLATarget)) {
        $reveal = New-Object System.Windows.Controls.Button
        $reveal.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
        $reveal.Content = 'Show in File Explorer'
        $reveal.HorizontalAlignment = 'Left'
        $reveal.Margin = '0,6,0,0'
        $reveal.Tag = $show
        [System.Windows.Automation.AutomationProperties]::SetName($reveal, 'Show the file in File Explorer, to scan it with your antivirus')
        $reveal.Add_Click({
                try { Show-HLAInExplorer -Path ([string]$this.Tag) }
                catch { Set-HLAStatus -Text "File Explorer could not be opened: $($_.Exception.Message)" }
            })
        $null = $panel.Children.Add($reveal)
    }
    $row.Tag = @{ Panel = $panel; Finding = $Finding }
    $row
}

function Get-HLAExplorerSelectArgument {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    '/select,"{0}"' -f $Path
}

function Start-HLAExplorerSelect {
    <#
    .SYNOPSIS
        Opens File Explorer with one file or folder selected. Nothing is opened or run.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a File Explorer window that only shows the file; nothing is changed.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList (Get-HLAExplorerSelectArgument -Path $Path)
}

function Show-HLAInExplorer {
    <#
    .SYNOPSIS
        Shows a file or folder, selected, in File Explorer so the user can right-click it and scan it
        with their own antivirus. HaltLaunch does not drive the antivirus. Only a full path that exists
        and has no quote in it is passed on.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Path
    )

    $full = ''
    try { if ($Path -and [System.IO.Path]::IsPathRooted($Path) -and -not $Path.Contains('"')) { $full = [System.IO.Path]::GetFullPath($Path) } } catch { $full = '' }
    if (-not $full) { Set-HLAStatus -Text 'That is not a full path on this PC, so File Explorer was not opened.'; return }
    if (-not (Test-Path -LiteralPath $full)) {
        Set-HLAStatus -Text 'That file is not there any more, so File Explorer was not opened. If you did not move it, your antivirus may have removed it: look in its quarantine or history.'
        return
    }
    Start-HLAExplorerSelect -Path $full
    Set-HLAStatus -Text "File Explorer opened with it selected. Right-click it and choose the scan entry of your antivirus (on Windows 11 it can be under 'Show more options'). Do not double-click it."
}

function New-HLACoverageBlock {
    <#
    .SYNOPSIS
        The "this check left something out" notice of a result: the sentence in bold, and a Set up
        button for each add-on it names (only add-ons the catalog knows).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [object[]]$Finding
    )

    $look = Get-HLAVerdictLook -Name 'Amber'
    $row = New-Object System.Windows.Controls.Border
    $row.BorderThickness = '4,0,0,0'
    $row.BorderBrush = Get-HLABrush -Name $look.Strong
    $row.Background = Get-HLABrush -Name $look.Soft
    $row.Padding = '10,7,10,7'
    $row.Margin = '0,0,0,6'
    $panel = New-Object System.Windows.Controls.StackPanel
    $row.Child = $panel

    $titles = @($Finding | ForEach-Object { Get-HLAProperty $_ 'Title' } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($title in $titles) {
        $text = New-HLAReadOnlyText -Text $title
        $text.FontWeight = 'Bold'
        $text.FontSize = 13.5
        $null = $panel.Children.Add($text)
    }

    $records = @(Get-HLAAddonRecord)
    $bar = New-Object System.Windows.Controls.WrapPanel
    $bar.Margin = '0,6,0,0'
    $seen = @{}
    foreach ($f in $Finding) {
        $property = $f.PSObject.Properties['CoverageAddons']
        if ($null -eq $property) { continue }
        foreach ($id in @($property.Value | Where-Object { $_ })) {
            $id = [string]$id
            if ($seen.ContainsKey($id) -or $id -notmatch '^[a-z0-9-]+$') { continue }
            $record = $records | Where-Object { [string]$_.id -eq $id } | Select-Object -First 1
            if ($null -eq $record) { continue }
            $seen[$id] = $true
            $null = $bar.Children.Add((New-HLASetUpButton -Id $id -Name ([string]$record.name)))
        }
    }
    if ($bar.Children.Count -gt 0) { $null = $panel.Children.Add($bar) }
    $row.Tag = @{ Coverage = $true; Panel = $panel; Finding = $Finding[0] }
    $row
}

function Set-HLAResultView {
    <#
    .SYNOPSIS
        Fills a result view from a finished task.
    .DESCRIPTION
        A task that failed is shown as COULD NOT RUN, never as a verdict. A task that
        finished without giving a verdict is shown as DONE with what it printed.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View,
        [Parameter(Mandatory = $true)] [pscustomobject]$Outcome,
        [AllowEmptyCollection()] [string[]]$Log = @(),
        [pscustomobject]$Task,
        [System.Windows.Controls.ContentControl]$ResultHost
    )

    $band = Get-HLAControl -Root $View -Name 'VerdictBand'
    $wordBlock = Get-HLAControl -Root $View -Name 'VerdictWord'
    $summary = Get-HLAControl -Root $View -Name 'SummaryText'
    $panel = Get-HLAControl -Root $View -Name 'FindingsPanel'
    $openText = Get-HLAControl -Root $View -Name 'OpenTextButton'
    $openFolder = Get-HLAControl -Root $View -Name 'OpenFolderButton'
    $openOutput = Get-HLAControl -Root $View -Name 'OpenOutputButton'
    $panel.Children.Clear()
    $openText.Visibility = 'Collapsed'
    $openFolder.Visibility = 'Collapsed'
    $openOutput.Visibility = 'Collapsed'

    # A result from a VM never gets Accept buttons: accepting is kept on this PC, and a yes
    # here must not act on an id the VM supplied (whatever "Run on" says by now).
    $isRemote = [string](Get-HLAProperty $Outcome 'Remote') -eq 'True'
    if ($isRemote) { $Task = $null }
    # What the VM said (the error and every log line) is VM text too.
    if ($isRemote) {
        $Log = @(@($Log) | ForEach-Object { ConvertTo-HLASafeText -Text ([string]$_) -SingleLine })
        $Outcome = [pscustomobject]@{ Kind = $Outcome.Kind; Succeeded = $Outcome.Succeeded; Stopped = $Outcome.Stopped; Remote = $Outcome.Remote; Result = $Outcome.Result; Error = (ConvertTo-HLASafeText -Text ([string]$Outcome.Error)) }
    }
    $remoteNote = if ($isRemote) { "`r`nThis ran inside the virtual machine. Questions were answered No on the VM." } else { '' }
    if (-not $Outcome.Succeeded) {
        $band.Background = Get-HLABrush -Name 'NeutralBrush'
        $wordBlock.Text = if ($Outcome.Stopped) { 'STOPPED' } else { 'COULD NOT RUN' }
        $summary.Text = [string]$Outcome.Error
        if (@($Log).Count -gt 0) { $null = $panel.Children.Add((New-HLAReadOnlyText -Text (@($Log) -join "`r`n") -Monospace)) }
        return
    }

    # Every result is cleaned here before it is shown: text from a VM was written there, and a
    # local title can be changed after New-HLFinding cleaned it. Cleaning clean text changes nothing.
    $items = @(@($Outcome.Result) | ForEach-Object { ConvertTo-HLACleanRemoteItem -Item $_ })

    # Several results (for example check-model for every model) are shown one after another.
    $results = @($items | Where-Object { $null -ne $_ -and (Get-HLAProperty $_ 'Verdict') })
    if ($results.Count -eq 0) {
        # A command that gives findings but no verdict (Test-HLSafeChain): show the findings
        # under the colour of the worst one.
        $bare = @($items | Where-Object { $null -ne $_ -and (Get-HLAProperty $_ 'Severity') -and (Get-HLAProperty $_ 'Title') })
        if ($bare.Count -gt 0) {
            $red = @($bare | Where-Object { $_.Severity -eq 'Red' }).Count
            $gap = @($bare | Where-Object { $_.Severity -eq 'Gap' }).Count
            $amber = @($bare | Where-Object { $_.Severity -eq 'Amber' }).Count
            $overridden = @($bare | Where-Object { $_.Severity -eq 'Overridden' }).Count
            $level = if ($red -gt 0) { 'Stop' } elseif ($gap -gt 0) { 'Incomplete' } elseif ($amber -gt 0 -or $overridden -gt 0) { 'Caution' } else { 'Go' }
            $look = Get-HLAVerdictLook -Name $level
            $band.Background = Get-HLABrush -Name $look.Strong
            $wordBlock.Text = $look.Word
            $summary.Text = "$($bare.Count) result(s): $red red, $(if ($overridden -gt 0) { "$overridden overridden by you, " })$gap not checked, $amber amber. No report file is written for this test.$remoteNote"
            foreach ($severity in @('Red', 'Overridden', 'Gap', 'Amber', 'Accepted', 'Info', 'Green')) {
                foreach ($finding in @($bare | Where-Object { $_.Severity -eq $severity })) {
                    $null = $panel.Children.Add((New-HLAFindingRow -Finding $finding))
                }
            }
            return
        }
        $band.Background = Get-HLABrush -Name 'NeutralBrush'
        $wordBlock.Text = 'DONE'
        $summary.Text = 'Finished. This task gives no Go / Caution / Stop verdict.' + $remoteNote
        $text = @($Log) -join "`r`n"
        if ($text) { $null = $panel.Children.Add((New-HLAReadOnlyText -Text $text -Monospace)) }
        return
    }

    $worst = 'Go'
    foreach ($r in $results) {
        $v = Get-HLAProperty $r 'Verdict'
        if ($v -eq 'Stop') { $worst = 'Stop' }
        elseif ($v -eq 'Incomplete' -and $worst -ne 'Stop') { $worst = 'Incomplete' }
        elseif ($v -eq 'Caution' -and $worst -notin 'Stop', 'Incomplete') { $worst = 'Caution' }
        elseif (@('Go', 'Caution', 'Incomplete', 'Stop') -notcontains $v -and $worst -eq 'Go') { $worst = 'Caution' }
    }
    $look = Get-HLAVerdictLook -Name $worst
    $band.Background = Get-HLABrush -Name $look.Strong
    $wordBlock.Text = $look.Word
    $summary.Text = ((@($results | ForEach-Object { Get-HLAProperty $_ 'Summary' }) | Select-Object -Unique) -join "`r`n") + $remoteNote

    # The notice that says a check left something out (source Coverage). On this PC it is shown first, in
    # bold, with a Set up button per add-on, and the word says "(basic check)". The colour stays the verdict's.
    # A result from a VM is shown as the VM said it: its add-ons are not this PC's, so no buttons and no label.
    $notices = @()
    if (-not $isRemote) {
        $notices = @(foreach ($r in $results) {
                if ($null -ne $r.PSObject.Properties['Findings']) { @($r.Findings | Where-Object { $null -ne $_ -and (Get-HLAProperty $_ 'Source') -eq 'Coverage' -and (Get-HLAProperty $_ 'Id') -eq 'basic-check' }) }
            })
    }
    if ($notices.Count -gt 0) {
        $wordBlock.Text = "$($look.Word) (basic check)"
        $null = $panel.Children.Add((New-HLACoverageBlock -Finding $notices))
    }

    foreach ($r in $results) {
        $findings = @()
        if ($null -ne $r.PSObject.Properties['Findings']) { $findings = @($r.Findings | Where-Object { $null -ne $_ }) }
        if ($notices.Count -gt 0) { $findings = @($findings | Where-Object { -not ((Get-HLAProperty $_ 'Source') -eq 'Coverage' -and (Get-HLAProperty $_ 'Id') -eq 'basic-check') }) }
        foreach ($severity in @('Red', 'Overridden', 'Gap', 'Amber', 'Accepted', 'Info', 'Green')) {
            foreach ($finding in @($findings | Where-Object { (Get-HLAProperty $_ 'Severity') -eq $severity })) {
                $null = $panel.Children.Add((New-HLAFindingRow -Finding $finding -Task $Task -ResultHost $ResultHost))
            }
        }
    }

    $outputFolder = Get-HLAProperty $results[0] 'OutputFolder'
    if ($outputFolder) {
        $openOutput.Tag = $outputFolder
        $openOutput.Visibility = 'Visible'
        $openOutput.Add_Click({ Open-HLAOutputFolder -Path ([string]$this.Tag) })
    }

    $textPath = Get-HLAProperty $results[0] 'TextPath'
    if ($textPath) {
        $openText.Tag = $textPath
        $openFolder.Tag = $textPath
        $openText.Visibility = 'Visible'
        $openFolder.Visibility = 'Visible'
        $openText.Add_Click({ Open-HLAReport -Path ([string]$this.Tag) })
        $openFolder.Add_Click({ Open-HLAReport -Path ([string]$this.Tag) -Folder })
    }
}

function Show-HLAReasonDialog {
    <#
    .SYNOPSIS
        Asks for the reason for a decision and says what the decision gives up. Returns the
        reason, or '' when the user cancelled.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Heading,
        [AllowEmptyString()] [string]$Subject = '',
        [Parameter(Mandatory = $true)] [string]$GivesUp,
        [System.Windows.Window]$Owner
    )

    $dialog = Import-HLAXaml -Name 'ReasonDialog'
    if ($null -ne $Owner -and $Owner.IsVisible) { $dialog.Owner = $Owner }
    (Get-HLAControl -Root $dialog -Name 'HeadingText').Text = $Heading
    (Get-HLAControl -Root $dialog -Name 'SubjectText').Text = $Subject
    (Get-HLAControl -Root $dialog -Name 'GivesUpText').Text = $GivesUp
    $dialog.Tag = ''
    (Get-HLAControl -Root $dialog -Name 'OkButton').Add_Click({
            $window = [System.Windows.Window]::GetWindow($this)
            $reason = $window.FindName('ReasonBox').Text.Trim()
            if (-not $reason) {
                $problem = $window.FindName('ProblemText')
                $problem.Text = 'A reason is needed.'
                $problem.Visibility = 'Visible'
                return
            }
            $window.Tag = $reason
            $window.Close()
        })
    $null = $dialog.ShowDialog()
    [string]$dialog.Tag
}

function Invoke-HLAFindingButton {
    <#
    .SYNOPSIS
        Accept (after asking for the reason) or stop accepting a finding, by running the
        command again with -Accept / -Unaccept; or override a STOP finding at your own risk (after the
        reason, and then the command's own typed question) or remove an override, by repeating the
        task's last call with -Override / -RemoveOverride. The fresh result replaces the old one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Target
    )

    try {
        $reason = ''
        $owner = if ($null -ne $script:HLAState) { $script:HLAState.Window } else { $null }
        $lastCall = $null
        if ($Target.Action -in 'Override', 'RemoveOverride') {
            # Overriding is kept on this PC only, and repeats the call that made this result.
            if (Get-HLATarget) { Set-HLAStatus -Text 'An override is kept on this PC only. Choose "This PC" under "Run on" first.'; return }
            $host1 = $Target.ResultHost
            if ($null -ne $host1 -and $host1.Tag -is [hashtable] -and $host1.Tag.ContainsKey('Call')) { $lastCall = $host1.Tag.Call }
            if ($null -eq $lastCall) { Set-HLAStatus -Text 'There is no earlier run to repeat. Run the check again first.'; return }
        }
        if ($Target.Action -eq 'Accept') {
            $reason = Show-HLAReasonDialog -Heading 'Accept this finding?' -Subject (Get-HLAProperty $Target.Finding 'Title') -Owner $owner `
                -GivesUp 'It is still listed in every report, marked ACCEPTED with your reason, but it stops counting towards the verdict. So it will no longer turn a result to CAUTION.'
            if (-not $reason) { return }
        }
        if ($Target.Action -eq 'Override') {
            # The same call, built first, so the person is told before they commit what it will leave out.
            $preview = ConvertTo-HLAFindingActionCall -Task $Target.Task -Finding $Target.Finding -Action Override -Reason 'preview' -Call $lastCall
            $givesUp = 'HaltLaunch says STOP for a reason. If you override it, this result shows CAUTION instead of STOP and HaltLaunch lets you go on after one more question, where you type "I accept the risk". If the finding is right, you can be harmed. It lasts for the OverrideDays setting, or until this content changes, and you can end it on the Settings screen.'
            if ($preview.Note) { $givesUp += " $($preview.Note)" }
            $reason = Show-HLAReasonDialog -Heading 'Override this STOP finding at your own risk?' -Subject (Get-HLAProperty $Target.Finding 'Title') -Owner $owner -GivesUp $givesUp
            if (-not $reason) { return }
        }
        $call = ConvertTo-HLAFindingActionCall -Task $Target.Task -Finding $Target.Finding -Action $Target.Action -Reason $reason -Call $lastCall
        $title = switch ($Target.Action) { 'Override' { "$($Target.Task.Title) (override)" } 'RemoveOverride' { "$($Target.Task.Title) (remove override)" } default { "$($Target.Task.Title) ($($Target.Action.ToLowerInvariant()))" } }
        Invoke-HLAUiTask -Call $call -Title $title -ResultHost $Target.ResultHost
        if ($call.PSObject.Properties['Note'] -and $call.Note) { Set-HLAStatus -Text "Running: $title ... $($call.Note)" }
    }
    catch { Set-HLAStatus -Text $_.Exception.Message }
}

function Test-HLAReportPath {
    <#
    .SYNOPSIS
        $true only for an existing .txt, .json or .html file under the report folder or one
        of the folders beside it (SecurityReviews_<name>). Nothing else is ever opened.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowEmptyString()] [string]$Path,
        [string]$ReportRoot = (Get-HLAReportBase)
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { $full = [System.IO.Path]::GetFullPath($Path) } catch { return $false }
    $root = [System.IO.Path]::GetFullPath($ReportRoot).TrimEnd('\')
    $inside = $full.StartsWith("$root\", [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith("${root}_", [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $inside) { return $false }
    if (@('.txt', '.json', '.html') -notcontains [System.IO.Path]::GetExtension($full).ToLowerInvariant()) { return $false }
    return (Test-Path -LiteralPath $full -PathType Leaf)
}

function Test-HLAOutputFolder {
    <#
    .SYNOPSIS
        $true only for an existing folder under the report folder (or one beside it).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowEmptyString()] [string]$Path,
        [string]$ReportRoot = (Get-HLAReportBase)
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { $full = [System.IO.Path]::GetFullPath($Path) } catch { return $false }
    $root = [System.IO.Path]::GetFullPath($ReportRoot).TrimEnd('\')
    $inside = $full.StartsWith("$root\", [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith("${root}_", [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $inside) { return $false }
    return (Test-Path -LiteralPath $full -PathType Container)
}

function Open-HLAOutputFolder {
    <#
    .SYNOPSIS
        Opens a sandbox output folder in File Explorer. It only shows the files; nothing in
        it is opened or run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Path
    )

    if (-not (Test-HLAOutputFolder -Path $Path)) {
        Set-HLAStatus -Text 'That output folder is not in the reports folder any more, so it was not opened.'
        return
    }
    Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"{0}"' -f [System.IO.Path]::GetFullPath($Path))
    Set-HLAStatus -Text 'Output folder opened. Treat what the sandbox wrote there as untrusted: look, do not run.'
}

function Open-HLAReport {
    <#
    .SYNOPSIS
        Opens a saved text report in Notepad, or its folder in File Explorer.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Path,
        [switch]$Folder
    )

    if (-not (Test-HLAReportPath -Path $Path)) {
        Set-HLAStatus -Text 'That report is not in the reports folder any more, so it was not opened.'
        return
    }
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($Folder) { Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"{0}"' -f (Split-Path -Parent $full)) }
    else { Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\notepad.exe') -ArgumentList ('"{0}"' -f $full) }
}
