# Screens that are made from the task catalog: one card per task, one field per input.

function New-HLATaskForm {
    <#
    .SYNOPSIS
        The fields for one task. The returned panel's Tag holds Controls (by input name),
        Rows (by input name) and the Task.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.StackPanel])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task
    )

    $form = New-Object System.Windows.Controls.StackPanel
    $controls = @{}
    $rows = @{}
    $form.Tag = @{ Controls = $controls; Rows = $rows; Task = $Task }

    foreach ($in in $Task.Inputs) {
        $row = New-Object System.Windows.Controls.StackPanel
        $control = $null
        switch ($in.Kind) {
            'Switch' {
                $control = New-Object System.Windows.Controls.CheckBox
                $control.Content = $in.Label
                $control.IsChecked = [bool]$in.Default
                $control.Tag = $form
                $control.Add_Checked({ Update-HLATaskFormVisibility -Form $this.Tag })
                $control.Add_Unchecked({ Update-HLATaskFormVisibility -Form $this.Tag })
                $null = $row.Children.Add($control)
            }
            'Choice' {
                $null = $row.Children.Add((New-HLAText -Text $in.Label -Style 'FieldLabel'))
                $control = New-Object System.Windows.Controls.ComboBox
                $control.DisplayMemberPath = 'Label'
                $control.SelectedValuePath = 'Value'
                $control.ItemsSource = @($in.Choices)
                $control.HorizontalAlignment = 'Left'
                $control.MinWidth = 280
                $control.SelectedValue = if ($null -ne $in.Default) { [string]$in.Default } else { $in.Choices[0].Value }
                $control.Tag = $form
                $control.Add_SelectionChanged({ Update-HLATaskFormVisibility -Form $this.Tag })
                $null = $row.Children.Add($control)
            }
            { $_ -in 'Folder', 'File', 'Path' } {
                $null = $row.Children.Add((New-HLAText -Text $in.Label -Style 'FieldLabel'))
                $dock = New-Object System.Windows.Controls.DockPanel
                $control = New-Object System.Windows.Controls.TextBox
                # A field that takes a file or a folder gets a button for each.
                $buttons = switch ($in.Kind) {
                    'Folder' { , @(@{ Kind = 'Folder'; Text = 'Browse...' }) }
                    'File' { , @(@{ Kind = 'File'; Text = 'Browse...' }) }
                    default { , @(@{ Kind = 'Folder'; Text = 'Folder...' }, @{ Kind = 'File'; Text = 'File...' }) }
                }
                foreach ($b in $buttons) {
                    $browse = New-Object System.Windows.Controls.Button
                    $browse.Content = $b.Text
                    $browse.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
                    $browse.Margin = '8,0,0,0'
                    [System.Windows.Controls.DockPanel]::SetDock($browse, 'Right')
                    $browse.Tag = @{ Box = $control; Kind = $b.Kind; Label = $in.Label }
                    [System.Windows.Automation.AutomationProperties]::SetName($browse, "Browse for $($in.Label) ($($b.Kind.ToLowerInvariant()))")
                    $browse.Add_Click({ Invoke-HLABrowse -Target $this.Tag })
                    $null = $dock.Children.Add($browse)
                }
                $null = $dock.Children.Add($control)
                $null = $row.Children.Add($dock)
            }
            { $_ -eq 'Text' -and $in.Suggest } {
                $null = $row.Children.Add((New-HLAText -Text $in.Label -Style 'FieldLabel'))
                $control = New-Object System.Windows.Controls.ComboBox
                $control.IsEditable = $true
                $control.HorizontalAlignment = 'Left'
                $control.MinWidth = 280
                foreach ($name in @(Get-HLASuggestion -Kind $in.Suggest)) { $null = $control.Items.Add([string]$name) }
                $null = $row.Children.Add($control)
            }
            default {
                $null = $row.Children.Add((New-HLAText -Text $in.Label -Style 'FieldLabel'))
                $control = New-Object System.Windows.Controls.TextBox
                if ($in.Kind -eq 'Number') { $control.Width = 120; $control.HorizontalAlignment = 'Left' }
                if ($null -ne $in.Default) { $control.Text = [string]$in.Default }
                # A box that follows a setting starts at what the setting is now.
                if ($in.DefaultSetting) {
                    $current = Get-HLASettingNumber -Name $in.DefaultSetting
                    if ($null -ne $current) { $control.Text = [string]$current }
                }
                $null = $row.Children.Add($control)
            }
        }
        [System.Windows.Automation.AutomationProperties]::SetName($control, $in.Label)
        if ($in.Help) {
            $help = New-HLAText -Text $in.Help -Style 'Muted'
            $help.Margin = '0,3,0,0'
            $null = $row.Children.Add($help)
        }
        $controls[$in.Name] = $control
        $rows[$in.Name] = $row
        $null = $form.Children.Add($row)
    }
    Update-HLATaskFormVisibility -Form $form
    $form
}

function Get-HLAChoiceValue {
    <#
    .SYNOPSIS
        The value of the chosen entry of a drop-down. Read from the chosen item, because
        while a change is being announced the control's own SelectedValue is still the old one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.Controls.ComboBox]$Control
    )

    if ($null -eq $Control.SelectedItem) { return '' }
    [string]$Control.SelectedItem.Value
}

function Read-HLATaskForm {
    <#
    .SYNOPSIS
        The values in a task's fields, by input name: text as typed, switches as $true/$false,
        choices as the chosen value.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.Controls.StackPanel]$Form,
        [Parameter(Mandatory = $true)] [pscustomobject]$Task
    )

    $values = @{}
    foreach ($in in $Task.Inputs) {
        $control = $Form.Tag.Controls[$in.Name]
        $values[$in.Name] = switch ($in.Kind) {
            'Switch' { [bool]$control.IsChecked }
            'Choice' { Get-HLAChoiceValue -Control $control }
            default { [string]$control.Text }
        }
    }
    $values
}

function Update-HLATaskFormVisibility {
    <#
    .SYNOPSIS
        Shows only the fields that count for the choices made so far.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Shows or hides fields on screen only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.Controls.StackPanel]$Form
    )

    $task = $Form.Tag.Task
    # A field is added to the form one at a time, so some may not be there yet.
    $known = @($task.Inputs | Where-Object { $Form.Tag.Controls.ContainsKey($_.Name) })
    $values = @{}
    foreach ($in in $known) {
        if ($in.Kind -eq 'Choice') { $values[$in.Name] = Get-HLAChoiceValue -Control $Form.Tag.Controls[$in.Name] }
        elseif ($in.Kind -eq 'Switch') { $values[$in.Name] = [string][bool]$Form.Tag.Controls[$in.Name].IsChecked }
    }
    foreach ($in in $known) {
        $Form.Tag.Rows[$in.Name].Visibility = if (Test-HLAInputActive -TaskInput $in -Values $values) { 'Visible' } else { 'Collapsed' }
    }
}

function Get-HLAOllamaModelName {
    <#
    .SYNOPSIS
        The names of the Ollama models on this PC, read from the folder listing (nothing is
        asked of Ollama). Empty when there are none or the list cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $module = Get-Module -Name HaltLaunch
        if ($null -eq $module) { return }
        @(& $module { Get-HLOllamaModel } | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    }
    catch { Write-Verbose "The model list could not be read: $($_.Exception.Message)" }
}

function Get-HLASuggestion {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Kind
    )

    switch ($Kind) {
        'OllamaModels' { Get-HLAOllamaModelName }
    }
}

function Invoke-HLABrowse {
    <#
    .SYNOPSIS
        Opens Windows' own folder or file picker and puts the choice in the field.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Target
    )

    if ($Target.Kind -eq 'Folder') {
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = $Target.Label
        $dialog.ShowNewFolderButton = $false
        if ($Target.Box.Text -and (Test-Path -LiteralPath $Target.Box.Text -PathType Container)) { $dialog.SelectedPath = $Target.Box.Text }
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $Target.Box.Text = $dialog.SelectedPath }
        $dialog.Dispose()
    }
    else {
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Title = $Target.Label
        $dialog.CheckFileExists = $true
        if ($dialog.ShowDialog()) { $Target.Box.Text = $dialog.FileName }
    }
}

function New-HLATaskCard {
    <#
    .SYNOPSIS
        One task as a card: what it does, its fields, a banner (what the check will leave out, or
        which add-on the task needs), a Run button, and room for the result. AddonState hands over
        add-on states already read for the whole screen.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $card = New-Object System.Windows.Controls.Border
    $card.Style = [System.Windows.Application]::Current.FindResource('Card')
    $panel = New-Object System.Windows.Controls.StackPanel
    $card.Child = $panel

    $null = $panel.Children.Add((New-HLAText -Text $Task.Title -Style 'CardTitle'))
    $description = New-HLAText -Text $Task.Description -Style 'Muted'
    $description.Margin = '0,3,0,0'
    $null = $panel.Children.Add($description)

    $form = New-HLATaskForm -Task $Task
    $null = $panel.Children.Add($form)

    $problem = New-HLAText -Text '' -Style 'Body'
    $problem.Foreground = Get-HLABrush -Name 'StopBrush'
    $problem.Margin = '0,8,0,0'
    $problem.Visibility = 'Collapsed'
    $null = $panel.Children.Add($problem)

    $banner = New-HLAAddonBanner
    $null = $panel.Children.Add($banner)

    $resultHost = New-Object System.Windows.Controls.ContentControl
    $resultHost.Focusable = $false

    $run = New-Object System.Windows.Controls.Button
    $run.Content = 'Run'
    $run.Style = [System.Windows.Application]::Current.FindResource('PrimaryButton')
    $run.HorizontalAlignment = 'Left'
    $run.Margin = '0,14,0,0'
    [System.Windows.Automation.AutomationProperties]::SetName($run, "Run: $($Task.Title)")
    # The host remembers the task and (once it has run) the call that made the result, so a button on a finding can repeat that call.
    $resultHost.Tag = @{ Task = $Task; Call = $null }
    $run.Tag = @{ Task = $Task; Form = $form; Problem = $problem; ResultHost = $resultHost }
    $run.Add_Click({
            $t = $this.Tag
            $t.Problem.Visibility = 'Collapsed'
            try {
                # A task that needs an add-on that is not set up does not start; it says so instead.
                if (-not (Get-HLATarget)) {
                    $gap = @(Get-HLAMissingNeed -Task $t.Task)
                    if ($gap.Count -gt 0) {
                        $t.Problem.Text = (@($gap | ForEach-Object { "This needs the $($_.Name) add-on: $($_.Lets)" }) -join ' ')
                        $t.Problem.Visibility = 'Visible'
                        return
                    }
                }
                $call = ConvertTo-HLATaskCall -Task $t.Task -Values (Read-HLATaskForm -Form $t.Form -Task $t.Task)
                $t.ResultHost.Tag = @{ Task = $t.Task; Call = $call }
                Invoke-HLAUiTask -Call $call -Title $t.Task.Title -ResultHost $t.ResultHost
            }
            catch {
                $t.Problem.Text = $_.Exception.Message
                $t.Problem.Visibility = 'Visible'
            }
        })
    Register-HLARunButton -Button $run -LocalOnly:$Task.LocalOnly
    $null = $panel.Children.Add($run)
    $null = $panel.Children.Add($resultHost)
    $card.Tag = @{ Task = $Task; Form = $form; Run = $run; ResultHost = $resultHost; Problem = $problem; Banner = $banner }
    Update-HLATaskBanner -Card $card -AddonState $AddonState
    if ($null -ne $script:HLAState -and $script:HLAState.ContainsKey('Cards')) { $script:HLAState.Cards.Add($card) }
    $card
}

function New-HLAPage {
    <#
    .SYNOPSIS
        An empty screen with its title and one line saying what it is for.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.StackPanel])]
    param(
        [Parameter(Mandatory = $true)] [string]$Title,
        [string]$Intro = ''
    )

    $page = New-Object System.Windows.Controls.StackPanel
    $null = $page.Children.Add((New-HLAText -Text $Title -Style 'PageTitle'))
    $null = $page.Children.Add((New-HLAText -Text $Intro -Style 'PageIntro'))
    $page
}

function New-HLATaskScreen {
    <#
    .SYNOPSIS
        A screen with a card for every catalog task that belongs on it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.StackPanel])]
    param(
        [Parameter(Mandatory = $true)] [string]$Screen,
        [Parameter(Mandatory = $true)] [string]$Title,
        [string]$Intro = '',
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]]$Catalog
    )

    $page = New-HLAPage -Title $Title -Intro $Intro
    # The add-on states are read once for the whole screen, not once per card.
    $tasks = @($Catalog | Where-Object { $_.Screen -eq $Screen })
    $addons = if ($tasks.Count -gt 0) { @(Get-HLAAddonStateSafe) } else { @() }
    foreach ($task in $tasks) {
        $null = $page.Children.Add((New-HLATaskCard -Task $task -AddonState $addons))
    }
    $page
}
