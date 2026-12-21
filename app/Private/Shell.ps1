# The main window: navigation, the timer that listens to the runner, and the question dialog.

$script:HLAState = $null

function Get-HLANavigation {
    <#
    .SYNOPSIS
        The screens, in the order of the list on the left.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    @(
        @{ Key = 'Dashboard'; Title = 'Dashboard'; Intro = 'How this PC looks, from the saved reports.' }
        @{ Key = 'Check'; Title = 'Check'; Intro = 'Look at something BEFORE you download, install or run it. These only read; nothing is installed or run unless you tick a box that says so, and then it asks first.' }
        @{ Key = 'Isolate'; Title = 'Isolate'; Intro = 'Run or open something risky where it cannot reach your files or your network.' }
        @{ Key = 'Audit'; Title = 'Audit'; Intro = 'Is this PC still locked down, and what is installed in your editor, browser and Claude Code?' }
        @{ Key = 'BeforeAfter'; Title = 'Before / After'; Intro = 'Take a snapshot before an install, then see what changed afterwards.' }
        @{ Key = 'Automation'; Title = 'Automation'; Intro = 'The Downloads watcher and the weekly review.' }
        @{ Key = 'Machines'; Title = 'Machines'; Intro = 'Run tasks on a Hyper-V virtual machine instead of this PC.' }
        @{ Key = 'Setup'; Title = 'Set up'; Intro = 'Add the checks you do not have yet, or take them away again. Each one says what it installs and what you give up.' }
        @{ Key = 'Settings'; Title = 'Settings'; Intro = 'Safe Chain, secrets and the admin steps you run yourself.' }
    ) | ForEach-Object { [pscustomobject]$_ }
}

function Set-HLAStatus {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes one line of text on screen.')]
    [CmdletBinding()]
    param(
        [AllowEmptyString()] [string]$Text
    )

    if ($null -ne $script:HLAState) { $script:HLAState.StatusText.Text = $Text }
}

function Register-HLARunButton {
    <#
    .SYNOPSIS
        Remembers a button that starts a task, so it can be switched off while a task runs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.Controls.Button]$Button,
        [switch]$LocalOnly
    )

    if ($null -eq $script:HLAState) { return }
    $script:HLAState.RunButtons.Add([pscustomobject]@{ Button = $Button; LocalOnly = [bool]$LocalOnly })
    $Button.IsEnabled = -not $script:HLAState.Busy -and -not ($LocalOnly -and (Get-HLATarget))
}

function Get-HLATarget {
    <#
    .SYNOPSIS
        The virtual machine picked under "Run on", or '' for this PC.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($null -eq $script:HLAState) { return '' }
    [string]$script:HLAState['Target']
}

function Get-HLACurrentReportRoot {
    <#
    .SYNOPSIS
        '' for this PC (the module's own default), or the folder with the reports copied
        from the selected virtual machine.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $target = Get-HLATarget
    if ($target) { Get-HLAMachineReportRoot -VMName $target } else { '' }
}

function Update-HLARunOnList {
    <#
    .SYNOPSIS
        Fills the "Run on" list: this PC, then the machines the user added.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in an on-screen list only.')]
    [CmdletBinding()]
    param()

    $state = $script:HLAState
    if ($null -eq $state -or $null -eq $state['RunOn']) { return }
    $items = @([pscustomobject]@{ Label = "This PC ($env:COMPUTERNAME)"; VMName = '' })
    foreach ($name in @(Get-HLAMachine)) { $items += [pscustomobject]@{ Label = "VM: $name"; VMName = $name } }
    $keep = 0
    for ($i = 0; $i -lt $items.Count; $i++) { if ($items[$i].VMName -eq [string]$state['Target']) { $keep = $i } }
    $state.RunOn.DisplayMemberPath = 'Label'
    $state.RunOn.ItemsSource = $items
    $state.RunOn.SelectedIndex = $keep
}

function Set-HLATarget {
    <#
    .SYNOPSIS
        Switches where tasks run. Buttons that only work on this PC are switched off for a
        virtual machine, and the Dashboard shows that machine's reports.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes what the window shows; nothing is run.')]
    [CmdletBinding()]
    param(
        [AllowEmptyString()] [string]$VMName = ''
    )

    $state = $script:HLAState
    if ([string]$state['Target'] -eq $VMName) { return }
    $state.Target = $VMName
    Set-HLABusy -Busy $state.Busy
    # The banners speak about this PC's add-ons only; they are hidden while tasks run on a machine.
    $addons = Update-HLAAllBanner
    if ($state.Screens.ContainsKey('Dashboard')) { Update-HLADashboardScreen -View $state.Screens['Dashboard'] -AddonState $addons }
    if ($VMName) { Set-HLAStatus -Text "Tasks now run inside the virtual machine $VMName. Folders and files you type are paths inside it. Buttons that only work on this PC are switched off." }
    else { Set-HLAStatus -Text 'Tasks now run on this PC.' }
}

function Set-HLABusy {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Switches buttons on screen on or off.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [bool]$Busy
    )

    $state = $script:HLAState
    $state.Busy = $Busy
    $state.StopButton.IsEnabled = $Busy
    # Where tasks run cannot change while one is running.
    if ($null -ne $state['RunOn']) { $state.RunOn.IsEnabled = -not $Busy }
    $target = Get-HLATarget
    foreach ($entry in $state.RunButtons) { $entry.Button.IsEnabled = -not $Busy -and -not ($entry.LocalOnly -and $target) }
}

function Get-HLAResultHostTask {
    <#
    .SYNOPSIS
        The catalog task a result host belongs to: its Tag is @{ Task; Call } (a task card, the dashboard),
        or the task itself. $null for a host that belongs to no task.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowNull()] $ResultHost
    )

    if ($null -eq $ResultHost) { return $null }
    $tag = $ResultHost.Tag
    if ($tag -is [hashtable] -and $tag.ContainsKey('Task') -and $tag.Task -is [pscustomobject]) { return $tag.Task }
    if ($tag -is [pscustomobject]) { return $tag }
    $null
}

function Invoke-HLAUiTask {
    <#
    .SYNOPSIS
        Starts a task from the window. The result is put into -ResultHost when it is done.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Call,
        [Parameter(Mandatory = $true)] [string]$Title,
        [System.Windows.Controls.ContentControl]$ResultHost,
        [scriptblock]$OnDone
    )

    $state = $script:HLAState
    if ($state.Busy) { throw 'Another task is still running. Wait for it to finish, or press Stop.' }
    $remote = @{}
    $target = Get-HLATarget
    if ($target) {
        $allowed = @(Get-HLARemoteFunctionName)
        if ($allowed -notcontains [string]$Call.Function) { throw 'This only works on this PC. Choose "This PC" under "Run on" first.' }
        $credential = Get-HLAMachineCredential -VMName $target
        if ($null -eq $credential) {
            Set-HLAStatus -Text "No account for $target was given, so nothing was run."
            return
        }
        $remote = @{ VMName = $target; Credential = $credential; AllowedFunction = $allowed; MachineRoot = (Get-HLAMachineReportRoot -VMName $target) }
        $Title = "$Title on $target"
    }
    $state.LogBox.Clear()
    $state.Pending = @{ Title = $Title; ResultHost = $ResultHost; OnDone = $OnDone; Target = $target; Log = (New-Object System.Collections.Generic.List[string]) }
    if ($null -ne $ResultHost) { $ResultHost.Content = $null }
    Start-HLATask -Runner $state.Runner -Call $Call @remote
    Set-HLABusy -Busy $true
    Set-HLAStatus -Text "Running: $Title ..."
}

function Show-HLAConfirmDialog {
    <#
    .SYNOPSIS
        Shows one of HaltLaunch's questions. Only a click on Yes is a yes; No, Esc and
        closing the dialog are all No.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Question,
        [AllowEmptyString()] [string]$GivesUp = '',
        [System.Windows.Window]$Owner
    )

    $dialog = Import-HLAXaml -Name 'ConfirmDialog'
    if ($null -ne $Owner -and $Owner.IsVisible) { $dialog.Owner = $Owner }
    (Get-HLAControl -Root $dialog -Name 'QuestionText').Text = $Question
    (Get-HLAControl -Root $dialog -Name 'GivesUpText').Text = $GivesUp
    if (-not $GivesUp) { (Get-HLAControl -Root $dialog -Name 'GivesUpPanel').Visibility = 'Collapsed' }
    $dialog.Tag = 'no'
    (Get-HLAControl -Root $dialog -Name 'YesButton').Add_Click({
            $window = [System.Windows.Window]::GetWindow($this)
            $window.Tag = 'yes'
            $window.Close()
        })
    $null = $dialog.ShowDialog()
    return ($dialog.Tag -eq 'yes')
}

function New-HLATypedDialog {
    <#
    .SYNOPSIS
        Builds (does not show) the window for a typed question: the question, what is given up,
        the exact phrase to type and a text box. Its Tag is '' until the person types the phrase
        and presses Confirm; then it is the text they typed and the window closes. Confirm with
        other text shows a note and keeps the window open. Cancel, Esc and closing the window
        leave the Tag ''.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an in-memory window only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Window])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Question,
        [AllowEmptyString()] [string]$GivesUp = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [string]$Phrase,
        [System.Windows.Window]$Owner
    )

    $dialog = Import-HLAXaml -Name 'TypedDialog'
    if ($null -ne $Owner -and $Owner.IsVisible) { $dialog.Owner = $Owner }
    (Get-HLAControl -Root $dialog -Name 'QuestionText').Text = $Question
    (Get-HLAControl -Root $dialog -Name 'GivesUpText').Text = $GivesUp
    if (-not $GivesUp) { (Get-HLAControl -Root $dialog -Name 'GivesUpPanel').Visibility = 'Collapsed' }
    (Get-HLAControl -Root $dialog -Name 'PhraseText').Text = $Phrase
    $dialog.Tag = ''
    $dialog.Resources['HLAPhrase'] = $Phrase
    (Get-HLAControl -Root $dialog -Name 'OkButton').Add_Click({
            $window = [System.Windows.Window]::GetWindow($this)
            $typed = [string]$window.FindName('TypedBox').Text
            if ($typed.Trim() -ieq ([string]$window.Resources['HLAPhrase']).Trim()) {
                $window.Tag = $typed
                $window.Close()
                return
            }
            $problem = $window.FindName('ProblemText')
            $problem.Text = 'That is not the phrase. Type it exactly as shown, or press Cancel to say no.'
            $problem.Visibility = 'Visible'
        })
    $dialog
}

function Show-HLATypedDialog {
    <#
    .SYNOPSIS
        Shows a typed question and waits. Returns the phrase the person typed, or '' when they
        cancelled or closed the window (which is No).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Question,
        [AllowEmptyString()] [string]$GivesUp = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [string]$Phrase,
        [System.Windows.Window]$Owner
    )

    $dialog = New-HLATypedDialog -Question $Question -GivesUp $GivesUp -Phrase $Phrase -Owner $Owner
    $null = $dialog.ShowDialog()
    [string]$dialog.Tag
}

function Invoke-HLATimerTick {
    <#
    .SYNOPSIS
        Called ten times a second: passes on what the running task printed, shows its
        questions, and shows the result when it is done.
    #>
    [CmdletBinding()]
    param()

    $state = $script:HLAState
    if ($null -eq $state -or $state.InTick) { return }
    $state.InTick = $true
    try {
        Invoke-HLAUpdateTick
        foreach ($item in @(Get-HLARunnerEvent -Runner $state.Runner)) {
            switch ($item.Kind) {
                'Output' {
                    $state.Pending.Log.Add([string]$item.Text)
                    if ($state.LogBox.Text.Length -gt 200000) { $state.LogBox.Clear() }
                    $state.LogBox.AppendText([string]$item.Text + "`r`n")
                    $state.LogBox.ScrollToEnd()
                }
                'Question' {
                    # A typed question (it has a Phrase) is answered with the typed text; closing is No.
                    $typed = -not [string]::IsNullOrEmpty([string]$item.Phrase)
                    $answer = if ($typed) { '' } else { $false }
                    if (-not $state.Closing) {
                        if ($typed) { $answer = Show-HLATypedDialog -Question $item.Question -GivesUp $item.GivesUp -Phrase $item.Phrase -Owner $state.Window }
                        else { $answer = Show-HLAConfirmDialog -Question $item.Question -GivesUp $item.GivesUp -Owner $state.Window }
                    }
                    Send-HLARunnerAnswer -Runner $state.Runner -Answer $answer
                }
                'Done' {
                    $pending = $state.Pending
                    Set-HLABusy -Busy $false
                    if ($item.Succeeded) { Set-HLAStatus -Text "Finished: $($pending.Title)." }
                    elseif ($item.Stopped) { Set-HLAStatus -Text "Stopped: $($pending.Title)." }
                    else { Set-HLAStatus -Text "Could not run: $($pending.Title). $($item.Error)" }
                    # A VM run that failed may have had a wrong password: ask again next time.
                    if ($pending.Target -and -not $item.Succeeded -and -not $item.Stopped) { $state.Credentials.Remove($pending.Target) }
                    if ($null -ne $pending.ResultHost) {
                        $view = Import-HLAXaml -Name 'ResultView'
                        $task = Get-HLAResultHostTask -ResultHost $pending.ResultHost
                        Set-HLAResultView -View $view -Outcome $item -Log $pending.Log.ToArray() -Task $task -ResultHost $pending.ResultHost
                        $pending.ResultHost.Content = $view
                    }
                    if ($null -ne $pending.OnDone) { & $pending.OnDone $item }
                    # Whatever ran may have written a report (or set something up): bring the banners and the Dashboard up to date.
                    $addons = Update-HLAAllBanner
                    if ($state.Screens.ContainsKey('Dashboard')) { Update-HLADashboardScreen -View $state.Screens['Dashboard'] -AddonState $addons }
                    if ($state.Screens.ContainsKey('Automation')) { Update-HLAAutomationScreen -View $state.Screens['Automation'] }
                    if ($state.Screens.ContainsKey('Isolate')) { Update-HLAIsolateScreen -View $state.Screens['Isolate'] }
                }
            }
        }
    }
    catch {
        Set-HLAStatus -Text "Something went wrong in the app: $($_.Exception.Message)"
    }
    finally { $state.InTick = $false }
}

function Get-HLAScreen {
    <#
    .SYNOPSIS
        The content for one screen. Each screen is built once and then kept.
    #>
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Item
    )

    $state = $script:HLAState
    if ($state.Screens.ContainsKey($Item.Key)) { return $state.Screens[$Item.Key] }
    $screen = switch ($Item.Key) {
        'Dashboard' { New-HLADashboardScreen; break }
        'Isolate' { New-HLAIsolateScreen; break }
        'Automation' { New-HLAAutomationScreen; break }
        'Machines' { New-HLAMachinesScreen; break }
        'Setup' { New-HLASetupScreen; break }
        'Settings' { New-HLASettingsScreen; break }
        { $_ -in 'Check', 'Audit', 'BeforeAfter' } { New-HLATaskScreen -Screen $Item.Key -Title $Item.Title -Intro $Item.Intro -Catalog $state.Catalog; break }
        default {
            $page = New-HLAPage -Title $Item.Title -Intro $Item.Intro
            $null = $page.Children.Add((New-HLAText -Text 'Coming in a later stage.' -Style 'Body'))
            $page
        }
    }
    $state.Screens[$Item.Key] = $screen
    $screen
}

function Select-HLAScreen {
    <#
    .SYNOPSIS
        Goes to one screen of the window by its key and returns the screen (nothing when there is no
        window or no such screen).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes what the window shows; nothing is run.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param(
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [string]$Key
    )

    $state = $script:HLAState
    if ($null -eq $state -or $null -eq $state['NavList']) { return }
    $item = @($state.NavList.Items | Where-Object { $_.Key -eq $Key }) | Select-Object -First 1
    if ($null -eq $item) { return }
    # In the window this builds the screen and shows it (the list's own handler); a screen is built once.
    $state.NavList.SelectedItem = $item
    $screen = Get-HLAScreen -Item $item
    $state.Content.Content = $screen
    $screen
}

function Show-HLATask {
    <#
    .SYNOPSIS
        Goes to the screen a task is on and scrolls its card into view. Returns the card.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes what the window shows; nothing is run.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z][a-z0-9-]*$')] [string]$TaskId
    )

    $state = $script:HLAState
    if ($null -eq $state) { return }
    $task = @($state.Catalog | Where-Object { $_.Id -eq $TaskId }) | Select-Object -First 1
    if ($null -eq $task) { throw "There is no task called '$TaskId'." }
    $null = Select-HLAScreen -Key $task.Screen
    foreach ($card in $state.Cards.ToArray()) {
        if ($card.Tag.Task.Id -ne $TaskId) { continue }
        try { $card.BringIntoView() } catch { Write-Verbose "The card could not be scrolled into view: $($_.Exception.Message)" }
        return $card
    }
}

function Show-HLAMainWindow {
    <#
    .SYNOPSIS
        Opens the HaltLaunch window and stays until it is closed.
    .PARAMETER SelfTest
        Opens the window, visits every screen, closes it again and returns how many screens
        were visited. Used by the tests.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)] [string]$ModulePath,
        [switch]$SelfTest
    )

    $window = Import-HLAXaml -Name 'MainWindow'
    $iconPath = Join-Path -Path (Split-Path -Parent $PSScriptRoot) -ChildPath 'Assets\haltlaunch.ico'
    if (Test-Path -LiteralPath $iconPath -PathType Leaf) {
        try { $window.Icon = [System.Windows.Media.Imaging.BitmapFrame]::Create((New-Object System.Uri($iconPath))) }
        catch { Write-Verbose "The window icon could not be loaded: $($_.Exception.Message)" }
    }
    $script:HLAState = @{
        Window     = $window
        Runner     = New-HLARunner -ModulePath $ModulePath
        ModulePath = $ModulePath
        Catalog    = @(Get-HLATaskCatalog)
        Screens    = @{}
        RunButtons = (New-Object System.Collections.Generic.List[object])
        Cards      = (New-Object System.Collections.Generic.List[object])
        Busy       = $false
        Target     = ''
        Credentials = @{}
        InTick     = $false
        Closing    = $false
        Pending    = $null
        NavList    = Get-HLAControl -Root $window -Name 'NavList'
        Content    = Get-HLAControl -Root $window -Name 'ContentHost'
        RunOn      = Get-HLAControl -Root $window -Name 'RunOnCombo'
        StatusText = Get-HLAControl -Root $window -Name 'StatusText'
        LogBox     = Get-HLAControl -Root $window -Name 'LogBox'
        StopButton = Get-HLAControl -Root $window -Name 'StopButton'
    }
    $state = $script:HLAState
    if ($state.Runner.InitError) { Set-HLAStatus -Text $state.Runner.InitError }

    Update-HLARunOnList
    $state.RunOn.Add_SelectionChanged({
            try {
                if ($null -ne $this.SelectedItem) { Set-HLATarget -VMName ([string]$this.SelectedItem.VMName) }
            }
            catch { Set-HLAStatus -Text "The machine could not be switched: $($_.Exception.Message)" }
        })

    $state.NavList.ItemsSource = @(Get-HLANavigation)
    $state.NavList.Add_SelectionChanged({
            try {
                if ($null -ne $this.SelectedItem) {
                    $screen = Get-HLAScreen -Item $this.SelectedItem
                    $script:HLAState.Content.Content = $screen
                    # What is set up may have changed since the screen was built.
                    $addons = Update-HLAAllBanner
                    if ($this.SelectedItem.Key -eq 'Setup') { Update-HLASetupScreen -View $screen -AddonState $addons }
                }
            }
            catch { Set-HLAStatus -Text "That screen could not be opened: $($_.Exception.Message)" }
        })
    $state.StopButton.Add_Click({
            Set-HLAStatus -Text 'Stopping ...'
            Stop-HLATask -Runner $script:HLAState.Runner
        })

    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [timespan]::FromMilliseconds(100)
    $timer.Add_Tick({ Invoke-HLATimerTick })
    $state.Timer = $timer

    $window.Add_Closing({
            # Closing the window stops the task; a question still open is answered No.
            $script:HLAState.Closing = $true
            $script:HLAState.Timer.Stop()
        })

    $visited = 0
    try {
        $timer.Start()
        if ($SelfTest) {
            $window.Show()
            $pump = [System.Windows.Threading.Dispatcher]::CurrentDispatcher
            for ($i = 0; $i -lt $state.NavList.Items.Count; $i++) {
                $state.NavList.SelectedIndex = $i
                $pump.Invoke([action] { }, [System.Windows.Threading.DispatcherPriority]::Background)
                if ($null -eq $state.Content.Content) { throw "Screen $($state.NavList.Items[$i].Key) showed nothing." }
                if ($state.StatusText.Text -like 'That screen could not be opened*') { throw $state.StatusText.Text }
                $visited++
            }
            $window.Close()
        }
        else {
            $state.NavList.SelectedIndex = 0
            # The automatic update check: in the background, at most once a day, off with the UpdateCheck setting.
            try { $null = Start-HLAUpdateCheck -ModulePath $ModulePath -IfDue }
            catch { Write-Verbose "The update check could not be started: $($_.Exception.Message)" }
            $null = $window.ShowDialog()
        }
    }
    finally {
        $timer.Stop()
        Stop-HLAUpdateCheck
        Close-HLARunner -Runner $state.Runner
        $state.Credentials.Clear()
        $script:HLAState = $null
    }
    $visited
}
