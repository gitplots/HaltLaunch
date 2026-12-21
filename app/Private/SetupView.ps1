# The Set up screen: one card per add-on, what it lets you do, whether it is set up, what is
# missing, what it installs and what you give up, and a button. A normal-user add-on opens the
# guided setup (setup\Start-HaltLaunchSetup.ps1) in its own visible PowerShell window, where the
# person reads the list and answers. A step that needs an administrator window is only shown, as a
# line to copy: this app never starts anything elevated and never runs an administrator script.

function Get-HLASetupState {
    <#
    .SYNOPSIS
        One row per add-on: Id, Name, Lets, State, Word (Ready, Not set up, Needs attention), Button
        (Remove, Set up, Fix), CanRemove, Missing, Installs (what and from where), the program it
        needs (NeedsName, NeedsLink, NeedsMissing, NeedsPath), Restart, GivesUp, Page and its setup
        and remove commands (Command, Admin). No row for an add-on whose state could not be read.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $records = @(Get-HLAAddonRecord)
    $states = if ($null -ne $AddonState) { @($AddonState | Where-Object { $null -ne $_ }) } else { @(Get-HLAAddonStateSafe) }
    $safe = { param($text, $max) ConvertTo-HLASafeText -Text ([string]$text) -MaxLength $max -SingleLine }
    foreach ($record in $records) {
        $state = $states | Where-Object { [string]$_.Id -eq [string]$record.id } | Select-Object -First 1
        if ($null -eq $state) { continue }
        $name = [string]$state.State
        $word = switch ($name) { 'Ready' { 'Ready' } 'NeedsAttention' { 'Needs attention' } default { 'Not set up' } }
        $button = switch ($name) { 'Ready' { 'Remove' } 'NeedsAttention' { 'Fix' } default { 'Set up' } }

        $installs = ''
        if ($null -ne $record.installs) {
            $installs = "Installs $($record.installs.what) from $($record.installs.from)"
            if ($record.installs.PSObject.Properties['version'] -and $record.installs.version) { $installs += ", version $($record.installs.version)" }
            $installs = (& $safe "$installs." 500)
        }
        $needsName = ''
        $needsLink = ''
        $needsPath = ''
        if ($null -ne $record.needs) {
            $needsName = & $safe $record.needs.what 200
            $needsLink = & $safe $record.needs.link 500
            $found = Get-Command -Name ([string]$record.needs.command) -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($found) { $needsPath = & $safe $found.Source 500 }
        }
        $ways = @()
        if ($null -ne $record.PSObject.Properties['ways']) {
            $ways = @($record.ways | Where-Object { $null -ne $_ } | ForEach-Object {
                    $isProgram = ([string]$_.kind -eq 'program')
                    $wayFound = $false
                    if ($isProgram -and $_.command) { $wayFound = [bool](Test-HLAProgramFound -Name ([string]$_.command)) }
                    [pscustomobject]@{
                        Name  = (& $safe $_.name 200)
                        Kind  = [string]$_.kind
                        Gives = (& $safe $_.gives 500)
                        Link  = $(if ($isProgram) { & $safe $_.link 500 } else { '' })
                        Found = $wayFound
                    }
                })
        }
        $setup = @($record.setup | Where-Object { $null -ne $_ } | ForEach-Object { [pscustomobject]@{ Command = (& $safe $_.command 500); Admin = [bool]$_.admin } })
        $remove = @($record.remove | Where-Object { $null -ne $_ } | ForEach-Object { [pscustomobject]@{ Command = (& $safe $_.command 500); Admin = [bool]$_.admin } })
        [pscustomobject]@{
            Id             = [string]$record.id
            Name           = & $safe $record.name 200
            Lets           = & $safe $record.lets 500
            State          = $name
            Word           = $word
            Button         = $button
            CanRemove      = ($name -ne 'NotSetUp')
            Missing        = @(@($state.Missing) | Where-Object { $_ } | ForEach-Object { & $safe $_ 500 })
            Installs       = $installs
            NeedsName      = $needsName
            NeedsLink      = $needsLink
            NeedsMissing   = [bool]$state.NeedsMissing
            NeedsPath      = $needsPath
            Ways           = $ways
            CanRepair      = ($name -eq 'Ready' -and [string]$record.id -ne 'basic')
            Admin          = [bool]$record.admin
            Restart        = [bool]$record.restart
            GivesUp        = & $safe $record.givesUp 1000
            FreeUseOnly    = $(if ($null -ne $record.PSObject.Properties['freeUseOnly']) { & $safe $record.freeUseOnly 500 } else { '' })
            Page           = & $safe $record.page 200
            SetupCommands  = $setup
            RemoveCommands = $remove
            AdminSetup     = (@($setup | Where-Object { $_.Admin }).Count -gt 0)
            AdminRemove    = (@($remove | Where-Object { $_.Admin }).Count -gt 0)
        }
    }
}

function Get-HLASetupWindowArgument {
    <#
    .SYNOPSIS
        The arguments of the window that runs the guided setup for one add-on: local scripts allowed
        for that window only (RemoteSigned, as for the secrets window), the add-on id as its own element.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [string]$Script,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9-]+$')] [string]$Id,
        [switch]$Remove
    )

    $list = @(Get-HLASecretsWindowArgument -Script $Script)
    if ($Remove) { $list += @('-Remove', $Id) } else { $list += @('-Addon', $Id) }
    $list + '-NoApp'
}

function Start-HLAWindow {
    <#
    .SYNOPSIS
        Opens a normal (not elevated) window for a program. The one place this screen starts a process.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a window in which the user reads and decides; the app changes nothing.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$FilePath,
        [Parameter(Mandatory = $true)] [string[]]$ArgumentList,
        [string]$WorkingDirectory = ''
    )

    Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -WorkingDirectory $WorkingDirectory
}

function Start-HLASetupWindow {
    <#
    .SYNOPSIS
        Opens the guided setup for one normal-user add-on in its own visible PowerShell window. The person
        reads the list there and answers. Never for an add-on with an administrator step, nor an unknown id.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a window in which the user decides; the app changes nothing.')]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Id,
        [switch]$Remove
    )

    try {
        $record = @(Get-HLAAddonRecord | Where-Object { [string]$_.id -eq $Id }) | Select-Object -First 1
        if ($null -eq $record) { throw "There is no add-on called '$Id'." }
        $commands = if ($Remove) { @($record.remove) } else { @($record.setup) }
        if (@($commands | Where-Object { $null -ne $_ -and [bool]$_.admin }).Count -gt 0) { throw 'That step needs an administrator window, which this app never opens.' }
        $script = Join-Path -Path (Get-HLAProjectRoot) -ChildPath 'setup\Start-HaltLaunchSetup.ps1'
        if (-not (Test-Path -LiteralPath $script -PathType Leaf)) { throw "$script does not exist." }
        $shell = Join-Path -Path $env:WINDIR -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Start-HLAWindow -FilePath $shell -ArgumentList (Get-HLASetupWindowArgument -Script $script -Id $Id -Remove:$Remove) -WorkingDirectory (Get-HLAProjectRoot)
        $what = if ($Remove) { 'take away' } else { 'set up' }
        Set-HLAStatus -Text (ConvertTo-HLASafeText -Text "A PowerShell window opened to $what $($record.name). Read it and answer there, then press Refresh here." -SingleLine)
        return $true
    }
    catch {
        Set-HLAStatus -Text (ConvertTo-HLASafeText -Text "The setup window could not be opened: $($_.Exception.Message)" -SingleLine)
        return $false
    }
}

function Get-HLASetupAdminStep {
    <#
    .SYNOPSIS
        The steps of one add-on action as admin-step cards want them (Title, What, GivesUp, Command).
        They are only shown, with a Copy button; nothing here runs them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Row,
        [Parameter(Mandatory = $true)] [ValidateSet('Setup', 'Remove')] [string]$Action
    )

    $commands = if ($Action -eq 'Remove') { $Row.RemoveCommands } else { $Row.SetupCommands }
    $restart = if ($Row.Restart) { ' A restart is needed before it counts.' } else { '' }
    foreach ($command in @($commands)) {
        [pscustomobject]@{
            Area    = 'Setup'
            Title   = $(if ($Action -eq 'Remove') { "Take $($Row.Name) away again" } else { "Set up $($Row.Name)" })
            What    = "Run this in an administrator PowerShell window. It lists what it will do and asks first.$restart"
            GivesUp = $(if ($Action -eq 'Remove') { "$($Row.Name) stops working: $($Row.Lets)" } else { [string]$Row.GivesUp })
            Command = (Get-HLASetupLine -Command ([string]$command.Command))
        }
    }
}

function Show-HLAAdminStepHost {
    <#
    .SYNOPSIS
        Shows an add-on's administrator steps under its card: how to open an administrator window, each
        line with Copy, and Check again. Starts nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Row,
        [Parameter(Mandatory = $true)] [ValidateSet('Setup', 'Remove')] [string]$Action,
        [Parameter(Mandatory = $true)] [System.Windows.Controls.StackPanel]$AdminHost,
        [System.Windows.FrameworkElement]$View
    )

    $AdminHost.Children.Clear()
    $how = New-HLAText -Style 'Muted' -Text 'Open the Start menu, type PowerShell, right-click "Windows PowerShell", choose "Run as administrator", paste the line below and press Enter. Answer its questions there.'
    $how.Margin = '0,10,0,0'
    $null = $AdminHost.Children.Add($how)
    foreach ($step in @(Get-HLASetupAdminStep -Row $Row -Action $Action)) {
        $stepCard = New-HLAAdminStepCard -Step $step
        $stepCard.Margin = '0,8,0,0'
        $null = $AdminHost.Children.Add($stepCard)
    }
    $again = New-HLAPlainButton -Text 'Check again' -Tag $View
    $again.Margin = '0,8,0,0'
    $again.HorizontalAlignment = 'Left'
    $again.Add_Click({
            try {
                if ($null -ne $this.Tag) { Update-HLASetupScreen -View $this.Tag }
                Set-HLAStatus -Text 'Checked again.'
            }
            catch { Set-HLAStatus -Text "The add-ons could not be checked: $($_.Exception.Message)" }
        })
    $null = $AdminHost.Children.Add($again)
    $AdminHost.Visibility = 'Visible'
}

function Invoke-HLASetupAction {
    <#
    .SYNOPSIS
        What a Set up / Fix / Remove button does. A normal-user add-on: the guided setup opens in its own
        window ('Window'). An add-on with an administrator step: its lines are shown to copy ('Admin'), and
        nothing is started. A missing program: its maker's link is shown ('NeedsProgram'). Otherwise 'None'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Row,
        [Parameter(Mandatory = $true)] [ValidateSet('Setup', 'Remove')] [string]$Action,
        [System.Windows.Controls.StackPanel]$AdminHost,
        [System.Windows.FrameworkElement]$View
    )

    if ($Action -eq 'Setup' -and $Row.NeedsMissing) {
        Set-HLAStatus -Text (ConvertTo-HLASafeText -Text "$($Row.Name) needs $($Row.NeedsName) first. Get it from $($Row.NeedsLink), then press Refresh." -SingleLine)
        return 'NeedsProgram'
    }
    $commands = if ($Action -eq 'Remove') { $Row.RemoveCommands } else { $Row.SetupCommands }
    if (@($commands | Where-Object { $_.Admin }).Count -gt 0) {
        if ($null -ne $AdminHost) { Show-HLAAdminStepHost -Row $Row -Action $Action -AdminHost $AdminHost -View $View }
        Set-HLAStatus -Text (ConvertTo-HLASafeText -Text "$($Row.Name) needs an administrator window. The line is shown under it for you to copy and run yourself; the app does not run it." -SingleLine)
        return 'Admin'
    }
    if (Start-HLASetupWindow -Id $Row.Id -Remove:($Action -eq 'Remove')) { return 'Window' }
    'None'
}

function New-HLASetupCard {
    <#
    .SYNOPSIS
        One add-on as a card. Its Tag holds Id, Row and AdminHost.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Row,
        [System.Windows.FrameworkElement]$View
    )

    $card = New-Object System.Windows.Controls.Border
    $card.Style = [System.Windows.Application]::Current.FindResource('Card')
    $panel = New-Object System.Windows.Controls.StackPanel
    $card.Child = $panel

    $head = New-Object System.Windows.Controls.DockPanel
    $brush = switch ($Row.State) { 'Ready' { 'GoBrush' } 'NeedsAttention' { 'CautionBrush' } default { 'NeutralBrush' } }
    $word = New-HLAText -Text $Row.Word -Style 'Body'
    $word.FontWeight = 'Bold'
    $word.Foreground = Get-HLABrush -Name $brush
    [System.Windows.Controls.DockPanel]::SetDock($word, 'Right')
    $null = $head.Children.Add($word)
    $null = $head.Children.Add((New-HLAText -Text $Row.Name -Style 'CardTitle'))
    $null = $panel.Children.Add($head)

    $lets = New-HLAText -Text $Row.Lets -Style 'Body'
    $lets.Margin = '0,4,0,0'
    $null = $panel.Children.Add($lets)

    if ($Row.State -ne 'Ready') {
        foreach ($line in @($Row.Missing)) { $null = $panel.Children.Add((New-HLAText -Text $line -Style 'Muted')) }
    }
    if ($Row.Installs) { $null = $panel.Children.Add((New-HLAText -Text $Row.Installs -Style 'Muted')) }

    # More than one way to get it (Safe box): either one is enough. A program is only linked, never installed.
    if (@($Row.Ways).Count -gt 0 -and $Row.State -ne 'Ready') {
        $intro = New-HLAText -Text "$($Row.Name) can be had in $(@($Row.Ways).Count) ways. Either one is enough:" -Style 'Body'
        $intro.FontWeight = 'SemiBold'
        $intro.Margin = '0,6,0,0'
        $null = $panel.Children.Add($intro)
        foreach ($way in @($Row.Ways)) {
            $line = if ($way.Kind -eq 'program' -and $way.Found) { "$($way.Name): $($way.Gives) It is on this PC." } else { "$($way.Name): $($way.Gives)" }
            $null = $panel.Children.Add((New-HLAText -Text $line -Style 'Muted'))
            if ($way.Kind -eq 'program' -and -not $way.Found -and $way.Link) {
                $null = $panel.Children.Add((New-HLAReadOnlyText -Text $way.Link -Monospace))
                $wayCopy = New-HLAPlainButton -Text 'Copy' -Tag $way.Link
                $wayCopy.Margin = '0,4,0,0'
                $wayCopy.HorizontalAlignment = 'Left'
                [System.Windows.Automation.AutomationProperties]::SetName($wayCopy, "Copy the address for $($way.Name)")
                $wayCopy.Add_Click({
                        try {
                            [System.Windows.Clipboard]::SetText([string]$this.Tag)
                            Set-HLAStatus -Text 'Copied. Paste it into your browser, install the program, then press Refresh.'
                        }
                        catch { Set-HLAStatus -Text "Could not copy: $($_.Exception.Message)" }
                    })
                $null = $panel.Children.Add($wayCopy)
            }
        }
    }

    if ($Row.NeedsName) {
        if ($Row.NeedsMissing) {
            $missing = New-HLAText -Text "$($Row.NeedsName) is not on this PC, and this needs it. Get it from the maker:" -Style 'Body'
            $missing.FontWeight = 'SemiBold'
            $missing.Margin = '0,6,0,0'
            $null = $panel.Children.Add($missing)
            $link = New-HLAReadOnlyText -Text $Row.NeedsLink -Monospace
            $null = $panel.Children.Add($link)
            $copy = New-HLAPlainButton -Text 'Copy' -Tag $Row.NeedsLink
            $copy.Margin = '0,4,0,0'
            $copy.HorizontalAlignment = 'Left'
            [System.Windows.Automation.AutomationProperties]::SetName($copy, "Copy the address for $($Row.NeedsName)")
            $copy.Add_Click({
                    try {
                        [System.Windows.Clipboard]::SetText([string]$this.Tag)
                        Set-HLAStatus -Text 'Copied. Paste it into your browser, install the program, then press Refresh.'
                    }
                    catch { Set-HLAStatus -Text "Could not copy: $($_.Exception.Message)" }
                })
            $null = $panel.Children.Add($copy)
        }
        else {
            $found = if ($Row.NeedsPath) { "$($Row.NeedsName): found ($($Row.NeedsPath))" } else { "$($Row.NeedsName): found" }
            $null = $panel.Children.Add((New-HLAText -Text $found -Style 'Muted'))
        }
    }

    if ($Row.State -ne 'Ready' -and $Row.GivesUp) {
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
        $null = $inner.Children.Add((New-HLAText -Text $Row.GivesUp -Style 'Body'))
        $null = $panel.Children.Add($box)
    }
    if ($Row.FreeUseOnly) {
        $free = New-HLAText -Text "Free use only: $($Row.FreeUseOnly)" -Style 'Muted'
        $free.Margin = '0,6,0,0'
        $null = $panel.Children.Add($free)
    }
    if ($Row.Restart -and $Row.State -ne 'Ready') { $null = $panel.Children.Add((New-HLAText -Text 'A restart is needed before it counts.' -Style 'Muted')) }

    $adminHost = New-Object System.Windows.Controls.StackPanel
    $adminHost.Visibility = 'Collapsed'

    $bar = New-Object System.Windows.Controls.StackPanel
    $bar.Orientation = 'Horizontal'
    $bar.Margin = '0,10,0,0'
    $buttons = New-Object System.Collections.Generic.List[object]
    # Set up and Fix are the same guided setup; it only offers what is missing. Without the program it needs, neither is offered.
    if ($Row.Button -ne 'Remove' -and -not $Row.NeedsMissing) { $buttons.Add(@{ Text = $Row.Button; Action = 'Setup' }) }
    # A Ready add-on can still be broken: Repair runs its set-up steps again (the guided setup asks first).
    if ($Row.CanRepair) { $buttons.Add(@{ Text = 'Repair'; Action = 'Setup' }) }
    if ($Row.CanRemove) { $buttons.Add(@{ Text = 'Remove'; Action = 'Remove' }) }
    foreach ($spec in $buttons) {
        $button = New-HLAPlainButton -Text $spec.Text -Tag @{ Row = $Row; Action = $spec.Action; AdminHost = $adminHost; View = $View }
        $button.Margin = '0,0,8,0'
        [System.Windows.Automation.AutomationProperties]::SetName($button, "$($spec.Text): $($Row.Name)")
        $button.Add_Click({
                try { $null = Invoke-HLASetupAction -Row $this.Tag.Row -Action $this.Tag.Action -AdminHost $this.Tag.AdminHost -View $this.Tag.View }
                catch { Set-HLAStatus -Text "That could not be done: $($_.Exception.Message)" }
            })
        $null = $bar.Children.Add($button)
    }
    if ($bar.Children.Count -gt 0) { $null = $panel.Children.Add($bar) }
    $null = $panel.Children.Add($adminHost)
    $card.Tag = @{ Id = $Row.Id; Row = $Row; AdminHost = $adminHost }
    $card
}

function Update-HLASetupScreen {
    <#
    .SYNOPSIS
        Reads the add-ons again and rebuilds the cards. The view's Tag keeps the cards by add-on id.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $rows = @(Get-HLASetupState -AddonState $AddonState)
    $panel = Get-HLAControl -Root $View -Name 'RowsPanel'
    $panel.Children.Clear()
    $note = Get-HLAControl -Root $View -Name 'NoteText'
    if ($rows.Count -eq 0) {
        $note.Text = 'The add-ons could not be checked just now. Press Refresh to try again.'
        $note.Visibility = 'Visible'
    }
    else {
        $note.Text = ''
        $note.Visibility = 'Collapsed'
    }
    $cards = @{}
    foreach ($row in $rows) {
        $card = New-HLASetupCard -Row $row -View $View
        $cards[$row.Id] = $card
        $null = $panel.Children.Add($card)
    }
    $View.Tag = @{ Cards = $cards }
}

function New-HLASetupScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param()

    $view = Import-HLAXaml -Name 'Setup'
    $refresh = Get-HLAControl -Root $view -Name 'RefreshButton'
    $refresh.Tag = $view
    $refresh.Add_Click({
            try { Update-HLASetupScreen -View $this.Tag; Set-HLAStatus -Text 'Set up refreshed.' }
            catch { Set-HLAStatus -Text "The add-ons could not be checked: $($_.Exception.Message)" }
        })
    Update-HLASetupScreen -View $view
    $view
}
