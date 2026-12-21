# What the app knows about the add-ons: which are set up, what a task needs, what a check will
# leave out. Everything is read from the module (Get-HLAddon, Get-HLAddonState, Get-HLCoverage);
# the app decides nothing about coverage itself. Reading is cheap (no network, no docker call) and
# never throws: when the state cannot be read the app says nothing rather than something wrong.

function Get-HLAAddonRecord {
    <#
    .SYNOPSIS
        The add-on catalog (HaltLaunch\Data\addons.json) as the module reads it; nothing when it cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { return }
    try { @(& $module { Get-HLAddon }) }
    catch { Write-Verbose "The add-on catalog could not be read: $($_.Exception.Message)" }
}

function Test-HLAProgramFound {
    <#
    .SYNOPSIS
        Is a program of that name on PATH? Asked of the module, which is the one place that looks.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { return $false }
    try { [bool](& $module { param($n) Test-HLCommandFound -Name $n } $Name) }
    catch { $false }
}

function Get-HLAAddonStateSafe {
    <#
    .SYNOPSIS
        Id, Name, State (Ready, NeedsAttention, NotSetUp), InForce, Missing and NeedsMissing for each
        add-on, as the module works them out. Nothing at all when that fails.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { return }
    try { @(& $module { Get-HLAddonState }) }
    catch { Write-Verbose "The add-on state could not be read: $($_.Exception.Message)" }
}

function Get-HLACoverage {
    <#
    .SYNOPSIS
        What a task will leave out (the module's own Get-HLCoverage for the task's command) and
        which of the add-ons it needs are not in force. AddonState hands over states already read
        (an empty list means "could not be read": then nothing is said).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $result = [pscustomobject]@{ IsBasic = $false; Notice = ''; Addons = @(); MissingNeeds = @(); Short = 'basic check' }
    try {
        $module = Get-Module -Name HaltLaunch
        if ($null -eq $module) { return $result }
        $state = if ($null -ne $AddonState) { @($AddonState | Where-Object { $null -ne $_ }) } else { @(Get-HLAAddonStateSafe) }
        $command = if ($Task.Coverage) { [string]$Task.Coverage } else { [string]$Task.Id }
        $coverage = & $module { param($c, $s) Get-HLCoverage -Command $c -AddonState $s } $command $state
        $result.IsBasic = [bool]$coverage.IsBasic
        $result.Notice = ConvertTo-HLASafeText -Text ([string]$coverage.Notice) -MaxLength 2000 -SingleLine
        $result.Short = [string]$coverage.Short
        $result.Addons = @($coverage.Addons)
        $result.MissingNeeds = @(Get-HLAMissingNeed -Task $Task -AddonState $state)
    }
    catch {
        Write-Verbose "The coverage of $($Task.Id) could not be worked out: $($_.Exception.Message)"
        return [pscustomobject]@{ IsBasic = $false; Notice = ''; Addons = @(); MissingNeeds = @(); Short = 'basic check' }
    }
    $result
}

function Get-HLAMissingNeed {
    <#
    .SYNOPSIS
        The add-ons a task cannot run without that are not in force: Id, Name and what the add-on lets
        the person do. A task that needs nothing costs nothing: nothing is read for it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $needs = @($Task.Needs | Where-Object { $_ })
    if ($needs.Count -eq 0) { return }
    try {
        $state = if ($null -ne $AddonState) { @($AddonState | Where-Object { $null -ne $_ }) } else { @(Get-HLAAddonStateSafe) }
        $records = @(Get-HLAAddonRecord)
        foreach ($id in $needs) {
            $row = $state | Where-Object { [string]$_.Id -eq $id } | Select-Object -First 1
            # A state that could not be read says nothing: only an add-on seen as "not set up" is named.
            if ($null -eq $row -or [bool]$row.InForce) { continue }
            $record = $records | Where-Object { [string]$_.id -eq $id } | Select-Object -First 1
            [pscustomobject]@{
                Id   = [string]$id
                Name = ConvertTo-HLASafeText -Text ([string]$row.Name) -MaxLength 200 -SingleLine
                Lets = $(if ($null -ne $record) { ConvertTo-HLASafeText -Text ([string]$record.lets) -MaxLength 500 -SingleLine } else { '' })
            }
        }
    }
    catch { Write-Verbose "What $($Task.Id) needs could not be checked: $($_.Exception.Message)" }
}

function New-HLASetUpButton {
    <#
    .SYNOPSIS
        A "Set up <name>" button that opens the Set up screen at that add-on. It starts nothing itself.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory control only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Button])]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9-]+$')] [string]$Id,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $button = New-HLAPlainButton -Text ("Set up {0}" -f (ConvertTo-HLASafeText -Text $Name -MaxLength 200 -SingleLine)) -Tag @{ Id = $Id }
    $button.Margin = '0,0,8,0'
    [System.Windows.Automation.AutomationProperties]::SetName($button, "Set up the $Name add-on")
    $button.Add_Click({ Show-HLAAddonSetup -Id ([string]$this.Tag.Id) })
    $button
}

function Show-HLAAddonSetup {
    <#
    .SYNOPSIS
        Takes the person to the Set up screen, at one add-on. Returns that add-on's card.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes what the window shows; nothing is run.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9-]+$')] [string]$Id
    )

    $screen = Select-HLAScreen -Key 'Setup'
    if ($null -eq $screen -or $null -eq $screen.Tag -or -not $screen.Tag.Cards.ContainsKey($Id)) { return }
    $card = $screen.Tag.Cards[$Id]
    try { $card.BringIntoView() } catch { Write-Verbose "The card could not be scrolled into view: $($_.Exception.Message)" }
    $card
}

function New-HLAAddonBanner {
    <#
    .SYNOPSIS
        The banner above a task's Run button: what the check will leave out, what the task needs, and
        a Set up button per add-on. Collapsed until Update-HLATaskBanner has something to say.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.Border])]
    param()

    $banner = New-Object System.Windows.Controls.Border
    $banner.Background = Get-HLABrush -Name 'CautionSoft'
    $banner.BorderBrush = Get-HLABrush -Name 'CautionBrush'
    $banner.BorderThickness = '4,0,0,0'
    $banner.Padding = '12,8,12,8'
    $banner.Margin = '0,12,0,0'
    $banner.Visibility = 'Collapsed'
    $panel = New-Object System.Windows.Controls.StackPanel
    $banner.Child = $panel
    $notice = New-HLAText -Text '' -Style 'Body'
    $notice.FontWeight = 'Bold'
    $notice.TextWrapping = 'Wrap'
    $needs = New-HLAText -Text '' -Style 'Body'
    $needs.FontWeight = 'SemiBold'
    $needs.TextWrapping = 'Wrap'
    $bar = New-Object System.Windows.Controls.WrapPanel
    $bar.Margin = '0,8,0,0'
    $null = $panel.Children.Add($notice)
    $null = $panel.Children.Add($needs)
    $null = $panel.Children.Add($bar)
    $banner.Tag = @{ Notice = $notice; Needs = $needs; Bar = $bar }
    $banner
}

function Update-HLATaskBanner {
    <#
    .SYNOPSIS
        Fills a task card's banner from the add-on states, or hides it. AddonState hands over states
        read once for a whole screen; without it they are read here. On any error, or while tasks run
        on a virtual machine (this PC's add-ons say nothing about it), the banner shows nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.Controls.Border]$Card,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $banner = $Card.Tag.Banner
    if ($null -eq $banner) { return }
    $hide = {
        $banner.Visibility = 'Collapsed'
        $banner.Tag.Notice.Text = ''
        $banner.Tag.Needs.Text = ''
        $banner.Tag.Bar.Children.Clear()
    }
    try {
        if (Get-HLATarget) { & $hide; return }
        $coverage = Get-HLACoverage -Task $Card.Tag.Task -AddonState $AddonState
        $needLines = @($coverage.MissingNeeds | ForEach-Object { "This needs the $($_.Name) add-on: $($_.Lets)" })
        if (-not $coverage.Notice -and $needLines.Count -eq 0) { & $hide; return }

        $banner.Tag.Notice.Text = [string]$coverage.Notice
        $banner.Tag.Notice.Visibility = if ($coverage.Notice) { 'Visible' } else { 'Collapsed' }
        $banner.Tag.Needs.Text = ($needLines -join "`r`n")
        $banner.Tag.Needs.Visibility = if ($needLines.Count -gt 0) { 'Visible' } else { 'Collapsed' }
        $banner.Tag.Bar.Children.Clear()
        $seen = @{}
        foreach ($row in @($coverage.Addons) + @($coverage.MissingNeeds)) {
            $id = [string]$row.Id
            if (-not $id -or $seen.ContainsKey($id) -or $id -notmatch '^[a-z0-9-]+$') { continue }
            $seen[$id] = $true
            $null = $banner.Tag.Bar.Children.Add((New-HLASetUpButton -Id $id -Name ([string]$row.Name)))
        }
        $banner.Visibility = 'Visible'
    }
    catch {
        Write-Verbose "The banner could not be filled in: $($_.Exception.Message)"
        & $hide
    }
}

function Update-HLAAllBanner {
    <#
    .SYNOPSIS
        Brings every task card's banner up to date, reading the add-on states once. Returns the states
        read (empty when they could not be), so the caller can reuse them.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]]$AddonState
    )

    $state = if ($null -ne $AddonState) { @($AddonState) } else { @(Get-HLAAddonStateSafe) }
    if ($null -ne $script:HLAState -and $script:HLAState.ContainsKey('Cards')) {
        # (ToArray: @() on this list of controls trips a Windows PowerShell 5.1 binder bug.)
        foreach ($card in $script:HLAState.Cards.ToArray()) { Update-HLATaskBanner -Card $card -AddonState $state }
    }
    $state
}
