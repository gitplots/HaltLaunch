# The Settings screen: the settings editor (a weaker change asks first and says what it gives up), which secrets
# are stored (never their values), sandbox mode (shown only: it is turned on in the script), the overrides in
# force, the Safe Chain test and the isolation admin scripts. Which programs are found is on the Set up screen.

function Get-HLASecretFolder {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { return '' }
    Join-Path -Path (& $module { Get-HLDataRoot }) -ChildPath 'secrets'
}

function Get-HLASettingsState {
    <#
    .SYNOPSIS
        What the Settings screen shows. For secrets it only asks whether the file exists;
        it never opens one.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $folder = Get-HLASecretFolder
    $secrets = foreach ($secret in @(
            @{ Name = 'VirusTotalApiKey'; UsedFor = 'VirusTotal hash lookups (check-installer, the watcher, scan-system)' }
            @{ Name = 'GmailAppPassword'; UsedFor = 'Alert emails from your alert account to your own address' }
            @{ Name = 'SocketApiKey'; UsedFor = 'Socket.dev package lookups (optional)' }
        )) {
        $stored = $false
        if ($folder) { $stored = [bool](Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath "$($secret.Name).dpapi") -PathType Leaf) }
        [pscustomobject]@{ Name = $secret.Name; UsedFor = $secret.UsedFor; Stored = $stored }
    }

    $path = ''
    $pinned = ''
    $module = Get-Module -Name HaltLaunch
    if ($null -ne $module) {
        try { $path = [string](& $module { Get-HLSafeChainPath }) } catch { $path = '' }
        try { $pinned = [string](& $module { (Get-HLPinnedVersion).safeChain.version }) } catch { $pinned = '' }
    }

    $programs = foreach ($program in @(
            @{ Name = 'Git'; Command = 'git' }
            @{ Name = 'Node.js'; Command = 'node' }
            @{ Name = 'npm'; Command = 'npm' }
            @{ Name = 'Python'; Command = 'python' }
            @{ Name = 'winget'; Command = 'winget' }
            @{ Name = 'OSV-Scanner'; Command = 'osv-scanner' }
            @{ Name = 'Docker'; Command = 'docker' }
            @{ Name = 'Ollama'; Command = 'ollama' }
        )) {
        $found = Get-Command -Name $program.Command -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        [pscustomobject]@{ Name = $program.Name; Found = [bool]$found; Path = $(if ($found) { [string]$found.Source } else { '' }) }
    }
    $sandbox = Join-Path -Path $env:WINDIR -ChildPath 'System32\WindowsSandbox.exe'
    $hasSandbox = [bool](Test-Path -LiteralPath $sandbox -PathType Leaf)
    $programs = @($programs) + [pscustomobject]@{ Name = 'Windows Sandbox'; Found = $hasSandbox; Path = $(if ($hasSandbox) { $sandbox } else { '' }) }

    [pscustomobject]@{
        SafeChain     = [pscustomobject]@{ Installed = [bool]$path; Path = $path; Pinned = $pinned }
        Secrets       = @($secrets)
        Prerequisites = @($programs)
    }
}

function Get-HLASecretsWindowArgument {
    <#
    .SYNOPSIS
        The arguments of the window that runs a setup script: local scripts allowed for that
        window only (RemoteSigned), nothing else changed.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [string]$Script
    )

    @('-NoProfile', '-NoExit', '-ExecutionPolicy', 'RemoteSigned', '-File', ('"{0}"' -f $Script))
}

function Start-HLASecretsWindow {
    <#
    .SYNOPSIS
        Opens a normal (not elevated) PowerShell window that runs the secrets script. The
        user types the secrets there, hidden; this app never sees them.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a window in which the user decides; the app changes nothing.')]
    [CmdletBinding()]
    param()

    $script = Join-Path -Path (Get-HLAProjectRoot) -ChildPath 'setup\Set-HaltLaunchSecrets.ps1'
    try {
        if (-not (Test-Path -LiteralPath $script -PathType Leaf)) { throw "$script does not exist." }
        $shell = Join-Path -Path $env:WINDIR -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Start-Process -FilePath $shell -ArgumentList (Get-HLASecretsWindowArgument -Script $script) -WorkingDirectory (Get-HLAProjectRoot)
        Set-HLAStatus -Text 'A PowerShell window opened for the secrets. Click Refresh here when you are done.'
    }
    catch { Set-HLAStatus -Text "The secrets window could not be opened: $($_.Exception.Message)" }
}

function Update-HLASettingsScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View
    )

    $state = Get-HLASettingsState
    Update-HLASettingsEditor -View $View

    $secrets = Get-HLAControl -Root $View -Name 'SecretsPanel'
    $secrets.Children.Clear()
    foreach ($secret in $state.Secrets) {
        $row = New-Object System.Windows.Controls.DockPanel
        $row.Margin = '0,0,0,6'
        $name = New-HLAText -Text $secret.Name -Style 'Body'
        $name.FontWeight = 'SemiBold'
        $name.Width = 170
        $null = $row.Children.Add($name)
        $status = New-HLAText -Text $(if ($secret.Stored) { 'Stored' } else { 'Not stored' }) -Style 'Body'
        $status.FontWeight = 'SemiBold'
        $status.Width = 100
        $status.Foreground = Get-HLABrush -Name $(if ($secret.Stored) { 'GoBrush' } else { 'NeutralBrush' })
        $null = $row.Children.Add($status)
        $null = $row.Children.Add((New-HLAText -Text $secret.UsedFor -Style 'Muted'))
        $null = $secrets.Children.Add($row)
    }
}

function New-HLASettingsScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param()

    $view = Import-HLAXaml -Name 'Settings'
    (Get-HLAControl -Root $view -Name 'SecretsButton').Add_Click({ Start-HLASecretsWindow })
    New-HLASettingsEditor -View $view

    $cards = Get-HLAControl -Root $view -Name 'CardsPanel'
    foreach ($task in @(Get-HLACatalog | Where-Object { $_.Screen -eq 'Settings' })) { $null = $cards.Children.Add((New-HLATaskCard -Task $task)) }

    $admin = Get-HLAControl -Root $view -Name 'AdminPanel'
    foreach ($step in Get-HLAAdminStep -Area Isolation) { $null = $admin.Children.Add((New-HLAAdminStepCard -Step $step)) }

    $check = Get-HLAControl -Root $view -Name 'UpdateCheckButton'
    $check.Add_Click({
            try {
                if ($null -eq $script:HLAState) { return }
                if (Start-HLAUpdateCheck -ModulePath $script:HLAState.ModulePath) { Set-HLAStatus -Text 'Checking for a newer HaltLaunch ...' }
                else { Set-HLAStatus -Text 'A check for a newer HaltLaunch is already running.' }
            }
            catch { Set-HLAStatus -Text "The update check could not be started: $($_.Exception.Message)" }
        })
    Set-HLAUpdateText -View $view -Result $script:HLAUpdateResult

    $refresh = Get-HLAControl -Root $view -Name 'RefreshButton'
    $refresh.Tag = $view
    $refresh.Add_Click({
            try {
                Update-HLASettingsScreen -View $this.Tag
                Set-HLAStatus -Text 'Settings refreshed.'
            }
            catch { Set-HLAStatus -Text "The settings could not be read: $($_.Exception.Message)" }
        })

    Update-HLASettingsScreen -View $view
    $view
}

function Get-HLAHaltLaunchModule {
    <#
    .SYNOPSIS
        The loaded HaltLaunch module, which the app reaches into for its private helpers. Throws when it is not loaded.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.PSModuleInfo])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { throw 'The HaltLaunch module is not loaded.' }
    $module
}

function Format-HLASettingText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] $Value
    )

    $module = Get-HLAHaltLaunchModule
    & $module { param($v) ConvertTo-HLSafeText -Text (Format-HLSettingValue -Value $v) -MaxLength 200 -SingleLine } $Value
}

function Get-HLASettingRow {
    <#
    .SYNOPSIS
        One row for every setting the module defines, in the module's order: Name, Group,
        Description, Type, Choices (the list a drop-down offers; empty for a box you type in),
        ChoiceLabels (what the drop-down shows for each choice; the choice itself unless the
        module has a friendlier name), ValueText (what is in force), DefaultText, AllowedText
        and Changed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $module = Get-HLAHaltLaunchModule
    $state = & $module { Get-HLSettingState }
    foreach ($definition in @(& $module { Get-HLSettingDefinition })) {
        $value = $state.Values[$definition.Name]
        $choices = @(switch ($definition.Type) {
            'bool' { @('on', 'off') }
            'choice' { @($definition.Choices) }
            default { @() }
        })
        [pscustomobject]@{
            Name        = [string]$definition.Name
            Group       = [string]$definition.Group
            Description = [string]$definition.Description
            Type        = [string]$definition.Type
            Choices     = $choices
            ChoiceLabels = @(foreach ($choice in $choices) { Get-HLAChoiceLabel -Name ([string]$definition.Name) -Value ([string]$choice) })
            ValueText   = Format-HLASettingText -Value $value
            DefaultText = Format-HLASettingText -Value $definition.Default
            AllowedText = [string](& $module { param($d) Get-HLSettingAllowedText -Definition $d } $definition)
            Changed     = [bool]@($state.Changed | Where-Object { $_.Name -eq $definition.Name }).Count
        }
    }
}

function Save-HLASetting {
    <#
    .SYNOPSIS
        Saves one setting from the Settings screen, the way setup\Set-HaltLaunchSettings.ps1 does:
        the module's Get-HLSettingChangePlan decides, a weaker value shows what it gives up and
        asks first (No, Cancel and closing the box are all No), a value that is not allowed is
        never written, and the write is the module's Set-HLSettingValue.
    .OUTPUTS
        Status (Saved, Same, Cancelled, Invalid or Failed) and Message (plain words for the screen).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'A change that makes a check weaker asks first, with what it gives up; every other change only makes checks stricter or leaves them as they were.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [AllowEmptyString()] [string]$Text = '',
        [System.Windows.Window]$Owner
    )

    $module = Get-HLAHaltLaunchModule
    $result = { param($status, $message) [pscustomobject]@{ Status = $status; Message = $message } }
    $plan = & $module { param($n, $t) Get-HLSettingChangePlan -Name $n -Text $t } $Name $Text
    if (-not $plan.Ok) { return (& $result 'Invalid' ([string]$plan.Problem)) }
    $settingName = [string]$plan.Name
    $now = Format-HLASettingText -Value $plan.Now
    $new = Format-HLASettingText -Value $plan.Value
    $default = Format-HLASettingText -Value $plan.Definition.Default
    if ($plan.Same) { return (& $result 'Same' "$settingName is already $now. Nothing was changed.") }

    if ($plan.GivesUp) {
        $question = "Change $settingName from $now to ${new}?"
        $yes = if ($null -ne $Owner) { Show-HLAConfirmDialog -Question $question -GivesUp ([string]$plan.GivesUp) -Owner $Owner } else { Show-HLAConfirmDialog -Question $question -GivesUp ([string]$plan.GivesUp) }
        if (-not $yes) { return (& $result 'Cancelled' "$settingName was not changed.") }
    }
    try { $null = & $module { param($n, $v) Set-HLSettingValue -Name $n -Value $v } $settingName $plan.Value }
    catch { return (& $result 'Failed' ([string]$_.Exception.Message)) }

    $lines = @("$settingName is now $new (default $default).")
    foreach ($note in @($plan.Notes)) { $lines += $(if ($note.Kind -eq 'Warning') { "Warning: $($note.Text)" } else { "Note: $($note.Text)" }) }
    if ($plan.Weaker) { $lines += 'Every result will now carry an amber line saying a setting makes a check weaker.' }
    & $result 'Saved' ($lines -join ' ')
}

function Reset-HLASetting {
    <#
    .SYNOPSIS
        Puts one setting back to its default. Going back to the default is never weaker, so nothing is asked.
    .OUTPUTS
        Status (Reset, AlreadyDefault or Failed) and Message.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Going back to the default only makes checks stricter or leaves them as they were.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $module = Get-HLAHaltLaunchModule
    $definition = & $module { param($n) Get-HLSettingDefinition -Name $n } $Name
    if ($null -eq $definition) { return [pscustomobject]@{ Status = 'Failed'; Message = "'$(ConvertTo-HLASafeText -Text $Name -MaxLength 60 -SingleLine)' is not a HaltLaunch setting." } }
    $default = Format-HLASettingText -Value $definition.Default
    try { $removed = [bool](& $module { param($n) Remove-HLSettingValue -Name $n } $Name) }
    catch { return [pscustomobject]@{ Status = 'Failed'; Message = [string]$_.Exception.Message } }
    if ($removed) { return [pscustomobject]@{ Status = 'Reset'; Message = "$($definition.Name) is back to its default, $default." } }
    [pscustomobject]@{ Status = 'AlreadyDefault'; Message = "$($definition.Name) already uses its default, $default. Nothing was changed." }
}

function Format-HLALocalDate {
    <#
    .SYNOPSIS
        A date as yyyy-MM-dd in this PC's time (a UTC time is converted; one with no kind is taken as it is), 'unknown' for nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] $Date
    )

    if ($null -eq $Date) { return 'unknown' }
    $moment = [datetime]$Date
    if ($moment.Kind -eq [System.DateTimeKind]::Utc) { $moment = $moment.ToLocalTime() }
    $moment.ToString('yyyy-MM-dd')
}

function Get-HLASandboxLine {
    <#
    .SYNOPSIS
        The state of sandbox mode in plain words, and where it is turned on. The app only shows it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $module = Get-HLAHaltLaunchModule
    $sandbox = & $module { Get-HLSandboxMode }
    $how = 'It is turned on in a PowerShell window you open yourself, which asks you to type two phrases: ' + (Get-HLASetupLine -Command '.\setup\Set-HaltLaunchSettings.ps1 -SandboxMode On')
    if ($sandbox.Active) {
        $until = Format-HLALocalDate -Date $sandbox.Expires
        return "Sandbox mode is on until $until (this machine looks like: $(ConvertTo-HLASafeText -Text ([string]$sandbox.MachineKind) -MaxLength 40 -SingleLine)). Turn it off with: $(Get-HLASetupLine -Command '.\setup\Set-HaltLaunchSettings.ps1 -SandboxMode Off')"
    }
    $problem = if ($sandbox.Problem) { ' ' + (ConvertTo-HLASafeText -Text ([string]$sandbox.Problem) -MaxLength 200 -SingleLine) } else { '' }
    "Sandbox mode is off.$problem $how"
}

function Get-HLAOverrideRow {
    <#
    .SYNOPSIS
        The overrides in force: Id, Command, Title and Until (the day each runs out).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $module = Get-HLAHaltLaunchModule
    foreach ($entry in @(& $module { Get-HLOverride })) {
        [pscustomobject]@{
            Id      = [string]$entry.Id
            Command = ConvertTo-HLASafeText -Text ([string]$entry.Command) -MaxLength 40 -SingleLine
            Title   = ConvertTo-HLASafeText -Text ([string]$entry.Title) -MaxLength 120 -SingleLine
            Until   = Format-HLALocalDate -Date $entry.Expires
        }
    }
}

function Remove-HLAOverrideEntry {
    <#
    .SYNOPSIS
        Removes one override by id. The finding is a STOP finding again, so this only makes HaltLaunch
        stricter and asks nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Removing an override only makes HaltLaunch stricter.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Id
    )

    $module = Get-HLAHaltLaunchModule
    $removed = [bool](& $module { param($i) Remove-HLOverride -Id $i } $Id)
    $shown = ConvertTo-HLASafeText -Text $Id -MaxLength 60 -SingleLine
    [pscustomobject]@{
        Removed = $removed
        Message = $(if ($removed) { "Override $shown removed. That finding is a STOP finding again." } else { "There is no override with that id ($shown). Nothing was changed." })
    }
}

function Get-HLAChoiceLabel {
    <#
    .SYNOPSIS
        What a drop-down shows for one choice of a setting: a friendlier name where the module
        has one (the three antivirus choices), else the choice itself.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [AllowEmptyString()] [string]$Value = ''
    )

    if ($Name -ne 'AntivirusScan') { return $Value }
    $module = Get-HLAHaltLaunchModule
    [string](& $module { param($v) Get-HLAntivirusChoiceLabel -Value $v } $Value)
}

function Get-HLAAntivirusLine {
    <#
    .SYNOPSIS
        One line for the Settings screen: which antivirus Windows names on this PC, whether it is
        on and whether it is up to date. It never throws; the app only shows this.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $module = Get-HLAHaltLaunchModule
        $status = & $module { Get-HLAntivirusStatus }
        $lines = @($status.Lines | ForEach-Object { (ConvertTo-HLASafeText -Text ([string]$_) -MaxLength 300 -SingleLine).TrimEnd('.') } | Where-Object { $_ })
        'On this PC, as Windows reports it: ' + ($lines -join '. ') + '.'
    }
    catch { 'The antivirus on this PC could not be looked up.' }
}

function Get-HLASettingBoxText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] $Box
    )

    if ($Box -is [System.Windows.Controls.ComboBox]) {
        $shown = [string]$Box.SelectedItem
        # A drop-down with friendlier names keeps the value behind each name in its Tag.
        if ($Box.Tag -is [hashtable] -and $Box.Tag.ContainsKey($shown)) { return [string]$Box.Tag[$shown] }
        return $shown
    }
    [string]$Box.Text
}

function Set-HLASettingRowValue {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Box,
        [Parameter(Mandatory = $true)] [pscustomobject]$Row
    )

    if ($Box -is [System.Windows.Controls.ComboBox]) {
        $shown = $Row.ValueText
        $at = [array]::IndexOf(@($Row.Choices), [string]$Row.ValueText)
        if ($at -ge 0 -and $at -lt @($Row.ChoiceLabels).Count) { $shown = @($Row.ChoiceLabels)[$at] }
        $Box.SelectedItem = $shown
    }
    else { $Box.Text = $Row.ValueText }
}

function Update-HLASettingsEditor {
    <#
    .SYNOPSIS
        Fills the setting rows with what is in force now, and the sandbox and override section.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View
    )

    $panel = Get-HLAControl -Root $View -Name 'SettingsPanel'
    foreach ($row in @(Get-HLASettingRow)) {
        $entry = $panel.Tag[$row.Name]
        if ($null -eq $entry) { continue }
        Set-HLASettingRowValue -Box $entry.Box -Row $row
        $entry.Changed.Visibility = if ($row.Changed) { 'Visible' } else { 'Collapsed' }
        if ($null -ne $entry.Status) { $entry.Status.Text = Get-HLAAntivirusLine }
    }

    (Get-HLAControl -Root $View -Name 'SandboxText').Text = Get-HLASandboxLine
    $overrides = Get-HLAControl -Root $View -Name 'OverridesPanel'
    $overrides.Children.Clear()
    $rows = @(Get-HLAOverrideRow)
    if ($rows.Count -eq 0) {
        $null = $overrides.Children.Add((New-HLAText -Text 'No overrides are in force.' -Style 'Muted'))
    }
    foreach ($item in $rows) {
        $line = New-Object System.Windows.Controls.DockPanel
        $line.Margin = '0,0,0,6'
        $remove = New-Object System.Windows.Controls.Button
        $remove.Content = 'Remove'
        $remove.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
        $remove.Margin = '8,0,0,0'
        [System.Windows.Controls.DockPanel]::SetDock($remove, 'Right')
        $remove.Tag = @{ Id = $item.Id; View = $View }
        [System.Windows.Automation.AutomationProperties]::SetName($remove, "Remove the override $($item.Id)")
        $remove.Add_Click({
                try {
                    $r = Remove-HLAOverrideEntry -Id ([string]$this.Tag.Id)
                    Update-HLASettingsEditor -View $this.Tag.View
                    Set-HLAStatus -Text $r.Message
                }
                catch { Set-HLAStatus -Text "The override could not be removed: $($_.Exception.Message)" }
            })
        $null = $line.Children.Add($remove)
        $null = $line.Children.Add((New-HLAText -Text "$($item.Id)   $($item.Command)   until $($item.Until)   $($item.Title)" -Style 'Body'))
        $null = $overrides.Children.Add($line)
    }
}

function New-HLASettingsEditor {
    <#
    .SYNOPSIS
        Builds the rows of the settings editor into the SettingsPanel: a heading per group, and for
        each setting its name, what it does, a box for the value, its default and what is allowed,
        and Save and Reset buttons.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View
    )

    $panel = Get-HLAControl -Root $View -Name 'SettingsPanel'
    $panel.Children.Clear()
    $entries = @{}
    $group = ''
    foreach ($row in @(Get-HLASettingRow)) {
        if ($row.Group -ne $group) {
            $group = $row.Group
            $heading = New-HLAText -Text $group -Style 'CardTitle'
            $heading.Margin = '0,12,0,4'
            $null = $panel.Children.Add($heading)
        }
        $item = New-Object System.Windows.Controls.StackPanel
        $item.Margin = '0,0,0,10'

        $top = New-Object System.Windows.Controls.StackPanel
        $top.Orientation = 'Horizontal'
        $name = New-HLAText -Text $row.Name -Style 'Body'
        $name.FontWeight = 'SemiBold'
        $null = $top.Children.Add($name)
        $changed = New-HLAText -Text '   (changed from the default)' -Style 'Muted'
        $changed.Visibility = 'Collapsed'
        $null = $top.Children.Add($changed)
        $null = $item.Children.Add($top)
        $null = $item.Children.Add((New-HLAText -Text $row.Description -Style 'Muted'))

        $line = New-Object System.Windows.Controls.DockPanel
        $line.Margin = '0,4,0,0'
        if ($row.Choices.Count -gt 0) {
            $box = New-Object System.Windows.Controls.ComboBox
            $values = @{}
            for ($i = 0; $i -lt $row.Choices.Count; $i++) {
                $label = [string]@($row.ChoiceLabels)[$i]
                $values[$label] = [string]$row.Choices[$i]
                $null = $box.Items.Add($label)
            }
            $box.Tag = $values
            $box.MinWidth = 200
        }
        else {
            $box = New-Object System.Windows.Controls.TextBox
            $box.MinWidth = 260
            $box.Width = $(if ($row.Type -eq 'int') { 120 } else { 360 })
        }
        $box.HorizontalAlignment = 'Left'
        [System.Windows.Automation.AutomationProperties]::SetName($box, "Value of $($row.Name)")

        $message = New-HLAText -Text '' -Style 'Body'
        $message.Margin = '0,4,0,0'
        $message.Visibility = 'Collapsed'

        $save = New-Object System.Windows.Controls.Button
        $save.Content = 'Save'
        $save.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
        $save.Margin = '8,0,0,0'
        $save.Tag = @{ Name = $row.Name; Box = $box; Message = $message; View = $View }
        [System.Windows.Automation.AutomationProperties]::SetName($save, "Save $($row.Name)")
        $save.Add_Click({
                $t = $this.Tag
                try {
                    $owner = if ($null -ne $script:HLAState -and $script:HLAState.ContainsKey('Window')) { $script:HLAState.Window } else { $null }
                    $r = Save-HLASetting -Name $t.Name -Text (Get-HLASettingBoxText -Box $t.Box) -Owner $owner
                    $t.Message.Text = $r.Message
                    $t.Message.Visibility = 'Visible'
                    # What is shown is what is in force; a value that was not allowed stays in the box to be fixed.
                    if ($r.Status -ne 'Invalid') { Update-HLASettingsEditor -View $t.View }
                    Set-HLAStatus -Text $r.Message
                }
                catch {
                    $t.Message.Text = "The setting could not be saved: $($_.Exception.Message)"
                    $t.Message.Visibility = 'Visible'
                }
            })
        $reset = New-Object System.Windows.Controls.Button
        $reset.Content = 'Reset'
        $reset.Style = [System.Windows.Application]::Current.FindResource('PlainButton')
        $reset.Margin = '8,0,0,0'
        $reset.Tag = @{ Name = $row.Name; Box = $box; Message = $message; View = $View }
        [System.Windows.Automation.AutomationProperties]::SetName($reset, "Reset $($row.Name) to its default")
        $reset.Add_Click({
                $t = $this.Tag
                try {
                    $r = Reset-HLASetting -Name $t.Name
                    $t.Message.Text = $r.Message
                    $t.Message.Visibility = 'Visible'
                    Update-HLASettingsEditor -View $t.View
                    Set-HLAStatus -Text $r.Message
                }
                catch {
                    $t.Message.Text = "The setting could not be reset: $($_.Exception.Message)"
                    $t.Message.Visibility = 'Visible'
                }
            })
        [System.Windows.Controls.DockPanel]::SetDock($reset, 'Right')
        [System.Windows.Controls.DockPanel]::SetDock($save, 'Right')
        $null = $line.Children.Add($reset)
        $null = $line.Children.Add($save)
        $null = $line.Children.Add($box)
        $null = $item.Children.Add($line)
        $null = $item.Children.Add((New-HLAText -Text "Default: $($row.DefaultText). Allowed: $($row.AllowedText)." -Style 'Muted'))
        $status = $null
        if ($row.Name -eq 'AntivirusScan') {
            # HaltLaunch works with the antivirus on the PC: it shows what Windows reports and changes nothing.
            $status = New-HLAText -Text '' -Style 'Body'
            $status.TextWrapping = 'Wrap'
            $status.Margin = '0,4,0,0'
            $null = $item.Children.Add($status)
        }
        $null = $item.Children.Add($message)
        $null = $panel.Children.Add($item)
        $entries[$row.Name] = @{ Box = $box; Changed = $changed; Status = $status }
    }
    $panel.Tag = $entries
}
