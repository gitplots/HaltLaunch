#Requires -Version 5.1
<#
.SYNOPSIS
    HaltLaunch as a menu in the terminal: the same screens and tasks as the Windows app, for
    Linux and macOS (it also runs on Windows). Run as your NORMAL user.

.DESCRIPTION
    The menu checks nothing itself. It shows the tasks of the app's own task list
    (app/Data/tasks.psd1), asks for what a task needs, and calls the HaltLaunch command. The
    command prints its own result and saves its own report, exactly as when you type it.

    Screens, in the app's order: Dashboard, Check, Isolate, Audit, Before / After, Automation,
    Set up, Settings. "Machines" is not here: it runs tasks on a Hyper-V virtual machine, which
    is part of Windows.

    Nothing is changed without a yes. Set up and Settings open the same scripts as always
    (setup/Start-HaltLaunchSetup.ps1 and setup/Set-HaltLaunchSettings.ps1), which ask for
    themselves. The menu never runs sudo and never asks for a password.

.PARAMETER Screen
    Open this screen straight away (Dashboard, Check, Isolate, Audit, BeforeAfter, Automation,
    Setup, Settings) and leave when it is done.

.EXAMPLE
    pwsh -NoProfile -File ./app/Start-HaltLaunchMenu.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('', 'Dashboard', 'Check', 'Isolate', 'Audit', 'BeforeAfter', 'Automation', 'Setup', 'Settings')]
    [string]$Screen = ''
)

Set-StrictMode -Version Latest

$script:MenuRoot = Split-Path -Parent $PSScriptRoot
$script:AppRoot = $PSScriptRoot
$script:Module = $null

# ---- The parts that reach the person or the computer. Each is small so a test can stand in. ----

function Write-MenuLine {
    <#
    .SYNOPSIS
        Says one line. Control characters are dropped, so nothing read from the computer can move the cursor.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string]$Text = '')

    $Host.UI.WriteLine((ConvertTo-MenuText -Text $Text))
}

function ConvertTo-MenuText {
    <#
    .SYNOPSIS
        The text without control characters.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [string]$Text = '')

    $Text -replace '[\x00-\x08\x0B-\x1F\x7F]', ''
}

function Read-MenuAnswer {
    <#
    .SYNOPSIS
        Asks one question and returns the trimmed answer. A closed or refused prompt is an empty answer.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)] [string]$Question)

    try {
        $answer = Read-Host $Question
        if ($null -eq $answer) { return '' }
        return ([string]$answer).Trim()
    }
    catch { return '' }
}

function Get-HLAAddonRecord {
    <#
    .SYNOPSIS
        The add-on catalog as the module gives it for this system (the task list checks its add-on names against it).
    #>
    [CmdletBinding()]
    param()

    if ($null -eq $script:Module) { return }
    @(& $script:Module { Get-HLAddon })
}

function Get-MenuSystem {
    <#
    .SYNOPSIS
        Windows, Linux or MacOS, asked of the module.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    [string](& $script:Module { Get-HLPlatform })
}

function Get-MenuAddonState {
    <#
    .SYNOPSIS
        The state of one add-on (Id, Name, State, InForce), or nothing when it is not in this system's catalog.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Id)

    try { @(& $script:Module { param($i) Get-HLAddonState -Id $i } $Id) | Select-Object -First 1 }
    catch { Write-Verbose "The add-on $Id could not be looked at: $($_.Exception.Message)" }
}

function Invoke-MenuCommand {
    <#
    .SYNOPSIS
        Calls one HaltLaunch command with its parameters. The command prints its own result.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Function,
        [AllowEmptyCollection()] [hashtable]$Parameters = @{}
    )

    $command = Get-Command -Name $Function -Module HaltLaunch -CommandType Function -ErrorAction Stop
    & $command @Parameters
}

function Invoke-MenuScript {
    <#
    .SYNOPSIS
        Runs one of HaltLaunch's own setup scripts in this window (it asks for itself). Only a
        file named <Name>.ps1 in this project's setup folder is ever run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9-]+\.ps1$')] [string]$Name,
        [AllowEmptyCollection()] [hashtable]$Arguments = @{}
    )

    $path = Join-Path -Path (Join-Path -Path $script:MenuRoot -ChildPath 'setup') -ChildPath $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "The setup script is missing: $Name" }
    & $path @Arguments
}

# ---- The menu itself ---------------------------------------------------------------------

function Get-MenuScreen {
    <#
    .SYNOPSIS
        The screens, in the app's order and with the app's titles. Machines is left out
        everywhere but Windows, and so is not shown here at all: this menu is for the terminal.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    @(
        @{ Key = 'Dashboard'; Title = 'Dashboard'; Intro = 'How this computer looks, from the saved reports.' }
        @{ Key = 'Check'; Title = 'Check'; Intro = 'Look at something BEFORE you download, install or run it. These only read; nothing is installed or run unless you say yes to a question that says so, and then it asks first.' }
        @{ Key = 'Isolate'; Title = 'Isolate'; Intro = 'Run or open something risky where it cannot reach your files or your network.' }
        @{ Key = 'Audit'; Title = 'Audit'; Intro = 'Is this computer still locked down, and what is installed in your editor, browser and Claude Code?' }
        @{ Key = 'BeforeAfter'; Title = 'Before / After'; Intro = 'Take a snapshot before an install, then see what changed afterwards.' }
        @{ Key = 'Automation'; Title = 'Automation'; Intro = 'The Downloads watcher and the weekly review.' }
        @{ Key = 'Setup'; Title = 'Set up'; Intro = 'Add the checks you do not have yet, or take them away again. Each one says what it installs and what you give up.' }
        @{ Key = 'Settings'; Title = 'Settings'; Intro = 'HaltLaunch''s settings, as they are now.' }
    ) | ForEach-Object { [pscustomobject]$_ }
}

function Get-MenuTask {
    <#
    .SYNOPSIS
        The tasks of one screen that are for this system, in the task list's order.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Screen)

    $system = Get-MenuSystem
    @(Get-HLATaskCatalog | Where-Object { $_.Screen -eq $Screen -and (@($_.Systems).Count -eq 0 -or @($_.Systems) -contains $system) })
}

function Read-MenuNumber {
    <#
    .SYNOPSIS
        Asks for a number from 1 to Count. Returns 0 for Enter, B, Q or anything that is not on the list.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)] [string]$Question,
        [Parameter(Mandatory = $true)] [int]$Count
    )

    $answer = Read-MenuAnswer -Question $Question
    $number = 0
    if ([int]::TryParse($answer, [ref]$number) -and $number -ge 1 -and $number -le $Count) { return $number }
    if ($answer -and $answer -notmatch '^(?i)(b|q|back|quit)$') { Write-MenuLine "'$answer' is not on the list." }
    0
}

function Read-MenuInput {
    <#
    .SYNOPSIS
        Asks for the value of one field of a task. Returns an object with Value and Given
        ($false when a needed value was not given after three tries).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [pscustomobject]$TaskInput)

    if ($TaskInput.Help) { Write-MenuLine "  ($($TaskInput.Help))" }
    switch ($TaskInput.Kind) {
        'Switch' {
            $answer = Read-MenuAnswer -Question "$($TaskInput.Label)? y or n (Enter for n)"
            return [pscustomobject]@{ Value = ($answer -match '^(?i)(y|yes)$'); Given = $true }
        }
        'Choice' {
            Write-MenuLine "$($TaskInput.Label):"
            $choices = @($TaskInput.Choices)
            $default = 0
            for ($i = 0; $i -lt $choices.Count; $i++) {
                $mark = ''
                if ([string]$choices[$i].Value -eq [string]$TaskInput.Default) { $default = $i + 1; $mark = '   (Enter for this one)' }
                Write-MenuLine ('  {0}. {1}{2}' -f ($i + 1), $choices[$i].Label, $mark)
            }
            $answer = Read-MenuAnswer -Question 'Number'
            $number = 0
            if (-not $answer -and $default -gt 0) { $number = $default }
            elseif (-not ([int]::TryParse($answer, [ref]$number) -and $number -ge 1 -and $number -le $choices.Count)) {
                return [pscustomobject]@{ Value = ''; Given = (-not $TaskInput.Required) }
            }
            return [pscustomobject]@{ Value = [string]$choices[$number - 1].Value; Given = $true }
        }
        default {
            $default = ''
            if ($TaskInput.Kind -eq 'Number' -and $TaskInput.DefaultSetting) { $default = [string](Get-HLASettingNumber -Name $TaskInput.DefaultSetting) }
            if (-not $default -and $null -ne $TaskInput.Default) { $default = [string]$TaskInput.Default }
            $question = if ($default) { "$($TaskInput.Label) (Enter for $default)" } else { [string]$TaskInput.Label }
            for ($try = 1; $try -le 3; $try++) {
                $answer = Read-MenuAnswer -Question $question
                if (-not $answer) { $answer = $default }
                if ($answer -or -not $TaskInput.Required) { return [pscustomobject]@{ Value = $answer; Given = $true } }
                Write-MenuLine "$($TaskInput.Label) is needed."
            }
            return [pscustomobject]@{ Value = ''; Given = $false }
        }
    }
}

function Invoke-MenuTask {
    <#
    .SYNOPSIS
        One task: says what it is, checks the add-ons it cannot run without, asks for its fields,
        and calls the command. Says its lines; returns nothing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [pscustomobject]$Task)

    Write-MenuLine ''
    Write-MenuLine $Task.Title
    Write-MenuLine $Task.Description
    foreach ($need in @($Task.Needs)) {
        $state = Get-MenuAddonState -Id $need
        if ($null -eq $state) { Write-MenuLine 'This task needs an add-on that is not available on this system. Nothing was run.'; return }
        if ([string]$state.State -ne 'Ready') {
            Write-MenuLine "This task needs the $($state.Name) add-on, which is not set up. Choose 'Set up' in the main menu. Nothing was run."
            return
        }
    }
    $values = @{}
    foreach ($in in @($Task.Inputs)) {
        if (-not (Test-HLAInputActive -TaskInput $in -Values $values)) { continue }
        $given = Read-MenuInput -TaskInput $in
        if (-not $given.Given) { Write-MenuLine 'Left as it is. Nothing was run.'; return }
        $values[$in.Name] = $given.Value
    }
    try { $call = ConvertTo-HLATaskCall -Task $Task -Values $values }
    catch { Write-MenuLine "$($_.Exception.Message) Nothing was run."; return }
    Write-MenuLine ''
    try {
        $result = Invoke-MenuCommand -Function $call.Function -Parameters $call.Parameters
        $report = @($result | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['TextPath'] -and $_.TextPath } | Select-Object -First 1)
        if ($report.Count -gt 0) { Write-MenuLine "The report is saved in: $($report[0].TextPath)" }
    }
    catch { Write-MenuLine "It stopped: $($_.Exception.Message)" }
}

function Show-MenuTaskScreen {
    <#
    .SYNOPSIS
        One screen with tasks: lists them, runs the one chosen, and comes back until Enter is pressed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Screen,
        [switch]$Once
    )

    while ($true) {
        $tasks = @(Get-MenuTask -Screen $Screen.Key)
        Write-MenuLine ''
        Write-MenuLine $Screen.Title
        Write-MenuLine $Screen.Intro
        if ($tasks.Count -eq 0) { Write-MenuLine 'There is nothing on this screen for this system.'; return }
        for ($i = 0; $i -lt $tasks.Count; $i++) {
            Write-MenuLine ('  {0}. {1}' -f ($i + 1), $tasks[$i].Title)
            Write-MenuLine ('     {0}' -f $tasks[$i].Description)
        }
        $number = Read-MenuNumber -Question 'Number (Enter to go back)' -Count $tasks.Count
        if ($number -eq 0) { return }
        Invoke-MenuTask -Task $tasks[$number - 1]
        if ($Once) { return }
        $null = Read-MenuAnswer -Question 'Press Enter to go on'
    }
}

function Show-MenuDashboard {
    <#
    .SYNOPSIS
        The dashboard in words: the headline and notes from the saved reports, and where the full page is.
    #>
    [CmdletBinding()]
    param()

    Write-MenuLine ''
    Write-MenuLine 'Dashboard'
    try {
        $page = Invoke-MenuCommand -Function 'Show-HLDashboard' -Parameters @{ NoOpen = $true; PassThru = $true }
        $page = @($page | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['Headline'] }) | Select-Object -First 1
        if ($null -eq $page) { Write-MenuLine 'The dashboard could not be built.'; return }
        # The command has said the headline and where the page is. Add the counts and its notes.
        Write-MenuLine "Red: $($page.Red)   Not checked: $($page.Gap)   To check: $($page.Amber)"
        foreach ($note in @($page.Notes)) { if ($note) { Write-MenuLine "  $note" } }
        Write-MenuLine 'Open that page in your browser to see every finding.'
    }
    catch { Write-MenuLine "The dashboard could not be built: $($_.Exception.Message)" }
}

function Show-MenuScreen {
    <#
    .SYNOPSIS
        Opens one screen by its key.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Screen,
        [switch]$Once
    )

    switch ($Screen.Key) {
        'Dashboard' { Show-MenuDashboard }
        'Setup' {
            Write-MenuLine ''
            Write-MenuLine $Screen.Intro
            try { Invoke-MenuScript -Name 'Start-HaltLaunchSetup.ps1' -Arguments @{ NoApp = $true } }
            catch { Write-MenuLine "The setup stopped: $($_.Exception.Message)" }
        }
        'Settings' {
            Write-MenuLine ''
            Write-MenuLine $Screen.Intro
            try { Invoke-MenuScript -Name 'Set-HaltLaunchSettings.ps1' }
            catch { Write-MenuLine "The settings could not be shown: $($_.Exception.Message)" }
            if ((Get-MenuSystem) -ne 'Windows') {
                # The Admin checks choice: the same question the guided setup asks, here so it is easy to find.
                Write-MenuLine ''
                $answer = Read-MenuAnswer -Question 'Admin checks (the parts that need administrator rights): choose now? y or n (Enter for n)'
                if ($answer -match '^(?i)(y|yes)$') {
                    try { Invoke-MenuScript -Name 'Start-HaltLaunchSetup.ps1' -Arguments @{ AdminChecks = $true } }
                    catch { Write-MenuLine "The setup stopped: $($_.Exception.Message)" }
                }
            }
        }
        default { Show-MenuTaskScreen -Screen $Screen -Once:$Once }
    }
}

function Invoke-HaltLaunchMenu {
    <#
    .SYNOPSIS
        The main menu, until Q or Enter. With -Screen, that screen once.
    #>
    [CmdletBinding()]
    param([string]$Screen = '')

    $screens = @(Get-MenuScreen)
    if ($Screen) {
        $one = @($screens | Where-Object { $_.Key -eq $Screen }) | Select-Object -First 1
        if ($null -eq $one) { Write-MenuLine "There is no screen called '$Screen'."; return }
        Show-MenuScreen -Screen $one -Once
        return
    }
    while ($true) {
        Write-MenuLine ''
        Write-MenuLine 'HaltLaunch: checks it before you run it.'
        for ($i = 0; $i -lt $screens.Count; $i++) { Write-MenuLine ('  {0}. {1,-15} {2}' -f ($i + 1), $screens[$i].Title, $screens[$i].Intro) }
        $number = Read-MenuNumber -Question 'Number (Enter or Q to leave)' -Count $screens.Count
        if ($number -eq 0) { return }
        Show-MenuScreen -Screen $screens[$number - 1]
    }
}

# Loaded with a dot (by the tests): only the functions above are wanted.
if ($MyInvocation.InvocationName -eq '.') { return }

if ([Environment]::UserName -eq 'root') {
    throw 'This is the administrator account (root). Run the menu as your normal user: HaltLaunch never runs elevated.'
}

Import-Module (Join-Path -Path $script:MenuRoot -ChildPath (Join-Path 'HaltLaunch' 'HaltLaunch.psd1')) -Force
$script:Module = Get-Module HaltLaunch
. (Join-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Private') -ChildPath 'Catalog.ps1')
Invoke-HaltLaunchMenu -Screen $Screen
