#Requires -Version 5.1
<#
.SYNOPSIS
    Shows and changes HaltLaunch's settings, turns sandbox mode on or off, and lists or removes
    overrides. Run as your NORMAL user.

.DESCRIPTION
    With no parameters it only shows: every setting with its value, its default, what is
    allowed and what it does, then sandbox mode and the overrides in force. It changes nothing.

    Settings live in %LOCALAPPDATA%\HaltLaunch\settings.json. That file holds only what differs
    from the default. This script validates a value before it writes anything, writes through a
    temp file, and never writes a value that is not allowed. A change that makes a check weaker
    says in plain words what it gives up and asks first; the answer is No unless you say yes.

    Sandbox mode and overrides are not in settings.json. They are stored encrypted for your
    Windows account on this PC. Turning sandbox mode on asks you to type an exact phrase.
    Overrides are created by the commands that find the STOP finding (for example
    `scan-repo <folder> -Override <id> -Reason "<why>"`), never here; this script only lists
    and removes them. Removing an override and turning sandbox mode off only make HaltLaunch
    stricter, so neither asks.

    Nothing here needs an admin window, and it refuses to run in one.

.PARAMETER Name
    The setting to change or to put back to its default.

.PARAMETER Value
    The new value. A number ("50"), on/off/true/false for a yes/no setting, a choice in any
    case, a full folder path, or a host name.

.PARAMETER Reset
    Put the named setting back to its default.

.PARAMETER ResetAll
    Put every setting back to its default (deletes settings.json). Asks first.

.PARAMETER SandboxMode
    On: declare this machine a throwaway sandbox (asks you to type a phrase). Off: turn it off.
    Status: say whether it is on.

.PARAMETER ListOverrides
    List the overrides in force: id, command, finding and the day each runs out.

.PARAMETER RemoveOverride
    Remove the override with this id. The finding is a STOP finding again.

.EXAMPLE
    .\setup\Set-HaltLaunchSettings.ps1

.EXAMPLE
    .\setup\Set-HaltLaunchSettings.ps1 -Name DashboardDays -Value 60

.EXAMPLE
    .\setup\Set-HaltLaunchSettings.ps1 -Name AgentFileLimit -Reset

.EXAMPLE
    .\setup\Set-HaltLaunchSettings.ps1 -SandboxMode Status

.EXAMPLE
    .\setup\Set-HaltLaunchSettings.ps1 -ListOverrides
#>
[CmdletBinding(DefaultParameterSetName = 'Show')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Set')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Reset')]
    [ValidateSet(
        'AntivirusName', 'AntivirusScan', 'ReportFolder', 'WatchFolder', 'CodeFolder', 'MailServer', 'MailPort', 'OllamaCheck', 'OllamaPort',
        'AgentFileLimit', 'RepoFileLimit', 'MaxFileSizeMB', 'ReadmeLimit', 'LockfileLimit', 'RequirementsLimit', 'NewItemsListed',
        'WeeklyReviewDays', 'DashboardDays', 'PackageCooldownHours', 'OverdueDays', 'IsolatedRunMinutes', 'IsolatedRunMemoryGB', 'ProgramAbilitiesSeconds', 'ImageScanDatabaseMaxAgeDays',
        'AlertEmailLevel', 'DesktopNotices', 'VirusTotalPerScan', 'VirusTotalPerDay', 'OverrideDays', 'SandboxDays', 'UpdateCheck')]
    [string]$Name,

    [Parameter(Mandatory = $true, ParameterSetName = 'Set')]
    [AllowEmptyString()]
    [string]$Value,

    [Parameter(Mandatory = $true, ParameterSetName = 'Reset')]
    [switch]$Reset,

    [Parameter(Mandatory = $true, ParameterSetName = 'ResetAll')]
    [switch]$ResetAll,

    [Parameter(Mandatory = $true, ParameterSetName = 'Sandbox')]
    [ValidateSet('On', 'Off', 'Status')]
    [string]$SandboxMode,

    [Parameter(Mandatory = $true, ParameterSetName = 'ListOverrides')]
    [switch]$ListOverrides,

    [Parameter(Mandatory = $true, ParameterSetName = 'RemoveOverride')]
    [ValidateLength(1, 100)]
    [string]$RemoveOverride
)

Set-StrictMode -Version Latest

# These three switches only choose the parameter set; nothing reads their value.
$null = $Reset.IsPresent, $ResetAll.IsPresent, $ListOverrides.IsPresent

# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user, or the settings will be saved for the wrong account.'
}

$root = Split-Path -Parent $PSScriptRoot
# Use the HaltLaunch that is already loaded from this folder (so a test or a session that has
# it loaded keeps it); otherwise load it fresh.
$modulePath = Join-Path $root 'HaltLaunch\HaltLaunch.psm1'
$module = Get-Module HaltLaunch | Where-Object { $_.Path -eq $modulePath } | Select-Object -First 1
if ($null -eq $module) {
    Import-Module (Join-Path $root 'HaltLaunch\HaltLaunch.psd1') -Force
    $module = Get-Module HaltLaunch
}

function Format-LocalDate {
    param($Date)
    if ($null -eq $Date) { return 'unknown' }
    $moment = [datetime]$Date
    if ($moment.Kind -ne [System.DateTimeKind]::Local) { if ($moment.Kind -eq [System.DateTimeKind]::Utc) { $moment = $moment.ToLocalTime() } }
    $moment.ToString('yyyy-MM-dd')
}

function Get-DefinitionOf {
    param([string]$SettingName)
    & $module { param($n) Get-HLSettingDefinition -Name $n } $SettingName
}

function Show-Everything {
    $state = & $module { Get-HLSettingState }
    $definitions = @(& $module { Get-HLSettingDefinition })
    Write-Output 'HaltLaunch settings (a setting that is not listed in settings.json uses its default)'
    $group = ''
    foreach ($definition in $definitions) {
        if ($definition.Group -ne $group) {
            $group = $definition.Group
            Write-Output ''
            Write-Output "$group"
        }
        $current = $state.Values[$definition.Name]
        $isChanged = @($state.Changed | Where-Object { $_.Name -eq $definition.Name }).Count -gt 0
        $shown = & $module { param($v) Format-HLSettingValue -Value $v } $current
        $default = & $module { param($v) Format-HLSettingValue -Value $v } $definition.Default
        $allowed = & $module { param($d) Get-HLSettingAllowedText -Definition $d } $definition
        $flag = if ($isChanged) { '  [changed]' } else { '' }
        Write-Output ('  {0,-22} {1}  (default {2}){3}' -f $definition.Name, $shown, $default, $flag)
        Write-Output "      $($definition.Description)"
        Write-Output "      Allowed: $allowed."
    }
    foreach ($problem in @($state.Problems)) { Write-Warning $problem }
    Write-Output ''
    Show-SandboxStatus -Heading
    Write-Output ''
    Show-OverrideList
}

function Show-SandboxStatus {
    param([switch]$Heading)
    $sandbox = & $module { Get-HLSandboxMode }
    if ($sandbox.Active) {
        $until = Format-LocalDate $sandbox.Expires
        if ($Heading) { Write-Output "Sandbox mode: ON until $until (this machine looks like: $($sandbox.MachineKind))" }
        else { Write-Output "Sandbox mode is on until $until (this machine looks like: $($sandbox.MachineKind))." }
    }
    else {
        if ($Heading) { Write-Output 'Sandbox mode: off' } else { Write-Output 'Sandbox mode is off.' }
        if ($sandbox.Problem) { Write-Warning ([string]$sandbox.Problem) }
    }
}

function Show-OverrideList {
    $entries = @(& $module { Get-HLOverride })
    if ($entries.Count -eq 0) {
        Write-Output 'Overrides: no overrides are in force.'
        return
    }
    Write-Output "Overrides in force ($($entries.Count)); each makes one STOP finding ask instead of refuse, until the day shown:"
    foreach ($entry in $entries) {
        $title = & $module { param($t) ConvertTo-HLSafeText -Text $t -MaxLength 120 -SingleLine } ([string]$entry.Title)
        $command = & $module { param($t) ConvertTo-HLSafeText -Text $t -MaxLength 40 -SingleLine } ([string]$entry.Command)
        $id = & $module { param($t) ConvertTo-HLSafeText -Text $t -MaxLength 60 -SingleLine } ([string]$entry.Id)
        Write-Output ("  {0}  {1}  until {2}  {3}" -f $id, $command, (Format-LocalDate $entry.Expires), $title)
    }
    Write-Output '  To remove one: .\setup\Set-HaltLaunchSettings.ps1 -RemoveOverride <id>'
}

function Format-Shown {
    param($Item)
    & $module { param($v) ConvertTo-HLSafeText -Text (Format-HLSettingValue -Value $v) -MaxLength 200 -SingleLine } $Item
}

function Confirm-Change {
    param([string]$Question, [string]$GivesUp)
    [bool](& $module { param($q, $g) Confirm-HLContinue -Question $q -GivesUp $g } $Question $GivesUp)
}

function Invoke-SettingChange {
    param([string]$SettingName, [string]$Text)
    # The decision (is it allowed, is it weaker, what is given up) is made by the module, the
    # same function the app uses, so the two cannot disagree.
    $plan = & $module { param($n, $t) Get-HLSettingChangePlan -Name $n -Text $t } $SettingName $Text
    if (-not $plan.Ok) {
        Write-Warning $plan.Problem
        Write-Output 'Nothing was changed.'
        return
    }
    $definition = $plan.Definition
    $allowed = & $module { param($d) Get-HLSettingAllowedText -Definition $d } $definition
    Write-Output "Setting:  $SettingName - $($definition.Description)"
    Write-Output "Now:      $(Format-Shown $plan.Now)"
    Write-Output "New:      $(Format-Shown $plan.Value)"
    Write-Output "Default:  $(Format-Shown $definition.Default)"
    Write-Output "Allowed:  $allowed."

    if ($plan.Same) {
        Write-Output "$SettingName is already $(Format-Shown $plan.Now). Nothing was changed."
        return
    }

    foreach ($note in @($plan.Notes)) {
        if ($note.Kind -eq 'Warning') { Write-Warning $note.Text } else { Write-Output "Note: $($note.Text)" }
    }
    if ($plan.GivesUp) {
        $question = "Change $SettingName from $(Format-Shown $plan.Now) to $(Format-Shown $plan.Value)?"
        if (-not (Confirm-Change -Question $question -GivesUp $plan.GivesUp)) {
            Write-Output "$SettingName was not changed."
            return
        }
    }

    try { $null = & $module { param($n, $v) Set-HLSettingValue -Name $n -Value $v } $SettingName $plan.Value }
    catch {
        Write-Warning $_.Exception.Message
        Write-Output 'Nothing was changed.'
        return
    }
    Write-Output "$SettingName is now $(Format-Shown $plan.Value) (default $(Format-Shown $definition.Default))."
    if ($plan.Weaker) {
        Write-Output 'Every result will now carry an amber line saying a setting makes a check weaker. To accept it once: lockdown-audit -Accept settings-weakened -Reason "<why>"'
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Show' { Show-Everything }

    'Set' { Invoke-SettingChange -SettingName $Name -Text $Value }

    'Reset' {
        $definition = Get-DefinitionOf $Name
        try { $removed = [bool](& $module { param($n) Remove-HLSettingValue -Name $n } $Name) }
        catch { Write-Warning $_.Exception.Message; Write-Output 'Nothing was changed.'; return }
        if ($removed) { Write-Output "$Name is back to its default, $(Format-Shown $definition.Default)." }
        else { Write-Output "$Name already uses its default, $(Format-Shown $definition.Default). Nothing was changed." }
    }

    'ResetAll' {
        $state = & $module { Get-HLSettingState }
        $changed = @($state.Changed)
        if ($changed.Count -eq 0 -and -not (Test-Path -LiteralPath (& $module { Get-HLSettingPath }) -PathType Leaf)) {
            Write-Output 'Every setting already uses its default. Nothing was changed.'
            return
        }
        $weaker = @($changed | Where-Object { $_.Weaker })
        $giveUp = 'The settings you changed go back to what HaltLaunch ships with; settings.json is deleted. Settings you made stricter become looser again.'
        if ($weaker.Count -eq 0) { $giveUp = 'The settings you changed go back to what HaltLaunch ships with, and settings.json is deleted. Any limit you raised or check you made stricter is looser again.' }
        if (-not (Confirm-Change -Question 'Put every setting back to its default?' -GivesUp $giveUp)) {
            Write-Output 'Nothing was changed.'
            return
        }
        try { $null = & $module { Remove-HLSettingValue -All } }
        catch { Write-Warning $_.Exception.Message; Write-Output 'Nothing was changed.'; return }
        Write-Output 'Every setting is back to its default.'
    }

    'Sandbox' {
        switch ($SandboxMode) {
            'Status' { Show-SandboxStatus }
            'On' {
                $turnedOn = [bool](& $module { Enable-HLSandboxMode })
                if ($turnedOn) { Show-SandboxStatus }
                else { Write-Output 'Sandbox mode is still off.' }
            }
            'Off' {
                $removed = [bool](& $module { Disable-HLSandboxMode })
                if ($removed) { Write-Output 'Sandbox mode is turned off. HaltLaunch refuses a STOP install again.' }
                else { Write-Output 'Sandbox mode was already off. Nothing was changed.' }
            }
        }
    }

    'ListOverrides' { Show-OverrideList }

    'RemoveOverride' {
        $shownId = & $module { param($t) ConvertTo-HLSafeText -Text $t -MaxLength 60 -SingleLine } $RemoveOverride
        $removed = [bool](& $module { param($i) Remove-HLOverride -Id $i } $RemoveOverride)
        if ($removed) { Write-Output "Override $shownId removed. That finding is a STOP finding again." }
        else { Write-Output "There is no override with that id ($shownId). Nothing was changed. List them with -ListOverrides." }
    }
}
