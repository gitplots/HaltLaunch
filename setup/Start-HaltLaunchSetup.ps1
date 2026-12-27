#Requires -Version 5.1
<#
.SYNOPSIS
    The guided setup: shows what is on this PC, offers what is missing, one yes at a time.
    Run as your NORMAL user (Start HaltLaunch.cmd does this for you).

.DESCRIPTION
    With no parameters it walks through five short screens:
      1. what HaltLaunch is, and that nothing changes without your yes;
      2. what is found and not found on this PC;
      3. the app (shortcuts) and OSV-Scanner, each after its own yes, skipped when found;
      4. the add-ons that are not set up, as a numbered list. None is chosen for you;
      5. what was not chosen, and which checks will be left out because of it, then an offer
         to look at the settings and to open the app.

    It only calls the scripts that already exist in this folder. Each of them lists what it
    would do and asks again before it changes anything. A step that needs an administrator
    window is never started here: this script prints the exact line and how to open that
    window, then waits for you and checks again. It never asks for a secret: keys and
    passwords go through setup\Set-HaltLaunchSecrets.ps1, which asks with hidden prompts.

    Run on a PC where everything is set up it says so and changes nothing.
    Run it again at any time; it only offers what is missing.

.PARAMETER Addon
    Set up only these add-ons (by id, for example package-protection). If a program the
    add-on needs (Node.js, Python, Docker Desktop) is missing it says so, with the maker's
    link, and does nothing.

.PARAMETER Remove
    Take this add-on away again (by id): runs its remove steps after a yes, then records that
    it is turned off.

.PARAMETER Status
    Only list what is found and not found. Changes nothing, asks nothing.

.PARAMETER NoApp
    Do not offer to open the app at the end.

.PARAMETER AdminChecks
    Linux and macOS: go straight to the Admin checks choice (Skip, Run once now, Keep updated).
    It prints the sudo line for you to run; it never runs sudo and never asks for a password.

.EXAMPLE
    .\setup\Start-HaltLaunchSetup.ps1

.EXAMPLE
    .\setup\Start-HaltLaunchSetup.ps1 -Status

.EXAMPLE
    .\setup\Start-HaltLaunchSetup.ps1 -Addon package-protection

.EXAMPLE
    .\setup\Start-HaltLaunchSetup.ps1 -Remove package-protection -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Addon,

    [string]$Remove,

    [switch]$Status,

    [switch]$NoApp,

    [switch]$AdminChecks
)

Set-StrictMode -Version Latest

$script:ProjectRoot = Split-Path -Parent $PSScriptRoot
# The folder every later step runs from and every printed admin line points at. It is this folder
# until the app is installed as a copy; then it is the installed copy (Select-SetupRoot).
$script:SetupRoot = $script:ProjectRoot
$script:Module = $null
$script:DryRun = $false
$script:StepsDone = $true

# ---- The parts that reach the PC. Each is small so the tests can stand in for it. ----------

function Write-SetupLine {
    <#
    .SYNOPSIS
        Says one line. Control characters are dropped, so nothing read from the PC can move the cursor.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$Text = ''
    )

    Write-Output ($Text -replace '[\x00-\x08\x0B-\x1F\x7F]', '')
}

function Read-SetupAnswer {
    <#
    .SYNOPSIS
        Asks one question and returns the trimmed answer. A closed or refused prompt is an empty answer.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Question
    )

    try {
        $answer = Read-Host $Question
        if ($null -eq $answer) { return '' }
        return ([string]$answer).Trim()
    }
    catch { return '' }
}

function Test-SetupAgreed {
    <#
    .SYNOPSIS
        $true only for y or yes.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowEmptyString()]
        [string]$Answer = ''
    )

    $Answer -match '^(y|yes)$'
}

function Read-SetupConsent {
    <#
    .SYNOPSIS
        A yes/no question; the answer is No unless the person types y or yes. With -WhatIf nothing is
        asked and the answer is No. (It returns only the answer, so a caller that wants to say "would
        ask" under -WhatIf says it itself before calling.)
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Question
    )

    if ($script:DryRun) { return $false }
    Test-SetupAgreed -Answer (Read-SetupAnswer -Question "$Question (y/N)")
}

function Test-SetupWindows {
    <#
    .SYNOPSIS
        Is this Windows? Asked of the module, which is the only place that tests the system.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($null -eq $script:Module) { return ([System.IO.Path]::DirectorySeparatorChar -eq '\') }
    [bool](& $script:Module { Test-HLWindows })
}

function Get-SetupAdminReport {
    <#
    .SYNOPSIS
        Linux and macOS: when the admin audit last left its report, or nothing when there is none.
    #>
    [CmdletBinding()]
    param()

    $path = [string](& $script:Module { Get-HLAdminAuditPath })
    if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) { (Get-Item -LiteralPath $path).LastWriteTime }
}

function Invoke-SetupAdminCheck {
    <#
    .SYNOPSIS
        Linux and macOS: the Admin checks choice. Skip (the default), run the read-only admin audit
        once, or keep it updated every week. HaltLaunch never runs sudo and never asks for a
        password: it prints the one line, the person runs it, and the report is looked for afterwards.
    #>
    [CmdletBinding()]
    param()

    $script = (Join-Path -Path (Join-Path -Path $script:SetupRoot -ChildPath 'setup') -ChildPath 'Register-HaltLaunchAdminAudit.ps1').Replace("'", "''")
    $last = Get-SetupAdminReport
    Write-SetupLine ''
    Write-SetupLine 'Admin checks: a few things can only be read with administrator rights:'
    Write-SetupLine '  the scheduled jobs of other accounts, and the whole system log.'
    Write-SetupLine 'They are read by one small script that only reads. You start it yourself with sudo;'
    Write-SetupLine 'HaltLaunch never asks for your password. Without it those parts are named as not checked.'
    if ($null -ne $last) { Write-SetupLine "The admin audit last ran on $($last.ToString('yyyy-MM-dd HH:mm'))." }
    Write-SetupLine '  1. Skip (the default)'
    Write-SetupLine '  2. Run once now'
    Write-SetupLine '  3. Keep updated (once now, then every Sunday at 09:30)'
    if ($script:DryRun) { Write-SetupLine 'Would ask: 1, 2 or 3? (-WhatIf: nothing is asked or changed.)'; return }
    $answer = ([string](Read-SetupAnswer -Question '1, 2 or 3 (Enter for 1)')).Trim()
    if ($answer -notin '2', '3') { Write-SetupLine 'Admin checks were skipped. You can choose again by running this setup again.'; return }
    $line = "sudo pwsh -NoProfile -File '$script'" + $(if ($answer -eq '3') { ' -KeepUpdated' } else { ' -Once' })
    Write-SetupLine ''
    Write-SetupLine 'Read the script first if you like; it says what it does and what it gives up. Then run this line yourself in a terminal:'
    Write-SetupLine ''
    Write-SetupLine "     $line"
    Write-SetupLine ''
    Write-SetupLine '  It shows what it will do and asks before it changes anything.'
    $null = Read-SetupAnswer -Question 'Press Enter when it has finished (or when you have decided to leave it for now)'
    $now = Get-SetupAdminReport
    if ($null -ne $now -and ($null -eq $last -or $now -gt $last)) { Write-SetupLine "The admin audit left its report on $($now.ToString('yyyy-MM-dd HH:mm')). Those parts are now checked." }
    else { Write-SetupLine 'No new report from the admin audit was found, so those parts stay named as not checked.' }
}

function Get-SetupCatalog {
    <#
    .SYNOPSIS
        The add-on catalog (HaltLaunch\Data\addons.json), read through the module.
    #>
    [CmdletBinding()]
    param()

    @(& $script:Module { Get-HLAddon })
}

function Get-SetupState {
    <#
    .SYNOPSIS
        Id, Name, State (Ready, NeedsAttention, NotSetUp), Missing and NeedsMissing for each add-on. Reads only.
    #>
    [CmdletBinding()]
    param(
        [string]$Id
    )

    if ($Id) { @(& $script:Module { param($i) Get-HLAddonState -Id $i } $Id) }
    else { @(& $script:Module { Get-HLAddonState }) }
}

function Get-SetupUpdateLine {
    <#
    .SYNOPSIS
        One line when a newer HaltLaunch has been released, otherwise nothing. Asks GitHub at most once a day,
        and not at all when the UpdateCheck setting is off. Nothing is downloaded. A check that fails says nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        $answer = & $script:Module { Test-HLUpdate -IfDue }
        if ($null -ne $answer -and [string]$answer.Status -eq 'NewerAvailable') { return [string]$answer.Message }
    }
    catch { Write-Verbose "The update check did not run: $($_.Exception.Message)" }
    ''
}

function Write-SetupUpdateLine {
    <#
    .SYNOPSIS
        Prints the update line, if there is one. A dry run only says what it would ask.
    #>
    [CmdletBinding()]
    param()

    if ($script:DryRun) {
        Write-SetupLine 'Would ask GitHub whether a newer HaltLaunch has been released (nothing is downloaded).'
        return
    }
    $update = Get-SetupUpdateLine
    if ($update) {
        Write-SetupLine ''
        Write-SetupLine $update
    }
}

function Test-SetupAppInstalled {
    <#
    .SYNOPSIS
        Is the app installed for this account (the Installed apps entry that Install-HaltLaunchApp.ps1 writes)?
        On Windows the entry alone is not enough: an entry left behind by an earlier install, whose
        folder no longer holds the app, counts as not installed, so the setup offers the shortcuts again.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $info = Get-SetupInstallInfo
    if (-not (Test-SetupWindows)) { return ($null -ne $info) }
    if ($null -eq $info -or -not [string]$info.Root) { return $false }
    Test-Path -LiteralPath (Join-Path -Path ([string]$info.Root) -ChildPath 'app\Start-HaltLaunchApp.ps1') -PathType Leaf
}

function Get-SetupInstallInfo {
    <#
    .SYNOPSIS
        Where the app is installed and how: Root and Mode (Copy or InPlace), from the Installed apps
        entry that Install-HaltLaunchApp.ps1 writes. $null when it is not installed.
    #>
    [CmdletBinding()]
    param()

    if (-not (Test-SetupWindows)) {
        # Linux and macOS: the record Install-HaltLaunchApp.ps1 leaves in HaltLaunch's data folder.
        $record = Join-Path -Path ([string](& $script:Module { Get-HLDataRoot })) -ChildPath 'install.json'
        if (-not (Test-Path -LiteralPath $record -PathType Leaf)) { return $null }
        try { $read = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json } catch { return $null }
        if ($null -eq $read -or $null -eq $read.PSObject.Properties['root']) { return $null }
        return [pscustomobject]@{ Root = [string]$read.root; Mode = $(if ($null -ne $read.PSObject.Properties['mode']) { [string]$read.mode } else { '' }) }
    }
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HaltLaunch'
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    $item = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
    if ($null -eq $item -or $null -eq $item.PSObject.Properties['InstallLocation']) { return $null }
    $mode = if ($null -ne $item.PSObject.Properties['InstallMode']) { [string]$item.InstallMode } else { '' }
    [pscustomobject]@{ Root = [string]$item.InstallLocation; Mode = $mode }
}

function Select-SetupRoot {
    <#
    .SYNOPSIS
        Chooses the folder the later steps use. When the app is installed as a COPY and this script
        runs from somewhere else (the extracted ZIP), the installed copy's folder is used and one line
        says so. Otherwise this folder is kept ("Keep this folder: HaltLaunch runs from it.").
        Says its line and returns nothing; $script:SetupRoot is the result.
    #>
    [CmdletBinding()]
    param(
        [switch]$Quiet
    )

    $info = Get-SetupInstallInfo
    if ($null -ne $info -and [string]$info.Mode -eq 'Copy' -and $info.Root) {
        $root = ([string]$info.Root).TrimEnd('\')
        $same = ($root -ieq ([string]$script:ProjectRoot).TrimEnd('\'))
        if (-not $same -and (Test-Path -LiteralPath (Join-Path -Path $root -ChildPath 'setup\Start-HaltLaunchSetup.ps1') -PathType Leaf)) {
            $script:SetupRoot = $root
            Write-SetupLine "HaltLaunch is now installed in $root. You can delete the folder you extracted."
            return
        }
        if ($same) { return }
    }
    $script:SetupRoot = $script:ProjectRoot
    if (-not $Quiet) { Write-SetupLine 'Keep this folder: HaltLaunch runs from it.' }
}

function Test-SetupProgramFound {
    <#
    .SYNOPSIS
        Is a program of that name on PATH (Docker Desktop's docker command)? Reads only.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Command
    )

    $null -ne (Get-Command -Name $Command -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
}

function Get-SetupHasTrace {
    <#
    .SYNOPSIS
        $true when the add-on now probes Complete or shows a trace of itself (a half install).
        Used to decide whether a set-up is recorded as turned on. Reads only.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Id
    )

    try { [bool](& $script:Module { param($i) $p = Get-HLAddonProbe -Id $i; [bool]($p.Complete -or $p.Trace) } $Id) }
    catch { $false }
}

function Invoke-SetupChoice {
    <#
    .SYNOPSIS
        Records that an add-on was turned on or off (the only thing this script writes itself).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Id,
        [Parameter(Mandatory = $true)] [bool]$TurnedOn
    )

    $null = & $script:Module { param($i, $o) Set-HLAddonChoice -Id $i -TurnedOn $o -Confirm:$false } $Id $TurnedOn
}

function ConvertTo-SetupArgument {
    <#
    .SYNOPSIS
        Splits a catalog command such as ".\setup\Install-Prerequisites.ps1 -Only SafeChain -SetupShell"
        into the script (relative to the project folder) and its named arguments. Nothing is run.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Command
    )

    $tokens = @($Command -split '\s+' | Where-Object { $_ })
    $arguments = @{}
    $index = 1
    while ($index -lt $tokens.Count) {
        $token = $tokens[$index]
        if ($token -notmatch '^-[A-Za-z]+$') { throw "Not a switch or parameter name: $token" }
        $name = $token.Substring(1)
        if (($index + 1) -lt $tokens.Count -and $tokens[$index + 1] -notmatch '^-') {
            $values = @($tokens[$index + 1] -split ',')
            $arguments[$name] = if ($values.Count -eq 1) { $values[0] } else { $values }
            $index += 2
        }
        else {
            $arguments[$name] = $true
            $index++
        }
    }
    $script = if ($tokens.Count -gt 0) { $tokens[0] } else { '' }
    if ($script.StartsWith('.\')) { $script = $script.Substring(2) }
    [pscustomobject]@{ Script = $script; Arguments = $arguments }
}

function Invoke-SetupScript {
    <#
    .SYNOPSIS
        Runs one of HaltLaunch's own setup scripts in this window (it lists what it will do and asks
        itself). Only a file of the form .\setup\<Name>.ps1 in this project folder is ever run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Command,

        [string]$Root = $script:SetupRoot
    )

    if ($Command -notmatch '^\.\\setup\\[A-Za-z0-9-]+\.ps1(\s|$)') { throw "That is not one of HaltLaunch's setup scripts: $Command" }
    $parsed = ConvertTo-SetupArgument -Command $Command
    $path = Join-Path -Path $Root -ChildPath $parsed.Script
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "The setup script is missing: $($parsed.Script)" }
    $arguments = $parsed.Arguments
    & $path @arguments
}

function Get-SetupAppLink {
    <#
    .SYNOPSIS
        The app's Start menu shortcut, or an empty string when there is none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $link = Join-Path -Path ([Environment]::GetFolderPath('Programs')) -ChildPath 'HaltLaunch.lnk'
    if (Test-Path -LiteralPath $link -PathType Leaf) { return $link }
    ''
}

function Open-SetupMenu {
    <#
    .SYNOPSIS
        Linux and macOS: opens the HaltLaunch menu in this window.
    #>
    [CmdletBinding()]
    param()

    $menu = Join-Path -Path (Join-Path -Path $script:SetupRoot -ChildPath 'app') -ChildPath 'Start-HaltLaunchMenu.ps1'
    if (-not (Test-Path -LiteralPath $menu -PathType Leaf)) { Write-SetupLine "The menu is missing: $menu"; return }
    & $menu
}

function Open-SetupLink {
    <#
    .SYNOPSIS
        Opens a shortcut the way a double-click does.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    Invoke-Item -LiteralPath $Path
}

function Format-SetupPath {
    <#
    .SYNOPSIS
        A path as it is written in a line to paste: bare when it needs no quotes, otherwise in single
        quotes with an apostrophe doubled.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    if ($Path -match '^[A-Za-z0-9_.:\\-]+$') { return $Path }
    "'" + $Path.Replace("'", "''") + "'"
}

# ---- The screens ---------------------------------------------------------------------------

function Show-SetupList {
    param(
        [object[]]$State,
        [bool]$AppInstalled
    )

    Write-SetupLine 'What is on this PC:'
    Write-SetupLine ('  {0,-26} {1}' -f $(if (Test-SetupWindows) { 'Basic (the app shortcuts)' } else { 'Basic (the menu entry)' }), $(if ($AppInstalled) { 'found' } else { 'not found' }))
    foreach ($item in @($State | Where-Object { $_.Id -ne 'basic' })) {
        $word = switch ([string]$item.State) { 'Ready' { 'found' } 'NeedsAttention' { 'needs attention' } default { 'not found' } }
        Write-SetupLine ('  {0,-26} {1}' -f $item.Name, $word)
    }
    $shown = @{}
    foreach ($addon in @(Get-SetupCatalog)) {
        if ($null -eq $addon.needs -or $shown.ContainsKey([string]$addon.needs.what)) { continue }
        $shown[[string]$addon.needs.what] = $true
        $match = @($State | Where-Object { $_.Id -eq $addon.id }) | Select-Object -First 1
        $missing = ($null -ne $match -and [bool]$match.NeedsMissing)
        Write-SetupLine ('  {0,-26} {1}  ({2} needs it)' -f $addon.needs.what, $(if ($missing) { 'not found' } else { 'found' }), $addon.name)
    }
    # An add-on with more than one way to get it: each program that is one of the ways (Docker Desktop).
    foreach ($addon in @(Get-SetupCatalog)) {
        foreach ($way in @(Get-SetupWay -Addon $addon | Where-Object { [string]$_.kind -eq 'program' })) {
            if ($shown.ContainsKey([string]$way.name)) { continue }
            $shown[[string]$way.name] = $true
            Write-SetupLine ('  {0,-26} {1}  (one way to get {2})' -f $way.name, $(if (Test-SetupProgramFound -Command ([string]$way.command)) { 'found' } else { 'not found' }), $addon.name)
        }
    }
}

function Get-SetupWay {
    <#
    .SYNOPSIS
        The ways an add-on can be had (catalog field ways), or nothing for an add-on with one way.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [object]$Addon
    )

    if ($null -ne $Addon.PSObject.Properties['ways']) { @($Addon.ways | Where-Object { $null -ne $_ }) }
}

function Copy-SetupLine {
    <#
    .SYNOPSIS
        Puts one line on the clipboard, so the person can paste it instead of selecting it by hand.
        $true when that worked. It never stops the setup: a PC without a clipboard gives $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Text
    )

    try { Set-Clipboard -Value $Text -ErrorAction Stop; return $true }
    catch { return $false }
}

function Show-AdminStep {
    param(
        [string]$Command
    )

    $parsed = ConvertTo-SetupArgument -Command $Command
    $path = (Join-Path -Path $script:SetupRoot -ChildPath $parsed.Script).Replace("'", "''")
    $rest = @($Command -split '\s+' | Where-Object { $_ } | Select-Object -Skip 1) -join ' '
    if (-not (Test-SetupWindows)) {
        $line = "sudo pwsh -NoProfile -File '$path'"
        if ($rest) { $line += " $rest" }
        Write-SetupLine ''
        Write-SetupLine 'This step needs administrator rights. HaltLaunch never asks for your password and never runs sudo for you.'
        Write-SetupLine '  Read this line, then run it yourself in a terminal:'
        Write-SetupLine ''
        Write-SetupLine "     $line"
        Write-SetupLine ''
        Write-SetupLine '  The script lists what it will do and asks before it changes anything.'
        return
    }
    # A long line wraps in the window, and the last character is easily missed when it is selected
    # by hand. So a path that needs no quotes is printed without them: then a missed character
    # cannot leave an open quote behind. Any other path keeps its quotes.
    $shown = Format-SetupPath -Path (Join-Path -Path $script:SetupRoot -ChildPath $parsed.Script)
    $line = "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $shown"
    if ($rest) { $line += " $rest" }
    $copied = (-not $script:DryRun) -and (Copy-SetupLine -Text $line)
    Write-SetupLine ''
    Write-SetupLine 'This step needs an administrator window. HaltLaunch does not open one for you.'
    Write-SetupLine '  1. Click Start, type PowerShell, right-click Windows PowerShell, choose Run as administrator.'
    Write-SetupLine '  2. Read this line, then paste it into that window and press Enter:'
    Write-SetupLine ''
    Write-SetupLine "     $line"
    Write-SetupLine ''
    if ($copied) {
        Write-SetupLine '  The line is also on the clipboard (it replaced what was there): in the administrator'
        Write-SetupLine '  window press Ctrl+V, or right-click, and then Enter.'
    }
    Write-SetupLine '  The script lists what it will do and asks before it changes anything.'
    Write-SetupLine '  Close the administrator window when it is finished.'
}

function Invoke-SetupStep {
    <#
    .SYNOPSIS
        Runs the steps of one add-on in order. A normal step runs here; an administrator step is only
        printed, and the person is asked to press Enter when it is done. It says its lines and returns
        nothing: $script:StepsDone is $false afterwards if a step stopped.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [object]$Addon,
        # Empty for an add-on that is only a program the person installs themselves.
        [AllowEmptyCollection()] [object[]]$Step = @()
    )

    $script:StepsDone = $true
    foreach ($item in $Step) {
        if ([bool]$item.admin) {
            Show-AdminStep -Command ([string]$item.command)
            $null = Read-SetupAnswer -Question 'Press Enter when it has finished (or when you have decided to leave it for now)'
            continue
        }
        try { Invoke-SetupScript -Command ([string]$item.command) -Root $script:SetupRoot }
        catch {
            Write-SetupLine "That step stopped: $($_.Exception.Message)"
            Write-SetupLine "Nothing more was run for $($Addon.name)."
            $script:StepsDone = $false
            return
        }
    }
}

function Write-SetupResultLine {
    param(
        [object]$Addon,
        [bool]$Removing = $false
    )

    $now = @(Get-SetupState -Id ([string]$Addon.id)) | Select-Object -First 1
    if ($null -eq $now) { return }
    if ($Removing) {
        if ($now.State -eq 'NotSetUp') { Write-SetupLine "$($Addon.name) is removed." }
        else { Write-SetupLine "$($Addon.name) still shows as $(if ($now.State -eq 'Ready') { 'set up' } else { 'needing attention' }). Run the steps above again if you want it gone." }
        return
    }
    if ($now.State -eq 'Ready') { Write-SetupLine "$($Addon.name) is set up." }
    else {
        Write-SetupLine "$($Addon.name) is not complete yet."
        foreach ($line in @($now.Missing | Select-Object -First 3)) { Write-SetupLine "  $line" }
        if ([bool]$Addon.restart) { Write-SetupLine '  Windows may need a restart before this shows as set up.' }
    }
}

function Write-SetupWay {
    <#
    .SYNOPSIS
        For an add-on with more than one way to get it: says that either one is enough, and what each gives.
        A program (Docker Desktop) is shown with its maker's link and is never installed here.
    #>
    param(
        [object]$Addon
    )

    $ways = @(Get-SetupWay -Addon $Addon)
    if ($ways.Count -eq 0) { return }
    if ($ways.Count -eq 1) { Write-SetupLine "$($Addon.name) is had in one way:" }
    else { Write-SetupLine "$($Addon.name) can be had in $($ways.Count) ways. Either one is enough:" }
    $number = 0
    foreach ($way in $ways) {
        $number++
        Write-SetupLine "  $number. $($way.name): $($way.gives)"
        if ([string]$way.kind -eq 'program') {
            $found = Test-SetupProgramFound -Command ([string]$way.command)
            Write-SetupLine "     $(if ($found) { 'It is on this PC.' } else { "It is not on this PC. Get it from its maker (HaltLaunch does not install it): $($way.link)" })"
        }
        else { Write-SetupLine '     It needs an administrator window and a restart; you get the exact line to paste there.' }
    }
}

function Complete-SetupChoice {
    <#
    .SYNOPSIS
        After the steps of a set-up: records the add-on as turned on only if it now probes complete or
        shows a trace. Otherwise records nothing and says so. Returns $true when it was recorded.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [object]$Addon
    )

    if (Get-SetupHasTrace -Id ([string]$Addon.id)) {
        Invoke-SetupChoice -Id ([string]$Addon.id) -TurnedOn $true
        return $true
    }
    $false
}

function Invoke-SetupAddon {
    <#
    .SYNOPSIS
        Sets up one add-on: says what is missing, asks, runs the steps, checks again, and only then
        records the choice (and only when something of it is there). An add-on that already shows as
        set up offers to run its steps again, to repair it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Id
    )

    $addon = @(Get-SetupCatalog | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
    if ($null -eq $addon) {
        Write-SetupLine "There is no add-on called '$Id'. The names are: $((@(Get-SetupCatalog) | ForEach-Object { $_.id }) -join ', ')."
        return
    }
    $state = @(Get-SetupState -Id $Id) | Select-Object -First 1
    if ($null -ne $state -and $state.State -eq 'Ready') {
        Write-SetupLine "$($addon.name) is already set up."
        Write-SetupLine "What its steps give up: $($addon.givesUp)"
        if ($script:DryRun) {
            Write-SetupLine "Would ask: Run its setup steps again to repair it? (-WhatIf: nothing is asked or changed.)"
            return
        }
        if (-not (Read-SetupConsent -Question 'Run its setup steps again to repair it?')) {
            Write-SetupLine "$($addon.name) left as it is. Nothing to do."
            return
        }
    }
    else {
        if ($null -ne $state -and [bool]$state.NeedsMissing -and $null -ne $addon.needs) {
            Write-SetupLine "$($addon.needs.what) is not installed on this PC, and $($addon.name) needs it."
            Write-SetupLine "Get it from its maker: $($addon.needs.link)"
            Write-SetupLine 'Then run this setup again. Nothing was changed.'
            return
        }
        Write-SetupLine ''
        Write-SetupLine "$($addon.name): $($addon.lets)"
        Write-SetupWay -Addon $addon
        Write-SetupLine "What it gives up: $($addon.givesUp)"
        if ($null -ne $addon.PSObject.Properties['freeUseOnly'] -and $addon.freeUseOnly) { Write-SetupLine "Free use only: $($addon.freeUseOnly)" }
        if ([bool]$addon.admin) { Write-SetupLine 'It needs an administrator window; you will get the exact line to paste there.' }
        if (@($addon.setup).Count -eq 0) {
            # Only a program the person installs themselves: there is nothing for HaltLaunch to run.
            Write-SetupLine "HaltLaunch has no step of its own for $($addon.name). Once the program is there, $($addon.name) is ready. Nothing was changed."
            return
        }
        $question = "Set up $($addon.name)?"
        $adminWay = @(Get-SetupWay -Addon $addon | Where-Object { [string]$_.kind -eq 'admin' }) | Select-Object -First 1
        if ($null -ne $adminWay) { $question = "Set up $($addon.name) with $($adminWay.name)?" }
        if ($script:DryRun) {
            Write-SetupLine "Would ask: $question (-WhatIf: nothing is asked or changed.)"
            return
        }
        if (-not (Read-SetupConsent -Question $question)) {
            Write-SetupLine "$($addon.name) left as it is."
            return
        }
    }
    Invoke-SetupStep -Addon $addon -Step @($addon.setup)
    $recorded = Complete-SetupChoice -Addon $addon
    if ($script:StepsDone -and $recorded) { Write-SetupResultLine -Addon $addon }
    elseif (-not $recorded) {
        Write-SetupLine "Nothing was set up for $($addon.name)."
        if ($script:StepsDone) { Write-SetupResultLine -Addon $addon }
    }
}
function Invoke-SetupRemoval {
    <#
    .SYNOPSIS
        Takes one add-on away: asks, runs the catalog's remove steps, records that it is turned off.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Id
    )

    $addon = @(Get-SetupCatalog | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
    if ($null -eq $addon) {
        Write-SetupLine "There is no add-on called '$Id'. The names are: $((@(Get-SetupCatalog) | ForEach-Object { $_.id }) -join ', ')."
        return
    }
    $state = @(Get-SetupState -Id $Id) | Select-Object -First 1
    if ($null -ne $state -and $state.State -eq 'NotSetUp') {
        Write-SetupLine "$($addon.name) is not set up. Nothing to remove."
        return
    }
    if (@($addon.remove).Count -eq 0) {
        Write-SetupLine "HaltLaunch has no step of its own for $($addon.name): it is a program you installed yourself. To take it away, remove that program."
        return
    }
    Write-SetupLine ''
    Write-SetupLine "Remove $($addon.name). These steps would run:"
    foreach ($step in @($addon.remove)) { Write-SetupLine "  $($step.command)$(if ([bool]$step.admin) { '   (administrator window)' })" }
    Write-SetupLine 'Your reports and your own files are not touched.'
    if ($script:DryRun) {
        Write-SetupLine "Would ask: Remove $($addon.name)? (-WhatIf: nothing is asked or changed.)"
        return
    }
    if (-not (Read-SetupConsent -Question "Remove $($addon.name)?")) {
        Write-SetupLine "$($addon.name) left as it is."
        return
    }
    Invoke-SetupStep -Addon $addon -Step @($addon.remove)
    if ($script:StepsDone) {
        if ($Id -ne 'basic') { Invoke-SetupChoice -Id $Id -TurnedOn $false }
        Write-SetupResultLine -Addon $addon -Removing $true
    }
}

function Read-SetupNumber {
    <#
    .SYNOPSIS
        Numbers typed from a list of Count items: Picked (positions, once each) and Ignored (what was
        not on the list). Nothing typed, or only things off the list, picks nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$Answer = '',
        [Parameter(Mandatory = $true)] [int]$Count
    )

    $picked = New-Object System.Collections.Generic.List[int]
    $ignored = New-Object System.Collections.Generic.List[string]
    foreach ($token in @($Answer -split '[,\s]+' | Where-Object { $_ })) {
        $number = 0
        if ([int]::TryParse($token, [ref]$number) -and $number -ge 1 -and $number -le $Count) {
            if (-not $picked.Contains($number)) { $picked.Add($number) }
        }
        else { $ignored.Add($token) }
    }
    [pscustomobject]@{ Picked = $picked.ToArray(); Ignored = $ignored.ToArray() }
}

function Write-SetupLeftOut {
    <#
    .SYNOPSIS
        The last screen's list: each add-on that is not set up, and what is left out because of it.
    #>
    param(
        [object[]]$State
    )

    $left = @($State | Where-Object { $_.Id -ne 'basic' -and $_.State -ne 'Ready' })
    Write-SetupLine ''
    if ($left.Count -eq 0) {
        Write-SetupLine 'Nothing is left out: every add-on is set up.'
        return
    }
    Write-SetupLine 'Not set up, and what that leaves out:'
    $catalog = @(Get-SetupCatalog)
    foreach ($item in $left) {
        $addon = @($catalog | Where-Object { $_.id -eq $item.Id }) | Select-Object -First 1
        if ($null -eq $addon) { continue }
        $adds = @($addon.checks | ForEach-Object { [string]$_.adds } | Select-Object -Unique)
        if ($adds.Count -gt 0) {
            Write-SetupLine "  $($addon.name): the checks will not look at $($adds -join '; ')."
        }
        else {
            $lets = [string]$addon.lets
            $plain = if ($lets.Length -gt 0) { $lets.Substring(0, 1).ToLowerInvariant() + $lets.Substring(1).TrimEnd('.') } else { 'use it' }
            Write-SetupLine "  $($addon.name): you will not be able to $plain."
        }
    }
    Write-SetupLine 'Any result that leaves checks out says so first, and says "basic check" beside the verdict.'
}

function Invoke-HaltLaunchSetup {
    <#
    .SYNOPSIS
        The whole guided setup (or -Addon, -Remove, -Status). -DryRun asks nothing and runs nothing.
    #>
    [CmdletBinding()]
    param(
        [string[]]$Addon,
        [string]$Remove,
        [switch]$Status,
        [switch]$NoApp,
        [switch]$AdminChecks,
        [switch]$DryRun
    )

    $script:DryRun = [bool]$DryRun
    $script:SetupRoot = $script:ProjectRoot
    if ($Addon -and $Remove) { throw 'Use -Addon or -Remove, not both.' }
    if ($AdminChecks) {
        if (Test-SetupWindows) { Write-SetupLine 'On Windows the admin checks are part of Background watching: run this setup with -Addon background-watching.'; return }
        if ([bool](Test-SetupAppInstalled)) { Select-SetupRoot -Quiet }
        Invoke-SetupAdminCheck
        return
    }

    $states = @(Get-SetupState)
    $installed = [bool](Test-SetupAppInstalled)

    if ($Status) {
        Show-SetupList -State $states -AppInstalled $installed
        return
    }
    # Run from the extracted ZIP with an installed copy already there: every later step uses the copy.
    if ($installed -and ($Addon -or $Remove)) { Select-SetupRoot -Quiet }
    if ($Remove) { Invoke-SetupRemoval -Id $Remove; return }
    if ($Addon) {
        foreach ($id in $Addon) { Invoke-SetupAddon -Id $id }
        return
    }

    # Screen 1
    Write-SetupLine 'HaltLaunch checks software before you run it, and checks this PC''s own security settings.'
    Write-SetupLine 'It starts with a basic check; add-ons add more checks, and you choose which ones.'
    Write-SetupLine 'Nothing on this PC is changed without your yes, and you can say no to anything.'
    Write-SetupLine ''
    if ($installed) { Select-SetupRoot }

    # Screen 2
    Show-SetupList -State $states -AppInstalled $installed
    if ($installed -and @($states | Where-Object { $_.State -ne 'Ready' }).Count -eq 0) {
        Write-SetupLine ''
        Write-SetupLine 'Everything is already set up. Nothing was changed.'
        if (-not (Test-SetupWindows)) {
            $last = Get-SetupAdminReport
            $when = if ($null -ne $last) { "last ran on $($last.ToString('yyyy-MM-dd HH:mm'))" } else { 'has not run, so the parts that need administrator rights are named as not checked' }
            Write-SetupLine "The admin audit $when. To choose (skip, once, or every week): run this setup with -AdminChecks."
        }
        Write-SetupUpdateLine
        return
    }

    # Screen 3: the app and OSV-Scanner
    if (-not $installed) {
        $basic = @(Get-SetupCatalog | Where-Object { $_.id -eq 'basic' }) | Select-Object -First 1
        Write-SetupLine ''
        Write-SetupLine "$(if (Test-SetupWindows) { 'The app' } else { 'The menu' }): $($basic.lets)"
        Write-SetupLine "What it gives up: $($basic.givesUp)"
        $appQuestion = if (Test-SetupWindows) { 'Add HaltLaunch to your Desktop and Start menu?' } else { 'Add HaltLaunch to your applications menu, with a haltlaunch command?' }
        if ($script:DryRun) { Write-SetupLine "Would ask: $appQuestion (-WhatIf: nothing is asked or changed.)" }
        elseif (Read-SetupConsent -Question $appQuestion) {
            Invoke-SetupStep -Addon $basic -Step @($basic.setup)
            # A copy install succeeded: every later step and printed line uses the installed copy.
            Select-SetupRoot
        }
        else {
            Write-SetupLine $(if (Test-SetupWindows) { 'The app was left as it is.' } else { 'The menu entry was left as it is.' })
            Select-SetupRoot
        }
    }
    $osv = @($states | Where-Object { $_.Id -eq 'known-problem-lookups' -and $_.State -ne 'Ready' }) | Select-Object -First 1
    if ($null -ne $osv) { Invoke-SetupAddon -Id 'known-problem-lookups' }

    # Screen 4: the add-ons
    $catalog = @(Get-SetupCatalog)
    $offer = @($states | Where-Object { $_.State -ne 'Ready' -and $_.Id -ne 'basic' -and $_.Id -ne 'known-problem-lookups' })
    if ($offer.Count -gt 0) {
        Write-SetupLine ''
        Write-SetupLine 'These add-ons are not set up yet:'
        $number = 0
        foreach ($item in $offer) {
            $number++
            $entry = @($catalog | Where-Object { $_.id -eq $item.Id }) | Select-Object -First 1
            $note = if ($item.State -eq 'NeedsAttention') { '  (needs attention)' } else { '' }
            Write-SetupLine ('  {0}. {1} - {2}{3}' -f $number, $item.Name, $entry.lets, $note)
        }
        Write-SetupLine 'None are chosen unless you type their numbers. You can add any of these later from the app''s Set up screen, or by running this setup again.'
        if ($script:DryRun) { Write-SetupLine 'Would ask which numbers to set up.' }
        else {
            $answer = Read-SetupAnswer -Question 'Numbers to set up now, like 1 3 (Enter for none)'
            $typed = Read-SetupNumber -Answer $answer -Count $offer.Count
            foreach ($token in @($typed.Ignored)) { Write-SetupLine "'$token' is not on the list, so it was ignored." }
            foreach ($position in @($typed.Picked)) { Invoke-SetupAddon -Id ([string]$offer[$position - 1].Id) }
        }
    }

    # The Admin checks choice (Linux and macOS; on Windows it is part of Background watching).
    if (-not (Test-SetupWindows)) { Invoke-SetupAdminCheck }

    # Screen 5
    Write-SetupLeftOut -State @(Get-SetupState)
    Write-SetupLine ''
    if ($script:DryRun) { Write-SetupLine 'Would ask: Look at HaltLaunch''s settings now?' }
    elseif (Read-SetupConsent -Question 'Look at HaltLaunch''s settings now?') {
        try { Invoke-SetupScript -Command '.\setup\Set-HaltLaunchSettings.ps1' -Root $script:SetupRoot }
        catch { Write-SetupLine "The settings could not be shown: $($_.Exception.Message)" }
    }
    $openMenu = $false
    if (-not $NoApp -and $script:DryRun) { Write-SetupLine 'Would ask: Open HaltLaunch now?' }
    elseif (-not $NoApp -and -not (Test-SetupWindows)) { $openMenu = Read-SetupConsent -Question 'Open HaltLaunch now?' }
    elseif (-not $NoApp) {
        if (Read-SetupConsent -Question 'Open HaltLaunch now?') {
            $link = Get-SetupAppLink
            if ($link) { Open-SetupLink -Path $link }
            else {
                # No icon to open. Say so, show where HaltLaunch is and how to open it. Nothing is
                # started from here: this setup never starts a program by itself.
                $folder = ([string]$script:SetupRoot).TrimEnd('\')
                Write-SetupLine 'There is no HaltLaunch icon on your Desktop or in the Start menu, so there is nothing to click yet.'
                Write-SetupLine "HaltLaunch is in this folder: $folder"
                Write-SetupLine 'So it was not opened. To open the app, double-click "Open HaltLaunch.cmd" in that folder, or run this line in PowerShell:'
                Write-SetupLine "  powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $(Format-SetupPath -Path (Join-Path -Path $folder -ChildPath 'app\Start-HaltLaunchApp.ps1'))"
                Write-SetupLine 'To get the icons, run this setup again and answer yes to "Add HaltLaunch to your Desktop and Start menu?".'
            }
        }
    }
    Write-SetupUpdateLine
    Write-SetupLine ''
    Write-SetupLine 'Setup is finished. Run it again at any time; it only offers what is missing.'
    # Linux and macOS: the menu opens in this window, so it comes after the last line of the setup.
    if ($openMenu) { Open-SetupMenu }
}

# Loaded with a dot (by the tests): only the functions above are wanted.
if ($MyInvocation.InvocationName -eq '.') { return }

# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user: HaltLaunch is set up for your own account and never runs elevated.'
}

Import-Module (Join-Path $script:ProjectRoot 'HaltLaunch\HaltLaunch.psd1') -Force
$script:Module = Get-Module HaltLaunch
Invoke-HaltLaunchSetup -Addon $Addon -Remove $Remove -Status:$Status -NoApp:$NoApp -AdminChecks:$AdminChecks -DryRun:$WhatIfPreference
