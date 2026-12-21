#Requires -Version 5.1
<#
.SYNOPSIS
    The guided uninstaller: goes through everything HaltLaunch put on this PC, one part at a
    time, and removes only what you say yes to.

.DESCRIPTION
    Run as your NORMAL user. Never run this in an admin window: it refuses.

    For each part it lists what would be removed, says what you give up, and asks (y/N). The
    answer is No unless you type y. The parts, in this order:

      a. The app: its shortcuts and its entry under Windows' Installed apps (and the copied
         folder, when the app was copied).
      b. The scheduled tasks and C:\ProgramData\HaltLaunch. This needs an admin window, so the
         exact command is printed for you to run. This script does not run it.
      c. Stored secrets. Default: keep.
      d. Saved settings and data in %LOCALAPPDATA%\HaltLaunch. Default: keep.
      e. Add-on tools (Safe Chain, OSV-Scanner, the Python tools, ClamAV, YARA-X, capa,
         Grype). It hands off to the scripts that set them up, which ask about each item.
      f. The isolation and virtual-machine access changes. These need an admin window too, so
         the exact commands are printed for you to run.

    On Linux and macOS the parts are the same, with these differences:
      a. The menu entry and the haltlaunch command.
      b. Your own background tasks are removed here after a yes (they need no administrator).
         The admin audit needs administrator rights, so its sudo line is printed for you to run.
         This script never runs sudo and never asks for a password.
      c, d. HaltLaunch's own key in your password store is offered for removal only when the
         secrets and the data it locks are being removed too.
      f. Not there: Windows Sandbox and Hyper-V are parts of Windows.

    It uses the removal switches the other setup scripts already have; it has no removal code
    of its own except for the data folder in part d.

    Never touched: the project folder, the folder you unpacked the ZIP into, and your reports
    in Documents\SecurityReviews.

    It ends with a plain summary: removed, kept, and still needs an admin step.

.PARAMETER Pause
    Wait for Enter at the end. Used when Windows starts this script from Installed apps, so
    the window does not close before you have read the summary.

.EXAMPLE
    .\setup\Uninstall-HaltLaunch.ps1 -WhatIf
    Prints the plan. Asks nothing and changes nothing.

.EXAMPLE
    .\setup\Uninstall-HaltLaunch.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Pause
)

Set-StrictMode -Version Latest

# ---- Small wrappers, so a test can stand in for the real thing ---------------------------
function Test-ElevatedWindow {
    # An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
    try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
}

function Read-YesNo {
    # Yes only for y or yes. Enter, anything else and closing the window are No.
    param([string]$Question)
    $answer = Read-Host "$Question (y/N)"
    [bool]($answer -match '^\s*(y|yes)\s*$')
}

function Invoke-SetupScript {
    # Runs one of the other setup scripts, in this window, with its own switches.
    param([string]$SetupFolder, [string]$Name, [hashtable]$Arguments = @{})
    & (Join-Path $SetupFolder $Name) @Arguments
}

function Get-HaltLaunchTaskName {
    try { @(Get-ScheduledTask -TaskPath '\HaltLaunch\' -ErrorAction Stop | ForEach-Object { [string]$_.TaskName }) }
    catch { @() }
}

function Test-HyperVAdministrator {
    # Whether this sign-in is in the local group Hyper-V Administrators (what Enable-VMAccess.ps1 adds).
    try { [bool]@([Security.Principal.WindowsIdentity]::GetCurrent().Groups | Where-Object { $_.Value -eq 'S-1-5-32-578' }).Count }
    catch { $false }
}

function Get-AdminCommandLine {
    # The line to paste into an admin PowerShell window. The path sits in single quotes; an apostrophe in it is doubled.
    param([string]$SetupFolder, [string]$Name, [string]$Arguments)
    "& '{0}' {1}" -f (Join-Path $SetupFolder $Name).Replace("'", "''"), $Arguments
}

function Get-SudoCommandLine {
    # Linux and macOS: the line to run yourself in a terminal. The path sits in single quotes; an apostrophe in it is closed, escaped and opened again.
    param([string]$SetupFolder, [string]$Name, [string]$Arguments)
    "sudo pwsh -NoProfile -File '{0}' {1}" -f (Join-Path $SetupFolder $Name).Replace("'", "'\''"), $Arguments
}
function Get-UserTaskLine {
    # Linux and macOS: HaltLaunch's own background tasks that are there now, one line each (from the task script's -Status).
    param([string]$SetupFolder)
    try { @(Invoke-SetupScript -SetupFolder $SetupFolder -Name 'Register-HaltLaunchUserTasks.ps1' -Arguments @{ Status = $true } | ForEach-Object { [string]$_ } | Where-Object { $_ -match '\s(in place|changed)\s' }) }
    catch { @() }
}
function Clear-StoreKey {
    # Linux and macOS: takes HaltLaunch's own key out of the password store. $true when it is gone.
    param([string]$ProjectRoot)
    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) {
        Import-Module (Join-Path (Join-Path $ProjectRoot 'HaltLaunch') 'HaltLaunch.psd1')
        $module = Get-Module -Name HaltLaunch
    }
    [bool](& $module { Remove-HLKeyringStoreKey -Confirm:$false })
}
function Get-InstallMode {
    # Copy or InPlace, as the app install recorded it (the registry on Windows, install.json elsewhere); '' when unknown.
    param([hashtable]$Context)
    try {
        if ([string]$Context['System'] -in 'Linux', 'MacOS') { return [string](Get-Content -LiteralPath ([string]$Context['RecordPath']) -Raw -ErrorAction Stop | ConvertFrom-Json).mode }
        [string](Get-ItemProperty -LiteralPath ([string]$Context.RegistryPath) -ErrorAction Stop).InstallMode
    }
    catch { '' }
}
function Test-DataFolder {
    # Only ever empty the exact folder HaltLaunch keeps its data in: <LocalAppData>\HaltLaunch (Linux and macOS: the data folder inside the folder the module names).
    param([string]$Path, [string]$LocalAppData)
    if (-not $Path -or -not $LocalAppData) { return $false }
    $expected = [IO.Path]::GetFullPath((Join-Path $LocalAppData 'HaltLaunch')).TrimEnd('\')
    [IO.Path]::GetFullPath($Path).TrimEnd('\') -ieq $expected
}

function Get-DataFolderItem {
    # What is in the data folder, without the secrets folder (part c is about that).
    param([string]$DataRoot)
    if (-not (Test-Path -LiteralPath $DataRoot -PathType Container)) { return @() }
    @(Get-ChildItem -LiteralPath $DataRoot -Force | Where-Object { $_.Name -ne 'secrets' })
}

function Remove-DataFolderContent {
    # Part d: empties the data folder. The secrets folder is left alone; the folder itself goes only when it is empty.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$DataRoot, [string]$LocalAppData)
    if (-not (Test-DataFolder -Path $DataRoot -LocalAppData $LocalAppData)) { throw "Refusing to empty $DataRoot : it is not HaltLaunch's data folder." }
    # Only a clear yes goes on. A question that cannot be asked (no console) is a no.
    $yes = $false
    try { $yes = [bool]$PSCmdlet.ShouldProcess($DataRoot, 'Delete the saved settings and data') } catch { $yes = $false; Write-Warning 'The question could not be asked in this window, so nothing was changed.' }
    if (-not $yes) { return }
    foreach ($item in @(Get-DataFolderItem -DataRoot $DataRoot)) { Remove-Item -LiteralPath $item.FullName -Recurse -Force }
    # The secrets folder goes only when nothing is left in it (the secrets were deleted in part c).
    $secretFolder = Join-Path $DataRoot 'secrets'
    if ((Test-Path -LiteralPath $secretFolder -PathType Container) -and @(Get-ChildItem -LiteralPath $secretFolder -Force).Count -eq 0) { Remove-Item -LiteralPath $secretFolder -Force }
    if ((Test-Path -LiteralPath $DataRoot) -and @(Get-ChildItem -LiteralPath $DataRoot -Force).Count -eq 0) { Remove-Item -LiteralPath $DataRoot -Force }
}

function Invoke-HaltLaunchUninstall {
    <#
    .SYNOPSIS
        The whole guided flow. Context: SetupFolder, ProjectRoot, LocalAppData, DataRoot,
        RegistryPath, ProgramDataFolder. With -PlanOnly it prints the plan, asks nothing and
        changes nothing. Returns Removed, Kept and AdminSteps (lists of plain lines).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'A guided, interactive script: the text is for the person at the keyboard.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [switch]$PlanOnly
    )

    $removed = New-Object System.Collections.Generic.List[string]
    $kept = New-Object System.Collections.Generic.List[string]
    $adminSteps = New-Object System.Collections.Generic.List[string]
    $setup = [string]$Context.SetupFolder
    # Linux and macOS have other parts than Windows: own tasks without an administrator, a sudo line, a key in the password store.
    $unix = [string]$Context['System'] -in 'Linux', 'MacOS'
    $reports = if ($unix) { 'Documents/SecurityReviews' } else { 'Documents\SecurityReviews' }
    $unpacked = if ($unix) { 'the folder you unpacked the download into' } else { 'the folder you unpacked the ZIP into' }
    # Read now: on Linux and macOS the record sits in the data folder, which part d may delete.
    $mode = Get-InstallMode -Context $Context
    $say = { param($text) Write-Host $text }
    $ask = { param($question) if ($PlanOnly) { $false } else { Read-YesNo -Question $question } }
    $run = {
        # Runs another setup script; a failure is reported and counted as kept, and the flow goes on.
        param($name, $arguments, $label)
        try { Invoke-SetupScript -SetupFolder $setup -Name $name -Arguments $arguments | ForEach-Object { & $say "  $_" }; $true }
        catch { & $say "  $name stopped: $($_.Exception.Message)"; $kept.Add("$label ($name stopped; nothing more was removed there)"); $false }
    }

    & $say 'HaltLaunch guided uninstall. Nothing is removed without your yes; the answer is No unless you type y.'
    & $say "Never touched: the project folder ($($Context.ProjectRoot)), $unpacked, and your reports in $reports."
    if ($PlanOnly) { & $say 'This is the plan only (-WhatIf): nothing is asked and nothing is changed.' }

    # ---- a. The app --------------------------------------------------------------------------
    & $say ''
    $appName = if ($unix) { 'The menu entry and the haltlaunch command' } else { 'The app' }
    & $say $(if ($unix) { 'a. The menu entry and the haltlaunch command' } else { 'a. The app: shortcuts and the entry under Installed apps' })
    $appLines = @()
    try { $appLines = @(Invoke-SetupScript -SetupFolder $setup -Name 'Install-HaltLaunchApp.ps1' -Arguments @{ Uninstall = $true; WhatIf = $true } | ForEach-Object { [string]$_ }) }
    catch { $appLines = @("  could not be listed: $($_.Exception.Message)") }
    $appLines | Where-Object { $_ -and $_ -notmatch '^Nothing was changed' } | ForEach-Object { & $say "  $_" }
    $appThere = -not [bool]@($appLines | Where-Object { $_ -match 'nothing: the app is not installed|nothing: HaltLaunch is not installed|could not be listed' }).Count
    $removeApp = $false
    if (-not $appThere) { $kept.Add("${appName}: not installed for this account") }
    elseif ($unix) {
        & $say '  What you give up: the haltlaunch command and the entry in your applications menu. The commands still work from the project folder.'
        $removeApp = & $ask 'Remove them?'
        if (-not $removeApp) { $kept.Add($appName) }
    }
    else {
        & $say '  What you give up: the HaltLaunch shortcuts and its entry under Installed apps. The commands still work from the project folder.'
        $removeApp = & $ask 'Remove the app?'
        if (-not $removeApp) { $kept.Add('The app (shortcuts and the Installed apps entry)') }
    }

    # ---- b. Scheduled tasks and the admin-only folder ----------------------------------------
    & $say ''
    $removeUserTasks = $false
    $programData = [string]$Context.ProgramDataFolder
    $hasProgramData = [bool]($programData -and (Test-Path -LiteralPath $programData))
    if ($unix) {
        & $say 'b. Background tasks'
        $userTasks = @(Get-UserTaskLine -SetupFolder $setup)
        if ($userTasks.Count -eq 0) {
            & $say '  Your own tasks (the Downloads watcher, the weekly review): none are registered.'
            $kept.Add('Your own background tasks: none are registered')
        }
        else {
            & $say '  Your own tasks (no administrator needed):'
            foreach ($line in $userTasks) { & $say "    $line" }
            & $say '  What you give up: new downloads are no longer checked by themselves, and there is no weekly review.'
            $removeUserTasks = & $ask 'Switch them off and remove them?'
            if (-not $removeUserTasks) { $kept.Add('Your own background tasks (the watcher and the weekly review)') }
        }
        if (-not $hasProgramData) {
            & $say "  The admin audit: not set up ($programData does not exist)."
            $kept.Add('The admin audit: it is not set up')
        }
        else {
            & $say "  The admin audit: $programData  (and its weekly run, if you chose Keep updated)"
            & $say '  What you give up: the scheduled jobs of other accounts and the whole system log are named as not checked again.'
            $line = Get-SudoCommandLine -SetupFolder $setup -Name 'Register-HaltLaunchAdminAudit.ps1' -Arguments '-Unregister'
            & $say '  This needs administrator rights. This script does not run it and never asks for your password. The line, for you to run in a terminal:'
            & $say "    $line"
            if (& $ask 'Do you want to remove it (by running that line yourself)?') { $adminSteps.Add($line) }
            else { $kept.Add("The admin audit ($programData)") }
        }
    }
    else {
    & $say 'b. Scheduled tasks and C:\ProgramData\HaltLaunch'
    $tasks = @(Get-HaltLaunchTaskName)
    if ($tasks.Count -eq 0 -and -not $hasProgramData) {
        & $say '  nothing: no HaltLaunch task is registered and that folder does not exist.'
        $kept.Add('Scheduled tasks: none are registered')
    }
    else {
        foreach ($task in $tasks) { & $say "  task       \HaltLaunch\$task" }
        if ($hasProgramData) { & $say "  folder     $programData  (and everything in it)" }
        & $say '  What you give up: new downloads are no longer checked by themselves, and there is no weekly review or admin audit.'
        $line = Get-AdminCommandLine -SetupFolder $setup -Name 'Register-HaltLaunchTasks.ps1' -Arguments '-Unregister'
        & $say '  This needs an admin window. This script does not run it. The command, for an admin PowerShell window:'
        & $say "    $line"
        if (& $ask 'Do you want to remove them (by running that command yourself)?') { $adminSteps.Add($line) }
        else { $kept.Add('Scheduled tasks and C:\ProgramData\HaltLaunch') }
    }
    }

    # ---- c. Stored secrets -------------------------------------------------------------------
    & $say ''
    & $say 'c. Stored secrets (default: keep)'
    $dataRoot = [string]$Context.DataRoot
    $secretFolder = Join-Path $dataRoot 'secrets'
    $secrets = @()
    if (Test-Path -LiteralPath $secretFolder -PathType Container) {
        # .dpapi on Windows, .sealed on Linux and macOS.
        $secrets = @(Get-ChildItem -LiteralPath $secretFolder -File | Where-Object { $_.Extension -in '.dpapi', '.sealed' } | ForEach-Object { $_.BaseName } |
                Where-Object { $_ -in 'VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey' })
    }
    $removeSecrets = $false
    if ($secrets.Count -eq 0) {
        & $say '  nothing: no secret is stored.'
        $kept.Add('Stored secrets: none are stored')
    }
    else {
        foreach ($secret in $secrets) { & $say "  secret     $secret  (the name only; the value is never read or shown)" }
        & $say '  What you give up: no VirusTotal lookups and no alert emails until you type them in again. A key stays valid at its service: delete it there too if you no longer want it.'
        $removeSecrets = & $ask 'Delete stored secrets? (each one is asked about again)'
        if (-not $removeSecrets) { $kept.Add("Stored secrets: $($secrets -join ', ')") }
    }

    # ---- d. Saved settings and data ----------------------------------------------------------
    & $say ''
    & $say "d. Saved settings and data in $dataRoot (default: keep)"
    $items = @(Get-DataFolderItem -DataRoot $dataRoot)
    $removeData = $false
    if ($items.Count -eq 0) {
        & $say '  nothing: there is no saved setting or data.'
        $kept.Add('Saved settings and data: there are none')
    }
    else {
        foreach ($item in $items) { & $say "  $(if ($item.PSIsContainer) { 'folder    ' } else { 'file      ' }) $($item.FullName)" }
        & $say '  What you give up: your settings, accepted findings, overrides, baselines, the watcher''s notes and anything an add-on keeps there (the Python tools, ClamAV and its definitions, and the downloaded programs YARA-X, capa and Grype with their rules and database). Reports are somewhere else and are kept.'
        $removeData = & $ask 'Delete the saved settings and data?'
        if (-not $removeData) { $kept.Add("Saved settings and data in $dataRoot") }
    }
    # Linux and macOS: the key in the password store locks the secrets and two records in the data
    # folder. It may go only when everything it locks goes too; otherwise those could never be read again.
    $removeKey = $false
    if ($unix) {
        if (($secrets.Count -eq 0 -or $removeSecrets) -and ($items.Count -eq 0 -or $removeData)) {
            & $say '  HaltLaunch keeps one key of its own in your password store (service "haltlaunch"). Nothing it locks is being kept.'
            $removeKey = & $ask 'Take that key out of your password store too?'
            if (-not $removeKey) { $kept.Add('HaltLaunch''s key in your password store') }
        }
        else {
            & $say '  HaltLaunch''s key in your password store is kept, because things it locks are being kept.'
            $kept.Add('HaltLaunch''s key in your password store (things it locks are kept)')
        }
    }

    # ---- e. Add-on tools ---------------------------------------------------------------------
    & $say ''
    & $say 'e. Add-on tools: Safe Chain, OSV-Scanner, the Python tools, ClamAV, YARA-X, capa, Grype'
    & $say '  These were installed by setup\Install-Prerequisites.ps1, setup\Install-ClamAv.ps1, setup\Install-YaraX.ps1, setup\Install-Capa.ps1 and setup\Install-Grype.ps1. Their own removal lists each item, says what you give up and asks about each one.'
    $hasClam = Test-Path -LiteralPath (Join-Path $dataRoot 'clamav')
    # The programs an add-on downloaded into the data folder: the script that removes each, and its folders.
    $toolRoot = Join-Path $dataRoot 'tools'
    $downloaded = @(
        @{ Script = 'Install-YaraX.ps1'; Name = 'YARA-X and its rule file'; Folders = @('yara-x', 'yara-rules') }
        @{ Script = 'Install-Capa.ps1'; Name = 'capa'; Folders = @('capa') }
        @{ Script = 'Install-Grype.ps1'; Name = 'Grype and its database'; Folders = @('grype', 'grype-db') }
    ) | Where-Object { @($_.Folders | Where-Object { Test-Path -LiteralPath (Join-Path $toolRoot $_) }).Count -gt 0 }
    $removeTools = & $ask 'Go through the add-on tools now?'
    if (-not $removeTools) { $kept.Add('Add-on tools (Safe Chain, OSV-Scanner, the Python tools, ClamAV, YARA-X, capa, Grype)') }

    # ---- f. Isolation and virtual-machine access (parts of Windows) --------------------------
    if (-not $unix) {
    & $say ''
    & $say 'f. Isolation (Windows Sandbox, Hyper-V) and virtual-machine access'
    $isolation = Get-AdminCommandLine -SetupFolder $setup -Name 'Enable-Isolation.ps1' -Arguments '-Remove'
    $access = Get-AdminCommandLine -SetupFolder $setup -Name 'Enable-VMAccess.ps1' -Arguments '-Remove'
    & $say '  If you turned these on with setup\Enable-Isolation.ps1 or setup\Enable-VMAccess.ps1, they can be undone with the same scripts and -Remove.'
    if (Test-HyperVAdministrator) { & $say '  This sign-in is in the group Hyper-V Administrators.' }
    & $say '  What you give up: Windows Sandbox and Hyper-V are switched off for every program on this PC (after a restart), and your account can no longer manage virtual machines without an admin window.'
    & $say '  Both need an admin window. This script does not run them. The commands, for an admin PowerShell window:'
    & $say "    $isolation"
    & $say "    $access"
    if (& $ask 'Do you want to undo them (by running those commands yourself)?') { $adminSteps.Add($isolation); $adminSteps.Add($access) }
    else { $kept.Add('Isolation and virtual-machine access (left as they are)') }
    }

    # ---- Do what was agreed. The app goes last: in copy mode it holds these scripts. ---------
    if (-not $PlanOnly) {
        if ($removeUserTasks) {
            & $say ''
            & $say 'Your own background tasks:'
            if (& $run 'Register-HaltLaunchUserTasks.ps1' @{ Unregister = $true; Confirm = $false } 'Your own background tasks') { $removed.Add('Your own background tasks (the watcher and the weekly review)') }
        }
        if ($removeTools) {
            & $say ''
            & $say 'Add-on tools:'
            if (& $run 'Install-Prerequisites.ps1' @{ Remove = $true } 'Add-on tools') { $removed.Add('Add-on tools: what you said yes to in the list above') }
            if ($hasClam -and -not $removeData) {
                if (& $run 'Install-ClamAv.ps1' @{ Remove = $true } 'ClamAV') { $removed.Add('ClamAV: if you said yes above') }
            }
            if (-not $removeData) {
                foreach ($tool in @($downloaded)) {
                    if (& $run $tool.Script @{ Remove = $true } $tool.Name) { $removed.Add("$($tool.Name): if you said yes above") }
                }
            }
        }
        if ($removeSecrets) {
            & $say ''
            & $say 'Stored secrets:'
            if (& $run 'Set-HaltLaunchSecrets.ps1' @{ Name = $secrets; Remove = $true } 'Stored secrets') { $removed.Add('Stored secrets: the ones you said yes to above') }
        }
        if ($removeData) {
            try {
                Remove-DataFolderContent -DataRoot $dataRoot -LocalAppData ([string]$Context.LocalAppData) -Confirm:$false
                $removed.Add("Saved settings and data in $dataRoot")
            }
            catch { & $say "  The data folder could not be emptied: $($_.Exception.Message)"; $kept.Add("Saved settings and data in $dataRoot (could not be removed)") }
        }
        if ($removeKey) {
            # Look again now: a secret you kept after all, or a step that stopped, leaves something only this key opens.
            $sealedLeft = @()
            if (Test-Path -LiteralPath $secretFolder -PathType Container) { $sealedLeft = @(Get-ChildItem -LiteralPath $secretFolder -File -Force | Where-Object { $_.Extension -eq '.sealed' }) }
            if ($sealedLeft.Count -gt 0 -or @(Get-DataFolderItem -DataRoot $dataRoot).Count -gt 0) {
                & $say '  HaltLaunch''s key stays in your password store: something it locks is still there.'
                $kept.Add('HaltLaunch''s key in your password store (something it locks is still there)')
                $removeKey = $false
            }
        }
        if ($removeKey) {
            $gone = $false
            try { $gone = Clear-StoreKey -ProjectRoot ([string]$Context.ProjectRoot) } catch { $gone = $false }
            if ($gone) { $removed.Add('HaltLaunch''s key in your password store') }
            else { & $say '  The key could not be taken out of the password store. You can delete it there yourself: it is the entry for the service "haltlaunch".'; $kept.Add('HaltLaunch''s key in your password store (could not be removed)') }
        }
        if ($removeApp) {
            $goAhead = $true
            if ($adminSteps.Count -gt 0 -and $mode -eq 'Copy') {
                & $say ''
                & $say $(if ($unix) { 'The sudo line above uses a script in the copied HaltLaunch folder, which is about to be removed. Run it in a terminal first.' } else { 'The admin commands above use scripts in the copied app folder, which is about to be removed. Run them in an admin window first.' })
                $goAhead = Read-YesNo -Question $(if ($unix) { 'Have you run it?' } else { 'Have you run them?' })
            }
            if (-not $goAhead) { $kept.Add("${appName}: run the admin $(if ($unix) { 'line' } else { 'commands' }) first, then run this uninstaller again") }
            elseif (& $run 'Install-HaltLaunchApp.ps1' @{ Uninstall = $true; Confirm = $false } $appName) { $removed.Add($(if ($unix) { $appName } else { 'The app (shortcuts and the Installed apps entry)' })) }
        }
    }

    # ---- The summary -------------------------------------------------------------------------
    & $say ''
    & $say 'Summary'
    if ($PlanOnly) { & $say '  Nothing was changed: this was the plan only.' }
    & $say '  Removed:'
    if ($removed.Count -eq 0) { & $say '    nothing' } else { foreach ($line in $removed) { & $say "    $line" } }
    & $say '  Kept:'
    if ($kept.Count -eq 0) { & $say '    nothing' } else { foreach ($line in $kept) { & $say "    $line" } }
    & $say $(if ($unix) { '  Still needs an admin step (run each line yourself in a terminal):' } else { '  Still needs an admin step (open PowerShell as administrator and paste each line):' })
    if ($adminSteps.Count -eq 0) { & $say '    nothing' } else { foreach ($line in $adminSteps) { & $say "    $line" } }
    & $say "  Not touched: the project folder, $unpacked, and $reports. Delete those yourself if you want them gone."

    [pscustomobject]@{ Removed = $removed.ToArray(); Kept = $kept.ToArray(); AdminSteps = $adminSteps.ToArray() }
}

# ---- The script itself ---------------------------------------------------------------------
if (Test-ElevatedWindow) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user: it removes things for your own account and prints the admin steps for you to run.'
}

if ([IO.Path]::DirectorySeparatorChar -eq '\') {
    $context = @{
        SetupFolder       = $PSScriptRoot
        ProjectRoot       = Split-Path -Parent $PSScriptRoot
        LocalAppData      = $env:LOCALAPPDATA
        DataRoot          = Join-Path $env:LOCALAPPDATA 'HaltLaunch'
        RegistryPath      = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HaltLaunch'
        ProgramDataFolder = Join-Path $env:ProgramData 'HaltLaunch'
        System            = 'Windows'
    }
}
else {
    # Linux and macOS: the module says where things are kept there.
    Import-Module (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'HaltLaunch') 'HaltLaunch.psd1')
    $module = Get-Module -Name HaltLaunch
    $unixData = [string](& $module { Get-HLDataRoot })
    $context = @{
        SetupFolder       = $PSScriptRoot
        ProjectRoot       = Split-Path -Parent $PSScriptRoot
        # The folder the data folder sits in: part d empties the data folder only when it is exactly where it belongs.
        LocalAppData      = Split-Path -Parent $unixData
        DataRoot          = $unixData
        RegistryPath      = ''
        ProgramDataFolder = [string](& $module { Get-HLSystemDataRoot })
        System            = [string](& $module { Get-HLPlatform })
        RecordPath        = Join-Path $unixData 'install.json'
    }
}
$null = Invoke-HaltLaunchUninstall -Context $context -PlanOnly:([bool]$WhatIfPreference)
if ($Pause) { $null = Read-Host 'Press Enter to close this window' }
