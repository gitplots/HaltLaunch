#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Registers HaltLaunch's three scheduled tasks: the watcher, the weekly review and the
    weekly admin audit.

.DESCRIPTION
    Run this yourself in an ADMIN PowerShell window. HaltLaunch never runs it for you.
    It shows what it will do and asks before changing anything.

    What it changes:

      1. Creates C:\ProgramData\HaltLaunch (only Administrators and SYSTEM can write there)
         and C:\ProgramData\HaltLaunch\out (the same, plus READ access for your account).
      2. Copies setup\system\Write-HaltLaunchAdminAudit.ps1 into C:\ProgramData\HaltLaunch.
      3. Registers three tasks in Task Scheduler, folder \HaltLaunch\:

         HaltLaunch Admin Audit    runs as SYSTEM, Sundays 09:30. Runs ONLY the copy in
                                    C:\ProgramData\HaltLaunch. Reads the Security log size,
                                    the audit policy and a short list of Security-log events,
                                    and writes them to the out folder. Changes nothing.
         HaltLaunch Weekly Review  runs as you (not elevated), Sundays 10:00. Runs
                                    Invoke-HLWeeklyReview: lockdown-audit, event-log review,
                                    scan-system quick. Emails you only if something is red.
         HaltLaunch Watcher        runs as you (not elevated), at sign-in. Runs
                                    Start-HLWatcher: checks new downloads and new Ollama models.

      4. Starts the Admin Audit once and the Watcher now, so you do not have to sign out.

    Nothing that runs as SYSTEM is loaded from your user folders: the two tasks that run as
    you use the module in this project folder, and they are not elevated.

    What it gives up:
      * A hidden PowerShell process runs while you are signed in (the watcher).
      * For each new installer, script or archive in Downloads, its SHA-256 hash (never the
        file) is sent to VirusTotal: one lookup each.
      * Selected Security-log events (account names, source addresses) are copied weekly into
        C:\ProgramData\HaltLaunch\out, readable by your account and by administrators.
      * A PowerShell window may flash briefly at sign-in and on Sunday morning.

    To undo everything:
        .\setup\Register-HaltLaunchTasks.ps1 -Unregister

.PARAMETER UserName
    The account the watcher and weekly review run as. Default: the account running this
    script. If your admin window runs under a DIFFERENT account than the one you normally
    use, pass your normal account here, for example -UserName '<computer>\<user>'.

.PARAMETER Unregister
    Removes the three tasks and the folder C:\ProgramData\HaltLaunch.

.EXAMPLE
    .\setup\Register-HaltLaunchTasks.ps1

.EXAMPLE
    .\setup\Register-HaltLaunchTasks.ps1 -Unregister
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$UserName = "$env:USERDOMAIN\$env:USERNAME",

    [switch]$Unregister
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$taskPath = '\HaltLaunch\'
$taskNames = @('HaltLaunch Admin Audit', 'HaltLaunch Weekly Review', 'HaltLaunch Watcher')
$systemRoot = Join-Path -Path $env:ProgramData -ChildPath 'HaltLaunch'
$outFolder = Join-Path -Path $systemRoot -ChildPath 'out'
$projectRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path -Path $projectRoot -ChildPath 'HaltLaunch\HaltLaunch.psd1'
$sourceScript = Join-Path -Path $PSScriptRoot -ChildPath 'system\Write-HaltLaunchAdminAudit.ps1'
$systemScript = Join-Path -Path $systemRoot -ChildPath 'Write-HaltLaunchAdminAudit.ps1'
$powershell = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'

if ($Unregister) {
    Write-Output 'This will remove:'
    foreach ($name in $taskNames) { Write-Output "  the scheduled task $taskPath$name" }
    Write-Output "  the folder $systemRoot and everything in it"
    Write-Output 'Your reports in Documents\SecurityReviews and your settings are not touched.'
    if (-not $PSCmdlet.ShouldProcess('the HaltLaunch scheduled tasks and C:\ProgramData\HaltLaunch', 'Remove')) {
        Write-Output 'Nothing was changed (you answered no).'
        return
    }
    foreach ($name in $taskNames) {
        $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $name -ErrorAction SilentlyContinue
        if ($null -ne $task) {
            Stop-ScheduledTask -TaskPath $taskPath -TaskName $name -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskPath $taskPath -TaskName $name -Confirm:$false
            Write-Output "Removed task: $name"
        }
        else { Write-Output "Task not found (nothing to remove): $name" }
    }
    if (Test-Path -LiteralPath $systemRoot) {
        Remove-Item -LiteralPath $systemRoot -Recurse -Force
        Write-Output "Removed folder: $systemRoot"
    }
    Write-Output 'Done. A watcher that is still running stops when you sign out.'
    return
}

# ---- Checks before anything is changed -----------------------------------------------------
if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) { throw "HaltLaunch module not found: $modulePath" }
if (-not (Test-Path -LiteralPath $sourceScript -PathType Leaf)) { throw "Admin audit script not found: $sourceScript" }
try {
    $userSid = (New-Object System.Security.Principal.NTAccount($UserName)).Translate([System.Security.Principal.SecurityIdentifier])
}
catch {
    throw "The account '$UserName' was not found on this PC. Pass your normal account with -UserName 'PCNAME\name'."
}
$sourceHash = (Get-FileHash -LiteralPath $sourceScript -Algorithm SHA256).Hash

Write-Output 'HaltLaunch task registration'
Write-Output ''
Write-Output "Account for the watcher and weekly review: $UserName"
Write-Output "Module they load (not elevated):          $modulePath"
Write-Output "Script that will run as SYSTEM:           $systemScript"
Write-Output "  copied from $sourceScript"
Write-Output "  SHA-256 $sourceHash"
Write-Output ''
Write-Output 'Tasks to register:'
Write-Output '  HaltLaunch Admin Audit    SYSTEM, Sundays 09:30, read-only, writes to C:\ProgramData\HaltLaunch\out'
Write-Output '  HaltLaunch Weekly Review  you, Sundays 10:00, emails only on red findings'
Write-Output '  HaltLaunch Watcher        you, at sign-in, checks new downloads and Ollama models'
Write-Output ''
Write-Output 'What you give up: a hidden PowerShell process while you are signed in; one VirusTotal'
Write-Output 'hash lookup (never the file) per new installer or archive in Downloads; selected'
Write-Output 'Security-log events copied weekly into C:\ProgramData\HaltLaunch\out.'
Write-Output 'To undo: .\setup\Register-HaltLaunchTasks.ps1 -Unregister'
Write-Output ''

if (-not $PSCmdlet.ShouldProcess('three scheduled tasks and C:\ProgramData\HaltLaunch', 'Register')) {
    Write-Output 'Nothing was changed (you answered no).'
    return
}

# ---- 1. Folders with an admin-only ACL -------------------------------------------------------
$administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow

function Get-FolderAcl {
    param([System.Security.Principal.SecurityIdentifier]$Reader)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)   # no inherited permissions
    $acl.SetOwner($administrators)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($administrators, 'FullControl', $inherit, $none, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, 'FullControl', $inherit, $none, $allow)))
    if ($null -ne $Reader) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($Reader, 'ReadAndExecute', $inherit, $none, $allow)))
    }
    $acl
}

foreach ($folder in $systemRoot, $outFolder) {
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder }
}
Set-Acl -LiteralPath $systemRoot -AclObject (Get-FolderAcl -Reader $null)
Set-Acl -LiteralPath $outFolder -AclObject (Get-FolderAcl -Reader $userSid)
Write-Output "Folder ready (admin-only): $systemRoot"
Write-Output "Folder ready (admin-only, $UserName can read): $outFolder"

# ---- 2. The SYSTEM script: copy, then prove the copy is the file that was shown --------------
Copy-Item -LiteralPath $sourceScript -Destination $systemScript -Force
$copyHash = (Get-FileHash -LiteralPath $systemScript -Algorithm SHA256).Hash
if ($copyHash -ne $sourceHash) {
    Remove-Item -LiteralPath $systemScript -Force
    throw 'The copied script does not match the one shown above. Nothing was registered.'
}
Write-Output "Copied the admin audit script. SHA-256 matches: $copyHash"

# ---- 3. The tasks ----------------------------------------------------------------------------
$moduleQuoted = $modulePath.Replace("'", "''")
$sunday = [System.DayOfWeek]::Sunday

# Admin audit: SYSTEM, only the ProgramData copy.
$action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$systemScript`""
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $sunday -At '09:30'
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
$null = Register-ScheduledTask -TaskPath $taskPath -TaskName 'HaltLaunch Admin Audit' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force `
    -Description 'HaltLaunch: reads the Security log size, audit policy and selected Security-log events (read-only) for the weekly review.'
Write-Output 'Registered: HaltLaunch Admin Audit (SYSTEM, Sundays 09:30)'

# Weekly review: the user, not elevated.
$action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -Command `"Import-Module '$moduleQuoted'; Invoke-HLWeeklyReview`""
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $sunday -At '10:00'
$principal = New-ScheduledTaskPrincipal -UserId $UserName -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew
$null = Register-ScheduledTask -TaskPath $taskPath -TaskName 'HaltLaunch Weekly Review' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force `
    -Description 'HaltLaunch: weekly lockdown-audit, event-log review and quick system scan. Emails only on red findings. Not elevated.'
Write-Output "Registered: HaltLaunch Weekly Review ($UserName, Sundays 10:00)"

# Watcher: the user, not elevated, at sign-in.
$action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -Command `"Import-Module '$moduleQuoted'; Start-HLWatcher`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $UserName
$principal = New-ScheduledTaskPrincipal -UserId $UserName -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$null = Register-ScheduledTask -TaskPath $taskPath -TaskName 'HaltLaunch Watcher' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force `
    -Description 'HaltLaunch: checks new downloads and new Ollama models. Static checks only. Not elevated.'
Write-Output "Registered: HaltLaunch Watcher ($UserName, at sign-in)"

# ---- 4. First run ----------------------------------------------------------------------------
Start-ScheduledTask -TaskPath $taskPath -TaskName 'HaltLaunch Admin Audit'
Write-Output 'Started the Admin Audit once (it takes under a minute).'
Start-ScheduledTask -TaskPath $taskPath -TaskName 'HaltLaunch Watcher'
Write-Output 'Started the Watcher.'
Write-Output ''
Write-Output 'Done. In a NORMAL window you can now run:  Invoke-HLWeeklyReview -NoEmail'
Write-Output "Look at the tasks in Task Scheduler under $taskPath"
