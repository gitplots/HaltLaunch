#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    The one part of HaltLaunch that runs as SYSTEM. It only reads, and writes two result files.

.DESCRIPTION
    Registered by setup\Register-HaltLaunchTasks.ps1, which copies this file to
    C:\ProgramData\HaltLaunch (admin-only) and runs THAT copy weekly as SYSTEM. The copy in the
    project folder is never run elevated.

    It reads four things a normal user cannot:
      * the maximum size of the Security event log,
      * the audit policy (auditpol /get /category:*),
      * a short list of Security-log events from the last -Days days: cleared log (1102), new
        services (4697), new or changed scheduled tasks (4698/4702), new accounts (4720),
        accounts enabled or password reset (4722/4724), group changes (4728/4732/4756), failed
        logons (4625), and logons from another device (4624, Remote Desktop or network),
      * the full list of scheduled tasks. A normal window is not shown tasks that only SYSTEM
        or administrators may read, so a task hidden that way would never be looked at.

    It writes three JSON files into -OutFolder:
      admin-audit.json       log size, and the audit policy: each subcategory with its setting
                             (Success, Failure, Success and Failure, or No Auditing)
      security-events.json   time, event id and a few named values per event (account names,
                             service and task names, source address). No passwords exist in
                             these events and none are written.
      scheduled-tasks.json   every scheduled task: folder, name, account, run level, state and
                             what it runs. Read only; no task is changed, started or stopped.

    It loads no module, runs nothing from the user's folders, changes no setting and goes
    nowhere on the network.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 31)]
    [int]$Days = 8,

    [string]$OutFolder = (Join-Path -Path $env:ProgramData -ChildPath 'HaltLaunch\out')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-JsonFile {
    param([string]$Path, $Value)
    $temp = "$Path.tmp"
    [System.IO.File]::WriteAllText($temp, ($Value | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temp -Destination $Path -Force
}

if (-not (Test-Path -LiteralPath $OutFolder -PathType Container)) {
    throw "The output folder $OutFolder does not exist. Run setup\Register-HaltLaunchTasks.ps1 first."
}

$now = Get-Date
$from = $now.AddDays(-$Days)
$problems = New-Object System.Collections.Generic.List[string]

# 1. Security log size.
$maxBytes = $null
try { $maxBytes = [long](Get-WinEvent -ListLog Security).MaximumSizeInBytes }
catch { $problems.Add("Security log size: $($_.Exception.Message)") }

# 2. Audit policy: every subcategory with its setting (read with auditpol /get, nothing is set).
$noAuditing = $null
$auditSettings = $null
try {
    $auditpol = Join-Path -Path $env:SystemRoot -ChildPath 'System32\auditpol.exe'
    $lines = @(& $auditpol /get /category:* 2>&1 | ForEach-Object { [string]$_ })
    if ($LASTEXITCODE -ne 0) { throw "auditpol exit code $LASTEXITCODE" }
    # Audit lines to settings: begin
    $found = @(foreach ($line in $lines) {
            if ($line -match '^\s{2,}(?<sub>\S.*?)\s{2,}(?<setting>Success and Failure|No Auditing|Success|Failure)\s*$') {
                [ordered]@{ subcategory = $Matches['sub'].Trim(); setting = $Matches['setting'] }
            }
        })
    if ($found.Count -eq 0) { throw 'auditpol output was not understood (it may not be in English).' }
    $auditSettings = $found
    $noAuditing = @($found | Where-Object { $_['setting'] -eq 'No Auditing' } | ForEach-Object { $_['subcategory'] })
    # Audit lines to settings: end
}
catch { $problems.Add("Audit policy: $($_.Exception.Message)") }

$audit = [ordered]@{
    time                = $now.ToString('yyyy-MM-dd HH:mm')
    securityLogMaxBytes = $maxBytes
    problems            = @($problems)
}
if ($null -ne $noAuditing) { $audit['auditPolicyNoAuditing'] = @($noAuditing) }
if ($null -ne $auditSettings) { $audit['auditPolicy'] = @($auditSettings) }
Write-JsonFile -Path (Join-Path $OutFolder 'admin-audit.json') -Value $audit

# 3. Security-log events.
$keep = @('ServiceName', 'ServiceFileName', 'SubjectUserName', 'TaskName', 'TargetUserName', 'TargetSid', 'MemberSid', 'IpAddress', 'LogonType')
$events = New-Object System.Collections.Generic.List[object]
$eventProblems = New-Object System.Collections.Generic.List[string]
$milliseconds = [long]($now - $from).TotalMilliseconds
$queries = @(
    "*[System[(EventID=1102 or EventID=4697 or EventID=4698 or EventID=4702 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= $milliseconds]]]"
    "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $milliseconds]]] and *[EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']]"
)
foreach ($query in $queries) {
    try {
        $found = @(Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 5000 -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $found = @() }
        else { $eventProblems.Add($_.Exception.Message); $found = @() }
    }
    foreach ($e in $found) {
        $data = [ordered]@{}
        try {
            $xml = [xml]$e.ToXml()
            foreach ($node in @($xml.GetElementsByTagName('Data'))) {
                $name = $node.GetAttribute('Name')
                if ($keep -contains $name) { $data[$name] = [string]$node.InnerText }
            }
        }
        catch { $eventProblems.Add("Event $($e.Id): $($_.Exception.Message)") }
        if ($e.Id -eq 4624) {
            # Keep Remote Desktop logons, and network logons that came from another device.
            $ip = [string]$data['IpAddress']
            if ([string]$data['LogonType'] -ne '10' -and ($ip -eq '' -or $ip -match '^(-|::1|127\.|fe80::|0\.0\.0\.0$)')) { continue }
        }
        $events.Add([ordered]@{ time = $e.TimeCreated.ToUniversalTime().ToString('o'); id = [int]$e.Id; data = $data })
    }
}

Write-JsonFile -Path (Join-Path $OutFolder 'security-events.json') -Value ([ordered]@{
        collected = $now.ToUniversalTime().ToString('o')
        from      = $from.ToUniversalTime().ToString('o')
        problems  = @($eventProblems | Select-Object -First 20)
        events    = @($events.ToArray())
    })

# 4. Every scheduled task, including the ones a normal user is not shown.
$taskProblems = New-Object System.Collections.Generic.List[string]
$taskList = New-Object System.Collections.Generic.List[object]
$tasksRead = $false
try {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        try {
            $actions = @(foreach ($a in @($t.Actions)) {
                    $one = [ordered]@{ execute = ''; arguments = ''; workingDirectory = ''; classId = '' }
                    foreach ($pair in @(@('execute', 'Execute'), @('arguments', 'Arguments'), @('workingDirectory', 'WorkingDirectory'), @('classId', 'ClassId'))) {
                        $property = $a.PSObject.Properties[$pair[1]]
                        if ($null -ne $property -and $null -ne $property.Value) { $one[$pair[0]] = [string]$property.Value }
                    }
                    $one
                })
            $account = [string]$t.Principal.UserId
            if (-not $account) { $account = [string]$t.Principal.GroupId }
            $taskList.Add([ordered]@{
                    path     = [string]$t.TaskPath
                    name     = [string]$t.TaskName
                    account  = $account
                    runLevel = [string]$t.Principal.RunLevel
                    state    = [string]$t.State
                    actions  = @($actions)
                })
        }
        catch { $taskProblems.Add("Task $($t.TaskPath)$($t.TaskName): $($_.Exception.Message)") }
    }
    $tasksRead = $true
}
catch { $taskProblems.Add("Scheduled tasks: $($_.Exception.Message)") }

Write-JsonFile -Path (Join-Path $OutFolder 'scheduled-tasks.json') -Value ([ordered]@{
        collected = $now.ToUniversalTime().ToString('o')
        complete  = $tasksRead
        problems  = @($taskProblems | Select-Object -First 20)
        tasks     = @($taskList.ToArray())
    })
