function Invoke-HLPostRunCheck {
    <#
    .SYNOPSIS
        post-run-check: shows what changed on this PC since your baseline, and what the
        Windows event logs recorded in that time.
    .DESCRIPTION
        Run it AFTER an install (run "baseline" before). It:
          - compares services, scheduled tasks, startup items, listening ports, local
            accounts and administrators with the baseline;
          - reads the System, Application and PowerShell logs for the time window: new
            services (7045), cleared logs (104), what Windows Installer installed;
          - reads the Security log if it can (needs an admin window): new services and
            tasks (4697, 4698, 4702), new accounts and group changes, a cleared log (1102),
            failed logons (4625) and logons from other devices or Remote Desktop (4624);
          - tells you how to start a scan with your antivirus (it cannot be started from a script).

        Read-only: it changes nothing on the PC. It writes a report in Documents\SecurityReviews (by default).
        A new service or task is amber, not an accusation: installers add them. You decide
        whether it is one you expected.
    .PARAMETER Since
        Start of the time window: 90m, 2h, 3d, or a date and time such as '2026-12-13 20:00'.
        Left out: the time of the baseline.
    .PARAMETER Baseline
        A baseline file to compare with. Left out: the newest one.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        post-run-check
    .EXAMPLE
        post-run-check 2h
    .EXAMPLE
        post-run-check '2026-12-13 20:00'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)]
        [string]$Since = '',

        [string]$Baseline = '',

        [switch]$PassThru
    )

    $now = Get-Date
    $findings = New-Object System.Collections.Generic.List[object]
    $add = { param($items) foreach ($f in @($items)) { if ($null -ne $f) { $findings.Add($f) } } }

    $sinceTime = $null
    if ($Since) { $sinceTime = ConvertTo-HLSinceTime -Text $Since -Now $now }
    if ($null -ne $sinceTime -and $sinceTime -ge $now) { throw "The start time $($sinceTime.ToString('yyyy-MM-dd HH:mm')) is not in the past." }
    Write-HLCoverageNotice -Command 'post-run-check'

    # 1. Compare with the baseline.
    $before = $null
    $baselinePath = if ($Baseline) { $Baseline } else { Get-HLLatestBaselinePath }
    if ($Baseline -and -not (Test-Path -LiteralPath $Baseline -PathType Leaf)) { throw "Baseline file not found: $Baseline" }
    if ($baselinePath) {
        try { $before = Read-HLSnapshotFile -Path $baselinePath }
        catch {
            & $add (New-HLFinding -Severity Gap -Source 'Baseline' -Title 'The baseline file could not be read, so nothing was compared' -Detail "$baselinePath - $($_.Exception.Message)")
        }
    }
    else {
        & $add (New-HLFinding -Severity Gap -Source 'Baseline' -Title 'There is no baseline, so nothing was compared' `
                -Detail 'Without a "before" snapshot, post-run-check cannot tell which services, tasks, startup items, ports or accounts are new. Only the event logs were read.' `
                -Advice 'Next time run  baseline  before you install.')
    }

    if ($null -ne $before) {
        $baselineTime = ([datetime]$before.Time).ToLocalTime()
        if ($null -eq $sinceTime) { $sinceTime = $baselineTime }
        $age = $now - $baselineTime
        $ageText = if ($age.TotalHours -lt 2) { "$([int]$age.TotalMinutes) minutes" } elseif ($age.TotalDays -lt 2) { "$([int]$age.TotalHours) hours" } else { "$([int]$age.TotalDays) days" }
        & $add (New-HLFinding -Severity Info -Source 'Baseline' -Title "Compared with the baseline from $($baselineTime.ToString('yyyy-MM-dd HH:mm:ss')) ($ageText ago)" `
                -Detail "File: $baselinePath$(if ($age.TotalDays -ge 2) { '. That is old: Windows and app updates since then will show up as changes too.' })")
        try {
            $after = Get-HLSystemSnapshot -Now $now
            & $add (Get-HLSnapshotDiffFinding -Before $before -After $after)
        }
        catch {
            & $add (New-HLFinding -Severity Gap -Source 'Baseline' -Title 'The comparison with the baseline could not be carried out' -Detail $_.Exception.Message)
        }
    }
    if ($null -eq $sinceTime) { $sinceTime = $now.AddHours(-24) }

    # 2. Event logs for the time window.
    $readers = @('Get-HLPostRunSystemFinding', 'Get-HLPostRunSecurityFinding', 'Get-HLPostRunOtherLogFinding')
    if (Test-HLWindows) {
        & $add (New-HLFinding -Severity Info -Source 'Event logs' -Title "Event logs read from $($sinceTime.ToString('yyyy-MM-dd HH:mm:ss')) to $($now.ToString('HH:mm:ss'))")
    }
    else {
        # Linux: the journal and the package manager's record. macOS: the unified log.
        & $add (New-HLFinding -Severity Info -Source 'Event logs' -Title "System log read from $($sinceTime.ToString('yyyy-MM-dd HH:mm:ss')) to $($now.ToString('HH:mm:ss'))")
        $readers = @('Get-HLPostRunUnixLogFinding')
    }
    foreach ($reader in $readers) {
        try { & $add (& $reader -Since $sinceTime -Until $now) }
        catch {
            # A check that could not happen is NOT CHECKED (a gap): "not looked at" must never read as clean.
            & $add (New-HLFinding -Severity Gap -Source 'Event logs' -Title "Part of the event log check failed ($reader)" -Detail $_.Exception.Message)
        }
    }

    # 3. The antivirus (advice only).
    & $add (Get-HLAntivirusSystemScanFinding)

    $target = "since $($sinceTime.ToString('yyyy-MM-dd HH:mm'))"
    $report = Write-HLReport -Command 'post-run-check' -Target $target -Findings $findings.ToArray()
    Show-HLResult -Heading "post-run-check ($target)" -Findings $findings.ToArray() -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $findings.ToArray() -Command 'post-run-check')
            Since    = $sinceTime
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
