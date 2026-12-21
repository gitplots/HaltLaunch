function New-HLBaseline {
    <#
    .SYNOPSIS
        baseline: saves a snapshot of this PC to compare against after an install.
    .DESCRIPTION
        Run it BEFORE you install or run something new. It records the services, scheduled
        tasks, startup items, listening ports, local accounts and administrators that exist
        right now. Afterwards, post-run-check shows what was added or changed.

        Read-only: it changes nothing on the PC. It writes one file under
        %LOCALAPPDATA%\HaltLaunch\baselines and a short report in Documents\SecurityReviews (by default).
    .PARAMETER Label
        A short note for the file name, for example what you are about to install.
    .PARAMETER PassThru
        Return the result object (verdict, findings, paths) as well as printing it.
    .EXAMPLE
        baseline
    .EXAMPLE
        baseline -Label before-obs
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only writes its own snapshot file and report; changes nothing on the PC.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Position = 0)]
        [ValidateLength(0, 40)]
        [string]$Label = '',

        [switch]$PassThru
    )

    Write-HLCoverageNotice -Command 'baseline'
    $now = Get-Date
    $findings = New-Object System.Collections.Generic.List[object]
    $path = ''
    try {
        $snapshot = Get-HLSystemSnapshot -Now $now
        $path = Save-HLSnapshotFile -Snapshot $snapshot -Label $Label -Now $now
        $counts = @(foreach ($name in $snapshot.Sections.Keys) {
                if (@($snapshot.Unreadable) -notcontains $name) { "$(@($snapshot.Sections[$name]).Count) $name" }
            }) -join ', '
        $findings.Add((New-HLFinding -Severity Info -Source 'baseline' -Title "Baseline saved at $($now.ToString('yyyy-MM-dd HH:mm:ss'))" `
                    -Detail "Recorded: $counts. File: $path" `
                    -Advice 'Now do the install. Afterwards run:  post-run-check  (it compares against this baseline and reads the event logs since this moment).'))
        foreach ($name in @($snapshot.Unreadable)) {
            $findings.Add((New-HLFinding -Severity Gap -Source 'baseline' -Title "The list of $name could not be read" `
                        -Detail 'It is left out of this baseline, so post-run-check cannot tell you about changes there.'))
        }
    }
    catch {
        $findings.Add((New-HLFinding -Severity Amber -Source 'baseline' -Title 'The baseline could not be saved' -Detail $_.Exception.Message))
    }

    $report = Write-HLReport -Command 'baseline' -Target $Label -Findings $findings.ToArray()
    Show-HLResult -Heading 'baseline' -Findings $findings.ToArray() -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict      = $report.Verdict
            Summary      = $report.Summary
            Findings     = @(Add-HLSettingFinding -Findings $findings.ToArray() -Command 'baseline')
            BaselinePath = $path
            JsonPath     = $report.JsonPath
            TextPath     = $report.TextPath
        }
    }
}
