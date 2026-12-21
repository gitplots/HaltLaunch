function Get-HLDashboardData {
    <#
    .SYNOPSIS
        What the dashboard shows, as objects: the overall state, the latest run of each check,
        the findings that are still open, the ones you acknowledged, and every report of the
        period. Read-only; it checks nothing itself.
    .DESCRIPTION
        This is what Show-HLDashboard builds its HTML page from, so the two always agree.
        The HaltLaunch desktop app uses it for its Dashboard screen.

        Overall is Stop / Incomplete / Caution / Go, or None when there are no reports (never Go by silence).
    .PARAMETER Days
        How far back to read. Default 30.
    .PARAMETER ReportRoot
        The reports folder. Default: Documents\SecurityReviews (the ReportFolder setting).
    .PARAMETER IgnoreAcknowledged
        Do not apply this PC's acknowledged list (used for reports copied from a VM).
    .EXAMPLE
        Get-HLDashboardData
    .EXAMPLE
        (Get-HLDashboardData -Days 7).Open
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(1, 365)]
        [int]$Days = (Get-HLSetting -Name DashboardDays),

        [string]$ReportRoot = (Get-HLReportRoot),

        [datetime]$Now = (Get-Date),

        # For reports that came from another machine: what you acknowledged on this PC must
        # not hide a finding there.
        [switch]$IgnoreAcknowledged
    )

    $read = Get-HLDashboardReport -ReportRoot $ReportRoot -Since $Now.Date.AddDays(-$Days)
    $model = Get-HLDashboardModel -Reports $read.Reports -Unreadable $read.Unreadable -Now $Now -Days $Days -Acknowledged $(if ($IgnoreAcknowledged) { , @() } else { , @(Get-HLDashboardAcknowledged) })
    $model | Add-Member -NotePropertyMembers @{
        ReportRoot      = $ReportRoot
        Days            = $Days
        ReportCount     = @($read.Reports).Count
        UnreadableCount = @($read.Unreadable).Count
        TestRunsSkipped = $read.TestRuns
        SandboxMode     = (Get-HLSandboxMode -Now $Now)
    }
    $model
}
