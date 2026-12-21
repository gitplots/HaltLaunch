function Show-HLDashboard {
    <#
    .SYNOPSIS
        Builds one offline HTML page from the saved reports and opens it in your browser.
    .DESCRIPTION
        Reads the JSON reports under Documents\SecurityReviews by default (read-only) and writes
        dashboard.html into that folder. The page shows the overall state, the findings that
        are still open, the latest run of each check, and every report of the period.

        The page is static: no scripts, nothing loaded from the internet, and all report text
        is shown as plain text. It is a snapshot; run the command again to refresh it.
        Nothing is checked or scanned by this command.
    .PARAMETER Days
        How many days of reports to include (default 30).
    .PARAMETER OutFile
        Where to write the page (default: dashboard.html in the reports folder).
    .PARAMETER NoOpen
        Write the page but do not open it.
    .PARAMETER Accept
        Acknowledge one open finding: the 8-character key shown under it on the page. It stays
        on the page under "Acknowledged" but no longer counts toward the banner. Needs -Reason.
        What you give up: the banner no longer reminds you of it. An amber finding stays
        acknowledged while later runs report exactly the same thing. A red finding is
        acknowledged for that one report only; if a later run reports it again, it counts again.
        Reports are not changed, and the weekly review and its email ignore acknowledgements.
    .PARAMETER Reason
        Why the finding is known and handled. Required with -Accept.
    .PARAMETER Unaccept
        Make an acknowledged finding count again (its key).
    .EXAMPLE
        Show-HLDashboard
    .EXAMPLE
        Show-HLDashboard -Accept 3fa9c1d2 -Reason "Typo test on purpose, nothing was installed"
    .EXAMPLE
        Show-HLDashboard -Days 7 -NoOpen -PassThru
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(1, 365)]
        [int]$Days = (Get-HLSetting -Name DashboardDays),

        [string]$ReportRoot = (Get-HLReportRoot),

        [string]$OutFile,

        [switch]$NoOpen,

        [ValidatePattern('^[0-9a-fA-F]{8}$')]
        [string]$Accept,

        [string]$Reason,

        [ValidatePattern('^[0-9a-fA-F]{8}$')]
        [string]$Unaccept,

        [switch]$PassThru
    )

    if ($Accept -and [string]::IsNullOrWhiteSpace($Reason)) {
        throw 'To acknowledge a finding, say why: Show-HLDashboard -Accept <key> -Reason "<why>"'
    }
    if ($Reason -and -not $Accept) { throw '-Reason only works together with -Accept <key>.' }

    $now = Get-Date
    $relative = -not $OutFile
    if (-not $OutFile) { $OutFile = Join-Path -Path $ReportRoot -ChildPath 'dashboard.html' }
    $OutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)

    $read = Get-HLDashboardReport -ReportRoot $ReportRoot -Since $now.Date.AddDays(-$Days)
    $acknowledged = @(Get-HLDashboardAcknowledged)

    if ($Unaccept) {
        $key = $Unaccept.ToLowerInvariant()
        $kept = @($acknowledged | Where-Object { $_.Key -ne $key })
        if ($kept.Count -eq $acknowledged.Count) { Write-Warning "'$key' is not an acknowledged finding. Nothing changed." }
        else {
            Save-HLDashboardAcknowledged -Entries $kept
            $acknowledged = $kept
            Write-Information "No longer acknowledged: $key. It counts toward the banner again." -InformationAction Continue
        }
    }
    if ($Accept) {
        $key = $Accept.ToLowerInvariant()
        # Only a finding that is open on the page right now can be acknowledged (this also catches typos).
        $before = Get-HLDashboardModel -Reports $read.Reports -Unreadable $read.Unreadable -Now $now -Days $Days -Acknowledged $acknowledged
        $hit = @($before.Open | Where-Object { $_.Key -eq $key })
        if ($hit.Count -eq 0) {
            Write-Warning "'$key' was not acknowledged: it is not the key of an open finding. The keys are on the page under each open finding. Nothing changed."
        }
        elseif ($hit[0].Severity -eq 'Overridden') {
            Write-Warning "'$key' was not acknowledged: it is a STOP finding that you overrode, and it stays in the count (CAUTION, never GO) while the override lasts. Nothing changed."
        }
        elseif ($hit[0].Severity -eq 'Gap') {
            Write-Warning "'$key' was not acknowledged: it is NOT CHECKED, meaning the check could not run, and that cannot be accepted. Run the check again. Nothing changed."
        }
        else {
            $item = $hit[0]
            $entry = [pscustomobject]@{
                Key = $key; Reason = $Reason.Trim(); Acknowledged = $now.ToString('yyyy-MM-dd'); Severity = $item.Severity
                Title = ConvertTo-HLShortText -Text (Get-HLPropertyText $item.Finding 'Title') -Length 200
                From = "$($item.Report.Command) $($item.Report.Target)".Trim()
            }
            $acknowledged = @($acknowledged | Where-Object { $_.Key -ne $key }) + $entry
            Save-HLDashboardAcknowledged -Entries $acknowledged
            $scope = if ($item.Severity -eq 'Red') { "It is red, so this covers the report of $($item.Report.Time.ToString('yyyy-MM-dd HH:mm')) only; if a later run reports it again, it counts again." }
            else { 'It stays acknowledged while later runs report exactly the same thing.' }
            Write-Information "Acknowledged [$($item.Severity.ToUpperInvariant())] $($entry.Title)$([Environment]::NewLine)It no longer counts toward the dashboard banner. $scope Undo: Show-HLDashboard -Unaccept $key" -InformationAction Continue
        }
    }

    # One code path for the page and for the desktop app's Dashboard screen.
    $model = Get-HLDashboardData -Days $Days -ReportRoot $ReportRoot -Now $now
    $html = ConvertTo-HLDashboardHtml -Model $model -ReportRoot $ReportRoot -Now $now -Days $Days -RelativeLinks:$relative

    $folder = Split-Path -Parent $OutFile
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    [System.IO.File]::WriteAllText($OutFile, $html, (New-Object System.Text.UTF8Encoding($false)))

    $addonNotices = @(if ($null -ne $model.PSObject.Properties['AddonNotices']) { $model.AddonNotices })
    Write-Information "$($model.Headline)$(@(@($addonNotices) | ForEach-Object { "$([Environment]::NewLine)$_" }) -join '')$([Environment]::NewLine)Dashboard: $OutFile  ($(@($read.Reports).Count) report(s), last $Days day(s))" -InformationAction Continue

    $opened = $false
    if (-not $NoOpen -and -not (Test-HLUnattended)) {
        try {
            Start-Process -FilePath $OutFile -ErrorAction Stop
            $opened = $true
        }
        catch {
            Write-Warning "The page was written but could not be opened: $($_.Exception.Message) Open it yourself: $OutFile"
        }
    }

    if ($PassThru) {
        [pscustomobject]@{
            Path       = $OutFile
            Overall    = $model.Overall
            Headline   = $model.Headline
            Red        = $model.Red
            Gap        = $model.Gap
            Amber      = $model.Amber
            Notes      = $model.Notes
            AddonNotices = $addonNotices
            Basic      = ($null -ne $model.PSObject.Properties['Basic'] -and [bool]$model.Basic)
            Acknowledged = @($model.Acknowledged).Count
            TestRunsSkipped = $read.TestRuns
            Reports    = @($read.Reports).Count
            Unreadable = @($read.Unreadable).Count
            Opened     = $opened
        }
    }
}
