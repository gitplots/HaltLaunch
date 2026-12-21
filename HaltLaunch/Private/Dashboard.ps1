# Show-HLDashboard: one static HTML page built from the saved reports.
# The page has no scripts and loads nothing from anywhere. Every piece of report text is
# HTML-encoded, because findings quote file names, README text and command lines that a
# stranger wrote.

function ConvertTo-HLHtmlText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    # Clean first (control, invisible and direction characters become visible markers), then encode.
    $clean = ConvertTo-HLSafeText -Text $Text -MaxLength 100000
    $clean = [regex]::Replace($clean, '[\x00-\x08\x0B\x0C\x0E-\x1F]', ' ')
    [System.Net.WebUtility]::HtmlEncode($clean)
}

function Get-HLDashboardAcknowledgedPath {
    <#
    .SYNOPSIS
        Where the dashboard's acknowledged findings are kept: one file in HaltLaunch's own
        per-user data folder (%LOCALAPPDATA%\HaltLaunch). Reports are never changed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'dashboard-acknowledged.json'
}

function Get-HLDashboardAcknowledged {
    <#
    .SYNOPSIS
        Reads the acknowledged findings. An entry without a key or without a reason does not count.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Get-HLDashboardAcknowledgedPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    try { $items = @((Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-HLJson) | ForEach-Object { $_ }) }
    catch {
        Write-Warning "Acknowledged findings were ignored because $path is not valid JSON: $($_.Exception.Message)"
        return
    }
    foreach ($item in $items) {
        $key = Get-HLPropertyText $item 'key'
        $reason = Get-HLPropertyText $item 'reason'
        if ($key -notmatch '^[0-9a-f]{8}$' -or [string]::IsNullOrWhiteSpace($reason)) { continue }
        [pscustomobject]@{
            Key          = $key
            Reason       = $reason
            Acknowledged = Get-HLPropertyText $item 'acknowledged'
            Severity     = Get-HLPropertyText $item 'severity'
            Title        = Get-HLPropertyText $item 'title'
            From         = Get-HLPropertyText $item 'from'
        }
    }
}

function Save-HLDashboardAcknowledged {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]]$Entries
    )

    $rows = @($Entries | Where-Object { $null -ne $_ } | Sort-Object Key | ForEach-Object {
            [ordered]@{ key = $_.Key; reason = $_.Reason; acknowledged = $_.Acknowledged; severity = $_.Severity; title = $_.Title; from = $_.From }
        })
    $path = Get-HLDashboardAcknowledgedPath
    $folder = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $json = if ($rows.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $rows -Depth 3 }
    [System.IO.File]::WriteAllText($path, $json + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-HLDashboardFindingKey {
    <#
    .SYNOPSIS
        The short key (8 hex characters) that names one open finding on the dashboard.
    .DESCRIPTION
        Amber: the check, its target, the finding's id and its title. A later run that reports
        the very same thing keeps the key, so it stays acknowledged; if the title changes
        (another count, another name) it is a new finding and counts again.
        Red: the same plus the time of the report. Acknowledging a red finding covers that one
        report only; if a later run reports it again, it counts again.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] $Report,
        [Parameter(Mandatory = $true)] $Finding
    )

    $severity = Get-HLPropertyText $Finding 'Severity'
    $parts = @([string]$Report.Command, [string]$Report.Target, $severity, (Get-HLPropertyText $Finding 'Id'), (Get-HLPropertyText $Finding 'Title'))
    if ($severity -ne 'Amber') { $parts += $Report.Time.ToString('s') }
    (Get-HLTextHash -Text ($parts -join "`n")).Substring(0, 8)
}

function Get-HLDashboardReport {
    <#
    .SYNOPSIS
        Reads the saved JSON reports of the last -Days days. Read-only.
    .OUTPUTS
        One object: Reports (newest first), Unreadable (names of files that could not be
        read) and TestRuns (how many reports of test runs were skipped).
    .DESCRIPTION
        Only the dated folders of the report folder are read, so the test-run folder beside it
        (SecurityReviews_test-runs) is never included. A test-run report that is in the real
        folder anyway (target under Temp\claude or tests\fixtures) is skipped and counted.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$ReportRoot,
        [Parameter(Mandatory = $true)] [datetime]$Since
    )

    $reports = New-Object System.Collections.Generic.List[object]
    $unreadable = New-Object System.Collections.Generic.List[string]
    $testRuns = 0
    # Pointed at the test-run folder itself (on purpose), its reports are shown.
    $isTestRoot = ((Split-Path -Leaf $ReportRoot.TrimEnd('\', '/')) -like '*_test-runs')
    $folders = @()
    if (Test-Path -LiteralPath $ReportRoot -PathType Container) {
        $folders = @(Get-ChildItem -LiteralPath $ReportRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}$' -and $_.Name -ge $Since.ToString('yyyy-MM-dd') })
    }
    foreach ($folder in $folders) {
        $files = @(Get-ChildItem -LiteralPath $folder.FullName -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.json' })
        foreach ($file in $files) {
            try {
                $data = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-HLJson -ErrorAction Stop
                $command = ConvertTo-HLSafeText -Text (Get-HLPropertyText $data 'command') -SingleLine
                if (-not $command) { throw 'no command name' }
                $time = $file.LastWriteTime
                $parsed = [datetime]::MinValue
                if ([datetime]::TryParse((Get-HLPropertyText $data 'time'), [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) { $time = $parsed }
                if ($time -lt $Since) { continue }
                if (-not $isTestRoot -and (Test-HLTestRunTarget -Target (Get-HLPropertyText $data 'target'))) { $testRuns++; continue }
                $verdict = Get-HLPropertyText $data 'verdict'
                if (@('Go', 'Caution', 'Incomplete', 'Stop') -notcontains $verdict) { $verdict = 'Unknown' }
                $findings = @()
                # Report files are data from disk: only real objects count, and their text is cleaned here.
                if ($null -ne $data.PSObject.Properties['findings']) {
                    $findings = @($data.findings | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] } | ForEach-Object { Get-HLCleanFinding -Finding $_ })
                }
                # A basic check (some add-on was not set up) says so in "coverage"; an older report has none.
                $basic = $false
                $coverageAddons = New-Object System.Collections.Generic.List[object]
                $coverageProperty = $data.PSObject.Properties['coverage']
                if ($null -ne $coverageProperty -and $coverageProperty.Value -is [System.Management.Automation.PSCustomObject]) {
                    $basicProperty = $coverageProperty.Value.PSObject.Properties['basic']
                    if ($null -ne $basicProperty -and $basicProperty.Value -is [bool] -and $basicProperty.Value) {
                        $basic = $true
                        $addonProperty = $coverageProperty.Value.PSObject.Properties['addons']
                        if ($null -ne $addonProperty) {
                            foreach ($addon in @($addonProperty.Value | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] })) {
                                $coverageAddons.Add([pscustomobject]@{
                                        Id   = ConvertTo-HLSafeText -Text (Get-HLPropertyText $addon 'id') -MaxLength 100 -SingleLine
                                        Name = ConvertTo-HLSafeText -Text (Get-HLPropertyText $addon 'name') -MaxLength 200 -SingleLine
                                        Adds = ConvertTo-HLSafeText -Text (Get-HLPropertyText $addon 'adds') -MaxLength 500 -SingleLine
                                    })
                            }
                        }
                    }
                }
                $textPath = [System.IO.Path]::ChangeExtension($file.FullName, '.txt')
                $reports.Add([pscustomobject]@{
                        Command  = $command
                        Target   = ConvertTo-HLSafeText -Text (Get-HLPropertyText $data 'target') -SingleLine
                        Time     = $time
                        Verdict  = $verdict
                        Summary  = ConvertTo-HLSafeText -Text (Get-HLPropertyText $data 'summary') -SingleLine
                        Basic    = $basic
                        CoverageAddons = $coverageAddons.ToArray()
                        Findings = $findings
                        Folder   = $folder.Name
                        TextName = $(if (Test-Path -LiteralPath $textPath -PathType Leaf) { [System.IO.Path]::GetFileName($textPath) } else { '' })
                    })
            }
            catch {
                $unreadable.Add("$($folder.Name)\$($file.Name)")
            }
        }
    }
    [pscustomobject]@{
        Reports    = @($reports.ToArray() | Sort-Object -Property Time -Descending)
        Unreadable = $unreadable.ToArray()
        TestRuns   = $testRuns
    }
}

function Get-HLDashboardModel {
    <#
    .SYNOPSIS
        Works out what the page says: the overall state, the latest run of each check, the
        findings that are still open, and the regular checks that have not run lately.
    .DESCRIPTION
        "Open" = red, overridden, not-checked and amber findings in the LATEST run of each check
        and target. An older red finding that a newer run of the same check no longer reports is
        not open. A regular check that has not run counts as Caution, never as Go. A STOP finding
        you overridden is open, counts toward Caution and can never be acknowledged.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]]$Reports = @(),
        [AllowEmptyCollection()] [string[]]$Unreadable = @(),
        [Parameter(Mandatory = $true)] [datetime]$Now,
        [int]$Days = 30,
        [int]$StaleDays = (Get-HLSetting -Name OverdueDays),
        # Findings the user has acknowledged (Show-HLDashboard -Accept): shown, not counted.
        [AllowEmptyCollection()] [AllowNull()] [object[]]$Acknowledged = @()
    )

    $ackByKey = @{}
    foreach ($entry in @($Acknowledged | Where-Object { $null -ne $_ })) { $ackByKey[[string]$entry.Key] = $entry }

    $all = @($Reports | Sort-Object -Property Time -Descending)
    $latest = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($report in $all) {
        $key = ("$($report.Command)|$($report.Target)").ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $latest.Add($report)
    }

    $open = New-Object System.Collections.Generic.List[object]
    $handled = New-Object System.Collections.Generic.List[object]
    # Every report carries the same settings findings; they are listed once (from the newest report).
    $settingSeen = @{}
    foreach ($severity in @('Red', 'Overridden', 'Gap', 'Amber')) {
        foreach ($report in $latest) {
            foreach ($finding in @($report.Findings | Where-Object { (Get-HLPropertyText $_ 'Severity') -eq $severity })) {
                if ((Get-HLPropertyText $finding 'Source') -eq 'Settings') {
                    $settingKey = "$severity|$(Get-HLPropertyText $finding 'Title')"
                    if ($settingSeen.ContainsKey($settingKey)) { continue }
                    $settingSeen[$settingKey] = $true
                }
                $key = Get-HLDashboardFindingKey -Report $report -Finding $finding
                $item = [pscustomobject]@{ Severity = $severity; Finding = $finding; Report = $report; Key = $key; Entry = $null }
                # A check that could not run, or a STOP finding you overrode, is never "handled": acknowledging cannot make it a clean result.
                if ($severity -notin 'Gap', 'Overridden' -and $ackByKey.ContainsKey($key)) { $item.Entry = $ackByKey[$key]; $handled.Add($item) }
                else { $open.Add($item) }
            }
        }
    }

    $notes = New-Object System.Collections.Generic.List[string]
    # Information only (it never changes the verdict): an add-on whose absence drops a note below is named here,
    # whether or not any latest report was marked as a basic check.
    $addonNotices = New-Object System.Collections.Generic.List[string]
    foreach ($command in @('lockdown-audit', 'scan-system', 'weekly-review')) {
        $last = $all | Where-Object { $_.Command -eq $command } | Select-Object -First 1
        if ($null -eq $last) {
            # A weekly review that cannot run because Background watching is not set up is not a "has not run" note;
            # the dashboard banner names the add-on instead.
            if ($command -eq 'weekly-review' -and -not (Test-HLAddonInForce -Id 'background-watching')) {
                $addonNotices.Add('Background watching is not set up, so no weekly review runs by itself and the checks that need administrator rights are not part of these results.')
                continue
            }
            $notes.Add("$command has not run in the last $Days day(s).")
        }
        elseif (($Now - $last.Time).TotalDays -gt $StaleDays) {
            $notes.Add("$command last ran $([int][math]::Floor(($Now - $last.Time).TotalDays)) days ago ($($last.Time.ToString('yyyy-MM-dd'))).")
        }
    }
    if ($Unreadable.Count -gt 0) {
        $notes.Add("$($Unreadable.Count) report file(s) could not be read and are NOT shown: $((@($Unreadable | Select-Object -First 5)) -join ', ')$(if ($Unreadable.Count -gt 5) { ', ...' })")
    }
    $unknown = @($latest | Where-Object { $_.Verdict -eq 'Unknown' }).Count
    if ($unknown -gt 0) { $notes.Add("$unknown report(s) have no verdict that HaltLaunch recognises.") }

    $red = @($open | Where-Object Severity -eq 'Red').Count
    $overridden = @($open | Where-Object Severity -eq 'Overridden').Count
    $gap = @($open | Where-Object Severity -eq 'Gap').Count
    $amber = @($open | Where-Object Severity -eq 'Amber').Count
    $overriddenNote = if ($overridden -gt 0) { "$overridden STOP finding(s) overridden by you, at your own risk" } else { '' }
    if ($all.Count -eq 0) { $overall = 'None'; $headline = "No reports from the last $Days day(s). Nothing has been checked, so this is not a clean result." }
    elseif ($red -gt 0) { $overall = 'Stop'; $headline = "STOP: $red red finding(s) are open.$(if ($overriddenNote) { " Also $overriddenNote." })" }
    elseif ($gap -gt 0) { $overall = 'Incomplete'; $headline = "INCOMPLETE: $gap check(s) could not run in the latest reports, so this is not a clean result$(if ($amber -gt 0) { ", and $amber thing(s) to check" })$(if ($overriddenNote) { ", and $overriddenNote" })." }
    elseif ($amber -gt 0 -or $overridden -gt 0 -or $notes.Count -gt 0) { $overall = 'Caution'; $headline = "CAUTION: $amber thing(s) to check$(if ($overriddenNote) { ", and $overriddenNote" })$(if ($notes.Count -gt 0) { ", and $($notes.Count) note(s) about checks that did not run or could not be read" })." }
    else { $overall = 'Go'; $headline = 'GO: the latest run of every check found nothing worrying.' }
    # A basic check in any latest report says so in the headline's word (Overall stays Go / Caution / ...).
    $basicReports = @($latest | Where-Object { (Get-HLPropertyText $_ 'Basic') -eq 'True' })
    $coverageAddons = New-Object System.Collections.Generic.List[object]
    foreach ($report in $basicReports) {
        foreach ($addon in @($report.CoverageAddons)) {
            if ($null -ne $addon -and @($coverageAddons | Where-Object { $_.Id -eq $addon.Id }).Count -eq 0) { $coverageAddons.Add($addon) }
        }
    }
    if ($basicReports.Count -gt 0 -and $all.Count -gt 0) { $headline = $headline -replace '^([A-Z]+):', '$1 (basic check):' }
    if ($handled.Count -gt 0 -and $all.Count -gt 0) {
        $headline += " $($handled.Count) finding(s) you acknowledged are not counted (listed below)."
    }

    [pscustomobject]@{
        Overall  = $overall
        Headline = $headline
        Basic    = ($basicReports.Count -gt 0)
        CoverageAddons = $coverageAddons.ToArray()
        Red      = $red
        Overridden = $overridden
        Gap      = $gap
        Amber    = $amber
        Notes    = $notes.ToArray()
        AddonNotices = $addonNotices.ToArray()
        Latest   = $latest.ToArray()
        Open     = $open.ToArray()
        Acknowledged = $handled.ToArray()
        History  = $all
    }
}

function ConvertTo-HLDashboardLink {
    <#
    .SYNOPSIS
        Link from the page to a report's text file: relative when the page sits in the report
        folder, a file:/// address otherwise.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Report,
        [Parameter(Mandatory = $true)] [string]$ReportRoot,
        [switch]$Relative
    )

    if (-not $Report.TextName) { return '' }
    if ($Relative) {
        return ([uri]::EscapeDataString($Report.Folder) + '/' + [uri]::EscapeDataString($Report.TextName))
    }
    # Said to be a full path: left to guess, .NET reads "/home/..." as a relative address on Linux and macOS.
    $path = Join-Path -Path (Join-Path -Path $ReportRoot -ChildPath $Report.Folder) -ChildPath $Report.TextName
    (New-Object -TypeName System.Uri -ArgumentList $path, ([System.UriKind]::Absolute)).AbsoluteUri
}

function ConvertTo-HLDashboardFindingHtml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] $Finding,
        [string]$From = '',
        # One more line of plain text under the finding (how to acknowledge it, or who did).
        [string]$Note = ''
    )

    $severity = Get-HLPropertyText $Finding 'Severity'
    if ((Get-HLSeverityOrder) -notcontains $severity) { $severity = 'Info' }
    $html = New-Object System.Text.StringBuilder
    $null = $html.Append("<li class=""f $($severity.ToLowerInvariant())""><span class=""tag"">$(Get-HLSeverityLabel -Severity $severity)</span> <strong>$(ConvertTo-HLHtmlText (Get-HLPropertyText $Finding 'Title'))</strong>")
    if ($From) { $null = $html.Append(" <span class=""from"">$(ConvertTo-HLHtmlText $From)</span>") }
    $detail = ConvertTo-HLShortText -Text (Get-HLPropertyText $Finding 'Detail') -Length 1500
    if ($detail) { $null = $html.Append("<div class=""d"">$(ConvertTo-HLHtmlText $detail)</div>") }
    foreach ($fact in @(Get-HLAboutLine -Finding $Finding)) { $null = $html.Append("<div class=""d"">$(ConvertTo-HLHtmlText "$($fact.Label): $($fact.Text)")</div>") }
    if ($severity -eq 'Accepted') {
        $null = $html.Append("<div class=""a"">Accepted $(ConvertTo-HLHtmlText (Get-HLPropertyText $Finding 'AcceptedOn')): $(ConvertTo-HLHtmlText (Get-HLPropertyText $Finding 'AcceptedReason'))</div>")
    }
    else {
        $advice = ConvertTo-HLShortText -Text (Get-HLPropertyText $Finding 'Advice') -Length 1500
        if ($advice) { $null = $html.Append("<div class=""a"">What to do: $(ConvertTo-HLHtmlText $advice)</div>") }
        if ($severity -eq 'Overridden') { $null = $html.Append("<div class=""a"">$(ConvertTo-HLHtmlText (Get-HLOverrideLine -Finding $Finding))</div>") }
    }
    if ($Note) { $null = $html.Append("<div class=""k"">$(ConvertTo-HLHtmlText $Note)</div>") }
    $null = $html.Append('</li>')
    $html.ToString()
}

function ConvertTo-HLDashboardHtml {
    <#
    .SYNOPSIS
        Turns the model into one self-contained HTML page (no scripts, nothing loaded from
        outside, a content security policy that forbids both).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Model,
        [Parameter(Mandatory = $true)] [string]$ReportRoot,
        [Parameter(Mandatory = $true)] [datetime]$Now,
        [int]$Days = 30,
        [int]$MaxHistory = 200,
        [switch]$RelativeLinks
    )

    $useRelative = [bool]$RelativeLinks
    $label = @{ Go = 'GO'; Caution = 'CAUTION'; Incomplete = 'INCOMPLETE'; Stop = 'STOP'; Unknown = 'UNKNOWN'; None = 'NO REPORTS' }
    $count = {
        param($Report, [string]$Severity)
        @($Report.Findings | Where-Object { (Get-HLPropertyText $_ 'Severity') -eq $Severity }).Count
    }
    $mark = {
        param($Report)
        if ((Get-HLPropertyText $Report 'Basic') -eq 'True') { ' <span class="bc">basic check</span>' } else { '' }
    }
    $link = {
        param($Report)
        $href = ConvertTo-HLDashboardLink -Report $Report -ReportRoot $ReportRoot -Relative:$useRelative
        if ($href) { "<a href=""$(ConvertTo-HLHtmlText $href)"">text report</a>" } else { '' }
    }

    $h = New-Object System.Text.StringBuilder
    $null = $h.AppendLine('<!DOCTYPE html>')
    $null = $h.AppendLine('<html lang="en"><head><meta charset="utf-8">')
    $null = $h.AppendLine('<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''; base-uri ''none''; form-action ''none''">')
    $null = $h.AppendLine('<meta name="viewport" content="width=device-width, initial-scale=1">')
    $null = $h.AppendLine('<title>HaltLaunch dashboard</title>')
    $null = $h.AppendLine(@'
<style>
:root{--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#5b6472;--line:#d9dde3;--red:#b42318;--amber:#93540a;--green:#17693a;--info:#2c5a9e;--acc:#5b6472}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--text:#e7eaee;--muted:#a0a8b4;--line:#333a45;--red:#ff8a7a;--amber:#f0b35a;--green:#6fd195;--info:#8db8f5;--acc:#a0a8b4}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1080px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:17px;margin:32px 0 10px}
p.sub{color:var(--muted);margin:0 0 20px}
.banner{background:var(--card);border:1px solid var(--line);border-left:8px solid var(--muted);border-radius:8px;padding:16px 18px}
.banner .v{font-size:24px;font-weight:700;letter-spacing:.03em}
.banner.stop{border-left-color:var(--red)} .banner.stop .v{color:var(--red)}
.banner.caution,.banner.none{border-left-color:var(--amber)} .banner.caution .v,.banner.none .v{color:var(--amber)}
.banner.incomplete .v{color:var(--text)}
.banner.go{border-left-color:var(--green)} .banner.go .v{color:var(--green)}
.banner ul{margin:8px 0 0;padding-left:20px;color:var(--muted)}
.banner.sandbox{margin-top:12px;border-left-color:var(--info)} .banner.sandbox .v{font-size:18px;color:var(--info)}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;min-width:640px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:13px;color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}
td.n{text-align:right;font-variant-numeric:tabular-nums}
td.t{overflow-wrap:anywhere;max-width:340px}
.pill{display:inline-block;font-size:12px;font-weight:700;padding:1px 8px;border:1px solid currentColor;border-radius:999px;white-space:nowrap}
.pill.stop{color:var(--red)} .pill.caution,.pill.unknown{color:var(--amber)} .pill.go{color:var(--green)} .pill.incomplete{color:var(--text)}
ul.fl{list-style:none;margin:0;padding:0}
li.f{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--muted);border-radius:6px;padding:10px 12px;margin:0 0 8px;overflow-wrap:anywhere}
li.f .tag{font-size:12px;font-weight:700;margin-right:4px}
li.f.red{border-left-color:var(--red)} li.f.red .tag{color:var(--red)}
li.f.amber{border-left-color:var(--amber)} li.f.amber .tag{color:var(--amber)}
li.f.green{border-left-color:var(--green)} li.f.green .tag{color:var(--green)}
li.f.info{border-left-color:var(--info)} li.f.info .tag{color:var(--info)}
li.f.overridden{border-left-color:var(--red)} li.f.overridden .tag{color:var(--red)}
li.f.gap .tag{color:var(--text)}
li.f.accepted .tag{color:var(--acc)}
.from{color:var(--muted);font-size:13px}
.d,.a{margin-top:4px;font-size:14px;white-space:pre-wrap}
.d{color:var(--muted)}
.k{margin-top:4px;font-size:13px;color:var(--muted);font-family:Consolas,monospace}
li.f.ack{opacity:.8}
details{background:var(--card);border:1px solid var(--line);border-radius:6px;margin:0 0 6px}
summary{cursor:pointer;padding:8px 12px;overflow-wrap:anywhere}
details .in{padding:4px 12px 10px}
details li.f{background:transparent}
a{color:var(--info)}
footer{margin-top:32px;color:var(--muted);font-size:13px}
</style>
'@)
    if ((Get-HLPropertyText $Model 'Basic') -eq 'True') {
        $null = $h.AppendLine('<style>.banner.basic{margin-top:12px;border-left-color:var(--amber)} .banner.basic .v{font-size:18px;color:var(--amber)} .bc{font-size:12px;font-weight:700;color:var(--amber);white-space:nowrap}</style>')
    }
    $null = $h.AppendLine('</head><body><main>')
    $null = $h.AppendLine('<h1>HaltLaunch dashboard</h1>')
    $null = $h.AppendLine("<p class=""sub"">$(ConvertTo-HLHtmlText (Get-HLComputerName)) &middot; built $($Now.ToString('yyyy-MM-dd HH:mm')) &middot; reports of the last $Days day(s). This page is a snapshot: run <code>Show-HLDashboard</code> again to refresh it.</p>")

    $null = $h.AppendLine("<section class=""banner $($Model.Overall.ToLowerInvariant())""><div class=""v"">$($label[$Model.Overall])</div><div>$(ConvertTo-HLHtmlText $Model.Headline)</div>")
    if (@($Model.Notes).Count -gt 0) {
        $null = $h.AppendLine('<ul>')
        foreach ($note in $Model.Notes) { $null = $h.AppendLine("<li>$(ConvertTo-HLHtmlText $note)</li>") }
        $null = $h.AppendLine('</ul>')
    }
    $null = $h.AppendLine('</section>')
    foreach ($addonNotice in @($Model.AddonNotices)) {
        if ($addonNotice) { $null = $h.AppendLine("<p class=""sub"">$(ConvertTo-HLHtmlText ([string]$addonNotice))</p>") }
    }
    if ((Get-HLPropertyText $Model 'Basic') -eq 'True') {
        $addonNames = @(@($Model.CoverageAddons) | ForEach-Object { [string]$_.Name } | Where-Object { $_ })
        $addonAdds = @(@($Model.CoverageAddons) | ForEach-Object { [string]$_.Adds } | Where-Object { $_ })
        $null = $h.AppendLine("<section class=""banner basic""><div class=""v"">BASIC CHECK</div><div>These add-ons are not set up: $(ConvertTo-HLHtmlText ($addonNames -join ', ')). Some results below do NOT include: $(ConvertTo-HLHtmlText ($addonAdds -join '; ')).</div></section>")
    }
    $sandboxMode = $Model.PSObject.Properties['SandboxMode']
    if ($null -ne $sandboxMode -and $null -ne $sandboxMode.Value -and [bool]$sandboxMode.Value.Active) {
        $null = $h.AppendLine("<section class=""banner sandbox""><div class=""v"">SANDBOX MODE until $($sandboxMode.Value.Expires.ToLocalTime().ToString('yyyy-MM-dd'))</div><div>You declared this machine a throwaway sandbox. No verdict is changed and no finding is hidden; HaltLaunch only asks before an install that a STOP finding would have refused.</div></section>")
    }

    $gapItems = @($Model.Open | Where-Object { $_.Severity -eq 'Gap' })
    $openItems = @($Model.Open | Where-Object { $_.Severity -ne 'Gap' })
    if ($gapItems.Count -gt 0) {
        $null = $h.AppendLine("<h2>Not checked ($($gapItems.Count))</h2>")
        $null = $h.AppendLine('<p class="sub">These checks could not run (or could not finish) in the latest run, so the result above is not clean. Run them again.</p><ul class="fl">')
        foreach ($item in $gapItems) {
            $from = "$($item.Report.Command)$(if ($item.Report.Target) { ' ' + (ConvertTo-HLShortText -Text $item.Report.Target -Length 80) }), $($item.Report.Time.ToString('yyyy-MM-dd HH:mm'))"
            $null = $h.AppendLine((ConvertTo-HLDashboardFindingHtml -Finding $item.Finding -From $from))
        }
        $null = $h.AppendLine('</ul>')
    }

    $overriddenHeading = if ([int](Get-HLPropertyText $Model 'Overridden') -gt 0) { ", $($Model.Overridden) overridden by you" } else { '' }
    $null = $h.AppendLine("<h2>Open findings ($($Model.Red) red$overriddenHeading, $($Model.Amber) amber)</h2>")
    if ($openItems.Count -eq 0) {
        $null = $h.AppendLine('<p class="sub">None in the latest run of each check.</p>')
    }
    else {
        $null = $h.AppendLine('<p class="sub">Red and amber findings from the latest run of each check and target. If one is known and dealt with, the line under it is the command that stops it counting.</p><ul class="fl">')
        foreach ($item in $openItems) {
            $from = "$($item.Report.Command)$(if ($item.Report.Target) { ' ' + (ConvertTo-HLShortText -Text $item.Report.Target -Length 80) }), $($item.Report.Time.ToString('yyyy-MM-dd HH:mm'))"
            $note = if ($item.Severity -eq 'Overridden') { 'You overrode this STOP finding. It counts toward CAUTION and cannot be acknowledged here.' } else { "Known and handled? Show-HLDashboard -Accept $($item.Key) -Reason ""<why>""" }
            $null = $h.AppendLine((ConvertTo-HLDashboardFindingHtml -Finding $item.Finding -From $from -Note $note))
        }
        $null = $h.AppendLine('</ul>')
    }

    $acknowledgedItems = @($Model.Acknowledged)
    if ($acknowledgedItems.Count -gt 0) {
        $null = $h.AppendLine("<h2>Acknowledged ($($acknowledgedItems.Count))</h2>")
        $null = $h.AppendLine('<p class="sub">Still reported by the latest run, but you marked them as known and handled. They do not count toward the banner.</p><ul class="fl">')
        foreach ($item in $acknowledgedItems) {
            $from = "$($item.Report.Command)$(if ($item.Report.Target) { ' ' + (ConvertTo-HLShortText -Text $item.Report.Target -Length 80) }), $($item.Report.Time.ToString('yyyy-MM-dd HH:mm'))"
            $note = "Acknowledged $($item.Entry.Acknowledged): $($item.Entry.Reason)  -  To count it again: Show-HLDashboard -Unaccept $($item.Key)"
            $null = $h.AppendLine(((ConvertTo-HLDashboardFindingHtml -Finding $item.Finding -From $from -Note $note) -replace '^<li class="f ', '<li class="f ack '))
        }
        $null = $h.AppendLine('</ul>')
    }

    $null = $h.AppendLine('<h2>Latest run of each check</h2>')
    if (@($Model.Latest).Count -eq 0) { $null = $h.AppendLine('<p class="sub">No reports.</p>') }
    else {
        $null = $h.AppendLine('<div class="wrap"><table><thead><tr><th>Check</th><th>Target</th><th>When</th><th>Verdict</th><th>Red</th><th>Amber</th><th></th></tr></thead><tbody>')
        foreach ($report in $Model.Latest) {
            $null = $h.AppendLine("<tr><td>$(ConvertTo-HLHtmlText $report.Command)</td><td class=""t"">$(ConvertTo-HLHtmlText (ConvertTo-HLShortText -Text $report.Target -Length 160))</td><td>$($report.Time.ToString('yyyy-MM-dd HH:mm'))</td><td><span class=""pill $($report.Verdict.ToLowerInvariant())"">$($label[$report.Verdict])</span>$(& $mark $report)</td><td class=""n"">$(& $count $report 'Red')</td><td class=""n"">$(& $count $report 'Amber')</td><td>$(& $link $report)</td></tr>")
        }
        $null = $h.AppendLine('</tbody></table></div>')
    }

    $history = @($Model.History)
    $null = $h.AppendLine("<h2>All reports ($($history.Count))</h2>")
    if ($history.Count -gt $MaxHistory) {
        $null = $h.AppendLine("<p class=""sub"">Showing the newest $MaxHistory. The rest are in $(ConvertTo-HLHtmlText $ReportRoot).</p>")
    }
    foreach ($report in @($history | Select-Object -First $MaxHistory)) {
        $null = $h.AppendLine("<details><summary><span class=""pill $($report.Verdict.ToLowerInvariant())"">$($label[$report.Verdict])</span>$(& $mark $report) $($report.Time.ToString('yyyy-MM-dd HH:mm')) &middot; <strong>$(ConvertTo-HLHtmlText $report.Command)</strong> $(ConvertTo-HLHtmlText (ConvertTo-HLShortText -Text $report.Target -Length 120))</summary><div class=""in"">")
        $null = $h.AppendLine("<p class=""sub"">$(ConvertTo-HLHtmlText $report.Summary) $(& $link $report)</p><ul class=""fl"">")
        foreach ($severity in (Get-HLSeverityOrder)) {
            foreach ($finding in @($report.Findings | Where-Object { (Get-HLPropertyText $_ 'Severity') -eq $severity })) {
                $null = $h.AppendLine((ConvertTo-HLDashboardFindingHtml -Finding $finding))
            }
        }
        $null = $h.AppendLine('</ul></div></details>')
    }

    $null = $h.AppendLine("<footer>Built from the report files in $(ConvertTo-HLHtmlText $ReportRoot). The page contains no scripts and loads nothing from the internet. HaltLaunch does not replace a full $(ConvertTo-HLHtmlText (Get-HLAntivirusLabel)) scan.</footer>")
    $null = $h.AppendLine('</main></body></html>')
    $h.ToString()
}
