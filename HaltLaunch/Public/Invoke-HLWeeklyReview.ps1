function Invoke-HLWeeklyReview {
    <#
    .SYNOPSIS
        The weekly review: lockdown-audit, a review of the event logs, and scan-system (quick).
        Emails you only if something is red.
    .DESCRIPTION
        Runs as you, never elevated, and only reads. It asks no questions and changes nothing.

          1. lockdown-audit (its own full report is written as usual).
          2. Event logs for the last -Days days: new services, cleared logs, installs,
             PowerShell warnings, and - through the copy made by the weekly admin task - the
             Security log (failed logons, logons from other devices, new accounts, group
             changes, new tasks).
          3. scan-system quick (its own full report is written as usual).

        One "weekly-review" report in Documents\SecurityReviews\<date> lists everything red
        and amber. If anything is red, ONE email with the red findings goes from the alert
        account to your address. Amber never sends an email.

        Normally run every Sunday by the task that setup\Register-HaltLaunchTasks.ps1
        registers. You can also run it yourself at any time.
    .PARAMETER Days
        How far back the event logs are read. Default 7.
    .PARAMETER NoEmail
        Never send an email, even for red findings.
    .PARAMETER PassThru
        Return the result object as well as printing it.
    .EXAMPLE
        Invoke-HLWeeklyReview -NoEmail
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(1, 31)]
        [int]$Days = (Get-HLSetting -Name WeeklyReviewDays),

        [switch]$NoEmail,

        [switch]$PassThru
    )

    Write-HLCoverageNotice -Command 'weekly-review'
    $now = Get-Date
    $since = $now.AddDays(-$Days)
    $findings = New-Object System.Collections.Generic.List[object]
    $add = { param($items) foreach ($f in @($items)) { if ($null -ne $f) { $findings.Add($f) } } }

    Invoke-HLUnattended -Script {
        Write-Information '[1/3] lockdown-audit ...' -InformationAction Continue
        & $add (Get-HLNestedFinding -Label 'lockdown-audit' -Source 'lockdown-audit' -KeepReports -Script { Invoke-HLLockdownAudit -PassThru })

        Write-Information "[2/3] event logs since $($since.ToString('yyyy-MM-dd HH:mm')) ..." -InformationAction Continue
        & $add (New-HLFinding -Severity Info -Source 'Event logs' -Title "Event logs read from $($since.ToString('yyyy-MM-dd HH:mm')) to $($now.ToString('yyyy-MM-dd HH:mm'))")
        foreach ($reader in 'Get-HLPostRunSystemFinding', 'Get-HLPostRunSecurityFinding', 'Get-HLPostRunOtherLogFinding') {
            try { & $add (& $reader -Since $since -Until $now) }
            catch {
                # A check that could not happen is NOT CHECKED (a gap): "not looked at" must never read as clean.
                & $add (New-HLFinding -Severity Gap -Source 'Event logs' -Title "Part of the event log review failed ($reader)" -Detail $_.Exception.Message)
            }
        }
        & $add (Get-HLAdminTaskFreshnessFinding -Now $now)

        Write-Information '[3/3] scan-system (quick) ...' -InformationAction Continue
        & $add (Get-HLNestedFinding -Label 'scan-system' -Source 'scan-system' -KeepReports -Script { Invoke-HLSystemScan -PassThru })
    }

    # Every active override, listed so none is forgotten. This never creates or changes one.
    & $add @(Get-HLOverrideReviewFinding -Now $now)

    # The coverage rule first: a finding that exists only because an add-on is not set up is left out
    # (Info), so it is never counted as red or listed in the email. The email says so in its second line.
    $resolved = @(Resolve-HLAddonFinding -Findings $findings.ToArray())
    $coverage = Get-HLCoverage -Command 'weekly-review' -Findings $resolved
    $coverageLine = if ($coverage.IsBasic) { ConvertTo-HLSafeText -Text ([string]$coverage.Notice) -MaxLength 2000 -SingleLine } else { '' }
    $red = @($resolved | Where-Object { $_.Severity -eq 'Red' })
    # AlertEmailLevel Caution also emails for NOT CHECKED and amber findings; otherwise only red ones count.
    $wanted = @(if ((Get-HLAlertEmailFrom -Kind WeeklyReview) -eq 'Amber') { 'Red'; 'Overridden'; 'Gap'; 'Amber' } else { 'Red' })
    $listed = @($resolved | Where-Object { $wanted -contains [string]$_.Severity })
    $emailSent = $false
    if ($listed.Count -gt 0) {
        if ($NoEmail) {
            $findings.Add((New-HLFinding -Severity Info -Source 'Alert' -Title 'No email was sent for the red findings (-NoEmail)'))
        }
        else {
            $lines = New-Object System.Collections.Generic.List[string]
            $lines.Add("HaltLaunch weekly review on $(Get-HLComputerName), $($now.ToString('yyyy-MM-dd HH:mm'))")
            if ($coverageLine) { $lines.Add($coverageLine) }
            $sandboxLine = Get-HLSandboxLine
            if ($sandboxLine) { $lines.Add($sandboxLine) }
            $lines.Add('')
            if ($red.Count -gt 0) { $lines.Add("STOP: $($red.Count) red finding(s).") }
            else { $lines.Add("CAUTION: $($listed.Count) finding(s) to look at, none red.") }
            $lines.Add('')
            foreach ($finding in @($listed | Select-Object -First 15)) { $lines.Add("[$(Get-HLSeverityLabel -Severity ([string]$finding.Severity))] $(ConvertTo-HLShortText -Text ([string]$finding.Title) -Length 300)") }
            if ($listed.Count -gt 15) { $lines.Add("...and $($listed.Count - 15) more.") }
            $lines.Add('')
            $lines.Add("Full reports on the PC: $(Join-Path (Get-HLReportRoot) $now.ToString('yyyy-MM-dd'))")
            $lines.Add('Nothing was changed or removed.')
            $subject = if ($red.Count -gt 0) { "HaltLaunch STOP: weekly review found $($red.Count) red finding(s) ($(Get-HLComputerName))" }
            else { "HaltLaunch CAUTION: weekly review found $($listed.Count) finding(s) to look at ($(Get-HLComputerName))" }
            $mail = Send-HLAlert -Subject $subject -Body ($lines -join "`r`n")
            $emailSent = [bool]$mail.Sent
            if ($mail.Sent) {
                $findings.Add((New-HLFinding -Severity Info -Source 'Alert' -Title "An alert email with $(if ($red.Count -gt 0 -and $listed.Count -eq $red.Count) { 'the red findings' } else { 'the findings to look at' }) was sent to $($mail.Recipient)"))
            }
            else {
                $notSent = New-HLFinding -Severity Amber -Source 'Alert' -Title $(if ($red.Count -gt 0) { 'There are red findings, but the alert email could NOT be sent' } else { 'There are findings to look at, but the alert email could NOT be sent' }) -Detail $mail.Problem `
                    -Advice 'Check with Send-HLTestAlert.'
                # "Not set yet" = Email alerts is not set up: the finding is left out of the result (the desktop notice below still shows).
                # Any other problem (a password that cannot be read, a refused sign-in) is never tagged.
                if ([string]$mail.Problem -like 'Not set yet*') { $notSent = $notSent | Set-HLAddonNeed -Addon 'email-alerts' }
                $findings.Add($notSent)
                # The notice follows what was found: STOP only for a red finding, else INCOMPLETE (NOT CHECKED items) or CAUTION.
                $gapCount = @($listed | Where-Object { $_.Severity -eq 'Gap' }).Count
                $otherCount = @($listed | Where-Object { $_.Severity -in @('Amber', 'Overridden') }).Count
                $noticeWord = if ($red.Count -gt 0) { 'STOP' } elseif ($gapCount -gt 0) { 'INCOMPLETE' } else { 'CAUTION' }
                $counts = @(
                    if ($red.Count -gt 0) { "$($red.Count) red finding(s)" }
                    if ($gapCount -gt 0) { "$gapCount NOT CHECKED item(s)" }
                    if ($otherCount -gt 0) { "$otherCount amber or overridden finding(s)" }
                ) -join ', '
                Show-HLDesktopNotice -Title "HaltLaunch weekly review: $noticeWord" -Text "$counts, and the alert email could not be sent. Open $(Get-HLReportRoot)." -Always
            }
        }
    }
    else {
        $findings.Add((New-HLFinding -Severity Info -Source 'Alert' -Title $(if ($wanted.Count -gt 1) { 'No email was sent: nothing is red, NOT CHECKED or amber' } else { 'No email was sent: nothing is red' })))
    }

    $all = $findings.ToArray()
    $target = "last $Days days"
    $report = Write-HLReport -Command 'weekly-review' -Target $target -Findings $all
    Show-HLResult -Heading "weekly review ($target)" -Command 'weekly-review' -Findings $all -Report $report
    Write-HLAutomationLog -Message "Weekly review: $($report.Verdict). Red: $($red.Count). Email sent: $emailSent. Report: $($report.TextPath)"

    if ($PassThru) {
        [pscustomobject]@{
            Verdict   = $report.Verdict
            Summary   = $report.Summary
            Findings  = @(Add-HLSettingFinding -Findings $all -Command 'weekly-review')
            EmailSent = $emailSent
            JsonPath  = $report.JsonPath
            TextPath  = $report.TextPath
        }
    }
}
