function Test-HLRepository {
    <#
    .SYNOPSIS
        check-repo: is this GitHub repo worth downloading? Run it BEFORE you clone.
    .DESCRIPTION
        Looks up public information only and gives a Go / Caution / Stop verdict:
          - GitHub: how old the repo and its owner account are, when the last commit was,
            whether it is archived or a fork, how many people maintain it
          - OpenSSF Scorecard result, when the repo has one
          - npm (only if the repo has a package.json): age of the newest version, whether
            npm's package really points at this repo, and Socket.dev's score if you stored
            a Socket API key

        Nothing is downloaded or run. The repo's owner/name goes to api.github.com and
        api.securityscorecards.dev; an npm package name goes to registry.npmjs.org and,
        with a key, api.socket.dev. Saves a report to Documents\SecurityReviews\<date> (by default).

        A Go verdict means the project looks established. It does not mean the code is
        safe: after cloning, run scan-repo on the folder.
    .PARAMETER Url
        https://github.com/<owner>/<repo>, or just <owner>/<repo>.
    .PARAMETER Override
        The id of a STOP (red) finding to override, at your own risk (printed in its "What to do"
        line). Needs -Reason, a person at the keyboard, and typing "I accept the risk". Known
        malware, NOT CHECKED items and findings with no id cannot be overridden.
    .PARAMETER Reason
        Why you accept the risk (with -Override).
    .PARAMETER RemoveOverride
        The id of an override to end.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        check-repo https://github.com/expressjs/express
    .EXAMPLE
        check-repo AikidoSec/safe-chain
    .EXAMPLE
        check-repo owner/repo -Override <id> -Reason 'I know the author'
        # Overrides one STOP finding, at your own risk: it is asked as a typed question and lasts the OverrideDays setting.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Url,

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Override = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$RemoveOverride = '',

        [switch]$PassThru
    )

    $target = ConvertTo-HLGitHubRepo -Url $Url
    Write-HLCoverageNotice -Command 'check-repo'
    $owner = $target.Owner
    $repo = $target.Repo
    $now = Get-Date

    $checks = [ordered]@{
        'GitHub'    = { Get-HLGitHubRepoFinding -Owner $owner -Repo $repo -Now $now }
        'Scorecard' = { Get-HLScorecardFinding -Owner $owner -Repo $repo }
        'npm'       = { Get-HLRepoNpmFinding -Owner $owner -Repo $repo -Now $now }
    }

    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($name in $checks.Keys) {
        try {
            foreach ($finding in @(& $checks[$name])) {
                if ($null -ne $finding) { $findings.Add($finding) }
            }
        }
        catch {
            $detail = $_.Exception.Message
            if ($detail -match '403|rate limit') {
                $detail += ' GitHub allows 60 lookups an hour without signing in; try again later.'
            }
            # A check that could not run is a Gap, not silent: "not checked" must never read as Go.
            $findings.Add((New-HLFinding -Severity Gap -Source $name -Title "The $name check could not run" -Detail $detail `
                        -Advice 'Check your internet connection and run check-repo again.'))
        }
        # A repo that does not exist has nothing more to look up.
        if ($name -eq 'GitHub' -and @($findings | Where-Object { $_.Title -like 'GitHub has no public repo*' }).Count -gt 0) {
            break
        }
    }

    if ($Reason -and -not $Override) {
        throw '-Reason only works together with -Override <id>.'
    }
    $all = @(Resolve-HLOverrideRequest -Findings $findings.ToArray() -CommandName 'check-repo' -Target $target.WebUrl -Override $Override -Reason $Reason -RemoveOverride $RemoveOverride)
    $report = Write-HLReport -Command 'check-repo' -Target $target.WebUrl -Findings $all
    Show-HLResult -Heading "check-repo $($target.FullName)" -Findings $all -Report $report
    if ($report.Verdict -eq 'Incomplete') {
        Write-Information (Get-HLNotCheckedHint) -InformationAction Continue
    }
    elseif ($report.Verdict -ne 'Stop') {
        Write-Information "Next: git clone $($target.WebUrl), then scan-repo <folder> before running anything from it." -InformationAction Continue
    }

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $all -Command 'check-repo')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
