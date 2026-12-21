function Test-HLPipPackage {
    <#
    .SYNOPSIS
        check-pip: look a Python package up BEFORE installing it, and install it only into
        a virtual environment.
    .DESCRIPTION
        Checks, without downloading the package:
          - the name: is it a well-known package, or one or two typos away from one (typosquat)
          - PyPI: does it exist, how old the package and this version are (48-hour
            cooldown), was the version withdrawn, does it have a ready-built file
          - pip-audit: known vulnerabilities in this exact version

        With -Install it then offers to install that exact version into the virtual
        environment you name with -Venv (created if missing), through Safe Chain, using
        ready-built files only. It shows the full list of what would be installed and asks
        first. It never installs into global Python, and refuses if anything red was found.

        The package name and version go to pypi.org and to pip-audit's lookup service.
        Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER Name
        A PyPI package name, optionally with an exact version: requests or requests==2.32.3.
        Without a version the newest one is checked.
    .PARAMETER Install
        After the checks, offer to install into -Venv. In sandbox mode (see
        setup\Set-HaltLaunchSettings.ps1 -SandboxMode) a red finding is asked about instead of refusing the
        install; the default is No.
    .PARAMETER Venv
        The virtual environment folder to install into. Required with -Install.
    .PARAMETER Override
        The id of a STOP (red) finding to override, at your own risk (printed in its "What to do"
        line). Needs -Reason, a person at the keyboard, and typing "I accept the risk". Known
        malware, NOT CHECKED items and findings with no id cannot be overridden. With -Install
        an overridden finding is asked about once before anything is installed.
    .PARAMETER Reason
        Why you accept the risk (with -Override).
    .PARAMETER RemoveOverride
        The id of an override to end.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        check-pip requests
    .EXAMPLE
        check-pip requests==2.32.3 -Install -Venv "$env:USERPROFILE\Projects\demo\.venv"
    .EXAMPLE
        check-pip some-package -Override <id> -Reason 'Reviewed by me'
        # Overrides one STOP finding, at your own risk: it is asked as a typed question and lasts the OverrideDays setting.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Name,

        [switch]$Install,

        [string]$Venv = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Override = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$RemoveOverride = '',

        [switch]$PassThru
    )

    $spec = ConvertTo-HLPipSpec -Spec $Name
    if ($Install -and -not $Venv) {
        throw 'check-pip never installs into global Python. Say which virtual environment to use: check-pip <name> -Install -Venv <folder>'
    }
    if ($Venv -and -not $Install) {
        throw '-Venv only works together with -Install.'
    }
    Write-HLCoverageNotice -Command 'check-pip'
    $now = Get-Date

    $findings = New-Object System.Collections.Generic.List[object]
    $addCheck = {
        param([string]$CheckName, [scriptblock]$Check)
        try {
            foreach ($finding in @(& $Check)) {
                if ($null -ne $finding) { $findings.Add($finding) }
            }
        }
        catch {
            # A check that could not run is NOT CHECKED (a gap): it must never read as Go.
            $findings.Add((New-HLFinding -Severity Gap -Source $CheckName -Title "The $CheckName check could not run" -Detail $_.Exception.Message))
        }
    }

    $package = $null
    $reached = $true
    try { $package = Get-HLPyPiPackage -Name $spec.Name }
    catch {
        $reached = $false
        $findings.Add((New-HLFinding -Severity Gap -Source 'PyPI' -Title 'PyPI could not be reached, so the package was NOT checked' -Detail $_.Exception.Message `
                    -Advice 'Check your internet connection and run check-pip again.'))
    }

    $version = ''
    if ($reached) {
        & $addCheck 'Name check' { Get-HLPipNameFinding -Name $spec.Name -Package $package -Version $(if ($spec.Version) { $spec.Version } elseif ($package) { $package.LatestVersion } else { '' }) -Now $now }
        if ($null -eq $package) {
            $findings.Add((New-HLFinding -Severity Red -Source 'PyPI' -Title "PyPI has no package called '$($spec.Name)'" `
                        -Detail 'A mistyped name, or a name someone told you (or an AI suggested) that does not exist. Attackers register such names later.' `
                        -Advice 'Check the spelling against the project''s own documentation.'))
        }
        else {
            $version = if ($spec.Version) { $spec.Version } else { $package.LatestVersion }
            if (-not $package.Versions.ContainsKey($version)) {
                $findings.Add((New-HLFinding -Severity Red -Source 'PyPI' -Title "$($package.Name) has no version $version on PyPI" `
                            -Detail "Newest version: $($package.LatestVersion)." -Advice "Run check-pip $($spec.Name) to check the newest version."))
                $version = ''
            }
            else {
                & $addCheck 'PyPI' { Get-HLPipAgeFinding -Package $package -Version $version -Now $now }
                & $addCheck 'pip-audit' { Get-HLPipVulnerabilityFinding -Name $spec.Name -Version $version }
            }
        }
    }

    $target = if ($version) { "$($spec.Name)==$version" } else { $spec.Name }
    $shown = $false
    $shownCount = 0

    # -Override / -RemoveOverride, then mark the findings an active override covers.
    if ($Reason -and -not $Override) {
        throw '-Reason only works together with -Override <id>.'
    }
    $resolved = @(Resolve-HLOverrideRequest -Findings $findings.ToArray() -CommandName 'check-pip' -Target $target -Override $Override -Reason $Reason -RemoveOverride $RemoveOverride)
    $findings.Clear()
    foreach ($finding in $resolved) { $findings.Add($finding) }

    if ($Install) {
        $red = @($findings | Where-Object { $_.Severity -eq 'Red' }).Count
        $sourceOnly = @($findings | Where-Object { $_.Id -eq 'pip-no-wheel' }).Count
        if (-not $version -or ($red -gt 0 -and $sourceOnly -gt 0)) {
            $findings.Add((New-HLFinding -Severity Info -Source 'Install' -Title 'Nothing was installed because there are red findings' `
                        -Detail 'Deal with the red findings first.'))
        }
        elseif ($sourceOnly -gt 0) {
            $findings.Add((New-HLFinding -Severity Info -Source 'Install' -Title 'Nothing was installed: this version has no ready-built file' `
                        -Detail 'Installing it would run its setup code, which check-pip does not do.'))
        }
        else {
            # The STOP question comes first (it refuses at once when a Red is not overridden); the
            # NOT CHECKED question and the install's own come after it.
            $gate = Confirm-HLInstallDespiteStop -Findings $findings.ToArray() -What 'Install' -ShowHeading "check-pip $target"
            if ($gate.Asked) { $shown = $true; $shownCount = $findings.Count }
            if ($null -ne $gate.Note) { $findings.Add($gate.Note) }
            if ($gate.Proceed) {
                $stageStart = $findings.Count
                # Show the findings first, so the question is asked with the reasons on screen.
                $gaps = @($findings | Where-Object { $_.Severity -eq 'Gap' })
                if (-not $shown) {
                    Show-HLResult -Heading "check-pip $target" -Findings $findings.ToArray()
                    $shown = $true
                    $shownCount = $findings.Count
                }
                if ($gaps.Count -gt 0 -and -not (Confirm-HLInstallAfterNotChecked -Gaps $gaps)) {
                    $findings.Add((New-HLFinding -Severity Info -Source 'Install' -Title 'Nothing was installed because some checks could not run (you answered No, or nobody could be asked)'))
                }
                else {
                    & $addCheck 'Install' { Install-HLPipPackage -Name $spec.Name -Version $version -Venv $Venv }
                }
                # The yes note says only what was answered; this says what really happened.
                $outcome = Get-HLInstallOutcomeFinding -What 'Install' -Yes ([bool]$gate.Yes) -Stage @($findings.ToArray() | Select-Object -Skip $stageStart)
                if ($null -ne $outcome) { $findings.Add($outcome) }
            }
        }
    }

    $results = $findings.ToArray()
    $report = Write-HLReport -Command 'check-pip' -Target $target -Findings $results
    if ($shown) {
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($later in @($results | Select-Object -Skip $shownCount)) {
            $lines.Add(('[{0}] {1}' -f $later.Severity.ToUpperInvariant(), $later.Title))
            if ($later.Detail) { $lines.Add($later.Detail) }
        }
        $lines.Add("Report saved: $($report.TextPath)")
        Write-Information ($lines -join [Environment]::NewLine) -InformationAction Continue
    }
    else {
        Show-HLResult -Heading "check-pip $target" -Findings $results -Report $report
    }
    if ($report.Verdict -eq 'Incomplete') {
        Write-Information (Get-HLNotCheckedHint) -InformationAction Continue
    }
    elseif (-not $Install -and $version -and $report.Verdict -ne 'Stop') {
        Write-Information "To install it into a virtual environment: check-pip $target -Install -Venv <folder>" -InformationAction Continue
    }

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Package  = $spec.Name
            Version  = $version
            Findings = @(Add-HLSettingFinding -Findings $results -Command 'check-pip')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
