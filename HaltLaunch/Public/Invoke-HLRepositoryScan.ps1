function Invoke-HLRepositoryScan {
    <#
    .SYNOPSIS
        scan-repo: checks a cloned repo BEFORE you run anything from it.
    .DESCRIPTION
        Reads the folder and flags everything that would run code:
          - package.json scripts that run by themselves on npm install (preinstall, postinstall, ...)
          - setup.py and pyproject.toml build hooks (run on pip install)
          - Makefiles
          - .vscode/tasks.json (red if a task starts when the folder is opened)
          - "curl | bash" / "iwr | iex" instructions in README files
          - files that steer an AI coding agent (CLAUDE.md, AGENTS.md, rule files, hooks and MCP
            servers in settings files): hidden characters or comments, steering phrases, commands
            that run without asking
        Then looks the dependencies up with OSV-Scanner, npm audit and pip-audit, and tells
        you how to start a scan of the folder with your antivirus.

        Nothing from the repo is executed. The lookups send package names and versions (not
        your files) to osv.dev, registry.npmjs.org and pypi.org; use -SkipOnline to avoid that.
        Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER Path
        The repo folder.
    .PARAMETER InstallDependencies
        After the checks, offer to install npm dependencies through Safe Chain with
        --ignore-scripts. Asks first. Skipped automatically if anything red was found.
        In sandbox mode (see setup\Set-HaltLaunchSettings.ps1 -SandboxMode) a red finding is
        asked about instead of skipping the install; the default is No.
    .PARAMETER SkipOnline
        Only do the checks that read files; no OSV-Scanner, npm audit or pip-audit.
    .PARAMETER Accept
        The id of an amber finding to accept (printed in its "What to do" line). Needs
        -Reason. Red and NOT CHECKED findings cannot be accepted. The acceptance is tied to
        the exact text that triggered the finding: if that text changes, the finding comes back.
    .PARAMETER Reason
        Why you accept it.
    .PARAMETER Unaccept
        The id of a finding to stop accepting.
    .PARAMETER Override
        The id of a STOP (red) finding to override, at your own risk (printed in its "What to do"
        line). Needs -Reason, a person at the keyboard, and typing "I accept the risk". Known
        malware, NOT CHECKED items and findings with no id cannot be overridden. The override
        ends after the OverrideDays setting, or when the content changes.
    .PARAMETER RemoveOverride
        The id of an override to end.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        scan-repo "$env:USERPROFILE\Downloads\some-repo"
    .EXAMPLE
        scan-repo .\some-repo -Accept agent-hooks-0123456789ab -Reason 'My own hooks, I read them'
    .EXAMPLE
        scan-repo .\some-repo -InstallDependencies
    .EXAMPLE
        scan-repo .\some-repo -Override <id> -Reason 'I read the script and it is mine'
        # Overrides one STOP finding, at your own risk: it is asked as a typed question and lasts the OverrideDays setting.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Path,

        [switch]$InstallDependencies,

        [switch]$SkipOnline,

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Accept = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Unaccept = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Override = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$RemoveOverride = '',

        [switch]$PassThru
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "Folder not found: $Path"
    }
    # With -SkipOnline the online lookups the notice would name were switched off by you, so the notice is not
    # printed and the result does not call it a basic check: the Gap line says what was skipped.
    Write-HLCoverageNotice -Command 'scan-repo' -NoNotice:$SkipOnline
    $root = (Resolve-Path -LiteralPath $Path).ProviderPath.TrimEnd('\', '/')
    $limit = [int](Get-HLSetting -Name RepoFileLimit)
    $unreadable = New-Object System.Collections.Generic.List[string]
    $skippedLink = New-Object System.Collections.Generic.List[string]
    $files = @(Get-HLRepoFile -Path $root -MaximumFiles $limit -Unreadable $unreadable -SkippedLink $skippedLink)

    $checks = [ordered]@{
        'npm scripts'   = { Get-HLPackageJsonFinding -Root $root -Files $files }
        'Python build'  = { Get-HLPythonBuildFinding -Root $root -Files $files }
        'Makefile'      = { Get-HLMakefileFinding -Root $root -Files $files }
        'VS Code tasks' = { Get-HLVSCodeTaskFinding -Root $root -Files $files }
        'README'        = { Get-HLReadmeFinding -Root $root -Files $files }
        'Agent files'   = { Get-HLAgentFileFinding -Root $root -Files $files -SkippedLink $skippedLink.ToArray() }
    }
    if (-not $SkipOnline) {
        $checks['OSV-Scanner'] = { Get-HLOsvFinding -Path $root }
        $checks['npm audit'] = { Get-HLNpmAuditFinding -Root $root -Files $files }
        $checks['pip-audit'] = { Get-HLPipAuditFinding -Root $root -Files $files }
    }
    $checks[(Get-HLAntivirusSource)] = { Get-HLAntivirusScanFinding -Path $root }
    # The optional Malware patterns add-on. It says so itself when it is not set up.
    $checks['Malware patterns'] = { Get-HLYaraFinding -Path $root -Folder }

    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($name in $checks.Keys) {
        try {
            foreach ($finding in @(& $checks[$name])) {
                if ($null -ne $finding) { $findings.Add($finding) }
            }
        }
        catch {
            # One broken check must not hide the others.
            $findings.Add((New-HLFinding -Severity Gap -Source $name -Title "The '$name' check failed to run" -Detail $_.Exception.Message))
        }
    }

    if ($unreadable.Count -gt 0) {
        $shown = @($unreadable | Select-Object -First 5 | ForEach-Object { Get-HLRelativePath -Root $root -FullName $_ })
        $more = if ($unreadable.Count -gt 5) { " and $($unreadable.Count - 5) more" } else { '' }
        $findings.Add((New-HLFinding -Severity Gap -Source 'scan-repo' -Title "$($unreadable.Count) folder(s) could not be listed, so the files in them were NOT checked" `
                    -Detail "$($shown -join ' | ')$more" -Advice 'Check the folder permissions, or look at those folders yourself.'))
    }
    if ($files.Count -ge $limit) {
        $findings.Add((New-HLFinding -Severity Gap -Source 'scan-repo' -Title "Only the first $limit files were checked" `
                    -Detail 'The folder is very large, so some files were not looked at.' -Advice ('Scan the sub-folders you care about separately.' + (Get-HLSettingLimitNote -Name RepoFileLimit))))
    }
    if ($SkipOnline) {
        $findings.Add((New-HLFinding -Severity Gap -Source 'scan-repo' -Title 'Online lookups were skipped (-SkipOnline): OSV-Scanner, npm audit and pip-audit did not run'))
    }

    $static = @('npm scripts', 'Python build', 'Makefile', 'VS Code tasks', 'README')
    # Agent files count only when something is wrong with them: the Info list of agent files found
    # must not take the green line away.
    $agentTrouble = @($findings | Where-Object { $_.Source -eq 'Agent files' -and $_.Severity -in @('Amber', 'Red', 'Overridden', 'Gap') })
    # "Nothing found" only when every file was looked at: not beside unlisted folders or the file cap.
    if (@($findings | Where-Object { $static -contains $_.Source }).Count -eq 0 -and $agentTrouble.Count -eq 0 -and $unreadable.Count -eq 0 -and $files.Count -lt $limit) {
        $findings.Add((New-HLFinding -Severity Green -Source 'scan-repo' -Title 'No install scripts, Python build code, Makefiles, VS Code tasks, pipe-to-shell instructions or problems in AI agent files were found' `
                    -Detail "$($files.Count) file(s) looked at. Other ways to run code (for example a program you start yourself) are not covered."))
    }

    # Accept / unaccept amber findings that have an id (agent files), then mark the accepted ones.
    if ($Reason -and -not $Accept -and -not $Override) {
        throw '-Reason only works together with -Accept <id> or -Override <id>.'
    }
    $resolved = @(Resolve-HLAuditAcceptance -Findings $findings.ToArray() -CommandName 'scan-repo' -Accept $Accept -Reason $(if ($Accept) { $Reason } else { '' }) -Unaccept $Unaccept -AllowSeveral)
    $findings.Clear()
    foreach ($finding in $resolved) { $findings.Add($finding) }

    # -Override / -RemoveOverride, then mark the findings an active override covers.
    $resolved = @(Resolve-HLOverrideRequest -Findings $findings.ToArray() -CommandName 'scan-repo' -Target $root -Override $Override -Reason $(if ($Override) { $Reason } else { '' }) -RemoveOverride $RemoveOverride)
    $findings.Clear()
    foreach ($finding in $resolved) { $findings.Add($finding) }

    $shownCount = 0
    if ($InstallDependencies) {
        # The STOP question comes first (and is only asked when every Red is overridden); the
        # NOT CHECKED question and the install's own question come after it.
        $gate = Confirm-HLInstallDespiteStop -Findings $findings.ToArray() -What 'Install dependencies' -ShowHeading "scan-repo $root" `
            -RefusedTitle 'Dependencies were not installed because there are red findings' `
            -RefusedDetail 'Deal with the red findings first, then run scan-repo -InstallDependencies again.'
        if ($gate.Asked) { $shownCount = $findings.Count }
        if ($null -ne $gate.Note) { $findings.Add($gate.Note) }
        if ($gate.Proceed) {
            $proceed = $true
            $stageStart = $findings.Count
            $gaps = @($findings | Where-Object { $_.Severity -eq 'Gap' })
            # With no package.json nothing would be installed, so there is nothing to ask about.
            if ($gaps.Count -gt 0 -and (Test-Path -LiteralPath (Join-Path $root 'package.json') -PathType Leaf)) {
                # Show the findings first, so the question is asked with the reasons on screen.
                if ($shownCount -eq 0) {
                    Show-HLResult -Heading "scan-repo $root" -Findings $findings.ToArray()
                    $shownCount = $findings.Count
                }
                $proceed = Confirm-HLInstallAfterNotChecked -Gaps $gaps
                if (-not $proceed) {
                    $findings.Add((New-HLFinding -Severity Info -Source 'Install dependencies' -Title 'Nothing was installed because some checks could not run (you answered No, or nobody could be asked)'))
                }
            }
            if ($proceed) {
                try {
                    foreach ($finding in @(Install-HLRepoDependency -Root $root)) {
                        if ($null -ne $finding) { $findings.Add($finding) }
                    }
                }
                catch {
                    $findings.Add((New-HLFinding -Severity Amber -Source 'Install dependencies' -Title 'Installing dependencies failed' -Detail $_.Exception.Message))
                }
            }
            # The yes note says only what was answered; this says what really happened.
            $outcome = Get-HLInstallOutcomeFinding -What 'Install dependencies' -Yes ([bool]$gate.Yes) -Stage @($findings.ToArray() | Select-Object -Skip $stageStart)
            if ($null -ne $outcome) { $findings.Add($outcome) }
        }
    }

    $all = $findings.ToArray()
    $report = Write-HLReport -Command 'scan-repo' -Target $root -Findings $all
    # Findings already shown before the question are not printed again.
    Show-HLResult -Heading "scan-repo $root" -Findings $all -Report $report -Skip $shownCount

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $all -Command 'scan-repo')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
