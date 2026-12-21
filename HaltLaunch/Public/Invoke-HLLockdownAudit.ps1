function Invoke-HLLockdownAudit {
    <#
    .SYNOPSIS
        lockdown-audit: checks that this PC is still locked down. Reports only, unless you
        pass -Fix, and even then it asks before each change and says what you give up.
    .DESCRIPTION
        Checks:
          - npm ignore-scripts setting
          - unpinned npx/uvx packages in Claude Code / MCP configs
          - global npm packages that are not on the known list
          - VS Code Workspace Trust
          - UPnP Device Host and SSDP Discovery services
          - Security log size and audit policy (need admin; reported as "not checked"
            until the weekly task has collected them)
          - Aikido Safe Chain installed, pinned, working and switched on
          - the Claude Code hook that refuses bare package installs: still in settings.json,
            script present, and script unchanged (SHA-256)
          - other package managers / app installers (Zero Install, Scoop, Chocolatey, pipx) in
            your profile, ProgramData or on PATH; winget, npm and pip are expected
          - folders in AppData\...\Programs that have no entry in installed programs
          - Ollama only listening on 127.0.0.1:11434 (by default)
          - settings.json: values changed from the defaults, and values that were ignored
        Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER Fix
        Offer the fixes that do not need admin (currently: npm ignore-scripts). Each one
        asks first. Fixes that need admin are only ever printed as commands for you to run.
    .PARAMETER Accept
        Id of an amber finding you have decided to live with. Needs -Reason. The finding is then
        shown as [ACCEPTED] instead of amber and no longer counts towards the verdict, but every
        report still lists it with your reason. Red findings cannot be accepted. The decision is
        saved in your own data folder (%LOCALAPPDATA%\HaltLaunch\accepted-findings.json).
    .PARAMETER Reason
        Why you accept the finding named by -Accept.
    .PARAMETER Unaccept
        Id of a finding to stop accepting.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .PARAMETER SkipSafeChainVerify
        Skip the two "safe-chain-verify" runs (faster).
    .EXAMPLE
        lockdown-audit
    .EXAMPLE
        lockdown-audit -Fix
    .EXAMPLE
        lockdown-audit -Accept npm-ignore-scripts-off -Reason 'Needed for Electron builds'
    .EXAMPLE
        lockdown-audit -Unaccept npm-ignore-scripts-off
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$Fix,

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Accept,

        [string]$Reason,

        [string]$Unaccept,

        [switch]$PassThru,

        [switch]$SkipSafeChainVerify
    )

    if ($Accept -and [string]::IsNullOrWhiteSpace($Reason)) {
        throw 'To accept a finding, say why: lockdown-audit -Accept <id> -Reason "<why>"'
    }
    if ($Reason -and -not $Accept) {
        throw '-Reason only works together with -Accept <id>.'
    }

    Write-HLCoverageNotice -Command 'lockdown-audit'
    $skipVerify = [bool]$SkipSafeChainVerify
    $checks = [ordered]@{
        'npm ignore-scripts'  = { Get-HLNpmIgnoreScriptsFinding }
        'MCP pins'            = { Get-HLMcpPinFinding }
        'global npm packages' = { Get-HLGlobalNpmFinding }
        'VS Code trust'       = { Get-HLWorkspaceTrustFinding }
        'discovery services'  = { Get-HLDiscoveryServiceFinding }
        'event logs'          = { Get-HLSecurityLogFinding }
        'disk encryption'     = { Get-HLDiskEncryptionFinding }
        'firewall'            = { Get-HLFirewallFinding }
        'malware protection'  = { Get-HLMalwareProtectionFinding }
        'remote access'       = { Get-HLRemoteAccessFinding }
        'Safe Chain'          = { Test-HLSafeChain -SkipVerify:$skipVerify }
        'Claude Code hook'    = { Get-HLClaudeHookFinding }
        'package managers'    = { Get-HLPackageManagerFinding }
        'AppData Programs'    = { Get-HLProgramsFolderFinding }
        'Ollama'            = { Get-HLOllamaListenerFinding }
        # Left unresolved here: it is checked against the accepted list below, with the others.
        'settings'            = { Get-HLSettingFinding -Unresolved }
    }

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

    if ($Fix) {
        $npm = $findings | Where-Object { $_.Title -eq 'npm ignore-scripts is OFF' } | Select-Object -First 1
        $npmAccepted = @(Get-HLAcceptedFinding | Where-Object { $_.Id -eq 'npm-ignore-scripts-off' }).Count -gt 0
        if ($null -ne $npm -and $npmAccepted -and $Unaccept -ne 'npm-ignore-scripts-off') {
            Write-Information 'npm ignore-scripts OFF is an accepted finding, so no fix is offered. To change that: lockdown-audit -Unaccept npm-ignore-scripts-off' -InformationAction Continue
        }
        elseif ($null -ne $npm) {
            $yes = Confirm-HLContinue -Question 'Turn npm ignore-scripts ON for your user? (runs: npm config set ignore-scripts true)' `
                -GivesUp 'Packages that build native code at install (e.g. sharp, esbuild) will need "npm rebuild <name>" afterwards. Undo: npm config set ignore-scripts false.'
            if ($yes) {
                $null = Invoke-HLNative -FilePath 'npm' -ArgumentList @('config', 'set', 'ignore-scripts', 'true') -TimeoutSeconds 60
                $index = $findings.IndexOf($npm)
                $after = @(Get-HLNpmIgnoreScriptsFinding)[0]
                $after.Detail = "Changed by lockdown-audit -Fix just now. $($after.Detail)"
                $findings[$index] = $after
            }
        }
    }

    if ($Unaccept) {
        if (Remove-HLAcceptedFinding -Id $Unaccept) {
            Write-Information "No longer accepted: $Unaccept" -InformationAction Continue
        }
        else {
            Write-Warning "'$Unaccept' was not on the accepted list. Nothing changed."
        }
    }

    if ($Accept) {
        # Only an amber finding that is present right now can be accepted (this also catches typos).
        $acceptable = @($findings | Where-Object { $_.Severity -eq 'Amber' -and (Get-HLFindingId -Finding $_) } |
                ForEach-Object { Get-HLFindingId -Finding $_ })
        if ($acceptable -contains $Accept) {
            # A finding that carries a fingerprint (the weaker-settings one) is accepted only as it is now.
            $target = @($findings | Where-Object { $_.Severity -eq 'Amber' -and (Get-HLFindingId -Finding $_) -eq $Accept })[0]
            Set-HLAcceptedFinding -Id $Accept -Reason $Reason -Version (Get-HLPropertyText $target 'Version') -Fingerprint (Get-HLPropertyText $target 'Fingerprint')
            Write-Information "Accepted: $Accept (saved in $(Get-HLAcceptedFindingPath))" -InformationAction Continue
        }
        elseif (@($findings | Where-Object { $_.Severity -eq 'Gap' -and (Get-HLFindingId -Finding $_) -eq $Accept }).Count -gt 0) {
            Write-Warning "'$Accept' was not accepted: it is a NOT CHECKED item (a check that could not run), and a NOT CHECKED item cannot be accepted. Run lockdown-audit again; if it keeps failing, find out why."
        }
        else {
            $list = if ($acceptable.Count) { $acceptable -join ', ' } else { 'none' }
            Write-Warning "'$Accept' was not accepted: it is not an amber finding in this run. Red findings and findings without an id cannot be accepted. Amber findings that can be accepted right now: $list"
        }
    }

    $all = @(Resolve-HLAcceptedFinding -Findings $findings.ToArray() -Accepted @(Get-HLAcceptedFinding))
    foreach ($finding in $all) {
        $id = Get-HLFindingId -Finding $finding
        if ($finding.Severity -eq 'Amber' -and $id) {
            $finding.Advice = ("$($finding.Advice) Or, to accept it as it is: lockdown-audit -Accept $id -Reason ""<why>""").Trim()
        }
        elseif ($finding.Severity -eq 'Accepted') {
            $finding.Advice = "To stop accepting it: lockdown-audit -Unaccept $id"
        }
    }
    $report = Write-HLReport -Command 'lockdown-audit' -Target (Get-HLComputerName) -Findings $all
    Show-HLResult -Heading 'lockdown-audit' -Findings $all -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $all -Command 'lockdown-audit')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
