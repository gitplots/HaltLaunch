function Get-HLMcpAudit {
    <#
    .SYNOPSIS
        audit-mcp: lists Claude Code's MCP servers, plugins and skills with where each
        comes from and whether it is pinned, and flags unpinned or unknown ones.
    .DESCRIPTION
        MCP servers (from ~\.claude.json, ~\.claude\settings.json, Claude Desktop's config,
        VS Code's mcp.json, .mcp.json in the current folder, and .mcp.json files inside
        plugins): the package or address each one uses, whether a downloaded package is
        pinned to an exact version, whether the publisher or host is on HaltLaunch's list
        of known sources, and (unless -SkipOnline) whether a pinned version is under 48
        hours old.

        Plugins and skills (under ~\.claude): the marketplace or source, the version, and
        whether they contain things that run (hooks, MCP servers, scripts).

        Reads config files only and changes nothing. Tokens in those files (environment
        variables, headers, arguments) are never read into the report. With online lookups
        on, pinned package names and versions go to registry.npmjs.org or pypi.org.
        Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER SkipOnline
        Do not look up publish dates; nothing leaves the PC.
    .PARAMETER Accept
        The id of an amber finding to accept (printed in its "What to do" line). Needs
        -Reason. Unpinned servers cannot be accepted: pin them instead.
    .PARAMETER Reason
        Why you accept it.
    .PARAMETER Unaccept
        The id of a finding to stop accepting.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        audit-mcp
    .EXAMPLE
        audit-mcp -Accept claude-plugin-superpowers -Reason 'Installed on purpose, read the hooks'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$SkipOnline,

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Accept = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Unaccept = '',

        [switch]$PassThru
    )

    if ($Accept -like 'mcp-unpinned-*') {
        throw 'An unpinned MCP server cannot be accepted. Pin it to an exact version in its config file instead.'
    }

    Write-HLCoverageNotice -Command 'audit-mcp'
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

    $plugins = @()
    $skills = @()
    $problems = New-Object System.Collections.Generic.List[string]
    try { $plugins = @(Get-HLClaudePlugin -Problem $problems) }
    catch { $findings.Add((New-HLFinding -Severity Gap -Source 'Plugins and skills' -Title 'The plugin folders could not be read' -Detail $_.Exception.Message)) }
    try { $skills = @(Get-HLClaudeSkill -Problem $problems) }
    catch { $findings.Add((New-HLFinding -Severity Gap -Source 'Plugins and skills' -Title 'The skills folder could not be read' -Detail $_.Exception.Message)) }
    if ($problems.Count -gt 0) {
        $shown = @($problems | Select-Object -First 5)
        $more = if ($problems.Count -gt 5) { " and $($problems.Count - 5) more" } else { '' }
        $findings.Add((New-HLFinding -Severity Gap -Source 'Plugins and skills' -Title "$($problems.Count) plugin or skill file(s) or folder(s) could not be read, so they were NOT fully checked" `
                    -Detail "$($shown -join ' | ')$more" -Advice 'Check the permissions of the .claude folder, or look at those plugins yourself.'))
    }

    & $addCheck 'MCP servers' {
        $servers = @(Get-HLMcpServer -Path @(Get-HLMcpConfigFile))
        foreach ($plugin in $plugins) {
            $file = Join-Path -Path $plugin.Path -ChildPath '.mcp.json'
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
            foreach ($server in @(Get-HLMcpServer -Path @($file))) {
                $server | Add-Member -NotePropertyName PluginName -NotePropertyValue $plugin.Name -Force
                $servers += $server
            }
        }
        Get-HLMcpServerFinding -Servers $servers -SkipOnline:$SkipOnline
    }
    & $addCheck 'Plugins and skills' { Get-HLClaudePluginFinding -Plugins $plugins -Skills $skills }

    if ($SkipOnline) {
        $findings.Add((New-HLFinding -Severity Gap -Source 'audit-mcp' -Title 'Online lookups were skipped (-SkipOnline): publish dates of pinned packages were not checked'))
    }

    $results = @(Resolve-HLAuditAcceptance -Findings $findings.ToArray() -CommandName 'audit-mcp' -Accept $Accept -Reason $Reason -Unaccept $Unaccept)
    foreach ($finding in $results) {
        # Pinning is the fix for an unpinned server; do not suggest accepting it.
        if ((Get-HLFindingId -Finding $finding) -like 'mcp-unpinned-*') {
            $finding.Advice = ($finding.Advice -replace ' Or, to accept it as it is:.*$', '')
        }
    }
    $report = Write-HLReport -Command 'audit-mcp' -Target (Get-HLComputerName) -Findings $results
    Show-HLResult -Heading 'audit-mcp' -Findings $results -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $results -Command 'audit-mcp')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
