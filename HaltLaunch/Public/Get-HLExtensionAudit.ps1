function Get-HLExtensionAudit {
    <#
    .SYNOPSIS
        audit-extensions: lists your VS Code and Brave extensions with who published them
        and what they are allowed to do, and flags the risky ones.
    .DESCRIPTION
        VS Code: flags publishers that are not on HaltLaunch's list of known publishers
        and extensions installed from a .vsix file, and notes which ones start by
        themselves. (VS Code extensions have no permission system: each one can do
        anything you can.)

        Brave: flags extensions that can read all websites, that hold powerful permissions
        (debugger, talking to programs on the PC, cookies, proxy ...), or that did not
        come from the Chrome Web Store.

        Reads files only, sends nothing anywhere, changes nothing. An amber finding you
        have decided to live with can be accepted with -Accept; it is still listed in
        every report. Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER Accept
        The id of an amber finding to accept (printed in its "What to do" line). Needs -Reason.
    .PARAMETER Reason
        Why you accept it.
    .PARAMETER Unaccept
        The id of a finding to stop accepting.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        audit-extensions
    .EXAMPLE
        audit-extensions -Accept brave-extension-abcdefghijklmnopabcdefghijklmnop -Reason 'My password manager'
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Accept = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Unaccept = '',

        [switch]$PassThru
    )

    Write-HLCoverageNotice -Command 'audit-extensions'
    # A file or folder that could not be read is NOT CHECKED (a gap), never "no extensions".
    $checks = [ordered]@{
        'VS Code' = {
            $problems = New-Object System.Collections.Generic.List[string]
            $extensions = @(Get-HLVSCodeExtension -Problem $problems)
            Get-HLVSCodeExtensionFinding -Extensions $extensions -Problem $problems
            Get-HLExtensionProblemFinding -Source 'VS Code' -Problem $problems
        }
        'Brave'   = {
            $problems = New-Object System.Collections.Generic.List[string]
            $extensions = @(Get-HLBraveExtension -Problem $problems)
            Get-HLBraveExtensionFinding -Extensions $extensions -Problem $problems
            Get-HLExtensionProblemFinding -Source 'Brave' -Problem $problems
        }
    }
    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($name in $checks.Keys) {
        try {
            foreach ($finding in @(& $checks[$name])) {
                if ($null -ne $finding) { $findings.Add($finding) }
            }
        }
        catch {
            # A check that could not run is NOT CHECKED (a gap): it must never read as Go.
            $findings.Add((New-HLFinding -Severity Gap -Source $name -Title "The $name extension check could not run" -Detail $_.Exception.Message))
        }
    }

    $results = @(Resolve-HLAuditAcceptance -Findings $findings.ToArray() -CommandName 'audit-extensions' -Accept $Accept -Reason $Reason -Unaccept $Unaccept)
    $report = Write-HLReport -Command 'audit-extensions' -Target (Get-HLComputerName) -Findings $results
    Show-HLResult -Heading 'audit-extensions' -Findings $results -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $results -Command 'audit-extensions')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
