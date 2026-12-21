function New-HLFinding {
    <#
    .SYNOPSIS
        Creates one finding. Green = fine, Amber = caution, Red = stop and look,
        Gap = a check could not run (makes the verdict Incomplete),
        Info = just for your information (does not affect the verdict).
        Text is cleaned so control and invisible characters show as plain markers.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory object only; changes nothing.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Green', 'Amber', 'Red', 'Info', 'Gap')]
        [string]$Severity,

        [Parameter(Mandatory = $true)]
        [string]$Title,

        [string]$Detail = '',

        [string]$Advice = '',

        [string]$Source = '',

        # Stable name for this kind of finding, used to accept it (see Accepted.ps1).
        [string]$Id = ''
    )

    [pscustomobject]@{
        Id       = $Id
        Severity = $Severity
        Title    = ConvertTo-HLSafeText -Text $Title -SingleLine
        Detail   = ConvertTo-HLSafeText -Text $Detail -MaxLength 4000
        Advice   = ConvertTo-HLSafeText -Text $Advice
        Source   = ConvertTo-HLSafeText -Text $Source
    }
}

function Get-HLVerdict {
    <#
    .SYNOPSIS
        Turns a list of findings into Go / Caution / Incomplete / Stop (in that order of
        strength: a Red that is not overridden first, then Gap, then Amber or Overridden).
        An overridden STOP finding is still listed and still counts: it can give Caution at
        best, never Go.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings
    )

    $all = @($Findings | Where-Object { $null -ne $_ })
    $red = @($all | Where-Object { $_.Severity -eq 'Red' }).Count
    $gap = @($all | Where-Object { $_.Severity -eq 'Gap' }).Count
    $amber = @($all | Where-Object { $_.Severity -eq 'Amber' }).Count
    $green = @($all | Where-Object { $_.Severity -eq 'Green' }).Count
    $accepted = @($all | Where-Object { $_.Severity -eq 'Accepted' }).Count
    $overridden = @($all | Where-Object { $_.Severity -eq 'Overridden' }).Count
    $overriddenText = "$overridden STOP finding(s) are overridden by you, at your own risk."

    if ($red -gt 0) {
        $verdict = 'Stop'
        $summary = "STOP: $red red finding(s). Do not run this until you have looked at them."
    }
    elseif ($gap -gt 0) {
        $verdict = 'Incomplete'
        $summary = "INCOMPLETE: $gap check(s) could not run, so this is not a clean result."
        if ($amber -gt 0) { $summary += " Also $amber thing(s) to check." }
    }
    elseif ($amber -gt 0 -or $overridden -gt 0) {
        $verdict = 'Caution'
        $summary = if ($amber -gt 0) { "CAUTION: $amber thing(s) to check before you continue." } else { "CAUTION: $overriddenText" }
    }
    else {
        $verdict = 'Go'
        $summary = 'GO: nothing worrying was found by the checks that ran.'
    }

    # In the Caution branch with no amber finding the sentence is already the summary.
    if ($overridden -gt 0 -and -not ($verdict -eq 'Caution' -and $amber -eq 0)) { $summary += " $overriddenText" }
    if ($accepted -gt 0) {
        $summary += " ($accepted accepted finding(s) are listed but not counted.)"
    }

    # A basic check (a notice finding is in the list) says so in the word people read. The stored
    # Verdict stays Go / Caution / Incomplete / Stop.
    $basic = @($all | Where-Object { (Get-HLPropertyText $_ 'Source') -eq 'Coverage' -and (Get-HLPropertyText $_ 'Id') -eq 'basic-check' }).Count -gt 0
    $label = ($summary -split ':', 2)[0]
    if ($basic) {
        $label = "$label (basic check)"
        $summary = "${label}:" + ($summary -split ':', 2)[1]
    }

    [pscustomobject]@{
        Verdict  = $verdict
        Basic    = $basic
        Label    = $label
        Red      = $red
        Amber    = $amber
        Gap      = $gap
        Accepted = $accepted
        Overridden = $overridden
        Green    = $green
        Info     = @($all | Where-Object { $_.Severity -eq 'Info' }).Count
        Summary  = $summary
    }
}
