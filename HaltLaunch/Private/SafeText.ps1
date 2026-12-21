function ConvertTo-HLSafeText {
    <#
    .SYNOPSIS
        Makes text written by a stranger safe to show: control, invisible and
        direction-changing characters become visible <U+XXXX> markers.
    .DESCRIPTION
        Line breaks stay (CR LF and LF become one line feed) unless -SingleLine
        is used, which shows them as <CR> and <LF>. A lone CR is always shown
        as <CR> so it cannot overwrite the line. A tab becomes one space.
        Text longer than MaxLength is cut and ends with an ellipsis; the cut
        never splits a surrogate pair or a marker.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text,

        [ValidateRange(1, 1000000)]
        [int]$MaxLength = 2000,

        [switch]$SingleLine
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }

    $units = New-Object 'System.Collections.Generic.List[string]'
    $length = $Text.Length
    $total = 0
    $i = 0
    while ($i -lt $length) {
        $c = $Text[$i]
        $step = 1
        $unit = $null
        $code = [int]$c

        if ([char]::IsHighSurrogate($c) -and ($i + 1) -lt $length -and [char]::IsLowSurrogate($Text[$i + 1])) {
            $step = 2
            $code = [char]::ConvertToUtf32($c, $Text[$i + 1])
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Text, $i)
        }
        elseif ([char]::IsSurrogate($c)) {
            $unit = '<U+{0:X4}>' -f $code
            $cat = $null
        }
        else {
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Text, $i)
        }

        if ($null -eq $unit) {
            if ($code -eq 13) {
                if (-not $SingleLine -and ($i + 1) -lt $length -and $Text[$i + 1] -eq [char]10) {
                    $unit = "`n"
                    $step = 2
                }
                else { $unit = '<CR>' }
            }
            elseif ($code -eq 10) {
                if ($SingleLine) { $unit = '<LF>' } else { $unit = "`n" }
            }
            elseif ($code -eq 9) { $unit = ' ' }
            elseif ($cat -in @(
                    [System.Globalization.UnicodeCategory]::Control,
                    [System.Globalization.UnicodeCategory]::Format,
                    [System.Globalization.UnicodeCategory]::LineSeparator,
                    [System.Globalization.UnicodeCategory]::ParagraphSeparator,
                    [System.Globalization.UnicodeCategory]::PrivateUse) -or
                ($code -ge 0xFE00 -and $code -le 0xFE0F) -or
                $code -in @(0x3164, 0x115F, 0x1160, 0xFFA0, 0x034F) -or
                ($code -ge 0xE0100 -and $code -le 0xE01EF)) {
                $unit = '<U+{0:X4}>' -f $code
            }
            else { $unit = $Text.Substring($i, $step) }
        }

        $units.Add($unit)
        $total += $unit.Length
        $i += $step
        # Past the limit the text is cut anyway, so the rest is never read: a very long
        # line costs no more than a short one.
        if ($total -gt $MaxLength) { break }
    }

    $sb = New-Object System.Text.StringBuilder
    if ($total -le $MaxLength) {
        foreach ($u in $units) { [void]$sb.Append($u) }
        return $sb.ToString()
    }

    # Cut on whole units only, so no pair or marker is ever split.
    $budget = $MaxLength - 1
    $used = 0
    foreach ($u in $units) {
        if (($used + $u.Length) -gt $budget) { break }
        [void]$sb.Append($u)
        $used += $u.Length
    }
    [void]$sb.Append([char]0x2026)
    $sb.ToString()
}

function Get-HLCleanFinding {
    <#
    .SYNOPSIS
        Returns a shallow copy of a finding with its text cleaned for showing or saving.
        The input is never changed and every extra property is kept.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Finding
    )

    $copy = $Finding.PSObject.Copy()
    foreach ($property in $copy.PSObject.Properties) {
        switch ($property.Name) {
            'Title' { $property.Value = ConvertTo-HLSafeText -Text ([string]$property.Value) -SingleLine }
            'Detail' { $property.Value = ConvertTo-HLSafeText -Text ([string]$property.Value) -MaxLength 4000 }
            { $_ -in @('Advice', 'Source', 'AcceptedReason', 'AcceptedOn', 'OverrideReason', 'OverrideMade', 'OverrideExpires') } {
                $property.Value = ConvertTo-HLSafeText -Text ([string]$property.Value)
            }
        }
    }
    # "About this item": the facts are cleaned again and only the three known labels are kept; none for a Green finding.
    foreach ($name in @('About', 'about')) {
        $about = $copy.PSObject.Properties[$name]
        if ($null -eq $about) { continue }
        $facts = @(Get-HLAboutLine -Finding $copy)
        if ($facts.Count -gt 0) { $about.Value = $facts } else { $null = $copy.PSObject.Properties.Remove($name) }
        break
    }
    $copy
}

function Get-HLSeverityOrder {
    <#
    .SYNOPSIS
        The order findings are printed in, worst first.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    @('Red', 'Overridden', 'Gap', 'Amber', 'Accepted', 'Info', 'Green')
}

function Get-HLSeverityLabel {
    <#
    .SYNOPSIS
        The words shown for a severity: NOT CHECKED for Gap, STOP - OVERRIDDEN BY YOU for
        Overridden, the upper-case name for the rest.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Severity
    )

    if ($Severity -eq 'Gap') { return 'NOT CHECKED' }
    if ($Severity -eq 'Overridden') { return 'STOP - OVERRIDDEN BY YOU' }
    $Severity.ToUpperInvariant()
}

function Get-HLNotCheckedHint {
    # The one sentence every command prints, in place of its "next step" hint, when a result is Incomplete.
    'Some checks could not run (marked NOT CHECKED above). Run this again before you rely on the result.'
}

function Get-HLUrlOrigin {
    <#
    .SYNOPSIS
        An address cut down to scheme://host[:port]. A user name or password before the host, the path,
        the query and the fragment are dropped: any of them can hold a key. Used wherever an address is
        SHOWN. Finding ids and fingerprints are still worked out from the full value read from the file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string]$Url
    )

    if ([string]::IsNullOrWhiteSpace($Url)) { return '' }
    if ($Url.Trim() -match '^(?<scheme>https?)://(?:[^/?#@]*@)?(?<host>\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._~-]+)(?<port>:\d{1,5})?(?:[/?#].*)?$') {
        return ('{0}://{1}{2}' -f $Matches['scheme'].ToLowerInvariant(), $Matches['host'].ToLowerInvariant(), $Matches['port'])
    }
    '(an address that is not a plain http or https address)'
}