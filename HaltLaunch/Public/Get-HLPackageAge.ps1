function Get-HLPackageAge {
    <#
    .SYNOPSIS
        Says when an npm or PyPI package version was published and warns if it is newer
        than the cooldown (the PackageCooldownHours setting, 48 hours by default).
    .DESCRIPTION
        A second opinion that does not depend on Aikido's feed: brand-new versions are
        where most supply-chain malware is caught, so waiting two days is cheap insurance.
        Read-only: asks registry.npmjs.org or pypi.org for the publish time, nothing else.
    .EXAMPLE
        Get-HLPackageAge -Ecosystem npm -Name express -Version 5.1.0
    .EXAMPLE
        Get-HLPackageAge -Ecosystem pypi -Name requests -Version 2.32.3
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('npm', 'pypi')]
        [string]$Ecosystem,

        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.+!_-]*$')]
        [string]$Version,

        [ValidateRange(0, 8760)]
        [int]$ThresholdHours = (Get-HLSetting -Name PackageCooldownHours),

        [datetime]$Now = (Get-Date)
    )

    $published = $null
    $note = ''

    if ($Ecosystem -eq 'npm') {
        if ($Name -cnotmatch '^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$') {
            throw "Not a valid npm package name: $Name"
        }
        $uri = 'https://registry.npmjs.org/' + $Name.Replace('/', '%2F')
        $doc = Invoke-HLRestMethod -Uri $uri -NotFoundAsNull
        if ($null -eq $doc) {
            $note = 'Package not found on the npm registry.'
        }
        else {
            $time = $doc | Select-Object -ExpandProperty time -ErrorAction SilentlyContinue
            $stamp = $null
            if ($null -ne $time) {
                $stamp = $time | Select-Object -ExpandProperty $Version -ErrorAction SilentlyContinue
            }
            if ($null -eq $stamp) {
                $note = "Version $Version not found on the npm registry."
            }
            else {
                $published = ConvertTo-HLUtcDateTime -Value $stamp
            }
        }
    }
    else {
        if ($Name -notmatch '^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$') {
            throw "Not a valid PyPI package name: $Name"
        }
        $uri = 'https://pypi.org/pypi/{0}/{1}/json' -f $Name, $Version
        $doc = Invoke-HLRestMethod -Uri $uri -NotFoundAsNull
        if ($null -eq $doc) {
            $note = "Package or version not found on PyPI."
        }
        else {
            $files = @($doc | Select-Object -ExpandProperty urls -ErrorAction SilentlyContinue)
            $stamps = @(
                foreach ($file in $files) {
                    $value = $file | Select-Object -ExpandProperty upload_time_iso_8601 -ErrorAction SilentlyContinue
                    if ($null -ne $value) { ConvertTo-HLUtcDateTime -Value $value }
                }
            )
            if ($stamps.Count -eq 0) {
                $note = "PyPI lists no files for $Name $Version."
            }
            else {
                $published = ($stamps | Sort-Object | Select-Object -First 1)
            }
        }
    }

    $ageHours = $null
    $tooNew = $null
    if ($null -ne $published) {
        $ageHours = [math]::Round(($Now.ToUniversalTime() - $published).TotalHours, 1)
        $tooNew = ($ageHours -lt $ThresholdHours)
        if ($tooNew) {
            $note = "Published only $ageHours hours ago (cooldown is $ThresholdHours hours). Wait, or pick an older version."
        }
    }

    [pscustomobject]@{
        Ecosystem      = $Ecosystem
        Name           = $Name
        Version        = $Version
        PublishedUtc   = $published
        AgeHours       = $ageHours
        ThresholdHours = $ThresholdHours
        IsTooNew       = $tooNew
        Note           = $note
    }
}

function ConvertTo-HLUtcDateTime {
    <#
    .SYNOPSIS
        Accepts an ISO-8601 string or a DateTime and returns a UTC DateTime.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Value
    )

    if ($Value -is [datetime]) {
        return $Value.ToUniversalTime()
    }
    $parsed = [datetimeoffset]::Parse([string]$Value, [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal)
    return $parsed.UtcDateTime
}
