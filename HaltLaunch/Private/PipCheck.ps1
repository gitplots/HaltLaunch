# check-pip: look a PyPI package up before installing it, and install only into a virtual
# environment. The lookups send the package name and version to pypi.org (and pip-audit's
# vulnerability service); nothing else leaves the PC.

function ConvertTo-HLPipSpec {
    <#
    .SYNOPSIS
        Splits "name" or "name==1.2.3" into Name and Version. Anything else (URLs, paths,
        version ranges, options) is refused: check-pip only handles plain PyPI names.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Spec
    )

    $text = $Spec.Trim()
    if ($text -notmatch '^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:==([A-Za-z0-9][A-Za-z0-9.+!_-]*))?$') {
        throw "Not a PyPI package name: '$Spec'. Use a plain name such as requests, or an exact version such as requests==2.32.3. Web addresses, files and version ranges are not supported."
    }
    [pscustomobject]@{
        Name       = $Matches[1]
        Normalized = ($Matches[1].ToLowerInvariant() -replace '[-_.]+', '-')
        Version    = if ($Matches[2]) { $Matches[2] } else { '' }
    }
}

function Get-HLEditDistance {
    <#
    .SYNOPSIS
        Number of single-character edits (insert, delete, replace, swap of neighbours)
        between two strings.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$First,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Second
    )

    $n = $First.Length
    $m = $Second.Length
    if ($n -eq 0) { return $m }
    if ($m -eq 0) { return $n }
    $d = New-Object 'int[,]' ($n + 1), ($m + 1)
    for ($i = 0; $i -le $n; $i++) { $d[$i, 0] = $i }
    for ($j = 0; $j -le $m; $j++) { $d[0, $j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        for ($j = 1; $j -le $m; $j++) {
            $cost = if ($First[$i - 1] -ceq $Second[$j - 1]) { 0 } else { 1 }
            $delete = $d[($i - 1), $j] + 1
            $insert = $d[$i, ($j - 1)] + 1
            $replace = $d[($i - 1), ($j - 1)] + $cost
            $best = $delete
            if ($insert -lt $best) { $best = $insert }
            if ($replace -lt $best) { $best = $replace }
            if ($i -gt 1 -and $j -gt 1 -and $First[$i - 1] -ceq $Second[$j - 2] -and $First[$i - 2] -ceq $Second[$j - 1]) {
                $swap = $d[($i - 2), ($j - 2)] + 1
                if ($swap -lt $best) { $best = $swap }
            }
            $d[$i, $j] = $best
        }
    }
    return $d[$n, $m]
}

function Get-HLPopularPyPiName {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data\top-pypi-packages.json'
    @(Get-Content -LiteralPath $path -Raw | ConvertFrom-HLJson | ForEach-Object { $_ })
}

function Get-HLTyposquatMatch {
    <#
    .SYNOPSIS
        Compares a package name with a list of popular names.
    .OUTPUTS
        Object with IsPopular (the name is on the list) and LooksLike (popular names it
        could be mistaken for: one or two typos away, the same letters with different
        separators, or a popular name with "python-", "-py", a digit ... added).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [string[]]$Popular = (Get-HLPopularPyPiName)
    )

    $normal = $Name.ToLowerInvariant() -replace '[-_.]+', '-'
    if ($Popular -contains $normal) {
        return [pscustomobject]@{ IsPopular = $true; LooksLike = @() }
    }

    $squashed = $normal -replace '-', ''
    $stripped = $normal -replace '^(python3?|py)-', '' -replace '-(python|py|lib)$', '' -replace '\d+$', ''
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($known in $Popular) {
        if ([math]::Abs($known.Length - $normal.Length) -gt 2) {
            if ($stripped -ne $known) { continue }
        }
        $limit = if ($known.Length -ge 10) { 2 } elseif ($known.Length -ge 4) { 1 } else { 0 }
        if (($known -replace '-', '') -eq $squashed -or $stripped -eq $known -or
            ($limit -gt 0 -and (Get-HLEditDistance -First $normal -Second $known) -le $limit)) {
            $hits.Add($known)
        }
    }
    [pscustomobject]@{ IsPopular = $false; LooksLike = @($hits | Select-Object -First 5) }
}

function Get-HLPyPiPackage {
    <#
    .SYNOPSIS
        Reads a package's public record from pypi.org. Returns $null when PyPI has no
        package of that name.
    .OUTPUTS
        Object with Name, LatestVersion, Summary, FirstUploadUtc, ReleaseCount and
        Versions (hashtable: version -> object with UploadedUtc, Yanked, YankedReason,
        HasWheel).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$')]
        [string]$Name
    )

    $doc = Invoke-HLRestMethod -Uri "https://pypi.org/pypi/$Name/json" -NotFoundAsNull
    if ($null -eq $doc) { return $null }

    $info = Get-HLJsonValue $doc 'info'
    $releases = Get-HLJsonValue $doc 'releases'
    $versions = @{}
    $first = $null
    if ($null -ne $releases) {
        foreach ($property in $releases.PSObject.Properties) {
            $files = @($property.Value | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($files.Count -eq 0) { continue }
            $stamps = @($files | ForEach-Object { Get-HLJsonValue $_ 'upload_time_iso_8601' } | Where-Object { $_ } |
                    ForEach-Object { ConvertTo-HLUtcDateTime -Value $_ } | Sort-Object)
            $uploaded = if ($stamps.Count -gt 0) { $stamps[0] } else { $null }
            if ($null -ne $uploaded -and ($null -eq $first -or $uploaded -lt $first)) { $first = $uploaded }
            $yanked = @($files | Where-Object { Get-HLJsonValue $_ 'yanked' })
            $versions[$property.Name] = [pscustomobject]@{
                UploadedUtc  = $uploaded
                Yanked       = ($yanked.Count -eq $files.Count)
                YankedReason = if ($yanked.Count -gt 0) { [string](Get-HLJsonValue $yanked[0] 'yanked_reason') } else { '' }
                HasWheel     = (@($files | Where-Object { (Get-HLJsonValue $_ 'packagetype') -eq 'bdist_wheel' }).Count -gt 0)
            }
        }
    }

    [pscustomobject]@{
        Name           = [string](Get-HLJsonValue $info 'name')
        LatestVersion  = [string](Get-HLJsonValue $info 'version')
        Summary        = [string](Get-HLJsonValue $info 'summary')
        FirstUploadUtc = $first
        ReleaseCount   = $versions.Count
        Versions       = $versions
    }
}

function Get-HLPipNameFinding {
    <#
    .SYNOPSIS
        Typosquat check: does the name look like a better-known package?
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [AllowNull()]
        [object]$Package,

        # The version being checked: the override fingerprint is name==version.
        [string]$Version = '',

        [datetime]$Now = (Get-Date)
    )

    $source = 'Name check'
    $match = Get-HLTyposquatMatch -Name $Name
    if ($match.IsPopular) {
        New-HLFinding -Severity Green -Source $source -Title "'$Name' is a well-known package name (on HaltLaunch's list of popular PyPI packages)"
        return
    }
    if ($match.LooksLike.Count -eq 0) {
        New-HLFinding -Severity Info -Source $source -Title "'$Name' does not resemble any of the popular package names on HaltLaunch's list" `
            -Detail 'The list has about 300 names, so this only rules out look-alikes of the most common packages.'
        return
    }

    $like = $match.LooksLike -join ', '
    $young = ($null -ne $Package -and $null -ne $Package.FirstUploadUtc -and ($Now.ToUniversalTime() - $Package.FirstUploadUtc).TotalDays -lt 90)
    if ($young -or $null -eq $Package) {
        $why = if ($null -eq $Package) { 'and PyPI has no package of this exact name' } else { "and it first appeared on PyPI only on $($Package.FirstUploadUtc.ToString('yyyy-MM-dd'))" }
        New-HLFinding -Severity Red -Source $source -Id 'pip-typosquat' -Title "'$Name' looks like a misspelling of: $like" `
            -Detail "The name is very close to a popular package, $why. This is the usual pattern of a typosquat: a fake package waiting for a typing mistake." `
            -Advice "If you meant $($match.LooksLike[0]), run check-pip $($match.LooksLike[0]) instead." |
            Add-HLFindingFingerprint -Parts @("$Name==$Version")
    }
    else {
        New-HLFinding -Severity Amber -Source $source -Title "'$Name' is close to a better-known name: $like" `
            -Detail 'It has been on PyPI for a while, so it may simply be a different package with a similar name.' `
            -Advice "Make sure this is the one you want and not $($match.LooksLike[0])."
    }
}

function Get-HLPipAgeFinding {
    <#
    .SYNOPSIS
        How old the package and the chosen version are (the PackageCooldownHours setting, 48 hours by default), and whether the
        version was withdrawn.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Package,

        [Parameter(Mandatory = $true)]
        [string]$Version,

        [datetime]$Now = (Get-Date)
    )

    $source = 'PyPI'
    $name = $Package.Name
    if ($null -ne $Package.FirstUploadUtc) {
        $days = [int][math]::Floor(($Now.ToUniversalTime() - $Package.FirstUploadUtc).TotalDays)
        $since = $Package.FirstUploadUtc.ToString('yyyy-MM-dd')
        if ($days -lt 30) {
            New-HLFinding -Severity Amber -Source $source -Title "'$name' is a new package: first uploaded $since ($days day(s) ago)" `
                -Detail "It has $($Package.ReleaseCount) release(s). New packages have no track record, and fake ones are usually removed within weeks." `
                -Advice 'Wait, or look at its project page and source before installing.'
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "'$name' has been on PyPI for $(Format-HLAge $days) ($($Package.ReleaseCount) releases since $since)" -Detail $Package.Summary
        }
    }

    $release = $Package.Versions[$Version]
    if ($release.Yanked) {
        New-HLFinding -Severity Amber -Source $source -Title "$name $Version was withdrawn (yanked) by its publisher" `
            -Detail "Reason given: $(if ($release.YankedReason) { $release.YankedReason } else { '(none)' })" -Advice 'Pick another version.'
    }
    if ($null -eq $release.UploadedUtc) {
        New-HLFinding -Severity Info -Source $source -Title "PyPI does not say when $name $Version was uploaded"
    }
    else {
        $hours = [math]::Round(($Now.ToUniversalTime() - $release.UploadedUtc).TotalHours, 1)
        $cooldown = [int](Get-HLSetting -Name PackageCooldownHours)
        if ($cooldown -eq 0) {
            New-HLFinding -Severity Info -Source $source -Title "$name $Version is $(Format-HLAge ([int][math]::Floor($hours / 24))) old; the too-new check is turned off (PackageCooldownHours=0)"
        }
        elseif ($hours -lt $cooldown) {
            New-HLFinding -Severity Amber -Source $source -Id 'pip-version-new' -Title "$name $Version was published only $hours hours ago" `
                -Detail 'New versions are where most supply-chain malware is caught, usually within two days.' `
                -Advice "Wait until it is $cooldown hours old, or choose the previous version.$(Get-HLSettingLimitNote -Name PackageCooldownHours)"
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "$name $Version is $(Format-HLAge ([int][math]::Floor($hours / 24))) old (past the $cooldown-hour cooldown)"
        }
    }
    if (-not $release.HasWheel) {
        New-HLFinding -Severity Amber -Source $source -Id 'pip-no-wheel' -Title "$name $Version has no ready-built file (wheel), only source" `
            -Detail 'Installing from source runs the package''s own setup code on this PC during the install.' `
            -Advice 'check-pip -Install refuses source-only packages. If you need it, read its setup code first or install it inside run-isolated.'
    }
}

function Get-HLPipVulnerabilityFinding {
    <#
    .SYNOPSIS
        Asks pip-audit about one exact version. The package is not downloaded or resolved.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [string]$Version
    )

    $source = 'pip-audit'
    if (-not (Get-HLPipAuditPath)) {
        New-HLFinding -Severity Amber -Source $source -Title 'Known security problems in this Python package were NOT looked up (pip-audit is not installed)' `
            -Advice (Get-HLAddonAdvice -Id 'python-tools') | Set-HLAddonNeed -Addon 'python-tools'
        return
    }
    $file = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("haltlaunch-req-{0}.txt" -f [guid]::NewGuid().ToString('N'))
    try {
        Set-Content -LiteralPath $file -Value "$Name==$Version" -Encoding ASCII
        $result = Invoke-HLPipAudit -RequirementsFile $file
    }
    finally {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    }

    $entry = $null
    try {
        $doc = ConvertFrom-HLJsonText -Text $result.StdOut
        $entry = @($doc['dependencies'] | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
    }
    catch { $entry = $null }

    if ($null -eq $entry -or -not $entry.ContainsKey('vulns')) {
        New-HLFinding -Severity Gap -Source $source -Title "pip-audit could not check $Name $Version, so known vulnerabilities were NOT checked" `
            -Detail (ConvertTo-HLShortText "$($result.StdErr)" 300)
        return
    }
    $vulns = @($entry['vulns'] | Where-Object { $null -ne $_ })
    if ($vulns.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "pip-audit: no known vulnerabilities in $Name $Version" `
            -Detail 'Only this package was checked, not the packages it pulls in.'
    }
    else {
        $list = @($vulns | Select-Object -First 8 | ForEach-Object {
                $fix = @($_['fix_versions'] | Where-Object { $_ }) -join ', '
                if ($fix) { "$($_['id']) (fixed in $fix)" } else { "$($_['id']) (no fix listed)" }
            }) -join '; '
        New-HLFinding -Severity Amber -Source $source -Title "pip-audit: $($vulns.Count) known vulnerability(ies) in $Name $Version" `
            -Detail $list -Advice 'Known bugs, not malware. Choose a version that has the fixes.'
    }
}

function Test-HLVirtualEnvironment {
    <#
    .SYNOPSIS
        True when the folder is a Python virtual environment (has pyvenv.cfg and its own python.exe).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    (Test-Path -LiteralPath (Join-Path $Path 'pyvenv.cfg') -PathType Leaf) -and
    (Test-Path -LiteralPath (Join-Path $Path 'Scripts\python.exe') -PathType Leaf)
}

function Install-HLPipPackage {
    <#
    .SYNOPSIS
        Installs one exact version into a virtual environment, through Safe Chain. Asks
        first. Never installs into global Python. Returns findings.
    .DESCRIPTION
        Uses "pip --python <venv python>" so the target is always the virtual environment,
        and --only-binary=:all: so no package's setup code runs during the install.
        A dry run lists everything that would be installed before the question is asked.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Asks through Confirm-HLContinue, which states what is given up.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [string]$Version,
        [Parameter(Mandatory = $true)] [string]$Venv
    )

    $source = 'Install'
    # Nothing is ever installed without Safe Chain: say so now, before any question is asked.
    if (-not (Get-HLSafeChainPath)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was installed: Aikido Safe Chain is not installed' `
            -Detail 'HaltLaunch never installs packages without Safe Chain.' -Advice (Get-HLAddonAdvice -Id 'package-protection')
    }
    $target = [System.IO.Path]::GetFullPath($Venv)
    $exists = Test-Path -LiteralPath $target
    if ($exists -and -not (Test-HLVirtualEnvironment -Path $target)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was installed: that folder exists but is not a Python virtual environment' `
            -Detail "$target has no pyvenv.cfg and Scripts\python.exe." -Advice 'Give -Venv a new folder name (it will be created) or an existing virtual environment.'
    }

    if (-not $exists) {
        $yes = Confirm-HLContinue -Question "Create a new Python virtual environment at ${target}?" `
            -GivesUp 'A new folder with its own copy of Python''s launcher and pip (about 20 MB). Undo: delete the folder.'
        if (-not $yes) {
            return New-HLFinding -Severity Info -Source $source -Title 'Nothing was installed (you answered No to creating the virtual environment)'
        }
        $made = Invoke-HLNative -FilePath 'python' -ArgumentList @('-m', 'venv', $target) -TimeoutSeconds 300
        if ($made.ExitCode -ne 0 -or -not (Test-HLVirtualEnvironment -Path $target)) {
            return New-HLFinding -Severity Amber -Source $source -Title 'The virtual environment could not be created, so nothing was installed' `
                -Detail (ConvertTo-HLShortText "$($made.StdErr) $($made.StdOut)" 300)
        }
    }

    $python = Join-Path $target 'Scripts\python.exe'
    $spec = "$Name==$Version"
    $common = @('--python', $python, '--disable-pip-version-check', 'install', '--only-binary=:all:')

    # Dry run: what else would come with it? Nothing is installed by this step.
    $plan = @()
    $reportFile = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("haltlaunch-pip-{0}.json" -f [guid]::NewGuid().ToString('N'))
    try {
        $dry = Invoke-HLSafeChain -Tool pip -ArgumentList ($common + @('--dry-run', '--quiet', '--report', $reportFile, $spec))
        if (@($dry.Blocks).Count -gt 0) {
            $what = @($dry.Blocks | ForEach-Object { "$($_.Package) $($_.Version): $($_.Reason)" }) -join '; '
            $blocked = New-HLFinding -Severity Red -Source $source -Title 'Safe Chain blocked this install, so nothing was installed' -Detail $what `
                -Advice 'Do not work around the block. A malware-feed block means the package is known to be bad; an age block clears by itself after 48 hours.'
            if (@($dry.Blocks | Where-Object { $_.Reason -eq 'MalwareFeed' }).Count -gt 0) { $blocked | Set-HLKnownMalware }
            return $blocked
        }
        if ($dry.ExitCode -eq 0 -and (Test-Path -LiteralPath $reportFile -PathType Leaf)) {
            $doc = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $reportFile -Raw)
            $plan = @($doc['install'] | ForEach-Object { "$($_['metadata']['name'])==$($_['metadata']['version'])" })
        }
        elseif ($dry.ExitCode -ne 0) {
            return New-HLFinding -Severity Amber -Source $source -Title 'pip could not work out the install, so nothing was installed' `
                -Detail (ConvertTo-HLShortText $dry.Output 400) `
                -Advice 'A common cause: the package or one of its dependencies has no ready-built file for this Python, and check-pip will not build from source.'
        }
    }
    finally {
        if (Test-Path -LiteralPath $reportFile) { Remove-Item -LiteralPath $reportFile -Force -ErrorAction SilentlyContinue }
    }

    $others = @($plan | Where-Object { $_ -ne $spec -and ($_ -replace '[-_.]+', '-') -ine ($spec -replace '[-_.]+', '-') })
    $listing = if ($plan.Count -eq 0) { "$spec (pip did not list what else comes with it)" } else { $plan -join ', ' }
    $yes = Confirm-HLContinue -Question "Install into $target through Safe Chain? This will install: $listing" `
        -GivesUp "The $($others.Count) extra package(s) are dependencies; Safe Chain checks them against its malware list, but check-pip looked up only $Name itself. Only ready-built files are used, so no setup code runs during the install; the code does run when you import the package. Undo: delete the virtual environment folder."
    if (-not $yes) {
        return New-HLFinding -Severity Info -Source $source -Title 'Nothing was installed (you answered No)' -Detail "Would have installed: $listing"
    }

    $run = Invoke-HLSafeChain -Tool pip -ArgumentList ($common + @($spec))
    if (@($run.Blocks).Count -gt 0) {
        $what = @($run.Blocks | ForEach-Object { "$($_.Package) $($_.Version): $($_.Reason)" }) -join '; '
        $blocked = New-HLFinding -Severity Red -Source $source -Title 'Safe Chain blocked the install' -Detail $what -Advice 'Do not work around the block.'
        if (@($run.Blocks | Where-Object { $_.Reason -eq 'MalwareFeed' }).Count -gt 0) { $blocked | Set-HLKnownMalware }
        return $blocked
    }
    if ($run.ExitCode -ne 0) {
        return New-HLFinding -Severity Amber -Source $source -Title "The install failed (pip exit code $($run.ExitCode))" -Detail (ConvertTo-HLShortText $run.Output 400)
    }
    New-HLFinding -Severity Info -Source $source -Title "Installed $spec into $target" -Detail "Installed: $listing" `
        -Advice "To use it: $python. To remove everything: delete $target."
}
