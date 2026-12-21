# The update check. It asks GitHub for the latest release of the project named in
# Data\update.json, compares versions and only tells: nothing is downloaded, installed or
# opened. What a release says about itself is not trusted: only a parsed version, a parsed
# date and a ZIP name of the expected shape are kept, and the address shown is built here.

$script:UpdateTagPattern = '^[vV]?(\d{1,6}\.\d{1,6}(\.\d{1,6}){0,2})$'
$script:UpdateZipPattern = '^HaltLaunch-\d{1,6}(\.\d{1,6}){1,3}\.zip$'

function Get-HLInstalledVersion {
    <#
    .SYNOPSIS
        The version of this copy of HaltLaunch: the ModuleVersion line of HaltLaunch.psd1.
    #>
    [CmdletBinding()]
    [OutputType([version])]
    param()

    $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath 'HaltLaunch.psd1')
    [version][string]$manifest.ModuleVersion
}

function Get-HLUpdateSourceFromFile {
    <#
    .SYNOPSIS
        Reads the owner and repository of the project's GitHub page from Data\update.json and
        builds the two addresses the update check uses.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Path = (Join-Path -Path $script:ModuleRoot -ChildPath 'Data\update.json')
    )

    $raw = (Get-Content -LiteralPath $Path -Raw -Encoding UTF8).TrimStart([char]0xFEFF)
    $doc = ConvertFrom-HLJson -InputObject $raw
    $owner = [string]($doc | Select-Object -ExpandProperty owner -ErrorAction SilentlyContinue)
    $repository = [string]($doc | Select-Object -ExpandProperty repository -ErrorAction SilentlyContinue)
    if ($owner -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$' -or $repository -notmatch '^[A-Za-z0-9._-]{1,100}$' -or $repository -match '^\.+$') {
        throw "update.json does not name a GitHub owner and repository: $Path"
    }
    [pscustomobject]@{
        Owner       = $owner
        Repository  = $repository
        ApiUrl      = "https://api.github.com/repos/$owner/$repository/releases/latest"
        ReleasesUrl = "https://github.com/$owner/$repository/releases"
    }
}

function Get-HLUpdateSource {
    <#
    .SYNOPSIS
        Where the update check looks: the project named in Data\update.json.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    Get-HLUpdateSourceFromFile
}

function ConvertTo-HLReleaseVersion {
    <#
    .SYNOPSIS
        A release tag such as v0.4.0 as a version, or nothing when the tag is not a plain version.
    #>
    [CmdletBinding()]
    [OutputType([version])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string]$Tag
    )

    if ([string]::IsNullOrEmpty($Tag) -or $Tag -notmatch $script:UpdateTagPattern) { return }
    try { [version]$Matches[1] } catch { Write-Verbose "The tag $Tag is not a version: $($_.Exception.Message)" }
}

function Get-HLUpdateStatePath {
    <#
    .SYNOPSIS
        The file that remembers the last update check: update-check.json in the data folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'update-check.json'
}

function Read-HLUpdateState {
    <#
    .SYNOPSIS
        The remembered last check (Checked, Tag, Published, ZipName, Problem), or nothing when
        there is no file or it holds anything the check itself would not have written.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Get-HLUpdateStatePath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    try {
        $doc = ConvertFrom-HLJson -InputObject (Get-Content -LiteralPath $path -Raw -Encoding UTF8)
        $get = { param($name) [string]($doc | Select-Object -ExpandProperty $name -ErrorAction SilentlyContinue) }
        $tag = & $get 'tag'
        $published = & $get 'published'
        $zip = & $get 'zipName'
        $problem = & $get 'problem'
        if ($tag -and $null -eq (ConvertTo-HLReleaseVersion -Tag $tag)) { return }
        if ($published -and $published -notmatch '^\d{4}-\d{2}-\d{2}$') { return }
        if ($zip -and $zip -notmatch $script:UpdateZipPattern) { return }
        if ($problem -and @('no-release', 'unreachable', 'bad-tag') -notcontains $problem) { return }
        if (-not $tag -and -not $problem) { return }
        $checked = [datetimeoffset]::Parse((& $get 'checked'), [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
        [pscustomobject]@{ Checked = $checked; Tag = $tag; Published = $published; ZipName = $zip; Problem = $problem }
    }
    catch { Write-Verbose "The remembered update check could not be read: $($_.Exception.Message)" }
}

function Save-HLUpdateState {
    <#
    .SYNOPSIS
        Remembers a check. Returns nothing; a data folder that cannot be written is not an error.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [datetime]$Checked,
        [string]$Tag = '',
        [string]$Published = '',
        [string]$ZipName = '',
        [string]$Problem = ''
    )

    $path = Get-HLUpdateStatePath
    if (-not $PSCmdlet.ShouldProcess($path, 'Remember the update check')) { return }
    $temp = ''
    try {
        $folder = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop }
        $version = ConvertTo-HLReleaseVersion -Tag $Tag
        $doc = [ordered]@{
            checked   = $Checked.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)
            tag       = $Tag
            latest    = $(if ($null -ne $version) { [string]$version } else { '' })
            published = $Published
            zipName   = $ZipName
            problem   = $Problem
        }
        $temp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
        [IO.File]::WriteAllText($temp, ($doc | ConvertTo-Json), (New-Object System.Text.UTF8Encoding $false))
        Move-Item -LiteralPath $temp -Destination $path -Force -ErrorAction Stop
    }
    catch {
        Write-Verbose "The update check could not be remembered: $($_.Exception.Message)"
        if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    }
}

function New-HLUpdateResult {
    <#
    .SYNOPSIS
        Builds what Test-HLUpdate answers from the installed version and a (fresh or remembered) check.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory only.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [version]$Installed,
        [string]$Tag = '',
        [string]$Published = '',
        [string]$ZipName = '',
        [string]$Problem = '',
        [AllowNull()] [object]$Checked = $null,
        [switch]$FromMemory,
        [switch]$SwitchedOff
    )

    $latest = ConvertTo-HLReleaseVersion -Tag $Tag
    $status = 'CouldNotCheck'
    $url = ''
    $message = ''
    if ($SwitchedOff) {
        $status = 'NotChecked'
        $message = "The automatic update check is switched off (the UpdateCheck setting). Run check-update to check now. You have $Installed."
    }
    elseif ($null -ne $latest -and -not $Problem) {
        if ($latest -gt $Installed) {
            $status = 'NewerAvailable'
            $url = "$((Get-HLUpdateSource).ReleasesUrl)/tag/$Tag"
            $when = if ($Published) { " (released $Published)" } else { '' }
            $where = if ($ZipName) { "get $ZipName from $url" } else { "see $url" }
            $message = "HaltLaunch $latest is available$when. You have $Installed. Nothing was downloaded: $where"
        }
        else {
            $status = 'UpToDate'
            $message = "HaltLaunch $Installed is the latest version."
        }
    }
    else {
        $why = switch ($Problem) {
            'no-release' { 'no release has been published yet' }
            'bad-tag' { 'the latest release has a tag that is not a version' }
            default { 'GitHub could not be reached (no connection, or it did not answer)' }
        }
        $message = "Could not check for updates: $why. You have $Installed."
    }
    $known = ($status -eq 'NewerAvailable')
    [pscustomobject]@{
        Status     = $status
        Installed  = [string]$Installed
        Latest     = $(if ($null -ne $latest -and -not $Problem) { [string]$latest } else { '' })
        Published  = $(if ($known) { $Published } else { '' })
        ZipName    = $(if ($known) { $ZipName } else { '' })
        Url        = $url
        Checked    = $Checked
        FromMemory = [bool]$FromMemory
        Message    = $message
    }
}
