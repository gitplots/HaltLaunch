# The optional "Container image scan" add-on: Grype (by Anchore) looks for known vulnerabilities
# in the container image run-isolated is about to start. HaltLaunch works with Grype; it does
# not include it. setup\Install-Grype.ps1 downloads the pinned release into the data folder.
#
# Grype never talks to Docker: HaltLaunch exports the exact image it is about to run to a file
# and Grype reads that file. Grype's database is fetched by Grype itself and by nothing else.

function Get-HLGrypeDatabaseFolder {
    <#
    .SYNOPSIS
        Where Grype keeps its vulnerability database: <data folder>\tools\grype-db. Beside the
        program's own folder, so a new version of the program does not throw the database away.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLToolFolder) -ChildPath 'grype-db'
}

function Test-HLGrypeDatabase {
    <#
    .SYNOPSIS
        $true when Grype has a database file. A look at the folder only: Grype itself says
        whether the database is good and how old it is, when it scans.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $folder = Get-HLGrypeDatabaseFolder
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { return $false }
    @(Get-ChildItem -LiteralPath $folder -Recurse -File -Filter 'vulnerability.db' -ErrorAction SilentlyContinue | Select-Object -First 1).Count -gt 0
}

function Get-HLGrypeEnvironment {
    <#
    .SYNOPSIS
        Grype's settings for one run, handed over as environment values: no check for a newer
        Grype, the database in HaltLaunch's folder, no database download during a scan, and a
        database older than the limit is refused by Grype itself.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [ValidateRange(1, 30)] [int]$MaxAgeDays = 5
    )

    @{
        GRYPE_CHECK_FOR_APP_UPDATE     = 'false'
        GRYPE_DB_CACHE_DIR             = (Get-HLGrypeDatabaseFolder)
        GRYPE_DB_AUTO_UPDATE           = 'false'
        GRYPE_DB_VALIDATE_AGE          = 'true'
        GRYPE_DB_MAX_ALLOWED_BUILT_AGE = "$($MaxAgeDays * 24)h"
    }
}

function Invoke-HLGrypeDatabaseUpdate {
    <#
    .SYNOPSIS
        Has Grype's own updater (grype db update) fetch its vulnerability database. Started at
        most once a day, unless there is no database yet. Returns Ran, Ok and Reason. HaltLaunch
        never downloads a database file itself.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $program = Get-HLReleaseToolProgram -Name Grype
    if (-not $program) { return [pscustomobject]@{ Ran = $false; Ok = $false; Reason = 'Grype is not installed' } }
    $folder = Get-HLGrypeDatabaseFolder
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $stamp = Join-Path -Path $folder -ChildPath 'haltlaunch-last-update.txt'
    if ((Test-HLGrypeDatabase) -and (Test-Path -LiteralPath $stamp -PathType Leaf)) {
        $last = [datetime]::MinValue
        $text = ([string](Get-Content -LiteralPath $stamp -TotalCount 1 -ErrorAction SilentlyContinue)).Trim()
        $read = [datetime]::TryParseExact($text, 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$last)
        if ($read -and ($Now - $last).TotalHours -lt 24 -and $last -le $Now) {
            return [pscustomobject]@{ Ran = $false; Ok = $true; Reason = 'Grype looked for a newer database less than a day ago' }
        }
    }
    $run = Invoke-HLNative -FilePath $program -ArgumentList @('db', 'update') -Environment (Get-HLGrypeEnvironment) -TimeoutSeconds 3600
    if ($run.TimedOut) { return [pscustomobject]@{ Ran = $true; Ok = $false; Reason = 'Grype did not finish fetching its database within an hour' } }
    if ($run.ExitCode -ne 0) {
        $why = ConvertTo-HLSafeText -Text ((@(([string]$run.StdErr) -split "`n" | Where-Object { $_ -match '\S' }) | Select-Object -Last 1)) -MaxLength 300 -SingleLine
        return [pscustomobject]@{ Ran = $true; Ok = $false; Reason = "Grype could not fetch its database (exit code $($run.ExitCode)): $why" }
    }
    [System.IO.File]::WriteAllText($stamp, $Now.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), (New-Object System.Text.UTF8Encoding $false))
    [pscustomobject]@{ Ran = $true; Ok = $true; Reason = '' }
}

function Invoke-HLGrypeScan {
    <#
    .SYNOPSIS
        Has Grype read one exported image file. Returns Status (Scanned, NoDatabase,
        StaleDatabase, TimedOut or Failed), Reason, Matches (Grype's own list) and Built (when
        its database was built). Only the path of the image file is on Grype's command line.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$ArchivePath,
        [ValidateRange(1, 30)] [int]$MaxAgeDays = 5,
        [ValidateRange(10, 7200)] [int]$TimeoutSeconds = 900
    )

    $answer = { param($Status, $Reason, $Found, $Built) [pscustomobject]@{ Status = $Status; Reason = [string]$Reason; Matches = @($Found); Built = $Built } }
    $program = Get-HLReleaseToolProgram -Name Grype
    if (-not $program) { return & $answer 'Failed' 'Grype is not installed' @() $null }
    $run = Invoke-HLNative -FilePath $program -ArgumentList @('--from', 'docker-archive', $ArchivePath, '--output', 'json') `
        -Environment (Get-HLGrypeEnvironment -MaxAgeDays $MaxAgeDays) -TimeoutSeconds $TimeoutSeconds
    if ($run.TimedOut) { return & $answer 'TimedOut' "Grype did not finish within $TimeoutSeconds seconds" @() $null }
    if ($run.ExitCode -ne 0) {
        $errors = [string]$run.StdErr
        if ($errors -match 'database does not exist') { return & $answer 'NoDatabase' 'Grype has no vulnerability database yet' @() $null }
        if ($errors -match 'max allowed age') { return & $answer 'StaleDatabase' "Grype's vulnerability database is more than $(if ($MaxAgeDays -eq 1) { '1 day' } else { "$MaxAgeDays days" }) old" @() $null }
        $why = ConvertTo-HLSafeText -Text ((@($errors -split "`n" | Where-Object { $_ -match '\S' }) | Select-Object -Last 1)) -MaxLength 300 -SingleLine
        return & $answer 'Failed' "Grype ended with exit code $($run.ExitCode): $why" @() $null
    }
    try { $document = [string]$run.StdOut | ConvertFrom-HLJson }
    catch { return & $answer 'Failed' 'Grype gave an answer HaltLaunch could not read' @() $null }
    if ($null -eq $document -or $null -eq $document.PSObject.Properties['matches']) { return & $answer 'Failed' 'Grype gave an answer HaltLaunch could not read' @() $null }
    $built = $null
    try {
        $text = [string]$document.descriptor.db.status.built
        if ($text) { $built = [datetime]::Parse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
    }
    catch { $built = $null }
    & $answer 'Scanned' '' @($document.matches | Where-Object { $null -ne $_ }) $built
}

function Get-HLGrypeMatchText {
    <#
    .SYNOPSIS
        One match of Grype as a short plain line: the id, the package and its version, and the
        version that fixes it when there is one. Everything from the image is made safe to show.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [object]$Match
    )

    $id = ConvertTo-HLSafeText -Text ([string]$Match.vulnerability.id) -MaxLength 60 -SingleLine
    $package = ConvertTo-HLSafeText -Text "$([string]$Match.artifact.name) $([string]$Match.artifact.version)" -MaxLength 120 -SingleLine
    $fixed = ''
    try { $fixed = (@($Match.vulnerability.fix.versions | Where-Object { $_ }) | Select-Object -First 2) -join ' or ' } catch { $fixed = '' }
    if ($fixed) { return "$id in $package (fixed in $(ConvertTo-HLSafeText -Text $fixed -MaxLength 80 -SingleLine))" }
    "$id in $package (no fix yet)"
}

function Get-HLGrypeFinding {
    <#
    .SYNOPSIS
        The findings of a Grype scan of the container image run-isolated is about to start.
        Red: a vulnerability Grype marks as known to be exploited. Info: Critical or High with
        a fix (listed), and the count. NOT CHECKED: no database, a database older than the limit, a
        scan that failed or timed out, or Grype gone after it was set up. Left out, and named
        under the verdict, while the add-on is not set up.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # What to export: the image id (sha256:...) docker reported for the image that will run.
        [Parameter(Mandatory = $true)] [string]$ImageId,
        # The image's name, for the text only.
        [AllowEmptyString()] [string]$Image = '',
        [datetime]$Now = (Get-Date)
    )

    if (Test-HLAddonToolSkipped) { return }
    $source = 'Image scan'
    $shown = if ($Image) { ConvertTo-HLSafeText -Text $Image -MaxLength 200 -SingleLine } else { $ImageId }
    $update = "Fetch it: $(Get-HLSetupCommandLine -Script 'Install-Grype.ps1' -Arguments '-UpdateDatabase') (Grype's own updater does this)"
    if (-not (Get-HLReleaseToolProgram -Name Grype)) {
        New-HLFinding -Severity Gap -Source $source -Id 'image-scan-not-set-up' -Title 'The container image was NOT scanned for known vulnerabilities: Grype is not installed' `
            -Detail "Grype is not part of HaltLaunch: the Container image scan add-on downloads it from its maker. If you set the add-on up before, Grype's folder has gone missing since ($((Get-HLReleaseTool -Name Grype).Folder)); set the add-on up again. HaltLaunch never asks an antivirus to leave a folder alone." `
            -Advice (Get-HLAddonAdvice -Id 'image-scan') | Set-HLAddonNeed -Addon 'image-scan'
        return
    }

    $days = 5
    try { $days = [int](Get-HLSetting -Name ImageScanDatabaseMaxAgeDays) } catch { $days = 5 }
    $fetch = Invoke-HLGrypeDatabaseUpdate -Now $Now
    $archive = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('haltlaunch-image-{0}.tar' -f [guid]::NewGuid().ToString('N'))
    try {
        $export = Invoke-HLNative -FilePath docker -ArgumentList @('save', '--output', $archive, $ImageId) -TimeoutSeconds 900
        if ($export.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $archive -PathType Leaf)) {
            New-HLFinding -Severity Gap -Source $source -Id 'image-scan-failed' -Title 'The container image was NOT scanned for known vulnerabilities: Docker could not hand the image over' `
                -Detail (ConvertTo-HLSafeText -Text "$($export.StdErr) $($export.StdOut)" -MaxLength 300 -SingleLine) -Advice (Get-HLNotCheckedHint)
            return
        }
        $scan = Invoke-HLGrypeScan -ArchivePath $archive -MaxAgeDays $days
    }
    finally {
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue }
    }

    $fetchNote = if ($fetch.Ran -and -not $fetch.Ok) { " $($fetch.Reason)." } else { '' }
    switch ($scan.Status) {
        'NoDatabase' {
            New-HLFinding -Severity Gap -Source $source -Id 'image-scan-database-missing' -Title "The container image was NOT scanned for known vulnerabilities: $($scan.Reason)" `
                -Detail "Grype needs its database on this PC before it can scan.$fetchNote" -Advice $update
            return
        }
        'StaleDatabase' {
            New-HLFinding -Severity Gap -Source $source -Id 'image-scan-database-stale' -Title "The container image was NOT scanned for known vulnerabilities: $($scan.Reason)" `
                -Detail "Vulnerabilities found since then would be missed, so Grype refuses to scan with it. The limit is the ImageScanDatabaseMaxAgeDays setting.$fetchNote" -Advice $update
            return
        }
        'Scanned' { }
        default {
            New-HLFinding -Severity Gap -Source $source -Id 'image-scan-failed' -Title 'The container image was NOT scanned for known vulnerabilities: the Grype scan failed' `
                -Detail "$($scan.Reason)." -Advice (Get-HLNotCheckedHint)
            return
        }
    }

    $all = @($scan.Matches)
    $exploited = @($all | Where-Object {
            $known = $null
            try { $known = $_.vulnerability.PSObject.Properties['knownExploited'] } catch { $known = $null }
            $null -ne $known -and @($known.Value | Where-Object { $null -ne $_ }).Count -gt 0
        })
    $fixable = @($all | Where-Object {
            $state = ''
            try { $state = [string]$_.vulnerability.fix.state } catch { $state = '' }
            [string]$_.vulnerability.severity -in @('Critical', 'High') -and $state -eq 'fixed'
        })
    $list = {
        param($Items)
        $lines = @($Items | ForEach-Object { Get-HLGrypeMatchText -Match $_ } | Select-Object -Unique)
        $text = (@($lines | Select-Object -First 10)) -join '; '
        if ($lines.Count -gt 10) { $text += "; and $($lines.Count - 10) more" }
        $text
    }
    $age = 'of unknown age'
    if ($null -ne $scan.Built) {
        $old = [int][Math]::Floor(($Now.ToUniversalTime() - ([datetime]$scan.Built).ToUniversalTime()).TotalDays)
        $age = switch ($old) { { $_ -le 0 } { 'less than a day old' } 1 { '1 day old' } default { "$old days old" } }
    }
    $how = "Grype read a copy of the image $shown on this PC, with a database that is $age. Nothing about the image or your files left the PC.$fetchNote"

    if ($exploited.Count -gt 0) {
        $count = @($exploited | ForEach-Object { [string]$_.vulnerability.id } | Select-Object -Unique).Count
        $title = if ($count -eq 1) { '1 weakness in this container image is known to be used in attacks' } else { "$count weaknesses in this container image are known to be used in attacks" }
        New-HLFinding -Severity Red -Source $source -Id 'image-scan-known-exploited' -Title $title `
            -Detail "$(& $list $exploited). Grype marks these from the known-exploited list in its own database. They are in the image's own programs, not in the code you want to run. $how" `
            -Advice 'Use a newer version of the image. Code that runs in this image could use such a weakness to do more than the container allows.'
    }
    if ($fixable.Count -gt 0) {
        $count = @($fixable | ForEach-Object { Get-HLGrypeMatchText -Match $_ } | Select-Object -Unique).Count
        $title = if ($count -eq 1) { '1 known vulnerability rated Critical or High in this container image already has a fix' } else { "$count known vulnerabilities rated Critical or High in this container image already have a fix" }
        New-HLFinding -Severity Info -Source $source -Id 'image-scan-fixable' -Title $title `
            -Detail "$(& $list $fixable). They are in the image's own programs, not in the code you want to run. This is information and does not change the result: even a new official image has some, and the code runs sealed off. Only a weakness known to be used in attacks does. $how" `
            -Advice 'Use a newer version of the image when there is one: the fixes exist, this image does not have them yet.'
    }
    if ($all.Count -eq 0) {
        New-HLFinding -Severity Info -Source $source -Id 'image-scan-summary' -Title 'Image scan: Grype found no known vulnerabilities in this container image' `
            -Detail "$how None found is not proof of safe: a weakness nobody has reported yet is not in any database."
        return
    }
    $parts = @(foreach ($level in @('Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown')) {
            $n = @($all | Where-Object { [string]$_.vulnerability.severity -eq $level }).Count
            if ($n -gt 0) { "$n $($level.ToLowerInvariant())" }
        })
    New-HLFinding -Severity Info -Source $source -Id 'image-scan-summary' -Title "Image scan: Grype found $($all.Count) known vulnerabilities in this container image ($($parts -join ', '))" `
        -Detail "$how Only those known to be used in attacks change the result. A base image nearly always has some weaknesses, with and without a fix."
}
