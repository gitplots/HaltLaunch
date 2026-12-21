# The ClamAV add-on. ClamAV is a free antivirus scanner the user sets up themselves
# (setup\Install-ClamAv.ps1); HaltLaunch never ships it. When the AntivirusScan setting is
# ClamAV, check-installer and scan-repo run its command-line scanner. Only scanning options
# are ever passed: nothing that removes, moves or copies a file. Nothing leaves the PC.
# The scanner runs as a separate process, as the normal user. Virus definitions are fetched
# only by ClamAV's own updater (freshclam), started by the setup script at most once a day;
# no code of HaltLaunch downloads a definition file.

$script:ClamAvVersionCache = @{}
$script:ClamAvDownloadPage = 'https://www.clamav.net/downloads'

function Get-HLClamAvRoot {
    <#
    .SYNOPSIS
        The folder HaltLaunch keeps ClamAV in for this user: clamav in the data folder (bin and database inside).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'clamav'
}

function Get-HLClamAvSystemFolder {
    <#
    .SYNOPSIS
        Where ClamAV's own Windows installer puts it, for a user who installed it themselves.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    # Only Windows has such a folder. Elsewhere ClamAV comes from the package manager and is on PATH.
    if (-not (Test-HLWindows)) { return '' }
    Join-Path -Path (Get-HLEnvironmentValue -Name 'ProgramFiles') -ChildPath 'ClamAV'
}

function Get-HLClamAvProgram {
    <#
    .SYNOPSIS
        The full path of clamscan.exe or freshclam.exe: HaltLaunch's own copy first, then the
        folder ClamAV's own installer uses, then PATH. Nothing when it is not there.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('clamscan', 'freshclam')]
        [string]$Name
    )

    $file = if (Test-HLWindows) { "$Name.exe" } else { $Name }
    foreach ($folder in @((Join-Path -Path (Get-HLClamAvRoot) -ChildPath 'bin'), (Get-HLClamAvSystemFolder)) | Where-Object { $_ }) {
        $path = Join-Path -Path $folder -ChildPath $file
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    Get-HLClamAvPathProgram -Name $Name
}

function Get-HLClamAvPathProgram {
    <#
    .SYNOPSIS
        clamscan.exe or freshclam.exe as found on PATH, for a user who installed ClamAV somewhere else. Nothing when it is not on PATH.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('clamscan', 'freshclam')]
        [string]$Name
    )

    $file = if (Test-HLWindows) { "$Name.exe" } else { $Name }
    $found = Get-Command -Name $file -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $found -and $found.Source) { [string]$found.Source }
}

function Get-HLClamAvVersion {
    <#
    .SYNOPSIS
        The version of the ClamAV that would be used, read from what "clamscan --version" prints.
        Nothing when ClamAV is not there or the version cannot be read. Asked once per program per session.
    #>
    [CmdletBinding()]
    [OutputType([version])]
    param()

    $program = Get-HLClamAvProgram -Name clamscan
    if (-not $program) { return }
    if ($script:ClamAvVersionCache.ContainsKey($program)) { return $script:ClamAvVersionCache[$program] }
    $version = $null
    try {
        $run = Invoke-HLNative -FilePath $program -ArgumentList @('--version') -TimeoutSeconds 30
        if ([string]$run.StdOut -match 'ClamAV\s+(\d{1,4}\.\d{1,4}(\.\d{1,4})?)') { $version = [version]$Matches[1] }
    }
    catch { Write-Verbose "The ClamAV version could not be read: $($_.Exception.Message)" }
    $script:ClamAvVersionCache[$program] = $version
    $version
}

function Get-HLClamAvOldestSupported {
    <#
    .SYNOPSIS
        The oldest ClamAV release line that still gets signature updates, from Data\prerequisites.json.
    #>
    [CmdletBinding()]
    [OutputType([version])]
    param()

    [version][string](Get-HLPinnedVersion).clamAv.oldestSupported
}

function Get-HLClamAvDatabasePath {
    <#
    .SYNOPSIS
        The folder with ClamAV's virus definitions, kept per user so no administrator is needed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLClamAvRoot) -ChildPath 'database'
}

function Get-HLClamAvDefinition {
    <#
    .SYNOPSIS
        Whether the virus definitions are there (Present) and how many whole days old the daily ones are (AgeDays).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $folder = Get-HLClamAvDatabasePath
    $find = {
        param($base)
        foreach ($extension in 'cvd', 'cld') {
            $path = Join-Path -Path $folder -ChildPath "$base.$extension"
            if (Test-Path -LiteralPath $path -PathType Leaf) { Get-Item -LiteralPath $path }
        }
    }
    $main = @(& $find 'main')
    $daily = @(& $find 'daily')
    $present = ($main.Count -gt 0 -and $daily.Count -gt 0)
    $age = -1
    if ($present) {
        $newest = ($daily | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
        $age = [int][math]::Max(0, [math]::Floor(($Now - $newest).TotalDays))
    }
    [pscustomobject]@{ Present = $present; AgeDays = $age }
}

function Invoke-HLClamAvScan {
    <#
    .SYNOPSIS
        Runs ClamAV's scanner on one file, or on every file in a folder. Status is Flagged
        (with Detections: File and Name), NotFlagged or NotScanned (with Reason).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [switch]$Folder
    )

    $no = { param($why) [pscustomobject]@{ Status = 'NotScanned'; Reason = $why; Detections = @() } }
    $program = Get-HLClamAvProgram -Name clamscan
    if (-not $program) { return & $no 'ClamAV is not installed' }
    if (-not (Get-HLClamAvDefinition).Present) { return & $no 'ClamAV has no virus definitions yet' }

    $arguments = @("--database=$(Get-HLClamAvDatabasePath)", '--no-summary', '--stdout', '--max-filesize=2000M', '--max-scansize=2000M')
    if ($Folder) { $arguments += @('--recursive', '--infected') }
    $arguments += $Path
    $timeout = if ($Folder) { 1800 } else { 300 }
    try { $run = Invoke-HLNative -FilePath $program -ArgumentList $arguments -TimeoutSeconds $timeout }
    catch {
        Write-Verbose "ClamAV could not be started: $($_.Exception.Message)"
        return & $no 'ClamAV could not be started'
    }
    if ($run.TimedOut) { return & $no 'the scan took too long and was stopped' }

    $found = New-Object System.Collections.Generic.List[object]
    foreach ($line in ([string]$run.StdOut -split "`r?`n")) {
        if ($line -match '^(?<file>.+): (?<name>\S+) FOUND\s*$') {
            $file = [string]$Matches['file']
            $name = [string]$Matches['name']
            if ($name -notmatch '^[A-Za-z0-9._-]{1,120}$') { $name = 'a name ClamAV gave that is not plain text' }
            $found.Add([pscustomobject]@{ File = $file; Name = $name })
        }
    }
    switch ([int]$run.ExitCode) {
        0 { if ($found.Count -eq 0) { return [pscustomobject]@{ Status = 'NotFlagged'; Reason = ''; Detections = @() } } }
        1 { if ($found.Count -gt 0) { return [pscustomobject]@{ Status = 'Flagged'; Reason = ''; Detections = $found.ToArray() } } }
        default { return & $no 'ClamAV reported an error' }
    }
    & $no 'ClamAV gave an answer that does not add up'
}

function Get-HLClamAvFinding {
    <#
    .SYNOPSIS
        The findings of a ClamAV scan of a file or a folder: Red when something is flagged (one
        engine can be wrong, so it is not marked as known malware), Info when nothing is, NOT
        CHECKED when the scan failed or the virus definitions are missing or more than 7 days
        old, left out (with where to get it) when ClamAV is not installed. A ClamAV older than
        the supported releases adds a caution.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [switch]$Folder,
        [datetime]$Now = (Get-Date)
    )

    $source = 'ClamAV'
    $what = if ($Folder) { 'folder' } else { 'file' }
    $scan = Invoke-HLClamAvScan -Path $Path -Folder:$Folder
    $update = "Fetch them: $(Get-HLSetupCommandLine -Script 'Install-ClamAv.ps1' -Arguments '-UpdateDefinitions') (ClamAV's own updater does this, at most once a day)"
    if ($scan.Status -eq 'NotScanned' -and $scan.Reason -eq 'ClamAV is not installed') {
        New-HLFinding -Severity Amber -Source $source -Id 'clamav-not-set-up' -Title "The ClamAV scan was not done: $($scan.Reason)" `
            -Detail "So this $what has NOT been scanned by an antivirus. ClamAV is not part of HaltLaunch: you install it yourself, from $script:ClamAvDownloadPage or through the add-on." `
            -Advice (Get-HLAddonAdvice -Id 'clamav') | Set-HLAddonNeed -Addon 'clamav'
        return
    }
    if ($scan.Status -eq 'NotScanned' -and $scan.Reason -eq 'ClamAV has no virus definitions yet') {
        New-HLFinding -Severity Gap -Source $source -Id 'clamav-database-missing' -Title "The ClamAV scan was not done: $($scan.Reason)" `
            -Detail "So this $what has NOT been scanned by an antivirus." -Advice $update
        return
    }
    $definition = Get-HLClamAvDefinition -Now $Now
    $age = switch ([int]$definition.AgeDays) { 0 { 'less than a day old' } 1 { '1 day old' } default { "$($definition.AgeDays) days old" } }

    if ($scan.Status -eq 'Flagged') {
        $hits = @($scan.Detections)
        if ($Folder) {
            $shown = @($hits | Select-Object -First 10 | ForEach-Object { "$(ConvertTo-HLSafeText -Text (Split-Path -Leaf $_.File) -MaxLength 120 -SingleLine) ($($_.Name))" })
            $detail = $shown -join '; '
            if ($hits.Count -gt 10) { $detail += " and $($hits.Count - 10) more" }
            $count = if ($hits.Count -eq 1) { '1 file' } else { "$($hits.Count) files" }
            New-HLFinding -Severity Red -Source $source -Id 'clamav-detection' -Title "ClamAV calls $count in this folder malicious" `
                -Detail "$detail. Definitions: $age." -Advice 'Do not run anything from this folder. Delete it, or ask a second antivirus about it.'
        }
        else {
            $names = (@($hits | ForEach-Object { $_.Name } | Select-Object -Unique)) -join ', '
            New-HLFinding -Severity Red -Source $source -Id 'clamav-detection' -Title "ClamAV calls this file malicious: $names" `
                -Detail "ClamAV scanned the file on this PC with definitions that are $age. Nothing left the PC. One antivirus can be wrong, so this finding can be overridden." `
                -Advice 'Do not run it. Delete the file, or ask a second antivirus about it.'
        }
    }
    elseif ($scan.Status -eq 'NotFlagged') {
        $title = if ($Folder) { 'ClamAV scan: ClamAV did not flag any file in this folder' } else { 'ClamAV scan: ClamAV did not flag this file' }
        New-HLFinding -Severity Info -Source $source -Id 'clamav-not-flagged' -Title $title `
            -Detail "ClamAV scanned the $what on this PC with definitions that are $age. Nothing left the PC. Not flagged is not proof of safe: brand-new malware is often not known yet."
    }
    else {
        New-HLFinding -Severity Gap -Source $source -Title "The ClamAV scan failed, so the $what was NOT scanned" `
            -Detail "$($scan.Reason)." -Advice (Get-HLNotCheckedHint)
    }
    if ([int]$definition.AgeDays -gt 7) {
        New-HLFinding -Severity Gap -Source $source -Id 'clamav-definitions-old' -Title "ClamAV's virus definitions are $($definition.AgeDays) days old" `
            -Detail "New malware is added to the definitions every day, so old ones miss more. This $what counts as not properly scanned until they are updated." `
            -Advice $update
    }
    $version = Get-HLClamAvVersion
    if ($null -ne $version -and $version -lt (Get-HLClamAvOldestSupported)) {
        New-HLFinding -Severity Amber -Source $source -Id 'clamav-version-old' -Title "This ClamAV ($version) is older than the releases ClamAV still supports" `
            -Detail 'For a ClamAV this old, signature updates may be blocked by ClamAV''s server, so it stops learning about new malware.' `
            -Advice "Update ClamAV: get the current version from $script:ClamAvDownloadPage (or, for the add-on's own copy, remove the add-on and set it up again)."
    }
}
