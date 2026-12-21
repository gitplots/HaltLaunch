# Programs HaltLaunch downloads from their makers' GitHub releases for an add-on: YARA-X, capa and
# Grype. One pinned version each (Data\prerequisites.json), one recorded SHA-256 per file, unpacked
# into <data folder>\tools\<name> for one person, without an administrator. Nothing of these
# programs is in the HaltLaunch download. A setup script asks first; this file never asks.

$script:ReleaseTools = @{
    YaraX = @{ Pin = 'yaraX'; Label = 'YARA-X'; Folder = 'yara-x'; Program = 'yr' }
    Capa  = @{ Pin = 'capa'; Label = 'capa'; Folder = 'capa'; Program = 'capa' }
    Grype = @{ Pin = 'grype'; Label = 'Grype'; Folder = 'grype'; Program = 'grype' }
}

function Test-HLAddonToolSkipped {
    <#
    .SYNOPSIS
        $true only inside a test run (the environment variable HALTLAUNCH_TEST_ADDONS is
        'all-complete' AND the Pester module is loaded) that has not said it brings stand-ins
        for the downloaded programs (HALTLAUNCH_TEST_TOOLS is not 'stand-in'). The checks of
        YARA-X, capa and Grype are then left out, so no test ever starts a real one, whatever
        is installed on the PC the tests run on. It reads the environment itself, so a test
        that pretends add-on states cannot switch the real tools back on by accident.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($env:HALTLAUNCH_TEST_ADDONS -cne 'all-complete' -or $null -eq (Get-Module -Name Pester)) { return $false }
    return ($env:HALTLAUNCH_TEST_TOOLS -cne 'stand-in')
}

function Get-HLReleaseTool {
    <#
    .SYNOPSIS
        What HaltLaunch knows about one downloaded program: its pinned version, its folder, the
        name of its program file, and the release file for this computer (File, Sha256, Uri,
        SizeMB). Available is $false when the maker publishes nothing for this kind of computer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('YaraX', 'Capa', 'Grype')] [string]$Name
    )

    $known = $script:ReleaseTools[$Name]
    $pin = (Get-HLPinnedVersion).($known.Pin)
    $folder = Join-Path -Path (Get-HLToolFolder) -ChildPath $known.Folder
    $programName = if (Test-HLWindows) { "$($known.Program).exe" } else { [string]$known.Program }
    $architecture = Get-HLMachineArchitecture
    $key = "$(Get-HLPlatform)-$(if ($architecture) { $architecture } else { 'unknown' })"
    $entry = $pin.release.files.PSObject.Properties[$key]
    $file = if ($null -ne $entry) { [string]$entry.Value.file } else { '' }
    [pscustomobject]@{
        Name        = $Name
        Label       = [string]$known.Label
        Version     = [string]$pin.version
        Source      = [string]$pin.release.source
        Folder      = $folder
        ProgramName = $programName
        Key         = $key
        Available   = ($null -ne $entry)
        File        = $file
        Sha256      = $(if ($null -ne $entry) { ([string]$entry.Value.sha256).ToLowerInvariant() } else { '' })
        SizeMB      = $(if ($null -ne $entry) { [int]$entry.Value.mb } else { 0 })
        Uri         = $(if ($null -ne $entry) { ([string]$pin.release.url).Replace('{version}', [string]$pin.version).Replace('{file}', $file) } else { '' })
    }
}

function Get-HLReleaseToolProgram {
    <#
    .SYNOPSIS
        The full path of a downloaded program's file, or '' when it is not there. Only
        HaltLaunch's own copy counts: a copy elsewhere may be another version.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('YaraX', 'Capa', 'Grype')] [string]$Name
    )

    $tool = Get-HLReleaseTool -Name $Name
    if (-not (Test-Path -LiteralPath $tool.Folder -PathType Container)) { return '' }
    $direct = Join-Path -Path $tool.Folder -ChildPath $tool.ProgramName
    if (Test-Path -LiteralPath $direct -PathType Leaf) { return $direct }
    # Some makers pack their program one folder down.
    $found = @(Get-ChildItem -LiteralPath $tool.Folder -Recurse -File -Filter $tool.ProgramName -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } | Select-Object -First 1)
    if ($found.Count -gt 0) { return [string]$found[0].FullName }
    ''
}

function Get-HLReleaseToolInstalledVersion {
    <#
    .SYNOPSIS
        The version HaltLaunch wrote down when it unpacked the program, or '' when there is none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('YaraX', 'Capa', 'Grype')] [string]$Name
    )

    $note = Join-Path -Path (Get-HLReleaseTool -Name $Name).Folder -ChildPath 'haltlaunch-version.txt'
    if (-not (Test-Path -LiteralPath $note -PathType Leaf)) { return '' }
    try { return ([string](Get-Content -LiteralPath $note -TotalCount 1 -ErrorAction Stop)).Trim() }
    catch { return '' }
}

function Save-HLReleaseDownload {
    <#
    .SYNOPSIS
        The one place this module downloads a program or a rule file. Only a file of a GitHub
        release, over HTTPS. A test stands in for it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Uri,
        [Parameter(Mandatory = $true)] [string]$OutFile
    )

    if ($Uri -notmatch '^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/releases/download/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' -or $Uri -match '/\.\.?/') {
        throw "Refusing to download anything but a file of a GitHub release: $Uri"
    }
    $before = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try { Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5 -UserAgent 'HaltLaunch' }
    finally { $ProgressPreference = $before }
}

function Read-HLStreamBlock {
    <#
    .SYNOPSIS
        Reads exactly Count bytes from a stream (fewer only at its end).
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory = $true)] [System.IO.Stream]$Stream,
        [Parameter(Mandatory = $true)] [int]$Count
    )

    $buffer = New-Object byte[] $Count
    $got = 0
    while ($got -lt $Count) {
        $read = $Stream.Read($buffer, $got, $Count - $got)
        if ($read -le 0) { break }
        $got += $read
    }
    if ($got -lt $Count) {
        $short = New-Object byte[] $got
        [Array]::Copy($buffer, $short, $got)
        return , $short
    }
    , $buffer
}

function Expand-HLReleaseArchive {
    <#
    .SYNOPSIS
        Unpacks a .zip or .tar.gz into a folder and returns how many files it wrote. Written
        here rather than left to a system tool, so the same rules hold everywhere: only plain
        files, no links, and no name that points outside the folder (a name with "..", a
        drive or a leading slash stops the whole unpack).
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string]$Destination
    )

    $separator = [System.IO.Path]::DirectorySeparatorChar
    $root = [System.IO.Path]::GetFullPath($Destination).TrimEnd($separator)
    $null = New-Item -ItemType Directory -Path $root -Force
    $resolve = {
        param([string]$Name)
        $clean = $Name.Replace('\', '/')
        while ($clean.StartsWith('./')) { $clean = $clean.Substring(2) }
        $outside = (-not $clean) -or $clean.StartsWith('/') -or ($clean -match '^[A-Za-z]:') -or (@($clean.Split('/') | Where-Object { $_ -eq '..' }).Count -gt 0)
        if ($outside) { throw "The archive holds a name that points outside its own folder ($Name), so it was not unpacked." }
        $target = [System.IO.Path]::GetFullPath((Join-Path -Path $root -ChildPath $clean.Replace('/', $separator)))
        if (-not $target.StartsWith($root + $separator, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "The archive holds a name that points outside its own folder ($Name), so it was not unpacked."
        }
        $parent = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $parent)) { $null = New-Item -ItemType Directory -Path $parent -Force }
        $target
    }

    $count = 0
    if ($Path -match '(?i)\.zip$') {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        try {
            # Every name is checked before the first file is written.
            foreach ($entry in $zip.Entries) {
                $name = [string]$entry.FullName
                if (-not ($name.EndsWith('/') -or $name.EndsWith('\'))) { $null = & $resolve $name }
            }
            foreach ($entry in $zip.Entries) {
                $name = [string]$entry.FullName
                if ($name.EndsWith('/') -or $name.EndsWith('\')) { continue }
                $target = & $resolve $name
                $in = $entry.Open()
                try {
                    $out = [System.IO.File]::Create($target)
                    try { $in.CopyTo($out) } finally { $out.Dispose() }
                }
                finally { $in.Dispose() }
                $count++
            }
        }
        finally { $zip.Dispose() }
        return $count
    }
    if ($Path -notmatch '(?i)\.(tar\.gz|tgz)$') { throw "HaltLaunch cannot unpack this kind of file: $(Split-Path -Leaf $Path)" }

    $text = [System.Text.Encoding]::UTF8
    $file = [System.IO.File]::OpenRead($Path)
    $gzip = New-Object System.IO.Compression.GZipStream($file, [System.IO.Compression.CompressionMode]::Decompress)
    try {
        $longName = ''
        while ($true) {
            $header = Read-HLStreamBlock -Stream $gzip -Count 512
            if ($header.Length -lt 512) { break }
            if (@($header | Where-Object { $_ -ne 0 }).Count -eq 0) { break }
            $name = $text.GetString($header, 0, 100).Split([char]0)[0]
            $prefix = if ($text.GetString($header, 257, 5) -eq 'ustar') { $text.GetString($header, 345, 155).Split([char]0)[0] } else { '' }
            if ($prefix) { $name = "$prefix/$name" }
            $sizeText = $text.GetString($header, 124, 12).Trim([char]0, ' ')
            $size = if ($sizeText) { [Convert]::ToInt64($sizeText, 8) } else { [int64]0 }
            $kind = [char]$header[156]
            $padding = (512 - ($size % 512)) % 512
            if ($kind -eq 'L' -or $kind -eq 'x' -or $kind -eq 'g') {
                # A longer name for the next entry (GNU 'L', or the path record of a pax header).
                $data = Read-HLStreamBlock -Stream $gzip -Count ([int]$size)
                $null = Read-HLStreamBlock -Stream $gzip -Count ([int]$padding)
                $content = $text.GetString($data)
                if ($kind -eq 'L') { $longName = $content.Split([char]0)[0] }
                elseif ($kind -eq 'x' -and $content -match '(?m)^\d+ path=(.+)$') { $longName = $Matches[1].TrimEnd("`r") }
                continue
            }
            if ($longName) { $name = $longName; $longName = '' }
            if ($kind -eq '0' -or $kind -eq [char]0) {
                $target = & $resolve $name
                $out = [System.IO.File]::Create($target)
                try {
                    $left = $size
                    while ($left -gt 0) {
                        $block = Read-HLStreamBlock -Stream $gzip -Count ([int][Math]::Min([int64]1048576, $left))
                        if ($block.Length -eq 0) { throw 'The archive ends in the middle of a file, so it was not unpacked.' }
                        $out.Write($block, 0, $block.Length)
                        $left -= $block.Length
                    }
                }
                finally { $out.Dispose() }
                $null = Read-HLStreamBlock -Stream $gzip -Count ([int]$padding)
                $count++
                continue
            }
            # Folders are made when a file needs them. Links and anything else are left out.
            $skip = $size + $padding
            while ($skip -gt 0) {
                $block = Read-HLStreamBlock -Stream $gzip -Count ([int][Math]::Min([int64]1048576, $skip))
                if ($block.Length -eq 0) { break }
                $skip -= $block.Length
            }
        }
    }
    finally { $gzip.Dispose(); $file.Dispose() }
    $count
}

function Install-HLReleaseTool {
    <#
    .SYNOPSIS
        Downloads the pinned release file of one program, checks it against the recorded
        SHA-256, unpacks it beside the old copy and swaps the two. Anything that goes wrong
        leaves the old copy as it was and deletes what was downloaded. The caller has asked.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('YaraX', 'Capa', 'Grype')] [string]$Name
    )

    $tool = Get-HLReleaseTool -Name $Name
    if (-not $tool.Available) { throw "The maker of $($tool.Label) publishes no program for this kind of computer ($($tool.Key))." }
    $tools = Get-HLToolFolder
    if (-not (Test-Path -LiteralPath $tools)) { $null = New-Item -ItemType Directory -Path $tools -Force }
    $download = Join-Path -Path $tools -ChildPath ('download-' + $tool.File)
    $fresh = $tool.Folder + '.new'
    try {
        Save-HLReleaseDownload -Uri $tool.Uri -OutFile $download
        $actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $tool.Sha256) {
            throw "The downloaded file does not have the recorded fingerprint (it has $actual, the record says $($tool.Sha256)). It was deleted and nothing was installed."
        }
        if (Test-Path -LiteralPath $fresh) { Remove-Item -LiteralPath $fresh -Recurse -Force }
        $null = Expand-HLReleaseArchive -Path $download -Destination $fresh
        $program = @(Get-ChildItem -LiteralPath $fresh -Recurse -File -Filter $tool.ProgramName | Sort-Object { $_.FullName.Length } | Select-Object -First 1)
        if ($program.Count -eq 0) { throw "The download does not hold the program ($($tool.ProgramName)), so nothing was installed." }
        if (-not (Test-HLWindows)) {
            $mode = Invoke-HLNative -FilePath chmod -ArgumentList @('755', '--', [string]$program[0].FullName) -TimeoutSeconds 30
            if ($mode.ExitCode -ne 0) { throw "The file could not be marked as a program: $($program[0].FullName)" }
        }
        [System.IO.File]::WriteAllText((Join-Path -Path $fresh -ChildPath 'haltlaunch-version.txt'), $tool.Version, (New-Object System.Text.UTF8Encoding $false))
        if (Test-Path -LiteralPath $tool.Folder) { Remove-Item -LiteralPath $tool.Folder -Recurse -Force }
        Move-Item -LiteralPath $fresh -Destination $tool.Folder
    }
    finally {
        if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download -Force }
        if (Test-Path -LiteralPath $fresh) { Remove-Item -LiteralPath $fresh -Recurse -Force }
    }
    [pscustomobject]@{ Name = $Name; Version = $tool.Version; Program = (Get-HLReleaseToolProgram -Name $Name) }
}

function Clear-HLToolFolder {
    <#
    .SYNOPSIS
        Deletes one named folder inside <data folder>\tools and nothing else: the name is a
        plain folder name, and the folder must really sit there. Returns $true when a folder
        was deleted. The caller has asked.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9][a-z0-9-]*$')] [string]$Folder
    )

    $tools = [System.IO.Path]::GetFullPath((Get-HLToolFolder))
    $target = [System.IO.Path]::GetFullPath((Join-Path -Path $tools -ChildPath $Folder))
    if ((Split-Path -Parent $target) -ne $tools) { throw "Refusing to delete $target : it is not a folder of HaltLaunch's downloaded programs." }
    if (-not (Test-Path -LiteralPath $target -PathType Container)) { return $false }
    Remove-Item -LiteralPath $target -Recurse -Force
    $true
}
