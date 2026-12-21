Set-StrictMode -Version Latest

# Downloaded archives. Nothing is ever extracted: a .zip's list of contents is read in place.

function Get-HLArchiveFinding {
    <#
    .SYNOPSIS
        Looks at the list of files inside a .zip (without extracting anything) and flags
        programs and scripts, disguised names and entries that would land outside the
        folder you extract to. Other archive types are reported as "not looked into".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $source = 'Archive'
    $name = Split-Path -Leaf $Path
    if ([System.IO.Path]::GetExtension($Path) -ine '.zip') {
        return New-HLFinding -Severity Amber -Source $source -Id 'archive-not-listed' -Title "What is inside $name was NOT looked at" `
            -Detail 'Only .zip files can be listed without extra tools. The file itself was still checked (hash, VirusTotal, where it came from).' `
            -Advice 'Extract it to its own empty folder, then run scan-repo or check-installer on what is inside before you run anything.'
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $entries = @()
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        $entries = @($zip.Entries | ForEach-Object { [pscustomobject]@{ Name = [string]$_.FullName; Length = [long]$_.Length } })
    }
    catch {
        return New-HLFinding -Severity Amber -Source $source -Id 'archive-unreadable' -Title "$name could not be read as a .zip, so its contents were NOT checked" `
            -Detail $_.Exception.Message -Advice 'It may be damaged, password-protected in an unusual way, or not really a .zip.'
    }
    finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }

    Get-HLArchiveEntryFinding -ArchiveName $name -EntryName @($entries | ForEach-Object { $_.Name })
}

function Get-HLArchiveEntryFinding {
    <#
    .SYNOPSIS
        Judges an archive by the names of the files in it (no file is opened).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$ArchiveName,
        [AllowEmptyCollection()] [string[]]$EntryName = @()
    )

    $source = 'Archive'
    $name = $ArchiveName
    $files = @($EntryName | Where-Object { $_ -and -not $_.EndsWith('/') -and -not $_.EndsWith('\') } | ForEach-Object { [pscustomobject]@{ Name = [string]$_ } })
    $runnable = @('.exe', '.msi', '.scr', '.com', '.pif', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.lnk', '.jar', '.reg')
    $documentLike = '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp[34]|zip)\s*\.(exe|scr|com|pif|bat|cmd|ps1|vbs|js|jse|wsf|hta|lnk)$'

    $escaping = @($files | Where-Object { $_.Name -match '(^|[\\/])\.\.([\\/]|$)' -or $_.Name -match '^[\\/]' -or $_.Name -match '^[A-Za-z]:' })
    if ($escaping.Count -gt 0) {
        New-HLFinding -Severity Red -Source $source -Id 'archive-path-escape' -Title "$name contains $($escaping.Count) entry(ies) that would be written OUTSIDE the folder you extract to" `
            -Detail ((@($escaping | Select-Object -First 5 | ForEach-Object { $_.Name }) -join '; ')) `
            -Advice 'Do not extract it. A normal archive never does this.'
    }
    $disguised = @($files | Where-Object { $_.Name -match $documentLike -or $_.Name -match '\s{5,}\.[A-Za-z0-9]{2,4}$' })
    if ($disguised.Count -gt 0) {
        New-HLFinding -Severity Red -Source $source -Id 'archive-disguised' -Title "$name contains $($disguised.Count) program(s) disguised as a document" `
            -Detail ((@($disguised | Select-Object -First 5 | ForEach-Object { $_.Name }) -join '; ')) `
            -Advice 'Do not open them. A name like "invoice.pdf.exe" is a program pretending to be a document.'
    }
    $programs = @($files | Where-Object { $runnable -contains [System.IO.Path]::GetExtension($_.Name).ToLowerInvariant() } | Where-Object { $disguised -notcontains $_ })
    if ($programs.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Id 'archive-programs' -Title "$name contains $($programs.Count) program(s) or script(s)" `
            -Detail ((@($programs | Select-Object -First 10 | ForEach-Object { $_.Name }) -join '; ') + $(if ($programs.Count -gt 10) { "; and $($programs.Count - 10) more" })) `
            -Advice 'Normal for a tool you meant to download. After extracting, run check-installer <file> on a program before you start it.'
    }
    $project = @($files | Where-Object { $_.Name -match '(?i)^([^\\/]+[\\/])?(package\.json|pyproject\.toml|setup\.py|requirements\.txt)$' })
    if ($project.Count -gt 0) {
        New-HLFinding -Severity Info -Source $source -Title "$name looks like a code project" `
            -Detail "Found: $((@($project | Select-Object -First 4 | ForEach-Object { $_.Name }) -join '; '))" `
            -Advice 'After extracting, run scan-repo <folder> BEFORE npm install or pip install.'
    }
    if ($escaping.Count + $disguised.Count + $programs.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "$name holds $($files.Count) file(s), none of which runs by itself"
    }
}

function Invoke-HLArchiveCheck {
    <#
    .SYNOPSIS
        Checks one downloaded archive: hash, list of contents (zip), where it came from and a
        VirusTotal hash lookup. Writes a "check-download" report. Extracts nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $file = Get-Item -LiteralPath $Path
    Write-HLCoverageNotice -Command 'check-download'
    $full = $file.FullName
    $findings = New-Object System.Collections.Generic.List[object]
    $addCheck = {
        param([string]$Name, [scriptblock]$Check)
        try { foreach ($finding in @(& $Check)) { if ($null -ne $finding) { $findings.Add($finding) } } }
        catch { $findings.Add((New-HLFinding -Severity Gap -Source $Name -Id 'check-failed' -Title "The $Name check could not run" -Detail $_.Exception.Message)) }
    }

    $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
    $findings.Add((New-HLFinding -Severity Info -Source 'File' -Title "SHA-256: $hash" `
                -Detail ('{0}, {1:N1} MB, last changed {2}.' -f $file.Name, ($file.Length / 1MB), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))))
    if ($file.Length -eq 0) {
        $findings.Add((Get-HLEmptyFileFinding -Path $full))
    }
    else {
        & $addCheck 'Archive' { Get-HLArchiveFinding -Path $full }
        & $addCheck 'Download' { Get-HLDownloadOriginFinding -Path $full }
        & $addCheck 'VirusTotal' { Get-HLVirusTotalFinding -Sha256 $hash }
        & $addCheck (Get-HLAntivirusSource) { Get-HLAntivirusFileFinding -Path $full }
    }

    $all = $findings.ToArray()
    $report = Write-HLReport -Command 'check-download' -Target $full -Findings $all
    Show-HLResult -Heading "check-download $full" -Findings $all -Report $report
    # The result carries what the report says: a left-out finding as Info, and the notice when the check was basic.
    $resolved = @(Resolve-HLAddonFinding -Findings $all)
    $notice = Get-HLCoverageFinding -Findings $resolved -Command 'check-download'
    if ($null -ne $notice) { $resolved += $notice }
    [pscustomobject]@{
        Verdict  = $report.Verdict
        Summary  = $report.Summary
        Findings = $resolved
        JsonPath = $report.JsonPath
        TextPath = $report.TextPath
    }
}
